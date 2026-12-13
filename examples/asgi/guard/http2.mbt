///|
/// Each stream owns its request body, then an application task, then any
/// response bytes waiting for flow-control credit. All share one TLS session.
priv enum Stream {
  Receiving(@moonasgi.HttpScope, Buffer)
  Running(@async.Task[Unit])
  Sending(Bytes, Int32)
}

///|
/// Only the connection loop mutates TLS, HPACK and flow-control state. A
/// bounded queue lets socket reads and independent applications wake that loop.
priv enum Input {
  Network(Bytes?)
  Ready(Int32, Reply, head~ : Bool)
}

///|
fn send_available(
  h2 : @http2.Conn,
  streams : Map[Int32, Stream],
  id : Int32,
) -> Unit raise {
  guard streams.get(id) is Some(Sending(body, offset)) else { return }
  // Save the offset when a response spans windows. A later window update
  // resumes this stream without blocking unrelated requests.
  let count = h2.window(id).min(body.length() - offset)
  if count == 0 {
    return
  }
  let next = offset + count
  let end = next == body.length()
  h2.data(id, body[offset:next], end~)
  if end {
    streams.remove(id)
  } else {
    streams[id] = Sending(body, next)
  }
}

///|
fn start_reply(
  h2 : @http2.Conn,
  streams : Map[Int32, Stream],
  id : Int32,
  reply : Reply,
  head~ : Bool,
) -> Unit raise {
  // A reset can overtake the application completion in the queue.
  guard streams.get(id) is Some(Running(_)) else { return }
  let fields = [@header.Header::of(":status", reply.status.to_string())]
  fields.append(reply.fields)
  if reply.status != 204 && reply.status != 304 {
    fields.push(
      @header.Header::of("content-length", reply.body.length().to_string()),
    )
  }
  let end = head || reply.body.is_empty()
  h2.headers(id, fields, end~)
  if end {
    streams.remove(id)
  } else {
    streams[id] = Sending(reply.body, 0)
    send_available(h2, streams, id)
  }
}

///|
async fn Session::http2(self : Session) -> Unit {
  let limit = 16
  let h2 = @http2.Conn::new(
    Server,
    settings=@http2.Settings::new(max_concurrent_streams=Some(limit)),
  )
  let streams : Map[Int32, Stream] = Map([])
  let input : @async.Queue[Input] = @async.Queue(kind=Blocking(limit))
  @async.with_task_group(group => {
    group.spawn_bg(
      () => {
        for ;; {
          let bytes = self.wire.sock.read()
          input.put(Network(bytes))
          if bytes is None {
            return
          }
        }
      },
      no_wait=true,
    )
    // The final handshake read may already contain the HTTP/2 preface.
    // Drain decrypted bytes before waiting for another network event.
    let initial = self.wire.conn.read()
    if !initial.is_empty() {
      h2.receive(initial[:])
    }
    for ;; {
      let event = h2.next() catch {
        Connection(_, ..) => return self.wire.write(h2.take()) // GOAWAY
        err => raise err
      }
      match event {
        NeedData => {
          // Flush pending frames before sleeping. Either socket input or
          // a completed ASGI task can now advance the connection.
          self.wire.write(h2.take())
          match input.get() {
            Network(None) => return
            Network(Some(data)) => {
              self.wire.conn.receive(data[:])
              if self.wire.conn.is_closed() {
                return
              }
              let plain = self.wire.conn.read()
              if !plain.is_empty() {
                h2.receive(plain[:])
              }
            }
            Ready(id, reply, head~) =>
              start_reply(h2, streams, id, reply, head~)
          }
        }
        Request(stream~, fields~) => {
          // Enforce the local bound even before the initial SETTINGS ACK.
          if streams.length() >= limit {
            h2.reset(stream, code=@http2.error_refused_stream)
            continue
          }
          // Apply the same header filter as HTTP/1 before making a new
          // scope. dispatch adds the connection fingerprint independently.
          let headers = request_headers(fields)
          guard @moonasgi.HttpScope::from_h2_headers(headers) is Ok(scope) &&
            scope.scheme == "https" &&
            (
              scope.path.has_prefix("/") ||
              (scope.http_method == "OPTIONS" && scope.path == "*")
            ) else {
            h2.reset(stream, code=@http2.error_protocol_error)
            continue
          }
          streams[stream] = Receiving(scope, Buffer())
        }
        Data(stream~, data~) => {
          h2.acknowledge(stream, data.length())
          if streams.get(stream) is Some(Receiving(_, body)) {
            if data.length() > max_body - body.length() {
              h2.reset(stream, code=@http2.error_cancel)
              streams.remove(stream)
            } else {
              body.write_bytesview(data[:])
            }
          }
        }
        End(stream~) => {
          guard streams.get(stream) is Some(Receiving(scope, body)) else {
            continue
          }
          // Run policy and app for this stream only. Hand the result back
          // to the connection loop so concurrent tasks never write TLS.
          streams[stream] = Running(
            group.spawn(
              () => {
                let reply = self.respond(scope, body.to_bytes())
                input.put(
                  Ready(stream, reply, head=scope.http_method == "HEAD"),
                )
              },
              no_wait=true,
            ),
          )
        }
        WindowUpdated(stream=0, ..) | Settings(_) =>
          for id in streams.keys().collect() {
            send_available(h2, streams, id)
          }
        WindowUpdated(stream~, ..) => send_available(h2, streams, stream)
        Reset(stream~, ..) => {
          // A client reset cancels only the affected stream's work.
          if streams.get(stream) is Some(Running(task)) {
            task.cancel()
          }
          streams.remove(stream)
        }
        GoAway(..) | Closed => return
        _ => () // PING/SETTINGS acks are automatic. No ASGI request trailers.
      }
    }
  })
}
