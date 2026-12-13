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
  Ready(Int32, Reply)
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
) -> Unit raise {
  // A reset can overtake the application completion in the queue.
  guard streams.get(id) is Some(Running(_)) else { return }
  let fields = [@header.Header::of(":status", reply.status.to_string())]
  fields.append(reply.fields)
  if reply.content_length is Some(n) {
    fields.push(@header.Header::of("content-length", n.to_string()))
  }
  let end = reply.body.is_empty()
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
  let expecting : Set[Int32] = Set([])
  let mut draining = false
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
          // RFC 9110 §10.1.1. Process any already-buffered DATA, END_STREAM
          // or reset before deciding whether the peer is waiting for 100.
          for id in expecting {
            guard streams.get(id) is Some(Receiving(scope, body)) else {
              continue
            }
            let oversized = scope.headers
              .iter()
              .any(pair => {
                guard pair.0 == "content-length" else { return false }
                let n = @string.parse_int(pair.1, radix=10) catch {
                  _ => return true
                }
                n > max_body
              })
            if oversized {
              h2.headers(id, [@header.Header::of(":status", "413")], end=true)
              h2.reset(id)
              streams.remove(id)
            } else if body.is_empty() {
              h2.headers(id, [@header.Header::of(":status", "100")])
            }
          }
          expecting.clear()
          // Flush pending frames before sleeping. Either socket input or
          // a completed ASGI task can now advance the connection.
          self.wire.write(h2.take())
          if draining && streams.is_empty() {
            // WINDOW_UPDATE and the peer's close_notify can cross our final
            // DATA. Keep reading until EOF under the connection deadline so
            // closing TCP with unread bytes cannot reset the last response.
            self.wire.finish()
            for ;; {
              if input.get() is Network(None) {
                return
              }
            }
          }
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
            Ready(id, reply) => start_reply(h2, streams, id, reply)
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
          if scope.headers
            .iter()
            .any(pair => {
              pair.0 == "expect" && pair.1.to_lower() == "100-continue"
            }) {
            expecting.insert(stream)
          }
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
                input.put(Ready(stream, reply))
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
        GoAway(code~, ..) if code == @http2.error_no_error =>
          // RFC 9113 §6.8. Stop new streams, but keep handling flow control
          // and application completions until all existing replies flush.
          if !draining {
            draining = true
            h2.goaway()
          }
        GoAway(..) | Closed => return
        _ => () // PING/SETTINGS acks are automatic. No ASGI request trailers.
      }
    }
  })
}
