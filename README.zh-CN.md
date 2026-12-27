# moontlsfp

[English](README.md)

用 MoonBit 计算 TCP 连接中首条可见 TLS ClientHello 的 JA3、JA3N、JA4 和 JA4_o。
`pangbit/moontlsfp` 支持 **native**、**wasm-gc** 和 **js**，库本身不做 I/O。
传入字节或已解析的 ClientHello，即可取得 `ja3`、`ja3n`、`ja4`、`ja4_o` 以及
各自的计算原文 `ja3_raw`、`ja3n_raw`、`ja4_raw`、`ja4_ro`。其中 `ja3n` 将非
GREASE 扩展 ID 按数值升序排列，以应对扩展乱序；`ja4_o` 与 `ja4_ro` 保留原始
字节顺序，并包含 SNI（`0000`）和 ALPN（`0010`）。`Fingerprints` 字段为只读。

## 安装

```sh
moon add pangbit/moontlsfp
```

处理字节流或完整的 ClientHello 消息体时，在 `moon.pkg` 中加入以下导入即可。

```moonbit
import {
  "pangbit/moontlsfp" @fp,
}
```

要一起运行下面四段代码，如果模块尚未依赖 moontls，先执行
`moon add moonbitstack/moontls@0.10.1`。在 native 包中使用以下导入，按需保留。
前两段使用 `@socket`，握手示例还使用 `@tls`，接收已解析消息的函数使用 `@msg`，
读取 ALPN 使用 `@ext`。

```moonbit
import {
  "pangbit/moontlsfp" @fp,
  "moonbitlang/core/async/socket",
  "moonbitstack/moontls/tls",
  "moonbitstack/moontls/msg",
  "moonbitstack/moontls/ext",
}
```

## 在握手中被动观察

传入已连接的 TCP 套接字和新建的 moontls 服务端连接。每条连接创建一个观察器，
从客户端发来的第一个字节开始，按顺序传入包含 TLS 记录头的数据，每个字节只传一次。

```moonbit
///|
pub async fn observe_handshake(
  sock : @socket.Tcp,
  conn : @tls.Conn,
) -> @fp.Observation {
  let observer = @fp.ClientHelloStream::new()
  let mut result = @fp.NeedMore
  while !conn.is_connected() {
    guard sock.read() is Some(data) else { return observer.finish() }
    if result is NeedMore {
      result = observer.push(data[:])
      if result is Found(f) {
        println("ja3=\{f.ja3} ja4=\{f.ja4}")
      }
    }
    conn.receive(data[:])
    let reply = conn.take()
    if !reply.is_empty() {
      sock.write(reply[:])
    }
  }
  result
}
```

收到 `Found` 或 `Rejected` 后停止观察，每次读取的数据仍原样传给 `conn.receive`。
到达 EOF 时，如果数据不足，`finish()` 返回 `Rejected(Truncated)`，已有的结果则保持不变。
收发应用数据前，另行检查 `conn.is_connected()` 确认握手是否完成。

如果 ClientHello 声明的消息体长度超过 256 KiB（262,144 字节），观察器立即返回
`Rejected(LimitExceeded)`。四字节握手头和各条 TLS 记录头都不计入上限。
如需限制每条连接的内存，可传入更小的上限，例如
`ClientHelloStream::new(max_body_size=16384)`；传入负数会直接中止（abort）。
首条记录为非握手类型时，拒绝原因为 `NotClientHello`。如果非握手记录打断了
正在接收的 ClientHello 分片，拒绝原因为 `MalformedRecord`。

## 在 ServerHello 之前按 JA4 拦截

在创建 TLS 服务端连接前调用 `allow_client`。每次预读都包含先前的字节，
所以只把从 `seen` 开始的新增部分交给观察器。此处的策略是在命中拒绝名单
或观察器返回 `Rejected` 时关闭 TCP 连接。

```moonbit
///|
pub async fn allow_client(sock : @socket.Tcp, denied : Set[String]) -> Bool {
  let observer = @fp.ClientHelloStream::new()
  let mut seen = 0
  for ;; {
    let pending = sock.peek_at_least(seen + 1)
    match observer.push(pending[seen:]) {
      NeedMore => seen = pending.length()
      Found(f) if !denied.contains(f.ja4) => return true
      Found(_) | Rejected(_) => {
        sock.close()
        return false
      }
    }
  }
}
```

返回 `true` 后，在原套接字上正常握手，第一次读取仍从第一个字节开始。
返回 `false` 即停止处理。调用方负责处理提前 EOF 等 I/O 错误并设置握手超时。
多个客户端可能共享同一 JA4，仅凭指纹无法确认身份。

## 读取服务器名称等 ClientHello 字段

收到 `Found` 后，`observer.hello()` 返回解码后的 `@msg.Hello`，
无需再次解码即可记录或匹配指纹中没有的字段。`server_name` 提取 SNI 主机名，
其他扩展可以用 moontls 的 `@ext` 读取函数解析。

```moonbit
///|
pub fn describe(observer : @fp.ClientHelloStream) -> String? {
  guard observer.hello() is Some(hello) else { return None }
  let sni = @fp.server_name(hello).unwrap_or("-")
  let alpn = @ext.find(hello.extensions, Alpn)
    .bind(e => @ext.read_protocols(e.data[:]))
    .unwrap_or([])
  Some("sni=\{sni} alpn=\{alpn.join(",")}")
}
```

在 `Found` 之前以及任何 `Rejected` 之后，`hello()` 都返回 `None`。
扩展缺失或格式错误时，`server_name` 返回 `None`；扩展或名称重复、名称为空，或含有可见 ASCII（0x21–0x7e）以外的字节都视为格式错误。名称按客户端发送的原样返回，
比较时应忽略大小写。与 JA4 一样，它由客户端自行填写，不能证明客户端真正要访问哪台服务器。

## 传入已解析的 Hello 或完整消息体

可直接传入 `moonbitstack/moontls/msg.Hello`，也可以传入**去掉 TLS 记录头和握手头**
的完整 ClientHello 消息体。下面两个函数都从指纹结果中取出 JA4。

```moonbit
///|
pub fn ja4_from_hello(hello : @msg.Hello) -> String raise @fp.FingerprintError {
  @fp.fingerprint(hello).ja4
}

///|
pub fn ja4_from_body(body : BytesView) -> String? raise @fp.FingerprintError {
  @fp.scan_client_hello_body(body).map(f => f.ja4)
}
```

如果 moontls 无法解码消息体，`scan_client_hello_body` 返回 `None`。
两个入口遇到非法字段时都可能抛出 `FingerprintError`。
详见[公开接口](pkg.generated.mbti)和[校验规则](docs/compatibility.md#input-validation)。

## 运行仓库示例

从[中文示例导览](https://github.com/pangbit/moontlsfp/blob/main/examples/README.zh-CN.md)
可以按场景选择示例，跟着代码理解每一步。以下命令都从
[Git 仓库](https://github.com/pangbit/moontlsfp)根目录执行。每个示例都是独立的
native 模块，通过自己的 `moon.work` 引用上两级目录的库。Mooncakes ZIP
不包含 `examples/` 和 `tools/`。

需要 MoonBit `1.0.0-rc2+ca74ebe6d`、C 编译器，以及本地缓存或 Mooncakes
中的依赖。HTTPS 和 PCAP 的[启动脚本](https://github.com/pangbit/moontlsfp/blob/main/tools/demo.py)
需要 Python 3.9 或更高版本。HTTPS 还需要 curl 和支持 `req -addext` 的 OpenSSL。

| 示例 | 观察重点 | 运行命令 |
| --- | --- | --- |
| 1 · [basic](https://github.com/pangbit/moontlsfp/blob/main/examples/basic/README.md) | 在回环握手中打印两种指纹及计算原文，确认握手完成 | `moon -C examples/basic run .` |
| 2 · [stream](https://github.com/pangbit/moontlsfp/blob/main/examples/stream/README.md) | 在 ServerHello 前拦截相同的 JA4，随后放行另一组 ALPN 并完成握手 | `moon -C examples/stream run .` |
| 3 · [https](https://github.com/pangbit/moontlsfp/blob/main/examples/https/README.md) | 让 curl 验证临时证书，确认开启和关闭观察时都收到相同的 HTTP 200 响应 | `python3 tools/demo.py https` |
| 4 · [pcap](https://github.com/pangbit/moontlsfp/blob/main/examples/pcap/README.md) | 用 MoonCap 离线重组含乱序和重传的 TCP 数据 | `python3 tools/demo.py pcap --raw` |
| 5 · [asgi](https://github.com/pangbit/moontlsfp/blob/main/examples/asgi/README.md) | 先演示 TCP 拦截，再对 HTTP/1.1 和 HTTP/2 按路径与 User-Agent 执行策略 | `moon -C examples/asgi run .` |

[stream 策略测试](https://github.com/pangbit/moontlsfp/blob/main/examples/stream/policy_wbtest.mbt)
还会验证拒绝名单为空时，同一客户端可以完成握手。ASGI 测试使用
[示例规则](https://github.com/pangbit/moontlsfp/blob/main/examples/asgi/policy.example.json)，
验证即使客户端伪造请求头，`tls.fingerprint` 扩展中的指纹也只来自服务端对连接的观察。

```sh
moon -C examples/stream test --target native --deny-warn
moon -C examples/asgi test --target native --deny-warn
```

HTTPS 默认使用 TLS 1.2，若 curl 也支持 TLS 1.3，可加 `--tls both` 验证两个版本。
PCAP 示例默认临时生成合成数据。要保留样本并重复读取，可指定一个新文件路径。

```sh
sample_dir="$(mktemp -d)"
python3 tools/demo.py fixture "$sample_dir/hello.pcap"
python3 tools/demo.py pcap "$sample_dir/hello.pcap" --raw
```

两种 PCAP 用法输出相同的四个字段。

```text
ja3_raw=771,156,,,
ja3=6ee7f9475e7f8107f2bf5164f4e9e9c0
ja4_raw=t12i010000_009c_
ja4=t12i010000_dc2b145ead28_000000000000
```

## 验证候选 ZIP

使用与候选版本对应的可信源码，JS 测试使用 Node.js 24。如果已有候选包，
跳过 `moon package`，将 `archive` 设为该 ZIP 的绝对路径。

```sh
moon package
archive="$PWD/_build/publish/pangbit-moontlsfp-0.1.0.zip"
python3 tools/check_package.py --archive "$archive"
python3 tools/demo.py https --archive "$archive"
python3 tools/demo.py pcap --raw --archive "$archive"
python3 tools/check_pcap.py --archive "$archive"
```

每条带 `--archive` 的命令都会核对 ZIP 中的 11 个文件，逐字节比对本地源码。
[包验证脚本](https://github.com/pangbit/moontlsfp/blob/main/tools/check_package.py) 在独立下游模块中分别用
native、wasm-gc 和 js 运行公开 API 测试，再用解压出的库运行 `basic`、
测试并运行 `stream` 和 `asgi`。验证范围及限制见[兼容性说明](docs/compatibility.md)。

本项目采用 [Apache-2.0](LICENSE) 许可证。
