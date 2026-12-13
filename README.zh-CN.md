# moontlsfp

[English](README.md)

用 MoonBit 计算 TCP 连接中首条可见 TLS ClientHello 的 JA3 和 JA4。
`pangbit/moontlsfp` 支持 **native**、**wasm-gc** 和 **js**，库本身不做 I/O。
传入字节或已解析的 ClientHello，即可取得 `ja3`、`ja4` 以及两者的计算原文
`ja3_raw`、`ja4_raw`。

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

要一起运行下面三段代码，如果模块尚未依赖 moontls，先执行
`moon add moonbitstack/moontls@0.10.1`。在 native 包中使用以下导入，按需保留。
前两段使用 `@socket`，握手示例还使用 `@tls`，接收已解析消息的函数使用 `@msg`。

```moonbit
import {
  "pangbit/moontlsfp" @fp,
  "moonbitlang/core/async/socket",
  "moonbitstack/moontls/tls",
  "moonbitstack/moontls/msg",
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

**以下命令均从 [Git 仓库](https://github.com/pangbit/moontlsfp)根目录开始执行。**
Mooncakes ZIP 不包含 `examples/`、`integration/` 和 `tools/`。需要 MoonBit
`1.0.0-rc2+ca74ebe6d`、C 编译器，以及本地缓存或 Mooncakes 中的依赖。

```sh
cd examples
moon run basic
moon run stream
moon test --target native --deny-warn
cd ..
```

[回环测试环境](https://github.com/pangbit/moontlsfp/blob/main/examples/internal/loopback/loopback.mbt)
生成临时证书，用真实客户端连接 `127.0.0.1`。
[basic](https://github.com/pangbit/moontlsfp/blob/main/examples/basic/main.mbt) 打印两个指纹及计算原文。
[stream](https://github.com/pangbit/moontlsfp/blob/main/examples/stream/main.mbt) 在 ServerHello 前拦截相同的 JA4，
随后放行使用另一组 ALPN 的连接并完成握手。
[策略测试](https://github.com/pangbit/moontlsfp/blob/main/examples/stream/policy_wbtest.mbt)
还验证了拒绝名单为空时，第一个客户端也能完成握手。

## 体验 HTTPS 和离线 PCAP

[演示脚本](https://github.com/pangbit/moontlsfp/blob/main/tools/demo.py) 需要 Python 3.9 或更高版本。
HTTPS 示例还需 curl 和支持 `req -addext` 的 OpenSSL。

```sh
python3 tools/demo.py https
python3 tools/demo.py pcap --raw
```

[HTTPS 示例](https://github.com/pangbit/moontlsfp/blob/main/integration/https/README.md) 让 curl 验证本地临时证书，
检查关闭和开启观察时是否都收到 HTTP 200 和相同正文 `fingerprint`。
默认使用 TLS 1.2，若 curl 也支持 TLS 1.3，可加 `--tls both` 验证两个版本。

[MoonCap 示例](https://github.com/pangbit/moontlsfp/blob/main/integration/pcap/README.md) 读取临时生成的合成 PCAP，
其中包含乱序和重复的 TCP 段。要保留样本并重复读取，可指定一个新文件路径。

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
native、wasm-gc 和 js 运行公开 API 测试，再用解压出的库测试和运行仓库中的
native 示例。验证范围及限制见[兼容性说明](docs/compatibility.md)。

本项目采用 [Apache-2.0](LICENSE) 许可证。
