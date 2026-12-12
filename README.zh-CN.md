# moontlsfp

[English](README.md)

用 MoonBit 从 TCP 上可见的 TLS ClientHello 计算 JA3 和 JA4。库返回指纹和
可复核的计算原文。连接由调用方管理，日志内容也由调用方决定。

## 1. 用原版 moontls 观察真实 HTTPS 请求

在 macOS 或 Linux 的模块根目录运行。需要 MoonBit `1.0.0-rc2+ca74ebe6d`、
C 编译器、Python 3.9 以上版本、curl 和支持 `req -addext` 的 OpenSSL。
示例使用本地库，其他依赖由 MoonBit 从缓存或 Mooncakes 取得。

```sh
python3 tools/demo.py https
```

[MoonBit 服务端](integration/https/main.mbt) 只监听 `127.0.0.1`。
curl 校验临时证书，先关闭观察请求一次，再开启观察请求一次。成功后能看到
下面这一行，随后是各一行 `ja3=` 和 `ja4=`。具体指纹取决于本机 curl 版本及其 TLS 后端。

```text
TLS 1.2  HTTP 200  body=fingerprint  observer=off,on
```

两次请求都必须收到状态码 200 和相同的响应正文。开启观察时，示例分小块读取
ClientHello。每条连接执行一次 `let observer = @fp.ClientHelloStream::new()`，用
`let mut observation = @fp.NeedMore` 初始化状态。读取循环中的关键代码如下。

```moonbit
if observation is NeedMore {
  observation = observer.push(data[:])
}
conn.receive(data[:])
```

同一份字节始终原样交给 TLS 栈。`Found(f)` 提供 `f.ja3` 和 `f.ja4`。
得到 `Found` 或 `Rejected` 后停止观察，TLS 继续运行。若 curl 支持 TLS 1.3，
可加 `--tls both` 同时验证两个版本。详见 [HTTPS 接入说明](integration/https/README.md)。

## 2. 用 MoonCap 离线读取合成 PCAP

生成一份可重复的文件，把路径传给 [MoonBit 读取程序](integration/pcap/main.mbt)。

```sh
sample_dir="$(mktemp -d)"
python3 tools/demo.py fixture "$sample_dir/hello.pcap"
python3 tools/demo.py pcap "$sample_dir/hello.pcap" --raw
```

生成器写入一条固定的 TLS 1.2 ClientHello，包含乱序和重复的 TCP 段。它不打开
抓包设备，也不会覆盖已有文件。输出的最后四行应为

```text
ja3_raw=771,156,,,
ja3=6ee7f9475e7f8107f2bf5164f4e9e9c0
ja4_raw=t12i010000_009c_
ja4=t12i010000_dc2b145ead28_000000000000
```

直接运行 `python3 tools/demo.py pcap` 会使用临时样本。也可以传入符合条件的
经典 PCAP 文件。示例支持一条客户端发往 443 端口的 TCP 流，须包含 SYN 和完整的
首条 ClientHello，无 IP 分片或序号回绕。握手完成前缺段或发生冲突重传时不输出指纹。
详见 [MoonCap 输入限制和直接调用方式](integration/pcap/README.md)。

## 验证候选 ZIP

在源码目录打包后，进入全新目录运行包内示例。如果已有候选包，将 `archive`
设为它的绝对路径，从 `work=` 这一行开始执行。

```sh
moon package
archive="$PWD/_build/publish/pangbit-moontlsfp-0.1.0.zip"
work="$(mktemp -d)"
python3 -m zipfile -e "$archive" "$work"
cd "$work"
python3 tools/demo.py https --archive "$archive"
python3 tools/demo.py fixture hello.pcap
python3 tools/demo.py pcap hello.pcap --raw --archive "$archive"
python3 tools/check_package.py --archive "$archive"
```

`--archive` 核对当前版本的文件清单和内容，直接从指定 ZIP 构建。
最后一条命令在独立的下游项目中运行公开 API 测试。

## 其他输入和范围

已有 `moonbitstack/moontls/msg.Hello` 时调用 `fingerprint`。
已有完整握手体时，去掉记录头和握手头后调用 `scan_client_hello_body`。
详见[公开接口](pkg.generated.mbti)和[兼容性验证](docs/compatibility.md)。
库不抓包、不解密数据、不判断客户端身份，不含服务端指纹、QUIC、DTLS 或 WAF 接入。

本项目采用 [Apache-2.0](LICENSE) 许可证。
