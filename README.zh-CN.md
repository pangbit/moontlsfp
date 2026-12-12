# moontlsfp

[English](README.md)

一个面向 MoonBit TLS 生态的客户端指纹库。输入 TCP 上可见的
ClientHello，输出 JA3、JA4 和可复核的计算原文。库可直接使用
`moonbitstack/moontls/msg.Hello`，不接管连接、不解密业务数据，
不判断客户端身份。

## 安装与运行

尚未发布到 Mooncakes。准备好 MoonBit `1.0.0-rc2+ca74ebe6d` 和本机 C
编译器后，在源码目录执行以下命令。

```sh
moon check --target native --deny-warn
moon test --target native --deny-warn
moon run examples/basic --target native
moon package
```

[基础示例](examples/basic/main.mbt) 把合成的 `@msg.Hello` 传给
`@fp.fingerprint`，打印 JA3 和 JA4。发布后，下游通过
`moon add pangbit/moontlsfp` 引入，再以 `fingerprint` 处理
`moontls` 的公开类型。若只有完整握手体，可用
`scan_client_hello_body`，输入时去掉 TLS 记录头和握手头。对于按序到达的
TCP 数据，每条连接使用独立的 `ClientHelloStream`。首个终态保持不变，
调用方仍负责将原始字节交给 TLS。

## 验证候选 ZIP

在源码目录或同一份 ZIP 的全新解压目录中使用 Python 3。若从解压目录运行，
请将 `archive` 设为原 ZIP 的绝对路径。MoonBit 需要从本地缓存或 Mooncakes
取得声明的依赖。

```sh
archive="_build/publish/pangbit-moontlsfp-0.1.0.zip"
python3 tools/check_package.py --archive "$archive"
python3 tools/check_pcap.py --archive "$archive"
```

两个脚本都会先核对包内文件与本地源码，再在临时工作区构建。第一个运行公开
API 示例，第二个用 [MoonCap](integration/pcap/README.md) 验证正常合成流、
缺段和冲突重传。[HTTPS 回环示例](integration/https/README.md) 用同一份
ZIP 和未修改的 moontls 验证实时连接。

## 范围

TShark 对照结果和发布前仍待验证的独立抓包语料见
[兼容与验证](docs/compatibility.md)。不含服务端指纹、QUIC、
DTLS、实时抓包或 WAF 接入。

本项目采用 [Apache-2.0](LICENSE) 许可证。
