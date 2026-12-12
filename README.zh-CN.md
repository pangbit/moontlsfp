# moontlsfp

[English](README.md)

一个面向 MoonBit TLS 生态的客户端指纹库。输入 TCP 上可见的
ClientHello，输出 JA3、JA4 和可复核的计算原文。库可直接使用
`moonbitstack/moontls/msg.Hello`，不接管连接、不解密业务数据，
不判断客户端身份。

## 安装与运行

尚未发布到 Mooncakes。从源码目录用 MoonBit 1.0.0-rc2 执行：

```sh
moon check --target native --deny-warn
moon test --target native --deny-warn
moon run examples/basic --target native
moon package
```

示例用合成 ClientHello 打印两种指纹。发布后，下游通过
`moon add pangbit/moontlsfp` 引入，再以 `fingerprint` 处理
`moontls` 的公开类型。若只有完整握手体，可用
`scan_client_hello_body`；它不接收 TLS 记录头或握手头。

## 范围

本阶段提供类型、完整握手体及按序 TCP 输入。每条连接使用独立的
`ClientHelloStream`；首个终态保持不变，调用方仍负责将原始字节交给 TLS。
见[仓外 HTTPS 示例](integration/https/README.md)，它用未修改的
moontls 验证本机实时连接。[MoonCap 示例](integration/pcap/README.md)
验证单条合成 TCP 流及缺段、冲突拒绝。独立抓包语料对照仍待验证，见
[兼容与验证计划](docs/compatibility.md)。不含服务端指纹、QUIC、
DTLS、实时抓包或 WAF 接入。

许可证：[Apache-2.0](LICENSE)。
