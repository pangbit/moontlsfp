# moontlsfp 的五个示例

[English](README.md) · [库的使用说明](../README.zh-CN.md)

以下命令都在**仓库根目录**执行。第一次使用建议从 **basic** 看一次完整握手。
如果已经有明确场景，可直接选择对应的示例。

| 级别 | 适用场景 | 主要的 moontlsfp API | 依赖和工具 | 运行命令 |
| --- | --- | --- | --- | --- |
| 1 · [basic](basic/README.md) | 握手过程中记录 JA3 和 JA4 | `ClientHelloStream::new`、`push`、`Found` | moontls、mooncred、mooncrypt | `moon -C examples/basic run .` |
| 2 · [stream](stream/README.md) | 在 ServerHello 前拦截命中规则的 JA4 | `push`、`NeedMore`、`Rejected`、`f.ja4` | 同上，使用 TCP 的 `peek_at_least` | `moon -C examples/stream run .` |
| 3 · [https](https/README.md) | 用 curl 确认开启观察前后 HTTPS 响应一致 | `observer.push`、`f.ja3`、`f.ja4` | moontls、mooncred、async、Python 3.9+、OpenSSL、curl | `python3 tools/demo.py https` |
| 4 · [pcap](pcap/README.md) | 离线重组抓包数据并计算指纹 | `push`、`ja3_raw`、`ja4_raw` | MoonCap、async、Python 3.9+，可选 TShark | `python3 tools/demo.py pcap --raw` |
| 5 · [asgi](asgi/README.md) | 先判断连接，再逐个检查 HTTP/1.1 请求或 HTTP/2 流 | `push`、`finish`、`Fingerprints` | TLS 相关模块、moonhttp、moonasgi、moonjson | `moon -C examples/asgi run .` |

## 运行前准备

请使用 Git 仓库源码、MoonBit SDK（CI 使用 `1.0.0-rc2+ca74ebe6d`）和 C 编译器。
Moon 会从本地缓存或 Mooncakes 获取各模块的依赖。首次安装后可运行
`moon update` 更新包索引。HTTPS 示例要求 OpenSSL 支持 `req -addext`，
还可以用 Go、Chrome 或 TShark 4.6.9 做[额外的客户端比对](https/README.md#compare-external-clients)。

联网示例使用临时证书，只在 `127.0.0.1` 上监听系统分配的临时端口，演示结束后自动退出。
PCAP 示例默认生成合成数据文件，全程无需打开网卡。

## 跟着字节流读代码

客户端通过 **ClientHello** 告诉服务端自己支持哪些 TLS 选项，JA3 和 JA4 是这组信息的指纹。
服务端可以在回复 **ServerHello** 前根据指纹决定是否继续握手，此时还看不到 HTTP 请求路径。

1. 从所选示例的 `main.mbt` 开始。`@fp` 是 `pangbit/moontlsfp` 的导入别名。
   每条连接创建一个独立的 `ClientHelloStream`。
2. 从客户端发往服务端的 TCP 载荷的**第一个字节**开始，保留 TLS 记录头，
   按顺序把每个字节交给观察器一次。`read` 返回新数据，`peek` 会重复已有前缀，
   抓包中还可能有重传，所以三种来源的处理方式不同。
3. 收到 `NeedMore` 时继续使用同一个观察器。`Found` 返回两种指纹及其计算原文，
   `Rejected` 说明为什么无法得到指纹。若到达 EOF 时数据仍不足，
   `finish()` 会返回 `Rejected(Truncated)`。
4. 连接如何处理由示例决定。**basic** 和 **https** 始终把每次读取的原始数据交给 TLS。
   **stream** 和 **asgi** 先预读，放行后 TLS 仍能从头读取。**pcap** 要求数据从起点
   一直连续到首条 ClientHello 所在的最后一条 TLS 记录结束。

## 为什么每个示例都有自己的模块

[根模块](../moon.mod)只负责指纹计算，不执行 I/O，支持 `native`、`wasm-gc` 和 `js`。
Mooncakes ZIP 仅包含审核过的 11 个文件，涵盖源码、测试、模块和包清单、接口、
许可证与文档。示例程序和 Python 脚本仅随仓库提供。

每个 `examples/<名称>/` 都是独立的 **native** 模块。`moon.mod` 声明模块依赖，
`moon.pkg` 导入所需的包，`moon.work` 用 `["../..", "."]` 将仓库根目录的库与
当前示例放在同一工作区。`examples/` 只存放导览和各个模块，无需先在这里构建。
两个入门示例各自包含完整的回环辅助代码。

HTTPS 和 PCAP 的启动脚本负责准备输入、打包本地库，并复制对应示例，使用解压出的库构建。
也可以参照[候选包验证步骤](../README.zh-CN.md#验证候选-zip)传入 `--archive`。
脚本会先将压缩包内的每个文件与当前源码逐字节核对。
