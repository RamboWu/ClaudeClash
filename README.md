# ClaudeClash

[English](README.en.md) · macOS 14+ · Apple Silicon · [MIT](LICENSE)

用一个原生 macOS 窗口管理 Mihomo 节点、编辑分流规则，并在启动代理前预览域名和 IP 的路由结果。可从 Clash Verge 导入配置，无需浏览器扩展、虚拟机或 Docker。

> [!WARNING]
> **0.2.0 实验版尚无系统级断网保护。** 只有进入本地代理且被识别的 Claude 流量会被拒绝，三种模式下均不放行。绕过代理、代理退出或其他程序自行直连时，客户端无法阻止连接。尚未完成真实网络验证，不能保证 DNS 或 WebRTC 零泄漏。

![使用模拟节点的 ClaudeClash 概览](docs/images/overview.png)

## 先运行离线测试

安装 Xcode 命令行工具，确保有 Swift、Clang 和系统 Python 3。以下命令无需节点、账号或代理内核。

```sh
git clone https://github.com/RamboWu/ClaudeClash.git
cd ClaudeClash
./test-offline.sh --policy-only
```

测试使用虚构节点验证规则优先级、危险配置拒绝和过滤器判断，用本地 sleep 进程模拟正常停止、父进程崩溃及子进程崩溃。此模式跳过内核与 GeoIP 校验。

## 从源码构建

1. 自行取得并核验可信的 macOS arm64 Mihomo 可执行文件和兼容的 Country.mmdb。配置导入还需要系统 Ruby 和 YAML 库。
2. 将两份文件放在下列目录，分别命名为 `mihomo` 与 `Country.mmdb`。已有文件时请先确认来源。构建脚本会记录当前两份文件的 SHA-256，只能检测构建后的变化。更新任一文件都要重新构建。
3. 在仓库根目录运行完整离线测试并构建。脚本拒绝覆盖已有应用，可用 `./build.sh /新路径/ClaudeClash.app` 指定新目标。

```sh
engine="$HOME/Library/Application Support/ClaudeClash/Engine"
mkdir -p "$engine"
open "$engine"  # 在 Finder 中放入上述两个文件后继续
chmod 700 "$engine/mihomo"
./test-offline.sh
./build.sh
```

生成的 `build/ClaudeClash.app` 使用本机临时签名，未经公证。完整测试通过禁止联网的 sandbox-exec 调用内核做配置校验。构建不会启动代理或替换已安装的客户端。

## 使用与防护范围

- **导入**支持 Clash Verge、本地 YAML / JSON 和 HTTPS 订阅。只导入可信配置。配置加密存储在应用支持目录，密钥存入登录钥匙串。订阅请求会联网。
- **分流**支持规则、全局、直连。未提供规则时默认中国 IP 直连，其余走默认策略。已有规则按导入顺序执行，保护规则始终在前。路由预览不代表实际出口。
- **运行**仅监听 `127.0.0.1:17896`，需在目标软件中手动指定代理。不会更改系统代理或启用 TUN。检测到 Clash Verge 正在运行时拒绝启动。启动可能触发网络探测。
- **保护**匹配 claude.ai、claude.com、anthropic.com、claudeusercontent.com 及其子域和部分 Claude 进程。专用线路仅做离线校验。Chrome WebRTC 策略只读检查。守护进程负责回收内核。`Filter/` 是未安装、未激活的系统扩展原型。

## 参与开发

[贡献指南](CONTRIBUTING.md) · [安全报告](SECURITY.md) · [第三方组件](THIRD_PARTY_NOTICES.md)

独立社区项目，与 Anthropic、Clash Verge 和 Mihomo 无官方关联。仓库原创代码采用 [MIT 许可证](LICENSE)。
