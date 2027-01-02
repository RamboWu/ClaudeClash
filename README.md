# ClaudeClash

[Windows → Mac 开发交接 / Phase 1 handoff](docs/HANDOFF.md)

[English](README.en.md) · macOS 14+ · Apple Silicon · [MIT](LICENSE)

用一个原生 macOS 窗口管理 Mihomo 节点、编辑分流规则，并在启动代理前预览域名和 IP 的路由结果。可从 Clash Verge 导入配置，无需浏览器扩展、虚拟机或 Docker。

> [!WARNING]
> **0.4.0 开发版尚未验证真实 Claude 的系统级断网保护。** 只有进入本地代理且被识别的 Claude 流量会被拒绝，三种模式下均不放行。绕过代理、代理退出或其他程序自行直连时，客户端无法阻止连接。已用替身进行外网测试，LuLu 规则仅覆盖指定替身，不能保证 DNS 或 WebRTC 零泄漏。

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
- **运行**仅监听 `127.0.0.1:17896`，默认需在目标软件中手动指定代理。可选的系统代理和 IPv4 TUN 仍在调试，HTTPS 转发未通过验收。检测到 Clash Verge 正在运行时拒绝启动。启动可能触发网络探测。
- **保护**匹配 claude.ai、claude.com、anthropic.com、claudeusercontent.com 及其子域和部分 Claude 进程。专用线路仅做离线校验。Chrome WebRTC 策略只读检查。守护进程负责回收内核。`Filter/` 是未安装、未激活的系统扩展原型。

## 参与开发

[贡献指南](CONTRIBUTING.md) · [安全报告](SECURITY.md) · [第三方组件](THIRD_PARTY_NOTICES.md)

独立社区项目，与 Anthropic、Clash Verge 和 Mihomo 无官方关联。仓库原创代码采用 [MIT 许可证](LICENSE)。

### 系统扩展离线检查

运行 `./Filter/check-bundle.sh /路径/ClaudeClash.app` 可只读检查嵌入位置、签名、团队、描述文件和授权。当前普通构建预期返回 BLOCKED。检查通过也不能证明系统已批准扩展、过滤器正在运行或连接已被拦截。若共享浏览器仅提供 IP 且无法识别目标进程，过滤器原型会允许连接，避免误断其他应用。

### 专用通道实验

[隔离实验说明](Isolation/README.md)记录了沙盒、匿名管道与 SOCKS5 握手的测试范围。可对本机 Clash Verge 配置执行只读检查。仅输出统计，节点域名使用文档示例 IP 校验配置格式，不查询真实地址。

```sh
build/ClaudeClash.app/Contents/MacOS/ClaudeClash --preflight
```

专用通道未接入日常运行路径。独立启动、浏览器后台请求和真实出口仍需验证。手动回环实验会启动测试内核并打开本地端口，不属于离线检查。

### 切换和系统防护

运行中点击路由模式会停止当前内核，等待守护进程确认子进程已回收并核对运行锁。成功后保存模式，需手动再启动。停止异常时取消切换。切换会断开使用本地代理的其他连接。防护页定期检查已知进程路径，只做提示。

- Chrome 用户可从防护页打开独立描述文件，再到系统设置中安装。它会始终阻止目标网址导航，包括代理正常时。安装前检查已有 URLBlocklist 和 URLAllowlist。移除同名描述文件即可撤销。
- 可选 DNS 服务使用本机 127.0.0.1 的 45873 端口，按四个域名及子域写入系统解析配置。所有使用系统解析器的程序均受此规则约束。自带 DNS、缓存、IP 连接和已有会话仍可能绕过。服务异常时不能保证持续拦截。
- 运行 `./DNS/install.sh --check` 只编译和自测。`./DNS/install.sh --install` 请求管理员授权安装常驻服务。`sudo ./DNS/remove.sh` 移除匹配的规则和服务。不需要修改全局 IPv6 或系统代理。

### 独立启动验证

[系统过滤器说明](Filter/README.md)包含独立进程身份测试、回环对照实验和可选签名构建步骤。普通构建不会安装系统扩展。进程识别测试通过不能证明系统已拦截连接。独立启动的替身程序在未激活过滤器时仍能访问回环端口。

### 0.3.1 本机防护工具

防护页的「本机自检」与 `--controlled-loopback` 使用打包的守护程序、沙盒探针和真实 Mihomo，仅允许连接临时回环上游。核对父子进程、启动时间和已接收套接字后才发出认证信息。此功能验证内置探针，不会自动接管外部应用。IPv6 提示只统计启用的接口上是否存在 2000::/3 地址，不查询出口或更改系统协议。

「锁定启动」只在确认后对用户选中的原生可执行文件移除执行位。原权限保存在该文件的扩展属性中。代理启动后也不会自动解锁。请在升级、移动、复制、清理扩展属性或卸载前使用「恢复权限」。只支持当前用户有权修改的单链接文件。启动锁无法隔离正在运行的进程、解释器脚本、新副本和替换文件。使用 `./Isolation/check-launch.sh --launch-services` 可在临时替身上检查终端和 macOS 应用启动行为。

### 0.3.3 独立启动

客户端使用本机加密配置。首次需要在加密 DNS 可用时通过 `--prepare-bootstrap` 保存 TLS 节点启动地址，地址变化后需要重新配置。防护页的「测试解析」经临时代理重新查询节点，失败时停止。普通代理使用已配置的启动地址，专用测试通道仅允许指定测试目标。Chrome 目标导航仍保持阻止。详见[真机测试与恢复说明](Isolation/Field/README.md)。
