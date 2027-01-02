# 第一阶段交接 · Windows 控制，Mac 真机测试

使用分支 `phase1/offline-hardening`。这里是 0.4.0 开发代码，Mac 安装的是 0.3.3。**目前不要替换日用客户端。** 第一优先级是定位系统代理和 TUN 同开时的 HTTPS 失败。保留 Clash Verge、LuLu 和 cc-switch，不安装 Claude、浏览器扩展、Docker 或虚拟机。测试只用替身。不要同时运行两个代理内核。

## 已验证到哪里

- 独立测试构建能从本机加密配置启动。首次需要通过可用的网络配置 TLS 启动地址。地址变化后要重新配置。专用通道会通过该节点重新做加密解析。替身在直连切换、停止和专用内核崩溃时通过断网测试。
- LuLu 被动模式只拦截指定替身。应匹配整个 CCStandaloneProbe.app 路径，单独匹配包内可执行文件曾失效。Chrome 目标导航仍锁定。此前测试 DNS 在回环计数 16，物理网卡测试 DNS 和 STUN 均为 0，但缺失内核丢包统计。不能扩展为全局无泄漏结论。
- 两个开关默认关闭。最近的联合测试中，HTTP、HTTPS、SOCKS 均切到 127.0.0.1:17896，IPv4 路由切换到新 utun。强制退出后原服务的代理开关与物理路由恢复，随后 Verge 自动重启，7897 收到 HTTPS 200。utun 编号会变化。
- **失败可重现**。普通域名、明确指定 Cloudflare IP 且保留 SNI、显式代理及百度请求都出现 curl 35，TCP 有连接时间，TLS 时间为零。调整 TUN DNS 后原超时现象变为握手失败。根因未定，不能仅凭端口、路由或 200 判定分流正确。

## 下一次开发顺序

1. 先处理 [现场驱动](../Isolation/Field/network.py)。当前只测两个开关同时开启。把 [Field.swift](../Isolation/Field/Field.swift) 和驱动改成同一轮内分别测仅系统代理、仅 TUN、二者同时开启。每次都先核对原设置，再记录实际出口和退出后的恢复。优先实现有时限、仅限本轮的网络助手，减少管理员弹窗。钥匙串授权独立，不能承诺一次解决。不要给整个客户端 root、写免密 sudo 或保存密码。
2. 补诊断。保留脱敏的 curl 错误类别、TLS 阶段、服务端握手状态和 Mihomo 规则命中。现在丢弃了 stderr。不要记录订阅、节点、认证头、完整出口 IP 或其他软件流量。验证当前测试 IP 仍可用。检查物理接口绑定、节点出站是否回到 utun、DNS 是否递归、真实目的 IP 与 fake-IP 是否混用。保持证书验证和目标拒绝策略。
3. 重点查看 [租约与授权](../Network/Lease.swift)、[特权助手](../Network/Guard.swift)、[描述符传递](../Network/Socket.c)、[内核启动](../Engine.swift)、[守护与 fd 70](../Supervisor.c)、[启动地址](../Isolation/Bootstrap.swift)。助手收到客户端断开后恢复设置，但助手自身被强杀或断电的恢复仍需加固。补齐不覆盖外部改动的恢复测试和恢复失败告警。
4. 验收要求包括国内目标命中 DIRECT 且与物理出口一致，国外目标与指定节点出口一致，三种模式均有正常退出、强制退出、内核崩溃记录。SSH 返回 Windows 的路径不能进入测试隧道。单独验证 DNS、WebRTC、IPv6 与其他应用对照。任何一项不明，保留 Verge 备用且不发布。

## 同局域网接入

- Windows 跑 Codex，Mac 在本地登录并保持桌面会话。Windows 网络不经测试 Mac 转发。不要把 SSH 端口映射到公网。
- Mac 所有者在「系统设置 → 通用 → 共享 → 远程登录」中仅允许测试用户。无需打开完全磁盘访问。按 [Apple 说明](https://support.apple.com/zh-cn/guide/mac-help/mchlp1066/mac) 操作。首次连接前在 Mac 本地执行下列命令，私下传递用户名、地址和指纹。

```sh
id -un
scutil --get LocalHostName
ipconfig getifaddr en1   # 本机当前物理网卡；换网后重新核对
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

- Windows 用 OpenSSH 客户端，在 PowerShell 输入以下命令。第一次核对主机指纹，不一致就停止。首次密码登录由用户本人完成。可依照 [Microsoft 密钥指南](https://learn.microsoft.com/zh-cn/windows-server/administration/openssh/openssh_keymanagement) 使用独立密钥，只传公钥，私钥留 Windows。不要向聊天发送凭据。

```powershell
$MacIP = Read-Host "Mac LAN IPv4"
$MacUser = Read-Host "Mac user"
$TargetMac = "$MacUser@$MacIP"
Test-NetConnection $MacIP -Port 22
ssh -o ForwardAgent=no $TargetMac
```

- 推荐在 Mac 的 `~/Developer/ClaudeClash` 操作，Windows 只负责发命令。不要在两台机同时改同一分支。如果 Mac 上没有工作副本，先克隆。仓库若需身份验证，请使用已授权的 Git 连接。SSH 不通时，检查远程登录、局域网客户端隔离和防火墙，勿关闭整机防火墙。

```sh
# 以下在 Mac 上执行
test -d ~/Developer/ClaudeClash/.git || git clone -b phase1/offline-hardening https://github.com/RamboWu/ClaudeClash.git ~/Developer/ClaudeClash
cd ~/Developer/ClaudeClash
git status -sb
git fetch origin
git log -1 --oneline
# 工作区干净且分支正确才执行
git pull --ff-only
./Network/check-build.sh
./test-offline.sh --policy-only
# 有本机运行资源时再执行
./test-offline.sh
```

## 真机操作与回滚

下列步骤会短暂退出 Verge，其他软件可能改走直连。必须先确认用户愿意切换且人在 Mac 旁。SSH 会话中用 `route -n get "${SSH_CONNECTION%% *}"` 确认 Windows 位于同一物理网段，切换时也要检查。保持独立恢复任务。先核对 GUI 用户和 SSH 用户相同，`launchctl print gui/$(id -u)` 可用。若 SSH 无法访问图形会话或钥匙串，在 Mac 桌面终端启动任务，Windows 仅查看脱敏日志。

```bash
# Mac 仓库根目录，使用 bash。先从可信构建记录中取得替身摘要
set -eu
umask 077
probe="$HOME/Applications/CCStandaloneProbe.app"
codesign --verify --deep --strict "$probe"
: "${CC_PROBE_SHA256:?set the trusted fixture digest first}"
test "$(shasum -a 256 < "$probe/Contents/MacOS/CCStandaloneProbe" | cut -d' ' -f1)" = "$CC_PROBE_SHA256"
export CC_PROBE_SHA256
base="$HOME/Library/Application Support/ClaudeClash"
job=$(mktemp -d "$base/Field.XXXXXXXX")
echo "$job"
bash Isolation/Field/stage.sh "$job"
cd "$job"
touch network-test
/usr/bin/python3 run.py setup
# 等待 drill-restored，演练只杀模拟进程，原 Verge 保持运行
for i in {1..30}; do test -f drill-restored && break; sleep 1; done
test -f drill-restored && test "$(cat drill-result)" = -9 || exit 1
cat drill.log
# 再确认本机可操作，以下会触发授权并开始真实切换
/usr/bin/python3 run.py start
```

记录 job 路径。若 SSH 中断，不要立即重复启动。任务由 Mac 的 launchd 执行，联合测试主超时 330 秒，备用超时 350 秒。重新连接后进入该目录，分别检查 `real.log`、`real-result`、`real-restored`、`backup.log`。结果为 0 且恢复完成才算流程通过。此流程不会运行抓包，抓包另见 [现场说明](../Isolation/Field/README.md)。

```sh
scutil --proxy
route -n get 1.1.1.1
curl -q -fsS --max-time 8 --noproxy '' -x http://127.0.0.1:7897 https://www.cloudflare.com/cdn-cgi/trace -o /dev/null -w '%{http_code}\n'
# 确认测试客户端及 17896 已停止、原网络已恢复，再卸载本轮任务
for mode in real backup drill; do launchctl bootout "gui/$(id -u)" "$PWD/$mode.plist"; done
```

若自动恢复失败，在 Mac 本地先停止本轮测试客户端，检查系统代理是否仍指向失效的 17896。只撤销本次接管留下的设置，保留其他服务和用户改动。确认测试隧道释放后用 `open -g "/Applications/Clash Verge.app"` 恢复，核对原代理、路由与 HTTPS。不得提前卸载仍在工作的恢复任务。不要提交现场目录、日志、密钥或订阅。
