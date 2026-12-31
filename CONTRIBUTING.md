# 贡献指南 / Contributing

请用虚构节点和保留域名（如 example.invalid）复现问题。不要上传订阅、真实配置、凭据、个人路径或未脱敏的日志与截图。

Use fictional fixtures and reserved domains. Never attach subscriptions, real profiles, credentials, personal paths or unredacted logs and screenshots.

| Area | Files |
| --- | --- |
| SwiftUI | App.swift, Preview.swift |
| Routing and validation | Engine.swift, Route.swift, Safety.swift, OfflineTests.swift |
| Process lifecycle | Supervisor.c, SupervisorTests.py |
| Experimental network filter | Filter/ |

提交变更前运行 `./test-offline.sh --policy-only`。涉及内核或 GeoIP 时，使用已核验的本地资源运行 `./test-offline.sh`。修改保护规则时，请覆盖三种模式、规则冲突和缺失节点场景。在 PR 中列出测试结果与未验证的行为。

Run the policy suite before opening a pull request. Run the full offline suite for engine or GeoIP changes with verified local assets. Include regression cases for all modes, conflicting rules and missing nodes when changing protections. Describe checks performed and remaining gaps.

安全问题请参阅 [SECURITY.md](SECURITY.md)。Contributions are accepted under the [MIT License](LICENSE).
