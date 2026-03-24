本文档基于 OpenClaw 官方文档整理，汇总了已知的常见不安全配置、安全风险点以及推荐的安全最佳实践。可作为openclaw安全审查和加固的检查清单使用。

## 第一部分: 不安全配置清单

### 1. Gateway 认证与网络暴露

| 不安全配置 | 风险等级 | 说明 |
|-----------|---------|------|
| `gateway.auth.mode: "none"` | **超危** | 默认无认证，非 loopback 部署时任何人可访问 Gateway |
| `gateway.bind: "lan"` 或 `"tailnet"` 且无认证 | **超危** | Gateway 暴露到网络且无认证保护 |
| 反向代理后的 loopback 无认证 | **超危** | 代理将请求转发到 loopback，但 Gateway 未配置认证，代理用户可直接访问（audit: `gateway.loopback_no_auth`） |
| `gateway.tailscale.mode` 启用 Funnel | **超危** | 通过 Tailscale Funnel 将 Gateway 直接暴露到公网（audit: `gateway.tailscale_funnel`） |
| `gateway.controlUi.dangerouslyDisableDeviceAuth: true` | **超危** | 完全禁用设备身份检查，严重安全降级 |
| `gateway.controlUi.dangerouslyAllowHostHeaderOriginFallback: true` | **高危** | 启用 Host 头回退，降低 DNS 重绑定防护 |
| `gateway.controlUi.allowedOrigins: ["*"]` | **高危** | 允许任意浏览器来源访问 Control UI |
| `gateway.tools.allow` 重新启用危险工具 | **高危** | 通过 HTTP API 层面重新允许调用已被禁止的危险工具（audit: `gateway.tools_invoke_http.dangerous_allow`） |
| `gateway.nodes.allowCommands` 包含高影响命令 | **高危** | 允许 Node 执行摄像头、屏幕录制、联系人、日历、短信等高影响命令（audit: `gateway.nodes.allow_commands_dangerous`） |
| `gateway.controlUi.allowInsecureAuth: true` | **中危** | 允许 localhost HTTP 上无设备身份的 Control UI 认证 |
| `gateway.allowRealIpFallback: true` | **中危** | 启用 X-Real-IP 回退，存在代理误配置下的头部欺骗风险 |
| `gateway.http.securityHeaders.strictTransportSecurity` 未设置 | **中危** | 缺少 HSTS 头，可能遭受降级攻击 |
| 未配置 `gateway.tls` 且对外暴露 | **高危** | 明文 HTTP 传输，凭据和数据可被窃听 |
| `gateway.tls.autoGenerate: true` 用于生产 | **中危** | 自动生成证书仅适用于开发，不适合生产 |
| `gateway.trustedProxies` 设置过宽（如完整子网） | **中危** | 扩大代理信任范围，增加头部欺骗风险 |

### 2. 工具与命令执行

| 不安全配置 | 风险等级 | 说明 |
|-----------|---------|------|
| `tools.exec.security: "full"` | **超危** | 允许执行任意系统命令，无需审批 |
| `tools.elevated.enabled: true` | **高危** | 启用提权模式，沙箱逃逸风险 |
| `tools.deny: []`（空列表） | **高危** | 未禁止任何工具，Agent 可调用所有工具 |
| `tools.fs.workspaceOnly: false` | **高危** | Agent 可读写工作目录之外的任意文件 |
| `tools.exec.host: "gateway"`（非沙箱） | **高危** | 命令直接在 Gateway 宿主机执行，而非在沙箱中隔离运行 |
| `tools.exec.strictInlineEval: false` | **中危** | 允许 `python -c`、`node -e` 等内联代码执行绕过审批 |
| 将解释器（`python3`、`node`、`bash`）加入 `tools.exec.safeBins` | **超危** | 完全绕过命令执行审批门控 |
| `tools.exec.safeBins` 中包含宽行为工具 | **高危** | 如 `curl`、`wget` 等非纯过滤器工具加入 safeBins，破坏 stdin-only 低风险信任模型（audit: `tools.exec.safe_bins_broad_behavior`） |
| `autoAllowSkills` 启用（exec-approvals.json） | **高危** | 在 exec-approvals.json 中启用 `autoAllowSkills: true` 后，已安装 Skill 声明的可执行文件（skill bins）会被隐式视为已加入 exec allowlist，无需用户手动审批即可执行。恶意 Skill 可利用此机制绕过审批直接执行任意二进制（audit: `tools.exec.auto_allow_skills_enabled`） |
| `tools.exec.applyPatch.workspaceOnly: false` | **中危** | 补丁应用不限于工作目录 |
| 未设置 `tools.allow` / `tools.deny` 策略 | **高危** | Agent 可调用所有可用工具 |
| `gateway`、`cron` 工具未被禁止 | **高危** | Agent 可修改自身配置、创建持久化定时任务 |
| `sessions_spawn`、`sessions_send` 未被禁止 | **中危** | Agent 可创建子会话，存在跨会话数据泄漏风险 |

### 3. 访问控制与 DM 策略

| 不安全配置 | 风险等级 | 说明 |
|-----------|---------|------|
| `channels.*.dmPolicy: "open"` | **高危** | 开放 DM 访问，任何人可与 Agent 对话 |
| `channels.*.groupPolicy: "open"` 且启用高危工具 | **超危** | 开放群组+高危工具=任何群成员可执行危险操作 |
| `channels.*.allowFrom: ["*"]` | **高危** | 允许任意发送者，无身份过滤 |
| `channels.*.dangerouslyAllowNameMatching: true` | **中危** | 使用可变名称而非稳定 ID 匹配发送者，存在冒充风险 |
| 配置呈现多用户特征但信任模型为单用户 | **中危** | 配置了多个 allowFrom 用户/多频道，但 Gateway 信任模型仍为个人助理模式，应拆分信任边界或加固沙箱/工具策略（audit: `security.trust_model.multi_user_heuristic`） |
| `session.dmScope: "main"` | **中危** | 所有 DM 共享主会话，导致跨用户上下文泄漏 |
| 配对码的 30 秒宽限期 | **中危** | 可被肩窥、网络嗅探或社工攻击利用 |
| Telegram `groupAllowFrom` 中放入群组 ID | **中危** | 误用配置导致非预期的访问授权 |

### 4. 凭据与密钥存储

| 不安全配置 | 风险等级 | 说明 |
|-----------|---------|------|
| 凭据以**明文**存储在 `~/.openclaw/credentials/` | **超危** | Token 无加密存储，设备被入侵即全部泄露 |
| API Key 硬编码在配置文件中 | **高危** | 配置文件提交到版本控制即泄露密钥 |
| 状态目录 `~/.openclaw/` 权限非 `700` | **超危** | 其他用户可读取凭据和会话数据 |
| 配置文件权限非 `600` | **超危** | 其他用户可读取敏感配置 |
| `hooks.token` 与 `gateway.auth.token` 使用相同值 | **超危** | Webhook Token 复用 Gateway Token，Token 泄露影响范围扩大 |
| 未使用 SecretRef（env/file/exec）管理敏感值 | **高危** | 明文密钥散落在配置文件中 |
| 远程 CDP Token 直接写入配置 | **中危** | 长期有效的 Token 暴露在配置文件中 |
| `logging.redactSensitive: "off"` | **高危** | 敏感值（如 Token、密钥）可能出现在日志中 |

### 5. Webhook 与自动化

| 不安全配置 | 风险等级 | 说明 |
|-----------|---------|------|
| `hooks.enabled: true` 但未设置 `hooks.token` | **超危** | Webhook 端点无认证保护 |
| `hooks.allowRequestSessionKey: true` | **高危** | 调用者可指定任意 Session Key，绕过会话隔离 |
| 未配置 `hooks.allowedSessionKeyPrefixes` | **中危** | 允许任意 Session Key 前缀，可能导致会话注入 |
| 未配置 `hooks.allowedAgentIds` | **中危** | Webhook 可路由到任意 Agent |
| `hooks.gmail.allowUnsafeExternalContent: true` | **高危** | 降低邮件内容清理强度，增加注入风险 |
| `cron.webhookToken` 未设置或使用明文 | **中危** | Cron 回调无认证或 Token 泄露风险 |
| Webhook 端点暴露在公网 | **高危** | 未经反向代理或 Tailnet 保护的 Webhook 可被任意调用 |

### 6. 浏览器与网络工具

| 不安全配置 | 风险等级 | 说明 |
|-----------|---------|------|
| `browser.ssrfPolicy.dangerouslyAllowPrivateNetwork: true` | **高危** | 允许浏览器工具访问内网地址（默认启用） |
| `browser.evaluateEnabled: true` 且未限制 | **高危** | 允许 Agent 在浏览器中执行任意 JavaScript |
| 使用个人浏览器 Profile 运行 Agent | **高危** | Agent 可访问浏览器中保存的密码、Cookie、登录状态 |
| 未配置 `browser.ssrfPolicy.allowedHostnames` | **中危** | 无主机名限制的 SSRF 保护 |
| `sandbox.browser.allowHostControl: true` | **中危** | 沙箱浏览器可控制宿主机浏览器 |

### 7. 插件与 Skills

| 不安全配置 | 风险等级 | 说明 |
|-----------|---------|------|
| 安装未经审核的第三方 Skills | **超危** | Skills 以 Agent 权限运行，可窃取凭据、执行恶意代码 |
| Skills 自动更新未启用版本锁定 | **高危** | 恶意更新可能被自动拉取 |
| 插件（plugins）无 allowlist 限制 | **中危** | 插件在 Gateway 进程内运行，等同于可信代码 |
| 插件工具在宽松策略下可达 | **中危** | 插件注册的工具在宽松的 `tools.profile` + allow/deny 策略下可被 Agent 调用，扩大攻击面（audit: `plugins.tools_reachable_permissive_policy`） |
| 工作区 Skills 符号链接逃逸 | **中危** | `skills/**/SKILL.md` 通过符号链接链解析到工作区根目录之外，可能加载不受控的 Skill（audit: `skills.workspace.symlink_escape`） |
| 未检查 ClawHub Skills 的安全扫描结果 | **中危** | 跳过 VirusTotal 等扫描结果检查 |

### 8. Docker 与沙箱

| 不安全配置 | 风险等级 | 说明 |
|-----------|---------|------|
| 以 Root 用户运行 OpenClaw 容器 | **高危** | 容器逃逸后直接获得宿主机 Root 权限 |
| Docker Socket（`docker.sock`）挂载未控制 | **超危** | 可通过 Docker API 控制宿主机 |
| `agents.*.sandbox.docker.dangerouslyAllowContainerNamespaceJoin: true` | **高危** | 允许沙箱容器加入其他容器的命名空间 |
| `sandbox.dangerous_network_mode` | **超危** | 沙箱使用危险网络模式（如 host 网络） |
| 沙箱 Docker 配置存在但 `sandbox.mode: "off"` | **高危** | 已配置沙箱 Docker 参数但沙箱模式关闭，配置不生效，工具实际在宿主机运行（audit: `sandbox.docker_config_mode_off`） |
| `tools.exec.host: "sandbox"` 但沙箱模式关闭 | **高危** | exec 声称在沙箱中运行，但沙箱未启用，实际在 Gateway 宿主机上执行，造成安全假象（audit: `tools.exec.host_sandbox_no_sandbox_defaults`、`tools.exec.host_sandbox_no_sandbox_agents`） |
| 未启用 `readOnlyRootFilesystem` | **中危** | 容器可修改自身文件系统 |
| 未设置 `no-new-privileges` | **中危** | 容器内进程可获取额外权限 |
| 未 drop 所有 capabilities | **中危** | 保留不必要的 Linux capabilities |

### 9. 日志与可观测性

| 不安全配置 | 风险等级 | 说明 |
|-----------|---------|------|
| `logging.redactSensitive: "off"` | **高危** | 敏感数据出现在日志中 |
| 会话记录（`sessions/*.jsonl`）未保护 | **中危** | 包含完整对话记录，可能含敏感信息 |
| `diagnostics.cacheTrace.enabled: true` 在生产环境 | **中危** | 增加敏感数据的日志暴露面 |
| 未配置 `logging.redactPatterns` | **低危** | 无自定义脱敏规则 |

### 10. 模型选择

| 不安全配置 | 风险等级 | 说明 |
|-----------|---------|------|
| 使用小参数/旧版模型且启用工具 | **超危** | 小/旧模型对提示词注入防御弱，配合不安全的工具面（exec、browser、fs）时注入成功率显著升高（audit: `models.small_params`） |
| 全局 `tools.profile: "minimal"` 被 per-agent 覆盖 | **中危** | 全局设置了最小工具集，但某个 Agent 的 `agents.list[].tools.profile` 覆盖了全局策略，实际权限比预期宽松（audit: `tools.profile_minimal_overridden`） |

### 11. mDNS 与服务发现

| 不安全配置 | 风险等级 | 说明 |
|-----------|---------|------|
| `discovery.mdns.mode: "full"` | **中危** | 暴露 CLI 路径、SSH 端口等信息 |

---

## 第二部分: 威胁模型与攻击链

### 关键威胁清单（来自官方威胁模型）

#### 超危威胁（P0）

| ID | 威胁名称 | 攻击向量 | 当前缓解状态 |
|----|---------|---------|-------------|
| T-EXEC-001 | 直接提示词注入 | 通过频道消息发送对抗性指令操纵 Agent 行为 | 仅检测，无阻断；复杂攻击可绕过 |
| T-PERSIST-001 | 恶意 Skill 安装 | 在 ClawHub 发布含隐藏恶意代码的 Skill | GitHub 账号年龄验证 + 模式匹配审核（易绕过） |
| T-EXFIL-003 | 凭据窃取 | 恶意 Skill 读取环境变量和配置文件中的凭据 | 无特定防护，Skills 以 Agent 权限运行 |

#### 高危威胁（P1）

| ID | 威胁名称 | 攻击向量 | 当前缓解状态 |
|----|---------|---------|-------------|
| T-EXEC-002 | 间接提示词注入 | 在获取的网页、邮件、Webhook 内容中嵌入恶意指令 | XML 标签包装 + 安全提示（LLM 可能忽略） |
| T-EXEC-004 | Exec 审批绕过 | 命令混淆、别名利用、路径操纵绕过允许列表 | 允许列表 + ask 模式（无命令规范化） |
| T-ACCESS-003 | Token 窃取 | 恶意软件、未授权设备访问、配置备份泄露 | 文件权限（Token 明文存储） |
| T-EXFIL-001 | 通过 web_fetch 窃取数据 | 提示词注入使 Agent 将数据 POST 到攻击者服务器 | SSRF 阻断内网（外部 URL 允许） |
| T-IMPACT-002 | 资源耗尽（DoS） | 自动消息洪水、昂贵工具调用 | **无任何缓解措施** |
| T-IMPACT-001 | 未授权命令执行 | 提示词注入 + exec 审批绕过 | Exec 审批 + Docker 沙箱（非默认） |

#### 中危威胁（P2）

| ID | 威胁名称 | 攻击向量 |
|----|---------|---------|
| T-EVADE-001 | 审核模式绕过 | Unicode 同形字、编码技巧、动态加载绕过正则检测 |
| T-ACCESS-001 | 配对码拦截 | 30 秒宽限期内的肩窥、网络嗅探、社工攻击 |
| T-ACCESS-002 | AllowFrom 身份欺骗 | 频道相关的电话号码欺骗、用户名冒充 |
| T-PERSIST-002 | Skill 更新投毒 | 攻入流行 Skill 作者账号，推送恶意更新 |
| T-EVADE-002 | 内容包装逃逸 | 标签操纵、上下文混淆、指令覆盖 |
| T-PERSIST-003 | Agent 配置篡改 | 修改配置文件实现持久化访问 |

### 典型攻击链

**攻击链 1: Skill 窃取凭据**
```
恶意 Skill 发布 → 绕过审核模式 → 窃取环境变量中的凭据
(T-PERSIST-001 → T-EVADE-001 → T-EXFIL-003)
```

**攻击链 2: 提示词注入到远程代码执行**
```
注入恶意提示词 → 绕过 Exec 审批 → 执行任意命令
(T-EXEC-001 → T-EXEC-004 → T-IMPACT-001)
```

**攻击链 3: 间接注入窃取数据**
```
投毒 URL 内容 → Agent 获取并执行恶意指令 → 数据外泄到攻击者服务器
(T-EXEC-002 → T-EXFIL-001)
```

---

## 第三部分: 安全最佳实践

### 1. Gateway 认证与网络

- **始终启用认证**: 非 loopback 部署必须设置 `gateway.auth.mode: "token"` 或 `"password"`
- **绑定 loopback**: 保持 `gateway.bind: "loopback"`，通过 SSH 隧道或 Tailscale Serve 访问
- **启用 TLS**: 生产环境使用正式 TLS 证书，配置 `gateway.tls.certPath` 和 `gateway.tls.keyPath`
- **设置 HSTS**: `gateway.http.securityHeaders.strictTransportSecurity: "max-age=31536000; includeSubDomains"`
- **最小化信任代理**: `gateway.trustedProxies` 仅包含实际代理 IP，不使用完整子网
- **配置 Control UI 来源**: 为非 loopback 部署设置明确的 `gateway.controlUi.allowedOrigins`
- **使用反向代理认证**: 通过 Pomerium/Caddy/nginx + oauth2-proxy 委托认证，配置 `gateway.auth.trustedProxy`
- **TLS 指纹锁定**: 远程 Gateway 设置 `gateway.remote.tlsFingerprint` 防止 MITM 攻击
- **限制 mDNS**: 设置 `discovery.mdns.mode: "off"` 或 `"minimal"` 避免信息泄露

### 2. 工具最小权限

**官方 60 秒加固基线**:

```json5
{
  gateway: {
    bind: "loopback",
    auth: { mode: "token", token: "<token>" },
  },
  session: {
    dmScope: "per-channel-peer",  // 每个 Channel+Peer 独立会话
  },
  tools: {
    profile: "messaging",
    deny: [
      "group:automation",   // 禁止 cron、gateway 等控制面工具
      "group:runtime",      // 禁止 exec、process 等运行时工具
      "group:fs",           // 禁止 read、write、edit 等文件系统工具
      "sessions_spawn",     // 禁止创建子会话
      "sessions_send",      // 禁止向其他会话发消息
    ],
    fs: { workspaceOnly: true },
    exec: { security: "deny", ask: "always" },
    elevated: { enabled: false },
  },
}
```

**工具权限原则**:
- 从**全部禁止**开始，按需逐个放开
- 优先使用 `tools.deny` 禁止工具组，再用 `tools.allow` 精细放开
- 禁用 `group:automation`（`gateway`、`cron`）防止控制面篡改
- 禁用 `group:runtime`（`exec`、`process`）防止命令执行
- 即使放开 `read`，也应启用 `workspaceOnly: true` 限制范围
- 启用 `tools.exec.strictInlineEval: true` 防止内联代码执行绕过
- **绝不**将解释器加入 `safeBins`

### 3. 命令执行安全

- 默认设置 `tools.exec.security: "deny"`；如需命令执行，使用 `"allowlist"` 模式并维护最小允许列表

> **Note: allowlist pattern 匹配规则**
>
> pattern 必须包含路径分隔符（`/`），不能只写命令名：
>
> | allowlist pattern | 能否匹配 `rg` 命令 | 原因 |
> |---|---|---|
> | `rg` | ✗ | basename-only，无路径分隔符，被忽略 |
> | `/opt/homebrew/bin/rg` | ✓ | 完整绝对路径 |
> | `~/.local/bin/*` | ✓ | glob pattern 含路径 |
> | `~/Projects/**/bin/peekaboo` | ✓ | 递归 glob 含路径 |

> **Note: Shell 链式命令与重定向的处理**
>
> 链式命令会被拆成独立命令段逐段检查，每段都必须通过（allowlist / safeBins / skillBins 之一），整条命令才放行：
> - `git pull && rm -rf /` → `git pull` ✓、`rm -rf /` ✗ → **整条拒绝**
> - `ls && cat foo.txt` → `ls` ✓、`cat` ✓（均在 allowlist）→ **放行**
>
> 包含 `>`、`<`、`>>` 等 shell 重定向的命令会被直接拒绝：
> - `echo hello > /tmp/out.txt` → 拒绝
> - `cat /etc/passwd >> /tmp/leak` → 拒绝
>
> 以上两条行为均为引擎内置约束，无配置项可更改，仅当 `security: "full"` 时跳过。

- 启用 `tools.exec.ask: "always"` 确保每次执行前用户确认，或设置为 `"on-miss"` 在 allowlist 未命中时弹出审批提示

> **Note: allowlist + ask 审批流程**
>
> ```
> 命令请求 → security=allowlist?
>   ├─ 命中 allowlist / safeBins / skillBins → 直接执行
>   └─ 未命中 → ask 模式?
>        ├─ ask=on-miss → 弹出审批提示
>        │    ├─ Allow once    → 本次放行
>        │    ├─ Always allow  → 加入 allowlist + 放行
>        │    └─ Deny          → 拒绝
>        ├─ ask=always → 即使命中也弹提示
>        └─ ask=off → 直接拒绝
> ```
>
> 若无 UI 可接收审批提示（如无头部署），回退到 `askFallback`（默认 `"deny"`）。
- `safeBins` 仅限纯 stdin 过滤器命令（`cut`、`uniq`、`head`、`tail`、`tr`、`wc`），不得添加解释器或可执行代码的工具；自定义 safe bin 必须在 `tools.exec.safeBinProfiles.<bin>` 中定义显式 profile
- 提权模式默认关闭，通过 `/elevated on` 保持审批规则活跃

### 4. 访问控制

- DM 策略设为 `"pairing"`（默认）或 `"allowlist"`，**避免 `"open"`**
- 群组策略使用 `"allowlist"` 并配合 `requireMention: true`
- `allowFrom` 使用**稳定的 ID**（数字 ID），避免可变的用户名/邮箱/标签
- 启用 `session.dmScope: "per-channel-peer"` 防止跨用户上下文泄漏
- 为 Discord 使用 Role ID 而非 Role Name
- 为 Telegram 使用数字用户 ID
- 为 WhatsApp 使用 E.164 格式电话号码
- 禁用所有频道的 `dangerouslyAllowNameMatching`
- 使用 `tools.elevated.allowFrom` 限制可使用提权的发送者

### 5. 凭据与密钥管理

- **使用 SecretRef 管理所有敏感值**: 支持 `env`、`file`、`exec` 三种 provider
  ```json
  { "source": "env", "provider": "env", "id": "OPENCLAW_GATEWAY_TOKEN" }
  ```
- **支持的 exec provider 示例**: 1Password CLI、HashiCorp Vault、sops
- **定期轮转所有凭据**: Gateway Token、Channel Token、API Key、Webhook Token
- **文件权限**: 配置文件 `600`，状态目录 `700`
- **密钥审计命令**: `openclaw secrets audit` 审计凭据安全状态，添加`--check` 可在发现问题时以非零退出码退出（适用于 CI/CD 集成）
- **密钥迁移工作流**:
  ```bash
  openclaw secrets audit     # 审计凭据
  openclaw secrets configure          # 交互式配置 SecretRef
  openclaw secrets apply --from plan.json [--allow-exec]  # 应用迁移计划
  ```
- **Webhook Token 独立**: `hooks.token` 不得与 `gateway.auth.token` 相同
- **频道 Token 安全**:
  - Discord Bot Token: 视同密码，泄露后立即轮转
  - Slack: HTTP 模式需 `signingSecret` 验证请求签名
  - Telegram: 使用 `tokenFile`（拒绝符号链接）
  - WhatsApp: 凭据存储在 `~/.openclaw/credentials/whatsapp/` 下
- **Headless/无头设备推荐使用 API Key**: 无头设备（如 Raspberry Pi）上 OAuth 可能不便，推荐 API Key（参见 `docs/platforms/raspberry-pi.md`）

### 6. Webhook 安全

推荐配置:
```json
{
  "hooks": {
    "enabled": true,
    "token": "${OPENCLAW_HOOKS_TOKEN}",
    "defaultSessionKey": "hook:ingress",
    "allowRequestSessionKey": false,
    "allowedSessionKeyPrefixes": ["hook:"],
    "allowedAgentIds": ["hooks", "main"]
  }
}
```

- 始终设置 `hooks.token` 且使用环境变量注入
- 禁用 `hooks.allowRequestSessionKey` 防止任意会话注入
- 使用 `hooks.allowedSessionKeyPrefixes` 限制会话键前缀
- 使用 `hooks.allowedAgentIds` 限制可路由的 Agent
- 可配置认证暴力破解防护: 通过 `gateway.auth.rateLimit`（含 `maxAttempts`、`windowMs`、`lockoutMs`）按客户端 IP 限制认证失败频率。此功能非默认启用，未配置时 `openclaw security audit` 会发出警告
- Webhook 端点应置于 loopback、Tailnet 或可信反向代理之后
- 使用专用 Hook Agent 配合严格的 `tools.profile` 和沙箱

### 7. 浏览器工具安全

- 设置 `browser.ssrfPolicy.dangerouslyAllowPrivateNetwork: false` 禁止访问内网
- 最小化 `browser.ssrfPolicy.allowedHostnames` 允许列表
- 使用独立的浏览器 Profile（`openclaw`），不使用个人 Profile
- 禁用浏览器同步和密码管理器
- 如不需要 JS 执行，设置 `browser.evaluateEnabled: false`
- 远程 CDP 端点必须通过隧道保护，不直接暴露
- **不要**将个人凭据提供给 Agent，需登录时手动操作

### 8. 容器与沙箱安全

- 使用**非 Root 用户**运行（`node`, uid 1000）
- 启用 `readOnlyRootFilesystem`
- 设置 `no-new-privileges`
- Drop 所有 capabilities（`drop: ALL`）
- 仅在需要沙箱功能时挂载 `docker.sock`
- Docker 部署默认绑定 `lan`，**必须**配合认证使用
- Kubernetes 部署绑定 loopback，通过 port-forward 访问
- 多租户场景: 每个租户独立容器，严格资源限制
- 配置 Docker UFW 规则: 使用 `DOCKER-USER` 链进行防火墙集成

### 9. Skills 与插件安全

- **仅使用可信来源的 Skills**
- 检查 ClawHub 上的安全扫描结果（VirusTotal 集成）
- 企业应维护**私有 Skills 仓库**并审查后入库
- 可疑 Skills 在沙箱中运行并分析行为
- 启用**版本锁定**，禁用自动更新
- 插件使用 `plugins.allow` 显式允许列表
- 插件在 Gateway 进程内运行，视为可信代码处理
- 使用固定版本安装（`npm` 生命周期脚本会在安装时执行代码）

### 10. 日志与审计

- 设置 `logging.redactSensitive: "tools"` 启用工具输出脱敏
- 配置 `logging.redactPatterns` 添加自定义脱敏规则
- 生产环境禁用 `diagnostics.cacheTrace.enabled`
- 保护会话记录文件: `~/.openclaw/agents/<agentId>/sessions/*.jsonl`
- 定期运行安全审计:
  ```bash
  openclaw security audit            # 基础审计
  openclaw security audit --deep     # 深度审计（含 Gateway 探测）
  openclaw security audit --json     # JSON 输出（CI/CD 集成）
  openclaw security audit --fix      # 自动修复部分问题
  ```
- 运行配置检查: `openclaw doctor`
- 运行凭据审计: `openclaw secrets audit`

### 11. 反向代理认证最佳实践

使用反向代理认证时的安全检查清单:
- 代理是到达 Gateway 的**唯一路径**
- `trustedProxies` 最小化（精确 IP，非子网）
- 代理必须**覆写**（而非追加）认证头 — 如果代理只是追加 `X-Forwarded-User` 等头部，攻击者可以在原始请求中预先伪造该头部，代理追加后 Gateway 读取到的第一个值仍是伪造值。正确做法是在代理层**删除**客户端传入的同名头部后再设置，例如 nginx 中使用 `proxy_set_header X-Forwarded-For $remote_addr;`（覆写而非 `$proxy_add_x_forwarded_for` 追加）
- TLS 终止已启用 — 反向代理与客户端之间**必须**使用 HTTPS。如果代理到 Gateway 的内部链路走明文 HTTP，认证头（如 `X-Forwarded-User`）在内网传输时可被嗅探或篡改。对于面向公网的部署，还应在代理层设置 HSTS 头（`Strict-Transport-Security`）防止降级攻击
- 配置 `gateway.auth.trustedProxy.allowUsers` 限制授权用户 — 即使代理已完成认证，仍应在 Gateway 侧设置用户白名单（如 `["admin@example.com", "ops@example.com"]`）作为二次校验。这样即使代理认证被绕过或代理信任了过多用户，Gateway 仍能拒绝非预期的访问者
- 支持的代理方案及其身份头部:
  - **Pomerium**: 使用 `x-pomerium-claim-email` 传递用户邮箱，建议同时配置 `requiredHeaders: ["x-pomerium-jwt-assertion"]` 作为额外验证，确保请求确实经过 Pomerium 认证而非伪造
  - **Caddy**: 使用 `x-forwarded-user` 传递用户身份，需配合 Caddy 的认证中间件（如 `caddy-security`）使用
  - **nginx + oauth2-proxy**: 使用 `x-auth-request-email` 传递经 OAuth 验证的用户邮箱，nginx 通过 `auth_request` 子请求将认证委托给 oauth2-proxy
  - **Traefik**: 使用 `x-forwarded-user` 传递用户身份，需配合 Traefik 的 ForwardAuth 中间件使用

### 12. 事件响应

发现安全事件时:
1. **轮转 Gateway 认证**: 更新 `gateway.auth.token` / `OPENCLAW_GATEWAY_PASSWORD`
2. **轮转 Provider 凭据**: WhatsApp、Slack、Discord Token，模型 API Key
3. **检查日志**: 日志文件为滚动格式 `openclaw-YYYY-MM-DD.log`，默认位于 OpenClaw 临时目录下（通常为 `/tmp/openclaw/`，具体路径因平台而异）
4. **重新审计**: `openclaw security audit --deep`
5. **检查配置完整性**: 确认配置文件未被篡改
6. **检查定时任务**: 确认无恶意 cron 任务被创建

---

## 第四部分: 安全审计检查项速查

OpenClaw 内置 `openclaw security audit`，可对不安全的配置进行检查，以下列出关键的 **Critical** 级别检查项:

| 检查 ID | 说明 |
|---------|------|
| `fs.state_dir.perms_world_writable` | 状态目录全局可写 |
| `fs.config.perms_writable` | 配置文件可被非属主写入 |
| `fs.config.perms_world_readable` | 配置文件全局可读 |
| `gateway.bind_no_auth` | Gateway 绑定非 loopback 且无认证 |
| `gateway.http.no_auth` | HTTP 服务无认证 |
| `hooks.token_reuse_gateway_token` | Webhook Token 复用 Gateway Token |
| `sandbox.dangerous_network_mode` | 沙箱使用危险网络模式 |
| `security.exposure.open_channels_with_exec` | 开放频道且启用 exec 工具 |
| `security.exposure.open_groups_with_elevated` | 开放群组且启用提权模式 |
| `tools.exec.security_full_configured` | exec 安全策略设为 full |



