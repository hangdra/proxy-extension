# 扩展什么时候走代理（代理判定逻辑说明）

> 依据：`background.js`（2026-12-19 重构后）与后端
> `proxy-backend/docs/auto-learning-rules.md` 的直连/分流学习规则。
> 本文只描述**浏览器扩展**自己的判定；后端怎么学规则见那份文档。
> 代码位置以函数名为准，行号随修改会变。

## 选择智能按需入口

打开设置页，选择智能按需模式，在 VPN 代理中选择强制代理 1081，确认主机地址后保存。旧配置不会自动改端口。1081 需要后端有可用的默认代理节点。普通网页先直连，始终代理、共享代理、错误或超时后的代理探测、成功后的临时接管以及手动尝试 VPN 使用所选入口。手动直连、绕过和固定节点继续有效。使用 1080 时后端会再次分流。手动 PAC 和固定服务器模式各自使用原来的规则。

弹窗仅在已代理时向共享服务查询域名，不传路径和参数。最近出口是该后端近五分钟最后一次成功建立的同域名隧道，可能来自其他客户端，不能精确到当前标签页。

## 升级说明

新版后端与扩展使用 v2 协议。新安装智能模式默认连接 127.0.0.1:1081，已保存的端口保持不变。1080 仍会重新判断是否直连。后端明确指定的直连与绕过规则优先于扩展的自动接管，自动直连不下发。临时接管约 30 分钟后过期，每 5 分钟检查。默认跳过成功响应的复核，可在设置页开启。以下旧版行为仅适用于未升级客户端。

## 0. 先记住结论

- **扩展不再自己学习分流规则**。没有失败计数、成功次数、稳定直连阈值、自动学出的
  直连/代理规则，也不会把站点写入 `config` 或 `ruleShareState`。长期走代理的域名只有两类：
  1. 本地配置的「始终走代理的域名」（`autoFallback.alwaysProxy`）；
  2. 后端共享接口下发的 `proxy` 规则（`GET /api/rule-share`）。
- 其余域名一律先直连。只有**直连在运行时被证明不可用**时，扩展才把该域名放进
  **本次浏览器会话的临时接管列表**，走配置的 VPN 代理；刷新浏览器/扩展重启、清除列表、
  或用户手动移除后就失效。它是“运行时故障切换”，不是学出来的分流规则。
- 运行时直连不可用的证据有四大类（下面第 3 节展开）：
  1. Chrome 报告的**直连连接层错误**：TCP 连不上、连接重置、DNS 失败、**TLS 握手/证书失败（TLS 重置）**等；
  2. **导航超时**：直连页面迟迟没有任何响应（默认 1200ms），常见于静默丢包；
  3. **直连响应与代理响应不一致**：直连返回 403/404 拦截页、5xx，或 200 的“假直连成功”拦截页/地区门户
     （直连看起来成功，实际拿到的不是站点真正的内容）；
  4. 用户在 popup 点「立即尝试 VPN」且 VPN 实测成功（仅本次会话）。
- 所有自动判定前都会先确认**本机还有网**（直连探测 baidu）；断网时不把失败算到站点头上，
  不探测、不接管，直接保持原状。VPN 实测失败时只进入短暂冷却，同样不接管。
- 扩展会通过共享规则请求的 `X-Client-Proxy-Hosts` 把**当前临时走代理的域名**报给后端，
  由后端去累加/降级它的自动直连规则或避免再学成直连；扩展自己不改后端规则。

## 1. 出口优先级（auto_fallback 模式的 PAC）

`buildAutoPac` 生成的 `FindProxyForURL` 按顺序判断，第一条生效：

| 顺序 | 条件 | 结果 |
| --- | --- | --- |
| 1 | host 为空 | 直连 |
| 2 | 命中本地 `bypassList` | **直接返回 `DIRECT`**，不探测、不因为失败改走代理 |
| 3 | 命中「始终走代理」`alwaysProxy`（自动包含子域名） | 走 VPN 代理 |
| 4 | 命中后端共享的 `proxy` 规则（`domain` / `domain-suffix` / `domain-keyword` / `ip-cidr`） | 走 VPN 代理 |
| 5 | host 在**本次会话临时接管列表** `failover.hosts` 里（`includeSubdomains` 为真时包含子域名） | 走 VPN 代理 |
| 6 | 以上都没有 | 直连 |

「走 VPN 代理」用的都是 `autoFallback.proxy`（`PROXY 127.0.0.1:端口` / SOCKS 等）。
`bypassList` 永远优先于 3/4/5：绕过列表里的域名即使被后端规则或临时列表命中，也仍是直连。

手动 `pac_script` 模式的 PAC 顺序是：本地绕过 → 本地代理规则 → 共享 `proxy` 规则 → 直连。
其它手动模式不做运行时候选/复核，见第 6 节。

## 2. 长期走代理的两类规则

### 2.1 本地「始终走代理的域名」

配置项 `autoFallback.alwaysProxy`，高级配置里每行一个域名。命中域名或其任意子域名即走
VPN，**不等连接失败**。用于“主站通、CDN 域名被墙”的情况。

### 2.2 后端共享的 `proxy` 规则

- 从 `config.ruleShare.url` 拉取，`chrome.alarms` 每分钟同步一次，也可以手动「立即同步」。
- 响应必须包含数组 `proxy`；`direct` 字段即使存在也**一律忽略**（`sanitizeShareRules` 返回的
  `direct` 恒为空数组），旧版后端下发的直连规则不能把域名钉死在直连上。
- 支持的匹配类型：`domain`、`domain-suffix`、`domain-keyword`、`ip-cidr`（IPv4/IPv6）。
- `proxy` 数组为空也会被接受并清空旧规则（不会再以“没返回有效规则”为由保留旧规则）。
- 请求失败 / 非法 JSON / 形状不对时保留上一份成功同步的 `proxy` 规则。
- 每次同步会带 `X-Client-Proxy-Hosts`（当前 `failover.hosts`，排序后最多 100 个），
  后端据此累加对应自动直连规则的 `fail_count` 并避免再学成直连（详见后端文档第 7 节）。
- 在 `auto_fallback` 和 `pac_script` 两种模式下都生效。

## 3. 运行时判定：什么情况下把直连换成代理

所有自动触发都在 `config.enabled && mode === "auto_fallback" && autoFallback.enabled !== false`、
`autoFallback.proxy` 合法时才执行。以下情况会把 host 加入 `failover.hosts`：

### 3.1 直连连接层错误（含 TLS 重置）

Chrome `webRequest.onErrorOccurred` 的 `details.error` 在 `CONNECTIVITY_ERRORS` 集合中时：

- 只处理**主文档**；或**页面主文档已经在走代理**时的它的子资源（`isTabProxied` 为真）。
  普通直连页面的子资源连接失败不触发（避免一个页面数十个慢资源把域名都切走）。
- 跳过 `bypassList`、跳过就是代理自己（`sameOrSubdomain(host, af.proxy.host)`）、
  跳过已经在走代理的 host（改走 `handleProxiedFailure`，见第 4 节）、跳过正在探测/冷却中的 host。
- 先确认本机在线（`checkInternet`，访问 `https://www.baidu.com/`，失败路径用 1 秒缓存）。
  离线直接返回，不接管、不冷却、不记任何账。
- 然后走第 5 节的「VPN 实测」：在临时 PAC 里把 host 指向 VPN 发真实 GET，拿到
  `1xx–4xx`（`status < 500`）的响应才算 VPN 可用；成功就加入 `failover.hosts`，
  失败就设置 `autoFallback.cooldownMs` 冷却（默认 60s）并保持直连。

`CONNECTIVITY_ERRORS` 覆盖的类别（`background.js` 顶部）：

- TCP/连接类：`ERR_CONNECTION_TIMED_OUT`、`ERR_CONNECTION_REFUSED`、`ERR_CONNECTION_RESET`、
  `ERR_CONNECTION_CLOSED`、`ERR_CONNECTION_FAILED`、`ERR_TIMED_OUT`、`ERR_EMPTY_RESPONSE`；
- DNS/地址类：`ERR_NAME_NOT_RESOLVED`、`ERR_NAME_RESOLUTION_FAILED`、`ERR_ADDRESS_UNREACHABLE`；
- 本机网络类：`ERR_INTERNET_DISCONNECTED`、`ERR_NETWORK_CHANGED`（后面仍会被在线检查拦住）；
- **TLS 握手/版本/协议类**：`ERR_SSL_PROTOCOL_ERROR`、`ERR_SSL_HANDSHAKE_FAILED`、
  `ERR_SSL_VERSION_OR_CIPHER_MISMATCH`、`ERR_SSL_BAD_RECORD`、`ERR_SSL_OBSOLETE_VERSION`、
  `ERR_TLS13_DOWNGRADE_DETECTED` 等；
- **证书类**：`ERR_CERT_AUTHORITY_INVALID`、`ERR_CERT_COMMON_NAME_INVALID`、`ERR_CERT_DATE_INVALID`、
  `ERR_CERT_INVALID`、`ERR_CERT_REVOKED`、`ERR_CERT_WEAK_KEY` 等（浏览器会校验证书，
  证书失败说明直连不可信）；
- 协议/读身体类：`ERR_HTTP2_PROTOCOL_ERROR`、`ERR_INCOMPLETE_CHUNKED_ENCODING`、
  `ERR_CONTENT_LENGTH_MISMATCH`、`ERR_QUIC_PROTOCOL_ERROR`。

**不在**这个集合里的错误不算直连不可用，例如 `ERR_ABORTED`、`ERR_BLOCKED_BY_CLIENT`、
用户取消、扩展自己的拦截等。

> “TCP 连上了、但 TLS 被重置/证书不对”就是这里的 TLS/证书类错误（后端文档里
> “假直连成功、实际连接不成功”的连接层情况）。Chrome 会以 `onErrorOccurred` 报出来，
> 扩展确认本机在线后通过 VPN 实测再临时接管。

### 3.2 导航/资源超时（fastSwitch）

开启 `autoFallback.fastSwitch.enabled` 时，扩展不等 Chrome 自己的长超时
（被静默丢包可能要几十秒）：

- **主文档**：`onBeforeRequest` 开始计时（只对 `GET`，POST 不能重放），超过
  `fastSwitch.directTimeoutMs`（默认 1200ms，限制在 300–10000ms）还没有任何响应时：
  - host 不能是 bypass / 始终代理 / 共享代理 / 临时接管中；
  - 不在探测/复核中、不在冷却中；
  - `checkInternet` 确认在线；
  - tab 仍然 `loading`，并且当前 URL / pendingUrl 仍是同一个目标（去掉 hash 比较）；
  - 满足后把该请求标记为 `staleNavRequests`（它迟到的 `onErrorOccurred` 会被忽略，
    不能反过来误判 VPN 不可用），再走第 5 节的 VPN 实测；成功后把 host 加入
    `failover.hosts` 并重载页面（重载前会查 tab 仍在加载同一 URL，且受 `maxAutoReloads` 限制）。
- **子资源**（xhr/image/media/script/stylesheet/font/object/other/sub_frame）：
  **只有页面主文档已经在走代理**（alwaysProxy / 共享代理规则 / 本次会话接管）时才计时，
  超时阈值 `max(800, fastSwitch.directTimeoutMs)`；确认在线并且页面主文档仍是代理后才
  实测 VPN 并临时接管该资源域名。接管后会限流地刷新仍在 loading 的页面一次
  （`maybeReloadAfterSubresource`：5 秒内最多一次、30 秒滑窗最多两次）。

### 3.3 直连主文档的 HTTP 响应可用性复核（拦截页 / 假直连成功）

Chrome 对直连主文档 `onCompleted` 后（**不论状态码是 2xx、3xx、403、404 还是 5xx**），
扩展不会只看“请求完成”就相信直连成功，而是做一次对照后端
`_direct_tls_ok` / `classify_auto_rule_host` 的完整复核
（`verifyDirectResponse` → `verifyDirectHost`）：

前提：host 仍是直连候选（非 bypass、非 alwaysProxy、非共享代理、非临时代理）、
不在 probing/verifying、不在冷却、`checkInternet` 通过；同一 host 在 300 秒内已经
复核为“直连可用”就直接复用，不再重复请求（**这次响应是 5xx 时例外，会重新复核**）。

复核步骤（`verifyDirectHost`）：

1. **直连侧**：对主文档 URL 连续做 3 次完整 HTTP(S) GET（HTTPS 时浏览器自动带 SNI 并校验证书），
   每次超时 4 秒、间隔 250ms。每次生成签名：`status`、`location`（跳转后的最终 URL，
   去掉 query/hash）、`content_type`（小写、`;` 之前）、`body_len`（最多读 64KiB）。
   - 任一次拿不到可用响应（异常、超时、`status >= 500`）→ 直连侧不可用；
   - 3 次都 `status < 500`，但签名彼此不一致（比 status/location/content_type，不比 body）
     → 直连侧不可用（偶发才通不能算直连可用）。
2. **代理侧**：临时把 host 加入 `probing`，用临时 PAC 把它指向 VPN；最多试 2 次，
   取第一份 `status < 500` 的签名作为代理签名。随后无论结果如何都退出 `probing`、
   重算 PAC。
3. **判定表**（与后端 `classify_auto_rule_host` 相同）：

| 直连（3 次） | 代理 | 结论 |
| --- | --- | --- |
| 可用且签名一致 | 代理没有可用响应（含 VPN 不可用） | `direct`：直连可用，记录 300 秒复核缓存 |
| 可用且签名一致 | 有可用签名，且 3 份直连签名都与代理签名匹配 | `direct`：记录 300 秒复核缓存 |
| 可用且签名一致 | 有可用签名，但与直连签名不一致 | **`proxy`**：拦截页 / 地区门户 / 200 假直连成功，加入本次会话临时代理并重载 |
| 不可用 | 有可用签名 | **`proxy`**：直连不可用（403/404、5xx、TLS/超时都算），加入临时代理并重载 |
| 不可用 | 没有可用签名 | `invalid`：无法证明谁可用，**不改出口**，只进入冷却、状态记 failed |

签名匹配（`responseSignatureMatches`）：`status`、`location`、`content_type` 必须相同；
比较 body 时（直连与代理对照默认比较）再加后端同样的启发式：
`max(a,b) >= 4096` 且 `min(a,b) < max(a,b) * 0.25` → 判为不一致（一边是小小的拦截/门户页，
另一边是正常大页面）。直连 3 次之间的签名一致性比较**不比较 body**（与后端一致）。

> 与后端的一处差异：后端 `_https_fetch_signature` 比较响应头 `Location`，浏览器的
> `fetch` 只能拿到跳转后的最终 `res.url`，所以扩展用“去掉 query/hash 的最终 URL”
> 等价 `location` 签名。后端的 `_direct_tls_ok` 只在 403/404 时和代理对照；
> 扩展开启成功页面复核后也会对照符合条件的成功响应，所以 200 的拦截页/地区门户
> （“假直连成功”）也能识别。
>
> 复核是 `onCompleted` 之后的**异步**动作：页面先按直连完成；若结论是 `proxy`，
> 才会把 host 加进 `failover.hosts` 并自动重载一次，让它重新走 VPN。

### 3.4 用户手动点「立即尝试 VPN」

popup 的「立即尝试 VPN」发 `toggleSmartHost { enable: true }` → `probeAndFailover(..., force: true)`：
`force` 跳过冷却和在线检查，直接做第 5 节的 VPN 实测；成功则把当前 host 加入
`failover.hosts`（仍是**本次会话**的临时代理，不写 config）并重载。失败返回 `probe-failed`。

popup 的「测试 VPN」只做 `runProbeLocked`（临时走 VPN 实测，不改路由）；
「取消此站点代理」/ 选项页移除只清 `failover.hosts` 里的项（始终代理 / 共享代理不能从这里取消）。

## 4. 什么时候**不**走代理 / 会回退

- 命中 `bypassList`：始终直连，即使直连失败也不探测、不接管。
- 断网（`checkInternet` 对 `https://www.baidu.com/` 的请求拿不到 2xx–4xx）：
  所有自动触发都直接放弃，不接管、不冷却、不给失败计数；等网络恢复后重新判断。
- 错误不在 `CONNECTIVITY_ERRORS`（如 `ERR_ABORTED`、`ERR_BLOCKED_BY_CLIENT`）。
- 普通直连页面的子资源失败/超时：不处理；只有主文档已经走代理的页面才处理子资源。
- 直连响应 403/404 但**代理响应与它一致**（真 404 站点）：判 `direct`，不走代理。
- 直连和代理都不可用（`invalid`）：不改出口，只冷却。
- 冷却中（`failover.cooldowns`）、正在探测/复核中（`probing` / `verifying`）、并发已达上限。
- 请求已经走代理（始终代理 / 共享代理 / 临时代理）时又失败：
  - 始终代理、共享代理：不改规则，只在状态里提示“代理连接失败，请检查 VPN”；
  - 临时代理：**只看主文档失败**，且距加入临时代理超过 5 秒（忽略刚切代理时上一轮迟到的错误）
    才把它从 `failover.hosts` 移除（含命中的子域名项）并进入冷却、回退直连；
    子资源失败不触发回退。这是“VPN 也救不了这个站点”的运行时回退，不是学习。
- `autoFallback.enabled === false` / `config.enabled === false` / 非 `auto_fallback` 模式 /
  `autoFallback.proxy` 不合法：不做任何运行时探测和接管。
- `fastSwitch.enabled === false`：不做超时触发；连接错误和响应复核仍然有效。
- 非 GET 的主文档不做超时快速切换（POST 不能重放）。
- 主文档被 request 到代理服务器自身 host（`sameOrSubdomain(host, af.proxy.host)`）不处理。

## 5. VPN 实测与在线检查细节

### 5.1 在线检查 `checkInternet`

- 依次对百度、QQ、Bing 发起 `fetch`（GET、no-store），拿到
  `200 <= status < 500` 就算在线；请求超时 1200ms。
- `connectivity` 结果缓存：默认 30 秒；所有失败路径 / 复核前用 `maxAgeMs: 1000`，
  也就是说最多 1 秒内的结论直接复用；并发调用共用同一个 in-flight Promise。
- 注意：这个 fetch 走浏览器当前 PAC，而不是绕开 PAC 的裸 TCP（扩展做不到裸 TCP）。
  自动流程里如果 `checkInternet` 失败，一律不接管。

### 5.2 VPN 实测 `probeCandidates` / `buildProbeCandidates`

- 候选 URL（去重）：失败 URL 的 `origin + "/"`；失败 URL（去掉 hash）；另一个协议的
  `host + "/"`（https 换 http，http 换 https）。
- 对每个候选通过当前（临时）PAC 走 VPN 发 `fetch`：GET、no-store、credentials omit、
  `redirect: "follow"`、`Accept: */*`；每次超时 = `min(剩余总预算, 6000ms)`，
  总预算 = `autoFallback.timeoutMs`（默认 8000ms）。
- 响应签名可用即 `probeResponseUsable(sig)`：`status` 存在且 `0 < status < 500`。
  `status >= 500`、异常、超时都算 VPN 不可用。
- 探测期间 host 在 `failover.probing` 里，`applyAutoProxyLocked` 会把它并入临时 PAC；
  结束后移出 `probing` 并重算 PAC。成功后加入 `failover.hosts` 再算一次 PAC 并重载。

### 5.3 复核缓存

- 结论 `direct` 的 host 写入内存 `failover.verifiedAt`，`DIRECT_VERIFY_TTL_MS = 300s`。
  300 秒内再次 `onCompleted` 时（且不是 5xx）直接跳过复核；`storage.onChanged`
  （配置变更）会清空 `verifiedAt`，Service Worker 重启也会清空（只存在内存）。
- 结论 `proxy` 的 host 写入 `failover.verifiedAt.delete` 并进入 `failover.hosts`，之后
  命中的都是“已在代理”，不再进入直连复核。
- 结论 `invalid`、VPN 实测失败：设置 `failover.cooldowns` 到
  `now + autoFallback.cooldownMs`（默认 60s）。

## 6. 状态、生命周期和“不再学习”的边界

### 6.1 只存在于本次浏览器会话

`failover` 运行时对象（`background.js`）：

| 字段 | 含义 | 持久化 |
| --- | --- | --- |
| `hosts` | 本次会话直连经复核不可用、临时走 VPN 的 host | 只写 `chrome.storage.session.failoverState`（SW 休眠后恢复），不写 config / local；浏览器重启、扩展安装/更新、手动清除即失效 |
| `probing` | 正在 VPN 实测/复核的 host（临时纳入 PAC） | 内存 |
| `verifying` | 正在做直连 vs 代理响应复核的 host（复核期间仍走直连） | 内存 |
| `cooldowns` | 探测失败/`invalid` 后再次尝试的时间（仅防抖） | session（未过期的） |
| `verifiedAt` | 直连可用复核时间，300s TTL | 内存 |
| `activatedAt` | 加入临时代理的时间（用于 5 秒迟到错误豁免） | session |
| `tabState` / `reloads` | popup 状态提示 / 自动重载次数限流 | 内存 |

`chrome.storage.session` 在浏览器重启时由 Chrome 清空；代码在 `onStartup` / `onInstalled`
也会 `clearAllFailoverState()`。`stateReady` 只读取新键 `failoverState`，**不读旧版的
`smartState`**，旧版持久化过的学习状态升级后直接丢弃。`clearSmartHosts` 清空
`hosts/cooldowns/activatedAt/verifiedAt/tabState`；`removeSmartHost` 按
`includeSubdomains` 只移除对应项。

### 6.2 删掉的旧“学习”逻辑

以下都不存在了：`smart.hosts` 持久列表、`directSuccesses` 成功计数、`recentFailures`
失败计数与窗口、`isDirectStable` / 稳定直连阈值、`recordDirectSuccess` 系列、
`noteDirectFailure`、`committedAt`、每次观察累计证据后新增/降级/恢复规则、
“学到的站点”列表 / “失败学习 N 个”文案，旧的 `fastNav.learningEnabled` 标记也删掉了。
不再向 `config` 写任何自动规则；后端共享的 `direct` 规则自始至终被忽略。

### 6.3 上报给后端与后端学习

- 每分钟携带 ETag 同步一次。304 沿用当前规则。v2 的 policy 按原顺序匹配，忽略旧版 direct 数组。
- 自动接管后合并 800 毫秒内的事件，每批最多 100 个域名。新版使用 POST /api/client/events，旧后端兼容 GET 上报。成功确认后停止重复发送。手动试用 VPN 不作为失败报告。
- 完整链接自动拆分，密码独立保存在本机扩展存储 shareCredential，绑定清理后的 URL。普通密码走 X-Share-Token，含中文或空格的密码通过 X-Share-Token-Encoded 发送。原始分享链接仍包含凭据。

## 7. 与后端规则的对照（参考了什么）

| 后端规则（auto-learning-rules.md） | 扩展对应实现 |
| --- | --- |
| 直连失败后先确认本机在线（baidu），断网不学、不降级 | `checkInternet`（baidu fetch，1s 失败检查缓存），断网不接管 |
| 443 用带 SNI、校验证书的 HTTPS GET 验证，不只看 TCP | 浏览器 `fetch`（HTTPS 时自动 SNI + 证书校验 + 完整 GET）生成响应签名；`status < 500` 才可用 |
| 直连 403/404 和默认代理响应对照，一致算直连可用 | `verifyDirectHost` 的响应签名对照（status / final-url / content-type / body 长度启发式），并扩展到任意状态码（含 200 假直连） |
| 直连需连续 3 次可用且签名一致；代理最多 2 次 | `DIRECT_VERIFY_ATTEMPTS = 3`、`PROXY_VERIFY_ATTEMPTS = 2`、间隔 250ms、单次超时 4s |
| 复核缓存 5 分钟，`PUT /api/config` 清空 | `DIRECT_VERIFY_TTL_MS = 300s` 内存缓存；`storage.onChanged` 配置变更清空 |
| 自动直连规则 TLS 失败立即降级、TCP 失败 3 次降级 | 扩展不再维护自动直连规则；一次直连连接/TLS 错误/超时/签名不一致即 VPN 实测，成功就**本次会话**接管，并上报后端让它改规则 |
| `X-Client-Proxy-Hosts` 上报直连失败域名 | 上报未确认的失败事件（每批最多 100 个） |
| 共享接口只下发 `proxy`，`direct` 恒为空 | `sanitizeShareRules` 只接受 `proxy`，始终忽略 `direct` |
| 自动规则上限、fail_count/success_count/stable、启动自检、手动自动检测 | 扩展端全部没有：不存计数、不做自检/自动检测、不生成规则；这些由后端负责 |

明确不做的事：扩展不会自己判断“直连成功多次所以以后直连”，也不会自己生成
`domain-suffix` / `ip-cidr` 规则。唯一的“运行时改出口”是上表的临时代理接管，
它由一次性的运行时证据触发、只存 session、没有跨会话记忆。

## 8. 常量与阈值速查

| 常量 / 配置 | 值 | 含义 |
| --- | --- | --- |
| `DIRECT_VERIFY_TTL_MS` | 300000 ms | 直连可用复核缓存 TTL（内存） |
| `DIRECT_VERIFY_ATTEMPTS` / `PROXY_VERIFY_ATTEMPTS` | 3 / 2 | 复核直连 / 代理的尝试次数 |
| `DIRECT_VERIFY_ATTEMPT_DELAY_MS` | 250 ms | 复核尝试间隔 |
| `DIRECT_VERIFY_TIMEOUT_MS` | 4000 ms | 单次复核 GET 超时 |
| `PROBE_RESPONSE_READ_LIMIT` | 65536 bytes | 响应签名最多读取的 body 长度（对齐后端） |
| body 大小启发式 | `max>=4096 && min<25%max` | 直连/代理响应不一致（拦截页） |
| `autoFallback.timeoutMs` | 8000 ms | VPN 实测总预算（每次 fetch 最多 6000ms） |
| `autoFallback.cooldownMs` | 60000 ms | 实测失败 / invalid 后的冷却 |
| `fastSwitch.directTimeoutMs` | 1200 ms（300–10000） | 直连导航超时阈值（子资源至少 800ms） |
| `maxAutoReloads` | 2 | 同一 tab::host 自动重载上限 |
| `CONNECTIVITY_URLS` / 超时 / 缓存 | `https://www.baidu.com/` / 1200ms / 30s | 在线检查；失败路径/复核前 maxAge=1s |
| `MAX_CONCURRENT_PROBES` | 4 | 同时复核/探测上限 |
| `RULE_SHARE_MAX_REPORTED_HOSTS` | 100 | 每次同步上报的 host 上限 |
| `RULE_SHARE_INTERVAL_MIN` | 1 分钟 | 共享规则定时同步 |
| `webRequest.onCompleted` 触发 | 所有直连主文档响应 | 进入响应签名复核（TTL 内跳过） |

## 9. 代码地图（`background.js`）

| 内容 | 函数 / 位置 |
| --- | --- |
| 连接层错误集合 | `CONNECTIVITY_ERRORS`（约 80 行） |
| 只同步 `proxy`、忽略 `direct` | `sanitizeShareRules`、`setCompiledShareRules` |
| 共享请求 + `X-Client-Proxy-Hosts` | `fetchRuleSharePayload`（约 747 行） |
| 运行状态（本次会话临时代理） | `failover`（约 977 行）、`stateReady`、`schedulePersist`、`clearAllFailoverState` |
| 在线检查 | `checkInternet`（约 1035 行） |
| PAC 顺序 | `buildAutoPac`（约 1240 行）、`buildRulePac`、`applyAutoProxyLocked` |
| 响应签名 / 可用性 / 匹配 | `fetchSignature`、`probeResponseUsable`、`responseSignatureMatches`（约 1539–1595 行） |
| 直连主文档响应复核 | `verifyDirectResponse` → `verifyDirectHost`（约 2311 / 1716 行） |
| 直连错误 / 超时后的 VPN 实测 | `probeAndFailover`（约 1833 行）、`probeCandidates`、`buildProbeCandidates` |
| 触发入口 | `handleRequestError`（约 2251 行）、`onNavigationTimeout`、`onSubresourceTimeout`、`verifyDirectResponse`、popup `toggleSmartHost` |
| 代理侧失败处理 | `handleProxiedFailure`（约 2211 行） |
| popup 状态 / 匹配展示 | `getSmartStatus`、`matchRule` |

## 10. 测试

- `tests/direct-failover.test.mjs`：覆盖直连失败→VPN 实测→session 临时代理、断网不误判、
  VPN 实测失败→冷却、TLS 重置触发、403 相同响应保持直连、403 拦截页走代理、
  200 假直连成功（body 大小差异）走代理、复核 TTL 不重复、5xx 复核。
- `tests/rule-share.test.mjs`：只同步 `proxy`、`direct` 恒空、上报头、
  共享规则优先级（绕过 → 本地规则 → 共享 proxy → 直连）。
- `tests/options-ui.test.mjs`：状态栏/预览只展示代理规则、同步按钮、重置清地址。
- `tests/helpers.mjs`：`routeViaProxy(mock, url)` 根据最新 PAC 模拟路由，供 fetch mock 使用。

运行：`node --test tests/*.test.mjs`。
