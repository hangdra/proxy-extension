importScripts("share_credentials.js");
/* ============================================================
 * Proxy Configurator — background service worker
 *
 * 两种工作方式：
 *  1. 手动规则模式：pac_script / fixed_servers / auto_detect / system
 *  2. 智能按需模式：auto_fallback
 *     扩展不再自己学习 / 生成持久分流规则：长期出口只由后端共享的 proxy 规则
 *     和本地 bypassList / alwaysProxy 决定（详见 docs/proxy-routing.md）。
 *     - 默认直连；连接错误、TLS 重置、导航超时、直连响应与代理签名不一致
 *       （假直连成功 / 拦截页）时，先确认本机在线，再通过 VPN 实测；
 *     - VPN 实测可用 => 本次浏览器会话临时接管该 host（只存 storage.session，
 *       不写 config），自动重载，并通过 X-Client-Proxy-Hosts 报给后端；
 *     - VPN 实测不可用 => 保持 / 回退直连并短暂冷却，避免反复探测。
 *
 * 说明：Chrome 的 proxy API 是浏览器级的，并不支持真正的 per-tab
 * 代理。因此这里按“失败的站点(host)”启用代理；触发、状态展示和
 * 自动重载仍然按标签页进行。同一个 host 在其他标签页中也会走代理。
 * ============================================================ */

const DEFAULT_CONFIG = {
  enabled: true,
  mode: "auto_fallback", // auto_fallback | pac_script | fixed_servers | auto_detect | system
  autoFallback: {
    enabled: true,
    proxy: { scheme: "http", host: "127.0.0.1", port: 1081 },
    timeoutMs: 8000,
    maxAutoReloads: 2,
    includeSubdomains: true,
    cooldownMs: 60 * 1000,
    // 始终走代理的域名（含所有子域名）：不等连接失败，第一个请求就直接走 VPN。
    // 用于“主站可达、但视频/CDN 域名被封锁”的站点，例如 YouTube 的 googlevideo.com
    // （该域名解析被污染后会静默丢包，只能等几十秒 TCP 超时，靠失败探测永远追不上）。
    alwaysProxy: [
      "youtube.com",
      "youtu.be",
      "googlevideo.com",
      "ytimg.com",
      "ggpht.com",
      "google.com",
      "googleapis.com",
      "gstatic.com",
      "googlesyndication.com"
    ],
    // 快速切换：页面导航迟迟没有任何响应时，不再等 Chrome 的 TCP 超时（实测可达 75 秒），
    // 自己盯一个短阈值，确认“本机还有网”后立刻探测并切换 VPN。
    fastSwitch: {
      enabled: true,
      directTimeoutMs: 1200
    }
  },
  rules: [
    {
      id: "rule_google",
      name: "Google",
      enabled: true,
      pattern: "*://*.google.com/*",
      proxy: { scheme: "http", host: "127.0.0.1", port: 1080 }
    },
    {
      id: "rule_github",
      name: "GitHub",
      enabled: true,
      pattern: "*://*.github.com/*",
      proxy: { scheme: "socks5", host: "127.0.0.1", port: 1080 }
    }
  ],
  bypassList: ["localhost", "127.0.0.1", "<local>"],
  auth: { username: "", password: "" },
  pacScript: { url: "", data: "" },
  // 引用后台的分流规则：url 为空时不同步；有返回时每分钟拉取一次。
  // 拉取到的规则单独保存（ruleShareState），不会覆盖本地配置，匹配时与本地规则合并。
  ruleShare: {
    url: ""
  }
};

/* 直连连接层失败：TCP 连不上，或者 TCP 连上但 TLS 握手/证书/协议失败
 * （“假直连成功但实际连接不成功”），才值得进入“确认本机在线 → VPN 实测”流程。
 * 不含 ERR_ABORTED / ERR_BLOCKED_BY_CLIENT 这类非站点不可用错误。 */
const CONNECTIVITY_ERRORS = new Set([
  "net::ERR_CONNECTION_TIMED_OUT",
  "net::ERR_CONNECTION_REFUSED",
  "net::ERR_CONNECTION_RESET",
  "net::ERR_CONNECTION_CLOSED",
  "net::ERR_CONNECTION_FAILED",
  "net::ERR_NAME_NOT_RESOLVED",
  "net::ERR_NAME_RESOLUTION_FAILED",
  "net::ERR_ADDRESS_UNREACHABLE",
  "net::ERR_INTERNET_DISCONNECTED",
  "net::ERR_NETWORK_CHANGED",
  "net::ERR_TIMED_OUT",
  "net::ERR_EMPTY_RESPONSE",
  "net::ERR_SSL_PROTOCOL_ERROR",
  "net::ERR_SSL_HANDSHAKE_FAILED",
  "net::ERR_SSL_VERSION_OR_CIPHER_MISMATCH",
  "net::ERR_SSL_BAD_RECORD",
  "net::ERR_SSL_OBSOLETE_VERSION",
  "net::ERR_SSL_OBSOLETE_CIPHER",
  "net::ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN",
  "net::ERR_CERT_AUTHORITY_INVALID",
  "net::ERR_CERT_COMMON_NAME_INVALID",
  "net::ERR_CERT_DATE_INVALID",
  "net::ERR_CERT_INVALID",
  "net::ERR_CERT_REVOKED",
  "net::ERR_CERT_WEAK_KEY",
  "net::ERR_CERT_CONTAINS_ERRORS",
  "net::ERR_CERTIFICATE_TRANSPARENCY_REQUIRED",
  "net::ERR_TLS13_DOWNGRADE_DETECTED",
  "net::ERR_HTTP2_PROTOCOL_ERROR",
  "net::ERR_INCOMPLETE_CHUNKED_ENCODING",
  "net::ERR_CONTENT_LENGTH_MISMATCH",
  "net::ERR_QUIC_PROTOCOL_ERROR"
]);

/* 这些请求类型失败通常不代表站点不可达，忽略 */
const SKIP_REQUEST_TYPES = new Set(["ping", "csp_report"]);

/* ---------- 通用工具 ---------- */
function clone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function safeUrl(url) {
  try {
    return new URL(url);
  } catch {
    return null;
  }
}

function safeHost(url) {
  const u = safeUrl(url);
  return u ? u.hostname.toLowerCase() : "";
}

function stripHash(url) {
  const u = safeUrl(url);
  if (!u) return String(url || "");
  u.hash = "";
  return u.href;
}

function isValidProxy(p) {
  return !!(p && p.host && Number(p.port) > 0);
}

function proxyToString(p) {
  return p ? `${p.scheme}://${p.host}:${p.port}` : "";
}

/* ---------- 通配符 -> 正则 ---------- */
function patternToRegex(pattern) {
  const esc = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp("^" + esc.replace(/\*/g, ".*") + "$");
}

/* ---------- 判断某个 host 是否直连 ---------- */
function isBypassed(host, bypassList) {
  if (policyAction(host) === "direct") return true;
  for (const item of bypassList || []) {
    if (item === "<local>") {
      if (/^[^.:]+$/.test(host) || host === "localhost") return true;
    } else if (host === item || host.endsWith("." + item)) {
      return true;
    }
  }
  return false;
}

/* ---------- 域名后缀列表（始终代理） ---------- */
/* 把用户输入整理成纯净的域名：去掉协议、路径、通配符、端口、末尾点 */
function normalizeDomain(entry) {
  let h = String(entry == null ? "" : entry).trim().toLowerCase();
  if (!h) return "";
  h = h.replace(/^[a-z][a-z0-9+.-]*:\/\//, ""); // 协议
  h = h.replace(/[/?#].*$/, "");                // 路径/查询
  h = h.replace(/^[*.\s]+/, "");                // 通配符与开头的点
  h = h.replace(/:\d+$/, "");                   // 端口
  h = h.replace(/\.+$/, "");                    // 末尾点
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(h)) return "";
  return h;
}

function normalizeDomainList(list) {
  const out = [];
  for (const item of Array.isArray(list) ? list : []) {
    const d = normalizeDomain(item);
    if (d && !out.includes(d)) out.push(d);
  }
  return out;
}

/* host 是否命中“始终代理”域名（含其所有子域名） */
function isAlwaysProxied(host, list) {
  if (!host) return false;
  const h = String(host).toLowerCase();
  for (const item of list || []) {
    const d = String(item).toLowerCase();
    if (!d) continue;
    if (h === d || h.endsWith("." + d)) return true;
  }
  return false;
}

/* ---------- 配置读取 / 迁移 ---------- */
function migrateConfig(raw) {
  const c = raw || {};
  const out = { ...clone(DEFAULT_CONFIG), ...c };

  out.autoFallback = {
    ...clone(DEFAULT_CONFIG.autoFallback),
    ...(c.autoFallback || {})
  };
  out.autoFallback.proxy = {
    ...clone(DEFAULT_CONFIG.autoFallback.proxy),
    ...((c.autoFallback && c.autoFallback.proxy) || {})
  };

  // 老配置没有 alwaysProxy 时补上默认值；用户清空则尊重空数组
  const rawAlways = c.autoFallback ? c.autoFallback.alwaysProxy : undefined;
  out.autoFallback.alwaysProxy = normalizeDomainList(
    rawAlways === undefined ? DEFAULT_CONFIG.autoFallback.alwaysProxy : rawAlways
  );

  // 快速切换参数：老配置补默认值，阈值限制在 300ms ~ 10s
  out.autoFallback.fastSwitch = {
    ...clone(DEFAULT_CONFIG.autoFallback.fastSwitch),
    ...((c.autoFallback && c.autoFallback.fastSwitch) || {})
  };
  const ft = Number(out.autoFallback.fastSwitch.directTimeoutMs);
  out.autoFallback.fastSwitch.directTimeoutMs = Number.isFinite(ft) && ft > 0
    ? Math.min(10000, Math.max(300, Math.round(ft)))
    : DEFAULT_CONFIG.autoFallback.fastSwitch.directTimeoutMs;
  out.autoFallback.fastSwitch.enabled = out.autoFallback.fastSwitch.enabled !== false;

  // 老配置没有 autoFallback.proxy 时，沿用第一条启用规则里的代理
  if (!(c.autoFallback && c.autoFallback.proxy && c.autoFallback.proxy.host)) {
    const rule = (c.rules || []).find(r => r.enabled) || (c.rules || [])[0];
    if (rule && rule.proxy) out.autoFallback.proxy = { ...rule.proxy };
  }

  if (!Array.isArray(out.rules)) out.rules = clone(DEFAULT_CONFIG.rules);
  if (!Array.isArray(out.bypassList)) out.bypassList = clone(DEFAULT_CONFIG.bypassList);
  out.auth = { ...clone(DEFAULT_CONFIG.auth), ...(out.auth || {}) };
  out.pacScript = { ...clone(DEFAULT_CONFIG.pacScript), ...(out.pacScript || {}) };
  out.ruleShare = {
    url: String((out.ruleShare && out.ruleShare.url) || "").trim()
  };
  return out;
}

async function getConfig() {
  const { config } = await chrome.storage.local.get("config");
  return migrateConfig(config || {});
}

/* ============================================================
 * 引用分流规则（从后台地址拉取 direct / proxy 两部分规则）
 *
 * 拉取到的规则保存在 chrome.storage.local 的 ruleShareState 里，与 config 分开，
 * 每次同步整体替换“同步来的那一份”，本地已有规则（绕过列表、始终代理、手动规则）
 * 不会被覆盖；真正匹配时再把两者合并。
 *
 * 生命周期：
 *   - 配置了 url 时创建 periodInMinutes = 1 的 alarm，每分钟同步一次；
 *   - url 为空、接口没返回有效规则或请求报错时，不应用新规则（保留上一份）；
 *   - url 被清空时，移除已同步的规则并清掉 alarm。
 * ============================================================ */
const RULE_SHARE_ALARM = "ruleShareSync";
const RULE_SHARE_STORAGE_KEY = "ruleShareState";
const RULE_SHARE_INTERVAL_MIN = 1;
const RULE_SHARE_TIMEOUT_MS = 10 * 1000;
const RULE_SHARE_MAX_PER_LIST = 10000;
const RULE_SHARE_PREVIEW_LIMIT = 50;
const RULE_SHARE_TYPES = new Set(["domain", "domain-suffix", "domain-keyword", "ip-cidr"]);
// 把这个扩展当前“直连失败、正在走代理”的域名报给后端，后端据此避免把
// 这些域名重新学成直连并强制浏览器直连。限制大小，避免请求头过长。
const RULE_SHARE_MAX_REPORTED_HOSTS = 100;

const ruleShare = {
  url: "",             // 当前已生效规则来自哪个地址（最后一次成功同步）
  lastAttemptUrl: "",  // 最近一次尝试同步的地址
  fetchedAt: 0,
  lastAttemptAt: 0,
  error: "",
  ignored: 0,
  rules: { direct: [], proxy: [] },
  direct: [],          // 编译后的 PAC/JS 匹配表
  proxy: []
};

function ipv4ToInt(value) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(value == null ? "" : value).trim());
  if (!m) return null;
  const a = Number(m[1]);
  const b = Number(m[2]);
  const c = Number(m[3]);
  const d = Number(m[4]);
  if (a > 255 || b > 255 || c > 255 || d > 255) return null;
  return ((a * 16777216) + (b * 65536) + (c * 256) + d) >>> 0;
}

function intToIPv4(num) {
  const n = num >>> 0;
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
}

/* IPv6 用 8 个 16 位分组表示，PAC 里也能直接用，避免依赖 BigInt */
function parseIPv6ToGroups(value) {
  let s = String(value == null ? "" : value).trim().toLowerCase();
  if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
  if (!s || s.indexOf("%") >= 0) return null;

  // 末尾内嵌 IPv4，例如 ::ffff:192.168.1.1
  const v4tail = /(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(s);
  if (v4tail) {
    const ip = ipv4ToInt(v4tail[1]);
    if (ip == null) return null;
    const hi = Math.floor(ip / 65536).toString(16);
    const lo = (ip % 65536).toString(16);
    s = s.slice(0, v4tail.index) + hi + ":" + lo;
  }

  const parts = s.split("::");
  if (parts.length > 2) return null;
  let head = parts[0] ? parts[0].split(":") : [];
  const tail = parts.length === 2 && parts[1] ? parts[1].split(":") : [];
  if (parts.length === 1) {
    if (head.length !== 8) return null;
  } else {
    if (head.length + tail.length > 7) return null;
    head = head.concat(new Array(8 - head.length - tail.length).fill("0"), tail);
  }

  const groups = [];
  for (const g of head) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    groups.push(parseInt(g, 16));
  }
  return groups;
}

function maskIPv6Groups(groups, bits) {
  const out = groups.slice();
  for (let i = 0; i < 8; i++) {
    const groupBits = bits - i * 16;
    if (groupBits <= 0) out[i] = 0;
    else if (groupBits < 16) out[i] &= (0xFFFF << (16 - groupBits)) & 0xFFFF;
  }
  return out;
}

function formatIPv6(groups) {
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8;) {
    if (groups[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    if (j - i > bestLen) {
      bestStart = i;
      bestLen = j - i;
    }
    i = j;
  }

  const hex = groups.map(g => g.toString(16));
  if (bestLen < 2) return hex.join(":");
  const left = hex.slice(0, bestStart).join(":");
  const right = hex.slice(bestStart + bestLen).join(":");
  return left + "::" + right;
}

function ipv6GroupsInCidr(groups, rule, bits) {
  for (let i = 0; i < 8; i++) {
    const groupBits = bits - i * 16;
    if (groupBits <= 0) return true;
    if (groupBits >= 16) {
      if (groups[i] !== rule[i + 2]) return false;
    } else {
      const mask = (0xFFFF << (16 - groupBits)) & 0xFFFF;
      if ((groups[i] & mask) !== (rule[i + 2] & mask)) return false;
    }
  }
  return true;
}

/* 把用户/后台给的域名整理成 host（允许 localhost 这类单段域名） */
function normalizeShareDomain(entry) {
  let h = String(entry == null ? "" : entry).trim().toLowerCase();
  if (!h) return "";
  h = h.replace(/^[a-z][a-z0-9+.-]*:\/\//, ""); // 协议
  h = h.replace(/^\/+/, "");
  h = h.replace(/[/?#].*$/, "");                // 路径/查询
  h = h.replace(/^[*.\s]+/, "");                // 通配符与开头的点
  h = h.replace(/:\d+$/, "");                   // 端口
  h = h.replace(/\.+$/, "");                    // 末尾点
  if (!/^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)*$/.test(h)) return "";
  return h;
}

/* ip-cidr：支持 IPv4 与 IPv6，返回规范化后的 "网络/前缀" 及匹配数据 */
function normalizeShareCidr(value) {
  const str = String(value == null ? "" : value).trim();
  const m = /^([^/\s]+)(?:\/(\d{1,3}))?$/.exec(str);
  if (!m) return null;

  const ipv4 = ipv4ToInt(m[1]);
  if (ipv4 != null) {
    const bits = m[2] === undefined ? 32 : Number(m[2]);
    if (!Number.isInteger(bits) || bits < 0 || bits > 32) return null;
    const mask = bits === 0 ? 0 : (0xFFFFFFFF << (32 - bits)) >>> 0;
    const net = (ipv4 & mask) >>> 0;
    return { value: intToIPv4(net) + "/" + bits, family: 4, net, bits };
  }

  const groups = parseIPv6ToGroups(m[1]);
  if (!groups) return null;
  const bits = m[2] === undefined ? 128 : Number(m[2]);
  if (!Number.isInteger(bits) || bits < 0 || bits > 128) return null;
  const netGroups = maskIPv6Groups(groups, bits);
  return {
    value: formatIPv6(netGroups) + "/" + bits,
    family: 6,
    groups: netGroups,
    bits
  };
}

function normalizeShareRule(item) {
  if (!item || typeof item !== "object") return null;
  const type = String(item.type == null ? "" : item.type).trim().toLowerCase();
  if (!RULE_SHARE_TYPES.has(type)) return null;
  let value = String(item.value == null ? "" : item.value).trim();
  if (!value) return null;

  if (type === "domain" || type === "domain-suffix") {
    value = normalizeShareDomain(value);
    if (!value) return null;
  } else if (type === "domain-keyword") {
    value = value.toLowerCase();
  } else {
    const cidr = normalizeShareCidr(value);
    if (!cidr) return null;
    value = cidr.value;
  }
  return { type, value };
}

function compareShareRules(a, b) {
  if (a.type !== b.type) return a.type < b.type ? -1 : 1;
  if (a.value !== b.value) return a.value < b.value ? -1 : 1;
  return 0;
}

/* 校验并去重；返回 { rules: {direct, proxy}, ignored }
 *
 * 只同步后台的代理规则。直连规则（尤其是后端自动学到的直连规则）不再同步：
 * 扩展对没有命中代理规则的域名一律先直连；直连不可用只做运行时复核并临时
 * 接管，不再自己学出分流规则。direct 恒为空数组只为兼容旧结构。
 */
function sanitizeShareRules(raw) {
  const source = raw && typeof raw === "object" ? raw : {};
  const out = { direct: [], proxy: [] };
  let ignored = 0;

  const list = Array.isArray(source.proxy) ? source.proxy : [];
  const seen = new Set();
  for (const item of list) {
    if (out.proxy.length >= RULE_SHARE_MAX_PER_LIST) {
      ignored++;
      continue;
    }
    const rule = normalizeShareRule(item);
    if (!rule) {
      ignored++;
      continue;
    }
    const id = rule.type + "\u0000" + rule.value;
    if (seen.has(id)) continue;
    seen.add(id);
    out.proxy.push(rule);
  }
  if (source.version === 2 && Array.isArray(source.policy)) {
    out.version = 2;
    out.policy = [];
    for (const item of source.policy.slice(0, RULE_SHARE_MAX_PER_LIST)) {
      const rule = item?.type === "final" ? { type: "final" } : normalizeShareRule(item);
      if (rule) out.policy.push({...rule, direct: item.direct === true});
    }
  }
  out.proxy.sort(compareShareRules);
  return { rules: out, ignored };
}

/* 编译成紧凑数组，PAC 和后台匹配共用：["d"|"s"|"k"|"i", ...] */
function compileShareRule(rule) {
  switch (rule.type) {
    case "domain": return ["d", rule.value];
    case "domain-suffix": return ["s", rule.value];
    case "domain-keyword": return ["k", rule.value];
    case "ip-cidr": {
      const cidr = normalizeShareCidr(rule.value);
      if (!cidr) return null;
      if (cidr.family === 6) return ["i6", cidr.bits, ...cidr.groups];
      return ["i", cidr.net, cidr.bits];
    }
    default: return null;
  }
}

function setCompiledShareRules() {
  ruleShare.policy = (ruleShare.rules.policy || []).map(r =>
    [r.type === "final" ? null : compileShareRule(r), r.direct ? "direct" : "proxy"]);
  ruleShare.direct = [];
  ruleShare.proxy = ruleShare.rules.proxy.map(compileShareRule).filter(Boolean);
}

/* 每次查找只解析一次各地址族，null 也表示已解析，不能跨 host 复用。 */
function matchesSharedRule(h, r, parsed) {
  if (r[0] === "d") return h === r[1];
  if (r[0] === "s") return h === r[1] || (h.length > r[1].length && h.endsWith("." + r[1]));
  if (r[0] === "k") return h.indexOf(r[1]) >= 0;
  if (r[0] === "i") {
    if (parsed.v4 === undefined) parsed.v4 = ipv4ToInt(h);
    if (parsed.v4 === null) return false;
    const mask = r[2] === 0 ? 0 : (0xFFFFFFFF << (32 - r[2])) >>> 0;
    return (parsed.v4 & mask) === (r[1] & mask);
  }
  if (r[0] === "i6") {
    if (parsed.v6 === undefined) parsed.v6 = parseIPv6ToGroups(h);
    return !!parsed.v6 && ipv6GroupsInCidr(parsed.v6, r, r[1]);
  }
  return false;
}

function matchesSharedHost(host, list, parsed = {}) {
  if (!host) return false;
  const h = String(host).toLowerCase();
  for (const r of list || []) {
    if (matchesSharedRule(h, r, parsed)) return true;
  }
  return false;
}

function policyAction(host, parsed = {}) {
  const h = String(host || "").toLowerCase();
  for (const [matcher, action] of ruleShare.policy || []) {
    if (!matcher || (h && matchesSharedRule(h, matcher, parsed))) return action;
  }
  return "";
}

function isSharedProxiedHost(host) {
  const parsed = {};
  const action = policyAction(host, parsed);
  if (action) return action === "proxy";
  return matchesSharedHost(host, ruleShare.proxy, parsed);
}

/* 生成 PAC 里使用的共享规则匹配函数（两个 PAC 共用） */
function appendSharedPacFunctions(lines) {
  lines.push("var policy = " + JSON.stringify(ruleShare.policy || []) + ";");
  lines.push("function policyAction(host, parsed) {");
  lines.push("  for (var i=0; i<policy.length; i++) {");
  lines.push("    if (!policy[i][0] || matchesSharedRule(host, policy[i][0], parsed)) return policy[i][1];");
  lines.push("  } return '';");
  lines.push("}");
  lines.push('function ipToInt(host) {');
  lines.push('  var parts = String(host || "").split(".");');
  lines.push('  if (parts.length !== 4) return -1;');
  lines.push('  var n = 0;');
  lines.push('  for (var i = 0; i < 4; i++) {');
  lines.push('    if (!/^\\d{1,3}$/.test(parts[i])) return -1;');
  lines.push('    var v = parseInt(parts[i], 10);');
  lines.push('    if (v < 0 || v > 255) return -1;');
  lines.push('    n = n * 256 + v;');
  lines.push('  }');
  lines.push('  return n;');
  lines.push('}');
  lines.push('');
  lines.push('function ipv6ToGroups(host) {');
  lines.push('  var s = String(host || "").toLowerCase();');
  lines.push('  if (s.charAt(0) === "[" && s.charAt(s.length - 1) === "]") s = s.slice(1, -1);');
  lines.push('  if (!s || s.indexOf("%") >= 0) return null;');
  lines.push('  var v4 = /(\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})$/.exec(s);');
  lines.push('  if (v4) {');
  lines.push('    var ip = ipToInt(v4[1]);');
  lines.push('    if (ip < 0) return null;');
  lines.push('    s = s.slice(0, v4.index) + Math.floor(ip / 65536).toString(16) + ":" + (ip % 65536).toString(16);');
  lines.push('  }');
  lines.push('  var parts = s.split("::");');
  lines.push('  if (parts.length > 2) return null;');
  lines.push('  var head = parts[0] ? parts[0].split(":") : [];');
  lines.push('  var tail = parts.length === 2 && parts[1] ? parts[1].split(":") : [];');
  lines.push('  if (parts.length === 1) {');
  lines.push('    if (head.length !== 8) return null;');
  lines.push('  } else {');
  lines.push('    if (head.length + tail.length > 7) return null;');
  lines.push('    var zeros = [];');
  lines.push('    for (var z = 0; z < 8 - head.length - tail.length; z++) zeros.push("0");');
  lines.push('    head = head.concat(zeros, tail);');
  lines.push('  }');
  lines.push('  var groups = [];');
  lines.push('  for (var i = 0; i < head.length; i++) {');
  lines.push('    if (!/^[0-9a-f]{1,4}$/.test(head[i])) return null;');
  lines.push('    groups.push(parseInt(head[i], 16));');
  lines.push('  }');
  lines.push('  return groups;');
  lines.push('}');
  lines.push('');
  lines.push('function ipv6InCidr(groups, bits, net) {');
  lines.push('  for (var i = 0; i < 8; i++) {');
  lines.push('    var gb = bits - i * 16;');
  lines.push('    if (gb <= 0) return true;');
  lines.push('    if (gb >= 16) {');
  lines.push('      if (groups[i] !== net[i + 2]) return false;');
  lines.push('    } else {');
  lines.push('      var mask = (65535 << (16 - gb)) & 65535;');
  lines.push('      if ((groups[i] & mask) !== (net[i + 2] & mask)) return false;');
  lines.push('    }');
  lines.push('  }');
  lines.push('  return true;');
  lines.push('}');
  lines.push('');
  lines.push('function matchesSharedRule(host, r, parsed) {');
  lines.push('  if (r[0] === "d") return host === r[1];');
  lines.push('  if (r[0] === "s") return host === r[1] || (host.length > r[1].length && host.slice(-(r[1].length + 1)) === "." + r[1]);');
  lines.push('  if (r[0] === "k") return host.indexOf(r[1]) >= 0;');
  lines.push('  if (r[0] === "i") {');
  lines.push('    if (parsed.v4 === undefined) parsed.v4 = ipToInt(host);');
  lines.push('    if (parsed.v4 < 0) return false;');
  lines.push('    var pow = Math.pow(2, 32 - r[2]);');
  lines.push('    return Math.floor(parsed.v4 / pow) === Math.floor(r[1] / pow);');
  lines.push('  }');
  lines.push('  if (r[0] === "i6") {');
  lines.push('    if (parsed.v6 === undefined) parsed.v6 = ipv6ToGroups(host);');
  lines.push('    return parsed.v6 && ipv6InCidr(parsed.v6, r[1], r);');
  lines.push('  }');
  lines.push('  return false;');
  lines.push('}');
  lines.push('function matchesShared(host, list, parsed) {');
  lines.push('  for (var i = 0; i < list.length; i++) {');
  lines.push('    if (matchesSharedRule(host, list[i], parsed)) return true;');
  lines.push('  }');
  lines.push('  return false;');
  lines.push('}');
}

function normalizeRuleShareUrl(value) {
  return splitShareLink(value).url;
}

/* ---------- 同步状态持久化 ---------- */
const ruleShareReady = (async () => {
  try {
    const { [RULE_SHARE_STORAGE_KEY]: saved } = await chrome.storage.local.get(RULE_SHARE_STORAGE_KEY);
    if (!saved) return;
    if (saved.url !== normalizeRuleShareUrl(saved.url) || saved.lastAttemptUrl !== normalizeRuleShareUrl(saved.lastAttemptUrl)) {
      saved.url = normalizeRuleShareUrl(saved.url);
      saved.lastAttemptUrl = normalizeRuleShareUrl(saved.lastAttemptUrl);
      await chrome.storage.local.set({[RULE_SHARE_STORAGE_KEY]: saved});
    }
    if (normalizeRuleShareUrl(saved.url) !== (await getConfig()).ruleShare.url) return;
    ruleShare.etag = saved.etag || "";
    ruleShare.url = normalizeRuleShareUrl(saved.url);
    ruleShare.lastAttemptUrl = normalizeRuleShareUrl(saved.lastAttemptUrl);
    ruleShare.fetchedAt = Number(saved.fetchedAt) || 0;
    ruleShare.lastAttemptAt = Number(saved.lastAttemptAt) || 0;
    ruleShare.error = String(saved.error || "");
    const sanitized = sanitizeShareRules(saved.rules);
    ruleShare.rules = sanitized.rules;
    ruleShare.ignored = Number(saved.ignored) || sanitized.ignored;
    setCompiledShareRules();
  } catch (e) {
    console.warn("[RuleShare] 读取同步规则失败:", e);
  }
})();

async function saveRuleShareState() {
  try {
    await chrome.storage.local.set({
      [RULE_SHARE_STORAGE_KEY]: {
        etag: ruleShare.etag,
        url: ruleShare.url,
        lastAttemptUrl: ruleShare.lastAttemptUrl,
        fetchedAt: ruleShare.fetchedAt,
        lastAttemptAt: ruleShare.lastAttemptAt,
        error: ruleShare.error,
        ignored: ruleShare.ignored,
        rules: ruleShare.rules
      }
    });
  } catch (e) {
    console.warn("[RuleShare] 保存同步状态失败:", e);
  }
}

function ruleShareCounts() {
  return {
    direct: ruleShare.rules.direct.length,
    proxy: ruleShare.rules.proxy.length
  };
}

async function getRuleShareState() {
  await ruleShareReady;
  let alarmActive = false;
  try {
    alarmActive = !!(await chrome.alarms.get(RULE_SHARE_ALARM));
  } catch {
    /* 测试环境可能没有 alarms */
  }
  return {
    url: ruleShare.url,
    lastAttemptUrl: ruleShare.lastAttemptUrl,
    fetchedAt: ruleShare.fetchedAt,
    lastAttemptAt: ruleShare.lastAttemptAt,
    error: ruleShare.error,
    ignored: ruleShare.ignored,
    counts: ruleShareCounts(),
    // 只回传一小段给设置页预览，避免每次打开页面都传几 MB 规则
    preview: {
      direct: ruleShare.rules.direct.slice(0, RULE_SHARE_PREVIEW_LIMIT),
      proxy: ruleShare.rules.proxy.slice(0, RULE_SHARE_PREVIEW_LIMIT)
    },
    intervalMinutes: RULE_SHARE_INTERVAL_MIN,
    alarmActive
  };
}

function notifyRuleShareChanged() {
  try {
    const p = chrome.runtime.sendMessage({ type: "ruleShareChanged", state: null });
    if (p && typeof p.then === "function") p.catch(() => {});
  } catch {
    /* 没有页面在监听时忽略 */
  }
}

async function clearRuleShareRules() {
  const hadRules = !!(ruleShare.rules.direct.length || ruleShare.rules.proxy.length || ruleShare.policy?.length);
  const dirty = hadRules || ruleShare.url || ruleShare.lastAttemptUrl || ruleShare.fetchedAt || ruleShare.error;

  ruleShare.etag = "";
  ruleShare.url = "";
  ruleShare.lastAttemptUrl = "";
  ruleShare.fetchedAt = 0;
  ruleShare.lastAttemptAt = 0;
  ruleShare.error = "";
  ruleShare.ignored = 0;
  ruleShare.rules = { direct: [], proxy: [] };
  setCompiledShareRules();

  try {
    await chrome.alarms.clear(RULE_SHARE_ALARM);
  } catch {
    /* ignore */
  }
  if (dirty) {
    await saveRuleShareState();
    if (hadRules) {
      await applyProxy();
      notifyRuleShareChanged();
    }
  }
  return hadRules;
}

async function savedToken(url) {
  const {shareCredential} = await chrome.storage.local.get("shareCredential");
  return shareCredential?.url === url ? shareCredential.token : "";
}

async function backendStatus(tabId) {
  await configReady;
  const {ruleShare: share} = await getConfig();
  if (!share.url) return {message:"未配置规则共享"};
  const endpoint = new URL(share.url);
  if (endpoint.pathname !== "/api/rule-share") return {message:"该地址不支持状态查询"};
  const smart = await getSmartStatus(tabId);
  const headers = shareHeaders(await savedToken(share.url));
  if (smart.state === "proxied" && smart.host) headers["X-Route-Host"] = smart.host;
  endpoint.pathname = "/api/client/status";
  try {
    const res = await fetch(endpoint.href, {headers, signal:AbortSignal.timeout(3000),
      credentials:"omit", cache:"no-store", redirect:"error"});
    if (!res.ok) return {message:res.status === 404 ? "后端版本不支持状态查询" : "状态请求失败 HTTP " + res.status};
    const result = await res.json();
    return {...result, fetchedAt:ruleShare.fetchedAt, querying:!!headers["X-Route-Host"]};
  } catch { return {message:"无法连接后端"}; }
}

async function fetchRuleSharePayload(url, token) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), RULE_SHARE_TIMEOUT_MS);
  try {
    let res;
    const headers = { "Accept": "application/json" };
    const endpoint = new URL(url);
    headers["X-Rule-Version"] = "2";
    Object.assign(headers, shareHeaders(token));
    if (url === ruleShare.url && ruleShare.etag) headers["If-None-Match"] = ruleShare.etag;
    const reportedHosts = [...failover.hosts]
      .filter(h => !acknowledged.has(h) && (!ruleShare.url || ruleShare.url === url)).sort()
      .slice(0, RULE_SHARE_MAX_REPORTED_HOSTS);
    if (reportedHosts.length > 0) {
      headers["X-Client-Event-Ids"] = reportedHosts.map(h => {
        if (!eventIds.has(h)) eventIds.set(h, Date.now().toString(36) + Math.random().toString(36).slice(2));
        return eventIds.get(h);
      }).join(",");
      schedulePersist();
      headers["X-Client-Proxy-Hosts"] = reportedHosts.join(",");
    }
    if (reportedHosts.length && ruleShare.rules.version === 2 && url === ruleShare.url &&
        endpoint.pathname === "/api/rule-share") {
      const events = new URL(endpoint.href);
      events.pathname = "/api/client/events";
      const response = await fetch(events.href, {method: "POST", credentials: "omit",
        redirect: "error", headers, signal: controller.signal});
      if (!response.ok || !(await response.json()).ok) throw new Error("事件上报失败");
      for (const host of reportedHosts) acknowledged.add(host);
      schedulePersist();
      delete headers["X-Client-Proxy-Hosts"];
      delete headers["X-Client-Event-Ids"];
    }
    try {
      res = await fetch(token ? endpoint.href : url, {
        redirect: "error",
        method: "GET",
        cache: "no-store",
        credentials: "omit",
        signal: controller.signal,
        headers
      });
    } catch (e) {
      if (e && e.name === "AbortError") throw new Error("请求超时（10 秒）");
      throw new Error("请求失败：" + String((e && e.message) || e));
    }
    const accept = (payload, etag) => {
      validateSharePayload(payload);
      for (const host of reportedHosts) if (failover.hosts.has(host)) acknowledged.add(host);
      if (reportedHosts.length) schedulePersist();
      return { payload, etag };
    };
    if (res.status === 304 && headers["If-None-Match"]) return {...accept(ruleShare.rules, ruleShare.etag), unchanged: true};
    if (!res.ok) throw new Error("接口返回 HTTP " + res.status);

    let text;
    try {
      text = await res.text();
    } catch (e) {
      if (e && e.name === "AbortError") throw new Error("读取响应超时（10 秒）");
      throw new Error("读取响应失败：" + String((e && e.message) || e));
    }
    if (!text || !text.trim()) throw new Error("接口没有返回内容");

    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new Error("接口返回的不是合法 JSON");
    }
    return accept(parsed, res.headers?.get?.("etag") || "");
  } finally {
    clearTimeout(timer);
  }
}

function validateSharePayload(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("接口返回格式不正确（应为包含 proxy 数组的对象）");
  }
  if (!Array.isArray(payload.proxy)) {
    throw new Error("接口返回的 proxy 字段不是数组");
  }
}

let ruleShareSyncChain = Promise.resolve();

function syncRuleShare(opts = {}) {
  const run = ruleShareSyncChain.then(
    () => doSyncRuleShare(opts),
    () => doSyncRuleShare(opts)
  );
  ruleShareSyncChain = run.then(() => undefined, () => undefined);
  return run;
}

async function doSyncRuleShare(opts = {}) {
  await configReady;
  await ruleShareReady;
  await stateReady;

  let config = await getConfig();
  const configuredUrl = normalizeRuleShareUrl(config.ruleShare && config.ruleShare.url);
  const link = splitShareLink(opts.url !== undefined ? opts.url : configuredUrl);
  const url = link.url;
  const original = await savedToken(url);
  const token = url ? (opts.token ?? (link.token || original)) : "";
  if (opts.persistUrl && (configuredUrl !== url || token !== original || !url)) {
    config.ruleShare = {url};
    await chrome.storage.local.set({config, shareCredential: token ? {url,token} : null});
  }

  if (!url) {
    const cleared = await clearRuleShareRules();
    return {
      ok: false,
      skipped: true,
      reason: "empty-url",
      error: "未配置分流规则地址",
      cleared,
      counts: { direct: 0, proxy: 0 },
      state: await getRuleShareState()
    };
  }

  // 配置变更、启动检查与 alarm 可能几乎同时触发，5 秒内同一地址只拉一次
  if (!opts.force && ruleShare.lastAttemptUrl === url &&
      ruleShare.lastAttemptAt && Date.now() - ruleShare.lastAttemptAt < 5000) {
    return {
      ok: !ruleShare.error,
      skipped: true,
      reason: "recent",
      error: ruleShare.error || "",
      counts: ruleShareCounts(),
      state: await getRuleShareState()
    };
  }

  ruleShare.lastAttemptUrl = url;
  ruleShare.lastAttemptAt = Date.now();
  ruleShare.error = "";

  let counts;
  try {
    const { payload, etag, unchanged } = await fetchRuleSharePayload(url, token);
    if ((await savedToken(url)) !== token && (opts.persistUrl || opts.url === undefined)) {
      return {ok:false, skipped:true, reason:"credential-changed", error:"共享密码已变更"};
    }
    if (unchanged && ruleShare.url === url && (await getConfig()).ruleShare.url === url) {
      ruleShare.fetchedAt = Date.now();
      await saveRuleShareState();
      return {ok: true, url, unchanged, counts: ruleShareCounts(), state: await getRuleShareState()};
    }
    validateSharePayload(payload);
    const sanitized = sanitizeShareRules(payload);
    counts = {
      direct: sanitized.rules.direct.length,
      proxy: sanitized.rules.proxy.length
    };

    // 拉取期间地址被清空了：这次结果是过期的，直接丢弃
    const latestConfig = await getConfig();
    if (url !== normalizeRuleShareUrl(latestConfig.ruleShare && latestConfig.ruleShare.url)) {
      return {
        ok: false,
        skipped: true,
        reason: "url-cleared",
        error: "规则地址已变更，已丢弃本次同步结果",
        counts: ruleShareCounts(),
        state: await getRuleShareState()
      };
    }

    ruleShare.etag = etag;
    ruleShare.rules = sanitized.rules;
    ruleShare.ignored = sanitized.ignored;
    ruleShare.url = url;
    ruleShare.fetchedAt = Date.now();
    ruleShare.error = "";
    setCompiledShareRules();
  } catch (e) {
    ruleShare.error = String((e && e.message) || e);
    await saveRuleShareState();
    notifyRuleShareChanged();
    return {
      ok: false,
      url,
      error: ruleShare.error,
      counts: ruleShareCounts(),
      state: await getRuleShareState()
    };
  }

  await saveRuleShareState();
  // 规则已经换新，PAC 写入失败不应被当成“同步失败”，否则界面会误报
  try {
    await applyProxy();
  } catch (e) {
    console.warn("[RuleShare] 应用同步规则失败:", e);
  }
  // 手动同步时地址是随请求一起保存的，storage 事件可能晚于这里，直接补齐定时任务
  await ensureRuleShareAlarm();
  notifyRuleShareChanged();

  return {
    ok: true,
    url,
    counts,
    ignored: ruleShare.ignored,
    fetchedAt: ruleShare.fetchedAt,
    state: await getRuleShareState()
  };
}

async function ensureRuleShareAlarm() {
  try {
    const alarm = await chrome.alarms.get(RULE_SHARE_ALARM);
    if (alarm) return;
    await chrome.alarms.create(RULE_SHARE_ALARM, {
      delayInMinutes: RULE_SHARE_INTERVAL_MIN,
      periodInMinutes: RULE_SHARE_INTERVAL_MIN
    });
  } catch (e) {
    console.warn("[RuleShare] 创建定时同步任务失败:", e);
  }
}

/* 让 alarm 与配置保持一致；首次配置地址时立即拉一次，之后交给 alarm。
 * 这里不加“正在执行”的短路：并发调用只会重复创建同一个 alarm，
 * 真正的拉取由 syncRuleShare 串行化并按时间去重。 */
async function reconcileRuleShare() {
  await configReady;
  await ruleShareReady;
  const config = await getConfig();
  const url = normalizeRuleShareUrl(config.ruleShare && config.ruleShare.url);

  if (!url) {
    try {
      await chrome.alarms.clear(RULE_SHARE_ALARM);
    } catch {
      /* ignore */
    }
    if (ruleShare.url || ruleShare.lastAttemptUrl ||
        ruleShare.rules.direct.length || ruleShare.rules.proxy.length) {
      await clearRuleShareRules();
    }
    return;
  }

  if (ruleShare.url && ruleShare.url !== url) await clearRuleShareRules();
  await ensureRuleShareAlarm();

  const missingRules = ruleShare.url !== url;
  const recentAttempt = ruleShare.lastAttemptUrl === url && ruleShare.lastAttemptAt &&
    Date.now() - ruleShare.lastAttemptAt < 30 * 1000;
  if (missingRules && !recentAttempt) {
    await syncRuleShare({ url, reason: "bootstrap" }).catch(() => {});
  }
}

/* ---------- 运行状态 ---------- */
/* 扩展不再学习分流规则：长期出口只来自本地配置（绕过列表 / 始终代理）
 * 和后端共享的 proxy 规则。下面的 hosts 只是“本次浏览器会话内直连经复核
 * 确认不可用，临时走 VPN 接管”的站点：
 *   - 只写 chrome.storage.session，刷新浏览器就消失，不写 config、不叫规则；
 *   - 由直连失败 / TLS 重置 / 响应签名不一致等运行时证据触发（见 docs/proxy-routing.md）；
 *   - 每次规则共享同步时作为 X-Client-Proxy-Hosts 报给后端，由后端决定怎么改规则。 */
const sessionArea = chrome.storage.session || chrome.storage.local;

const failover = {
  hosts: new Set(),        // 本次会话直连不可用、临时改走 VPN 的 host
  probing: new Set(),      // 正在通过 VPN 探测/复核的 host（临时加入 PAC 走代理）
  verifying: new Set(),    // 正在对照直连与代理响应的 host（复核期间仍走直连）
  cooldowns: new Map(),    // host -> 探测失败后允许再次尝试的时间（仅防抖，不决定长期路由）
  verifiedAt: new Map(),   // host -> 最近一次复核“直连可用”的时间（TTL 内不重复复核）
  activatedAt: new Map(),  // host -> 临时改走代理的时间（用于忽略迟到的直连错误）
  tabState: new Map(),     // tabId -> { state, host, url, message, ts }
  reloads: new Map()       // "tabId::host" -> 已自动重载次数
};

/* ---------- 快速切换（页面导航超时即切 VPN） ---------- */
const FAST_DEFAULT = { enabled: true, timeoutMs: 1200 };

const fastNav = {
  enabled: FAST_DEFAULT.enabled,
  timeoutMs: FAST_DEFAULT.timeoutMs,
  alwaysProxy: [],
  bypassList: [],
  includeSub: true,
  sharedProxy: []
};

const navTimers = new Map();        // requestId -> { timer, host, url, tabId, startedAt, kind }
const staleNavRequests = new Map();  // requestId -> ts（已超时切换，迟到的错误要忽略）
const tabMainHost = new Map();       // tabId -> 当前主文档 host
const subReloadPlan = new Map();     // tabId -> 待执行的恢复刷新
const subReloadAt = new Map();       // tabId -> 上次子资源触发刷新时间（限流）
const subReloadCount = new Map();    // tabId -> { count, first }（30 秒内最多 2 次）

/* 页面内资源类型：这些请求挂在已代理的页面上时，同样享受快速切换 */
const SUBRESOURCE_TYPES = new Set([
  "xmlhttprequest", "image", "media", "script", "stylesheet", "font", "object", "other", "sub_frame"
]);

/* 同时探测上限，避免一个页面几十个域名一起炸开 */
const MAX_CONCURRENT_PROBES = 4;

let connectivity = { at: 0, ok: false, known: false };
let connectivityInflight = null;

/* 直连断网验证：按顺序检测多个站点，避免断网/网络切换时误学代理 */
const CONNECTIVITY_URLS = ["https://www.baidu.com/", "https://www.qq.com/", "https://www.bing.com/"];
const CONNECTIVITY_CACHE_MS = 30 * 1000;
const CONNECTIVITY_FAILURE_CHECK_MAX_AGE_MS = 1000;

/* 直连可用性复核（对照后端 _direct_tls_ok / classify_auto_rule_host）：
 * 直连连续 3 次完整 HTTP(S) GET 都可用、且签名彼此一致，才算“直连可用”；
 * 代理最多试 2 次，取第一份可用响应和直连结果做签名对照。
 * 复核通过的 host 在 TTL 内不再重复探测（只存在内存里，SW 重启就清空）。 */
const DIRECT_VERIFY_TTL_MS = 300 * 1000;
const DIRECT_VERIFY_ATTEMPTS = 3;
const PROXY_VERIFY_ATTEMPTS = 2;
const DIRECT_VERIFY_ATTEMPT_DELAY_MS = 250;
const DIRECT_VERIFY_TIMEOUT_MS = 4000;
const PROBE_RESPONSE_READ_LIMIT = 65536;

function checkInternet(opts = {}) {
  const maxAgeRaw = Number(opts.maxAgeMs);
  const maxAge = Number.isFinite(maxAgeRaw) && maxAgeRaw >= 0
    ? maxAgeRaw
    : CONNECTIVITY_CACHE_MS;
  const now = Date.now();
  if (connectivity.known && now - connectivity.at < maxAge) {
    return Promise.resolve(connectivity.ok);
  }
  if (connectivityInflight) return connectivityInflight;

  connectivityInflight = (async () => {
    let ok = false;
    for (const url of CONNECTIVITY_URLS) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 1200);
      try {
        const res = await fetch(url, { method: "GET", credentials: "omit", cache: "no-store", signal: controller.signal });
        try {
          if (res && res.body) await res.body.cancel();
        } catch {
          /* ignore */
        }
        if (res && res.status >= 200 && res.status < 500) {
          ok = true;
          break;
        }
      } catch {
        /* 试下一个地址 */
      } finally {
        clearTimeout(timer);
      }
    }
    connectivity = { at: Date.now(), ok, known: true };
    connectivityInflight = null;
    return ok;
  })();

  return connectivityInflight;
}

const acknowledged = new Set();
const eventIds = new Map();
let lastAppliedSig = null;
let persistTimer = null;
let proxyLock = Promise.resolve();
let lastCleanup = 0;

const stateReady = (async () => {
  try {
    const { failoverState } = await sessionArea.get("failoverState");
    if (!failoverState) return;
    for (const h of failoverState.acknowledged || []) acknowledged.add(h);
    for (const [h,id] of failoverState.eventIds || []) eventIds.set(h,id);
    for (const h of failoverState.hosts || []) {
      if (h) failover.hosts.add(String(h).toLowerCase());
    }
    const now = Date.now();
    for (const [h, until] of failoverState.cooldowns || []) {
      if (until > now) failover.cooldowns.set(h, until);
    }
    for (const [h, at] of failoverState.activatedAt || []) {
      if (h && failover.hosts.has(String(h).toLowerCase())) {
        failover.activatedAt.set(String(h).toLowerCase(), Number(at) || now);
      }
    }
  } catch (e) {
    console.warn("[SmartProxy] 读取本次会话的临时代理状态失败:", e);
  }
})();

/* 存储被清空时补回默认配置，保证首次启动也有配置可读 */
const configReady = (async () => {
  try {
    const { config } = await chrome.storage.local.get("config");
    if (!config) {
      await chrome.storage.local.set({ config: clone(DEFAULT_CONFIG) });
    } else if (config.ruleShare?.url) {
      const link = splitShareLink(config.ruleShare.url);
      if (link.token) {
        config.ruleShare = {url:link.url};
        await chrome.storage.local.set({config, shareCredential:link});
      }
    }
  } catch (e) {
    console.warn("[Proxy] 初始化默认配置失败:", e);
  }
})();

function schedulePersist() {
  clearTimeout(persistTimer);
  persistTimer = setTimeout(() => {
    const now = Date.now();
    sessionArea.set({
      failoverState: {
        acknowledged: [...acknowledged].filter(h => failover.hosts.has(h)),
        eventIds: [...eventIds].filter(([h]) => failover.hosts.has(h)),
        hosts: [...failover.hosts],
        cooldowns: [...failover.cooldowns.entries()].filter(([, until]) => until > now),
        activatedAt: [...failover.activatedAt.entries()].filter(([h]) => failover.hosts.has(h))
      }
    }).catch(() => {});
  }, 150);
}

/* 清空“本次会话临时代理接管”的全部运行状态（浏览器启动/扩展安装/用户手动清除时） */
function clearAllFailoverState() {
  acknowledged.clear();
  eventIds.clear();
  failover.hosts.clear();
  failover.probing.clear();
  failover.verifying.clear();
  failover.cooldowns.clear();
  failover.verifiedAt.clear();
  failover.activatedAt.clear();
  failover.tabState.clear();
  failover.reloads.clear();
}

/* ---------- 代理写入串行化 ---------- */
function withProxyLock(task) {
  const run = proxyLock.then(task, task);
  proxyLock = run.then(() => undefined, () => undefined);
  return run;
}

async function setProxyValue(value, sig) {
  if (sig != null && sig === lastAppliedSig) return;
  await chrome.proxy.settings.set({ value, scope: "regular" });
  lastAppliedSig = sig;
}

async function clearProxyValue() {
  if (lastAppliedSig === "clear") return;
  await chrome.proxy.settings.clear({ scope: "regular" });
  lastAppliedSig = "clear";
}

/* ---------- PAC 生成 ---------- */
function schemeToPac(scheme) {
  const s = (scheme || "").toLowerCase();
  if (s === "socks5") return "SOCKS5"; // 注意：不是 SOCKS5H，避免远程 DNS 兼容问题
  if (s === "socks4") return "SOCKS4";
  if (s === "https") return "HTTPS";
  if (s === "http") return "PROXY";
  return "PROXY";
}

/* 引用规则的分流部分统一使用的代理：优先“VPN 代理”，否则用第一条启用规则 */
function resolveSharedProxy(config) {
  const af = config.autoFallback || {};
  if (isValidProxy(af.proxy)) return af.proxy;
  const first = (config.rules || []).find(r => r.enabled && isValidProxy(r.proxy));
  return first ? first.proxy : null;
}

/* 手动规则模式使用的 PAC
 * 匹配顺序：本地绕过 → 本地规则 → 引用规则的 proxy 部分 → 直连
 * （分流的请求要统一走 VPN，所以放在本地规则之后，不会抢走用户显式配置的规则。）
 */
function buildRulePac(config) {
  const rules = config.rules
    .filter(r => r.enabled)
    .map(r => ({
      pattern: r.pattern,
      proxy: `${schemeToPac(r.proxy.scheme)} ${r.proxy.host}:${r.proxy.port}`,
      name: r.name
    }));

  const proxyTarget = resolveSharedProxy(config);
  const sharedProxyString = proxyTarget
    ? `${schemeToPac(proxyTarget.scheme)} ${proxyTarget.host}:${proxyTarget.port}`
    : "";

  const lines = [];
  lines.push('var rules = ' + JSON.stringify(rules) + ';');
  lines.push('var bypassList = ' + JSON.stringify(config.bypassList || []) + ';');
  lines.push('var sharedProxy = ' + JSON.stringify(ruleShare.proxy) + ';');
  lines.push('var sharedProxyString = ' + JSON.stringify(sharedProxyString) + ';');
  lines.push('');
  lines.push('function matchPattern(url, pattern) {');
  lines.push('  var escaped = pattern.replace(/[.+?^$(){}|[\\]\\\\]/g, "\\\\$&");');
  lines.push('  var regex = new RegExp("^" + escaped.replace(/\\*/g, ".*") + "$");');
  lines.push('  return regex.test(url);');
  lines.push('}');
  lines.push('');
  lines.push('function isBypassed(host) {');
  lines.push('  for (var i = 0; i < bypassList.length; i++) {');
  lines.push('    var item = bypassList[i];');
  lines.push('    if (item === "<local>") {');
  lines.push('      if (/^[^.:]+$/.test(host) || host === "localhost") return true;');
  lines.push('    } else if (host === item || host.endsWith("." + item)) {');
  lines.push('      return true;');
  lines.push('    }');
  lines.push('  }');
  lines.push('  return false;');
  lines.push('}');
  lines.push('');
  appendSharedPacFunctions(lines);
  lines.push('');
  lines.push('function FindProxyForURL(url, host) {');
  lines.push('  host = String(host || "").toLowerCase();');
  lines.push('  var parsed = {};');
  lines.push('  var action = policyAction(host, parsed);');
  lines.push('  if (isBypassed(host) || action === "direct") return "DIRECT";');
  lines.push('  for (var i = 0; i < rules.length; i++) {');
  lines.push('    if (matchPattern(url, rules[i].pattern)) {');
  lines.push('      return rules[i].proxy;');
  lines.push('    }');
  lines.push('  }');
  lines.push('  if (sharedProxyString && (action === "proxy" || matchesShared(host, sharedProxy, parsed))) return sharedProxyString;');
  lines.push('  return "DIRECT";');
  lines.push('}');
  return lines.join('\n');
}

/* 智能按需模式使用的 PAC：
 *   - 本地绕过列表 → 直连
 *   - 本地 alwaysProxy + 引用规则的 proxy 部分 → VPN
 *   - hosts 是本次会话“直连经复核不可用、临时代理接管”的站点，其余一律直连
 */
function buildAutoPac(config, hosts) {
  const af = config.autoFallback || {};
  const p = af.proxy || {};
  const proxyString = `${schemeToPac(p.scheme)} ${p.host}:${p.port}`;
  const includeSubdomains = af.includeSubdomains !== false;
  const alwaysProxy = normalizeDomainList(af.alwaysProxy);

  const lines = [];
  lines.push('// Proxy Configurator - auto fallback PAC');
  lines.push('var proxyHosts = ' + JSON.stringify(hosts || []) + ';');
  lines.push('var alwaysProxy = ' + JSON.stringify(alwaysProxy) + ';');
  lines.push('var bypassList = ' + JSON.stringify(config.bypassList || []) + ';');
  lines.push('var sharedProxy = ' + JSON.stringify(ruleShare.proxy) + ';');
  lines.push('var proxyString = ' + JSON.stringify(proxyString) + ';');
  lines.push('var includeSubdomains = ' + (includeSubdomains ? 'true' : 'false') + ';');
  lines.push('');
  lines.push('function isBypassed(host) {');
  lines.push('  for (var i = 0; i < bypassList.length; i++) {');
  lines.push('    var item = bypassList[i];');
  lines.push('    if (item === "<local>") {');
  lines.push('      if (/^[^.:]+$/.test(host) || host === "localhost") return true;');
  lines.push('    } else if (host === item || host.slice(-(item.length + 1)) === "." + item) {');
  lines.push('      return true;');
  lines.push('    }');
  lines.push('  }');
  lines.push('  return false;');
  lines.push('}');
  lines.push('');
  lines.push('function matchesDomain(host, list) {');
  lines.push('  for (var i = 0; i < list.length; i++) {');
  lines.push('    var d = String(list[i]).toLowerCase();');
  lines.push('    if (!d) continue;');
  lines.push('    if (host === d) return true;');
  lines.push('    if (host.length > d.length && host.slice(-(d.length + 1)) === "." + d) return true;');
  lines.push('  }');
  lines.push('  return false;');
  lines.push('}');
  lines.push('');
  appendSharedPacFunctions(lines);
  lines.push('');
  lines.push('function FindProxyForURL(url, host) {');
  lines.push('  host = String(host || "").toLowerCase();');
  lines.push('  if (!host) return "DIRECT";');
  lines.push('  var parsed = {};');
  lines.push('  var action = policyAction(host, parsed);');
  lines.push('  if (isBypassed(host) || action === "direct") return "DIRECT";');
  lines.push('  if (matchesDomain(host, alwaysProxy)) return proxyString;');
  lines.push('  if (action === "proxy" || matchesShared(host, sharedProxy, parsed)) return proxyString;');
  lines.push('  for (var i = 0; i < proxyHosts.length; i++) {');
  lines.push('    var h = String(proxyHosts[i]).toLowerCase();');
  lines.push('    if (host === h) return proxyString;');
  lines.push('    if (includeSubdomains && host.length > h.length && host.slice(-(h.length + 1)) === "." + h) return proxyString;');
  lines.push('  }');
  lines.push('  return "DIRECT";');
  lines.push('}');
  return lines.join('\n');
}

/* ---------- 应用代理 ---------- */
async function applyAutoProxyLocked(config, extraHost) {
  if (JSON.stringify(await getConfig()) !== JSON.stringify(config)) return;
  const af = config.autoFallback || {};

  if (!isValidProxy(af.proxy)) {
    await clearProxyValue();
    scheduleBadgeRefresh();
    return;
  }

  for (const [host, at] of failover.activatedAt) {
    if (Date.now() - at < 30 * 60 * 1000) continue;
    failover.hosts.delete(host);
    failover.activatedAt.delete(host);
    acknowledged.delete(host);
    eventIds.delete(host);
    schedulePersist();
  }
  if (!failover.hosts.size) await chrome.alarms.clear("expireFailover");
  const hosts = new Set(failover.hosts);
  // 所有“正在探测”的 host 也要临时纳入 PAC，否则并发探测时后写的会覆盖先写的
  for (const h of failover.probing) hosts.add(h);
  if (extraHost) hosts.add(String(extraHost).toLowerCase());
  const list = [...hosts].sort();
  const always = normalizeDomainList(af.alwaysProxy);

  // 没有临时接管的站点、没有“始终代理”域名、也没有同步来的 proxy 规则时才真正直连
  if (list.length === 0 && always.length === 0 && ruleShare.proxy.length === 0 && !ruleShare.policy?.length) {
    await setProxyValue({ mode: "direct" }, "direct");
    scheduleBadgeRefresh();
    return;
  }

  const data = buildAutoPac(config, list);
  await setProxyValue(
    { mode: "pac_script", pacScript: { data, mandatory: false } },
    "pac:" + data
  );
  scheduleBadgeRefresh();
}

async function applyProxyLocked(config) {
  if (!config.enabled) {
    await clearProxyValue();
    scheduleBadgeRefresh();
    return;
  }

  if (config.mode === "auto_fallback") {
    if (config.autoFallback && config.autoFallback.enabled === false) {
      await clearProxyValue();
      scheduleBadgeRefresh();
      return;
    }
    await applyAutoProxyLocked(config);
    return;
  }

  try {
    let proxyConfig;

    if (config.mode === "pac_script") {
      proxyConfig = {
        mode: "pac_script",
        pacScript: { data: buildRulePac(config), mandatory: false }
      };
    } else if (config.mode === "fixed_servers") {
      const first = (config.rules || []).find(r => r.enabled);
      if (!first) {
        // 没有启用的规则时退回直连，避免写入非法的 fixed_servers 配置
        await setProxyValue({ mode: "direct" }, "manual:direct");
        scheduleBadgeRefresh();
        return;
      }
      proxyConfig = {
        mode: "fixed_servers",
        rules: {
          singleProxy: {
            scheme: first.proxy.scheme,
            host: first.proxy.host,
            port: first.proxy.port
          },
          bypassList: config.bypassList || []
        }
      };
    } else if (config.mode === "auto_detect") {
      proxyConfig = { mode: "auto_detect" };
    } else {
      proxyConfig = { mode: "system" };
    }

    await setProxyValue(proxyConfig, "manual:" + JSON.stringify(proxyConfig));
    scheduleBadgeRefresh();
  } catch (e) {
    console.error("[Proxy] 设置失败:", e);
    scheduleBadgeRefresh();
  }
}

async function applyProxy() {
  await stateReady;
  await configReady;
  await ruleShareReady;
  const config = await getConfig();
  const af = config.autoFallback || {};
  const fs = af.fastSwitch || {};

  // 缓存给同步的 webRequest 监听用（onBeforeRequest 不能 await）
  const autoActive = !!config.enabled && config.mode === "auto_fallback" && af.enabled !== false;
  fastNav.enabled = autoActive && fs.enabled !== false;
  const ft = Number(fs.directTimeoutMs);
  fastNav.timeoutMs = Number.isFinite(ft) && ft >= 300 ? Math.min(10000, ft) : FAST_DEFAULT.timeoutMs;
  fastNav.alwaysProxy = normalizeDomainList(af.alwaysProxy);
  fastNav.bypassList = config.bypassList || [];
  fastNav.includeSub = af.includeSubdomains !== false;
  fastNav.sharedProxy = ruleShare.proxy;

  return withProxyLock(() => applyProxyLocked(config));
}

/* 图标徽标按“标签页”显示：只有当前标签页真的在走代理时才标记 */
const BADGE_STYLES = {
  off: { text: "", color: "#9e9e9e" },
  on: { text: "ON", color: "#4caf50" },
  vpn: { text: "VPN", color: "#4caf50" },
  probing: { text: "…", color: "#ff9800" },
  err: { text: "ERR", color: "#e53935" }
};

function applyTabBadge(tabId, kind) {
  const v = BADGE_STYLES[kind] || BADGE_STYLES.off;
  try {
    const p1 = chrome.action.setBadgeText({ text: v.text, tabId });
    if (p1 && p1.catch) p1.catch(() => {});
    const p2 = chrome.action.setBadgeBackgroundColor({ color: v.color, tabId });
    if (p2 && p2.catch) p2.catch(() => {});
  } catch {
    /* 标签页可能已经关闭 */
  }
}

/* 判断某个标签页当前是否处于“代理生效”的状态 */
function badgeKindForTab(tab, config, includeSub, af) {
  const url = (tab && tab.url) || "";
  if (!url || !/^https?:/i.test(url)) return "off";
  const host = safeHost(url);

  if (config.mode === "auto_fallback") {
    if (af.enabled === false) return "off";
    if (!isValidProxy(af.proxy)) return "err";
    if (host && isBypassed(host, config.bypassList)) return "off";
    if (host && (failover.probing.has(host) || failover.verifying.has(host))) return "probing";
    if (host && (isAlwaysProxied(host, af.alwaysProxy) || isSharedProxiedHost(host) || isDirectFailoverHost(host, includeSub))) return "vpn";
    return "off"; // 默认直连：不显示任何代理标识
  }

  if (config.mode === "pac_script") {
    const res = matchRule(url, config, []);
    return res && res.matched ? "on" : "off";
  }

  if (config.mode === "fixed_servers") {
    const first = (config.rules || []).find(r => r.enabled);
    if (!first) return "off";
    return host && isBypassed(host, config.bypassList) ? "off" : "on";
  }

  return "on"; // auto_detect / system
}

async function refreshTabBadges() {
  const config = await getConfig();
  const af = config.autoFallback || {};
  const includeSub = af.includeSubdomains !== false;

  let tabs;
  try {
    tabs = await chrome.tabs.query({});
  } catch {
    return;
  }

  for (const tab of tabs) {
    if (tab.id == null) continue;
    const kind = config.enabled ? badgeKindForTab(tab, config, includeSub, af) : "off";
    applyTabBadge(tab.id, kind);
  }
}

let badgeTimer = null;
function scheduleBadgeRefresh() {
  clearTimeout(badgeTimer);
  badgeTimer = setTimeout(() => {
    refreshTabBadges().catch(() => {});
  }, 120);
}

/* ---------- 探测 ---------- */
function buildProbeCandidates(failedUrl, host) {
  const parsed = safeUrl(failedUrl);
  const fallbackOrigin = `https://${host}`;
  const origin = parsed && (parsed.protocol === "http:" || parsed.protocol === "https:")
    ? parsed.origin
    : fallbackOrigin;

  const list = [origin + "/"];
  if (parsed) {
    const copy = new URL(parsed.origin + parsed.pathname);
    copy.hash = "";
    list.push(copy.href);
  }
  list.push((origin.startsWith("https:") ? "http://" : "https://") + host + "/");

  const seen = new Set();
  return list.filter(u => {
    if (!u || seen.has(u)) return false;
    seen.add(u);
    return true;
  });
}

/* 响应签名对照（参考后端 auto-learning-rules.md 的 _https_fetch_signature /
 * _response_signature_matches / _probe_response_usable）：
 * 只读响应头 + 最多 64KiB body，用来区分“真正的站点响应”和“网关拦截页 / 地区门户”。 */
function normalizeSignatureUrl(rawUrl) {
  const u = safeUrl(rawUrl);
  if (!u) return "";
  u.hash = "";
  u.search = "";
  return u.href;
}

async function readBodyLength(res) {
  if (!res || !res.body) return 0;
  let total = 0;
  try {
    const reader = res.body.getReader();
    try {
      while (total < PROBE_RESPONSE_READ_LIMIT) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) total = Math.min(PROBE_RESPONSE_READ_LIMIT, total + value.byteLength);
      }
    } finally {
      try { await reader.cancel(); } catch { /* ignore */ }
    }
    return total;
  } catch {
    return -1;
  }
}

async function fetchSignature(url, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.max(1000, timeoutMs));
  try {
    const res = await fetch(url, {
      method: "GET",
      cache: "no-store",
      credentials: "omit",
      redirect: "follow",
      signal: controller.signal,
      headers: { "Cache-Control": "no-cache", "Accept": "*/*" }
    });
    const rawContentType = res.headers && res.headers.get
      ? (res.headers.get("content-type") || "")
      : "";
    const sig = {
      status: Number(res.status) || 0,
      // 后端比较的是 Location 头；浏览器里跨源跳转只能看到最终 URL，
      // 因此这里把去掉 query/hash 的最终 URL 作为 location 的等价签名。
      location: normalizeSignatureUrl(res.url || url),
      content_type: rawContentType.split(";")[0].trim().toLowerCase(),
      body_len: 0
    };
    sig.body_len = await readBodyLength(res);
    if (sig.body_len < 0) return null;
    return sig;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function probeResponseUsable(sig) {
  return !!sig && Number(sig.status) > 0 && Number(sig.status) < 500;
}

function responseSignatureMatches(a, b, checkBody = true) {
  if (!a || !b) return false;
  if (Number(a.status) !== Number(b.status)) return false;
  if ((a.location || "") !== (b.location || "")) return false;
  if ((a.content_type || "") !== (b.content_type || "")) return false;
  if (checkBody) {
    const la = Number(a.body_len) || 0;
    const lb = Number(b.body_len) || 0;
    // 一边是很小的拦截/门户页，另一边是正常大页面，说明直连拿到的不是真站点。
    if (Math.max(la, lb) >= 4096 && Math.min(la, lb) < Math.max(la, lb) * 0.25) {
      return false;
    }
  }
  return true;
}

async function probeCandidates(candidates, totalTimeoutMs) {
  const deadline = Date.now() + Math.max(1000, totalTimeoutMs);
  for (const url of candidates) {
    const remain = deadline - Date.now();
    if (remain < 300) break;
    const sig = await fetchSignature(url, Math.min(remain, 6000));
    if (probeResponseUsable(sig)) return true;
  }
  return false;
}

/* 调用方必须已经持有 proxyLock */
async function runProbeLocked(config, host, failedUrl) {
  await applyAutoProxyLocked(config, host);
  // 给 Chrome 一点时间把新的 PAC 应用到网络栈
  await sleep(120);
  return probeCandidates(
    buildProbeCandidates(failedUrl, host),
    (config.autoFallback && config.autoFallback.timeoutMs) || 8000
  );
}

/* 是否在本次会话的“直连失败临时接管”列表里（不是持久化的分流规则） */
function isDirectFailoverHost(host, includeSubdomains) {
  if (!host) return false;
  const h = host.toLowerCase();
  for (const p of failover.hosts) {
    if (h === p) return true;
    if (includeSubdomains && h.length > p.length && h.endsWith("." + p)) return true;
  }
  return false;
}

function clearFailoverHost(host, includeSubdomains) {
  let removed = false;
  const h = String(host || "").toLowerCase();
  for (const p of [...failover.hosts]) {
    if (h === p || (includeSubdomains && h.length > p.length && h.endsWith("." + p))) {
      acknowledged.delete(p);
      eventIds.delete(p);
      failover.hosts.delete(p);
      failover.activatedAt.delete(p);
      failover.verifiedAt.delete(p);
      removed = true;
    }
  }
  return removed;
}

function sameOrSubdomain(host, domain) {
  if (!host || !domain) return false;
  const h = host.toLowerCase();
  const d = domain.toLowerCase();
  return h === d || h.endsWith("." + d);
}

function markDirectVerified(host, now = Date.now()) {
  const h = String(host || "").toLowerCase();
  if (h) failover.verifiedAt.set(h, now);
}

function isDirectVerified(host, now = Date.now()) {
  const at = failover.verifiedAt.get(String(host || "").toLowerCase()) || 0;
  return at > 0 && now - at < DIRECT_VERIFY_TTL_MS;
}

function setTabState(tabId, state, host, url, message) {
  if (tabId == null) return;
  failover.tabState.set(tabId, {
    state,
    host: host || "",
    url: url || "",
    message: message || "",
    ts: Date.now()
  });
}

function notifyPopup() {
  try {
    const p = chrome.runtime.sendMessage({ type: "smartStateChanged" });
    if (p && typeof p.catch === "function") p.catch(() => {});
  } catch {
    /* popup 未打开时忽略 */
  }
}

/* 直连不可用的 host 进入“本次会话临时代理接管”：不写 config、不生成规则，
 * 同步共享规则时作为 X-Client-Proxy-Hosts 报给后端，由后端决定长期分流。 */
let ruleShareReportTimer = null;
function scheduleRuleShareReport() {
  if (ruleShareReportTimer) return;
  ruleShareReportTimer = setTimeout(() => {
    ruleShareReportTimer = null;
    syncRuleShare({ reason: "direct-failure", force: true }).catch(() => {});
  }, 800);
}

async function activateFailover(tabId, url, host, config, opts = {}) {
  const af = config.autoFallback || {};
  if (JSON.stringify(await getConfig()) !== JSON.stringify(config) || isBypassed(host, config.bypassList)) return;
  if (opts.manual) acknowledged.add(host);
  else acknowledged.delete(host);
  eventIds.delete(host);
  failover.hosts.add(host);
  failover.activatedAt.set(host, Date.now());
  if (!await chrome.alarms.get("expireFailover")) await chrome.alarms.create("expireFailover", {periodInMinutes: 5});
  failover.cooldowns.delete(host);
  failover.verifiedAt.delete(host);
  schedulePersist();
  // 把 host 真正写进 PAC（activateFailover 的调用方已经结束了 probing 阶段）
  await withProxyLock(() => applyAutoProxyLocked(config));
  if (tabId != null) setTabState(tabId, "proxied", host, url);
  scheduleBadgeRefresh();
  notifyPopup();
  if (!opts.manual) scheduleRuleShareReport();
  if (opts.reload) {
    await reloadTabForHost(tabId, url, host, af, { fromTimeout: !!opts.fromTimeout });
  } else if (opts.fromSubresource) {
    // 临时代理了一个资源域名后，把还卡着的页面刷一次，让资源重新走代理取回
    maybeReloadAfterSubresource(tabId);
  }
}

/* 对照后端 classify_auto_rule_host 的完整分类：
 *   直连连续 3 次可用且签名一致 + 代理签名相同（或代理不可用） => direct
 *   直连可用但和代理响应明显不同（拦截页/地区门户/假直连成功）  => proxy
 *   直连不可用但代理可用                                        => proxy
 *   两边都不可用                                                => invalid（不改出口）
 *
 * 直连请求在 host 未加入 probing 时发起，所以走直连；
 * 代理请求前把 host 临时加入 probing，让 applyAutoProxyLocked 把它并入 PAC。 */
async function verifyDirectHost(tabId, url, host, opts = {}) {
  if (!host) return { ok: false, reason: "no-host", host };
  const config = await getConfig();
  const af = config.autoFallback || {};
  const includeSub = af.includeSubdomains !== false;

  if (!config.enabled || config.mode !== "auto_fallback" || af.enabled === false) {
    return { ok: false, reason: "disabled", host };
  }
  if (!isValidProxy(af.proxy)) return { ok: false, reason: "no-proxy", host };
  if (isBypassed(host, config.bypassList)) return { ok: false, reason: "bypassed", host };
  if (isAlwaysProxied(host, af.alwaysProxy) || isSharedProxiedHost(host)) {
    return { ok: true, reason: "always", host };
  }
  if (isDirectFailoverHost(host, includeSub)) {
    return { ok: true, reason: "already", host };
  }
  if (failover.verifying.has(host) || failover.probing.has(host)) {
    return { ok: false, reason: "busy", host };
  }
  if (failover.verifying.size >= MAX_CONCURRENT_PROBES) {
    return { ok: false, reason: "busy", host };
  }
  if ((failover.cooldowns.get(host) || 0) > Date.now()) {
    return { ok: false, reason: "cooldown", host };
  }
  if (!(await checkInternet({ maxAgeMs: CONNECTIVITY_FAILURE_CHECK_MAX_AGE_MS }))) {
    return { ok: false, reason: "offline", host };
  }

  failover.verifying.add(host);
  let result = "invalid";
  try {
    setTabState(tabId, "probing", host, url);
    notifyPopup();
    scheduleBadgeRefresh();

    // 1) 直连侧：连续 3 次完整 HTTP(S) GET（HTTPS 时证书由浏览器校验）
    const directSigs = [];
    let directOk = true;
    for (let i = 0; i < DIRECT_VERIFY_ATTEMPTS; i++) {
      const sig = await fetchSignature(url, DIRECT_VERIFY_TIMEOUT_MS);
      if (!probeResponseUsable(sig)) {
        directOk = false;
        break;
      }
      directSigs.push(sig);
      if (i + 1 < DIRECT_VERIFY_ATTEMPTS) await sleep(DIRECT_VERIFY_ATTEMPT_DELAY_MS);
    }
    if (directOk) {
      for (const sig of directSigs.slice(1)) {
        if (!responseSignatureMatches(directSigs[0], sig, false)) {
          directOk = false;
          break;
        }
      }
    }

    // 2) 代理侧：临时把 host 并入 PAC，最多试 2 次，取第一份可用签名
    failover.probing.add(host);
    await withProxyLock(() => applyAutoProxyLocked(config));
    await sleep(120);
    let proxySig = null;
    for (let i = 0; i < PROXY_VERIFY_ATTEMPTS; i++) {
      const sig = await fetchSignature(url, DIRECT_VERIFY_TIMEOUT_MS);
      if (probeResponseUsable(sig)) {
        proxySig = sig;
        break;
      }
      if (i + 1 < PROXY_VERIFY_ATTEMPTS) await sleep(DIRECT_VERIFY_ATTEMPT_DELAY_MS);
    }

    if (directOk) {
      if (!proxySig) result = "direct";
      else if (directSigs.every(sig => responseSignatureMatches(sig, proxySig))) result = "direct";
      else result = "proxy";
    } else if (proxySig) {
      result = "proxy";
    }
  } catch {
    result = "invalid";
  } finally {
    failover.probing.delete(host);
    failover.verifying.delete(host);
    try {
      await withProxyLock(() => applyAutoProxyLocked(config));
    } catch {
      /* ignore */
    }
  }

  if (result === "proxy") {
    await activateFailover(tabId, url, host, config, {
      reload: opts.reload,
      fromTimeout: opts.fromTimeout,
      fromSubresource: opts.fromSubresource
    });
    return { ok: true, host, route: "proxy" };
  }
  if (result === "direct") {
    markDirectVerified(host);
    failover.cooldowns.delete(host);
    if (tabId != null) setTabState(tabId, "direct", host, url);
    scheduleBadgeRefresh();
    notifyPopup();
    return { ok: true, host, route: "direct" };
  }

  const until = Date.now() + (af.cooldownMs || 60 * 1000);
  failover.cooldowns.set(host, until);
  schedulePersist();
  setTabState(tabId, "failed", host, url, "直连与 VPN 均不可用，无法判定");
  scheduleBadgeRefresh();
  notifyPopup();
  return { ok: false, reason: "invalid", host, cooldownUntil: until };
}

/* 直连连接失败 / 导航超时后的探测：确认代理真的能拿到可用响应（status < 500），
 * 能才把 host 纳入本次会话的临时代理接管。 */
async function probeAndFailover(tabId, failedUrl, host, opts = {}) {
  if (!host) return { ok: false, reason: "no-host", host };
  const parsedFailed = safeUrl(failedUrl);
  if (!parsedFailed || (parsedFailed.protocol !== "http:" && parsedFailed.protocol !== "https:")) {
    return { ok: false, reason: "unsupported", host };
  }
  if (failover.probing.has(host) || failover.verifying.has(host)) {
    return { ok: false, reason: "busy", host };
  }
  if (failover.probing.size >= MAX_CONCURRENT_PROBES) {
    return { ok: false, reason: "busy", host };
  }

  const config = await getConfig();
  const af = config.autoFallback || {};
  const includeSub = af.includeSubdomains !== false;
  if (!config.enabled || config.mode !== "auto_fallback" || af.enabled === false) {
    return { ok: false, reason: "disabled", host };
  }
  if (!isValidProxy(af.proxy)) return { ok: false, reason: "no-proxy", host };
  if (isBypassed(host, config.bypassList)) return { ok: false, reason: "bypassed", host };
  if (isAlwaysProxied(host, af.alwaysProxy) || isSharedProxiedHost(host)) {
    return { ok: true, reason: "always", host };
  }
  if (isDirectFailoverHost(host, includeSub)) return { ok: true, reason: "already", host };

  const cooldownUntil = failover.cooldowns.get(host) || 0;
  if (!opts.force && cooldownUntil > Date.now()) {
    return { ok: false, reason: "cooldown", host, cooldownUntil };
  }
  if (!opts.force &&
      !(await checkInternet({ maxAgeMs: CONNECTIVITY_FAILURE_CHECK_MAX_AGE_MS }))) {
    // 断网/网络切换期间的失败不能算站点直连不可用
    return { ok: false, reason: "offline", host };
  }

  failover.probing.add(host);
  setTabState(tabId, "probing", host, failedUrl);
  notifyPopup();

  let ok = false;
  let probeError = null;
  try {
    // 把该 host 临时并入 PAC（probing 也会被 applyAutoProxyLocked 纳入），
    // 只在这一小段持锁，多个域名可以并发探测
    await withProxyLock(() => applyAutoProxyLocked(config));
    await sleep(120); // 给 Chrome 一点时间把新 PAC 应用到网络栈
    ok = await probeCandidates(
      buildProbeCandidates(failedUrl, host),
      af.timeoutMs || 8000
    );
  } catch (e) {
    probeError = e;
    ok = false;
  } finally {
    failover.probing.delete(host);
    try {
      await withProxyLock(() => applyAutoProxyLocked(config));
    } catch {
      /* ignore */
    }
  }

  if (ok) {
    await activateFailover(tabId, failedUrl, host, config, {
      manual: !!opts.force,
      reload: opts.reload,
      fromTimeout: opts.fromTimeout,
      fromSubresource: opts.fromSubresource
    });
    return { ok: true, host };
  }

  const until = Date.now() + (af.cooldownMs || 60 * 1000);
  failover.cooldowns.set(host, until);
  schedulePersist();
  setTabState(
    tabId,
    "failed",
    host,
    failedUrl,
    probeError ? String(probeError.message || probeError) : "VPN 探测未通过"
  );
  scheduleBadgeRefresh();
  notifyPopup();
  return {
    ok: false,
    reason: "probe-failed",
    host,
    cooldownUntil: until,
    error: probeError ? String(probeError.message || probeError) : null
  };
}

async function reloadTabForHost(tabId, failedUrl, host, af, opts = {}) {
  const maxReloads = Math.max(0, Number(af.maxAutoReloads ?? 2));
  const key = `${tabId}::${host}`;
  const count = failover.reloads.get(key) || 0;
  if (count >= maxReloads) return false;
  failover.reloads.set(key, count + 1);

  let tab;
  try {
    tab = await chrome.tabs.get(tabId);
  } catch {
    return false;
  }

  const current = tab.url || "";
  const pending = tab.pendingUrl || "";
  const isErrorPage = current.startsWith("chrome-error://");
  const same = stripHash(pending || current) === stripHash(failedUrl);

  // 快速切换通道：页面还在导航到同一个目标才重载，
  // 避免把“只是加载慢、但已经加载完”的站点强行刷一遍
  if (opts.fromTimeout) {
    if (tab.status !== "loading") return false;
    if (!same) return false;
    try {
      await chrome.tabs.update(tabId, { url: failedUrl });
      return true;
    } catch {
      return false;
    }
  }

  // 探测期间用户已经切到别的页面，就不要把它拽回来
  if (!isErrorPage && !same) return false;

  try {
    if (isErrorPage) {
      await chrome.tabs.update(tabId, { url: failedUrl });
    } else {
      await chrome.tabs.reload(tabId);
    }
    return true;
  } catch {
    return false;
  }
}

/* ---------- 快速切换：导航开始计时，迟迟无响应就切 VPN ---------- */
function clearNavTimer(requestId) {
  const rec = navTimers.get(requestId);
  if (!rec) return;
  clearTimeout(rec.timer);
  navTimers.delete(requestId);
}

function onNavigationStart(details) {
  if (!details || details.tabId == null || details.tabId < 0) return;
  if (details.type && details.type !== "main_frame") return;
  if (!/^https?:/i.test(details.url || "")) return;

  const host = safeHost(details.url);
  if (!host) return;
  // 记住这个标签页的主文档域名，子资源判断“页面是否已走 VPN”要用
  tabMainHost.set(details.tabId, host);

  if (!fastNav.enabled) return;
  if (details.method && details.method !== "GET") return; // POST 不能重放
  // 本来就走代理 / 本来就不该走代理的，不用盯
  if (isBypassed(host, fastNav.bypassList)) return;
  if (isAlwaysProxied(host, fastNav.alwaysProxy)) return;
  if (matchesSharedHost(host, fastNav.sharedProxy)) return;
  if (isDirectFailoverHost(host, fastNav.includeSub)) return;

  clearNavTimer(details.requestId);
  const rec = {
    host,
    url: details.url,
    tabId: details.tabId,
    startedAt: Date.now(),
    timer: setTimeout(() => {
      onNavigationTimeout(details.requestId).catch(() => {});
    }, fastNav.timeoutMs)
  };
  navTimers.set(details.requestId, rec);

  // 与页面加载并行地确认“本机还有网”，结果缓存 30 秒
  checkInternet().catch(() => {});
}

async function onNavigationTimeout(requestId) {
  const rec = navTimers.get(requestId);
  if (!rec) return;
  navTimers.delete(requestId);

  const config = await getConfig();
  const af = config.autoFallback || {};
  const fs = af.fastSwitch || {};
  if (!config.enabled || config.mode !== "auto_fallback" || af.enabled === false) return;
  if (fs.enabled === false) return;
  if (!isValidProxy(af.proxy)) return;

  const host = rec.host;
  if (isBypassed(host, config.bypassList)) return;
  if (isAlwaysProxied(host, af.alwaysProxy) || isSharedProxiedHost(host)) return;
  if (isDirectFailoverHost(host, af.includeSubdomains !== false)) return;
  if (failover.probing.has(host) || failover.verifying.has(host)) return;
  if ((failover.cooldowns.get(host) || 0) > Date.now()) return;

  // 本机没网时切换 VPN 没有意义
  if (!(await checkInternet({ maxAgeMs: CONNECTIVITY_FAILURE_CHECK_MAX_AGE_MS }))) return;

  // 确认页面仍在导航到同一个目标
  let tab;
  try {
    tab = await chrome.tabs.get(rec.tabId);
  } catch {
    return;
  }
  if (tab.status !== "loading") return;
  const target = stripHash(rec.url);
  if (stripHash(tab.pendingUrl || "") !== target && stripHash(tab.url || "") !== target) return;

  // 标记这条请求：它稍后仍会以超时报错，不能用来判定“VPN 不可用”
  staleNavRequests.set(requestId, Date.now());

  await probeAndFailover(rec.tabId, rec.url, host, {
    reload: true,
    manual: false,
    fromTimeout: true
  });
}

/* 这个标签页的主文档是否已经在走 VPN */
function isTabProxied(tabId) {
  const h = tabMainHost.get(tabId);
  if (!h) return false;
  if (isAlwaysProxied(h, fastNav.alwaysProxy)) return true;
  if (matchesSharedHost(h, fastNav.sharedProxy)) return true;
  return isDirectFailoverHost(h, fastNav.includeSub);
}

/* 页面内的资源请求：主文档已在 VPN 上时，同样用短超时快速纳入代理 */
function onSubresourceStart(details) {
  if (!details || details.tabId == null || details.tabId < 0) return;
  if (!fastNav.enabled) return;
  if (!SUBRESOURCE_TYPES.has(details.type)) return;
  if (!/^https?:/i.test(details.url || "")) return;

  const host = safeHost(details.url);
  if (!host) return;
  if (isBypassed(host, fastNav.bypassList)) return;
  if (isAlwaysProxied(host, fastNav.alwaysProxy)) return;
  if (matchesSharedHost(host, fastNav.sharedProxy)) return;
  if (isDirectFailoverHost(host, fastNav.includeSub)) return;
  // 只有“这个页面本身已经走 VPN”时才把它的资源域名也纳入快速切换，
  // 避免普通直连页面里的慢资源被误判
  if (!isTabProxied(details.tabId)) return;

  clearNavTimer(details.requestId);
  navTimers.set(details.requestId, {
    host,
    url: details.url,
    tabId: details.tabId,
    startedAt: Date.now(),
    kind: "sub",
    timer: setTimeout(() => {
      onSubresourceTimeout(details.requestId).catch(() => {});
    }, Math.max(800, fastNav.timeoutMs))
  });
}

async function onSubresourceTimeout(requestId) {
  const rec = navTimers.get(requestId);
  if (!rec) return;
  navTimers.delete(requestId);

  const config = await getConfig();
  const af = config.autoFallback || {};
  if (!config.enabled || config.mode !== "auto_fallback" || af.enabled === false) return;
  if ((af.fastSwitch || {}).enabled === false) return;
  if (!isValidProxy(af.proxy)) return;

  const host = rec.host;
  if (isBypassed(host, config.bypassList)) return;
  if (isAlwaysProxied(host, af.alwaysProxy) || isSharedProxiedHost(host)) return;
  if (isDirectFailoverHost(host, af.includeSubdomains !== false)) return;
  if (failover.probing.has(host) || failover.verifying.has(host)) return;
  if ((failover.cooldowns.get(host) || 0) > Date.now()) return;
  if (!isTabProxied(rec.tabId)) return;
  if (!(await checkInternet({ maxAgeMs: CONNECTIVITY_FAILURE_CHECK_MAX_AGE_MS }))) return;

  staleNavRequests.set(requestId, Date.now());

  await probeAndFailover(rec.tabId, rec.url, host, {
    reload: false,
    manual: false,
    fromSubresource: true
  });
}

/* 临时接管新的资源域名后，把仍在加载的页面刷一次，让它重新走代理拿资源。
 * 否则那条卡住的请求会一直挂到超时，页面看起来“加载不完”。 */
function maybeReloadAfterSubresource(tabId) {
  if (tabId == null || tabId < 0) return;
  if (subReloadPlan.has(tabId)) return;
  if (Date.now() - (subReloadAt.get(tabId) || 0) < 5000) return; // 每个标签页 5 秒内最多一次

  // 30 秒滑窗内最多 2 次，防止被随机子域名的站点拖进刷新循环
  const now = Date.now();
  const rec = subReloadCount.get(tabId) || { count: 0, first: now };
  if (now - rec.first > 30000) {
    rec.count = 0;
    rec.first = now;
  }
  if (rec.count >= 2) return;

  const timer = setTimeout(async () => {
    subReloadPlan.delete(tabId);
    subReloadAt.set(tabId, now);
    rec.count += 1;
    subReloadCount.set(tabId, rec);
    try {
      const tab = await chrome.tabs.get(tabId);
      if (tab && tab.status === "loading") await chrome.tabs.reload(tabId);
    } catch {
      /* 标签页可能已关闭 */
    }
  }, 700);

  subReloadPlan.set(tabId, timer);
}

chrome.webRequest.onBeforeRequest.addListener(
  details => {
    try {
      onNavigationStart(details);
    } catch {
      /* ignore */
    }
  },
  { urls: ["<all_urls>"], types: ["main_frame"] }
);

chrome.webRequest.onBeforeRequest.addListener(
  details => {
    try {
      onSubresourceStart(details);
    } catch {
      /* ignore */
    }
  },
  { urls: ["<all_urls>"], types: Array.from(SUBRESOURCE_TYPES) }
);

const navDoneListener = details => {
  clearNavTimer(details.requestId);
};
chrome.webRequest.onResponseStarted.addListener(navDoneListener, { urls: ["<all_urls>"] });
chrome.webRequest.onCompleted.addListener(details => {
  clearNavTimer(details.requestId);
  if (details.type !== "main_frame") return;
  verifyDirectResponse(details).catch(e => {
    console.warn("[SmartProxy] 直连响应可用性复核出错:", e);
  });
}, { urls: ["<all_urls>"] });
chrome.webRequest.onBeforeRedirect.addListener(navDoneListener, { urls: ["<all_urls>"] });

/* ---------- webRequest 失败监听 ---------- */
function cleanupRuntimeMaps() {
  const now = Date.now();
  for (const [h, until] of failover.cooldowns) {
    if (until <= now) failover.cooldowns.delete(h);
  }
  for (const [h, at] of failover.verifiedAt) {
    if (now - at >= DIRECT_VERIFY_TTL_MS) failover.verifiedAt.delete(h);
  }
  for (const [id, ts] of staleNavRequests) {
    if (now - ts > 10 * 60 * 1000) staleNavRequests.delete(id);
  }
  for (const [id, rec] of navTimers) {
    if (now - rec.startedAt > 60 * 1000) clearNavTimer(id);
  }
}

/* 已经走代理的站点仍然连接失败：说明 VPN 对该站点没帮助，回退直连 */
async function handleProxiedFailure(details, host, config) {
  // 只处理主文档；子资源失败太容易误判
  if (details.type !== "main_frame") return;

  const af = config.autoFallback || {};
  const includeSub = af.includeSubdomains !== false;

  // “始终代理”域名和引用的分流规则来自静态配置，不做失败回退（否则会反复改写 PAC）
  if (isAlwaysProxied(host, af.alwaysProxy) || isSharedProxiedHost(host)) {
    setTabState(
      details.tabId,
      "failed",
      host,
      details.url,
      isSharedProxiedHost(host) && !isAlwaysProxied(host, af.alwaysProxy)
        ? "代理连接失败：该域名由「引用分流规则」设为走 VPN，请检查 VPN 是否可用"
        : "代理连接失败：该域名在「始终走代理」列表中，请检查 VPN 是否可用"
    );
    scheduleBadgeRefresh();
    notifyPopup();
    return;
  }

  const owner = [...failover.hosts].find(p =>
    p === host || (includeSub && host.length > p.length && host.endsWith("." + p))
  ) || host;

  // 刚提交代理时可能还有上一轮导航的迟到错误，忽略
  const since = failover.activatedAt.get(owner) || 0;
  if (Date.now() - since < 5000) return;

  clearFailoverHost(host, includeSub);
  failover.cooldowns.set(owner, Date.now() + (af.cooldownMs || 60 * 1000));
  schedulePersist();
  setTabState(details.tabId, "failed", host, details.url, "VPN 连不上该站点，已回退直连");
  scheduleBadgeRefresh();
  notifyPopup();
  await applyProxy();
}

async function handleRequestError(details) {
  if (!details || details.tabId == null || details.tabId < 0) return;
  if (!CONNECTIVITY_ERRORS.has(details.error)) return;
  if (SKIP_REQUEST_TYPES.has(details.type)) return;

  // 这条请求已经被“快速切换”主动放弃了，它稍后的超时是迟到的噪音，
  // 不能拿来判定代理是否可用（否则会把刚启用的站点又踢回直连）
  const stale = staleNavRequests.get(details.requestId);
  if (stale) {
    staleNavRequests.delete(details.requestId);
    return;
  }

  const now = Date.now();
  if (now - lastCleanup > 60 * 1000) {
    lastCleanup = now;
    cleanupRuntimeMaps();
  }

  const config = await getConfig();
  const af = config.autoFallback || {};

  if (!config.enabled || config.mode !== "auto_fallback" || af.enabled === false) return;
  if (!isValidProxy(af.proxy)) return;

  const parsed = safeUrl(details.url);
  if (!parsed || (parsed.protocol !== "http:" && parsed.protocol !== "https:")) return;

  const host = parsed.hostname.toLowerCase();
  if (!host) return;
  if (isBypassed(host, config.bypassList)) return;
  if (sameOrSubdomain(host, af.proxy.host)) return;

  if (isAlwaysProxied(host, af.alwaysProxy) || isSharedProxiedHost(host) ||
      isDirectFailoverHost(host, af.includeSubdomains !== false)) {
    await handleProxiedFailure(details, host, config);
    return;
  }
  if (failover.probing.has(host) || failover.verifying.has(host)) return;

  const cooldownUntil = failover.cooldowns.get(host) || 0;
  if (cooldownUntil > now) return;

  // 只处理主文档；页面本身已经在 VPN 上时，它的资源域名也可以临时接管
  const mainFrame = details.type === "main_frame";
  if (!mainFrame && !isTabProxied(details.tabId)) return;

  // 断网/网络切换期间的失败不作数，等网络恢复后再判断站点是否真的直连失败
  if (!(await checkInternet({ maxAgeMs: CONNECTIVITY_FAILURE_CHECK_MAX_AGE_MS }))) return;

  await probeAndFailover(details.tabId, details.url, host, {
    reload: mainFrame
  });
}

/* 主文档直连拿到了 HTTP 响应（2xx/3xx/403/404/5xx 都算）：不再凭状态码
 * 直接相信“直连成功”。按后端 classify_auto_rule_host 做直连 / 代理的响应签名
 * 对照：直连 3 次可用且一致、代理也一致 → 直连可用；直连可用但响应和代理明显
 * 不同（拦截页 / 地区门户 / 假直连成功）→ 临时走 VPN；直连不可用而代理可用 →
 * 临时走 VPN；两边都不可用 → 保持原出口。 */
async function verifyDirectResponse(details) {
  if (!details || details.tabId == null || details.tabId < 0) return;
  if (details.type !== "main_frame") return;
  if (!/^https?:/i.test(details.url || "")) return;

  const config = await getConfig();
  const af = config.autoFallback || {};
  if (!config.enabled || config.mode !== "auto_fallback" || af.enabled === false) return;
  if (!isValidProxy(af.proxy)) return;

  const parsed = safeUrl(details.url);
  if (!parsed || (parsed.protocol !== "http:" && parsed.protocol !== "https:")) return;
  const host = parsed.hostname.toLowerCase();
  if (!host) return;
  if (isBypassed(host, config.bypassList)) return;
  if (sameOrSubdomain(host, af.proxy.host)) return;

  // 已经在走代理（始终代理 / 后端共享规则 / 本次会话临时代理）的响应不是直连结果
  if (isAlwaysProxied(host, af.alwaysProxy) || isSharedProxiedHost(host) ||
      isDirectFailoverHost(host, af.includeSubdomains !== false)) {
    return;
  }
  if (failover.probing.has(host) || failover.verifying.has(host)) return;
  if ((failover.cooldowns.get(host) || 0) > Date.now()) return;

  if (details.method && details.method !== "GET") return;
  if (parsed.search || parsed.username || parsed.password) return;
  if (details.statusCode >= 200 && details.statusCode < 300 && !af.verifySuccessfulPages) return;
  // TTL 内已经复核为直连可用就复用结果；服务端 5xx 例外，需要重新对照
  if (isDirectVerified(host) && !(Number(details.statusCode) >= 500)) return;

  // 断网期间的失败不作数；只有本机还能上网时才算站点直连不可用
  if (!(await checkInternet({ maxAgeMs: CONNECTIVITY_FAILURE_CHECK_MAX_AGE_MS }))) return;

  return await verifyDirectHost(details.tabId, details.url, host, { reload: true });
}

chrome.webRequest.onErrorOccurred.addListener(
  details => {
    // 请求已经失败，不必再走“超时快速切换”
    clearNavTimer(details.requestId);
    handleRequestError(details).catch(e => {
      console.warn("[SmartProxy] 处理请求失败事件出错:", e);
    });
  },
  { urls: ["<all_urls>"] }
);

/* ---------- 状态查询 ---------- */
async function getSmartStatus(tabId) {
  await Promise.all([configReady, stateReady, ruleShareReady]);
  const config = await getConfig();
  const af = config.autoFallback || {};
  let tab;
  if (tabId == null) {
    [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    tabId = tab?.id;
  } else {
    tab = await chrome.tabs.get(tabId).catch(() => null);
  }

  // 导航尚未提交时，url 可能仍然指向新标签页或上一个站点。
  const url = tab?.pendingUrl || tab?.url || "";
  const parsedUrl = safeUrl(url);
  // 只有 HTTP(S) 页面才谈得上代理
  const host = parsedUrl && (parsedUrl.protocol === "http:" || parsedUrl.protocol === "https:")
    ? parsedUrl.hostname.toLowerCase()
    : "";
  const includeSub = af.includeSubdomains !== false;
  const bypassed = !!host && isBypassed(host, config.bypassList);
  const alwaysProxied = !!host && isAlwaysProxied(host, af.alwaysProxy);
  const sharedProxied = !!host && isSharedProxiedHost(host);
  const sessionProxied = !!host && isDirectFailoverHost(host, includeSub);
  const proxied = !bypassed && (alwaysProxied || sharedProxied || sessionProxied);
  const probing = !!host && (failover.probing.has(host) || failover.verifying.has(host));
  const cooldownUntil = host ? (failover.cooldowns.get(host) || 0) : 0;
  const rawState = tabId != null ? failover.tabState.get(tabId) : null;
  // 标签页当前页面已经变了，就不要再显示上一个站点的提示
  const st = rawState && rawState.host === host ? rawState : null;

  let state = "direct";
  if (!config.enabled) state = "off";
  else if (config.mode !== "auto_fallback") state = "manual";
  else if (af.enabled === false) state = "feature-off";
  else if (!isValidProxy(af.proxy)) state = "no-proxy";
  else if (!host) state = "unsupported";
  else if (bypassed) state = "bypass";
  else if (probing) state = "probing";
  else if (proxied) state = "proxied";
  else if (cooldownUntil > Date.now()) state = "failed";

  return {
    tabId: tabId == null ? null : tabId,
    url,
    host,
    state,
    canEnable: state === "direct" || state === "failed",
    canDisable: state === "proxied" && sessionProxied && !alwaysProxied && !sharedProxied,
    canTest: ["direct", "failed", "proxied"].includes(state),
    policyDirect: bypassed && policyAction(host) === "direct",
    proxied,
    alwaysProxied,          // 来自“始终代理”域名列表（不可从 popup 取消）
    sharedProxied,          // 来自引用的分流规则（分流部分，不可从 popup 取消）
    sessionProxied,         // 直连经复核不可用、本次会话临时走代理的站点（不持久化）
    probing,
    cooldownUntil,
    message: st ? st.message : "",
    messageTs: st ? st.ts : 0,
    mode: config.mode,
    enabled: config.enabled,
    featureEnabled: af.enabled !== false,
    proxy: af.proxy || null,
    alwaysProxy: normalizeDomainList(af.alwaysProxy),
    hosts: [...failover.hosts].sort()
  };
}

/* ---------- URL 匹配 ---------- */
function matchRule(url, config, proxyHosts) {
  let host;
  try {
    host = new URL(url).hostname.toLowerCase();
  } catch {
    return { matched: null, action: "DIRECT", reason: "URL 解析失败" };
  }

  if (isBypassed(host, config.bypassList)) {
    return { matched: null, action: "DIRECT", reason: "命中绕过列表" };
  }

  if (config.mode === "auto_fallback") {
    const af = config.autoFallback || {};
    const includeSub = af.includeSubdomains !== false;

    if (isAlwaysProxied(host, af.alwaysProxy)) {
      return {
        matched: { name: "始终代理", proxy: af.proxy },
        action: proxyToString(af.proxy),
        reason: "该域名在「始终走代理」列表中（不等连接失败）"
      };
    }

    if (isSharedProxiedHost(host)) {
      return {
        matched: { name: "引用规则·分流", proxy: af.proxy },
        action: proxyToString(af.proxy),
        reason: "命中引用分流规则的分流部分"
      };
    }

    const hit = (proxyHosts || []).some(p => {
      const h = String(p).toLowerCase();
      return host === h || (includeSub && host.length > h.length && host.endsWith("." + h));
    });
    if (hit) {
      return {
        matched: { name: "智能代理", proxy: af.proxy },
        action: proxyToString(af.proxy),
        reason: "该站点直连经复核不可用，本次会话临时走 VPN 代理"
      };
    }
    return {
      matched: null,
      action: "DIRECT",
      reason: "默认直连（连接失败时自动尝试 VPN）"
    };
  }

  for (const rule of config.rules) {
    if (!rule.enabled) continue;
    if (patternToRegex(rule.pattern).test(url)) {
      return {
        matched: rule,
        action: `${rule.proxy.scheme}://${rule.proxy.host}:${rule.proxy.port}`,
        reason: `命中规则「${rule.name}」`
      };
    }
  }

  if (isSharedProxiedHost(host)) {
    const sharedProxy = resolveSharedProxy(config);
    if (isValidProxy(sharedProxy)) {
      return {
        matched: { name: "引用规则·分流", proxy: sharedProxy },
        action: proxyToString(sharedProxy),
        reason: "命中引用分流规则的分流部分"
      };
    }
  }

  return { matched: null, action: "DIRECT", reason: "无规则命中，直连" };
}

/* ---------- 生命周期 ---------- */
chrome.runtime.onInstalled.addListener(async () => {
  try {
    const { config } = await chrome.storage.local.get("config");

    if (!config) {
      await chrome.storage.local.set({ config: clone(DEFAULT_CONFIG) });
    } else if (!config.autoFallback) {
      // 从旧版本升级：把智能按需代理打开，作为默认行为
      const migrated = migrateConfig(config);
      migrated.enabled = true;
      migrated.mode = "auto_fallback";
      await chrome.storage.local.set({ config: migrated });
    } else if (config.autoFallback.cooldownMs === 5 * 60 * 1000) {
      // 旧默认冷却 5 分钟太激进（探测失败后要等很久才会重试），升级时降到 60 秒
      const migrated = migrateConfig(config);
      migrated.autoFallback.cooldownMs = 60 * 1000;
      await chrome.storage.local.set({ config: migrated });
    }

    clearAllFailoverState();
    schedulePersist();
    await applyProxy();
  } catch (e) {
    console.error("[Proxy] 初始化失败:", e);
  }
});

chrome.runtime.onStartup.addListener(async () => {
  await stateReady;
  // 每次浏览器启动都回到“全部直连”，需要时再自动启用
  clearAllFailoverState();
  schedulePersist();
  try {
    await applyProxy();
  } catch (e) {
    console.warn("[Proxy] 启动应用代理失败:", e);
  }
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.shareCredential && changes.shareCredential.newValue &&
      changes.shareCredential.oldValue?.token !== changes.shareCredential.newValue.token &&
      changes.shareCredential.oldValue?.url === changes.shareCredential.newValue.url) {
    syncRuleShare({reason:"credential-change", force:true}).catch(console.warn);
  }
  if (area === "local" && changes.config) {
    const {oldValue, newValue} = changes.config;
    if (oldValue?.ruleShare?.url && oldValue.ruleShare.url !== newValue?.ruleShare?.url) {
      // 域名上报只属于原服务器。
      for (const host of failover.hosts) acknowledged.add(host);
      schedulePersist();
    }
    // 配置变了，旧的“直连已复核”结论不再可信，重新复核
    failover.verifiedAt.clear();
    applyProxy().catch(e => console.warn("[Proxy] 配置变更后应用失败:", e));
    reconcileRuleShare().catch(e => console.warn("[RuleShare] 配置变更后检查同步失败:", e));
  }
});

try {
  chrome.alarms.onAlarm.addListener(alarm => {
    if (alarm?.name === "expireFailover") {
      applyProxy().catch(console.warn);
      return;
    }
    if (!alarm || alarm.name !== RULE_SHARE_ALARM) return;
    // 每分钟的定时拉取是“必须尝试”的；force 只跳过几秒内的重复去重
    syncRuleShare({ reason: "alarm", force: true }).catch(e => {
      console.warn("[RuleShare] 定时同步失败:", e);
    });
  });
} catch (e) {
  console.warn("[RuleShare] 注册定时同步监听失败:", e);
}

chrome.tabs.onActivated.addListener(() => {
  scheduleBadgeRefresh();
});

chrome.tabs.onCreated.addListener(() => {
  scheduleBadgeRefresh();
});

chrome.tabs.onRemoved.addListener(tabId => {
  scheduleBadgeRefresh();
  failover.tabState.delete(tabId);
  tabMainHost.delete(tabId);
  subReloadAt.delete(tabId);
  subReloadCount.delete(tabId);
  const plan = subReloadPlan.get(tabId);
  if (plan) {
    clearTimeout(plan);
    subReloadPlan.delete(tabId);
  }
  const prefix = tabId + "::";
  for (const key of [...failover.reloads.keys()]) {
    if (key.startsWith(prefix)) failover.reloads.delete(key);
  }
  notifyPopup();
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (!changeInfo || !changeInfo.url) return;
  scheduleBadgeRefresh();
  const st = failover.tabState.get(tabId);
  if (st && st.host && st.host !== safeHost(changeInfo.url)) {
    failover.tabState.delete(tabId);
    notifyPopup();
  }
});

/* ---------- 消息接口 ---------- */
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      const type = msg && msg.type;

      if (type === "connTest") {
        const start = performance.now();
        try {
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), 10000);

          const res = await fetch(msg.url, {
            method: "GET",
            cache: "no-store",
            signal: controller.signal
          });
          clearTimeout(timer);

          const text = await res.text();
          sendResponse({
            ok: true,
            status: res.status,
            cost: Math.round(performance.now() - start),
            length: text.length,
            preview: text.slice(0, 300)
          });
        } catch (e) {
          sendResponse({
            ok: false,
            error: e.name === "AbortError" ? "请求超时 (10s)" : e.message,
            cost: Math.round(performance.now() - start)
          });
        }
        return;
      }

      if (type === "backendStatus") {
        sendResponse(await backendStatus(msg.tabId));
        return;
      }
      if (type === "getConfig") {
        await configReady;
        sendResponse(await getConfig());
        return;
      }

      if (type === "getDefaultConfig") {
        sendResponse(clone(DEFAULT_CONFIG));
        return;
      }

      if (type === "getRuleShareState") {
        sendResponse(await getRuleShareState());
        return;
      }

      if (type === "syncRuleShare") {
        const result = await syncRuleShare({
          url: msg.url,
          token: msg.token,
          persistUrl: msg.persist !== false,
          force: true,
          reason: "manual"
        });
        sendResponse(result);
        return;
      }

      if (type === "applyProxy") {
        await applyProxy();
        // 保存配置后顺手确认定时同步任务已创建（不阻塞保存结果）
        reconcileRuleShare().catch(e => console.warn("[RuleShare] 保存后检查同步失败:", e));
        sendResponse({ ok: true });
        return;
      }

      if (type === "matchUrl") {
        const config = await getConfig();
        sendResponse(matchRule(msg.url, config, [...failover.hosts]));
        return;
      }

      if (type === "matchActiveTab") {
        const config = await getConfig();
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!tab || !tab.url) {
          sendResponse({
            error: "无法获取当前标签页 URL",
            smart: await getSmartStatus(tab ? tab.id : undefined)
          });
          return;
        }
        const result = matchRule(tab.url, config, [...failover.hosts]);
        sendResponse({
          ...result,
          tabUrl: tab.url,
          tabId: tab.id,
          smart: await getSmartStatus(tab.id)
        });
        return;
      }

      if (type === "getSmartStatus") {
        sendResponse(await getSmartStatus(msg.tabId));
        return;
      }

      if (type === "getSmartHosts") {
        const config = await getConfig();
        sendResponse({
          hosts: [...failover.hosts].sort(),
          proxy: config.autoFallback ? config.autoFallback.proxy : null
        });
        return;
      }

      if (type === "removeSmartHost") {
        const config = await getConfig();
        const includeSub = config.autoFallback ? config.autoFallback.includeSubdomains !== false : true;
        const removed = clearFailoverHost(msg.host, includeSub);
        if (removed) {
          schedulePersist();
          await applyProxy();
          notifyPopup();
        }
        sendResponse({ ok: true, removed });
        return;
      }

      if (type === "clearSmartHosts") {
        const had = failover.hosts.size > 0;
        failover.hosts.clear();
        failover.cooldowns.clear();
        failover.activatedAt.clear();
        failover.verifiedAt.clear();
        failover.tabState.clear();
        schedulePersist();
        await applyProxy();
        notifyPopup();
        sendResponse({ ok: true, cleared: had });
        return;
      }

      if (type === "toggleSmartHost") {
        const status = await getSmartStatus(msg.tabId);
        const config = await getConfig();
        const includeSub = config.autoFallback ? config.autoFallback.includeSubdomains !== false : true;

        if (!status.host || !status.url) {
          sendResponse({ ok: false, error: "当前页面不是 HTTP(S) 页面，无法使用站点代理", status });
          return;
        }

        if (!(msg.enable ? status.canEnable : status.canDisable)) {
          sendResponse({ok:false, error:"站点状态已变化，请重新确认", status});
          return;
        }
        if (msg.enable) {
          const result = await probeAndFailover(status.tabId, status.url, status.host, {
            reload: true,
            manual: true,
            force: true
          });
          sendResponse({ ...result, status: await getSmartStatus(status.tabId) });
        } else {
          const removed = clearFailoverHost(status.host, includeSub);
          if (removed) {
            schedulePersist();
            await applyProxy();
            notifyPopup();
          }
          sendResponse({ ok: true, removed, status: await getSmartStatus(status.tabId) });
        }
        return;
      }

      if (type === "testSmartProxy") {
        const status = await getSmartStatus(msg.tabId);
        const config = await getConfig();

        if (!status.host || !status.url) {
          sendResponse({ ok: false, error: "当前页面不是 HTTP(S) 页面，无法使用站点代理" });
          return;
        }
        if (!status.canTest) {
          sendResponse({ ok: false, error: "当前站点无法执行代理测试", status });
          return;
        }
        if (!isValidProxy(config.autoFallback && config.autoFallback.proxy)) {
          sendResponse({ ok: false, error: "未配置 VPN 代理" });
          return;
        }

        const start = Date.now();
        let ok = false;
        let error = null;
        try {
          ok = await withProxyLock(async () => {
            try {
              return await runProbeLocked(config, status.host, status.url);
            } finally {
              await applyAutoProxyLocked(config);
            }
          });
        } catch (e) {
          error = String(e && e.message || e);
        }

        sendResponse({
          ok,
          host: status.host,
          cost: Date.now() - start,
          error,
          status: await getSmartStatus(status.tabId)
        });
        return;
      }

      sendResponse({ error: "未知消息类型: " + String(type) });
    } catch (e) {
      sendResponse({ error: String(e && e.message || e) });
    }
  })();

  return true; // 保持异步通道
});

/* ---------- 代理认证 ---------- */
try {
  chrome.webRequest.onAuthRequired.addListener(
    (details, callback) => {
      if (!details.isProxy) {
        callback({});
        return;
      }
      chrome.storage.local.get("config").then(({ config }) => {
        const auth = config && config.auth;
        const targets = config?.mode === "auto_fallback"
          ? (config.autoFallback?.enabled === false ? [] : [config.autoFallback?.proxy])
          : config?.mode === "fixed_servers" ? [config.rules?.find(r => r.enabled)?.proxy]
          : config?.mode === "pac_script" ? [...config.rules.filter(r => r.enabled).map(r => r.proxy), resolveSharedProxy(config)] : [];
        const allowed = config?.enabled && targets.some(p => p && details.challenger &&
          p.host.toLowerCase() === details.challenger.host.toLowerCase() &&
          Number(p.port) === Number(details.challenger.port));
        if (allowed && auth && auth.username) {
          callback({ authCredentials: { username: auth.username, password: auth.password } });
        } else {
          callback({});
        }
      }).catch(() => callback({}));
    },
    { urls: ["<all_urls>"] },
    ["asyncBlocking"]
  );
} catch (e) {
  console.warn("[Proxy] 注册代理认证监听失败:", e);
}

/* ---------- 启动 ---------- */
try {
  // 清掉旧版本留下的全局徽标，之后一律按标签页显示
  const p = chrome.action.setBadgeText({ text: "" });
  if (p && p.catch) p.catch(() => {});
} catch {
  /* ignore */
}
applyProxy().catch(e => console.warn("[Proxy] 启动时应用代理失败:", e));
reconcileRuleShare().catch(e => console.warn("[RuleShare] 启动时检查同步失败:", e));
scheduleBadgeRefresh();
