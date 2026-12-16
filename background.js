/* ============================================================
 * Proxy Configurator — background service worker
 *
 * 两种工作方式：
 *  1. 手动规则模式：pac_script / fixed_servers / auto_detect / system
 *  2. 智能按需模式：auto_fallback
 *     - 所有标签页默认直连（chrome.proxy 设为 direct）
 *     - webRequest.onErrorOccurred 发现连接失败后，临时通过配置的
 *       VPN 代理探测该站点
 *     - 探测成功 => 把该 host 加入代理列表，并自动重载标签页
 *     - 探测失败 => 回退直连，并进入冷却期，避免反复探测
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
    proxy: { scheme: "http", host: "127.0.0.1", port: 1080 },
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

/* 只有这些错误才认为是“连接层面失败”，值得尝试 VPN */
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
  "net::ERR_QUIC_PROTOCOL_ERROR"
]);

/* 这些请求类型失败通常不代表站点不可达，忽略 */
const SKIP_REQUEST_TYPES = new Set(["ping", "csp_report"]);

const HTTP_PROBE_FAIL_STATUS = new Set([407, 502, 503, 504]);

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

function ipv6GroupsInCidr(groups, netGroups, bits) {
  for (let i = 0; i < 8; i++) {
    const groupBits = bits - i * 16;
    if (groupBits <= 0) return true;
    if (groupBits >= 16) {
      if (groups[i] !== netGroups[i]) return false;
    } else {
      const mask = (0xFFFF << (16 - groupBits)) & 0xFFFF;
      if ((groups[i] & mask) !== (netGroups[i] & mask)) return false;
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

/* 校验并去重；返回 { rules: {direct, proxy}, ignored } */
function sanitizeShareRules(raw) {
  const source = raw && typeof raw === "object" ? raw : {};
  const out = { direct: [], proxy: [] };
  let ignored = 0;

  for (const key of ["direct", "proxy"]) {
    const list = Array.isArray(source[key]) ? source[key] : [];
    const seen = new Set();
    for (const item of list) {
      if (out[key].length >= RULE_SHARE_MAX_PER_LIST) {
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
      out[key].push(rule);
    }
    out[key].sort(compareShareRules);
  }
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
  ruleShare.direct = ruleShare.rules.direct.map(compileShareRule).filter(Boolean);
  ruleShare.proxy = ruleShare.rules.proxy.map(compileShareRule).filter(Boolean);
}

/* host 是否命中编译后的规则表 */
function matchesSharedHost(host, list) {
  if (!host) return false;
  const h = String(host).toLowerCase();
  let v6groups = null;
  let v6parsed = false;

  for (const r of list || []) {
    if (r[0] === "d") {
      if (h === r[1]) return true;
    } else if (r[0] === "s") {
      if (h === r[1] || (h.length > r[1].length && h.endsWith("." + r[1]))) return true;
    } else if (r[0] === "k") {
      if (h.indexOf(r[1]) >= 0) return true;
    } else if (r[0] === "i") {
      const ip = ipv4ToInt(h);
      if (ip == null) continue;
      const mask = r[2] === 0 ? 0 : (0xFFFFFFFF << (32 - r[2])) >>> 0;
      if (((ip & mask) >>> 0) === ((r[1] & mask) >>> 0)) return true;
    } else if (r[0] === "i6") {
      if (!v6parsed) {
        v6groups = parseIPv6ToGroups(h);
        v6parsed = true;
      }
      if (v6groups && ipv6GroupsInCidr(v6groups, r.slice(2), r[1])) return true;
    }
  }
  return false;
}

function isSharedDirectHost(host) {
  return matchesSharedHost(host, ruleShare.direct);
}

function isSharedProxiedHost(host) {
  return matchesSharedHost(host, ruleShare.proxy);
}

/* 生成 PAC 里使用的共享规则匹配函数（两个 PAC 共用） */
function appendSharedPacFunctions(lines) {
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
  lines.push('      if (groups[i] !== net[i]) return false;');
  lines.push('    } else {');
  lines.push('      var mask = (65535 << (16 - gb)) & 65535;');
  lines.push('      if ((groups[i] & mask) !== (net[i] & mask)) return false;');
  lines.push('    }');
  lines.push('  }');
  lines.push('  return true;');
  lines.push('}');
  lines.push('');
  lines.push('function matchesShared(host, list) {');
  lines.push('  var v6 = null;');
  lines.push('  var v6parsed = false;');
  lines.push('  for (var i = 0; i < list.length; i++) {');
  lines.push('    var r = list[i];');
  lines.push('    if (r[0] === "d") {');
  lines.push('      if (host === r[1]) return true;');
  lines.push('    } else if (r[0] === "s") {');
  lines.push('      if (host === r[1]) return true;');
  lines.push('      if (host.length > r[1].length && host.slice(-(r[1].length + 1)) === "." + r[1]) return true;');
  lines.push('    } else if (r[0] === "k") {');
  lines.push('      if (host.indexOf(r[1]) >= 0) return true;');
  lines.push('    } else if (r[0] === "i") {');
  lines.push('      var ip = ipToInt(host);');
  lines.push('      if (ip < 0) continue;');
  lines.push('      var bits = r[2];');
  lines.push('      var pow = Math.pow(2, 32 - bits);');
  lines.push('      if (Math.floor(ip / pow) === Math.floor(r[1] / pow)) return true;');
  lines.push('    } else if (r[0] === "i6") {');
  lines.push('      if (!v6parsed) { v6 = ipv6ToGroups(host); v6parsed = true; }');
  lines.push('      if (v6 && ipv6InCidr(v6, r[1], r.slice(2))) return true;');
  lines.push('    }');
  lines.push('  }');
  lines.push('  return false;');
  lines.push('}');
}

function normalizeRuleShareUrl(value) {
  return String(value == null ? "" : value).trim();
}

/* ---------- 同步状态持久化 ---------- */
const ruleShareReady = (async () => {
  try {
    const { [RULE_SHARE_STORAGE_KEY]: saved } = await chrome.storage.local.get(RULE_SHARE_STORAGE_KEY);
    if (!saved) return;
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
  const hadRules = ruleShare.rules.direct.length > 0 || ruleShare.rules.proxy.length > 0;
  const dirty = hadRules || ruleShare.url || ruleShare.lastAttemptUrl || ruleShare.fetchedAt || ruleShare.error;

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

async function fetchRuleSharePayload(url) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), RULE_SHARE_TIMEOUT_MS);
  try {
    let res;
    const headers = { "Accept": "application/json" };
    const reportedHosts = [...smart.hosts].sort()
      .slice(0, RULE_SHARE_MAX_REPORTED_HOSTS);
    if (reportedHosts.length > 0) {
      headers["X-Client-Proxy-Hosts"] = reportedHosts.join(",");
    }
    try {
      res = await fetch(url, {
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
    if (!res.ok) throw new Error("接口返回 HTTP " + res.status);

    let text;
    try {
      text = await res.text();
    } catch (e) {
      if (e && e.name === "AbortError") throw new Error("读取响应超时（10 秒）");
      throw new Error("读取响应失败：" + String((e && e.message) || e));
    }
    if (!text || !text.trim()) throw new Error("接口没有返回内容");

    try {
      return JSON.parse(text);
    } catch {
      throw new Error("接口返回的不是合法 JSON");
    }
  } finally {
    clearTimeout(timer);
  }
}

function validateSharePayload(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("接口返回格式不正确（应为包含 direct/proxy 的对象）");
  }
  for (const key of ["direct", "proxy"]) {
    if (payload[key] != null && !Array.isArray(payload[key])) {
      throw new Error(`接口返回的 ${key} 字段不是数组`);
    }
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
  const url = normalizeRuleShareUrl(opts.url !== undefined ? opts.url : configuredUrl);

  // 手动同步时把输入框里的地址一并保存，避免“同步成功但地址没生效”
  if (opts.persistUrl && configuredUrl !== url) {
    config.ruleShare = { ...(config.ruleShare || {}), url };
    try {
      await chrome.storage.local.set({ config });
    } catch (e) {
      console.warn("[RuleShare] 保存规则地址失败:", e);
    }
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
    const payload = await fetchRuleSharePayload(url);
    validateSharePayload(payload);
    const sanitized = sanitizeShareRules(payload);
    counts = {
      direct: sanitized.rules.direct.length,
      proxy: sanitized.rules.proxy.length
    };

    // “没有返回值”时按需求不进行同步，保留上一份规则
    if (counts.direct + counts.proxy === 0) {
      throw new Error("接口没有返回有效规则");
    }

    // 拉取期间地址被清空了：这次结果是过期的，直接丢弃
    const latestConfig = await getConfig();
    if (url && !normalizeRuleShareUrl(latestConfig.ruleShare && latestConfig.ruleShare.url)) {
      return {
        ok: false,
        skipped: true,
        reason: "url-cleared",
        error: "规则地址已清空，已丢弃本次同步结果",
        counts: ruleShareCounts(),
        state: await getRuleShareState()
      };
    }

    ruleShare.rules = sanitized.rules;
    ruleShare.ignored = sanitized.ignored;
    ruleShare.url = url;
    ruleShare.fetchedAt = Date.now();
    ruleShare.error = "";
    setCompiledShareRules();

    // 已经被“失败学习”代理、但现在明确要求直连的站点，顺手移出学习列表
    let pruned = 0;
    for (const h of [...smart.hosts]) {
      if (isSharedDirectHost(h)) {
        smart.hosts.delete(h);
        smart.committedAt.delete(h);
        pruned++;
      }
    }
    if (pruned > 0) schedulePersist();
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

  await ensureRuleShareAlarm();

  const missingRules = ruleShare.url !== url;
  const recentAttempt = ruleShare.lastAttemptAt &&
    Date.now() - ruleShare.lastAttemptAt < 30 * 1000;
  if (missingRules && !recentAttempt) {
    await syncRuleShare({ url, reason: "bootstrap" }).catch(() => {});
  }
}

/* ---------- 运行状态 ---------- */
const sessionArea = chrome.storage.session || chrome.storage.local;

const smart = {
  hosts: new Set(),          // 已确认可走 VPN 的 host
  cooldowns: new Map(),      // host -> 冷却截止时间
  probing: new Set(),        // 正在探测的 host
  tabState: new Map(),       // tabId -> { state, host, url, message, ts }
  reloads: new Map(),        // "tabId::host" -> 已自动重载次数
  recentFailures: new Map(), // host -> { count, first }
  committedAt: new Map(),    // host -> 自动启用代理的时间
  directSuccesses: new Map() // host -> { count, lastAt } 直连成功次数（用于保护稳定直连站点）
};

/* ---------- 快速切换（页面导航超时即切 VPN） ---------- */
const FAST_DEFAULT = { enabled: true, timeoutMs: 1200 };

const fastNav = {
  enabled: FAST_DEFAULT.enabled,
  learningEnabled: false,
  timeoutMs: FAST_DEFAULT.timeoutMs,
  alwaysProxy: [],
  bypassList: [],
  includeSub: true,
  sharedDirect: [],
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

/* 直连断网验证：只用 baidu 判断本机是否还能上网，避免断网/网络切换时误学代理 */
const CONNECTIVITY_URLS = ["https://www.baidu.com/"];
const CONNECTIVITY_CACHE_MS = 30 * 1000;
const CONNECTIVITY_FAILURE_CHECK_MAX_AGE_MS = 1000;

/* 已经多次直连成功的站点：单次偶发失败不立刻学成代理，需要连续失败达到阈值 */
const DIRECT_STABLE_SUCCESSES = 3;
const DIRECT_STABLE_REQUIRED_FAILURES = 3;
const DIRECT_FAILURE_WINDOW_MS = 2 * 60 * 1000;
const DIRECT_SUCCESS_MAX_ENTRIES = 1000;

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
        const res = await fetch(url, { method: "GET", cache: "no-store", signal: controller.signal });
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

let lastAppliedSig = null;
let persistTimer = null;
let proxyLock = Promise.resolve();
let lastCleanup = 0;

const stateReady = (async () => {
  try {
    const { smartState } = await sessionArea.get("smartState");
    if (!smartState) return;
    for (const h of smartState.hosts || []) {
      if (h) smart.hosts.add(String(h).toLowerCase());
    }
    const now = Date.now();
    for (const [h, until] of smartState.cooldowns || []) {
      if (until > now) smart.cooldowns.set(h, until);
    }
    for (const entry of smartState.directSuccesses || []) {
      if (!Array.isArray(entry)) continue;
      const h = String(entry[0] || "").toLowerCase();
      const count = Math.max(0, Math.min(DIRECT_STABLE_SUCCESSES, Number(entry[1]) || 0));
      const lastAt = Number(entry[2]) || 0;
      if (h && count > 0) smart.directSuccesses.set(h, { count, lastAt });
    }
  } catch (e) {
    console.warn("[SmartProxy] 读取运行状态失败:", e);
  }
})();

/* 存储被清空时补回默认配置，保证首次启动也有配置可读 */
const configReady = (async () => {
  try {
    const { config } = await chrome.storage.local.get("config");
    if (!config) {
      await chrome.storage.local.set({ config: clone(DEFAULT_CONFIG) });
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
      smartState: {
        hosts: [...smart.hosts],
        cooldowns: [...smart.cooldowns.entries()].filter(([, until]) => until > now),
        directSuccesses: [...smart.directSuccesses.entries()]
          .map(([h, rec]) => [h, rec.count, rec.lastAt])
      }
    }).catch(() => {});
  }, 150);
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
 * 匹配顺序：本地绕过 → 引用规则的直连部分 → 本地规则 → 引用规则的分流部分 → 直连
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
  lines.push('var sharedDirect = ' + JSON.stringify(ruleShare.direct) + ';');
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
  lines.push('  if (isBypassed(host)) return "DIRECT";');
  lines.push('  if (matchesShared(host, sharedDirect)) return "DIRECT";');
  lines.push('  for (var i = 0; i < rules.length; i++) {');
  lines.push('    if (matchPattern(url, rules[i].pattern)) {');
  lines.push('      return rules[i].proxy;');
  lines.push('    }');
  lines.push('  }');
  lines.push('  if (sharedProxyString && matchesShared(host, sharedProxy)) return sharedProxyString;');
  lines.push('  return "DIRECT";');
  lines.push('}');
  return lines.join('\n');
}

/* 智能按需模式使用的 PAC：
 *   - 本地绕过列表 + 引用规则的直连部分 → 直连
 *   - 本地 alwaysProxy + 引用规则的分流部分 → VPN
 *   - proxyHosts 是“失败后学习到”的站点，其余一律直连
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
  lines.push('var sharedDirect = ' + JSON.stringify(ruleShare.direct) + ';');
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
  lines.push('  if (isBypassed(host)) return "DIRECT";');
  lines.push('  if (matchesShared(host, sharedDirect)) return "DIRECT";');
  lines.push('  if (matchesDomain(host, alwaysProxy)) return proxyString;');
  lines.push('  if (matchesShared(host, sharedProxy)) return proxyString;');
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
  const af = config.autoFallback || {};

  if (!isValidProxy(af.proxy)) {
    await clearProxyValue();
    scheduleBadgeRefresh();
    return;
  }

  const hosts = new Set(smart.hosts);
  // 所有“正在探测”的 host 也要临时纳入 PAC，否则并发探测时后写的会覆盖先写的
  for (const h of smart.probing) hosts.add(h);
  if (extraHost) hosts.add(String(extraHost).toLowerCase());
  const list = [...hosts].sort();
  const always = normalizeDomainList(af.alwaysProxy);

  // 没有学习到的站点、没有“始终代理”域名、也没有同步来的分流规则时才真正直连
  if (list.length === 0 && always.length === 0 && ruleShare.proxy.length === 0) {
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
  fastNav.learningEnabled = !!config.enabled && config.mode === "auto_fallback" && af.enabled !== false;
  fastNav.enabled = fastNav.learningEnabled && fs.enabled !== false;
  const ft = Number(fs.directTimeoutMs);
  fastNav.timeoutMs = Number.isFinite(ft) && ft >= 300 ? Math.min(10000, ft) : FAST_DEFAULT.timeoutMs;
  fastNav.alwaysProxy = normalizeDomainList(af.alwaysProxy);
  fastNav.bypassList = config.bypassList || [];
  fastNav.includeSub = af.includeSubdomains !== false;
  fastNav.sharedDirect = ruleShare.direct;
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
    if (host && isSharedDirectHost(host)) return "off";
    if (host && smart.probing.has(host)) return "probing";
    if (host && (isAlwaysProxied(host, af.alwaysProxy) || isSharedProxiedHost(host) || isHostProxied(host, includeSub))) return "vpn";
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
    const copy = new URL(parsed.href);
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

async function probeFetch(url, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.max(1000, timeoutMs));
  try {
    const res = await fetch(url, {
      method: "GET",
      cache: "no-store",
      credentials: "omit",
      redirect: "manual",
      signal: controller.signal,
      headers: { "Cache-Control": "no-cache" }
    });

    // 拿到任意 HTTP 响应就说明代理链路是通的
    const status = res.status;
    try {
      if (res.body) await res.body.cancel();
    } catch {
      /* 忽略取消响应体的异常 */
    }

    if (res.type === "opaqueredirect") return true;
    if (HTTP_PROBE_FAIL_STATUS.has(status)) return false;
    return true;
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

async function probeCandidates(candidates, totalTimeoutMs) {
  const deadline = Date.now() + Math.max(1000, totalTimeoutMs);
  for (const url of candidates) {
    const remain = deadline - Date.now();
    if (remain < 300) break;
    if (await probeFetch(url, Math.min(remain, 6000))) return true;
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

function isHostProxied(host, includeSubdomains) {
  if (!host) return false;
  const h = host.toLowerCase();
  for (const p of smart.hosts) {
    if (h === p) return true;
    if (includeSubdomains && h.length > p.length && h.endsWith("." + p)) return true;
  }
  return false;
}

function removeHostFromProxy(host, includeSubdomains) {
  let removed = false;
  const h = String(host || "").toLowerCase();
  for (const p of [...smart.hosts]) {
    if (h === p || (includeSubdomains && h.length > p.length && h.endsWith("." + p))) {
      smart.hosts.delete(p);
      smart.committedAt.delete(p);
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

/* 当前配置下这个 host 是否应当直连（用于记录“直连成功”证据） */
function isDirectPolicyHost(host) {
  if (!host || !fastNav.learningEnabled) return false;
  const h = String(host).toLowerCase();
  if (isBypassed(h, fastNav.bypassList)) return true;
  if (matchesSharedHost(h, fastNav.sharedDirect)) return true;
  if (isAlwaysProxied(h, fastNav.alwaysProxy)) return false;
  if (matchesSharedHost(h, fastNav.sharedProxy)) return false;
  if (isHostProxied(h, fastNav.includeSub)) return false;
  return true;
}

function trimDirectSuccesses() {
  if (smart.directSuccesses.size <= DIRECT_SUCCESS_MAX_ENTRIES) return;
  const entries = [...smart.directSuccesses.entries()]
    .sort((a, b) => (a[1].lastAt || 0) - (b[1].lastAt || 0));
  const remove = entries.length - DIRECT_SUCCESS_MAX_ENTRIES;
  for (let i = 0; i < remove; i++) {
    smart.directSuccesses.delete(entries[i][0]);
  }
}

function recordDirectSuccess(host, now = Date.now()) {
  const h = String(host || "").toLowerCase();
  if (!h) return;
  const prev = smart.directSuccesses.get(h);
  const count = Math.min(DIRECT_STABLE_SUCCESSES, (prev ? prev.count : 0) + 1);
  const changed = !prev || prev.count !== count;
  if (!prev) {
    smart.directSuccesses.set(h, { count, lastAt: now });
  } else {
    prev.count = count;
    prev.lastAt = now;
  }
  if (changed) {
    trimDirectSuccesses();
    schedulePersist();
  }
  // 直连成功说明之前暂存的失败计数不再有效
  smart.recentFailures.delete(h);
}

function recordDirectSuccessForRequest(details) {
  if (!details || !fastNav.learningEnabled) return;
  if (SKIP_REQUEST_TYPES.has(details.type)) return;
  if (!/^https?:/i.test(details.url || "")) return;
  const host = safeHost(details.url);
  if (!host) return;
  if (!isDirectPolicyHost(host)) return;
  recordDirectSuccess(host);
}

function isDirectStable(host) {
  const rec = smart.directSuccesses.get(String(host || "").toLowerCase());
  return !!(rec && rec.count >= DIRECT_STABLE_SUCCESSES);
}

function noteDirectFailure(host, now = Date.now()) {
  const h = String(host || "").toLowerCase();
  const rec = smart.recentFailures.get(h) || { count: 0, first: now };
  if (now - rec.first > DIRECT_FAILURE_WINDOW_MS) {
    rec.count = 0;
    rec.first = now;
  }
  rec.count += 1;
  smart.recentFailures.set(h, rec);
  return rec;
}

function setTabState(tabId, state, host, url, message) {
  if (tabId == null) return;
  smart.tabState.set(tabId, {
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

/* ---------- 失败 -> 探测 -> 提交/回退 ---------- */
async function probeAndCommit(tabId, failedUrl, host, opts = {}) {
  // 先同步占位，避免并发失败事件对同一 host 重复探测
  if (!host) return { ok: false, reason: "no-host", host };
  const parsedFailed = safeUrl(failedUrl);
  if (!parsedFailed || (parsedFailed.protocol !== "http:" && parsedFailed.protocol !== "https:")) {
    return { ok: false, reason: "unsupported", host };
  }
  if (smart.probing.has(host)) return { ok: false, reason: "busy", host };
  if (smart.probing.size >= MAX_CONCURRENT_PROBES) return { ok: false, reason: "busy", host };
  smart.probing.add(host);

  try {
    const config = await getConfig();
    const af = config.autoFallback || {};
    const includeSub = af.includeSubdomains !== false;

    if (!config.enabled || config.mode !== "auto_fallback" || af.enabled === false) {
      return { ok: false, reason: "disabled", host };
    }
    if (!isValidProxy(af.proxy)) {
      return { ok: false, reason: "no-proxy", host };
    }
    if (isBypassed(host, config.bypassList)) {
      return { ok: false, reason: "bypassed", host };
    }
    if (isSharedDirectHost(host)) {
      // 引用的分流规则明确要求直连，不要探测/代理
      return { ok: false, reason: "shared-direct", host };
    }
    if (isAlwaysProxied(host, af.alwaysProxy) || isSharedProxiedHost(host)) {
      // 已经在“始终代理”列表或引用规则的分流部分里，无需探测
      return { ok: true, reason: "always", host };
    }
    if (isHostProxied(host, includeSub)) {
      return { ok: true, reason: "already", host };
    }

    const cooldownUntil = smart.cooldowns.get(host) || 0;
    if (!opts.force && cooldownUntil > Date.now()) {
      return { ok: false, reason: "cooldown", host, cooldownUntil };
    }

    if (!opts.force) {
      // 先确认本机没有断网（直连 baidu）。断网时的失败不能当成站点被墙
      if (!(await checkInternet({ maxAgeMs: CONNECTIVITY_FAILURE_CHECK_MAX_AGE_MS }))) {
        return { ok: false, reason: "offline", host };
      }
      // 已经多次直连成功的站点需要连续失败达到阈值，避免偶发抖动就切到代理
      if (isDirectStable(host)) {
        const rec = smart.recentFailures.get(host);
        if (!rec || rec.count < DIRECT_STABLE_REQUIRED_FAILURES) {
          return { ok: false, reason: "stable-direct", host };
        }
      }
    }

    setTabState(tabId, "probing", host, failedUrl);
    notifyPopup();

    let ok = false;
    let probeError = null;

    try {
      // 阶段 1：把该 host 临时并入 PAC。只在这一小段持锁，多个域名可以并发探测
      await withProxyLock(() => applyAutoProxyLocked(config, host));
      await sleep(120); // 给 Chrome 一点时间把新 PAC 应用到网络栈

      // 阶段 2：真正的探测（最长 timeoutMs）不占用 proxyLock
      ok = await probeCandidates(
        buildProbeCandidates(failedUrl, host),
        af.timeoutMs || 8000
      );

      // 阶段 3：提交或回滚，仍然只短暂持锁
      await withProxyLock(async () => {
        if (ok) {
          smart.hosts.add(host);
          smart.cooldowns.delete(host);
          smart.committedAt.set(host, Date.now());
          smart.recentFailures.delete(host);
          schedulePersist();
        }
        // 先移出“探测中”再重算 PAC：成功时已进 hosts 会保留，失败时被剔除。
        // 成员没变化时 setProxyValue 会因签名相同而跳过，不会重写 PAC。
        smart.probing.delete(host);
        await applyAutoProxyLocked(config);
      });
    } catch (e) {
      probeError = e;
      ok = false;
      try {
        await withProxyLock(async () => {
          smart.probing.delete(host);
          await applyAutoProxyLocked(config);
        });
      } catch {
        /* ignore */
      }
    }

    if (ok) {
      setTabState(tabId, "proxied", host, failedUrl);
      scheduleBadgeRefresh();
      notifyPopup();
      if (opts.reload) {
        await reloadTabForHost(tabId, failedUrl, host, af, { fromTimeout: !!opts.fromTimeout });
      } else if (opts.fromSubresource) {
        // 学会资源域名后，把还卡着的页面刷一次，让它重新走代理取资源
        maybeReloadAfterSubresource(tabId);
      }
      return { ok: true, host };
    }

    const until = Date.now() + (af.cooldownMs || 60 * 1000);
    smart.cooldowns.set(host, until);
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
  } finally {
    smart.probing.delete(host);
  }
}

async function reloadTabForHost(tabId, failedUrl, host, af, opts = {}) {
  const maxReloads = Math.max(0, Number(af.maxAutoReloads ?? 2));
  const key = `${tabId}::${host}`;
  const count = smart.reloads.get(key) || 0;
  if (count >= maxReloads) return false;
  smart.reloads.set(key, count + 1);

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
  if (matchesSharedHost(host, fastNav.sharedDirect)) return;
  if (matchesSharedHost(host, fastNav.sharedProxy)) return;
  if (isHostProxied(host, fastNav.includeSub)) return;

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
  if (isSharedDirectHost(host)) return;
  if (isAlwaysProxied(host, af.alwaysProxy) || isSharedProxiedHost(host)) return;
  if (isHostProxied(host, af.includeSubdomains !== false)) return;
  if (smart.probing.has(host)) return;
  if ((smart.cooldowns.get(host) || 0) > Date.now()) return;
  const stableDirect = isDirectStable(host);
  if (smart.recentFailures.has(host) && !stableDirect) return; // 已经报过错，交给错误路径处理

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

  if (stableDirect) {
    const failures = noteDirectFailure(host).count;
    if (failures < DIRECT_STABLE_REQUIRED_FAILURES) return;
  }

  // 标记这条请求：它稍后仍会以超时报错，不能用来判定“VPN 不可用”
  staleNavRequests.set(requestId, Date.now());

  await probeAndCommit(rec.tabId, rec.url, host, {
    reload: true,
    manual: false,
    fromTimeout: true
  });
}

/* 这个标签页的主文档是否已经在走 VPN */
function isTabProxied(tabId) {
  const h = tabMainHost.get(tabId);
  if (!h) return false;
  if (matchesSharedHost(h, fastNav.sharedDirect)) return false;
  if (isAlwaysProxied(h, fastNav.alwaysProxy)) return true;
  if (matchesSharedHost(h, fastNav.sharedProxy)) return true;
  return isHostProxied(h, fastNav.includeSub);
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
  if (matchesSharedHost(host, fastNav.sharedDirect)) return;
  if (matchesSharedHost(host, fastNav.sharedProxy)) return;
  if (isHostProxied(host, fastNav.includeSub)) return;
  // 只有“这个页面本身已经走 VPN”时才激进学习它的资源域名，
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
  if (isSharedDirectHost(host)) return;
  if (isAlwaysProxied(host, af.alwaysProxy) || isSharedProxiedHost(host)) return;
  if (isHostProxied(host, af.includeSubdomains !== false)) return;
  if (smart.probing.has(host)) return;
  if ((smart.cooldowns.get(host) || 0) > Date.now()) return;
  if (!isTabProxied(rec.tabId)) return;
  if (!(await checkInternet({ maxAgeMs: CONNECTIVITY_FAILURE_CHECK_MAX_AGE_MS }))) return;
  if (isDirectStable(host)) {
    const failures = noteDirectFailure(host).count;
    if (failures < DIRECT_STABLE_REQUIRED_FAILURES) return;
  }

  staleNavRequests.set(requestId, Date.now());

  await probeAndCommit(rec.tabId, rec.url, host, {
    reload: false,
    manual: false,
    fromSubresource: true
  });
}

/* 学会新的资源域名后，把仍在加载的页面刷一次，让它重新走代理拿资源。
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
  try {
    recordDirectSuccessForRequest(details);
  } catch {
    /* ignore */
  }
}, { urls: ["<all_urls>"] });
chrome.webRequest.onBeforeRedirect.addListener(navDoneListener, { urls: ["<all_urls>"] });

/* ---------- webRequest 失败监听 ---------- */
function cleanupRuntimeMaps() {
  const now = Date.now();
  for (const [h, until] of smart.cooldowns) {
    if (until <= now) smart.cooldowns.delete(h);
  }
  for (const [h, rec] of smart.recentFailures) {
    if (now - rec.first > DIRECT_FAILURE_WINDOW_MS) smart.recentFailures.delete(h);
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

  const owner = [...smart.hosts].find(p =>
    p === host || (includeSub && host.length > p.length && host.endsWith("." + p))
  ) || host;

  // 刚提交代理时可能还有上一轮导航的迟到错误，忽略
  const since = smart.committedAt.get(owner) || 0;
  if (Date.now() - since < 5000) return;

  removeHostFromProxy(host, includeSub);
  smart.cooldowns.set(owner, Date.now() + (af.cooldownMs || 60 * 1000));
  smart.recentFailures.delete(host);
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
  if (isSharedDirectHost(host)) return;
  if (sameOrSubdomain(host, af.proxy.host)) return;

  if (isAlwaysProxied(host, af.alwaysProxy) || isSharedProxiedHost(host) ||
      isHostProxied(host, af.includeSubdomains !== false)) {
    await handleProxiedFailure(details, host, config);
    return;
  }
  if (smart.probing.has(host)) return;

  const cooldownUntil = smart.cooldowns.get(host) || 0;
  if (cooldownUntil > now) return;

  // 断网/网络切换期间的失败不作数，等网络恢复后再判断站点是否真的直连失败
  if (!(await checkInternet({ maxAgeMs: CONNECTIVITY_FAILURE_CHECK_MAX_AGE_MS }))) return;

  // 非主文档请求需要同一 host 连续失败两次，过滤偶发噪音
  const rec = noteDirectFailure(host, now);

  // 主文档失败一次就探测；页面本身已经在 VPN 上时，它的资源域名也不必等第二次
  const threshold = (details.type === "main_frame" || isTabProxied(details.tabId)) ? 1 : 2;
  if (rec.count < threshold) return;

  await probeAndCommit(details.tabId, details.url, host, {
    reload: details.type === "main_frame",
    manual: false
  });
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
  await ruleShareReady;
  const config = await getConfig();
  const af = config.autoFallback || {};

  if (tabId == null) {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    tabId = tab ? tab.id : undefined;
  }

  let tab = null;
  if (tabId != null) {
    try {
      tab = await chrome.tabs.get(tabId);
    } catch {
      tab = null;
    }
  }

  const url = (tab && tab.url) || "";
  const parsedUrl = safeUrl(url);
  // 只有 HTTP(S) 页面才谈得上代理
  const host = parsedUrl && (parsedUrl.protocol === "http:" || parsedUrl.protocol === "https:")
    ? parsedUrl.hostname.toLowerCase()
    : "";
  const includeSub = af.includeSubdomains !== false;
  const bypassed = !!host && isBypassed(host, config.bypassList);
  const sharedDirect = !!host && isSharedDirectHost(host);
  const alwaysProxied = !!host && isAlwaysProxied(host, af.alwaysProxy);
  const sharedProxied = !!host && isSharedProxiedHost(host);
  const learned = !!host && isHostProxied(host, includeSub);
  const proxied = !sharedDirect && (alwaysProxied || sharedProxied || learned);
  const probing = !!host && smart.probing.has(host);
  const cooldownUntil = host ? (smart.cooldowns.get(host) || 0) : 0;
  const rawState = tabId != null ? smart.tabState.get(tabId) : null;
  // 标签页当前页面已经变了，就不要再显示上一个站点的提示
  const st = rawState && rawState.host === host ? rawState : null;

  let state = "direct";
  if (!config.enabled) state = "off";
  else if (config.mode !== "auto_fallback") state = "manual";
  else if (af.enabled === false) state = "feature-off";
  else if (!isValidProxy(af.proxy)) state = "no-proxy";
  else if (!host && url) state = "unsupported";
  else if (bypassed) state = "bypass";
  else if (sharedDirect) state = "shared-direct";
  else if (probing) state = "probing";
  else if (proxied) state = "proxied";
  else if (cooldownUntil > Date.now()) state = "failed";

  return {
    tabId: tabId == null ? null : tabId,
    url,
    host,
    state,
    proxied,
    alwaysProxied,          // 来自“始终代理”域名列表（不可从 popup 取消）
    sharedDirect,           // 来自引用的分流规则（直连部分）
    sharedProxied,          // 来自引用的分流规则（分流部分，不可从 popup 取消）
    learnedProxied: learned, // 失败探测后学习到的站点
    probing,
    cooldownUntil,
    message: st ? st.message : "",
    messageTs: st ? st.ts : 0,
    mode: config.mode,
    enabled: config.enabled,
    featureEnabled: af.enabled !== false,
    proxy: af.proxy || null,
    alwaysProxy: normalizeDomainList(af.alwaysProxy),
    hosts: [...smart.hosts].sort()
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

  // 引用规则的直连部分优先于本地代理规则：否则一条 *://*/* 的规则会让直连名单失效
  if (isSharedDirectHost(host)) {
    return {
      matched: null,
      action: "DIRECT",
      reason: "命中引用分流规则的直连部分"
    };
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
        reason: "该站点已自动启用 VPN 代理"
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

    smart.hosts.clear();
    smart.cooldowns.clear();
    smart.committedAt.clear();
    smart.tabState.clear();
    smart.reloads.clear();
    smart.recentFailures.clear();
    schedulePersist();
    await applyProxy();
  } catch (e) {
    console.error("[Proxy] 初始化失败:", e);
  }
});

chrome.runtime.onStartup.addListener(async () => {
  await stateReady;
  // 每次浏览器启动都回到“全部直连”，需要时再自动启用
  smart.hosts.clear();
  smart.cooldowns.clear();
  smart.committedAt.clear();
  smart.tabState.clear();
  smart.reloads.clear();
  smart.recentFailures.clear();
  schedulePersist();
  try {
    await applyProxy();
  } catch (e) {
    console.warn("[Proxy] 启动应用代理失败:", e);
  }
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.config) {
    applyProxy().catch(e => console.warn("[Proxy] 配置变更后应用失败:", e));
    reconcileRuleShare().catch(e => console.warn("[RuleShare] 配置变更后检查同步失败:", e));
  }
});

try {
  chrome.alarms.onAlarm.addListener(alarm => {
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
  smart.tabState.delete(tabId);
  tabMainHost.delete(tabId);
  subReloadAt.delete(tabId);
  subReloadCount.delete(tabId);
  const plan = subReloadPlan.get(tabId);
  if (plan) {
    clearTimeout(plan);
    subReloadPlan.delete(tabId);
  }
  const prefix = tabId + "::";
  for (const key of [...smart.reloads.keys()]) {
    if (key.startsWith(prefix)) smart.reloads.delete(key);
  }
  notifyPopup();
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (!changeInfo || !changeInfo.url) return;
  scheduleBadgeRefresh();
  const st = smart.tabState.get(tabId);
  if (st && st.host && st.host !== safeHost(changeInfo.url)) {
    smart.tabState.delete(tabId);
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

      if (type === "getConfig") {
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
        sendResponse(matchRule(msg.url, config, [...smart.hosts]));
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
        const result = matchRule(tab.url, config, [...smart.hosts]);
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
          hosts: [...smart.hosts].sort(),
          proxy: config.autoFallback ? config.autoFallback.proxy : null
        });
        return;
      }

      if (type === "removeSmartHost") {
        const config = await getConfig();
        const includeSub = config.autoFallback ? config.autoFallback.includeSubdomains !== false : true;
        const removed = removeHostFromProxy(msg.host, includeSub);
        if (removed) {
          schedulePersist();
          await applyProxy();
          notifyPopup();
        }
        sendResponse({ ok: true, removed });
        return;
      }

      if (type === "clearSmartHosts") {
        const had = smart.hosts.size > 0;
        smart.hosts.clear();
        smart.cooldowns.clear();
        smart.committedAt.clear();
        smart.tabState.clear();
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

        if (msg.enable) {
          const result = await probeAndCommit(status.tabId, status.url, status.host, {
            reload: true,
            manual: true,
            force: true
          });
          sendResponse({ ...result, status: await getSmartStatus(status.tabId) });
        } else {
          const removed = removeHostFromProxy(status.host, includeSub);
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
        if (auth && auth.username) {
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
