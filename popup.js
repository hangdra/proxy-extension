let currentConfig = null;
let smartStatus = null;
let activeTab = { url: "", tabId: null };
let countdownTimer = null;

/* ---------- 工具 ---------- */
async function send(msg) {
  try {
    return await chrome.runtime.sendMessage(msg);
  } catch (e) {
    return { error: String(e && e.message || e) };
  }
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[c]));
}

function proxyText(p) {
  return p && p.host ? `${p.scheme}://${p.host}:${p.port}` : "—";
}

function formatRemain(ms) {
  const s = Math.max(0, Math.ceil(ms / 1000));
  const m = Math.floor(s / 60);
  return m > 0 ? `${m} 分 ${s % 60} 秒` : `${s} 秒`;
}

function isHttpUrl(url) {
  return /^https?:/i.test(String(url || ""));
}

const MODE_LABELS = {
  auto_fallback: "智能按需",
  pac_script: "PAC 脚本",
  fixed_servers: "固定服务器",
  auto_detect: "自动检测",
  system: "系统代理"
};

/* ---------- 加载 ---------- */
async function load() {
  currentConfig = await send({ type: "getConfig" });
  if (!currentConfig || currentConfig.error) {
    document.getElementById("status").textContent = "无法读取配置";
    return;
  }
  await refreshAll();
}

/* 一次性拉取：当前标签页 URL + 匹配结果 + 智能状态 */
async function refreshAll() {
  const res = await send({ type: "matchActiveTab" });

  activeTab = { url: "", tabId: null };
  if (res && !res.error) {
    activeTab = { url: res.tabUrl || "", tabId: res.tabId == null ? null : res.tabId };
    if (res.smart) smartStatus = res.smart;
    renderMatch(res.tabUrl || "", res);
  } else {
    if (res && res.smart) smartStatus = res.smart;
    renderMatch("", null, (res && res.error) || "无法获取当前标签页");
  }

  render();
}

/* ---------- 渲染 ---------- */
function render() {
  if (!currentConfig) return;

  document.getElementById("toggleEnabled").checked = !!currentConfig.enabled;
  document.getElementById("modeSelect").value = currentConfig.mode;

  const isAuto = currentConfig.mode === "auto_fallback";
  const enabledRules = (currentConfig.rules || []).filter(r => r.enabled);
  const af = currentConfig.autoFallback || {};

  // 状态栏：只给数量，不列站点
  const status = document.getElementById("status");
  if (!currentConfig.enabled) {
    status.textContent = "未启用（系统默认网络）";
    status.classList.remove("on");
  } else if (isAuto) {
    const learned = ((smartStatus && smartStatus.hosts) || []).length;
    const always = (af.alwaysProxy || []).length;
    status.textContent = `已启用 · 智能按需 · 失败学习 ${learned} 个 · 始终代理 ${always} 个域名`;
    status.classList.add("on");
  } else {
    status.textContent = `已启用 · ${MODE_LABELS[currentConfig.mode] || currentConfig.mode} · ${enabledRules.length} 条规则`;
    status.classList.add("on");
  }

  // 智能面板 / 规则面板显示切换
  document.getElementById("smartPanel").style.display = isAuto ? "" : "none";
  document.getElementById("rulesPanel").style.display = isAuto ? "none" : "";

  renderSmart();
  renderRules(enabledRules);
}

function renderRules(enabledRules) {
  const list = document.getElementById("ruleList");
  list.innerHTML = "";
  if (enabledRules.length === 0) {
    list.innerHTML = `<div style="font-size:12px;color:#999">没有启用的规则</div>`;
    return;
  }
  enabledRules.forEach((rule, i) => {
    const el = document.createElement("div");
    el.className = "rule-item";
    el.innerHTML = `
      <div>
        <div class="name">${i + 1}. ${escapeHtml(rule.name)}</div>
        <div class="pattern">${escapeHtml(rule.pattern)}</div>
      </div>
      <div class="proxy">${rule.proxy.scheme}://${rule.proxy.host}:${rule.proxy.port}</div>
    `;
    list.appendChild(el);
  });
}

function renderSmart() {
  const s = smartStatus;
  const stateEl = document.getElementById("smartState");
  const hostEl = document.getElementById("smartHost");
  const proxyEl = document.getElementById("smartProxy");
  const alwaysRow = document.getElementById("smartAlwaysRow");
  const btnEnable = document.getElementById("btnSmartEnable");
  const btnDisable = document.getElementById("btnSmartDisable");
  const btnTest = document.getElementById("btnSmartTest");

  if (!s) {
    stateEl.textContent = "无法获取状态";
    stateEl.className = "smart-state";
    return;
  }

  hostEl.textContent = s.host || "—";
  proxyEl.textContent = proxyText(s.proxy);
  alwaysRow.style.display = (s.alwaysProxied || s.sharedProxied) ? "" : "none";
  const sourceEl = document.getElementById("smartSource");
  if (sourceEl) {
    sourceEl.textContent = (!s.alwaysProxied && s.sharedProxied)
      ? "「引用分流规则」分流部分"
      : "「始终走代理」域名列表";
  }

  const info = {
    off: ["总开关已关闭", ""],
    manual: ["当前是手动规则模式，不使用智能按需", "muted"],
    "feature-off": ["智能按需代理已关闭（高级配置中可开启）", "muted"],
    "no-proxy": ["没有配置 VPN 代理，请先在高级配置里填写", "fail"],
    unsupported: ["当前页面不是 HTTP(S) 页面，无法使用站点代理", "muted"],
    bypass: ["该站点在绕过列表中，始终直连", "muted"],
    "shared-direct": ["该站点被「引用分流规则」设为直连", "muted"],
    probing: ["正在通过 VPN 探测该站点…", "probing"],
    proxied: ["已为该站点启用 VPN 代理", "ok"],
    failed: ["VPN 探测未通过，暂时回退直连", "fail"],
    direct: ["默认直连；连接失败时会自动尝试 VPN", "muted"]
  }[s.state] || [s.state, ""];

  let text = info[0];
  if (s.state === "proxied" && s.alwaysProxied && !s.learnedProxied) {
    text = "该域名在「始终走代理」列表中，直接走 VPN";
  } else if (s.state === "proxied" && s.sharedProxied && !s.learnedProxied) {
    text = "该站点由「引用分流规则」设为走 VPN";
  }
  if (s.state === "failed" && s.cooldownUntil > Date.now()) {
    text += `（${formatRemain(s.cooldownUntil - Date.now())} 后可自动重试）`;
  }
  // 只显示 15 秒内的新消息，避免旧提示一直挂着
  const freshMessage = !!s.message && Date.now() - (s.messageTs || 0) < 15000;
  if (freshMessage) {
    text += `：${s.message}`;
  }

  let tone = info[1];
  if (freshMessage && !tone) tone = "fail";     // 例如代理连不上“始终代理”域名
  if (freshMessage && s.state === "proxied") tone = "fail";

  stateEl.textContent = text;
  stateEl.className = "smart-state " + tone;

  const featureUsable = s.enabled && s.mode === "auto_fallback" && s.featureEnabled && s.proxy && s.proxy.host;
  const hasHost = !!s.host;
  const isErrorPage = /^chrome-error:/.test(s.url || "");
  // 引用规则明确要求直连的站点，手动“尝试 VPN / 测试 VPN”没有意义
  const sharedDirect = !!s.sharedDirect;

  btnEnable.disabled = !featureUsable || !hasHost || s.probing || s.proxied || sharedDirect || isErrorPage;
  // “始终代理”的域名和引用规则来自静态配置，不能从 popup 取消
  btnDisable.disabled = !hasHost || !s.proxied || s.alwaysProxied || s.sharedProxied;
  btnTest.disabled = !featureUsable || !hasHost || s.probing || sharedDirect;

  btnEnable.textContent = s.proxied ? "已启用 VPN" : "立即尝试 VPN";

  clearTimeout(countdownTimer);
  if (s.state === "failed" && s.cooldownUntil > Date.now()) {
    countdownTimer = setTimeout(() => {
      refreshAll();
    }, 1000);
  }
}

/* ---------- 匹配结果（自动使用当前标签页 URL） ---------- */
function renderMatch(url, res, errorText) {
  document.getElementById("tabUrl").textContent = url || "—";
  document.getElementById("connUrl").textContent = url || "—";

  const el = document.getElementById("matchResult");
  const btnTest = document.getElementById("btnTest");
  const testable = isHttpUrl(url);
  btnTest.disabled = !testable;
  if (!testable) {
    el.className = "match-result";
    el.textContent = "当前页面不是 HTTP(S) 页面，无法测试";
    return;
  }

  if (!res) {
    el.className = "match-result";
    el.textContent = errorText || "无法匹配";
    return;
  }

  if (res.matched) {
    el.className = "match-result hit";
    el.innerHTML = `✅ ${escapeHtml(res.reason)}<br>代理：<b>${escapeHtml(res.action)}</b>`;
  } else {
    el.className = "match-result direct";
    el.innerHTML = `➡️ ${escapeHtml(res.reason)}<br>动作：<b>${escapeHtml(res.action)}</b>`;
  }
}

/* ---------- 连接测试（目标为当前页面 URL） ---------- */
async function connTest() {
  const url = activeTab.url;
  const el = document.getElementById("connResult");
  const btn = document.getElementById("btnTest");

  if (!isHttpUrl(url)) {
    el.className = "conn-result fail";
    el.textContent = "当前页面不是 HTTP(S) 页面，无法测试";
    return;
  }

  btn.disabled = true;
  el.className = "conn-result";
  el.textContent = "测试中…";

  const [res, match] = await Promise.all([
    send({ type: "connTest", url }),
    send({ type: "matchUrl", url })
  ]);

  const route = match && match.matched
    ? `规则「${escapeHtml(match.matched.name)}」→ <b>${escapeHtml(match.action)}</b>`
    : escapeHtml((match && match.reason) || "");

  if (res && res.ok) {
    el.className = "conn-result ok";
    el.innerHTML = `
      <div>✅ <b>成功</b> · 耗时 ${res.cost} ms</div>
      <div>状态：HTTP ${res.status} · 响应长度 ${res.length} 字节</div>
      <div>匹配：${route}</div>
      <div class="preview">${escapeHtml(res.preview)}</div>
    `;
  } else {
    el.className = "conn-result fail";
    el.innerHTML = `
      <div>❌ <b>失败</b> · 耗时 ${(res && res.cost) || 0} ms</div>
      <div>错误：${escapeHtml((res && res.error) || "未知错误")}</div>
      <div>匹配：${route}</div>
    `;
  }

  btn.disabled = false;
}

/* ---------- 智能操作 ---------- */
async function enableSmartHere() {
  const btn = document.getElementById("btnSmartEnable");
  btn.disabled = true;
  btn.textContent = "探测中…";

  const res = await send({ type: "toggleSmartHost", enable: true, tabId: smartStatus && smartStatus.tabId });

  if (res && res.status) {
    smartStatus = res.status;
  }

  if (res && res.ok) {
    btn.textContent = "探测成功，正在启用…";
  } else if (res && res.reason === "probe-failed") {
    btn.textContent = "VPN 不可用";
  } else {
    btn.textContent = "尝试失败";
  }

  await refreshAll();
}

async function disableSmartHere() {
  await send({ type: "toggleSmartHost", enable: false, tabId: smartStatus && smartStatus.tabId });
  await refreshAll();
}

async function smartTest() {
  const el = document.getElementById("smartTestResult");
  const btn = document.getElementById("btnSmartTest");
  el.style.display = "";
  el.className = "conn-result";
  el.textContent = "正在通过 VPN 测试…";
  btn.disabled = true;

  const res = await send({ type: "testSmartProxy", tabId: smartStatus && smartStatus.tabId });

  if (res && res.ok) {
    el.className = "conn-result ok";
    el.innerHTML = `✅ VPN 可以正常访问 <b>${escapeHtml(res.host || "")}</b> · 耗时 ${res.cost} ms`;
  } else {
    el.className = "conn-result fail";
    el.innerHTML = `❌ VPN 测试未通过：${escapeHtml((res && (res.error || res.reason)) || "未知错误")}`;
  }

  if (res && res.status) {
    smartStatus = res.status;
    renderSmart();
  }
  btn.disabled = false;
}

/* ---------- 事件绑定 ---------- */
document.getElementById("toggleEnabled").addEventListener("change", async (e) => {
  if (!currentConfig) return;
  currentConfig.enabled = e.target.checked;
  await chrome.storage.local.set({ config: currentConfig });
  await send({ type: "applyProxy" });
  await refreshAll();
});

document.getElementById("modeSelect").addEventListener("change", async (e) => {
  if (!currentConfig) return;
  currentConfig.mode = e.target.value;
  await chrome.storage.local.set({ config: currentConfig });
  await send({ type: "applyProxy" });
  await refreshAll();
});

// 匹配测试：刷新当前标签页的匹配结果
document.getElementById("btnMatch").addEventListener("click", () => {
  refreshAll();
});

// 连接测试：自动使用当前标签页 URL
document.getElementById("btnTest").addEventListener("click", connTest);

document.getElementById("btnSmartEnable").addEventListener("click", enableSmartHere);
document.getElementById("btnSmartDisable").addEventListener("click", disableSmartHere);
document.getElementById("btnSmartTest").addEventListener("click", smartTest);

document.getElementById("btnOptions").addEventListener("click", () => {
  chrome.runtime.openOptionsPage();
});

/* 后台状态变化时自动刷新 */
chrome.runtime.onMessage.addListener((msg) => {
  if (msg && msg.type === "smartStateChanged") {
    refreshAll();
  }
});

load();
