let smartStatus = null;
let countdownTimer = null;
let actionBusy = false;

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

let statusRequest = 0;
async function refreshBackend() {
  const id = ++statusRequest;
  const data = await send({type:"backendStatus", tabId:smartStatus.tabId});
  if (id !== statusRequest) return;
  document.getElementById("backendStatus").textContent = data?.online
    ? "在线 · 默认 " + (data.default_node || "未设置") : data?.message || "状态未知";
  const r = data?.recent;
  const source = {manual:"手动规则",auto:"自动规则",forced:"强制代理",default:"默认或绕过"};
  document.getElementById("backendRoute").textContent = r
    ? r.node + " · " + (source[r.source] || r.type) + " · " + r.age_seconds + " 秒前"
    : data?.querying ? "该域名近 5 分钟无连接记录" : "—";
  document.getElementById("backendSync").textContent = data?.fetchedAt ? new Date(data.fetchedAt).toLocaleString() : "—";
}

const toggle = document.getElementById("toggleEnabled");
let refreshId = 0;

async function refreshAll() {
  const id = ++refreshId;
  const status = await send({type: "getSmartStatus"});
  if (id !== refreshId) return;
  smartStatus = status && !status.error ? status : null;
  toggle.disabled = !smartStatus;
  toggle.checked = !!(smartStatus?.enabled && smartStatus.mode === "auto_fallback" && smartStatus.featureEnabled);
  renderSmart();
  if (toggle.checked) {
    refreshBackend();
  } else {
    ++statusRequest;
    for (const key of ["backendStatus", "backendRoute", "backendSync"]) {
      document.getElementById(key).textContent = "—";
    }
  }
}

function renderSmart() {
  const s = smartStatus;
  const badge = document.getElementById("siteStatus");
  const stateEl = document.getElementById("smartState");
  const hostEl = document.getElementById("smartHost");
  const proxyEl = document.getElementById("smartProxy");
  const alwaysRow = document.getElementById("smartAlwaysRow");
  const btnEnable = document.getElementById("btnSmartEnable");
  const btnDisable = document.getElementById("btnSmartDisable");
  const btnTest = document.getElementById("btnSmartTest");

  clearTimeout(countdownTimer);
  if (!s) {
    btnEnable.disabled = btnDisable.disabled = btnTest.disabled = true;
    hostEl.textContent = "—";
    badge.textContent = "状态未知";
    badge.className = "site-status fail";
    alwaysRow.style.display = "none";
    stateEl.textContent = "无法获取状态";
    stateEl.className = "smart-state";
    return;
  }

  hostEl.textContent = s.host || "—";
  const entry = {1081:"强制代理",1080:"后端分流"}[s.proxy?.port];
  proxyEl.textContent = proxyText(s.proxy) + (entry ? " · " + entry : "");
  alwaysRow.style.display = s.state === "proxied" && (s.alwaysProxied || s.sharedProxied) ? "" : "none";
  const sourceEl = document.getElementById("smartSource");
  if (sourceEl) {
    sourceEl.textContent = (!s.alwaysProxied && s.sharedProxied)
      ? "「引用分流规则」分流部分"
      : "「始终走代理」域名列表";
  }

  const proxyState = s.alwaysProxied
    ? ["始终代理", "该域名在始终代理列表中，首次访问即走 VPN。", "ok"]
    : s.sharedProxied
      ? ["规则代理", "已命中后端共享的代理规则。", "ok"]
      : ["临时代理", "当前站点暂时通过 VPN 访问，可手动取消。", "ok"];
  const [label, description, style] = {
    off: ["已关闭", "智能按需代理已关闭。", "muted"],
    manual: ["其他模式", "打开开关可切换到智能按需。", "muted"],
    "feature-off": ["已关闭", "智能按需代理已关闭。", "muted"],
    "no-proxy": ["未配置代理", "请先在扩展选项中填写有效的代理地址。", "fail"],
    unsupported: ["不支持此页", "请打开 HTTP 或 HTTPS 网站后再使用站点操作。", "muted"],
    bypass: s.policyDirect
      ? ["规则直连", "后端规则指定直连，不尝试 VPN。", "muted"]
      : ["绕过代理", "该站点在绕过列表中，始终直连。", "muted"],
    probing: ["正在探测", "正在检查该站点的访问情况，请稍候。", "probing"],
    proxied: proxyState,
    failed: ["直连冷却", "VPN 探测未通过，暂时回退直连", "fail"],
    direct: ["默认直连", "直连失败时会自动尝试 VPN。", "muted"]
  }[s.state] || ["状态未知", "暂时无法判断站点状态。", "muted"];
  badge.textContent = label;
  badge.className = "site-status " + style;
  let text = description;
  if (s.state === "failed" && s.cooldownUntil > Date.now()) {
    text += `（${formatRemain(s.cooldownUntil - Date.now())} 后可自动重试）`;
  }
  // 只显示 15 秒内的新消息，避免旧提示一直挂着
  const freshMessage = !!s.message && Date.now() - (s.messageTs || 0) < 15000;
  if (freshMessage) {
    text += `：${s.message}`;
  }

  let tone = style;
  if (freshMessage && !tone) tone = "fail";     // 例如代理连不上“始终代理”域名
  if (freshMessage && s.state === "proxied") tone = "fail";

  stateEl.textContent = text;
  stateEl.className = "smart-state " + tone;

  btnEnable.disabled = actionBusy || !s.canEnable;
  btnDisable.disabled = actionBusy || !s.canDisable;
  btnTest.disabled = actionBusy || !s.canTest;
  btnEnable.textContent = s.state === "proxied" ? "已启用 VPN" : "立即尝试 VPN";
  btnDisable.title = s.canDisable ? "" : "只能取消临时接管的站点";
  if (s.state === "probing") {
    countdownTimer = setTimeout(refreshAll, 1000);
  }
  if (s.state === "failed" && s.cooldownUntil > Date.now()) {
    countdownTimer = setTimeout(() => {
      if (s.cooldownUntil > Date.now()) renderSmart();
      else refreshAll();
    }, 1000);
  }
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
}

toggle.addEventListener("change", async () => {
  toggle.disabled = true;
  const enabled = toggle.checked;
  try {
    const config = await send({type: "getConfig"});
    if (!config || config.error) throw new Error("无法读取配置");
    config.enabled = enabled;
    if (enabled) {
      config.mode = "auto_fallback";
      config.autoFallback.enabled = true;
    }
    await chrome.storage.local.set({config});
    const result = await send({type: "applyProxy"});
    if (!result?.ok) throw new Error(result?.error || "应用代理失败");
    await refreshAll();
  } catch (error) {
    await refreshAll();
    document.getElementById("smartState").textContent = error.message;
  }
});

for (const [id, action] of [
  ["btnSmartEnable", enableSmartHere],
  ["btnSmartDisable", disableSmartHere],
  ["btnSmartTest", smartTest]
]) {
  document.getElementById(id).addEventListener("click", async () => {
    if (actionBusy) return;
    actionBusy = true;
    renderSmart();
    try {
      await action();
    } finally {
      actionBusy = false;
      renderSmart();
    }
  });
}

chrome.tabs.onUpdated.addListener((tabId, change) => {
  if (tabId === smartStatus?.tabId && (change.url || change.status)) refreshAll();
});
chrome.tabs.onActivated.addListener(() => refreshAll());

document.getElementById("btnBackend").addEventListener("click", async () => {
  const config = await send({type: "getConfig"});
  try {
    if (!config || config.error) throw new Error();
    const endpoint = new URL(config.ruleShare?.url || "http://127.0.0.1:8080/");
    if (!["http:", "https:"].includes(endpoint.protocol)) throw new Error();
    // 仅保留控制台地址和反向代理前缀，不携带用户信息、查询参数或共享密码。
    const path = endpoint.pathname.replace(/[/]api[/]rule-share[/]?$/, "/");
    const prefix = path === endpoint.pathname ? "/" : path;
    await chrome.tabs.create({url: endpoint.origin + prefix + "#settings"});
  } catch {
    document.getElementById("smartState").textContent = "无法打开后端设置，请检查扩展设置中的规则地址。";
  }
});

document.getElementById("btnOptions").addEventListener("click", () => chrome.runtime.openOptionsPage());

/* 后台状态变化时自动刷新 */
chrome.runtime.onMessage.addListener((msg) => {
  if (msg && ["smartStateChanged", "ruleShareChanged"].includes(msg.type)) {
    refreshAll();
  }
});

refreshAll();
