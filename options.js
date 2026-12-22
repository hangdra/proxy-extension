let config = null;
let ruleShareState = null;

/* ---------- 工具 ---------- */
async function send(msg) {
  try {
    return await chrome.runtime.sendMessage(msg);
  } catch (e) {
    return { error: String(e && e.message || e) };
  }
}

function escapeAttr(s) {
  return String(s).replace(/"/g, "&quot;").replace(/</g, "&lt;");
}

function showToast(msg) {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.classList.add("show");
  setTimeout(() => t.classList.remove("show"), 1600);
}

function formatDateTime(ts) {
  if (!ts) return "—";
  const d = new Date(ts);
  const pad = n => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ` +
    `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/* ---------- 加载 ---------- */
async function load() {
  config = await send({ type: "getConfig" });
  if (config?.ruleShare && chrome.storage.local.get) {
    const {shareCredential} = await chrome.storage.local.get("shareCredential");
    if (shareCredential?.url === config.ruleShare.url) config.ruleShare.token = shareCredential.token;
  }
  if (!config || config.error) {
    showToast("读取配置失败");
    return;
  }
  ruleShareState = await send({ type: "getRuleShareState" });
  render();
  await renderSmartHosts();
}

function render() {
  const af = config.autoFallback || {};
  document.getElementById("verifySuccessfulPages").checked = !!af.verifySuccessfulPages;

  document.getElementById("modeSelect").value = config.mode;

  document.getElementById("autoEnabled").checked = af.enabled !== false;
  document.getElementById("afScheme").value = (af.proxy && af.proxy.scheme) || "http";
  document.getElementById("afHost").value = (af.proxy && af.proxy.host) || "";
  document.getElementById("afPort").value = (af.proxy && af.proxy.port) || "";
  renderEntry();
  document.getElementById("afTimeout").value = af.timeoutMs || 8000;
  document.getElementById("afReloads").value = af.maxAutoReloads ?? 2;
  document.getElementById("afCooldown").value = Math.round((af.cooldownMs || 300000) / 1000);
  document.getElementById("afSubdomains").checked = af.includeSubdomains !== false;
  document.getElementById("alwaysProxy").value = (af.alwaysProxy || []).join("\n");

  const fs = af.fastSwitch || {};
  document.getElementById("fastEnabled").checked = fs.enabled !== false;
  document.getElementById("fastTimeout").value = fs.directTimeoutMs || 1200;

  const link = splitShareLink(config.ruleShare?.url);
  document.getElementById("ruleShareUrl").value = link.url;
  document.getElementById("sharePassword").value = link.token || config.ruleShare?.token || "";
  renderRuleShare();

  renderRules();

  document.getElementById("bypassList").value = (config.bypassList || []).join("\n");
  document.getElementById("authUser").value = (config.auth && config.auth.username) || "";
  document.getElementById("authPass").value = (config.auth && config.auth.password) || "";
}

function renderRules() {
  const container = document.getElementById("rules");
  container.innerHTML = "";

  (config.rules || []).forEach((rule, idx) => {
    const el = document.createElement("div");
    el.className = "rule";
    el.innerHTML = `
      <div class="rule-head">
        <span class="order">#${idx + 1}</span>
        <div class="ops">
          <button class="up" data-up="${idx}" ${idx === 0 ? "disabled" : ""}>↑</button>
          <button class="down" data-down="${idx}" ${idx === config.rules.length - 1 ? "disabled" : ""}>↓</button>
          <button class="danger" data-remove="${idx}">删除</button>
        </div>
      </div>
      <div class="row">
        <label>名称</label>
        <input type="text" data-k="name" class="grow" value="${escapeAttr(rule.name)}" />
        <label class="toggle-wrap">
          <input type="checkbox" data-k="enabled" ${rule.enabled ? "checked" : ""} />
          启用
        </label>
      </div>
      <div class="row">
        <label>匹配</label>
        <input type="text" data-k="pattern" class="grow" value="${escapeAttr(rule.pattern)}" placeholder="*://*.example.com/*" />
      </div>
      <div class="row">
        <label>类型</label>
        <select data-k="scheme">
          ${["http", "https", "socks4", "socks5"].map(s =>
            `<option value="${s}" ${rule.proxy.scheme === s ? "selected" : ""}>${s.toUpperCase()}</option>`
          ).join("")}
        </select>
        <label>主机</label>
        <input type="text" data-k="host" class="grow" value="${escapeAttr(rule.proxy.host)}" />
        <label>端口</label>
        <input type="number" data-k="port" value="${rule.proxy.port}" style="width:100px" />
      </div>
    `;

    el.querySelectorAll("[data-k]").forEach(input => {
      input.addEventListener("input", () => {
        const k = input.dataset.k;
        const val = input.type === "checkbox" ? input.checked
          : input.type === "number" ? Number(input.value)
          : input.value;
        if (["scheme", "host", "port"].includes(k)) rule.proxy[k] = val;
        else rule[k] = val;
      });
    });

    el.querySelector("[data-remove]").addEventListener("click", () => {
      config.rules.splice(idx, 1);
      renderRules();
    });

    const upBtn = el.querySelector("[data-up]");
    if (upBtn) upBtn.addEventListener("click", () => {
      [config.rules[idx - 1], config.rules[idx]] = [config.rules[idx], config.rules[idx - 1]];
      renderRules();
    });

    const downBtn = el.querySelector("[data-down]");
    if (downBtn) downBtn.addEventListener("click", () => {
      [config.rules[idx + 1], config.rules[idx]] = [config.rules[idx], config.rules[idx + 1]];
      renderRules();
    });

    container.appendChild(el);
  });
}

/* ---------- 引用分流规则 ---------- */
function renderRuleShare() {
  const st = ruleShareState && typeof ruleShareState === "object" ? ruleShareState : {};
  const counts = st.counts || { direct: 0, proxy: 0 };
  const proxyCount = Number(counts.proxy) || 0;

  const status = document.getElementById("ruleShareStatus");
  let text = "";
  let cls = "share-status";

  if (st.error) {
    text = "同步失败：" + st.error;
    if (proxyCount > 0) text += "（保留上次成功同步的代理规则）";
    cls += " err";
  } else if (st.fetchedAt) {
    text = `上次同步：${formatDateTime(st.fetchedAt)} · 代理规则 ${proxyCount} 条`;
    if (st.ignored > 0) text += ` · 忽略 ${st.ignored} 条无效规则`;
    cls += " ok";
  } else if (st.lastAttemptAt) {
    text = "尚未成功同步";
  } else {
    text = "尚未同步（填写地址后每分钟自动同步一次）";
  }
  status.textContent = text;
  status.className = cls;

  const box = document.getElementById("ruleSharePreview");
  box.innerHTML = "";
  if (proxyCount === 0) return;

  const details = document.createElement("details");
  const summary = document.createElement("summary");
  summary.textContent = `查看已同步的代理规则（${proxyCount} 条）`;
  details.appendChild(summary);

  const list = Array.isArray(st.preview && st.preview.proxy) ? st.preview.proxy : [];
  const col = document.createElement("div");
  col.className = "share-col";

  const head = document.createElement("h3");
  head.textContent = `代理规则（${proxyCount} 条）`;
  col.appendChild(head);

  const listEl = document.createElement("div");
  listEl.className = "share-list";
  list.forEach(rule => {
    const row = document.createElement("div");
    row.className = "share-item";
    const typeEl = document.createElement("span");
    typeEl.className = "share-type";
    typeEl.textContent = rule.type;
    const valueEl = document.createElement("span");
    valueEl.textContent = rule.value;
    row.appendChild(typeEl);
    row.appendChild(valueEl);
    listEl.appendChild(row);
  });
  if (proxyCount > list.length) {
    const more = document.createElement("div");
    more.className = "share-more";
    more.textContent = `…还有 ${proxyCount - list.length} 条（仅显示前 ${list.length} 条）`;
    listEl.appendChild(more);
  }
  if (list.length === 0) {
    const empty = document.createElement("div");
    empty.className = "share-more";
    empty.textContent = "无";
    listEl.appendChild(empty);
  }
  col.appendChild(listEl);
  details.appendChild(col);
  box.appendChild(details);
}

async function loadRuleShareState() {
  const res = await send({ type: "getRuleShareState" });
  ruleShareState = res && typeof res === "object" ? res : {};
  renderRuleShare();
}

async function doRuleShareSync() {
  if (!config) return;
  const input = document.getElementById("ruleShareUrl");
  const btn = document.getElementById("btnRuleShareSync");
  const link = splitShareLink(input.value);
  const url = link.url;
  input.value = url;
  const token = link.token || document.getElementById("sharePassword").value;

  config.ruleShare = config.ruleShare || {};
  config.ruleShare.url = url;

  btn.disabled = true;
  btn.textContent = "同步中…";
  showToast("正在同步分流规则…");

  const res = await send({ type: "syncRuleShare", url, token, persist: true });
  if (res && res.state) ruleShareState = res.state;
  else await loadRuleShareState();

  renderRuleShare();
  btn.disabled = false;
  btn.textContent = "立即同步";

  if (res && res.ok) {
    showToast(`同步成功：代理规则 ${res.counts.proxy} 条`);
  } else if (res && res.cleared) {
    showToast("已清空引用的分流规则");
  } else if (res && res.reason === "empty-url") {
    showToast("未配置规则地址");
  } else {
    showToast("同步失败：" + ((res && res.error) || "未知错误"));
  }
}

async function renderSmartHosts() {
  const box = document.getElementById("smartHostList");
  const res = await send({ type: "getSmartHosts" });
  const hosts = (res && res.hosts) || [];

  box.innerHTML = "";
  if (hosts.length === 0) {
    box.innerHTML = `<div class="empty">本次会话还没有临时代管的站点。直连经复核不可用时才会临时走 VPN，不会写入配置。</div>`;
    document.getElementById("btnClearHosts").disabled = true;
    return;
  }

  document.getElementById("btnClearHosts").disabled = false;
  hosts.forEach(h => {
    const el = document.createElement("div");
    el.className = "host-item";
    el.innerHTML = `
      <span>${escapeAttr(h)}</span>
      <button class="tiny" data-remove="${escapeAttr(h)}">移除</button>
    `;
    box.appendChild(el);
  });
}

/* ---------- 表单绑定 ---------- */
document.getElementById("modeSelect").addEventListener("change", (e) => {
  config.mode = e.target.value;
});

document.getElementById("autoEnabled").addEventListener("change", (e) => {
  config.autoFallback = config.autoFallback || {};
  config.autoFallback.enabled = e.target.checked;
});

function renderEntry(selected) {
  const proxy = config.autoFallback?.proxy || {};
  const preset = [1080,1081].includes(Number(proxy.port)) && ["http","socks5"].includes(proxy.scheme);
  const entry = selected || (preset ? String(proxy.port) : "custom");
  document.getElementById("backendEntry").value = entry;
  document.getElementById("entryHint").textContent = {
    "1081":"普通网页先直连。始终代理、共享代理规则、失败后的探测和临时接管使用 1081。保留手动直连、绕过和固定节点。请先在后端设置默认代理。",
    "1080":"扩展交给 1080 的请求由后端再次分流，可能仍然直连。",
    custom:"按下方协议、主机和端口连接。实际出口由该代理决定。"
  }[entry];
}

document.getElementById("backendEntry").addEventListener("change", e => {
  const entry = e.target.value;
  if (entry !== "custom") {
    const proxy = config.autoFallback.proxy;
    proxy.port = Number(entry);
    if (proxy.scheme !== "socks5") proxy.scheme = "http";
    document.getElementById("afPort").value = entry;
    document.getElementById("afScheme").value = proxy.scheme;
  }
  renderEntry(entry);
});

document.getElementById("afScheme").addEventListener("change", (e) => {
  config.autoFallback = config.autoFallback || {};
  config.autoFallback.proxy = config.autoFallback.proxy || {};
  config.autoFallback.proxy.scheme = e.target.value;
  renderEntry();
});

document.getElementById("afHost").addEventListener("input", (e) => {
  config.autoFallback = config.autoFallback || {};
  config.autoFallback.proxy = config.autoFallback.proxy || {};
  config.autoFallback.proxy.host = e.target.value.trim();
});

document.getElementById("verifySuccessfulPages").addEventListener("change", e => {
  config.autoFallback = config.autoFallback || {};
  config.autoFallback.verifySuccessfulPages = e.target.checked;
});

document.getElementById("afPort").addEventListener("input", (e) => {
  config.autoFallback = config.autoFallback || {};
  config.autoFallback.proxy = config.autoFallback.proxy || {};
  config.autoFallback.proxy.port = Number(e.target.value);
  renderEntry();
});

document.getElementById("afTimeout").addEventListener("input", (e) => {
  config.autoFallback = config.autoFallback || {};
  config.autoFallback.timeoutMs = Number(e.target.value) || 8000;
});

document.getElementById("afReloads").addEventListener("input", (e) => {
  config.autoFallback = config.autoFallback || {};
  config.autoFallback.maxAutoReloads = Number(e.target.value);
});

document.getElementById("afCooldown").addEventListener("input", (e) => {
  config.autoFallback = config.autoFallback || {};
  config.autoFallback.cooldownMs = (Number(e.target.value) || 300) * 1000;
});

document.getElementById("afSubdomains").addEventListener("change", (e) => {
  config.autoFallback = config.autoFallback || {};
  config.autoFallback.includeSubdomains = e.target.checked;
});

document.getElementById("alwaysProxy").addEventListener("input", (e) => {
  config.autoFallback = config.autoFallback || {};
  config.autoFallback.alwaysProxy = e.target.value
    .split(/[\n,]/)
    .map(s => s.trim())
    .filter(Boolean);
});

document.getElementById("ruleShareUrl").addEventListener("input", (e) => {
  config.ruleShare = config.ruleShare || {};
  const link = splitShareLink(e.target.value);
  if (link.token || link.url !== config.ruleShare.url) document.getElementById("sharePassword").value = link.token;
  if (link.token) e.target.value = link.url;
  config.ruleShare = {url:link.url};
});

document.getElementById("btnRuleShareSync").addEventListener("click", doRuleShareSync);

document.getElementById("fastEnabled").addEventListener("change", (e) => {
  config.autoFallback = config.autoFallback || {};
  config.autoFallback.fastSwitch = config.autoFallback.fastSwitch || {};
  config.autoFallback.fastSwitch.enabled = e.target.checked;
});

document.getElementById("fastTimeout").addEventListener("input", (e) => {
  config.autoFallback = config.autoFallback || {};
  config.autoFallback.fastSwitch = config.autoFallback.fastSwitch || {};
  const v = Number(e.target.value);
  config.autoFallback.fastSwitch.directTimeoutMs = Number.isFinite(v) && v > 0 ? v : 1200;
});

document.getElementById("bypassList").addEventListener("input", (e) => {
  config.bypassList = e.target.value.split("\n").map(s => s.trim()).filter(Boolean);
});

document.getElementById("authUser").addEventListener("input", (e) => {
  config.auth = config.auth || {};
  config.auth.username = e.target.value;
});

document.getElementById("authPass").addEventListener("input", (e) => {
  config.auth = config.auth || {};
  config.auth.password = e.target.value;
});

document.getElementById("addRule").addEventListener("click", () => {
  config.rules = config.rules || [];
  config.rules.push({
    id: "rule_" + Date.now(),
    name: "新规则",
    enabled: true,
    pattern: "*://*/*",
    proxy: { scheme: "http", host: "127.0.0.1", port: 8080 }
  });
  renderRules();
});

document.getElementById("smartHostList").addEventListener("click", async (e) => {
  const host = e.target && e.target.dataset && e.target.dataset.remove;
  if (!host) return;
  await send({ type: "removeSmartHost", host });
  await renderSmartHosts();
});

document.getElementById("btnClearHosts").addEventListener("click", async () => {
  await send({ type: "clearSmartHosts" });
  await renderSmartHosts();
  showToast("已清除本次会话的临时代理站点");
});

document.getElementById("save").addEventListener("click", async () => {
  const {url} = splitShareLink(document.getElementById("ruleShareUrl").value);
  const token = document.getElementById("sharePassword").value;
  config.ruleShare = {url};
  await chrome.storage.local.set({config, shareCredential:url && token ? {url,token} : null});
  await send({ type: "applyProxy" });
  showToast("已保存并应用");
});

document.getElementById("reset").addEventListener("click", async () => {
  if (!confirm("确认恢复默认配置？")) return;
  const def = await send({ type: "getDefaultConfig" });
  if (!def || def.error) { showToast("获取默认配置失败"); return; }
  config = def;
  await chrome.storage.local.set({ config, shareCredential:null });
  await send({ type: "applyProxy" });

  // 默认配置没有规则地址：顺手清掉已同步的规则和定时任务
  const cleared = await send({ type: "syncRuleShare", url: "", persist: true });
  if (cleared && cleared.state) ruleShareState = cleared.state;

  render();
  await renderSmartHosts();
  showToast("已恢复默认");
});

/* 后台每分钟同步完成后刷新状态 */
chrome.runtime.onMessage.addListener((msg) => {
  if (msg && msg.type === "ruleShareChanged") {
    loadRuleShareState();
  }
});

load();
