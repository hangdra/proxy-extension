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

  document.getElementById("modeSelect").value = config.mode;

  document.getElementById("autoEnabled").checked = af.enabled !== false;
  document.getElementById("afScheme").value = (af.proxy && af.proxy.scheme) || "http";
  document.getElementById("afHost").value = (af.proxy && af.proxy.host) || "";
  document.getElementById("afPort").value = (af.proxy && af.proxy.port) || "";
  document.getElementById("afTimeout").value = af.timeoutMs || 8000;
  document.getElementById("afReloads").value = af.maxAutoReloads ?? 2;
  document.getElementById("afCooldown").value = Math.round((af.cooldownMs || 300000) / 1000);
  document.getElementById("afSubdomains").checked = af.includeSubdomains !== false;
  document.getElementById("alwaysProxy").value = (af.alwaysProxy || []).join("\n");

  const fs = af.fastSwitch || {};
  document.getElementById("fastEnabled").checked = fs.enabled !== false;
  document.getElementById("fastTimeout").value = fs.directTimeoutMs || 1200;

  document.getElementById("ruleShareUrl").value = (config.ruleShare && config.ruleShare.url) || "";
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
  const total = (counts.direct || 0) + (counts.proxy || 0);

  const status = document.getElementById("ruleShareStatus");
  let text = "";
  let cls = "share-status";

  if (st.error) {
    text = "同步失败：" + st.error;
    if (total > 0) text += "（保留上次成功同步的规则）";
    cls += " err";
  } else if (st.fetchedAt) {
    text = `上次同步：${formatDateTime(st.fetchedAt)} · 直连 ${counts.direct} 条 · 分流 ${counts.proxy} 条`;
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
  if (total === 0) return;

  const details = document.createElement("details");
  const summary = document.createElement("summary");
  summary.textContent = `查看已同步规则（直连 ${counts.direct} · 分流 ${counts.proxy}）`;
  details.appendChild(summary);

  const cols = document.createElement("div");
  cols.className = "share-cols";

  [["direct", "直连"], ["proxy", "分流"]].forEach(([key, label]) => {
    const totalCount = counts[key] || 0;
    const list = Array.isArray(st.preview && st.preview[key]) ? st.preview[key] : [];
    const col = document.createElement("div");
    col.className = "share-col";

    const head = document.createElement("h3");
    head.textContent = `${label}（${totalCount} 条）`;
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
    if (totalCount > list.length) {
      const more = document.createElement("div");
      more.className = "share-more";
      more.textContent = `…还有 ${totalCount - list.length} 条（仅显示前 ${list.length} 条）`;
      listEl.appendChild(more);
    }
    if (list.length === 0) {
      const empty = document.createElement("div");
      empty.className = "share-more";
      empty.textContent = "无";
      listEl.appendChild(empty);
    }

    col.appendChild(listEl);
    cols.appendChild(col);
  });

  details.appendChild(cols);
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
  const url = input.value.trim();

  config.ruleShare = config.ruleShare || {};
  config.ruleShare.url = url;

  btn.disabled = true;
  btn.textContent = "同步中…";
  showToast("正在同步分流规则…");

  const res = await send({ type: "syncRuleShare", url, persist: true });
  if (res && res.state) ruleShareState = res.state;
  else await loadRuleShareState();

  renderRuleShare();
  btn.disabled = false;
  btn.textContent = "立即同步";

  if (res && res.ok) {
    showToast(`同步成功：直连 ${res.counts.direct} 条，分流 ${res.counts.proxy} 条`);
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
    box.innerHTML = `<div class="empty">还没有站点被自动启用代理。访问失败的站点会出现在这里。</div>`;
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

document.getElementById("afScheme").addEventListener("change", (e) => {
  config.autoFallback = config.autoFallback || {};
  config.autoFallback.proxy = config.autoFallback.proxy || {};
  config.autoFallback.proxy.scheme = e.target.value;
});

document.getElementById("afHost").addEventListener("input", (e) => {
  config.autoFallback = config.autoFallback || {};
  config.autoFallback.proxy = config.autoFallback.proxy || {};
  config.autoFallback.proxy.host = e.target.value.trim();
});

document.getElementById("afPort").addEventListener("input", (e) => {
  config.autoFallback = config.autoFallback || {};
  config.autoFallback.proxy = config.autoFallback.proxy || {};
  config.autoFallback.proxy.port = Number(e.target.value);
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
  config.ruleShare.url = e.target.value.trim();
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
  showToast("已清除所有自动代理站点");
});

document.getElementById("save").addEventListener("click", async () => {
  await chrome.storage.local.set({ config });
  await send({ type: "applyProxy" });
  showToast("已保存并应用");
});

document.getElementById("reset").addEventListener("click", async () => {
  if (!confirm("确认恢复默认配置？")) return;
  const def = await send({ type: "getDefaultConfig" });
  if (!def || def.error) { showToast("获取默认配置失败"); return; }
  config = def;
  await chrome.storage.local.set({ config });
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
