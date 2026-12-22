import { readFileSync } from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

export function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

export function settle(ms = 30) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

export function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json" }
  });
}

export function createChromeMock(initialLocal = {}) {
  const local = clone(initialLocal);
  const session = {};
  const alarms = new Map();
  const proxyCalls = [];
  const listeners = {
    message: [],
    installed: [],
    startup: [],
    storageChanged: [],
    alarm: []
  };

  function notifyStorageChanges(changes) {
    for (const fn of listeners.storageChanged) fn(changes, "local");
  }

  function getFrom(store, keys) {
    if (keys == null) return clone(store);
    const list = typeof keys === "string"
      ? [keys]
      : Array.isArray(keys)
        ? keys
        : Object.keys(keys);
    const out = {};
    for (const key of list) {
      if (Object.prototype.hasOwnProperty.call(store, key)) out[key] = clone(store[key]);
    }
    return out;
  }

  const storageLocal = {
    async get(keys) { return getFrom(local, keys); },
    async set(items) {
      const changes = {};
      for (const [key, value] of Object.entries(items)) {
        changes[key] = { oldValue: local[key], newValue: clone(value) };
        local[key] = clone(value);
      }
      notifyStorageChanges(changes);
    },
    async remove(keys) {
      const list = typeof keys === "string" ? [keys] : keys;
      const changes = {};
      for (const key of list) {
        changes[key] = { oldValue: local[key] };
        delete local[key];
      }
      notifyStorageChanges(changes);
    }
  };

  const chrome = {
    storage: {
      local: storageLocal,
      session: {
        async get(keys) { return getFrom(session, keys); },
        async set(items) { Object.assign(session, clone(items)); }
      },
      onChanged: { addListener: fn => listeners.storageChanged.push(fn) }
    },
    runtime: {
      onMessage: { addListener: fn => listeners.message.push(fn) },
      onInstalled: { addListener: fn => listeners.installed.push(fn) },
      onStartup: { addListener: fn => listeners.startup.push(fn) },
      async sendMessage() { return undefined; },
      async openOptionsPage() {}
    },
    proxy: {
      settings: {
        async set(args) { proxyCalls.push(clone(args)); },
        async clear(args) { proxyCalls.push({ ...clone(args), cleared: true }); }
      }
    },
    alarms: {
      async create(name, info) {
        alarms.set(name, {
          name,
          delayInMinutes: info.delayInMinutes,
          periodInMinutes: info.periodInMinutes,
          scheduledTime: Date.now() + (info.delayInMinutes || 0) * 60000
        });
      },
      async get(name) { return alarms.get(name) || null; },
      async clear(name) { alarms.delete(name); return true; },
      onAlarm: { addListener: fn => listeners.alarm.push(fn) }
    },
    action: {
      async setBadgeText() {},
      async setBadgeBackgroundColor() {}
    },
    tabs: {
      list: [],
      async query() { return clone(this.list); },
      async get(tabId) {
        const tab = this.list.find(t => t.id === tabId);
        if (!tab) throw new Error("no tab");
        return clone(tab);
      },
      async update() {},
      async reload() {},
      onActivated: { addListener() {} },
      onCreated: { addListener() {} },
      onRemoved: { addListener() {} },
      onUpdated: { addListener() {} }
    },
    webRequest: {
      onBeforeRequest: { addListener() {} },
      onBeforeRedirect: { addListener() {} },
      onResponseStarted: { addListener() {} },
      onCompleted: { addListener() {} },
      onErrorOccurred: { addListener() {} },
      onAuthRequired: { addListener() {} }
    }
  };

  async function sendMessage(msg) {
    const listener = listeners.message[0];
    if (!listener) throw new Error("background has no message listener");
    return await new Promise((resolve, reject) => {
      let settled = false;
      const done = response => {
        if (!settled) {
          settled = true;
          resolve(response);
        }
      };
      try {
        listener(msg, {}, done);
        setTimeout(() => {
          if (!settled) {
            settled = true;
            resolve(undefined);
          }
        }, 2000);
      } catch (e) {
        reject(e);
      }
    });
  }

  return {
    chrome,
    local,
    session,
    alarms,
    proxyCalls,
    listeners,
    sendMessage
  };
}

const BACKGROUND_EXPORTS = `
globalThis.__bg = {
  DEFAULT_CONFIG,
  clone,
  migrateConfig,
  getConfig,
  ruleShare,
  ruleShareReady,
  configReady,
  stateReady,
  sanitizeShareRules,
  normalizeShareRule,
  normalizeShareDomain,
  normalizeShareCidr,
  ipv4ToInt,
  matchesSharedHost,
  buildAutoPac,
  buildRulePac,
  applyProxy,
  applyAutoProxyLocked,
  getRuleShareState,
  syncRuleShare,
  reconcileRuleShare,
  clearRuleShareRules,
  getSmartStatus,
  matchRule,
  resolveSharedProxy,
  failover,
  fastNav,
  checkInternet,
  probeAndFailover,
  verifyDirectHost,
  verifyDirectResponse,
  fetchSignature,
  probeResponseUsable,
  responseSignatureMatches,
  isDirectVerified,
  isDirectFailoverHost,
  handleRequestError,
  CONNECTIVITY_ERRORS
};
`;

export async function loadBackground({ config, local, fetchImpl } = {}) {
  const seeded = { ...(local || {}) };
  if (config !== undefined) seeded.config = config;

  const mock = createChromeMock(seeded);
  const context = vm.createContext({
    importScripts: name => vm.runInContext(readFileSync(path.join(ROOT,name),"utf8"),context),
    chrome: mock.chrome,
    console,
    fetch: fetchImpl || (async () => { throw new Error("unexpected fetch"); }),
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    URL,
    URLSearchParams,
    AbortController,
    AbortSignal,
    performance,
    Response,
    Headers,
    Request,
    TextEncoder,
    TextDecoder
  });

  const code = readFileSync(path.join(ROOT, "background.js"), "utf8") + BACKGROUND_EXPORTS;
  vm.runInContext(code, context, { filename: "background.js" });

  const bg = context.__bg;
  await bg.configReady;
  await bg.ruleShareReady;
  await bg.stateReady;
  await settle(20);

  return { bg, mock, context };
}

export function findProxy(pac, url) {
  const host = new URL(url).hostname.toLowerCase();
  const fn = new Function("url", "host", pac + "\nreturn FindProxyForURL(url, host);");
  return fn(url, host);
}

/* 最新一次 chrome.proxy.settings.set/clear 之后，这个 URL 是否会走代理。
 * 测试里的 fetch mock 用它模拟“浏览器当前 PAC 的实际路由”。 */
export function routeViaProxy(mock, url) {
  for (let i = mock.proxyCalls.length - 1; i >= 0; i--) {
    const call = mock.proxyCalls[i];
    if (!call) continue;
    if (call.cleared) return false;
    const value = call.value;
    if (!value) continue;
    if (value.mode === "direct") return false;
    if (value.mode === "pac_script") {
      try {
        return findProxy(value.pacScript.data, url) !== "DIRECT";
      } catch {
        return false;
      }
    }
    if (value.mode === "fixed_servers") return true;
    if (value.mode === "auto_detect" || value.mode === "system") return false;
  }
  return false;
}

export function baseConfig(overrides = {}) {
  const base = {
    enabled: true,
    mode: "auto_fallback",
    autoFallback: {
      enabled: true,
      proxy: { scheme: "http", host: "127.0.0.1", port: 7890 },
      timeoutMs: 1000,
      maxAutoReloads: 1,
      includeSubdomains: true,
      cooldownMs: 60 * 1000,
      alwaysProxy: [],
      fastSwitch: { enabled: true, directTimeoutMs: 1200 }
    },
    rules: [],
    bypassList: [],
    auth: { username: "", password: "" },
    pacScript: { url: "", data: "" },
    ruleShare: { url: "" }
  };
  return { ...base, ...clone(overrides) };
}

/* ---------------- 选项页的最小 DOM / chrome 模拟 ---------------- */

const OPTION_IDS = [
  "toast",
  "modeSelect", "autoEnabled",
  "backendEntry", "entryHint", "afScheme", "afHost", "afPort", "verifySuccessfulPages", "afTimeout", "afReloads", "afCooldown", "afSubdomains",
  "fastEnabled", "fastTimeout", "alwaysProxy",
  "sharePassword", "ruleShareUrl", "ruleShareStatus", "ruleSharePreview", "btnRuleShareSync",
  "smartHostList", "btnClearHosts",
  "rules", "addRule", "bypassList", "authUser", "authPass",
  "save", "reset"
];

export function createDom() {
  const elements = new Map();

  function makeElement(tagName) {
    const el = {
      tagName: String(tagName || "div").toUpperCase(),
      id: "",
      className: "",
      textContent: "",
      value: "",
      checked: false,
      disabled: false,
      style: {},
      dataset: {},
      children: [],
      listeners: {},
      classList: {
        add() {},
        remove() {},
        contains() { return false; }
      },
      addEventListener(type, fn) {
        (this.listeners[type] = this.listeners[type] || []).push(fn);
      },
      dispatch(type, extra = {}) {
        for (const fn of this.listeners[type] || []) {
          fn({ target: this, ...extra });
        }
      },
      appendChild(child) {
        this.children.push(child);
        return child;
      },
      querySelector() { return makeElement("div"); },
      querySelectorAll() { return []; }
    };

    let innerHTML = "";
    Object.defineProperty(el, "innerHTML", {
      get() { return innerHTML; },
      set(value) {
        innerHTML = String(value);
        // 真实 DOM 里 innerHTML = "" 会清空子节点
        if (innerHTML === "") el.children = [];
      }
    });
    return el;
  }

  for (const id of OPTION_IDS) {
    const el = makeElement(id.startsWith("btn") || id === "save" || id === "reset" || id === "addRule"
      ? "button"
      : "input");
    el.id = id;
    elements.set(id, el);
  }

  const document = {
    getElementById(id) { return elements.get(id) || null; },
    createElement(tagName) { return makeElement(tagName); }
  };

  return { document, elements };
}

export function createOptionsChrome({ config, state, defaultConfig }) {
  let currentState = clone(state || {});
  const sent = [];
  const messageListeners = [];
  const storage = { config: clone(config) };
  const defaults = clone(defaultConfig || { ...config, ruleShare: { url: "" } });

  const chrome = {
    storage: {
      local: {
        async set(items) {
          if (items && items.config) storage.config = clone(items.config);
        }
      }
    },
    runtime: {
      onMessage: {
        addListener(fn) { messageListeners.push(fn); }
      },
      async sendMessage(msg) {
        sent.push(clone(msg));
        switch (msg.type) {
          case "getConfig":
            return clone(storage.config);
          case "getRuleShareState":
            return clone(currentState);
          case "getSmartHosts":
            return { hosts: [] };
          case "getDefaultConfig":
            return clone(defaults);
          case "applyProxy":
            return { ok: true };
          case "syncRuleShare": {
            storage.config.ruleShare = {
              ...(storage.config.ruleShare || {}),
              url: msg.url || ""
            };
            currentState = {
              ...currentState,
              url: msg.url || "",
              lastAttemptUrl: msg.url || "",
              fetchedAt: msg.url ? Date.now() : 0,
              lastAttemptAt: Date.now(),
              error: msg.url ? "" : "未配置分流规则地址",
              counts: msg.url ? { direct: 1, proxy: 2 } : { direct: 0, proxy: 0 },
              preview: msg.url
                ? { direct: [{ type: "domain", value: "direct.example" }], proxy: [
                  { type: "domain-suffix", value: "proxy.example" },
                  { type: "ip-cidr", value: "8.8.8.0/24" }
                ] }
                : { direct: [], proxy: [] }
            };
            return {
              ok: !!msg.url,
              counts: currentState.counts,
              state: clone(currentState),
              ...(msg.url ? {} : { skipped: true, reason: "empty-url", cleared: true })
            };
          }
          default:
            return {};
        }
      }
    }
  };

  return {
    chrome,
    storage,
    sent,
    getState() { return currentState; },
    setState(next) { currentState = clone(next); },
    fireMessage(msg) {
      for (const fn of messageListeners) fn(msg);
    }
  };
}

export function loadOptions({ document, chrome }) {
  const context = vm.createContext({
    document,
    URL,
    chrome,
    console,
    setTimeout,
    clearTimeout,
    confirm: () => true
  });
  vm.runInContext(readFileSync(path.join(ROOT,"share_credentials.js"),"utf8"), context);
  const code = readFileSync(path.join(ROOT, "options.js"), "utf8");
  vm.runInContext(code, context, { filename: "options.js" });
  return context;
}
