import test from "node:test";
import assert from "node:assert/strict";
import {
  baseConfig,
  createDom,
  createOptionsChrome,
  loadOptions,
  settle
} from "./helpers.mjs";

const SHARE_URL = "http://localhost:8080/api/rule-share?password=test";

function fixedState(overrides = {}) {
  return {
    url: SHARE_URL,
    lastAttemptUrl: SHARE_URL,
    fetchedAt: Date.parse("2026-12-12T07:30:00+08:00"),
    lastAttemptAt: Date.parse("2026-12-12T07:30:00+08:00"),
    error: "",
    ignored: 0,
    counts: { direct: 2, proxy: 3 },
    preview: {
      direct: [
        { type: "domain-suffix", value: "localhost" },
        { type: "ip-cidr", value: "127.0.0.1/32" }
      ],
      proxy: [
        { type: "domain-suffix", value: "example.com" },
        { type: "domain-keyword", value: "google" },
        { type: "ip-cidr", value: "8.8.8.0/24" }
      ]
    },
    intervalMinutes: 1,
    alarmActive: true,
    ...overrides
  };
}

test("options page renders the rule share url, status and preview", async () => {
  const config = baseConfig({ ruleShare: { url: SHARE_URL } });
  const { document, elements } = createDom();
  const mock = createOptionsChrome({ config, state: fixedState() });

  loadOptions({ document, chrome: mock.chrome });
  await settle(30);

  assert.equal(elements.get("ruleShareUrl").value, SHARE_URL.split("?")[0]);

  const status = elements.get("ruleShareStatus");
  assert.match(status.textContent, /代理规则 3 条/);
  assert.equal(status.className, "share-status ok");

  const preview = elements.get("ruleSharePreview");
  assert.equal(preview.children.length, 1);
  assert.match(preview.children[0].children[0].textContent, /查看已同步的代理规则（3 条）/);

  // 只展示实际同步的代理规则（后台的直连规则不再下发，也不展示）
  const cols = preview.children[0].children[1];
  assert.equal(cols.className, "share-col");
  assert.equal(cols.children[0].textContent, "代理规则（3 条）");
  assert.equal(cols.children[1].children.length, 3);
});

test("options page shows sync errors and keeps the last counts", async () => {
  const config = baseConfig({ ruleShare: { url: SHARE_URL } });
  const { document, elements } = createDom();
  const mock = createOptionsChrome({
    config,
    state: fixedState({ error: "接口返回 HTTP 503", fetchedAt: 0 })
  });

  loadOptions({ document, chrome: mock.chrome });
  await settle(30);

  const status = elements.get("ruleShareStatus");
  assert.match(status.textContent, /同步失败：接口返回 HTTP 503/);
  assert.match(status.textContent, /保留上次成功同步的代理规则/);
  assert.equal(status.className, "share-status err");
});

test("sync button sends the typed url and refreshes the status", async () => {
  const config = baseConfig({ ruleShare: { url: "" } });
  const { document, elements } = createDom();
  const mock = createOptionsChrome({
    config,
    state: fixedState({
      url: "",
      lastAttemptUrl: "",
      fetchedAt: 0,
      lastAttemptAt: 0,
      counts: { direct: 0, proxy: 0 },
      preview: { direct: [], proxy: [] }
    })
  });

  loadOptions({ document, chrome: mock.chrome });
  await settle(30);

  assert.equal(document.getElementById("ruleSharePreview").children.length, 0);

  const input = elements.get("ruleShareUrl");
  input.value = SHARE_URL;
  input.dispatch("input");

  const button = elements.get("btnRuleShareSync");
  button.dispatch("click");
  await settle(40);

  const syncMsg = mock.sent.find(msg => msg.type === "syncRuleShare");
  assert.ok(syncMsg, "should send syncRuleShare");
  assert.equal(syncMsg.url, SHARE_URL.split("?")[0]);
  assert.equal(syncMsg.persist, true);
  assert.equal(mock.storage.config.ruleShare.url, SHARE_URL.split("?")[0]);

  const status = elements.get("ruleShareStatus");
  assert.match(status.textContent, /代理规则 2 条/);
  assert.equal(button.disabled, false);
  assert.equal(button.textContent, "立即同步");
});

test("ruleShareChanged message refreshes the displayed state", async () => {
  const config = baseConfig({ ruleShare: { url: SHARE_URL } });
  const { document, elements } = createDom();
  const mock = createOptionsChrome({ config, state: fixedState() });

  loadOptions({ document, chrome: mock.chrome });
  await settle(30);

  mock.setState(fixedState({
    fetchedAt: Date.parse("2026-12-12T08:00:00+08:00"),
    counts: { direct: 7, proxy: 9 },
    preview: {
      direct: [{ type: "domain", value: "new.example" }],
      proxy: [{ type: "domain-suffix", value: "new-proxy.example" }]
    }
  }));

  mock.fireMessage({ type: "ruleShareChanged" });
  await settle(30);

  const status = elements.get("ruleShareStatus");
  assert.match(status.textContent, /代理规则 9 条/);
});

test("reset clears the rule share address and state", async () => {
  const config = baseConfig({ ruleShare: { url: SHARE_URL } });
  const { document, elements } = createDom();
  const mock = createOptionsChrome({
    config,
    state: fixedState(),
    defaultConfig: baseConfig()
  });

  loadOptions({ document, chrome: mock.chrome });
  await settle(30);

  elements.get("reset").dispatch("click");
  await settle(40);

  const syncMsg = mock.sent.filter(msg => msg.type === "syncRuleShare").pop();
  assert.ok(syncMsg);
  assert.equal(syncMsg.url, "");
  assert.equal(mock.storage.config.ruleShare.url, "");
  assert.equal(elements.get("ruleShareUrl").value, "");
  assert.equal(elements.get("ruleSharePreview").children.length, 0);
});

test("selecting 1081 preserves the configured host and saves the new port", async () => {
  const config = baseConfig();
  config.autoFallback.proxy.host = "local.example";
  const {document,elements} = createDom();
  const mock = createOptionsChrome({config,state:fixedState()});
  loadOptions({document,chrome:mock.chrome});
  await settle(30);
  const entry = elements.get("backendEntry");
  assert.equal(entry.value, "custom");
  entry.value = "1081";
  entry.dispatch("change");
  elements.get("save").dispatch("click");
  await settle(30);
  assert.equal(mock.storage.config.autoFallback.proxy.port,1081);
  assert.equal(mock.storage.config.autoFallback.proxy.host,"local.example");
});
