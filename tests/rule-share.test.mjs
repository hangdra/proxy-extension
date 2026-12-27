import test from "node:test";
import assert from "node:assert/strict";
import {
  baseConfig,
  clone,
  findProxy,
  jsonResponse,
  loadBackground,
  settle
} from "./helpers.mjs";

const SHARE_URL = "http://localhost:8080/api/rule-share?password=test";

const SAMPLE_RULES = {
  direct: [
    { type: "domain-suffix", value: "localhost" },
    { type: "ip-cidr", value: "127.0.0.1/32" },
    { type: "domain", value: "Exact.Direct.Example" },
    { type: "domain-keyword", value: "direct-kw" },
    { type: "domain-suffix", value: "*.suffix.direct.example" }
  ],
  proxy: [
    { type: "domain-suffix", value: "proxy.example" },
    { type: "ip-cidr", value: "8.8.8.0/24" }
  ]
};

test("normalizeShareRule accepts all four documented types", async () => {
  const { bg } = await loadBackground({ config: baseConfig() });
  const normalize = bg.normalizeShareRule;

  assert.deepEqual(clone(normalize({ type: "domain", value: "Example.COM" })), {
    type: "domain", value: "example.com"
  });
  assert.deepEqual(clone(normalize({ type: "domain-suffix", value: "*.Example.com" })), {
    type: "domain-suffix", value: "example.com"
  });
  assert.deepEqual(clone(normalize({ type: "domain-suffix", value: "localhost" })), {
    type: "domain-suffix", value: "localhost"
  });
  assert.deepEqual(clone(normalize({ type: "domain-keyword", value: "Google" })), {
    type: "domain-keyword", value: "google"
  });
  assert.deepEqual(clone(normalize({ type: "ip-cidr", value: "8.8.8.9/24" })), {
    type: "ip-cidr", value: "8.8.8.0/24"
  });
  assert.deepEqual(clone(normalize({ type: "ip-cidr", value: "1.2.3.4" })), {
    type: "ip-cidr", value: "1.2.3.4/32"
  });

  // IPv6
  assert.deepEqual(clone(normalize({ type: "ip-cidr", value: "::1/128" })), {
    type: "ip-cidr", value: "::1/128"
  });
  assert.deepEqual(clone(normalize({ type: "ip-cidr", value: "FC00::/7" })), {
    type: "ip-cidr", value: "fc00::/7"
  });
  assert.deepEqual(clone(normalize({ type: "ip-cidr", value: "fe80::/10" })), {
    type: "ip-cidr", value: "fe80::/10"
  });
  assert.deepEqual(clone(normalize({ type: "ip-cidr", value: "2001:DB8:1:2::5/64" })), {
    type: "ip-cidr", value: "2001:db8:1:2::/64"
  });
  assert.deepEqual(clone(normalize({ type: "ip-cidr", value: "::ffff:192.168.1.1/120" })), {
    type: "ip-cidr", value: "::ffff:c0a8:100/120"
  });

  assert.equal(normalize({ type: "domain", value: "bad value" }), null);
  assert.equal(normalize({ type: "ip-cidr", value: "8.8.8.0/33" }), null);
  assert.equal(normalize({ type: "ip-cidr", value: "::1/129" }), null);
  assert.equal(normalize({ type: "ip-cidr", value: "2001:db8::gg/64" }), null);
  assert.equal(normalize({ type: "ip-cidr", value: "1:2:3:4:5:6:7:8:9" }), null);
  assert.equal(normalize({ type: "unknown", value: "x" }), null);
  assert.equal(normalize({ type: "domain", value: "" }), null);
});

test("sanitizeShareRules syncs only proxy rules, de-duplicates, sorts and ignores invalid entries", async () => {
  const { bg } = await loadBackground({ config: baseConfig() });
  const result = bg.sanitizeShareRules({
    direct: [
      { type: "domain", value: "b.example" },
      { type: "domain", value: "a.example" },
      { type: "domain", value: "a.example" },
      { type: "nope", value: "x" },
      null
    ],
    proxy: [
      { type: "domain-suffix", value: "proxy.example" },
      { type: "domain", value: "b.example" },
      { type: "domain", value: "a.example" },
      { type: "domain", value: "a.example" },
      { type: "nope", value: "x" },
      null
    ]
  });

  // 后台下发的直连规则一律不同步
  assert.deepEqual(clone(result.rules.direct), []);
  assert.deepEqual(clone(result.rules.proxy), [
    { type: "domain", value: "a.example" },
    { type: "domain", value: "b.example" },
    { type: "domain-suffix", value: "proxy.example" }
  ]);
  assert.equal(result.ignored, 2);
});

test("auto PAC ignores shared direct rules and only honors shared proxy rules", async () => {
  const config = baseConfig({
    bypassList: ["local-direct.example"],
    autoFallback: {
      ...baseConfig().autoFallback,
      alwaysProxy: ["local-proxy.example", "conflict.example"]
    },
    ruleShare: { url: SHARE_URL }
  });

  const { bg } = await loadBackground({
    config,
    fetchImpl: async () => jsonResponse({
      direct: [
        ...SAMPLE_RULES.direct,
        { type: "domain", value: "conflict.example" },
        { type: "domain", value: "local-proxy.example" }
      ],
      proxy: [
        ...SAMPLE_RULES.proxy,
        { type: "domain", value: "conflict.example" }
      ]
    })
  });

  const synced = await bg.syncRuleShare({ url: SHARE_URL, force: true });
  assert.equal(synced.ok, true);
  assert.deepEqual(clone(synced.counts), { direct: 0, proxy: 3 });

  const pac = bg.buildAutoPac(await bg.getConfig(), []);

  // 本地绕过列表最优先
  assert.equal(findProxy(pac, "http://sub.local-direct.example/"), "DIRECT");

  // 后台的直连规则不再同步，不能压过本地“始终代理”
  assert.equal(findProxy(pac, "http://local-proxy.example/"), "PROXY 127.0.0.1:7890");
  assert.equal(findProxy(pac, "http://conflict.example/"), "PROXY 127.0.0.1:7890");

  // 引用规则的分流部分
  assert.equal(findProxy(pac, "http://a.proxy.example/"), "PROXY 127.0.0.1:7890");
  assert.equal(findProxy(pac, "http://8.8.8.8/"), "PROXY 127.0.0.1:7890");

  // 其余仍直连
  assert.equal(findProxy(pac, "http://other.example/"), "DIRECT");
});

test("auto PAC handles IPv4 and IPv6 CIDR rules", async () => {
  const config = baseConfig({ ruleShare: { url: SHARE_URL } });
  const { bg } = await loadBackground({
    config,
    fetchImpl: async () => jsonResponse({
      direct: [
        { type: "ip-cidr", value: "127.0.0.0/8" },
        { type: "ip-cidr", value: "::1/128" },
        { type: "ip-cidr", value: "fc00::/7" },
        { type: "ip-cidr", value: "fe80::/10" }
      ],
      proxy: [
        { type: "ip-cidr", value: "8.8.8.0/24" },
        { type: "ip-cidr", value: "2001:db8::/32" }
      ]
    })
  });

  const res = await bg.syncRuleShare({ url: SHARE_URL, force: true });
  assert.equal(res.ok, true);
  assert.deepEqual(clone(res.counts), { direct: 0, proxy: 2 });

  const pac = bg.buildAutoPac(await bg.getConfig(), []);
  assert.equal(findProxy(pac, "http://127.0.0.1/"), "DIRECT");
  assert.equal(findProxy(pac, "http://[::1]/"), "DIRECT");
  assert.equal(findProxy(pac, "http://[fd00::1]/"), "DIRECT");
  assert.equal(findProxy(pac, "http://[fe80::1]/"), "DIRECT");
  assert.equal(findProxy(pac, "http://8.8.8.8/"), "PROXY 127.0.0.1:7890");
  assert.equal(findProxy(pac, "http://[2001:db8::1]/"), "PROXY 127.0.0.1:7890");
  assert.equal(findProxy(pac, "http://[2001:db9::1]/"), "DIRECT");
  assert.equal(findProxy(pac, "http://[fec0::1]/"), "DIRECT");
});

test("pac_script PAC merges shared proxy rules and ignores shared direct rules", async () => {
  const config = baseConfig({
    mode: "pac_script",
    rules: [{
      id: "rule_all",
      name: "全部走本地 SOCKS",
      enabled: true,
      pattern: "*://*/*",
      proxy: { scheme: "socks5", host: "127.0.0.1", port: 1080 }
    }],
    bypassList: ["bypass.example"],
    ruleShare: { url: SHARE_URL }
  });

  const { bg } = await loadBackground({
    config,
    fetchImpl: async () => jsonResponse({
      direct: [
        { type: "domain-suffix", value: "direct.example" }
      ],
      proxy: [
        { type: "domain-suffix", value: "proxy.example" },
        { type: "domain", value: "bypass.example" }
      ]
    })
  });

  const synced = await bg.syncRuleShare({ url: SHARE_URL, force: true });
  assert.equal(synced.ok, true);

  const current = await bg.getConfig();
  const pac = bg.buildRulePac(current);

  // 后台直连规则不再同步：本地 catch-all 规则照常生效，不会被直连名单抢走
  assert.equal(findProxy(pac, "http://a.direct.example/"), "SOCKS5 127.0.0.1:1080");
  // 本地绕过列表同样优先
  assert.equal(findProxy(pac, "http://bypass.example/"), "DIRECT");
  // 本地显式规则优先于引用规则的分流部分
  assert.equal(findProxy(pac, "http://a.proxy.example/"), "SOCKS5 127.0.0.1:1080");

  // 去掉 catch-all 后，分流部分使用 VPN 代理
  const noCatchAll = await bg.getConfig();
  noCatchAll.rules = [{
    id: "rule_local",
    name: "本地站点",
    enabled: true,
    pattern: "*://*.local.example/*",
    proxy: { scheme: "socks5", host: "127.0.0.1", port: 1081 }
  }];
  const pac2 = bg.buildRulePac(noCatchAll);
  assert.equal(findProxy(pac2, "http://a.proxy.example/"), "PROXY 127.0.0.1:7890");
  assert.equal(findProxy(pac2, "http://www.local.example/"), "SOCKS5 127.0.0.1:1081");
});

test("successful sync stores rules, persists state and keeps a one-minute alarm", async () => {
  const config = baseConfig({ ruleShare: { url: SHARE_URL } });
  let calls = 0;

  const { bg, mock } = await loadBackground({
    config,
    fetchImpl: async () => {
      calls++;
      return jsonResponse(SAMPLE_RULES);
    }
  });

  const result = await bg.syncRuleShare({ url: SHARE_URL, force: true });
  assert.equal(result.ok, true);
  assert.deepEqual(clone(result.counts), { direct: 0, proxy: 2 });
  assert.equal(calls >= 1, true);

  assert.equal(bg.ruleShare.url, SHARE_URL.split("?")[0]);
  assert.ok(bg.ruleShare.fetchedAt > 0);
  assert.equal(bg.ruleShare.rules.direct.length, 0);
  assert.equal(bg.ruleShare.rules.proxy.length, 2);

  const saved = mock.local.ruleShareState;
  assert.equal(saved.url, SHARE_URL.split("?")[0]);
  assert.equal(saved.rules.direct.length, 0);
  assert.equal(saved.rules.proxy.length, 2);

  // 同步成功后应该真的把共享规则写进了 PAC
  const pacCalls = mock.proxyCalls.filter(call => call.value && call.value.mode === "pac_script");
  assert.ok(pacCalls.length > 0, "should write a PAC after sync");
  const pacData = pacCalls[pacCalls.length - 1].value.pacScript.data;
  assert.doesNotMatch(pacData, /var sharedDirect/);
  assert.match(pacData, /var sharedProxy/);
  assert.match(pacData, /proxy\.example/);

  await settle(20);
  await bg.reconcileRuleShare();
  const alarm = mock.alarms.get("ruleShareSync");
  assert.ok(alarm, "should create the sync alarm");
  assert.equal(alarm.periodInMinutes, 1);
  assert.equal(alarm.delayInMinutes, 1);
});

test("rule share request reports hosts the browser failed to reach directly", async () => {
  let captured = null;
  const config = baseConfig({ ruleShare: { url: SHARE_URL } });
  const { bg } = await loadBackground({
    config,
    fetchImpl: async (url, opts) => {
      captured = opts;
      return jsonResponse({ direct: [{ type: "domain", value: "keep.example" }], proxy: [] });
    }
  });
  bg.failover.hosts.add("camo.githubusercontent.com");
  bg.failover.hosts.add("avatars.githubusercontent.com");

  const res = await bg.syncRuleShare({ url: SHARE_URL, force: true });
  assert.equal(res.ok, true);
  assert.equal(
    captured.headers["X-Client-Proxy-Hosts"],
    "avatars.githubusercontent.com,camo.githubusercontent.com"
  );
  assert.ok(captured.headers["X-Client-Event-Ids"]);
  await bg.syncRuleShare({ url: SHARE_URL, force: true });
  assert.equal(captured.headers["X-Client-Proxy-Hosts"], undefined);
});

test("invalid or failed responses never replace the last good proxy rules", async () => {
  const config = baseConfig({ ruleShare: { url: SHARE_URL } });
  let mode = "good";

  const { bg } = await loadBackground({
    config,
    fetchImpl: async () => {
      if (mode === "good") {
        return jsonResponse({ proxy: [{ type: "domain", value: "keep.example" }] });
      }
      if (mode === "http-error") return new Response("boom", { status: 503 });
      if (mode === "invalid-json") return new Response("not json", { status: 200 });
      if (mode === "bad-shape") return jsonResponse({ direct: "oops" });
      if (mode === "bad-proxy") return jsonResponse({ proxy: "oops" });
      throw new Error("network down");
    }
  });

  const first = await bg.syncRuleShare({ url: SHARE_URL, force: true });
  assert.equal(first.ok, true);
  const goodProxy = clone(bg.ruleShare.rules.proxy);
  const goodFetchedAt = bg.ruleShare.fetchedAt;

  const expectations = [
    ["http-error", /HTTP 503/],
    ["invalid-json", /不是合法 JSON/],
    ["bad-shape", /proxy 字段不是数组/],
    ["bad-proxy", /proxy 字段不是数组/],
    ["network", /请求失败/]
  ];

  for (const [nextMode, pattern] of expectations) {
    mode = nextMode;
    const res = await bg.syncRuleShare({ url: SHARE_URL, force: true });
    assert.equal(res.ok, false, `mode=${nextMode} should fail`);
    assert.match(res.error, pattern, `mode=${nextMode} error`);
    assert.deepEqual(clone(bg.ruleShare.rules.proxy), goodProxy, `mode=${nextMode} keeps rules`);
    assert.equal(bg.ruleShare.fetchedAt, goodFetchedAt, `mode=${nextMode} keeps fetchedAt`);
  }
});

test("empty proxy list clears old shared proxy rules instead of keeping stale entries", async () => {
  const config = baseConfig({ ruleShare: { url: SHARE_URL } });
  let empty = false;
  const { bg } = await loadBackground({
    config,
    fetchImpl: async () => jsonResponse(empty
      ? { direct: [], proxy: [] }
      : { direct: [{ type: "domain", value: "learned-direct.example" }],
          proxy: [{ type: "domain", value: "old-proxy.example" }] })
  });

  const first = await bg.syncRuleShare({ url: SHARE_URL, force: true });
  assert.equal(first.ok, true);
  assert.deepEqual(clone(bg.ruleShare.rules.proxy), [
    { type: "domain", value: "old-proxy.example" }
  ]);
  // 后台下发的直连学习规则不进入同步结果
  assert.deepEqual(clone(bg.ruleShare.rules.direct), []);

  empty = true;
  const second = await bg.syncRuleShare({ url: SHARE_URL, force: true });
  assert.equal(second.ok, true);
  assert.deepEqual(clone(second.counts), { direct: 0, proxy: 0 });
  assert.equal(bg.ruleShare.rules.proxy.length, 0);
  assert.equal(bg.ruleShare.rules.direct.length, 0);
});

test("clearing the url removes synced rules and the alarm", async () => {
  const config = baseConfig({ ruleShare: { url: SHARE_URL } });
  const { bg, mock } = await loadBackground({
    config,
    fetchImpl: async () => jsonResponse(SAMPLE_RULES)
  });

  await bg.syncRuleShare({ url: SHARE_URL, force: true });
  await settle(20);
  await bg.reconcileRuleShare();
  assert.ok(mock.alarms.get("ruleShareSync"));

  const cleared = await bg.syncRuleShare({ url: "", persistUrl: true, force: true });
  assert.equal(cleared.ok, false);
  assert.equal(cleared.reason, "empty-url");
  assert.equal(cleared.cleared, true);
  assert.equal(bg.ruleShare.rules.direct.length, 0);
  assert.equal(bg.ruleShare.rules.proxy.length, 0);
  assert.equal(bg.ruleShare.url, "");
  assert.equal(mock.alarms.size, 0);
  assert.equal(mock.local.config.ruleShare.url, "");
  assert.equal(mock.local.ruleShareState.url, "");

  const lastCall = mock.proxyCalls[mock.proxyCalls.length - 1];
  assert.ok(lastCall);
  assert.equal(lastCall.value.mode, "direct");
});

test("manual sync message saves the url and getRuleShareState reports counts", async () => {
  const { bg, mock } = await loadBackground({
    config: baseConfig(),
    fetchImpl: async () => jsonResponse(SAMPLE_RULES)
  });

  const res = await mock.sendMessage({ type: "syncRuleShare", url: SHARE_URL, persist: true });
  assert.equal(res.ok, true);
  assert.deepEqual(clone(res.counts), { direct: 0, proxy: 2 });
  assert.equal(mock.local.config.ruleShare.url, SHARE_URL.split("?")[0]);

  const state = await mock.sendMessage({ type: "getRuleShareState" });
  assert.equal(state.url, SHARE_URL.split("?")[0]);
  assert.equal(state.counts.direct, 0);
  assert.equal(state.counts.proxy, 2);
  assert.equal(state.preview.direct.length, 0);
  assert.equal(state.preview.proxy.length, 2);
  assert.ok(state.fetchedAt > 0);

  // 再次保存同一个地址不应触发额外的立即同步
  const again = await mock.sendMessage({ type: "syncRuleShare", url: SHARE_URL, persist: true });
  assert.equal(again.ok, true);
  assert.equal(bg.ruleShare.url, SHARE_URL.split("?")[0]);
});

test("smart status and matching use shared proxy rules but ignore shared direct rules", async () => {
  const config = baseConfig({ ruleShare: { url: SHARE_URL } });
  const { bg, mock } = await loadBackground({
    config,
    fetchImpl: async () => jsonResponse({
      direct: [{ type: "domain", value: "direct.example" }],
      proxy: [{ type: "domain-suffix", value: "proxy.example" }]
    })
  });

  await bg.syncRuleShare({ url: SHARE_URL, force: true });
  mock.chrome.tabs.list = [
    { id: 1, url: "https://direct.example/" },
    { id: 2, url: "https://a.proxy.example/" },
    { id: 3, url: "https://other.example/" }
  ];

  const direct = await bg.getSmartStatus(1);
  assert.equal(direct.state, "direct");
  assert.equal(direct.sharedDirect, undefined);
  assert.equal(direct.proxied, false);

  const proxied = await bg.getSmartStatus(2);
  assert.equal(proxied.state, "proxied");
  assert.equal(proxied.proxied, true);
  assert.equal(proxied.sharedProxied, true);
  assert.equal(proxied.alwaysProxied, false);

  const other = await bg.getSmartStatus(3);
  assert.equal(other.state, "direct");
  assert.equal(other.proxied, false);

  const cfg = await bg.getConfig();
  const matchDirect = bg.matchRule("https://direct.example/page", cfg, []);
  assert.equal(matchDirect.action, "DIRECT");
  assert.match(matchDirect.reason, /默认直连/);

  const matchProxy = bg.matchRule("https://a.proxy.example/page", cfg, []);
  assert.equal(matchProxy.action, "http://127.0.0.1:7890");
  assert.match(matchProxy.reason, /引用分流规则/);
});

test("saving a new url starts the alarm, syncs immediately and the alarm syncs again", async () => {
  let calls = 0;
  const { bg, mock } = await loadBackground({
    config: baseConfig(),
    fetchImpl: async () => {
      calls++;
      return jsonResponse(SAMPLE_RULES);
    }
  });

  // 模拟选项页点击“保存并应用”
  await mock.chrome.storage.local.set({
    config: baseConfig({ ruleShare: { url: SHARE_URL } })
  });
  await settle(80);

  assert.ok(mock.alarms.get("ruleShareSync"), "alarm created after saving url");
  assert.equal(bg.ruleShare.url, SHARE_URL.split("?")[0]);
  assert.ok(calls >= 1);

  const before = calls;
  const alarmListener = mock.listeners.alarm[0];
  assert.equal(typeof alarmListener, "function");
  alarmListener({ name: "ruleShareSync" });
  await settle(60);
  assert.ok(calls > before, "alarm should trigger a new fetch");
});

test("no url means no alarm and no fetch", async () => {
  let calls = 0;
  const { mock } = await loadBackground({
    config: baseConfig(),
    fetchImpl: async () => {
      calls++;
      return jsonResponse(SAMPLE_RULES);
    }
  });

  await settle(40);
  await mock.chrome.storage.local.set({ config: baseConfig() });
  await settle(40);

  assert.equal(mock.alarms.size, 0);
  assert.equal(calls, 0);
});

test("failed sync keeps the old url/rules and reports the attempted url", async () => {
  const config = baseConfig({ ruleShare: { url: SHARE_URL } });
  let fail = false;

  const { bg } = await loadBackground({
    config,
    fetchImpl: async () => {
      if (fail) throw new Error("network down");
      return jsonResponse({ proxy: [{ type: "domain", value: "old.example" }] });
    }
  });

  await bg.syncRuleShare({ url: SHARE_URL, force: true });
  fail = true;

  const nextUrl = "http://localhost:9999/other-share";
  const res = await bg.syncRuleShare({ url: nextUrl, force: true });
  assert.equal(res.ok, false);
  assert.equal(bg.ruleShare.url, SHARE_URL.split("?")[0], "rules still come from the old url");
  assert.equal(bg.ruleShare.lastAttemptUrl, nextUrl);
  assert.equal(bg.ruleShare.rules.proxy[0].value, "old.example");
  assert.match(bg.ruleShare.error, /请求失败/);
});

test("shared direct rules from an old backend cannot block direct-failure temporary failover", async () => {
  const { bg } = await loadBackground({
    config: baseConfig({ ruleShare: { url: SHARE_URL } }),
    fetchImpl: async () => jsonResponse({
      direct: [{ type: "domain-suffix", value: "b111.net" }],
      proxy: []
    })
  });

  const synced = await bg.syncRuleShare({ url: SHARE_URL, force: true });
  assert.equal(synced.ok, true);
  assert.deepEqual(clone(bg.ruleShare.rules.direct), []);
  assert.deepEqual(clone(bg.ruleShare.direct), []);

  const res = await bg.probeAndFailover(1, "https://b111.net/", "b111.net", { reload: false });
  assert.equal(res.ok, true);
  assert.equal(bg.failover.hosts.has("b111.net"), true);
});

test("v2 uses header auth, ordered manual direct exceptions, POST and conditional GET", async () => {
  const requests = [];
  const { bg } = await loadBackground({
    config: baseConfig({ruleShare: {url: SHARE_URL}}),
    fetchImpl: async (url, opts) => {
      requests.push([url, opts.method, {...opts.headers}]);
      if (opts.method === "POST") return jsonResponse({ok:true});
      if (opts.headers["If-None-Match"]) return new Response(null, {status:304});
      const proxy = {type:"domain-suffix", value:"example.org"};
      return new Response(JSON.stringify({version:2, proxy:[proxy], policy:[
        {type:"domain", value:"local.example.org", direct:true}, proxy
      ]}), {headers:{ETag:'"v2"'}});
    }
  });
  await bg.syncRuleShare({force:true});
  const pac = bg.buildAutoPac(await bg.getConfig(), []);
  assert.equal(findProxy(pac, "https://local.example.org/"), "DIRECT");
  assert.notEqual(findProxy(pac, "https://other.example.org/"), "DIRECT");
  bg.failover.hosts.add("failed.example");
  const result = await bg.syncRuleShare({force:true});
  assert.equal(result.unchanged, true);
  assert.equal(requests.at(-2)[0], "http://localhost:8080/api/client/events");
  assert.equal(requests.at(-2)[1], "POST");
  assert.equal(requests.at(-1)[2]["X-Share-Token"], "test");
  assert.equal(requests.at(-1)[2]["X-Client-Proxy-Hosts"], undefined);
});

test("legacy URL is migrated and backend status uses a separate credential", async () => {
  const config = baseConfig({ruleShare:{url:SHARE_URL}});
  config.autoFallback.proxy.port = 1081;
  config.autoFallback.alwaysProxy = ["always.example"];
  const {bg,mock} = await loadBackground({config, fetchImpl:async (url,opts) => {
    assert.equal(opts.headers["X-Share-Token"], "test");
    assert.equal(url.includes("password"),false);
    if (url.endsWith("/api/client/status")) return jsonResponse({online:true,recent:{node:opts.headers["X-Route-Host"]}});
    return jsonResponse({proxy:[{type:"domain",value:"shared.example"}]});
  }});
  await bg.syncRuleShare({force:true});
  assert.equal(mock.local.shareCredential.token,"test");
  assert.equal(JSON.stringify(mock.local.config).includes("password=test"),false);
  assert.equal(JSON.stringify(mock.local.ruleShareState).includes("password=test"),false);
  const pac = bg.buildAutoPac(config,["temporary.example"]);
  for (const host of ["always.example","shared.example","temporary.example"]) {
    assert.equal(findProxy(pac,"https://"+host+"/"),"PROXY 127.0.0.1:1081");
  }
  assert.equal(findProxy(pac,"https://ordinary.example/"),"DIRECT");
  mock.chrome.tabs.list = [{id:1,url:"https://always.example/private?x=1"}];
  const status = await mock.sendMessage({type:"backendStatus",tabId:1});
  assert.equal(status.recent.node,"always.example");
});

test("both PAC modes reuse address parsing across ordered rules and fallback per request", async () => {
  const config = baseConfig();
  const { bg } = await loadBackground({config});
  const v4 = ["i", bg.ipv4ToInt("10.0.0.0"), 8];
  const v6 = ["i6", 32, 0x2001, 0xdb8, 0, 0, 0, 0, 0, 0];
  bg.ruleShare.policy = [[v4, "direct"], [v4, "proxy"], [v6, "proxy"], [v6, "direct"]];
  bg.ruleShare.proxy = [v4, v6, ["s", "example.org"]];
  for (const pac of [bg.buildAutoPac(config, []), bg.buildRulePac(config)]) {
    const route = new Function(pac + `
      var old4 = ipToInt, old6 = ipv6ToGroups, count4, count6;
      ipToInt = function(h) { count4++; return old4(h); };
      ipv6ToGroups = function(h) { count6++; return old6(h); };
      return function(host) {
        count4 = count6 = 0;
        return [FindProxyForURL("https://" + host, host), count4, count6];
      };
    `)();
    assert.deepEqual(route("a.example.org"), ["PROXY 127.0.0.1:7890", 1, 1]);
    assert.deepEqual(route("10.2.3.4"), ["DIRECT", 1, 0]);
    assert.deepEqual(route("2001:db8::1"), ["PROXY 127.0.0.1:7890", 1, 1]);
    assert.deepEqual(route("other.example"), ["DIRECT", 1, 1]);
  }
  assert.equal(bg.matchesSharedHost("2001:db8::1", [v4, v6]), true);
  assert.equal(bg.matchesSharedHost("2001:db9::1", [v4, v6]), false);
});
