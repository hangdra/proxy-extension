import test from "node:test";
import assert from "node:assert/strict";
import {
  baseConfig,
  loadBackground,
  routeViaProxy,
  settle
} from "./helpers.mjs";

const BAIDU = "https://www.baidu.com/";

function htmlResponse(status, body, url, contentType = "text/html") {
  const res = new Response(body, { status, headers: { "content-type": contentType } });
  // Node 的 Response 没有 url；用和浏览器 fetch 一样的方式补上最终 URL
  Object.defineProperty(res, "url", { value: url });
  return res;
}

async function loadRouted(config, decide) {
  const holder = { mock: null, log: [] };
  const fetchImpl = async (url, opts) => {
    const u = String(url);
    const viaProxy = holder.mock ? routeViaProxy(holder.mock, u) : false;
    holder.log.push({ url: u, viaProxy });
    return decide({ url: u, viaProxy, opts });
  };
  const loaded = await loadBackground({ config, fetchImpl });
  holder.mock = loaded.mock;
  return { ...loaded, holder };
}

test("direct connection failure -> VPN probe succeeds -> session-only failover, reported to backend", async () => {
  const { bg, mock } = await loadRouted(baseConfig(), ({ url, viaProxy }) => {
    if (url === BAIDU) return htmlResponse(200, "ok", url);
    if (viaProxy) return htmlResponse(200, "proxy-ok", url);
    throw new Error("direct tcp failed");
  });

  const result = await bg.probeAndFailover(
    1, "https://blocked.example/page", "blocked.example", { reload: false }
  );
  assert.equal(result.ok, true);
  assert.equal(bg.failover.hosts.has("blocked.example"), true);
  assert.equal(routeViaProxy(mock, "https://blocked.example/page"), true);
  assert.equal(routeViaProxy(mock, "https://other.example/"), false);

  // 只写 chrome.storage.session；不写 config，也不产生任何持久的分流规则
  await settle(200);
  assert.deepEqual(Array.from(mock.session.failoverState.hosts), ["blocked.example"]);
  assert.equal(JSON.stringify(mock.local.config).includes("blocked.example"), false);
  assert.equal(bg.ruleShare.rules.proxy.length, 0);

  // 下次同步共享规则时，把直连失败的域名报给后端（后端据此改自动规则）
  const state = await mock.sendMessage({ type: "getSmartHosts" });
  assert.deepEqual(Array.from(state.hosts), ["blocked.example"]);
});

test("offline (localhost internet check fails) never blames the site or starts a proxy probe", async () => {
  const urls = [];
  const { bg } = await loadRouted(baseConfig(), ({ url }) => {
    urls.push(url);
    throw new Error("network down");
  });

  const result = await bg.probeAndFailover(
    1, "https://example.com/", "example.com", { reload: false }
  );
  assert.equal(result.ok, false);
  assert.equal(result.reason, "offline");
  assert.equal(bg.failover.hosts.size, 0);
  assert.deepEqual(urls, [BAIDU, "https://www.qq.com/", "https://www.bing.com/"]);
});

test("a failed VPN probe leaves the site on direct and starts a cooldown", async () => {
  const { bg, mock } = await loadRouted(baseConfig(), ({ url, viaProxy }) => {
    if (url === BAIDU) return htmlResponse(200, "ok", url);
    if (viaProxy) return htmlResponse(503, "bad gateway", url);
    throw new Error("direct tcp failed");
  });

  const result = await bg.probeAndFailover(
    1, "https://blocked.example/", "blocked.example", { reload: false }
  );
  assert.equal(result.ok, false);
  assert.equal(result.reason, "probe-failed");
  assert.equal(bg.failover.hosts.size, 0);
  assert.equal(routeViaProxy(mock, "https://blocked.example/"), false);
  assert.ok(bg.failover.cooldowns.get("blocked.example") > Date.now());
});

test("tls reset reported by Chrome triggers the same VPN-probe failover path", async () => {
  const { bg } = await loadRouted(baseConfig(), ({ url, viaProxy }) => {
    if (url === BAIDU) return htmlResponse(200, "ok", url);
    if (viaProxy) return htmlResponse(200, "proxy-ok", url);
    throw new Error("direct tls reset");
  });

  await bg.handleRequestError({
    tabId: 1,
    type: "main_frame",
    url: "https://tls-reset.example/",
    error: "net::ERR_SSL_PROTOCOL_ERROR",
    requestId: 11
  });
  assert.equal(bg.failover.hosts.has("tls-reset.example"), true);
});

test("direct 403 identical to the proxy response is a real site response -> stay direct", async () => {
  const { bg, mock } = await loadRouted(baseConfig(), ({ url }) => {
    if (url === BAIDU) return htmlResponse(200, "ok", url);
    return htmlResponse(403, "forbidden", url);
  });

  const result = await bg.verifyDirectHost(1, "https://same.example/", "same.example", { reload: false });
  assert.equal(result.route, "direct");
  assert.equal(bg.failover.hosts.size, 0);
  assert.equal(bg.isDirectVerified("same.example"), true);
  assert.equal(routeViaProxy(mock, "https://same.example/"), false);
});

test("direct 403 interception page differs from the proxy response -> temporary proxy failover", async () => {
  const { bg, mock } = await loadRouted(baseConfig(), ({ url, viaProxy }) => {
    if (url === BAIDU) return htmlResponse(200, "ok", url);
    if (viaProxy) return htmlResponse(200, "real page content", url);
    return htmlResponse(403, "blocked by gateway", url);
  });

  const result = await bg.verifyDirectHost(1, "https://portal.example/", "portal.example", { reload: false });
  assert.equal(result.route, "proxy");
  assert.equal(bg.failover.hosts.has("portal.example"), true);
  assert.equal(routeViaProxy(mock, "https://portal.example/"), true);
});

test("fake direct success (HTTP 200 block page, different body size) -> proxy failover", async () => {
  const { bg, mock } = await loadRouted(baseConfig(), ({ url, viaProxy }) => {
    if (url === BAIDU) return htmlResponse(200, "ok", url);
    if (viaProxy) return htmlResponse(200, "a".repeat(5000), url);
    return htmlResponse(200, "<html>operator block page</html>", url);
  });

  const result = await bg.verifyDirectHost(1, "https://fake-ok.example/", "fake-ok.example", { reload: false });
  assert.equal(result.route, "proxy");
  assert.equal(bg.failover.hosts.has("fake-ok.example"), true);
  assert.equal(routeViaProxy(mock, "https://fake-ok.example/"), true);
});

test("direct response identical to the proxy response is verified once per TTL (no learning counters)", async () => {
  const { bg, holder } = await loadRouted(baseConfig(), ({ url }) => {
    return htmlResponse(200, "same page", url);
  });

  const first = await bg.verifyDirectHost(1, "https://good.example/", "good.example", { reload: false });
  assert.equal(first.route, "direct");
  assert.equal(bg.isDirectVerified("good.example"), true);
  const targetFetchesBefore = holder.log.filter(e => e.url.includes("good.example")).length;
  assert.ok(targetFetchesBefore >= 4);

  // 已复核的 host 在 TTL 内不再重复请求
  await bg.verifyDirectResponse({
    tabId: 1, type: "main_frame", statusCode: 200, url: "https://good.example/"
  });
  const targetFetchesAfter = holder.log.filter(e => e.url.includes("good.example")).length;
  assert.equal(targetFetchesAfter, targetFetchesBefore);
});

test("HTTP response verification handles 403/404 and server errors through the same classifier", async () => {
  const { bg } = await loadRouted(baseConfig(), ({ url, viaProxy }) => {
    if (url === BAIDU) return htmlResponse(200, "ok", url);
    if (viaProxy) return htmlResponse(200, "proxy page", url);
    return htmlResponse(503, "service unavailable", url);
  });

  const result = await bg.verifyDirectResponse({
    tabId: 1, type: "main_frame", statusCode: 503, url: "https://broken.example/"
  });
  assert.equal(result.route, "proxy");
  assert.equal(bg.failover.hosts.has("broken.example"), true);
});

test("ordinary 200 navigation does not replay the page by default", async () => {
  const {bg, holder} = await loadRouted(baseConfig(), () => { throw Error("unexpected"); });
  await bg.verifyDirectResponse({tabId:1, type:"main_frame", method:"GET",
    statusCode:200, url:"https://good.example/"});
  assert.equal(holder.log.length, 0);
});
