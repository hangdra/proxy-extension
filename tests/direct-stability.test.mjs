import test from "node:test";
import assert from "node:assert/strict";
import { baseConfig, loadBackground, settle } from "./helpers.mjs";

test("internet check uses baidu only to detect a direct outage", async () => {
  const urls = [];
  const { bg } = await loadBackground({
    config: baseConfig(),
    fetchImpl: async url => {
      urls.push(String(url));
      return new Response("ok", { status: 200 });
    }
  });

  assert.equal(await bg.checkInternet({ maxAgeMs: 0 }), true);
  assert.deepEqual(urls, ["https://www.baidu.com/"]);
});

test("probeAndCommit skips learning while the direct internet check fails", async () => {
  const urls = [];
  const { bg } = await loadBackground({
    config: baseConfig(),
    fetchImpl: async url => {
      urls.push(String(url));
      throw new Error("network down");
    }
  });

  const res = await bg.probeAndCommit(1, "https://example.com/", "example.com", { reload: false });
  assert.equal(res.ok, false);
  assert.equal(res.reason, "offline");
  assert.equal(bg.smart.hosts.size, 0);
  assert.deepEqual(urls, ["https://www.baidu.com/"]);
});

test("a host that succeeded direct many times needs repeated failures before proxy learning", async () => {
  const urls = [];
  const { bg } = await loadBackground({
    config: baseConfig(),
    fetchImpl: async url => {
      urls.push(String(url));
      return new Response("ok", { status: 200 });
    }
  });

  bg.smart.directSuccesses.set("example.com", { count: 3, lastAt: Date.now() });
  bg.smart.recentFailures.set("example.com", { count: 1, first: Date.now() });
  const once = await bg.probeAndCommit(1, "https://example.com/", "example.com", { reload: false });
  assert.equal(once.ok, false);
  assert.equal(once.reason, "stable-direct");
  assert.equal(bg.smart.hosts.has("example.com"), false);
  assert.deepEqual(urls, ["https://www.baidu.com/"]);

  // 连续失败达到阈值后才允许探测代理
  bg.smart.recentFailures.set("example.com", { count: 3, first: Date.now() });
  const learned = await bg.probeAndCommit(1, "https://example.com/", "example.com", { reload: false });
  assert.equal(learned.ok, true);
  assert.equal(bg.smart.hosts.has("example.com"), true);
  await settle(20);
});

test("direct success count is capped and clears pending failure counts", async () => {
  const { bg } = await loadBackground({ config: baseConfig() });
  bg.smart.recentFailures.set("example.com", { count: 2, first: Date.now() });
  for (let i = 0; i < 8; i++) bg.recordDirectSuccess("example.com");
  assert.equal(bg.smart.directSuccesses.get("example.com").count, 3);
  assert.equal(bg.smart.recentFailures.has("example.com"), false);
});
