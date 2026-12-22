import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import vm from "node:vm";
import {baseConfig, loadBackground, settle} from "./helpers.mjs";

test("popup tracks pending navigation, bypass, temporary and fixed proxy states", async () => {
  const config = baseConfig({bypassList:["localhost"]});
  config.autoFallback.alwaysProxy = ["fixed.example"];
  const {mock,bg} = await loadBackground({config});
  const tab = {id:1,url:"chrome://newtab/"};
  mock.chrome.tabs.list = [tab];
  mock.chrome.runtime.sendMessage = mock.sendMessage;
  let updated;
  mock.chrome.tabs.onUpdated.addListener = fn => { updated = fn; };
  const elements = {};
  const html = readFileSync(new URL("../popup.html",import.meta.url),"utf8");
  for (const [,id] of html.matchAll(/id="([^"]+)"/g)) {
    elements[id] = {style:{},addEventListener(type,fn){this[type]=fn;}};
  }
  vm.runInNewContext(readFileSync(new URL("../popup.js",import.meta.url),"utf8"), {
    URL,chrome:mock.chrome,document:{getElementById:id=>elements[id]},setTimeout,clearTimeout
  });
  const opened = [];
  mock.chrome.tabs.create = async ({url}) => opened.push(url);
  await elements.btnBackend.click();
  const send = mock.chrome.runtime.sendMessage;
  mock.chrome.runtime.sendMessage = async msg => msg.type === "getConfig"
    ? {ruleShare:{url:"https://proxy.example:8443/team/api/rule-share?password=private"}} : send(msg);
  await elements.btnBackend.click();
  mock.chrome.runtime.sendMessage = send;
  assert.deepEqual(opened, ["http://127.0.0.1:8080/#settings","https://proxy.example:8443/team/#settings"]);
  async function check(expected, label) {
    updated(1,{status:"complete"});
    await settle(15);
    const flags = ["Enable","Disable","Test"].map(key=>!elements["btnSmart"+key].disabled);
    assert.deepEqual(flags,expected,elements.smartState.textContent);
    assert.equal(elements.siteStatus.textContent, label);
  }
  await check([false,false,false], "不支持此页");
  tab.pendingUrl = "https://ordinary.example/";
  await check([true,false,true], "默认直连");
  delete tab.pendingUrl;
  tab.url = "https://fixed.example/";
  await check([false,false,true], "始终代理");
  tab.url = "https://ordinary.example/";
  bg.failover.hosts.add("ordinary.example");
  await check([false,true,true], "临时代理");
  bg.failover.hosts.clear();
  bg.failover.probing.add("ordinary.example");
  await check([false,false,false], "正在探测");
  bg.failover.probing.clear();
  await check([true,false,true], "默认直连");
  bg.ruleShare.proxy = [["d","ordinary.example"]];
  await check([false,false,true], "规则代理");
  bg.ruleShare.proxy = [];
  bg.failover.cooldowns.set("ordinary.example", Date.now()+60000);
  await check([true,false,true], "直连冷却");
  bg.ruleShare.policy = [[["d","ordinary.example"],"direct"]];
  await check([false,false,false], "规则直连");
  tab.url = "http://localhost:8080/";
  await check([false,false,false], "绕过代理");
  assert.equal((await mock.sendMessage({type:"testSmartProxy",tabId:1})).ok,false);
});
