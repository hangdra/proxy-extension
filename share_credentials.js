// 兼容控制台分享链接。凭据仅适用于保存时的地址。
function splitShareLink(value) {
  const raw = String(value || "").trim();
  if (!raw) return {url:"", token:""};
  let endpoint;
  try { endpoint = new URL(raw); } catch { return {url:raw, token:""}; }
  const token = ["password", "token", "key"].map(k => endpoint.searchParams.get(k)).find(Boolean) || "";
  for (const k of ["password", "token", "key"]) endpoint.searchParams.delete(k);
  endpoint.hash = "";
  return {url:endpoint.href, token};
}

function shareHeaders(token) {
  if (!token) return {};
  return /^[!-~]+$/.test(token) ? {"X-Share-Token":token}
    : {"X-Share-Token-Encoded":encodeURIComponent(token)};
}
