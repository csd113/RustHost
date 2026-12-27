export const select = (selector, root = document) => root.querySelector(selector);
export const template = id => select(id).content.firstElementChild.cloneNode(true);
let token;

export async function request(url, body) {
  const response = await fetch(url, {
    method: body ? "POST" : "GET",
    headers: token ? { "X-CSRF-Token": token } : {},
    body,
    cache: "no-store",
    redirect: "error",
    signal: AbortSignal.timeout(body instanceof FormData ? 300000 : 30000),
  }).catch(() => {
    throw new Error("Connection interrupted. Reload to check your posts before trying again.");
  });
  const data = response.headers.get("content-type")?.startsWith("application/json")
    ? await response.json() : null;
  if (response.ok && data) return data;
  if (data?.error) throw new Error(data.error);
  if (response.status === 413) throw new Error("That submission is too large. Try a smaller one.");
  if (response.status === 403) throw new Error("Your session changed. Reload before trying again.");
  throw new Error("Postboard is unavailable. Reload to check your posts.");
}

export async function session() {
  const info = await request("/session");
  token = info.token;
  return info;
}

export function report(target, message) {
  target.textContent = message;
  target.focus();
}

export function avatar(root, name) {
  const badge = select(".avatar", root);
  badge.textContent = name[0].toUpperCase();
  badge.dataset.tone = String(name.toLowerCase().charCodeAt(0) % 4);
}

export function postText(input) {
  const text = input.value.trim();
  if (!text || [...text].length > 1000) throw new Error("Write a post of 1–1,000 characters.");
  return text;
}
