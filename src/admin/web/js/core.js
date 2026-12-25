// Requests, page elements and dialogs that every section uses. All text goes
// into the page as text, never as markup.

const SVG = "http://www.w3.org/2000/svg";

export const byId = (id) => document.getElementById(id);

// `h("p", { class: "quiet" }, "text", node, null)`. A property that starts with
// "on" is a listener.
export function h(tag, properties, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(properties ?? {})) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
    else if (name === "value" || name === "checked" || name === "indeterminate") node[name] = value;
    else node.setAttribute(name, value === true ? "" : value);
  }
  node.append(...children.flat(Infinity).filter((child) => child !== null && child !== undefined && child !== false));
  return node;
}

export function svg(tag, attributes, ...children) {
  const node = document.createElementNS(SVG, tag);
  for (const [name, value] of Object.entries(attributes ?? {})) node.setAttribute(name, value);
  node.append(...children);
  return node;
}

const ICONS = {
  good: "M3.5 8.5l3 3 6-7",
  warning: "M8 2l6.5 11.5h-13zM8 6.5v3.5M8 11.9v.2",
  error: "M8 1.5a6.5 6.5 0 1 0 0 13a6.5 6.5 0 0 0 0-13zM8 4.5v4.200M8 11v.2",
  arrow: "M6 3.5l4.5 4.5L6 12.5",
};

export const icon = (name) =>
  svg("svg", { viewBox: "0 0 16 16", "aria-hidden": "true" },
    svg("path", { d: ICONS[name], fill: "none", stroke: "currentColor", "stroke-width": "1.5", "stroke-linecap": "round", "stroke-linejoin": "round" }));

export const state = (kind, text) => h("span", { class: `state ${kind ?? ""}` }, text);

export function notice(kind, content, ...actions) {
  return h("div", { class: `notice ${kind}`, role: kind === "error" ? "alert" : null }, icon(kind), h("div", {}, typeof content === "string" ? sentence(content) : content), ...actions);
}

// `subject` tells apart buttons that have the same text.
export const button = (text, onclick, kind, subject) =>
  h("button", { type: "button", class: kind, onclick, "aria-label": subject ? `${text}: ${subject}` : null }, text);

export const buttons = (...nodes) => {
  const shown = nodes.flat().filter(Boolean);
  return shown.length ? h("div", { class: "buttons" }, shown) : null;
};

// A name at the start, such as a file, stays as it is.
export const sentence = (text) => {
  const start = /^\p{L}+(?=[ ,]|$)/u.test(text) ? text[0].toUpperCase() : text.slice(0, 1);
  return `${start}${text.slice(1)}${/[.!?]$/.test(text) ? "" : "."}`;
};

export const facts = (rows, single) =>
  h("dl", { class: single ? "facts single" : "facts" },
    rows.filter(Boolean).map(([name, ...value]) => h("div", { class: "fact" }, h("dt", {}, name), h("dd", {}, value))));

const nameOf = (node) => {
  const name = node.dataset.key ?? node.getAttribute("aria-label") ?? (node.id || node.textContent);
  return name ? `${node.tagName} ${name}` : null;
};

// Replace what `target` shows. The focus stays on the same control, or on its
// successor of the same name, or at least at this place of the page.
export function replace(target, ...nodes) {
  const focused = target.contains(document.activeElement) ? document.activeElement : null;
  target.replaceChildren(...nodes);
  if (!focused) return;
  const name = nameOf(focused);
  const next = focused.isConnected ? focused
    : name && [...target.querySelectorAll("a, button, input, select, summary")].find((node) => nameOf(node) === name);
  if (next) {
    next.focus({ preventScroll: true });
  } else {
    target.tabIndex = -1;
    target.focus({ preventScroll: true });
  }
}

// Run `work` once at a time. A disabled button would lose the focus.
export async function busy(trigger, work) {
  if (trigger.getAttribute("aria-disabled") === "true") return;
  trigger.setAttribute("aria-disabled", "true");
  try {
    await work();
  } finally {
    trigger.removeAttribute("aria-disabled");
  }
}

// Build the content of `target` again only if `data` differs from last time.
// Opened details stay open and the focus stays where it was. Nothing that
// somebody types into belongs here.
export function draw(target, data, build) {
  const key = JSON.stringify(data) ?? "";
  if (target.drawnFor === key) return;
  target.drawnFor = key;
  const old = new Set(target.querySelectorAll("details > summary"));
  const opened = [...old].filter((summary) => summary.parentElement.open);
  replace(target, ...[build(data)].flat(Infinity).filter(Boolean));
  const lost = new Set(opened.filter((summary) => !summary.isConnected).map(nameOf));
  for (const summary of target.querySelectorAll("details > summary")) {
    if (!old.has(summary) && lost.has(nameOf(summary))) summary.parentElement.open = true;
  }
}

const MAX_QUOTED = 300;

// Text of a plugin, on one line and in quotation marks: it must not look like
// something that RustHost says.
export function quoted(text) {
  const line = String(text).replace(/\s+/g, " ").trim();
  return `“${line.length > MAX_QUOTED ? `${line.slice(0, MAX_QUOTED)}…` : line}”`;
}

export const UNCHECKED = "The plugin says this. RustHost has not checked it.";

// Units

export function bytes(count) {
  if (typeof count !== "number") return "unknown";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let unit = 0;
  while (count >= 1024 && unit < units.length - 1) {
    count /= 1024;
    unit += 1;
  }
  return `${count.toFixed(unit === 0 || count >= 100 ? 0 : 1)} ${units[unit]}`;
}

export function duration(seconds) {
  if (seconds < 60) return `${Math.round(seconds)} s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return `${hours} h ${minutes % 60} min`;
  return `${Math.floor(hours / 24)} days`;
}

export const date = (seconds) =>
  new Date(seconds * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

export const count = (number, one, many) => `${number.toLocaleString()} ${number === 1 ? one : many}`;

// Requests

export class Refusal extends Error {
  constructor({ code, message }) {
    super(message);
    this.code = code;
  }
}

// The cookie alone is not enough: browsers send it to every port of this host.
// Only this page can read its storage. Without storage the token lasts until a
// reload.
const TOKEN = "rusthost-token";
const session = { token: null, onSignedOut: () => {} };

function storedToken() {
  try {
    return localStorage.getItem(TOKEN);
  } catch {
    return null;
  }
}

function keepToken(token) {
  session.token = token;
  try {
    if (token) localStorage.setItem(TOKEN, token);
    else localStorage.removeItem(TOKEN);
  } catch {
    // It is kept in memory only.
  }
}

export const onSignedOut = (listener) => { session.onSignedOut = listener; };

async function fetchOnce(path, body) {
  const headers = {};
  if (session.token) headers["X-RustHost-Token"] = session.token;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let response;
  try {
    response = await fetch(path, {
      method: body === undefined ? "GET" : "POST",
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "same-origin",
      cache: "no-store",
    });
  } catch {
    throw new Refusal({ code: "offline", message: "RustHost does not answer." });
  }
  return read(response.status, await response.text());
}

function read(status, text) {
  let answer;
  try {
    answer = JSON.parse(text);
  } catch {
    throw new Refusal({ code: "unreadable", message: text.trim() || `RustHost answered with status ${status}.` });
  }
  if (answer?.error && status >= 400) throw new Refusal(answer.error);
  return answer;
}

export async function ask(path, body) {
  try {
    return await fetchOnce(path, body);
  } catch (error) {
    // Another tab may have signed in again since.
    const other = storedToken();
    if (error.code === "foreign-request" && other && other !== session.token) {
      session.token = other;
      return ask(path, body);
    }
    if (error.code === "signed-out" || error.code === "foreign-request") {
      keepToken(null);
      session.onSignedOut();
      throw new Refusal({ code: "signed-out", message: error.message });
    }
    throw error;
  }
}

// Whether an earlier sign-in still counts.
export async function findSession() {
  session.token = storedToken();
  if (!session.token) return false;
  try {
    await fetchOnce("/api/settings");
    return true;
  } catch (error) {
    if (error.code === "offline") throw error;
    keepToken(null);
    return false;
  }
}

export async function signIn(username, password) {
  session.token = null;
  keepToken((await fetchOnce("/api/sign-in", { username, password })).token);
}

export async function changeAccount(change) {
  keepToken((await ask("/api/account", change)).token);
}

export async function signOut() {
  await ask("/api/sign-out", {});
  keepToken(null);
}

// `XMLHttpRequest`, because `fetch` does not say how much was sent.
export function upload(file, onprogress) {
  return new Promise((resolve, reject) => {
    const request = new XMLHttpRequest();
    request.open("POST", "/api/uploads");
    request.setRequestHeader("X-RustHost-Token", session.token);
    request.setRequestHeader("Content-Type", "application/octet-stream");
    request.upload.onprogress = (event) => event.lengthComputable && onprogress(event.loaded / event.total);
    request.onerror = () => reject(new Refusal({ code: "offline", message: "The file was not received. It may be too large, or RustHost does not answer." }));
    request.onload = () => {
      try {
        resolve(read(request.status, request.responseText).upload);
      } catch (error) {
        reject(error);
      }
    };
    request.send(file);
  });
}

const pause = (milliseconds) => new Promise((done) => setTimeout(done, milliseconds));

// Do an action and return its result. `onstate` hears about each phase.
export async function run(type, data, onstate = () => {}) {
  let operation = await ask("/api/actions", data === undefined ? { type } : { type, data });
  while (!operation.is_finished) {
    onstate(operation);
    await pause(500);
    operation = await ask(`/api/operations/${operation.id}`);
  }
  if (operation.error) throw new Refusal(operation.error);
  return operation.result;
}

// One line that says what a section is doing, or why it did not work.
export class Activity {
  constructor(target) {
    this.target = target;
    target.setAttribute("role", "status");
  }

  clear() {
    this.target.replaceChildren();
  }

  // The control that was used can be far below this line.
  reveal() {
    this.target.scrollIntoView({ block: "nearest" });
  }

  show(kind, text, ...actions) {
    this.target.replaceChildren(notice(kind, text, ...actions, button("Close", () => replace(this.target), "link")));
    this.reveal();
  }

  progress(title, { phase, fraction, id, can_cancel: canCancel } = {}) {
    const measured = typeof fraction === "number";
    const text = phase ?? title;
    const percent = measured ? ` ${Math.floor(fraction * 100)}%` : "…";
    if (!this.line?.isConnected) {
      this.label = h("span", {});
      // Not read aloud at every step; the bar has the value too.
      this.percent = h("span", { class: "numbers", "aria-hidden": "true" });
      this.bar = h("progress", { max: 1, "aria-label": title });
      this.stop = button("Cancel", () => ask(`/api/operations/${this.id}/cancel`, {}).catch(() => {}));
      this.line = h("div", { class: "notice" }, h("div", {}, h("p", {}, this.label, this.percent), this.bar), this.stop);
      this.target.replaceChildren(this.line);
      this.reveal();
    }
    this.id = id;
    this.stop.hidden = !canCancel;
    if (this.label.textContent !== text) this.label.textContent = text;
    this.percent.textContent = percent;
    if (measured) this.bar.value = fraction;
    else this.bar.removeAttribute("value");
  }

  // Returns the result, or `undefined` after showing the problem. Errors whose
  // code is in `expected` are left to the caller.
  async run(title, type, data, expected = []) {
    this.progress(title);
    try {
      const result = await run(type, data, (operation) => this.progress(title, operation));
      this.clear();
      return result ?? null;
    } catch (error) {
      this.clear();
      if (expected.includes(error.code)) throw error;
      if (error.code !== "signed-out") this.show("error", error.message);
      return undefined;
    }
  }
}

// Dialogs

// Show `content` with buttons until one is chosen. Resolves to its value, or to
// `null` if the dialog was closed.
export function openDialog(title, content, buttons) {
  const dialog = byId("dialog");
  const { promise, resolve } = Promise.withResolvers?.() ?? withResolvers();
  const heading = h("h2", { id: "dialog-title", tabindex: "-1" }, title);
  const body = h("div", { class: "dialog-body" }, heading, content);
  const foot = h("div", { class: "dialog-foot" }, buttons.map(({ text, kind, value, ready }) => {
    const node = button(text, () => {
      resolve(typeof value === "function" ? value() : value);
      dialog.close();
    }, kind);
    if (ready) {
      const check = () => { node.disabled = !ready(); };
      body.addEventListener("change", check);
      check();
    }
    return node;
  }));
  dialog.replaceChildren(body, foot);
  // The event of an earlier dialog can arrive after this one has opened.
  const closed = () => {
    if (dialog.open) return;
    dialog.removeEventListener("close", closed);
    resolve(null);
  };
  dialog.addEventListener("close", closed);
  dialog.showModal();
  heading.focus();
  return promise;
}

function withResolvers() {
  const parts = {};
  parts.promise = new Promise((resolve) => { parts.resolve = resolve; });
  return parts;
}

export async function confirm(title, content, text, kind = "primary") {
  const nodes = [content].flat().map((part) => (typeof part === "string" ? h("p", {}, part) : part));
  return (await openDialog(title, nodes, [{ text: "Cancel", value: false }, { text, kind, value: true }])) === true;
}

// What the sections tell each other: something changed on the server.
const listeners = new Set();
export const onChange = (listener) => listeners.add(listener);
export const changed = () => { for (const listener of listeners) listener(); };
