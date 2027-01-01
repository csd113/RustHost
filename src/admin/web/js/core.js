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
  const start = /^\p{L}+(?=[ ,;]|$)/u.test(text) ? text[0].toUpperCase() : text.slice(0, 1);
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

// The control that had the focus can be gone. Stay at this place of the page.
function land(target) {
  if (document.activeElement !== document.body) return;
  target.tabIndex = -1;
  target.focus({ preventScroll: true });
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
  const nodes = [build(data)].flat(Infinity).filter(Boolean);
  const built = nodes.filter((node) => node instanceof Element);
  // Before the focus moves: nothing in closed details can have it.
  const lost = new Set(opened.filter((summary) => !built.some((node) => node.contains(summary))).map(nameOf));
  for (const summary of built.flatMap((node) => [...node.querySelectorAll("details > summary")])) {
    if (!old.has(summary) && lost.has(nameOf(summary))) summary.parentElement.open = true;
  }
  replace(target, ...nodes);
}

const MAX_QUOTED = 300;

// Text of a plugin, on one line and in quotation marks: it must not look like
// something that RustHost says.
export function quoted(text) {
  const line = String(text).replace(/\s+/g, " ").trim();
  return `“${line.length > MAX_QUOTED ? `${line.slice(0, MAX_QUOTED)}…` : line}”`;
}

export const UNCHECKED = "Reported by the plugin. RustHost hasn’t verified it.";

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
  if (hours < 48) return minutes % 60 ? `${hours} h ${minutes % 60} min` : `${hours} h`;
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
// `era` counts sign-ins and sign-outs. What was asked in an earlier one does not
// count any more. `change` is a new username or password on its way.
const session = { token: null, era: 0, change: null, onSignedOut: () => {} };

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

const READ_TIMEOUT = 10000;
const WRITE_TIMEOUT = 30000;

async function fetchOnce(path, body) {
  const headers = {};
  if (session.token) headers["X-RustHost-Token"] = session.token;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let response;
  let text;
  try {
    response = await fetch(path, {
      method: body === undefined ? "GET" : "POST",
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "same-origin",
      cache: "no-store",
      signal: AbortSignal.timeout(body === undefined ? READ_TIMEOUT : WRITE_TIMEOUT),
    });
    text = await response.text();
  } catch {
    throw new Refusal({ code: "offline", message: "No response from RustHost." });
  }
  return read(response.status, text);
}

function read(status, text) {
  let answer;
  try {
    answer = JSON.parse(text);
  } catch {
    throw new Refusal({ code: "unreadable", message: text.trim() || `RustHost returned HTTP ${status}.` });
  }
  if (answer?.error && status >= 400) throw new Refusal(answer.error);
  return answer;
}

const pause = (milliseconds) => new Promise((done) => setTimeout(done, milliseconds));

const signedOut = () => new Refusal({ code: "signed-out", message: "Your session ended. Sign in again." });

export async function ask(path, body) {
  const { era, token } = session;
  if (!token) throw signedOut();
  let answer = null;
  let problem = null;
  try {
    answer = await fetchOnce(path, body);
  } catch (error) {
    problem = error;
  }
  if (era !== session.era) throw signedOut();
  if (!problem) return answer;
  if (problem.code !== "signed-out" && problem.code !== "foreign-request") throw problem;
  // The server refused this before it did anything. The sign-in may have been
  // changed since, by this tab or by another one that is about to say so.
  if (path !== ACCOUNT) await session.change;
  if (session.token === token && storedToken() === token) await pause(300);
  if (era !== session.era) throw signedOut();
  const other = storedToken();
  if (session.token === token && other && other !== token) session.token = other;
  if (session.token !== token) return ask(path, body);
  if (!other || other === token) keepToken(null);
  session.era += 1;
  session.onSignedOut();
  throw signedOut();
}

// Whether an earlier sign-in still counts.
export async function findSession() {
  session.token = storedToken();
  if (!session.token) return false;
  try {
    // Resume with a fresh catalogue reading just as a new sign-in would.
    await fetchOnce("/api/settings?resume");
    return true;
  } catch (error) {
    if (error.code === "offline") throw error;
    keepToken(null);
    return false;
  }
}

export async function signIn(username, password) {
  session.token = null;
  const { token } = await fetchOnce("/api/sign-in", { username, password });
  session.era += 1;
  keepToken(token);
}

const ACCOUNT = "/api/account";

export async function changeAccount(change) {
  const work = (async () => keepToken((await ask(ACCOUNT, change)).token))();
  session.change = work.catch(() => {});
  try {
    await work;
  } finally {
    session.change = null;
  }
}

export async function signOut() {
  await ask("/api/sign-out", {});
  keepToken(null);
  session.era += 1;
}

// `XMLHttpRequest`, because `fetch` does not say how much was sent.
export async function upload(file, onprogress, path = "/api/uploads") {
  // Any request finds out whether the sign-in still counts. A file is sent only
  // once: if its answer is lost, nobody knows whether it arrived.
  await ask("/api/settings");
  const { era } = session;
  const id = await send(file, onprogress, path);
  if (era !== session.era) throw signedOut();
  return id;
}

function send(file, onprogress, path) {
  return new Promise((resolve, reject) => {
    const request = new XMLHttpRequest();
    request.open("POST", path);
    request.setRequestHeader("X-RustHost-Token", session.token);
    request.setRequestHeader("Content-Type", "application/octet-stream");
    request.upload.onprogress = (event) => event.lengthComputable && onprogress(event.loaded / event.total);
    request.onerror = () => reject(new Refusal({ code: "offline", message: "Couldn’t confirm the upload. Check the file size and your connection." }));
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

// A file that was built on the server, as a `Blob`. It comes in parts, so that no
// answer is large and the progress is real.
export async function download(id, size, onprogress) {
  const { era } = session;
  const parts = [];
  let received = 0;
  while (received < size) {
    let response;
    try {
      response = await fetch(`/api/downloads/${id}/${parts.length}`, { headers: { "X-RustHost-Token": session.token }, credentials: "same-origin", cache: "no-store", signal: AbortSignal.timeout(WRITE_TIMEOUT) });
      if (!response.ok) read(response.status, await response.text());
      parts.push(await response.blob());
    } catch (error) {
      if (error instanceof Refusal) throw error;
      throw new Refusal({ code: "offline", message: "Download interrupted. Try again." });
    }
    if (era !== session.era) throw signedOut();
    const { size: more } = parts.at(-1);
    if (more === 0) throw new Refusal({ code: "unreadable", message: "The download is incomplete. Rebuild the package." });
    received += more;
    onprogress(received / size);
  }
  return new Blob(parts, { type: "application/octet-stream" });
}

// Which actions this tab watches. After a reload, or if the connection was lost
// for long, `operations.js` finds the others in the status.
const UNFINISHED = "rusthost-unfinished";
export const operations = {
  watched: new Set(),
  // Started here, and the end is not known yet.
  unfinished: new Set(),
  // The end was shown.
  done: new Set(),
  // How many starts have not been answered.
  starting: 0,
  // The latest one in a status, and the latest before an unanswered start.
  latest: 0,
  unsure: Infinity,
};

function keepUnfinished() {
  try {
    sessionStorage.setItem(UNFINISHED, JSON.stringify([...operations.unfinished]));
  } catch {
    // It is kept in memory only.
  }
}

export function forgetOperations() {
  operations.watched.clear();
  operations.unfinished.clear();
  operations.done.clear();
  operations.latest = 0;
  operations.unsure = Infinity;
  keepUnfinished();
}

export function findOperations() {
  try {
    for (const id of JSON.parse(sessionStorage.getItem(UNFINISHED)) ?? []) operations.unfinished.add(id);
  } catch {
    // None are known.
  }
}

// These change nothing, so nobody has to know whether one had begun.
const LOOKS = ["backup-status", "backup-list", "backup-inspect", "plugin", "dependents", "available", "settings", "sources", "usage", "report", "app-settings", "kept-app-data", "build-folders", "inspect-folder", "inspect-upload", "build-app"];
const MAX_LOST = 120000;
const MAX_PAUSE = 10000;

// Do an action and return its result. `onstate` hears about each phase.
export async function run(type, data, onstate) {
  let operation;
  operations.starting += 1;
  try {
    operation = await ask("/api/actions", data === undefined ? { type } : { type, data });
  } catch (error) {
    if (error.code !== "offline" || LOOKS.includes(type)) throw error;
    // It is never sent again by itself: it may have begun.
    operations.unsure = Math.min(operations.unsure, operations.latest);
    throw new Refusal({ code: "unsure", message: "No response from RustHost. The operation may have started. Check its status before trying again." });
  } finally {
    operations.starting -= 1;
  }
  return follow(operation, onstate);
}

// Wait for the end of an action that has begun. A lost connection does not end
// it, so only the question is repeated.
export async function follow(operation, onstate = () => {}) {
  const { id, lane } = operation;
  const { era } = session;
  const lasting = lane === "change" || lane === "job";
  operations.watched.add(id);
  if (!operation.is_finished && lasting) {
    operations.unfinished.add(id);
    keepUnfinished();
  }
  let isKnown = true;
  try {
    let lost = null;
    let wait = 500;
    while (!operation.is_finished) {
      onstate(lost ? { ...operation, phase: "Connection lost. Reconnecting", lane: null, fraction: null, can_cancel: false } : operation);
      await pause(wait);
      if (era !== session.era) throw signedOut();
      try {
        operation = await ask(`/api/operations/${id}`);
        lost = null;
        wait = 500;
      } catch (error) {
        isKnown = error.code !== "offline" && error.code !== "signed-out";
        lost ??= Date.now();
        if (error.code !== "offline") throw error;
        if (Date.now() - lost > MAX_LOST) throw new Refusal({ code: "offline", message: "Lost contact with RustHost. The operation may still be running. Check its status when you reconnect." });
        isKnown = true;
        wait = Math.min(wait * 2, MAX_PAUSE);
      }
    }
  } finally {
    if (era === session.era) {
      operations.watched.delete(id);
      if (isKnown && lasting) {
        operations.done.add(id);
        if (operations.unfinished.delete(id)) keepUnfinished();
      }
    }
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

  // Everything that uses this line happens one after another. A second click
  // starts nothing and returns `undefined`.
  async only(work) {
    if (this.isBusy) {
      this.reveal();
      return undefined;
    }
    this.isBusy = true;
    try {
      return await work();
    } finally {
      this.isBusy = false;
      land(this.target);
    }
  }

  clear() {
    this.error = null;
    this.target.replaceChildren();
  }

  // The control that was used can be far below this line.
  reveal() {
    this.target.scrollIntoView({ block: "nearest" });
  }

  show(kind, text, ...actions) {
    this.error = kind === "error" && typeof text === "string" ? sentence(text) : null;
    replace(this.target, notice(kind, text, ...actions, button("Close", () => replace(this.target), "link")));
    this.reveal();
  }

  // The answer acknowledges the request. Only the operation can say how it
  // ended. A late answer belongs to this line, even if another one replaced it.
  async cancel() {
    const { id, stop, feedback } = this;
    if (stop.getAttribute("aria-disabled") === "true") return;
    stop.setAttribute("aria-disabled", "true");
    feedback.hidden = false;
    feedback.textContent = "Requesting cancellation…";
    try {
      await ask(`/api/operations/${id}/cancel`, {});
      feedback.textContent = "Cancellation requested. Waiting for the result.";
    } catch (error) {
      if (error.code === "signed-out") return;
      stop.removeAttribute("aria-disabled");
      feedback.textContent = `Couldn’t confirm cancellation. ${sentence(error.message)}`;
    }
  }

  progress(title, { phase, fraction, id, lane, can_cancel: canCancel } = {}) {
    this.error = null;
    const measured = typeof fraction === "number";
    // The phases of a job are words of its plugin.
    const text = phase ? (lane === "job" ? `${title}: ${quoted(phase)}` : phase) : title;
    const percent = measured ? ` ${Math.floor(fraction * 100)}%` : "…";
    if (!this.line?.isConnected || (this.id !== undefined && this.id !== id)) {
      this.label = h("span", {});
      // Not read aloud at every step; the bar has the value too.
      this.percent = h("span", { class: "numbers", "aria-hidden": "true" });
      this.bar = h("progress", { max: 1, "aria-label": title });
      this.stop = button("Cancel", () => this.cancel(), null, title);
      this.feedback = h("p", { hidden: true });
      this.line = h("div", { class: "notice" }, h("div", {}, h("p", {}, this.label, this.percent), this.bar, this.feedback), this.stop);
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
      if (error.code !== "signed-out") this.show(error.code === "cancelled" ? "good" : "error", error.message);
      return undefined;
    }
  }
}

// Dialogs

let lastDialog = Promise.resolve();

// Show `content` with buttons until one is chosen. Resolves to its value, or to
// `null` if the dialog was closed. There is one dialog, so others wait for it.
export function openDialog(title, content, buttons) {
  const { era } = session;
  const shown = lastDialog.then(() => (era === session.era ? showDialog(title, content, buttons) : null));
  lastDialog = shown.catch(() => {});
  return shown;
}

function showDialog(title, content, buttons) {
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
      for (const type of ["change", "input"]) body.addEventListener(type, check);
      check();
    }
    return node;
  }));
  // As in a form. A button that is not ready ignores it.
  body.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" || !event.target.matches("input:not([type=checkbox])")) return;
    event.preventDefault();
    foot.lastElementChild.click();
  });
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
