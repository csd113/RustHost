// Signing in, keeping the page current, the account and the theme.

import * as application from "./application.js";
import { ask, busy, byId, changeAccount, changed, draw, duration, findSession, h, notice, onChange, onSignedOut, sentence, signIn, signOut } from "./core.js";
import * as overview from "./overview.js";
import * as plugins from "./plugins.js";
import { drawConfiguration } from "./settings.js";

const INTERVAL = 2000;

let timer = null;
let isOpen = false;
let lastAnswer = null;
let settings = null;
let round = 0;

function show(view) {
  byId("loading").hidden = true;
  byId("sign-in").hidden = view !== "sign-in";
  byId("page").hidden = view !== "page";
  byId("sign-out").hidden = view !== "page";
  byId("health").hidden = view !== "page";
}

function drawHealth(status, isLost) {
  const health = byId("health");
  const needsSomeone = status.warnings.some((warning) => warning.level === "error");
  const [kind, text] = isLost ? ["error", "No connection"]
    : !status.ready ? ["error", "Not ready"]
      : needsSomeone ? ["warning", "Needs attention"] : ["good", "Running"];
  if (health.textContent !== text) health.textContent = text;
  health.className = `state ${kind}`;
}

let shownStatus = null;

function drawStatus(status) {
  shownStatus = status;
  drawHealth(status, false);
  overview.update(status);
  application.update(status);
  plugins.update(status);
  drawSettings();
  byId("version").textContent = `RustHost ${status.version}`;
  draw(byId("account-note"), status.account.factory_password, () => (status.account.factory_password
    ? "The password is still admin. It works on this computer only. Choosing another username and password is recommended, and needed before other computers may connect."
    : "This is the only account. It is separate from the accounts of your application's visitors."));
  const name = byId("new-name");
  if (!name.dataset.touched && document.activeElement !== name) name.value = status.account.username ?? "";
}

let isAsking = false;

async function drawSettings() {
  if (settings) {
    drawConfiguration(settings, shownStatus.account);
    return;
  }
  if (isAsking) return;
  isAsking = true;
  try {
    settings = await ask("/api/settings");
    drawConfiguration(settings, shownStatus.account);
  } catch (error) {
    // The next status asks again.
    for (const id of ["access", "settings-body"]) draw(byId(id), error.message, () => h("p", { class: "quiet" }, sentence(error.message)));
  }
  isAsking = false;
}

async function poll() {
  clearTimeout(timer);
  round += 1;
  const mine = round;
  try {
    const status = await ask("/api/status");
    if (mine !== round || !isOpen) return;
    lastAnswer = Date.now();
    byId("offline").hidden = true;
    drawStatus(status);
  } catch (error) {
    if (mine !== round || error.code === "signed-out" || !isOpen) return;
    const seconds = lastAnswer ? (Date.now() - lastAnswer) / 1000 : null;
    const offline = byId("offline");
    offline.hidden = false;
    draw(offline, error.message, () => [
      notice("error", `${sentence(error.message)} This page tries again by itself. If it stays like this, check on the server whether RustHost runs.`),
      h("p", { class: "quiet", id: "offline-age" }),
    ]);
    // Outside the alert, which would be read aloud again each time.
    byId("offline-age").textContent = seconds === null ? "" : `What you see is ${duration(seconds)} old.`;
    if (shownStatus) drawHealth(shownStatus, true);
  }
  if (!document.hidden) timer = setTimeout(poll, INTERVAL);
}

function open() {
  isOpen = true;
  show("page");
  poll();
  plugins.refresh();
}

function close(message) {
  isOpen = false;
  round += 1;
  clearTimeout(timer);
  byId("dialog").close();
  show("sign-in");
  const problem = byId("sign-in-problem");
  problem.hidden = !message;
  problem.textContent = message ?? "";
  byId("name").focus();
}

function setUpSignIn() {
  const form = byId("sign-in");
  const submit = async () => {
    const problem = byId("sign-in-problem");
    problem.hidden = true;
    try {
      await signIn(byId("name").value, byId("password").value);
      form.reset();
      open();
      byId("overview-title").focus({ preventScroll: true });
    } catch (error) {
      problem.textContent = sentence(error.message);
      problem.hidden = false;
      byId("password").select();
    }
  };
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    busy(form.querySelector("button"), submit);
  });
  byId("sign-out").addEventListener("click", async () => {
    try {
      await signOut();
      close();
    } catch (error) {
      if (error.code === "signed-out") return;
      const offline = byId("offline");
      draw(offline, ["sign-out", error.message], () => [notice("error", `You are still signed in. ${sentence(error.message)}`), h("p", { id: "offline-age" })]);
      offline.hidden = false;
    }
  });
  onSignedOut(() => close(isOpen ? "You were signed out. Sign in again." : null));
}

function setUpAccount() {
  const form = byId("account-form");
  const result = byId("account-result");
  byId("new-name").addEventListener("input", (event) => { event.target.dataset.touched = "yes"; });
  const repeated = byId("repeat-password");
  repeated.addEventListener("input", () => repeated.removeAttribute("aria-invalid"));
  const submit = async () => {
    const password = byId("new-password").value;
    repeated.setAttribute("aria-invalid", String(password !== repeated.value));
    if (password !== repeated.value) {
      result.replaceChildren(notice("error", "The two new passwords differ."));
      repeated.focus();
      return;
    }
    try {
      await changeAccount({ current: byId("current-password").value, username: byId("new-name").value, password: password || null });
      form.reset();
      delete byId("new-name").dataset.touched;
      result.replaceChildren(notice("good", "Saved. Every other browser was signed out."));
      changed();
    } catch (error) {
      result.replaceChildren(notice("error", error.message));
    }
  };
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    busy(form.querySelector("button"), submit);
  });
}

function setUpTheme() {
  const system = matchMedia("(prefers-color-scheme: dark)");
  const root = document.documentElement;
  const mark = () => {
    const theme = root.dataset.theme ?? (system.matches ? "dark" : "light");
    document.querySelector(`#theme input[value="${theme}"]`).checked = true;
  };
  byId("theme").addEventListener("change", (event) => {
    root.dataset.theme = event.target.value;
    try {
      localStorage.setItem("rusthost-theme", event.target.value);
    } catch {
      // It then lasts until the page is closed.
    }
  });
  system.addEventListener("change", mark);
  mark();
}

setUpTheme();
setUpSignIn();
setUpAccount();
plugins.start();
onChange(() => setTimeout(poll, 250));
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && isOpen) poll();
});
findSession().then((isSignedIn) => (isSignedIn ? open() : close()), (error) => close(error.message));
