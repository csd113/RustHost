// Signing in, keeping the page current, the account and the theme.

import * as backup from "./backup.js";
import * as application from "./application.js";
import { ask, busy, byId, changeAccount, changed, draw, duration, findOperations, findSession, forgetOperations, h, icon, notice, onChange, onSignedOut, sentence, signIn, signOut } from "./core.js";
import * as operations from "./operations.js";
import * as overview from "./overview.js";
import * as packages from "./packages.js";
import * as plugins from "./plugins.js";
import { drawConfiguration } from "./settings.js";

const INTERVAL = 2000;

let timer = null;
let isOpen = false;
let round = 0;

// What was learned since the sign-in. RustHost can have been started again with
// other settings before the next one.
const nothingKnown = () => ({ lastAnswer: null, status: null, settings: null, isAsking: false, isStillIn: false });
let known = nothingKnown();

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

function drawStatus(status) {
  known.status = status;
  drawHealth(status, false);
  operations.update(status.operations);
  draw(byId("update-history"), status.update_history, (history) => history.length
    ? h("ol", { class: "items" }, history.map((entry) => h("li", {}, entry)))
    : h("p", { class: "quiet" }, "No checks or changes since RustHost started."));
  overview.update(status);
  application.update(status);
  plugins.update(status);
  if (backup.update(status)) known.settings = null;
  drawSettings();
  byId("version").textContent = `RustHost ${status.version}`;
  draw(byId("account-note"), status.account.factory_password, () => (status.account.factory_password
    ? "Choose your own username and change the default password. You can keep using the default login on this computer. Private network access requires a changed password, HTTPS and an explicit address in settings.toml."
    : "This is the only RustHost administrator account. Your application manages its own user accounts."));
  const name = byId("new-name");
  if (!name.dataset.touched && document.activeElement !== name) name.value = status.account.username ?? "";
}

async function drawSettings() {
  const mine = known;
  if (mine.settings) {
    drawConfiguration(mine.settings, mine.status.account);
    return;
  }
  if (mine.isAsking) return;
  mine.isAsking = true;
  try {
    mine.settings = await ask("/api/settings");
    if (mine === known) drawConfiguration(mine.settings, mine.status.account);
  } catch (error) {
    // The next status asks again.
    if (mine === known) for (const id of ["access", "settings-body"]) draw(byId(id), error.message, () => h("p", { class: "quiet" }, sentence(error.message)));
  }
  mine.isAsking = false;
}

async function poll() {
  clearTimeout(timer);
  round += 1;
  const mine = round;
  try {
    const status = await ask("/api/status");
    if (mine !== round || !isOpen) return;
    known.lastAnswer = Date.now();
    known.isStillIn = false;
    byId("offline").hidden = true;
    drawStatus(status);
  } catch (error) {
    if (mine !== round || error.code === "signed-out" || !isOpen) return;
    drawOffline(error);
  }
  if (!document.hidden) timer = setTimeout(poll, INTERVAL);
}

function drawOffline(error) {
  const seconds = known.lastAnswer ? (Date.now() - known.lastAnswer) / 1000 : null;
  const offline = byId("offline");
  offline.hidden = false;
  draw(offline, [error.message, known.isStillIn], () => [
    notice("error", known.isStillIn
      ? `Couldn’t confirm sign-out. ${sentence(error.message)} If you’re still signed in when the connection returns, sign out again.`
      : `${sentence(error.message)} This page will check again. If the problem persists, check that RustHost is running.`),
    h("p", { class: "quiet", id: "offline-age" }),
  ]);
  // Outside the alert, which would be read aloud again each time.
  byId("offline-age").textContent = seconds === null ? "" : `Last update ${duration(seconds)} ago.`;
  if (known.status) drawHealth(known.status, true);
}

function open() {
  isOpen = true;
  known = nothingKnown();
  show("page");
  poll();
  operations.renew();
  application.renew();
  plugins.renew();
  backup.renew();
}

function drawProblem(message) {
  const problem = byId("sign-in-problem");
  problem.hidden = !message;
  problem.replaceChildren(...(message ? [icon("error"), h("div", {}, sentence(message))] : []));
}

function close(message) {
  isOpen = false;
  known = nothingKnown();
  round += 1;
  clearTimeout(timer);
  byId("dialog").close();
  // Other things that were typed are still there after the next sign-in.
  for (const input of byId("page").querySelectorAll("input[type=password]")) input.value = "";
  show("sign-in");
  drawProblem(message);
  byId("name").focus();
}

function setUpSignIn() {
  const form = byId("sign-in");
  const submit = async () => {
    drawProblem(null);
    try {
      await signIn(byId("name").value, byId("password").value);
      forgetOperations();
      form.reset();
      open();
      byId("overview-title").focus({ preventScroll: true });
    } catch (error) {
      drawProblem(error.message);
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
      known.isStillIn = true;
      drawOffline(error);
      byId("offline").scrollIntoView({ block: "nearest" });
    }
  });
  onSignedOut(() => close(isOpen ? "Your session ended. Sign in again." : null));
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
      result.replaceChildren(notice("error", "The new passwords don’t match."));
      repeated.focus();
      return;
    }
    try {
      await changeAccount({ current: byId("current-password").value, username: byId("new-name").value, password: password || null });
      form.reset();
      delete byId("new-name").dataset.touched;
      result.replaceChildren(notice("good", "Changes saved. All other administrator sessions ended."));
      changed();
    } catch (error) {
      result.replaceChildren(notice("error", error.code === "offline" ? "Couldn’t confirm the account change. Check your sign-in details before trying again." : error.message));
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
packages.start();
plugins.start();
onChange(() => setTimeout(poll, 250));
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && isOpen) poll();
});
findSession().then((isSignedIn) => {
  if (!isSignedIn) {
    close();
    return;
  }
  findOperations();
  open();
}, (error) => close(error.message));
