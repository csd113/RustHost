// The one website or application, and Tor hosting for it.

import { Activity, button, buttons, byId, changed, confirm, draw, facts, h, notice, quoted, sentence, state, UNCHECKED } from "./core.js";
import { install } from "./install.js";
import * as packages from "./packages.js";
import { TOR_STATES, age } from "./overview.js";
import { SettingsForm } from "./settings.js";

const activity = new Activity(byId("application-activity"));
const torActivity = new Activity(byId("tor-activity"));

const STATES = {
  empty: ["good", "Nothing of yours yet"],
  "awaiting-approval": ["warning", "A package waits for your approval"],
  static: ["good", "Static files"],
  requested: ["warning", "Waits for your approval"],
  active: ["good", "Application runs"],
  unavailable: ["error", "Application cannot run"],
};
const MEANING = {
  empty: "Visitors see the placeholder page, if it is there. Put your files into the site folder, or install an application below.",
  "awaiting-approval": "Visitors see the site as before until you approve the package below.",
  static: "The whole site folder is served as plain files. Nothing needs to be set up.",
  requested: "Visitors get an error page (503) until you approve the application or return to static files.",
  active: "Visitors use the application in the site folder.",
  unavailable: "Visitors get an error page (503). RustHost tries again after a reload or a restart.",
};

// The application that was approved last, as the newest status has it.
let approved = null;

const preview = (isStatic) => activity.only(() => check(isStatic));

async function check(isStatic) {
  if (isStatic && !(await confirm("Check the application?", "This closes the site first: visitors get an error page (503) until you approve the application or return to static files. Private files are no longer served from this moment.", "Close the site and check"))) return;
  const checked = await activity.run("Checking the application", "preview-app");
  changed();
  if (checked) await packages.review(activity, checked, approved);
}

const reload = () => activity.only(async () => {
  if ((await activity.run("Reloading the application", "reload-app")) !== undefined) activity.show("good", "Reloaded.");
  changed();
});

const STOPPED = "The site folder is served as static files.";

async function returnToStatic() {
  if (!(await confirm("Return to static files?", "The application stops, and the site folder is served as plain files. Its data is kept.", "Return to static files"))) return;
  try {
    if ((await activity.run("Returning to static files", "cancel-app", { publish_files: false }, ["conflict"])) !== undefined) activity.show("good", STOPPED);
  } catch (error) {
    const isSure = await confirm("Make private files public?", [
      notice("warning", sentence(error.message)),
      "Moving the application out of the site folder first is the safe way. RustHost does not delete or move anything here.",
    ], "Make all of these files public", "danger");
    if (isSure && (await activity.run("Returning to static files", "cancel-app", { publish_files: true })) !== undefined) activity.show("good", STOPPED);
  }
  changed();
}

function drawApplication(reading) {
  draw(byId("application-body"), [reading?.value, age(reading)], () => {
    const view = reading?.value;
    if (!view) return h("p", { class: "quiet" }, reading?.problem ?? "Not known yet.");
    const { app } = view;
    const isStatic = ["empty", "static", "awaiting-approval"].includes(view.state);
    // Static files need no more than the folder.
    const isMissing = isStatic && view.problem === "the site folder is missing";
    const [kind, label] = isMissing ? ["error", "Site folder not found"] : STATES[view.state] ?? ["", view.state];
    return [
      facts([
        ["Served now", state(kind, label), h("span", { class: "quiet" }, isMissing ? "Visitors get an error page (503) until the folder is back." : MEANING[view.state], " ", age(reading))],
        !isStatic && view.problem && ["Reason", view.problem],
        app && ["Application", app.id, h("span", { class: "quiet" }, `Version ${app.version}`)],
        app && ["Installed from", app.package ? "A package" : "The site folder", app.package && h("span", { class: "quiet" }, view.publisher ? ["Signed with ", h("code", {}, view.publisher)] : "Nobody signed it"), app.package && h("span", { class: "quiet" }, "Package digest ", h("code", {}, app.package))],
        app && ["Runtime", packages.runtime(app), h("span", { class: "quiet" }, `Database schema ${app.schema}, ${app.jobs} open jobs and tasks`)],
        app && ["May use", app.capabilities.join(", ") || "Nothing beyond its own files"],
        app && ["Approved plugins", app.plugins.join(", ") || "None", h("span", { class: "quiet" }, "Check the application again to review availability and change permissions.")],
      ], true),
      !isMissing && (!isStatic || view.state === "static") && h("div", { class: "inner" },
        isStatic && view.has_manifest && notice("warning", "The site folder has an app.toml. It is served as an ordinary file, like everything else in the folder, and starts nothing. Approve the application before you put anything secret into the folder."),
        view.state === "static" && !view.has_manifest && h("p", { class: "quiet" }, "To run an application instead, unpack it in the site folder, or empty the folder and install a package below. It starts only after you have seen what it may do and approved it."),
        buttons(
          (!isStatic || view.has_manifest) && button(view.state === "active" ? "Check it again" : "Check and approve", () => preview(isStatic), view.state === "active" ? null : "primary"),
          !isStatic && button("Reload", reload),
          // An installed package leaves only by its removal, below.
          !isStatic && !app?.package && button("Return to static files", () => activity.only(returnToStatic), "danger"))),
    ];
  });
}

let form = null;

// Somebody signed in again. Settings can have changed since.
export function renew() {
  if (form?.isLoaded) form.load();
  packages.renew();
}

// Apart from the rest, which changes with every job, because people type here.
function drawSettings(view) {
  const app = view?.app ?? (["awaiting-approval", "requested"].includes(view?.state) ? { id: view.state } : null);
  draw(byId("application-settings"), app ? [app.id, app.version] : null, () => {
    if (!app) return null;
    const target = h("div", {});
    form = null;
    return h("details", {
      class: "panel",
      ontoggle: (event) => {
        if (event.target !== event.currentTarget || !event.target.open) return;
        form ??= new SettingsForm(target, { load: "app-settings", change: "change-app-settings", secret: "set-app-secret" });
        form.open();
      },
    }, h("summary", {}, "Settings and limits of the application"), h("div", { class: "inner" }, target));
  });
}

// Tor

const SKIPPED = "rusthost-tor-skipped";
const remembered = () => {
  try { return localStorage.getItem(SKIPPED) === "yes"; } catch { return false; }
};
let isSkipped = remembered();

function skip(value) {
  isSkipped = value;
  torActivity.clear();
  try { localStorage.setItem(SKIPPED, value ? "yes" : "no"); } catch { /* It is only forgotten. */ }
  changed();
}

function drawTor(reading) {
  draw(byId("tor-body"), [reading?.value, age(reading), isSkipped], () => {
    const view = reading?.value;
    if (!view) return h("p", { class: "quiet" }, reading?.problem ?? "Not known yet.");
    if (view.state === "not-installed") return offer();
    const [kind, label] = TOR_STATES[view.state] ?? ["", view.state];
    const act = (title, type, data) => () => torActivity.only(async () => {
      await torActivity.run(title, type, data);
      changed();
    });
    const box = h("input", { type: "checkbox", role: "switch", checked: view.enabled, onchange: async () => {
      const isOn = box.checked;
      const isDone = await torActivity.only(async () => (isOn
        ? (await torActivity.run("Switching Tor hosting on", "enable", view.plugin)) !== undefined
        : switchTorOff(view.plugin)));
      if (!isDone) box.checked = !isOn;
      changed();
    } });
    return [
      facts([
        ["State", state(kind, label), age(reading) && h("span", { class: "quiet" }, age(reading))],
        view.message && ["Message", quoted(view.message), view.state !== "failed" && h("span", { class: "quiet" }, UNCHECKED)],
        typeof view.percent === "number" && ["Connection", `${view.percent}%`, h("progress", { max: 100, value: view.percent, "aria-label": "Connecting to Tor" })],
        ["Onion address", view.onion_address ? h("code", {}, `http://${view.onion_address}`) : "Not known yet",
          h("span", { class: "quiet" }, "Reported by the plugin. RustHost does not check whether visitors reach it.")],
        ["Plugin", `${view.plugin} ${view.version ?? ""}`, h("span", { class: "quiet" }, view.trust)],
      ], true),
      h("div", { class: "inner" },
        h("label", { class: "switch" }, box, "Tor hosting"),
        h("p", { class: "quiet" }, "Switching it off keeps the onion address. It comes back when you switch it on again."),
        h("div", { class: "buttons" },
          view.enabled && button("Restart", act("Restarting", "restart", view.plugin), null, "Tor hosting"),
          button("Look for an update", () => install(torActivity, "prepare-tor"), null, "Tor hosting"))),
    ];
  });
}

// Others may depend on the plugin too.
async function switchTorOff(id) {
  const off = async (confirmed) => (await torActivity.run("Switching Tor hosting off", "disable", { id, confirmed }, confirmed ? [] : ["dependency"])) !== undefined;
  try {
    return await off(false);
  } catch (error) {
    return (await confirm("Switch off Tor hosting?", [notice("warning", error.message), "The onion address is kept."], "Switch off", "danger")) && off(true);
  }
}

function offer() {
  const start = button(isSkipped ? "Install Arti plugin" : "Download and review", () => install(torActivity, "prepare-tor"), isSkipped ? null : "primary");
  if (isSkipped) {
    return h("div", { class: "inner" }, h("p", {}, "Tor hosting is not installed. Your site needs no Tor."), buttons(start));
  }
  return h("div", { class: "inner" },
    h("p", {}, h("strong", {}, "Install Arti plugin to enable Tor hosting (recommended)")),
    h("p", { class: "quiet" }, "Your site gets a .onion address as well, without a public server or domain. The plugin is a separate program with its own updates. Download and review checks the official source for the latest compatible stable version. You decide whether to install it. Skip stays offline. Use Plugins to install a file or choose a custom source."),
    h("div", { class: "buttons" }, start, button("Skip", () => skip(true))));
}

export function update(status) {
  if (status.app?.value) approved = status.app.value.app;
  drawApplication(status.app);
  packages.update(status);
  if (status.app?.value) drawSettings(status.app.value);
  drawTor(status.tor);
}
