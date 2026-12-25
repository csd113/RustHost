// The one website or application, and Tor hosting for it.

import { Activity, button, buttons, byId, changed, confirm, draw, duration, facts, h, notice, openDialog, quoted, sentence, state, UNCHECKED } from "./core.js";
import { install } from "./install.js";
import { TOR_STATES, age } from "./overview.js";
import { SettingsForm } from "./settings.js";

const activity = new Activity(byId("application-activity"));
const torActivity = new Activity(byId("tor-activity"));

const STATES = {
  static: ["good", "Static files"],
  requested: ["warning", "Waits for your approval"],
  active: ["good", "Application runs"],
  unavailable: ["error", "Application cannot run"],
};
const MEANING = {
  static: "The whole site folder is served as plain files. Nothing needs to be set up.",
  requested: "Visitors get an error page (503) until you approve the application or return to static files.",
  active: "Visitors use the application in the site folder.",
  unavailable: "Visitors get an error page (503). RustHost tries again after a reload or a restart.",
};

const list = (items) => h("ul", { class: "items" }, items.map(([text, sub]) => h("li", {}, text, sub && h("span", { class: "sub" }, sub))));

// The application that was approved last, as the newest status has it.
let approved = null;

const preview = (isStatic) => activity.only(() => check(isStatic));

async function check(isStatic) {
  if (isStatic && !(await confirm("Check the application?", "This closes the site first: visitors get an error page (503) until you approve the application or return to static files. Private files are no longer served from this moment.", "Close the site and check"))) return;
  const checked = await activity.run("Checking the application", "preview-app");
  changed();
  if (checked) await approve(checked);
}

async function approve({ plan, permissions }) {
  const boxes = new Map();
  // What was not allowed before stays off until somebody allows it.
  const before = approved?.id === plan.id ? new Set([...approved.capabilities, ...approved.plugins]) : null;
  const choice = (name, isRequired, text, sub) => {
    if (isRequired) return h("li", {}, text, h("span", { class: "sub" }, sub));
    const box = h("input", { type: "checkbox", checked: before?.has(name) ?? true });
    boxes.set(name, box);
    return h("li", {}, h("label", { class: "check" }, box, h("span", {}, text, h("span", { class: "sub" }, `Optional. ${sub}`))));
  };
  const isBlocked = plan.problems.length > 0;
  const answer = await openDialog(`${plan.name} ${plan.version}`, [
    ...plan.problems.map((problem) => notice("error", problem)),
    plan.description && h("p", {}, quoted(plan.description)),
    h("p", { class: "quiet" }, `${plan.id}. ${plan.license ? `License: ${plan.license}. ` : ""}It is unpacked in the site folder, and nobody signed it.`),
    plan.capabilities.length > 0 && h("h4", {}, "What it may do"),
    h("ul", { class: "items" }, plan.capabilities.map((item, index) => choice(item.capability, item.required, permissions[index], quoted(item.reason)))),
    plan.plugins.length > 0 && h("h4", {}, "Plugins it uses"),
    h("ul", { class: "items" }, plan.plugins.map((plugin) => choice(plugin.id, plugin.required, `${plugin.id} ${plugin.needs}`, [
      quoted(plugin.reason),
      ...plugin.operations.map(([operation, permission]) => permission ?? operation),
      plugin.installed ? `Installed: ${plugin.installed}, ${plugin.trust ?? "publisher not known"}` : "Not installed. Install it under Plugins first",
      plugin.installed && plugin.problem,
    ].filter(Boolean).join(". ")))),
    plan.routes.length > 0 && h("h4", {}, "Addresses it answers"),
    list(plan.routes.map((route) => [`${route.methods.join(", ")} ${route.path}`, route.cross_origin && "Pages of other sites may send requests for a visitor here"])),
    plan.tasks.length > 0 && h("h4", {}, "Work in the background"),
    list(plan.tasks.map((task) => [task.name, task.every ? `Every ${duration(task.every / 1000)}` : "When the application asks for it"])),
    plan.keeps_data && h("p", {}, "Data of an earlier activation is used again."),
  ].filter(Boolean), [
    { text: "Not now", value: null },
    { text: "Allow and start", kind: "primary", value: () => [...boxes].filter(([, box]) => !box.checked).map(([name]) => name), ready: () => !isBlocked },
  ]);
  if (answer && (await activity.run("Activating the application", "approve-app", { plan: plan.plan, without: answer })) !== undefined) {
    activity.show("good", "The application runs.");
  }
  changed();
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
    const isStatic = view.state === "static";
    // Static files need no more than the folder.
    const isMissing = isStatic && view.problem;
    const [kind, label] = isMissing ? ["error", "Site folder not found"] : STATES[view.state] ?? ["", view.state];
    return [
      facts([
        ["Served now", state(kind, label), h("span", { class: "quiet" }, isMissing ? "Visitors get an error page (503) until the folder is back." : MEANING[view.state], " ", age(reading))],
        !isStatic && view.problem && ["Reason", view.problem],
        app && ["Application", app.id, h("span", { class: "quiet" }, `Version ${app.version}`)],
        app && ["Runs as", "WebAssembly, in a sandbox", h("span", { class: "quiet" }, `Database schema ${app.schema}, ${app.jobs} open jobs and tasks`)],
        app && ["May use", app.capabilities.join(", ") || "Nothing beyond its own files"],
        app && ["Plugins", app.plugins.join(", ") || "None"],
      ], true),
      !isMissing && h("div", { class: "inner" },
        isStatic && view.has_manifest && notice("warning", "The site folder has an app.toml. It is served as an ordinary file, like everything else in the folder, and starts nothing. Approve the application before you put anything secret into the folder."),
        isStatic && !view.has_manifest && h("p", { class: "quiet" }, "To run an application instead, unpack it in the site folder. It starts only after you have seen what it may do and approved it."),
        buttons(
          (!isStatic || view.has_manifest) && button(view.state === "active" ? "Check it again" : "Check and approve", () => preview(isStatic), view.state === "active" ? null : "primary"),
          !isStatic && button("Reload", reload),
          !isStatic && button("Return to static files", () => activity.only(returnToStatic), "danger"))),
    ];
  });
}

let form = null;

// Somebody signed in again. Settings can have changed since.
export function renew() {
  if (form?.isLoaded) form.load();
}

// Apart from the rest, which changes with every job, because people type here.
function drawSettings(view) {
  const app = view?.state === "requested" ? null : view?.app;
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
    h("p", { class: "quiet" }, "Your site gets a .onion address as well, without a public server or domain. The plugin is a separate program with its own updates. Nothing is downloaded before you ask for it, and you see what it may do before you decide. Without a network, install its file under Plugins."),
    h("div", { class: "buttons" }, start, button("Skip", () => skip(true))));
}

export function update(status) {
  if (status.app?.value) approved = status.app.value.app;
  drawApplication(status.app);
  if (status.app?.value) drawSettings(status.app.value);
  drawTor(status.tor);
}
