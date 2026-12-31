// The one website or application, and Tor hosting for it.

import { Activity, button, buttons, byId, changed, confirm, draw, facts, h, notice, quoted, sentence, state, UNCHECKED } from "./core.js";
import { install } from "./install.js";
import * as packages from "./packages.js";
import { TOR_STATES, age } from "./overview.js";
import { interrupt, pluginStatus } from "./plugins.js";
import { SettingsForm } from "./settings.js";

const activity = new Activity(byId("application-activity"));
const torActivity = new Activity(byId("tor-activity"));

const STATES = {
  empty: ["good", "Empty site"],
  "awaiting-approval": ["warning", "Package awaiting approval"],
  static: ["good", "Static files"],
  requested: ["warning", "Approval required"],
  active: ["good", "Application running"],
  unavailable: ["error", "Application unavailable"],
};
const MEANING = {
  empty: "Add files to the site folder or install an application below. If the starter page is present, visitors see it now.",
  "awaiting-approval": "The site stays as it is until you approve the package below.",
  static: "RustHost serves files directly from the site folder.",
  requested: "Visitors see a 503 error until you approve the application or return to static hosting.",
  active: "The application handles requests to your site.",
  unavailable: "Visitors see a 503 error. Fix the problem below. If the site stays offline, reload the application.",
};

const preview = (isStatic) => activity.only(() => check(isStatic));

async function check(isStatic) {
  if (isStatic && !(await confirm("Take the site offline for review?", "RustHost stops serving the site folder, including private files. Visitors see a 503 error until you approve the application or return to static hosting.", "Take offline and review"))) return;
  const checked = await activity.run("Checking the application", "preview-app");
  changed();
  if (checked) await packages.review(activity, checked);
}

const reload = () => activity.only(async () => {
  if ((await activity.run("Reloading the application", "reload-app")) !== undefined) activity.show("good", "Application reloaded.");
  changed();
});

const STOPPED = "Static hosting is back on.";

async function returnToStatic() {
  if (!(await confirm("Return to static hosting?", "RustHost stops the application and serves files directly from the site folder. Application data is kept.", "Return to static hosting"))) return;
  try {
    if ((await activity.run("Restoring static hosting", "cancel-app", { publish_files: false }, ["conflict"])) !== undefined) activity.show("good", STOPPED);
  } catch (error) {
    const isSure = await confirm("Make private files public?", [
      notice("warning", sentence(error.message)),
      "Cancel to keep these files private. RustHost won’t move or delete them.",
    ], "Make files public", "danger");
    if (isSure && (await activity.run("Restoring static hosting", "cancel-app", { publish_files: true })) !== undefined) activity.show("good", STOPPED);
  }
  changed();
}

const checkUpdates = () => activity.only(async () => {
  const view = await activity.run("Checking for application updates", "check-app-updates");
  changed();
  const release = view?.app?.release;
  if (release) activity.show("good", release.newer
    ? `Version ${release.version} is available. Review the release notes before downloading.`
    : "No newer compatible release was found.");
});

function drawApplication(reading, plugins) {
  const installed = plugins?.value?.plugins;
  const approved = reading?.value?.app;
  const direct = new Set(approved?.plugins);
  const dependencies = Object.entries(approved?.plugin_checks ?? {}).flatMap(([id, { problem, caller_errors }]) => {
    const plugin = installed?.find((item) => item.id === id);
    const status = plugin ? pluginStatus(plugin) : installed ? ["error", "Missing"] : ["", "Status unknown"];
    const indirect = !direct.has(id);
    const callers = Object.entries(caller_errors);
    if (indirect && !callers.length && status[0] === "good") return [];
    const [kind, label] = status[0] !== "good" ? status
      : problem ? ["error", "Unavailable to this app"]
        : indirect ? ["warning", "Dependency mismatch"] : status;
    return [{ id, kind, label, problem, callers, indirect, href: plugin ? `#plugin-switch-${id}` : "#plugins-title" }];
  });
  const stale = dependencies.length && age(plugins, 60);
  draw(byId("application-body"), [reading?.value, age(reading), dependencies, stale], () => {
    const view = reading?.value;
    if (!view) return h("p", { class: "quiet" }, reading?.problem ?? "Waiting for status…");
    const { app } = view;
    const isStatic = ["empty", "static", "awaiting-approval"].includes(view.state);
    // Static files need no more than the folder.
    const isMissing = isStatic && view.problem === "the site folder is missing";
    const [kind, label] = isMissing ? ["error", "Site folder not found"] : STATES[view.state] ?? ["", view.state];
    return [
      facts([
        ["Site status", state(kind, label), h("span", { class: "quiet" }, isMissing ? "Restore the folder to clear the 503 error." : MEANING[view.state], " ", age(reading))],
        !isStatic && view.problem && ["Reason", view.problem],
        app && ["Application", app.id, h("span", { class: "quiet" }, `Version ${app.version}`)],
        app && ["Installed from", app.package ? "Application package" : "Site folder", app.package && h("span", { class: "quiet" }, view.publisher ? ["Signing key ", h("code", {}, view.publisher)] : "Unsigned package"), app.package && h("span", { class: "quiet" }, "Package digest ", h("code", {}, app.package))],
        app?.package && ["Update source", app.update_source || "Local packages only"],
        app?.release && ["Latest compatible", app.release.version, h("span", { class: "quiet" }, app.release.newer ? "Update available" : "No newer version"),
          h("details", { class: "plain" }, h("summary", {}, "Release notes"), h("p", { class: "notes" }, app.release.notes || "No release notes provided."))],
        app && ["Runtime", packages.runtime(app), h("span", { class: "quiet" }, `${app.schema ? `Database schema ${app.schema}` : "No database migrations"}. Queued or running jobs and tasks: ${app.jobs}`)],
        app && ["Permissions", app.capabilities.join(", ") || "No additional permissions"],
        app && ["Approved plugins", dependencies.length ? dependencies.map(({ id, kind, label, problem, callers, indirect, href }) =>
          h("div", {}, h("a", { href }, id), indirect ? " (indirect) " : " ", state(kind, label),
            problem && h("span", { class: "quiet" }, sentence(problem)),
            callers.map(([caller, reason]) => h("span", { class: "quiet" }, `${caller} cannot use ${id}. ${sentence(reason)}`)))) : "None",
          view.state === "active" && dependencies.some((item) => item.problem || item.callers.length || item.kind === "error" || item.kind === "warning" || item.label === "Off")
            && h("span", { class: "quiet" }, "Some features may be unavailable. Open the affected plugin to restore them."),
          stale ? h("span", { class: "quiet" }, stale) : null],
      ], true),
      !isMissing && (!isStatic || view.state === "static") && h("div", { class: "inner" },
        isStatic && view.has_manifest && notice("warning", "The application is inactive. Visitors can download app.toml and other files in the site folder, including handlers and templates. Keep secrets out of this folder."),
        view.state === "static" && !view.has_manifest && h("p", { class: "quiet" }, "Keep private files out of the site folder. Adding app.toml alone won’t start an application or protect its files."),
        buttons(
          app?.update_source && button("Check for updates", checkUpdates, null, app.id),
          app?.release?.newer && button(`Download ${app.release.version} for review`, () => packages.downloadUpdate(app.release.sha256), "primary", app.id),
          (!isStatic || view.has_manifest) && button(view.state === "active" ? "Review permissions" : "Review application", () => preview(isStatic), view.state === "active" ? null : "primary"),
          !isStatic && button("Reload", reload),
          // An installed package leaves only by its removal, below.
          !isStatic && !app?.package && button("Return to static hosting", () => activity.only(returnToStatic), "danger"))),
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
    form = null;
    if (!app) return null;
    const target = h("div", {});
    return h("details", {
      class: "panel",
      ontoggle: (event) => {
        if (event.target !== event.currentTarget || !event.target.open) return;
        form ??= new SettingsForm(target, { load: "app-settings", change: "change-app-settings", secret: "set-app-secret" });
        form.open();
      },
    }, h("summary", {}, "Application settings and limits"), h("div", { class: "inner" }, target));
  });
}

// Tor

const SKIPPED = "rusthost-tor-skipped";
const remembered = () => {
  try { return localStorage.getItem(SKIPPED) === "yes"; } catch { return false; }
};
let isSkipped = remembered();

function skip(reading) {
  isSkipped = true;
  torActivity.clear();
  try { localStorage.setItem(SKIPPED, "yes"); } catch { /* It is only forgotten. */ }
  // This is a local preference. No server state or plugin catalogue changed.
  drawTor(reading);
  byId("tor-body").querySelector("button")?.focus();
}

function drawTor(reading) {
  draw(byId("tor-body"), [reading?.value, age(reading), isSkipped], () => {
    const view = reading?.value;
    if (!view) return h("p", { class: "quiet" }, reading?.problem ?? "Waiting for status…");
    if (view.state === "not-installed") return offer(reading);
    const [kind, label] = TOR_STATES[view.state] ?? ["", view.state];
    const restart = () => torActivity.only(async () => {
      await interrupt(torActivity, view.plugin, "Tor hosting", "restart");
      changed();
    });
    const box = h("input", { type: "checkbox", role: "switch", checked: view.enabled, onchange: async () => {
      const isOn = box.checked;
      const isDone = await torActivity.only(async () => (isOn
        ? (await torActivity.run("Enabling Tor hosting", "enable", view.plugin)) !== undefined
        : interrupt(torActivity, view.plugin, "Tor hosting", "disable", "The onion address is kept. Your other listeners stay online.")));
      if (!isDone) box.checked = !isOn;
      changed();
    } });
    return [
      facts([
        ["State", state(kind, label), age(reading) && h("span", { class: "quiet" }, age(reading))],
        view.message && ["Message", view.state === "stopping" ? sentence(view.message) : quoted(view.message),
          !["failed", "stopping", "disabled"].includes(view.state) && h("span", { class: "quiet" }, UNCHECKED)],
        typeof view.percent === "number" && ["Connection", `${view.percent}%`, h("progress", { max: 100, value: view.percent, "aria-label": "Connecting to Tor" })],
        ["Onion address", view.onion_address ? h("code", {}, `http://${view.onion_address}`) : "Not available yet",
          h("span", { class: "quiet" }, "The plugin reports this address. RustHost doesn’t check whether visitors can reach it.")],
        ["Plugin", `${view.plugin} ${view.version ?? ""}`, h("span", { class: "quiet" }, view.trust)],
      ], true),
      h("div", { class: "inner" },
        h("label", { class: "switch" }, box, "Tor hosting"),
        h("p", { class: "quiet" }, "Disabling Tor hosting keeps the plugin’s identity so you can use the same onion address again."),
        h("div", { class: "buttons" },
          view.enabled && button("Restart", restart, null, "Tor hosting"),
          button("Review update", () => install(torActivity, "prepare-tor"), null, "Tor hosting"))),
    ];
  });
}

function offer(reading) {
  const start = button(isSkipped ? "Install Arti plugin" : "Download and review", () => install(torActivity, "prepare-tor"), isSkipped ? null : "primary");
  if (isSkipped) {
    return h("div", { class: "inner" }, h("p", {}, "Arti isn’t installed. You can keep hosting your site without Tor."), buttons(start));
  }
  return h("div", { class: "inner" },
    h("p", {}, h("strong", {}, "Install Arti plugin to enable Tor hosting (recommended)")),
    h("p", { class: "quiet" }, "Arti can give your site a .onion address without a public server or domain. It updates separately. Choose “Download and review” to check the official source for the latest compatible stable version. You approve installation. Skip makes no network request. For an offline file or another source, use Plugins."),
    h("div", { class: "buttons" }, start, button("Skip", () => skip(reading))));
}

export function update(status) {
  drawApplication(status.app, status.plugins);
  packages.update(status);
  if (status.app?.value) drawSettings(status.app.value);
  drawTor(status.tor);
}
