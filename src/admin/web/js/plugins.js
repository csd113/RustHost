// Installed plugins, what the sources offer, files and the sources themselves.

import { Activity, button, buttons, busy, byId, bytes, changed, confirm, count, date, draw, duration, facts, h, icon, notice, openDialog, quoted, replace, run, sentence, state, UNCHECKED, upload } from "./core.js";
import { install, operationInfo, proceed } from "./install.js";
import { age } from "./overview.js";
import { SettingsForm } from "./settings.js";

const activity = new Activity(byId("plugins-activity"));

const STATES = {
  disabled: ["", "Off"],
  idle: ["good", "Ready"],
  starting: ["warning", "Starting"],
  running: ["good", "Running"],
  stopping: ["warning", "Temporarily unavailable"],
  "backing-off": ["warning", "Waiting to restart"],
  unhealthy: ["error", "Failed"],
  unusable: ["error", "Unavailable"],
  removed: ["", "Removed"],
};

const REPORTS = {
  starting: ["warning", "Service starting"],
  degraded: ["warning", "Service degraded"],
  failed: ["error", "Service failed"],
};

export function pluginStatus(view) {
  return REPORTS[view.service] ?? STATES[view.state] ?? ["", view.state];
}

// In these states a message comes from the plugin, in others from RustHost.
const OWN_WORDS = ["idle", "starting", "running"];
const MAX_REPORTED = 12;

const latest = { app: null, available: null, sources: null, catalogue: null, error: null };

const list = (items) => h("ul", { class: "items" }, items);
const point = (text, sub) => h("li", {}, text, sub && h("span", { class: "sub" }, sub));
const dependentName = (other) => {
  const via = other.via ? ` via ${other.via}` : "";
  const calls = other.operations.length ? ` (${other.operations.join(", ")})` : "";
  return `${other.application ? "Application " : ""}${other.id}${via}${calls}`;
};
const offerOf = (id, source) => latest.available?.find((offer) => offer.id === id && (!source || offer.source === source));
const isStale = (name) => Boolean(latest.error) || latest.sources?.sources.some((source) => source.name === name && source.refresh_error);
const updateOf = ({ id, version }) => latest.available?.find((offer) => offer.isUpdate && offer.id === id && offer.installed === version);

// An open application review follows the same withdrawals as the plugin list.
const watchers = new Set();
export function watchOffers(refresh) {
  const check = () => refresh(offerOf, isStale);
  check();
  watchers.add(check);
  return () => watchers.delete(check);
}

// Installed

// A failed activation may have no readable package. Its users still know
// which operations they depend on, including through other plugins.
export async function interrupt(activity, id, name, type, note) {
  const word = { disable: "Disable", remove: "Remove", restart: "Restart" }[type];
  const dependents = await activity.run("Checking dependencies", "dependents", id);
  if (!dependents) return false;
  const users = dependents.filter((other) => other.enabled).map((other) =>
    point(dependentName(other), other.application && other.required
      ? "Visitors get a 503 error while this plugin is unavailable."
      : other.required ? `Requires ${name} to run.` : `Some features depend on ${name}.`));
  const title = `${word} ${name}?`;
  if (users.length || type === "remove" || note) {
    const content = [
      users.length && h("div", {}, h("p", {}, "Affected applications and plugins"), list(users)),
      note ?? (type === "restart" ? "Calls may be interrupted during the restart." : "Settings, secrets and state are kept."),
    ].filter(Boolean);
    if (!(await confirm(title, content, word, type === "remove" ? "danger" : "primary"))) return false;
  }
  if (type === "restart") {
    if ((await activity.run("Restarting", type, id)) === undefined) return false;
    activity.show("good", "Restarted and checked startup health.");
    return true;
  }
  try {
    return (await activity.run(word, type, { id, confirmed: users.length > 0 }, ["dependency"])) !== undefined;
  } catch (error) {
    // Something else began to use it meanwhile.
    if (!(await confirm(title, [notice("warning", error.message), note].filter(Boolean), word, "danger"))) return false;
    return (await activity.run(word, type, { id, confirmed: true })) !== undefined;
  }
}

class Row {
  constructor(view, sequence) {
    this.id = view.id;
    this.title = h("span", { class: "name" });
    this.sub = h("span", { class: "sub" });
    this.head = h("button", { type: "button", class: "disclosure", "aria-expanded": "false", onclick: () => this.toggle() }, icon("arrow"), h("span", {}, this.title, this.sub));
    this.state = h("span", {});
    this.box = h("input", { id: `plugin-switch-${this.id}`, type: "checkbox", role: "switch", onchange: () => this.switchTo(this.box.checked) });
    this.switchName = h("span", { class: "visually-hidden" });
    this.side = h("div", { class: "row-side" }, this.state, h("label", { class: "switch" }, this.box, this.switchName));
    this.line = h("div", { class: "activity" });
    this.activity = new Activity(this.line);
    this.problem = h("div", {});
    this.panels = h("div", {});
    this.body = h("div", { class: "body", hidden: true }, this.problem, this.panels);
    this.message = h("div", {});
    this.node = h("div", { class: "row" },
      h("div", { class: "row-head" }, h("div", { class: "row-main" }, this.head), this.side), this.message, this.line, this.body);
    this.update(view, sequence);
  }

  // `isNews` says that something it works with has changed.
  update(view, sequence, isNews) {
    // A repeated snapshot mustn't undo a newer detail read. Compare the next
    // fresh snapshot with what is actually displayed, including switch edits.
    const previous = this.sequence;
    this.sequence = sequence;
    const fresh = previous == null || (previous !== sequence && JSON.stringify(view) !== JSON.stringify(this.view));
    if (fresh) this.header(view);
    if ((fresh || isNews) && !this.body.hidden) this.load();
  }

  // A detail read can be newer than the shared list during a restart.
  header(view) {
    const isOther = this.view && this.view.version !== view.version;
    const monitoringChanged = this.view && this.view.monitored !== view.monitored;
    if (this.view?.restart_needed && !view.restart_needed) this.form?.after.replaceChildren();
    this.view = view;
    // Another version can have other settings.
    if (isOther && this.form?.isLoaded) this.form.load();
    const [kind, label] = pluginStatus(view);
    this.title.textContent = this.switchName.textContent = view.name;
    this.version();
    this.state.replaceChildren(state(kind, label));
    this.box.checked = view.enabled;
    if (monitoringChanged && this.usage?.open && !this.body.hidden && !this.panels.hidden) this.showUsage();
    this.failure = view.message && !OWN_WORDS.includes(view.state) ? sentence(view.message) : null;
    // The operation, shared status and detail request can all report the same failure.
    if (this.failure && this.activity.error === this.failure) this.activity.clear();
    draw(this.message, [this.failure, view.restart_needed, kind], () => [
      this.failure && notice(kind || "warning", this.failure),
      view.restart_needed && notice("warning", "Restart the plugin to apply all saved settings."),
    ]);
  }

  version() {
    const { version, trust } = this.view;
    const update = updateOf(this.view);
    this.sub.textContent = `${version}, ${trust}`;
    if (update) this.sub.append(" ", h("span", { class: "badge accent" },
      `${update.version} available${isStale(update.source) ? " · Stale catalogue" : ""}`));
  }

  toggle() {
    this.body.hidden = !this.body.hidden;
    this.head.setAttribute("aria-expanded", String(!this.body.hidden));
    if (this.body.hidden) {
      this.request = null;
      return;
    }
    this.load();
    if (this.details && this.usage?.open) this.showUsage();
  }

  // Somebody signed in again. What is shown can have changed since.
  renew() {
    this.sequence = null;
    if (this.form?.isLoaded) this.form.load();
    if (this.details && this.usage?.open && !this.body.hidden) this.showUsage();
  }

  act(title, type, data = this.id, expected = []) {
    return this.activity.run(title, type, data, expected);
  }

  async load() {
    if (!this.parts && !this.problem.childNodes.length) this.problem.replaceChildren(h("p", { class: "quiet" }, "Loading…"));
    const request = run("plugin", this.id);
    this.request = request;
    try {
      const details = await request;
      if (this.request !== request) return;
      const recovered = this.panels.hidden;
      // The folder reading excludes updates. Compare like with like.
      this.header({ ...details.plugin, update: null, update_source: null });
      this.panels.hidden = false;
      this.problem.replaceChildren();
      this.show(details);
      if (recovered && this.form?.isLoaded) this.form.load();
      if (recovered && this.usage?.open) this.showUsage();
    } catch (error) {
      if (this.request !== request || error.code === "signed-out") return;
      this.details = null;
      this.panels.hidden = true;
      const failedActivation = this.failure === sentence(error.message);
      const explanation = failedActivation
        ? h("p", { class: "quiet" }, this.view.enabled ? "Correct the problem, then restart the plugin." : "Correct the problem, then switch the plugin on to reload its files.")
        : notice("error", error.message);
      replace(this.problem, explanation, buttons(
        !failedActivation && button("Retry details", () => this.load(), null, this.view.name),
        this.controls()));
    }
  }

  controls() {
    return [
      this.view.enabled && button("Restart", () => this.restart(), null, this.view.name),
      button("Remove", () => this.remove(), "danger", this.view.name),
    ];
  }

  async switchTo(isOn) {
    const isDone = await this.activity.only(() => (isOn
      ? this.act("Enabling", "enable")
      : interrupt(this.activity, this.id, this.view.name, "disable")));
    // Enabling answers with `null`. The next status shows what really happened.
    if (isDone === undefined || isDone === false) this.box.checked = this.view.enabled;
    this.sequence = null;
    changed();
  }

  restart() {
    return this.activity.only(async () => {
      const done = await interrupt(this.activity, this.id, this.view.name, "restart");
      this.sequence = null;
      changed();
      return done;
    });
  }

  remove() {
    return this.activity.only(async () => {
      if (await interrupt(this.activity, this.id, this.view.name, "remove", "RustHost removes the program and keeps its settings, secrets and state. Reinstall to reuse them or delete the data separately.")) {
        // The line of this plugin goes with it. The common one can be in use.
        await activity.only(() => activity.show("good", `${this.view.name} was removed. Settings, secrets and state were kept.`));
      }
      changed();
    });
  }

  // Parts keep their elements, so that open forms survive a refresh.
  show(details) {
    this.details = details;
    if (!this.parts) {
      this.parts = { top: h("div", {}), settings: h("div", {}), usage: h("div", {}) };
      const line = h("div", { class: "activity" });
      this.watching = new Activity(line);
      const settings = h("details", {
        class: "plain",
        ontoggle: (event) => {
          if (event.target !== event.currentTarget || !event.target.open) return;
          this.form ??= new SettingsForm(this.parts.settings, {
            id: this.id, load: "settings", change: "change-settings", secret: "set-secret",
            restart: () => this.restart(),
          });
          this.form.open();
        },
      }, h("summary", {}, "Settings and limits"), this.parts.settings);
      const usage = h("details", {
        class: "plain",
        ontoggle: (event) => {
          if (event.target === event.currentTarget && event.target.open) this.showUsage();
        },
      }, h("summary", {}, "CPU and memory use"), this.parts.usage, line);
      this.usage = usage;
      this.panels.replaceChildren(this.parts.top, settings, usage);
    }
    const { plugin } = details;
    const update = updateOf(plugin);
    const offer = update ?? offerOf(this.id, plugin.source);
    draw(this.parts.top, [details, offer, isStale(offer?.source)], () => this.top(details, offer, update?.version));
  }

  top(details, offer, update) {
    const { plugin } = details;
    const others = (offer?.versions ?? []).filter((version) => version !== plugin.version && version !== update);
    const previous = this.parts.top.querySelector("select");
    const pick = h("select", { "data-source": offer?.source, "aria-label": `Other versions of ${plugin.name}` }, others.map((version) => h("option", { value: version }, version)));
    if (previous && previous.dataset.source === offer?.source && others.includes(previous.value)) pick.value = previous.value;
    const get = (version) => install(this.activity, "prepare-plugins", { wanted: [{ id: this.id, version, source: offer.source }] });
    return [
      h("p", {}, quoted(details.description)),
      offer?.version && [
        h("details", { class: "plain" }, h("summary", {}, `What's new in ${offer.version}`), h("p", { class: "notes" }, offer?.notes || "No release notes provided.")),
      ],
      buttons(
        update && button(`Download ${update} for review`, () => get(update), "primary", plugin.name),
        this.controls()),
      facts([
        ["Target", details.target],
        details.component_interface && ["Component interface", details.component_interface],
        ["Runs", details.lifecycle === "persistent" ? "Continuously" : "On demand"],
        plugin.last_restart && ["Last restart", date(plugin.last_restart)],
        details.last_failure && ["Last failure", details.last_failure,
          details.lifecycle === "persistent" && h("span", { class: "quiet" }, plugin.state === "unhealthy" ? "Automatic retries stopped. Restart manually after correcting the problem."
            : `Automatic restarts at last failure: ${details.restarts} of 5 in 10 minutes.`)],
        details.status && ["Status report", report(details.status), h("span", { class: "quiet" }, UNCHECKED, plugin.state === "running" ? "" : " Showing the last report.")],
        ["Calls since start", `${details.counts.succeeded} succeeded, ${details.counts.failed} failed, ${details.counts.cancelled} cancelled`],
        ["Latest compatible", offer?.version ?? (offer ? "No compatible version" : "No matching catalogue checked"), offer && h("span", { class: "quiet" }, `From ${offer.source}${isStale(offer.source) ? " · Stale catalogue" : ""}`)],
        ["Source", plugin.source, h("span", { class: "quiet" }, `${bytes(details.size)} on disk. License: ${details.license}`)],
        plugin.publisher && ["Signing key", h("code", {}, plugin.publisher)],
        details.homepage && ["Homepage", h("a", { href: safeLink(details.homepage), target: "_blank", rel: "noreferrer" }, details.homepage)],
      ], true),
      h("details", { class: "plain" }, h("summary", {}, "Permissions and operations"),
        list([
          ...details.operations.map((operation) => point([`${operation.permission} [${operation.id}]`, operation.new && [" ", h("span", { class: "badge accent" }, "Not approved")]], operationInfo(operation))),
          ...details.withheld.map((capability) => point(`Not approved · ${capability}`)),
          ...details.host.map((capability) => point(`Use RustHost service ${capability}`)),
        ])),
      (details.dependencies.length > 0 || details.dependents.length > 0) && h("details", { class: "plain" }, h("summary", {}, "Dependencies"),
        list([
          ...details.dependencies.map((need) => point(`${need.id} ${need.requirement} (${need.required ? "required" : "optional"})`, `${need.state}. ${need.publisher ? `Required publisher: ${need.publisher}. ` : ""}${quoted(need.reason)}`)),
          ...details.dependents.map((other) => point(`Used by ${dependentName(other)}`, `${other.required ? "Required" : "Optional"}, ${other.enabled ? "enabled" : "disabled"}`)),
        ])),
      others.length > 0 && h("details", { class: "plain" }, h("summary", {}, "Install another version"),
        h("p", { class: "quiet" }, "Older versions may lack fixes or be unable to read the plugin’s current state."),
        h("div", { class: "with-unit field" }, pick, button("Download and review", () => get(pick.value), null, `another version of ${plugin.name}`))),
    ].flat();
  }

  // The switch shows only what the server confirmed.
  async monitor(isOn) {
    await this.watching.only(async () => {
      if ((await this.watching.run("Saving", "monitor", { id: this.id, enabled: isOn })) !== undefined) {
        this.view.monitored = isOn;
        return;
      }
      // The answer can be lost after the change was made.
      const details = await run("plugin", this.id).catch(() => null);
      if (details) this.view.monitored = details.plugin.monitored;
    });
    this.showUsage();
    changed();
  }

  async showUsage() {
    const target = this.parts.usage;
    const box = h("input", { type: "checkbox", role: "switch", checked: this.view.monitored, onchange: () => this.monitor(box.checked) });
    box.dataset.key = "monitor";
    const values = h("div", {});
    replace(target,
      h("label", { class: "switch" }, box, "Monitor this plugin"),
      h("p", { class: "quiet" }, "Monitoring is off by default. RustHost keeps the last five minutes of readings in memory on this server."),
      values,
      h("div", { class: "buttons" }, button("Create report", () => this.report(), null, this.view.name)));
    if (!this.view.monitored) return;
    const show = async () => {
      try {
        const usage = await run("usage", this.id);
        const cpu = (value) => (value === null ? "unavailable" : `${value.toFixed(0)}%`);
        const memory = (value) => (value === null ? "unavailable" : bytes(value));
        draw(values, usage, () => facts([
          ["CPU", `${cpu(usage.current.cpu)} now, ${cpu(usage.peak.cpu)} peak`, h("span", { class: "quiet" }, "Includes all plugin processes. 100% equals one CPU core.")],
          ["Memory", `${memory(usage.current.memory)} now, ${memory(usage.peak.memory)} peak`],
          ["Sample window", usage.seconds ? duration(usage.seconds) : usage.current.memory !== null ? "First reading" : "No recent readings"],
          usage.worker_threads !== null && ["Worker threads", usage.worker_threads],
          usage.max_concurrent_jobs !== null && ["Concurrent jobs", `Up to ${usage.max_concurrent_jobs}`],
        ], true));
        return true;
      } catch (error) {
        draw(values, error.message, () => h("p", { class: "quiet" }, error.message));
        return error.code !== "signed-out";
      }
    };
    // The next question waits for the last answer. Another panel has taken the
    // place of this one if `values` is gone.
    const repeat = async () => {
      if (!values.isConnected || !this.usage.open || this.body.hidden || this.panels.hidden) return;
      if (document.hidden || (await show())) setTimeout(repeat, 2000);
    };
    await repeat();
  }

  async report() {
    const text = await this.watching.only(() => this.watching.run("Creating report", "report", this.id));
    if (typeof text !== "string") return;
    const field = h("textarea", { id: "report", rows: 16, value: text, spellcheck: "false" });
    const result = h("p", { class: "quiet", role: "status" });
    const issues = this.details?.issues && issueLink(this.details.issues);
    const link = issues && h("a", { target: "_blank", rel: "noreferrer", href: issues, onclick: () => { link.href = prefilled(issues, this.id, field.value); } }, "Open issue on publisher’s site");
    await openDialog("Resource report", [
      h("p", {}, "This report omits addresses, paths, accounts and content. Review or edit it before sharing."),
      h("label", { for: "report" }, "Report"), field,
      h("div", { class: "buttons" },
        button("Copy", async () => {
          try {
            await navigator.clipboard.writeText(field.value);
            result.textContent = "Copied.";
          } catch {
            field.select();
            result.textContent = "Use your keyboard to copy the selected text.";
          }
        }),
        button("Save to file", () => {
          const url = URL.createObjectURL(new Blob([field.value], { type: "text/plain" }));
          h("a", { href: url, download: `${this.id}-report.txt` }).click();
          setTimeout(() => URL.revokeObjectURL(url), 10000);
        })),
      result,
      link && h("p", {}, link, h("span", { class: "sub" }, "Opening this link sends the report text to the publisher’s site. You decide there whether to submit the issue.")),
    ].filter(Boolean), [{ text: "Close", value: null }]);
  }
}

// Only as text, and not all of it: the schema is the plugin's own.
function report({ state: label, message, data }) {
  const fields = Object.entries(data && typeof data === "object" ? data : {});
  return [
    h("p", {}, label, message && `: ${quoted(message)}`),
    ...fields.slice(0, MAX_REPORTED).map(([name, value]) => h("p", { class: "quiet" }, `${quoted(name)}: ${quoted(typeof value === "string" ? value : JSON.stringify(value))}`)),
    fields.length > MAX_REPORTED && h("p", { class: "quiet" }, "See more with ", h("code", {}, "rusthost-engine plugin show"), "."),
  ].filter(Boolean);
}

function safeLink(address) {
  try {
    const url = new URL(address);
    return url.protocol === "https:" || url.protocol === "http:" ? url.href : null;
  } catch {
    return null;
  }
}

function issueLink(address) {
  const link = safeLink(address);
  if (!link) return null;
  const url = new URL(link);
  if (url.origin !== "https://github.com" || url.username || url.password) return null;
  url.pathname = url.pathname.replace(/\/$/, "");
  return /^\/[\w.-]+\/[\w.-]+\/issues(?:\/new)?$/.test(url.pathname) ? url.href : null;
}

function prefilled(address, id, body) {
  const url = new URL(address);
  if (!url.pathname.endsWith("/new")) url.pathname += "/new";
  url.searchParams.set("title", `Resource use of ${id}`);
  url.searchParams.set("body", body);
  return url.href;
}

const rows = new Map();

export function showPlugin(id) {
  const row = rows.get(id);
  if (!row) return;
  if (row.body.hidden) row.toggle();
  row.head.focus();
  row.node.scrollIntoView({ block: "center" });
}
let around = null;

// Whether plugins or the application changed in a way that other plugins show.
function isNew(plugins) {
  const now = JSON.stringify([plugins.map(({ id, version, enabled }) => [id, version, enabled]), latest.app?.app?.plugins]);
  const before = around;
  around = now;
  return before !== null && before !== now;
}

function drawInstalled(reading) {
  const target = byId("installed");
  if (!reading?.value) {
    draw(target, reading?.problem ?? null, () => h("p", { class: "quiet" }, reading?.problem ?? "Loading…"));
    return;
  }
  const { plugins, found, kept } = reading.value;
  if (!plugins.length) {
    rows.clear();
    draw(target, "none", () => h("p", { class: "quiet" }, "No plugins installed. Static hosting works without plugins. Some applications require them."));
  } else {
    const ids = plugins.map((plugin) => plugin.id);
    for (const id of rows.keys()) if (!ids.includes(id)) rows.delete(id);
    const isNews = isNew(plugins);
    for (const plugin of plugins) {
      if (rows.has(plugin.id)) rows.get(plugin.id).update(plugin, reading.sequence, isNews);
      else rows.set(plugin.id, new Row(plugin, reading.sequence));
    }
    draw(target, ids, () => ids.map((id) => rows.get(id).node));
  }
  const isThere = (file) => plugins.some((plugin) => plugin.id === file.id && plugin.version === file.version);
  draw(byId("extras"), [found, found.map(isThere), kept, age(reading, 60)], () => [
    age(reading, 60) && h("p", { class: "quiet" }, age(reading, 60)),
    found.length > 0 && [h("h3", {}, "Found in the plugins folder"), h("div", { class: "panel" }, found.map((file) => simpleRow(
      file.id ? `${file.id} ${file.version}` : file.name, file.problem ?? `${file.name}, ${isThere(file) ? "this version is installed" : "not installed"}`,
      file.id && !isThere(file) && button("Review offline", () => install(activity, "prepare-found", { name: file.name }), null, file.id))))],
    kept.length > 0 && [h("h3", {}, "Saved plugin data"), h("div", { class: "panel" }, kept.map((id) => simpleRow(
      id, "Saved settings, secrets and state can be reused on reinstall.",
      button("Delete data", () => activity.only(async () => {
        if (!(await confirm(`Delete all data for ${id}?`, "This permanently deletes the plugin’s settings, secrets and state, including any saved identities. You can’t undo this.", "Delete data", "danger"))) return;
        if ((await activity.run("Deleting data", "delete-data", id)) !== undefined) activity.show("good", `Permanently deleted the data for ${id}.`);
        changed();
      }), "danger", id))))],
  ].flat());
}

const simpleRow = (title, sub, ...actions) =>
  h("div", { class: "row" }, h("div", { class: "row-head flat" },
    h("div", { class: "row-main" }, h("p", {}, title), h("p", { class: "sub" }, sub)),
    h("div", { class: "row-side" }, actions)));

// Available

function drawAvailable() {
  const { available, sources } = latest;
  if (!available || !sources) return;
  const checks = sources.sources.map((source) => source.checked).filter(Boolean);
  const problems = sources.sources.filter((source) => source.refresh_error || (source.checked && source.problem));
  byId("last-check").textContent = checks.length
    ? `Oldest catalogue check: ${date(Math.min(...checks))}.`
    : "No catalogues checked yet.";
  draw(byId("available"), [available, problems], () => {
    const warnings = problems.map((source) => {
      const cached = source.checked && !source.problem ? " Showing a stale catalogue." : "";
      return notice("warning", `${source.name}: ${sentence((source.checked && source.problem) || source.refresh_error)}${cached}`);
    });
    if (!available.length) {
      return [...warnings, h("p", { class: "quiet" }, "No plugins listed. Check for updates to refresh the catalogues or install a file below.")];
    }
    const names = available.map((offer) => offer.id);
    return [warnings, available.map((offer) => {
      const isTwice = names.filter((id) => id === offer.id).length > 1;
      const get = () => install(activity, "prepare-plugins", { wanted: [{ id: offer.id, version: offer.version, source: offer.source }] });
      const isCurrent = offer.installed === offer.version;
      return h("div", { class: "row" }, h("div", { class: "row-head flat" },
        h("div", { class: "row-main" },
          h("p", {}, offer.name, " ", isTwice && h("span", { class: "badge" }, `from ${offer.source}`),
            isStale(offer.source) && h("span", { class: "badge" }, "Stale catalogue")),
          h("p", { class: "sub" }, quoted(offer.summary)),
          h("p", { class: "sub" }, [offer.id, offer.version ?? "no compatible version", offer.size !== null && bytes(offer.size), offer.target, `source: ${offer.source}`, `catalogue: ${offer.trust}`].filter(Boolean).join(", ")),
          h("details", { class: "plain quiet" }, h("summary", { "data-key": `${offer.id} ${offer.source}` }, "Details", h("span", { class: "visually-hidden" }, ` of ${offer.name}`)),
            offer.version && h("p", { class: "notes" }, h("strong", {}, `What's new in ${offer.version}`), "\n", offer.notes || "No release notes provided."),
            offer.publisher && h("p", {}, "Publisher key ", h("code", {}, offer.publisher)))),
        h("div", { class: "row-side" },
          offer.installed && h("span", { class: "quiet" }, isCurrent ? "Installed" : `Installed: ${offer.installed}`),
          offer.version && !isCurrent && button("Download and review", get, null, `${offer.name} from ${offer.source}`),
          !offer.version && state("", "Incompatible"))));
    })];
  });
}

async function checkUpdates() {
  const checks = await activity.run("Checking for plugin updates", "check-updates");
  if (checks) {
    const failed = checks.filter((check) => check.error);
    if (failed.length) {
      activity.show("warning", list([
        failed.length === checks.length ? point("Couldn’t refresh any sources. RustHost keeps using cached catalogues while their keys remain trusted.") : null,
        failed.length < checks.length ? point(`${count(checks.length - failed.length, "source was", "sources were")} checked. Nothing was installed.`) : null,
        ...failed.map((check) => point(`${check.source}: ${sentence(check.error.message)}`)),
      ].filter(Boolean)));
    } else {
      activity.show("good", `${count(checks.length, "source was", "sources were")} checked. Nothing was installed.`);
    }
  }
  changed();
}

// Files

async function installFiles(files) {
  if (files.length > 4 || files.some((file) => !file.name.toLowerCase().endsWith(".rhp"))) {
    activity.show("error", "Choose up to four .rhp files at a time. For more, run rusthost-engine plugin install on the command line.");
    return;
  }
  const ids = [];
  try {
    for (const file of files) {
      const title = files.length === 1 ? "Uploading plugin" : `Uploading file ${ids.length + 1} of ${files.length}`;
      activity.progress(title, { fraction: 0 });
      ids.push(await upload(file, (fraction) => activity.progress(title, { fraction })));
    }
    const [first, ...additional_uploads] = ids;
    await proceed(activity, "prepare-upload", { upload: first, additional_uploads });
  } catch (error) {
    activity.clear();
    if (error.code !== "signed-out") activity.show("error", error.message);
  }
}

const takeFiles = (files) => files.length && activity.only(() => installFiles(files));

function setUpFiles() {
  const drop = byId("plugin-drop");
  const input = byId("plugin-file");
  byId("plugin-choose").addEventListener("click", () => input.click());
  input.addEventListener("change", () => {
    takeFiles(Array.from(input.files));
    input.value = "";
  });
  const over = (isOver) => (event) => {
    event.preventDefault();
    drop.classList.toggle("over", isOver);
  };
  drop.addEventListener("dragover", over(true));
  drop.addEventListener("dragleave", over(false));
  drop.addEventListener("drop", (event) => {
    over(false)(event);
    takeFiles(Array.from(event.dataTransfer.files));
  });
  // A file dropped beside the field must not replace the page.
  for (const type of ["dragover", "drop"]) document.addEventListener(type, (event) => event.preventDefault());
}

// Sources

const sourcesActivity = new Activity(byId("sources-activity"));

function drawSources() {
  const { sources } = latest;
  if (!sources) return;
  const act = (title, type, data, done) => () => sourcesActivity.only(async () => {
    if ((await sourcesActivity.run(title, type, data)) !== undefined) {
      changed();
      sourcesActivity.show("good", done);
    }
  });
  draw(byId("sources-list"), sources, () => sources.sources.map((source, index) => sourceRow(source, sources.keys[index], act)));
}

function sourceRow(source, key, act) {
  const isOfficial = source.name === "official";
  const remove = async () => {
    if (await confirm(`Remove source ${source.name}?`, "Installed plugins stay on this server. RustHost will stop checking this source for updates.", "Remove source", "danger")) await act("Removing the source", "remove-source", source.name, "The source was removed.")();
  };
  const revoke = async () => {
    if (await confirm("Revoke this signing key?", ["RustHost will reject new installations and updates signed with this key from any source. Installed plugins keep running. You can’t undo this here.", h("code", {}, key)], "Revoke key", "danger")) await act("Revoking the key", "revoke-key", source.key, "The key was revoked.")();
  };
  const exchange = async () => {
    const input = h("input", { id: "new-key", autocomplete: "off", spellcheck: "false" });
    const answer = await openDialog(`Change the key for ${source.name}?`, [
      h("p", {}, "Verify the change directly with the publisher. Compare the entire new key before trusting it for this source and local packages."),
      h("p", {}, "Current public key"), h("code", {}, key),
      h("div", { class: "field wide" }, h("label", { for: "new-key" }, "New public key"), input),
    ], [{ text: "Cancel", value: null }, { text: "Trust the new key", kind: "danger", value: () => input.value.trim(), ready: () => ![source.key, ""].includes(input.value.trim()) }]);
    if (answer) await act("Changing the key", "change-source-key", { name: source.name, old: source.key, key: answer }, "New key trusted.")();
  };
  return h("div", { class: "row" },
    h("div", { class: "row-head flat" },
      h("div", { class: "row-main" },
        h("p", {}, source.name, " ", isOfficial && h("span", { class: "badge" }, "The RustHost project")),
        h("p", { class: "sub" }, source.url),
        h("p", { class: "sub" }, isOfficial ? "Immutable GitHub releases with SHA-256 checks" : ["Key: ", h("code", {}, key)]),
        h("p", { class: "sub" }, source.checked ? `Last checked ${date(source.checked)}, ${count(source.plugins, "plugin", "plugins")}` : "Never checked")),
      h("div", { class: "row-side" },
        source.key && button("Change key", exchange, null, source.name),
        source.key && button("Revoke key", revoke, "danger", source.name),
        !isOfficial && button("Remove", remove, "danger", source.name))),
    source.refresh_error && notice("warning", sentence(source.refresh_error)),
    source.problem && source.checked && notice("warning", sentence(source.problem)));
}

function addSource() {
  const input = (id, label, help, required = true, kind = "field") => {
    const field = h("input", { id, required, autocomplete: "off", spellcheck: "false", "aria-describedby": `${id}-help` });
    return [field, h("div", { class: kind }, h("label", { for: id }, label), field, h("p", { class: "quiet", id: `${id}-help` }, help))];
  };
  const [location, locationField] = input("source-location", "Source address", "Enter a GitHub repository (owner/repo) or an HTTPS address for catalogue.json.");
  const [key, keyField] = input("source-key", "Publisher’s public key", "Verify the full key directly with the publisher. The short key ID alone isn’t enough.", true, "field key");
  const [name, nameField] = input("source-name", "Source name", "Optional. Leave blank to use the address.", false);
  const add = async () => {
    const isSure = await confirm("Trust this source?", [
      "Plugins run with the same privileges as RustHost. Trusting this key lets RustHost verify this source’s catalogue and packages, including local files. Installation still requires approval.",
      h("p", {}, "Address: ", h("code", {}, location.value.trim())),
      h("p", {}, "Key: ", h("code", {}, key.value.trim())),
    ], "Trust and add");
    if (!isSure) return;
    const added = await sourcesActivity.run("Adding the source", "add-source", { name: name.value.trim() || null, location: location.value.trim(), key: key.value.trim() });
    if (added === undefined) return;
    for (const field of [location, key, name]) field.value = "";
    form.open = false;
    form.querySelector("summary").focus({ preventScroll: true });
    changed();
    sourcesActivity.show("good", "Source added. Check for plugin updates to load its catalogue.");
  };
  const submit = (event) => {
    event.preventDefault();
    sourcesActivity.only(add);
  };
  const form = h("details", { class: "plain" }, h("summary", {}, "Add a source"),
    h("form", { class: "fields", onsubmit: submit }, locationField, keyField, nameField,
      h("div", { class: "buttons" }, h("button", { type: "submit", class: "primary" }, "Add source"))));
  return form;
}

let pendingRefresh = null;

function drawOffers() {
  for (const check of watchers) check();
  drawAvailable();
  for (const row of rows.values()) {
    row.version();
    if (row.details) row.show(row.details);
  }
}

function unavailable(message) {
  Object.assign(latest, { available: [], sources: null, error: message });
  byId("last-check").textContent = "";
  for (const id of ["available", "sources-list"]) draw(byId(id), message, () => notice("warning", message));
  drawOffers();
}

async function refresh([, usable, plugins]) {
  const request = Promise.all([run("available"), run("sources")]);
  pendingRefresh = request;
  try {
    const [available, sources] = await request;
    // A later one knows more.
    if (pendingRefresh !== request) return;
    // Both reads can agree with each other yet disagree with the watcher.
    // In that case an unchanged key would otherwise keep the wrong result.
    const expected = new Set(usable);
    const counts = new Map(sources.sources.filter((source) => !source.problem).map((source) => [source.name, source.plugins]));
    const installed = new Map(plugins.map(([id, version, update, source]) => [id, { version, update, source }]));
    const consistent = available.every((offer) => {
      const plugin = installed.get(offer.id);
      if (!counts.has(offer.source) || (plugin?.version ?? null) !== offer.installed) return false;
      counts.set(offer.source, counts.get(offer.source) - 1);
      offer.isUpdate = plugin?.source === offer.source && plugin.update === offer.version;
      return true;
    });
    if (!consistent || expected.size !== counts.size || [...counts].some(([name, count]) => !expected.has(name) || count !== 0)) {
      unavailable("The catalogue changed while loading. RustHost will check again.");
      return;
    }
    Object.assign(latest, { available, sources, error: null });
  } catch (error) {
    if (pendingRefresh !== request || error.code === "signed-out") return;
    // Neither half of a failed pair establishes that an old download is
    // still available. The next status poll retries the read.
    unavailable(error.message);
    return;
  } finally {
    if (pendingRefresh === request) pendingRefresh = null;
  }
  drawOffers();
  drawSources();
}

export function renew() {
  pendingRefresh = null;
  Object.assign(latest, { app: null, available: null, sources: null, catalogue: null, error: null });
  byId("last-check").textContent = "";
  for (const id of ["available", "sources-list"]) draw(byId(id), null, () => h("p", { class: "quiet" }, "Loading…"));
  drawOffers();
  for (const row of rows.values()) row.renew();
}

export function update(status) {
  latest.app = status.app?.value;
  drawInstalled(status.plugins);
  // The catalogue can change even while a plugin folder scan is failing.
  // Wait for the first reading, then load once per change in any session.
  const reading = status.catalogue;
  if (reading?.problem) {
    pendingRefresh = null;
    latest.catalogue = null;
    unavailable(reading.problem);
    return;
  }
  if (!reading?.value) return;
  const key = JSON.stringify(reading.value);
  if (latest.catalogue !== key || (!pendingRefresh && latest.error)) {
    // Withdraw unavailable sources immediately, even if a read will be slow.
    const [, usable] = reading.value;
    if (latest.available?.some((offer) => !usable?.includes(offer.source))) {
      latest.available = latest.available.filter((offer) => usable?.includes(offer.source));
      drawOffers();
    }
    latest.catalogue = key;
    refresh(reading.value);
  }
}

export function start() {
  byId("check-updates").addEventListener("click", (event) => busy(event.currentTarget, () => activity.only(checkUpdates)));
  setUpFiles();
  byId("add-source").append(addSource());
}
