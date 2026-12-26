// Installed plugins, what the sources offer, files and the sources themselves.

import { Activity, button, buttons, busy, byId, bytes, changed, confirm, count, date, draw, duration, facts, h, icon, notice, onChange, openDialog, quoted, replace, run, sentence, state, UNCHECKED, upload } from "./core.js";
import { install, proceed } from "./install.js";
import { age } from "./overview.js";
import { SettingsForm } from "./settings.js";

const activity = new Activity(byId("plugins-activity"));

const STATES = {
  disabled: ["", "Off"],
  idle: ["good", "Ready"],
  starting: ["warning", "Starting"],
  running: ["good", "Running"],
  stopping: ["warning", "Stopping"],
  "backing-off": ["warning", "Restarts after a failure"],
  unhealthy: ["error", "Failed"],
  unusable: ["error", "Cannot be used"],
  removed: ["", "Removed"],
};

// In these states a message comes from the plugin, in others from RustHost.
const OWN_WORDS = ["idle", "starting", "running", "stopping"];
const MAX_REPORTED = 12;

const latest = { app: null, available: null, sources: null, installed: null };

const list = (items) => h("ul", { class: "items" }, items);
const point = (text, sub) => h("li", {}, text, sub && h("span", { class: "sub" }, sub));
const dependentName = (other) => {
  const via = other.via ? ` via ${other.via}` : "";
  const calls = other.operations.length ? ` (${other.operations.join(", ")})` : "";
  return `${other.application ? "Application " : ""}${other.id}${via}${calls}`;
};
const offerOf = (id, source) => latest.available?.find((offer) => offer.id === id && (!source || offer.source === source));

// Installed

class Row {
  constructor(view) {
    this.id = view.id;
    this.title = h("span", { class: "name" });
    this.sub = h("span", { class: "sub" });
    this.head = h("button", { type: "button", class: "disclosure", "aria-expanded": "false", onclick: () => this.toggle() }, icon("arrow"), h("span", {}, this.title, this.sub));
    this.state = h("span", {});
    this.box = h("input", { type: "checkbox", role: "switch", onchange: () => this.switchTo(this.box.checked) });
    this.side = h("div", { class: "row-side" }, this.state, h("label", { class: "switch" }, this.box, h("span", { class: "visually-hidden" }, view.name)));
    this.line = h("div", { class: "activity" });
    this.activity = new Activity(this.line);
    this.body = h("div", { class: "body", hidden: true });
    this.message = h("div", {});
    this.node = h("div", { class: "row" },
      h("div", { class: "row-head" }, h("div", { class: "row-main" }, this.head), this.side), this.message, this.line, this.body);
    this.update(view);
  }

  // `isNews` says that something it works with has changed.
  update(view, isNews) {
    const key = JSON.stringify(view);
    if (key === this.key && !isNews) return;
    this.key = key;
    const isOther = this.view && this.view.version !== view.version;
    this.view = view;
    // Another version can have other settings.
    if (isOther && this.form?.isLoaded) this.form.load();
    const [kind, label] = STATES[view.state] ?? ["", view.state];
    this.title.textContent = view.name;
    this.sub.replaceChildren(`${view.version}, ${view.trust}`, ...(view.update ? [" ", h("span", { class: "badge accent" }, `${view.update} available`)] : []));
    this.state.replaceChildren(state(kind, label));
    this.box.checked = view.enabled;
    const isShown = view.message && !OWN_WORDS.includes(view.state);
    this.message.replaceChildren(...(isShown ? [notice(kind || "warning", sentence(view.message))] : []));
    if (!this.body.hidden) this.load();
  }

  toggle() {
    this.body.hidden = !this.body.hidden;
    this.head.setAttribute("aria-expanded", String(!this.body.hidden));
    if (this.body.hidden) return;
    this.load();
    if (this.usage?.open) this.showUsage();
  }

  // Somebody signed in again. What is shown can have changed since.
  renew() {
    this.key = null;
    if (this.form?.isLoaded) this.form.load();
    if (this.usage?.open && !this.body.hidden) this.showUsage();
  }

  act(title, type, data = this.id, expected = []) {
    return this.activity.run(title, type, data, expected);
  }

  async load() {
    if (!this.body.childNodes.length) this.body.replaceChildren(h("p", { class: "quiet" }, "Loading…"));
    try {
      this.show(await run("plugin", this.id));
    } catch (error) {
      if (!this.details) this.body.replaceChildren(notice("error", error.message));
    }
  }

  // Who stops working without this plugin.
  users(details) {
    return details.dependents.filter((other) => other.enabled).map((other) =>
      point(dependentName(other), other.application && other.required
        ? "Visitors will get an error page (503)."
        : `It ${other.required ? "cannot work" : "loses a feature"} without ${this.view.name}.`));
  }

  async switchTo(isOn) {
    const isDone = await this.activity.only(() => (isOn
      ? this.act("Switching on", "enable")
      : this.stop("disable", "Switch off", "Its settings, secrets and state are kept. Switch it on again at any time.")));
    // Enabling answers with `null`. The next status shows what really happened.
    if (isDone === undefined || isDone === false) this.box.checked = this.view.enabled;
    this.key = null;
    changed();
  }

  restart() {
    return this.activity.only(async () => {
      if ((await this.act("Restarting", "restart")) !== undefined) this.activity.show("good", "Restarted.");
      changed();
    });
  }

  async stop(type, word, note) {
    const details = await this.act("Looking for what uses it", "plugin");
    if (!details) return false;
    const users = this.users(details);
    if (type === "remove" || users.length) {
      const isSure = await confirm(`${word} ${this.view.name}?`, [
        users.length ? h("div", {}, h("p", {}, "These use it now:"), list(users)) : null,
        note,
      ].filter(Boolean), word, type === "remove" ? "danger" : "primary");
      if (!isSure) return false;
    }
    try {
      return (await this.act(word, type, { id: this.id, confirmed: users.length > 0 }, ["dependency"])) !== undefined;
    } catch (error) {
      // Something else began to use it meanwhile.
      if (!(await confirm(`${word} ${this.view.name}?`, [notice("warning", error.message), note], word, "danger"))) return false;
      return (await this.act(word, type, { id: this.id, confirmed: true })) !== undefined;
    }
  }

  remove() {
    return this.activity.only(async () => {
      if (await this.stop("remove", "Remove", "The program is deleted. Its settings, secrets and state stay, and are used again if you install it later. You can delete them separately.")) {
        // The line of this plugin goes with it. The common one can be in use.
        await activity.only(() => activity.show("good", `${this.view.name} was removed. Its settings and state were kept.`));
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
      this.body.replaceChildren(this.parts.top, settings, usage);
    }
    draw(this.parts.top, [details, offerOf(this.id)], () => this.top(details));
  }

  top(details) {
    const { plugin } = details;
    const offer = offerOf(this.id, plugin.source) ?? offerOf(this.id);
    const others = (offer?.versions ?? []).filter((version) => version !== plugin.version && version !== plugin.update);
    const pick = h("select", { "aria-label": `Other versions of ${plugin.name}` }, others.map((version) => h("option", { value: version }, version)));
    const get = (version) => install(this.activity, "prepare-plugins", { wanted: [{ id: this.id, version, source: offer?.source ?? null }] });
    return [
      h("p", {}, quoted(details.description)),
      plugin.update && [
        h("details", { class: "plain" }, h("summary", {}, `What's new in ${plugin.update}`), h("p", { class: "notes" }, offer?.notes || "The publisher wrote no release notes.")),
      ],
      buttons(
        plugin.update && button(`Download ${plugin.update} for review`, () => get(plugin.update), "primary", plugin.name),
        plugin.enabled && button("Restart", () => this.restart(), null, plugin.name),
        button("Remove", () => this.remove(), "danger", plugin.name)),
      facts([
        ["Runs", details.lifecycle === "persistent" ? "All the time" : "Only for a job", details.restarts > 0 && h("span", { class: "quiet" }, `${count(details.restarts, "restart", "restarts")} after failures lately. After 5 within 10 minutes it stays stopped until you restart it.`)],
        details.status && ["Reports", report(details.status), h("span", { class: "quiet" }, UNCHECKED, plugin.state === "running" ? "" : " This is its last report.")],
        ["Jobs since start", `${details.counts.succeeded} done, ${details.counts.failed} failed, ${details.counts.cancelled} cancelled`],
        ["Source", plugin.source, h("span", { class: "quiet" }, `${bytes(details.size)} on disk. License: ${details.license}`)],
        plugin.publisher && ["Signed with", h("code", {}, plugin.publisher)],
        details.homepage && ["Homepage", h("a", { href: safeLink(details.homepage), target: "_blank", rel: "noreferrer" }, details.homepage)],
      ], true),
      h("details", { class: "plain" }, h("summary", {}, "What it may do"),
        list([
          ...details.operations.map((operation) => point([operation.permission, operation.new && [" ", h("span", { class: "badge accent" }, "Not approved")]], quoted(operation.summary))),
          ...details.host.map((capability) => point(`Use the RustHost service ${capability}`)),
        ])),
      (details.dependencies.length > 0 || details.dependents.length > 0) && h("details", { class: "plain" }, h("summary", {}, "Plugins it works with"),
        list([
          ...details.dependencies.map((need) => point(`Needs ${need.id} ${need.requirement}, ${need.required ? "required" : "optional"}`, `${need.state}. ${need.publisher ? `Publisher for calls ${need.publisher}. ` : ""}${quoted(need.reason)}`)),
          ...details.dependents.map((other) => point(`Used by ${dependentName(other)}`, `${other.required ? "Required" : "Optional"}, ${other.enabled ? "on" : "off"}`)),
        ])),
      others.length > 0 && h("details", { class: "plain" }, h("summary", {}, "Install another version"),
        h("p", { class: "quiet" }, "An older version may lack fixes, and may not read the state that a newer one wrote."),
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
      h("label", { class: "switch" }, box, "Watch this plugin"),
      h("p", { class: "quiet" }, "Off unless you switch it on. The last five minutes stay in the memory of this server and are sent nowhere."),
      values,
      h("div", { class: "buttons" }, button("Write a report", () => this.report(), null, this.view.name)));
    if (!this.view.monitored) return;
    const show = async () => {
      try {
        const usage = await run("usage", this.id);
        const cpu = (value) => (value === null ? "not known" : `${value.toFixed(0)}%`);
        const memory = (value) => (value === null ? "not known" : bytes(value));
        draw(values, usage, () => facts([
          ["CPU", `${cpu(usage.current.cpu)} now, ${cpu(usage.peak.cpu)} at most`, h("span", { class: "quiet" }, "100% is one core. All processes of the plugin together")],
          ["Memory", `${memory(usage.current.memory)} now, ${memory(usage.peak.memory)} at most`],
          ["Measured for", usage.seconds ? duration(usage.seconds) : "No values yet"],
        ], true));
        return true;
      } catch (error) {
        values.replaceChildren(h("p", { class: "quiet" }, error.message));
        return error.code !== "signed-out";
      }
    };
    // The next question waits for the last answer. Another panel has taken the
    // place of this one if `values` is gone.
    const repeat = async () => {
      if (!values.isConnected || !this.usage.open || this.body.hidden) return;
      if (document.hidden || (await show())) setTimeout(repeat, 2000);
    };
    await repeat();
  }

  async report() {
    const text = await this.watching.only(() => this.watching.run("Writing the report", "report", this.id));
    if (typeof text !== "string") return;
    const field = h("textarea", { id: "report", rows: 16, value: text, spellcheck: "false" });
    const result = h("p", { class: "quiet", role: "status" });
    const issues = this.details?.issues && issueLink(this.details.issues);
    const link = issues && h("a", { target: "_blank", rel: "noreferrer", href: issues, onclick: () => { link.href = prefilled(issues, this.id, field.value); } }, "Open a prefilled issue at the publisher");
    await openDialog("Resource report", [
      h("p", {}, "It names no address, path, account or content. Read and change it as you like. RustHost sends it nowhere."),
      h("label", { for: "report" }, "Report"), field,
      h("div", { class: "buttons" },
        button("Copy", async () => {
          try {
            await navigator.clipboard.writeText(field.value);
            result.textContent = "Copied.";
          } catch {
            field.select();
            result.textContent = "Copy the selected text with your keyboard.";
          }
        }),
        button("Save as a file", () => {
          const url = URL.createObjectURL(new Blob([field.value], { type: "text/plain" }));
          h("a", { href: url, download: `${this.id}-report.txt` }).click();
          setTimeout(() => URL.revokeObjectURL(url), 10000);
        })),
      result,
      link && h("p", {}, link, h("span", { class: "sub" }, "It opens a page of another site with this text. You decide there whether to submit it.")),
    ].filter(Boolean), [{ text: "Close", value: null }]);
  }
}

// Only as text, and not all of it: the schema is the plugin's own.
function report({ state: label, message, data }) {
  const fields = Object.entries(data && typeof data === "object" ? data : {});
  return [
    h("p", {}, label, message && `: ${quoted(message)}`),
    ...fields.slice(0, MAX_REPORTED).map(([name, value]) => h("p", { class: "quiet" }, `${quoted(name)}: ${quoted(typeof value === "string" ? value : JSON.stringify(value))}`)),
    fields.length > MAX_REPORTED && h("p", { class: "quiet" }, "And more, with ", h("code", {}, "rusthost-engine plugin show"), "."),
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

const issueLink = (address) => safeLink(address)?.replace(/\/$/, "") ?? null;

function prefilled(address, id, body) {
  const url = new URL(address);
  if (!url.pathname.endsWith("/new")) url.pathname += "/new";
  url.searchParams.set("title", `Resource use of ${id}`);
  url.searchParams.set("body", body);
  return url.href;
}

const rows = new Map();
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
    draw(target, "none", () => h("p", { class: "quiet" }, "No plugins are installed. Your site works without them. They add things such as Tor hosting or image processing."));
  } else {
    const ids = plugins.map((plugin) => plugin.id);
    for (const id of rows.keys()) if (!ids.includes(id)) rows.delete(id);
    const isNews = isNew(plugins);
    for (const plugin of plugins) {
      if (rows.has(plugin.id)) rows.get(plugin.id).update(plugin, isNews);
      else rows.set(plugin.id, new Row(plugin));
    }
    draw(target, ids, () => ids.map((id) => rows.get(id).node));
  }
  const isThere = (file) => plugins.some((plugin) => plugin.id === file.id && plugin.version === file.version);
  draw(byId("extras"), [found, found.map(isThere), kept, age(reading, 60)], () => [
    age(reading, 60) && h("p", { class: "quiet" }, age(reading, 60)),
    found.length > 0 && [h("h3", {}, "Found in the plugins folder"), h("div", { class: "panel" }, found.map((file) => simpleRow(
      file.id ? `${file.id} ${file.version}` : file.name, file.problem ?? `${file.name}, ${isThere(file) ? "this version is installed" : "not installed"}`,
      file.id && !isThere(file) && button("Review offline", () => install(activity, "prepare-found", { name: file.name }), null, file.id))))],
    kept.length > 0 && [h("h3", {}, "Data of removed plugins"), h("div", { class: "panel" }, kept.map((id) => simpleRow(
      id, "Settings, secrets or state are kept for a later installation",
      button("Delete data", () => activity.only(async () => {
        if (!(await confirm(`Delete the data of ${id}?`, "Its settings, secrets and state are deleted. This cannot be undone.", "Delete data", "danger"))) return;
        if ((await activity.run("Deleting data", "delete-data", id)) !== undefined) activity.show("good", `The data of ${id} was deleted.`);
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
  const problems = sources.sources.filter((source) => source.checked && source.problem);
  byId("last-check").textContent = checks.length
    ? `Last check: ${date(Math.min(...checks))}. The list below is from then.`
    : "Never checked. Check for plugin updates to download the catalogues.";
  draw(byId("available"), [available, problems], () => {
    if (!available.length) {
      return h("p", { class: "quiet" }, "No list of plugins has been downloaded yet. Check for plugin updates to get one, or install a file below.");
    }
    const names = available.map((offer) => offer.id);
    return available.map((offer) => {
      const isTwice = names.filter((id) => id === offer.id).length > 1;
      const get = () => install(activity, "prepare-plugins", { wanted: [{ id: offer.id, version: offer.version, source: offer.source }] });
      const isCurrent = offer.installed === offer.version;
      return h("div", { class: "row" }, h("div", { class: "row-head flat" },
        h("div", { class: "row-main" },
          h("p", {}, offer.name, " ", isTwice && h("span", { class: "badge" }, `from ${offer.source}`)),
          h("p", { class: "sub" }, quoted(offer.summary)),
          h("p", { class: "sub" }, [offer.id, offer.version ?? "no version for this computer", offer.size !== null && bytes(offer.size), offer.target, `source: ${offer.source}`, offer.trust].filter(Boolean).join(", ")),
          h("details", { class: "plain quiet" }, h("summary", { "data-key": `${offer.id} ${offer.source}` }, "Details", h("span", { class: "visually-hidden" }, ` of ${offer.name}`)),
            offer.version && h("p", { class: "notes" }, h("strong", {}, `What's new in ${offer.version}`), "\n", offer.notes || "The publisher wrote no release notes."),
            h("p", {}, "Signed with ", h("code", {}, offer.publisher)))),
        h("div", { class: "row-side" },
          offer.installed && h("span", { class: "quiet" }, isCurrent ? "Installed" : `Installed: ${offer.installed}`),
          offer.version && !isCurrent && button("Download and review", get, null, `${offer.name} from ${offer.source}`),
          !offer.version && state("", "Not for this computer"))));
    });
  });
}

async function checkUpdates() {
  const checks = await activity.run("Checking for plugin updates", "check-updates");
  if (checks) {
    const failed = checks.filter((check) => check.error);
    if (failed.length) {
      activity.show("warning", list([
        failed.length === checks.length ? point("No source answered as expected. Earlier lists stay in use where their key is still trusted.") : null,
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
    activity.show("error", "Choose up to four .rhp files together. For larger sets, use plugin install on the command line.");
    return;
  }
  const ids = [];
  try {
    for (const file of files) {
      const title = files.length === 1 ? "Receiving the file" : `Receiving file ${ids.length + 1} of ${files.length}`;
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
      await refresh();
      sourcesActivity.show("good", done);
    }
  });
  draw(byId("sources-list"), sources, () => sources.sources.map((source, index) => sourceRow(source, sources.keys[index], act)));
}

function sourceRow(source, key, act) {
  const isOfficial = source.name === "official";
  const remove = async () => {
    if (await confirm(`Remove the source ${source.name}?`, "Plugins installed from it stay and keep working, but get no more updates from it.", "Remove source", "danger")) await act("Removing the source", "remove-source", source.name, "The source was removed.")();
  };
  const revoke = async () => {
    if (await confirm("Never trust this key again?", ["Nothing signed with it is accepted any more, from any source. Installed plugins keep running. This cannot be undone here.", h("code", {}, key)], "Revoke key", "danger")) await act("Revoking the key", "revoke-key", source.key, "The key was revoked.")();
  };
  const exchange = async () => {
    const input = h("input", { id: "new-key", value: source.replacement ?? "", autocomplete: "off", spellcheck: "false" });
    const answer = await openDialog(`Change the key of ${source.name}?`, [
      h("p", {}, "Do this only if the publisher announced the new key in a way you trust. Compare all characters."),
      h("p", {}, "Key in use:"), h("code", {}, key),
      h("div", { class: "field wide" }, h("label", { for: "new-key" }, "New public key"), input),
    ], [{ text: "Cancel", value: null }, { text: "Trust the new key", kind: "danger", value: () => input.value.trim(), ready: () => ![source.key, ""].includes(input.value.trim()) }]);
    if (answer) await act("Changing the key", "change-source-key", { name: source.name, old: source.key, key: answer }, "The new key is in use.")();
  };
  return h("div", { class: "row" },
    h("div", { class: "row-head flat" },
      h("div", { class: "row-main" },
        h("p", {}, source.name, " ", isOfficial && h("span", { class: "badge" }, "The RustHost project")),
        h("p", { class: "sub" }, source.url),
        h("p", { class: "sub" }, "Key: ", key ? h("code", {}, key) : "none in this version of RustHost"),
        h("p", { class: "sub" }, source.checked ? `Last checked ${date(source.checked)}, ${count(source.plugins, "plugin", "plugins")}` : "Never checked")),
      h("div", { class: "row-side" },
        (source.key && (!isOfficial || source.replacement)) && button("Change key", exchange, null, source.name),
        source.key && button("Revoke key", revoke, "danger", source.name),
        !isOfficial && button("Remove", remove, "danger", source.name))),
    source.problem && (source.checked || !source.key) && notice("warning", sentence(source.problem)),
    source.replacement && notice("warning", "This version of RustHost knows a newer key for this source. It counts only after you confirm the change."));
}

function addSource() {
  const input = (id, label, help, required = true, kind = "field") => {
    const field = h("input", { id, required, autocomplete: "off", spellcheck: "false", "aria-describedby": `${id}-help` });
    return [field, h("div", { class: kind }, h("label", { for: id }, label), field, h("p", { class: "quiet", id: `${id}-help` }, help))];
  };
  const [location, locationField] = input("source-location", "Address", "owner/repo on GitHub, or the https:// address of a catalogue.json.");
  const [key, keyField] = input("source-key", "Public key of the publisher", "Get it from the publisher directly and compare all characters.", true, "field key");
  const [name, nameField] = input("source-name", "Name", "Optional. The address is used if it is empty.", false);
  const add = async () => {
    const isSure = await confirm("Trust this source?", [
      "Plugins are programs that run on this server. RustHost will accept everything from this address that is signed with this key.",
      h("p", {}, "Address: ", h("code", {}, location.value.trim())),
      h("p", {}, "Key: ", h("code", {}, key.value.trim())),
    ], "Trust and add");
    if (!isSure) return;
    const added = await sourcesActivity.run("Adding the source", "add-source", { name: name.value.trim() || null, location: location.value.trim(), key: key.value.trim() });
    if (added === undefined) return;
    for (const field of [location, key, name]) field.value = "";
    form.open = false;
    form.querySelector("summary").focus({ preventScroll: true });
    await refresh();
    sourcesActivity.show("good", "The source was added. Check for plugin updates to see what it offers.");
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

let refreshes = 0;

async function refresh() {
  refreshes += 1;
  const mine = refreshes;
  try {
    const [available, sources] = await Promise.all([run("available"), run("sources")]);
    // A later one knows more.
    if (mine !== refreshes) return;
    Object.assign(latest, { available, sources });
    drawAvailable();
    drawSources();
    for (const row of rows.values()) if (row.details && !row.body.hidden) row.show(row.details);
  } catch (error) {
    if (error.code === "signed-out" || latest.available) return;
    for (const id of ["available", "sources-list"]) draw(byId(id), error.message, () => h("p", { class: "quiet" }, error.message));
  }
}

export function renew() {
  Object.assign(latest, { app: null, available: null, sources: null, installed: null });
  for (const row of rows.values()) row.renew();
  refresh();
}

export function update(status) {
  latest.app = status.app?.value;
  drawInstalled(status.plugins);
  // The command line can install and remove as well.
  const plugins = status.plugins?.value?.plugins;
  if (!plugins) return;
  const installed = plugins.map((plugin) => `${plugin.id} ${plugin.version}`).join();
  if (latest.installed !== null && latest.installed !== installed) refresh();
  latest.installed = installed;
}

export function start() {
  byId("check-updates").addEventListener("click", (event) => busy(event.currentTarget, () => activity.only(checkUpdates)));
  setUpFiles();
  byId("add-source").append(addSource());
  onChange(refresh);
}
