// A form for the settings that a plugin or an application declares. The server
// checks every value again.

import { Activity, button, byId, changed, confirm, draw, h, notice, replace, run, sentence } from "./core.js";

let lastId = 0;

// `scope` says which actions to use: `{ load, change, secret, id }`.
export class SettingsForm {
  constructor(target, scope) {
    this.scope = scope;
    this.fields = [];
    this.line = h("div", { class: "activity" });
    this.body = h("div", {});
    this.after = h("div", { class: "activity" });
    this.activity = new Activity(this.line);
    target.replaceChildren(this.body, this.line, this.after);
  }

  data(more) {
    return this.scope.id ? { id: this.scope.id, ...more } : more;
  }

  // Whoever opens the form tries again after a failure.
  open() {
    if (!this.isLoaded) this.load();
  }

  // What was typed and not saved stays, except in the `settled` fields.
  load(settled = []) {
    this.loading ??= this.fetch(settled).finally(() => { this.loading = null; });
    return this.loading;
  }

  async fetch(settled) {
    const settings = this.isLoaded ? await this.again() : await this.activity.run("Loading settings", this.scope.load, this.scope.id);
    if (settings !== undefined) {
      const typed = this.changes().filter((field) => !settled.includes(field.key));
      this.show(settings, settled);
      for (const { key, value } of typed) this.fields.find((field) => field.key === key)?.write(value);
      this.isLoaded = true;
    } else if (!this.isLoaded) {
      this.body.replaceChildren();
    }
  }

  // Nobody waits for this, so nothing scrolls to it.
  async again() {
    try {
      const settings = await run(this.scope.load, this.scope.id);
      this.activity.clear();
      return settings;
    } catch (error) {
      if (error.code !== "signed-out") this.activity.show("error", error.message);
      return undefined;
    }
  }

  // Fields whose value is not the saved one.
  changes() {
    return this.fields.map((field) => ({ ...field, value: field.read() })).filter((field) => field.value !== field.old);
  }

  show(settings, [settled, ...others] = []) {
    this.fields = [];
    const own = settings.filter((setting) => !setting.key.startsWith("limits."));
    const limits = settings.filter((setting) => setting.key.startsWith("limits."));
    const isOpen = this.limits?.open;
    this.limits = limits.length > 0 && h("details", { class: "plain", open: isOpen || !own.length || limits.some((limit) => limit.problem) },
      h("summary", {}, "Limits"),
      h("div", { class: "fields" }, limits.map((setting) => this.field(setting))));
    const values = settings.filter((setting) => !setting.secret);
    replace(this.body, h("form", { onsubmit: (event) => { event.preventDefault(); this.save(); } },
      own.length ? h("div", { class: "fields" }, own.map((setting) => this.field(setting))) : h("p", { class: "quiet" }, "It has no settings of its own."),
      this.limits || null,
      values.length > 0 && h("div", { class: "buttons" },
        h("button", { type: "submit", class: "primary" }, "Save settings"),
        values.some((setting) => setting.changed) && button("Reset all to defaults", () => this.resetAll()))));
    // The button beside the field went with the change it made.
    if (document.activeElement !== this.body || !settled || others.length) return;
    [...this.body.querySelectorAll("[data-key]")].find((node) => node.dataset.key === settled)?.focus({ preventScroll: true });
  }

  field(setting) {
    const id = `setting-${(lastId += 1)}`;
    const help = `${id}-help`;
    const hints = [
      setting.description && sentence(setting.description),
      setting.input === "number" && setting.accepts && `Accepts ${setting.accepts.replace(/^integer\b/, "whole numbers").replace(/^number\b/, "numbers")}.`,
      !setting.secret && setting.default !== null && `Default: ${fallback(setting)}.`,
      setting.needs_restart && "Takes effect after a restart.",
    ].filter(Boolean).join(" ");
    const problem = setting.problem && h("div", { id: `${id}-problem` }, notice("error", setting.problem));
    const describe = { "data-key": setting.key, "aria-describedby": problem ? `${help} ${id}-problem` : help, "aria-invalid": problem ? "true" : null };
    if (setting.secret) return this.secretField(setting, id, hints, describe, problem);
    describe["aria-describedby"] += ` ${id}-refused`;
    let input;
    let read = () => input.value;
    let write = (value) => { input.value = value; };
    if (setting.input === "switch") {
      input = h("input", { type: "checkbox", id, role: "switch", checked: setting.value === "true", ...describe });
      read = () => String(input.checked);
      write = (value) => { input.checked = value === "true"; };
    } else if (setting.input.choice) {
      const choices = setting.input.choice.includes(setting.value) ? setting.input.choice : [setting.value, ...setting.input.choice];
      input = h("select", { id, ...describe }, choices.map((choice) => h("option", { value: choice }, choice || "Choose")));
      input.value = setting.value;
    } else {
      input = h("input", { id, type: "text", inputmode: setting.input === "number" ? "decimal" : null, value: setting.value, spellcheck: "false", autocomplete: "off", ...describe });
    }
    const refused = h("div", { id: `${id}-refused`, role: "alert" });
    this.fields.push({ key: setting.key, title: label(setting), input, refused, old: setting.input === "switch" ? String(setting.value === "true") : setting.value, read, write });
    const labelled = setting.input === "switch"
      ? h("label", { class: "switch", for: id }, input, label(setting))
      : [h("label", { for: id }, label(setting)), h("div", { class: "with-unit" }, input, setting.unit && h("span", { class: "quiet" }, setting.unit))];
    return h("div", { class: "field" }, labelled,
      h("p", { class: "quiet", id: help }, hints, setting.changed && [" ", button("Reset", () => this.change([{ reset: { key: setting.key } }]), "link", label(setting))]),
      problem, refused);
  }

  secretField(setting, id, hints, describe, problem) {
    const input = h("input", { id, type: "password", autocomplete: "new-password", placeholder: setting.changed ? "Set. Type a new value to replace it" : "Not set", ...describe });
    const save = (value) => this.activity.only(async () => {
      const saved = await this.activity.run("Saving", this.scope.secret, this.data({ name: setting.key, value }));
      if (saved !== undefined) await this.saved(saved, [setting.key]);
    });
    const submit = button(setting.changed ? "Replace" : "Set", () => (input.value ? save(input.value) : input.focus()), null, label(setting));
    submit.dataset.key = `set ${setting.key}`;
    return h("div", { class: "field" },
      h("label", { for: id }, label(setting), " ", h("span", { class: "badge" }, setting.changed ? "Secret, set" : "Secret, not set")),
      h("div", { class: "with-unit" }, input,
        submit,
        setting.changed && button("Clear", async () => {
          if (await confirm(`Clear ${label(setting)}?`, "The secret is deleted. Whatever needs it stops working until you set it again.", "Clear", "danger")) save(null);
        }, null, label(setting))),
      h("p", { class: "quiet", id: `${id}-help` }, hints, " It is stored on this server and never shown again."),
      problem);
  }

  save() {
    const changes = this.changes().map((field) => ({ set: { key: field.key, value: field.value } }));
    if (!changes.length && !this.activity.isBusy) {
      this.activity.show("good", "Nothing was changed.");
      return;
    }
    this.change(changes);
  }

  async resetAll() {
    if (await confirm("Reset all settings?", "Every setting and limit returns to its default. Secrets stay.", "Reset all")) this.change(["reset-all"]);
  }

  change(changes) {
    return this.activity.only(async () => {
      const settled = changes.includes("reset-all") ? this.fields.map((field) => field.key) : changes.map((change) => (change.set ?? change.reset).key);
      let saved;
      try {
        saved = await this.activity.run("Saving settings", this.scope.change, this.data({ changes, check_only: false }), ["settings-invalid"]);
      } catch (error) {
        this.refuse(error.message);
      }
      if (saved !== undefined) await this.saved(saved, settled);
    });
  }

  // The server begins with the name of the setting. Say it at its field.
  refuse(message) {
    const field = this.fields.find(({ key }) => message.startsWith(`${key} `));
    if (!field) {
      this.activity.show("error", message);
      return;
    }
    const { key, title, input, refused } = field;
    refused.replaceChildren(notice("error", `${title}${message.slice(key.length).replace(/^ '/, ": '")}`));
    input.setAttribute("aria-invalid", "true");
    input.addEventListener("input", () => {
      refused.replaceChildren();
      input.removeAttribute("aria-invalid");
    }, { once: true });
    const group = input.closest("details.plain");
    if (group && this.body.contains(group)) group.open = true;
    input.focus();
  }

  async saved(saved, settled) {
    // An answer from before this change is of no use.
    await this.loading;
    await this.load(settled);
    this.after.replaceChildren();
    if (saved?.restart_needed && this.scope.restart) {
      this.after.replaceChildren(notice("warning", "Saved. Some values take effect after a restart.", button("Restart now", async () => {
        this.after.replaceChildren();
        await this.scope.restart();
      })));
    } else {
      this.activity.show("good", "Saved.");
    }
    changed();
  }
}

export function drawConfiguration(rows, account) {
  const value = (key) => rows.find((row) => row.key === key)?.value;
  draw(byId("access"), [rows, account.url], () => {
    const isLocal = !account.url?.startsWith("https:");
    return h("dl", { class: "facts single" },
      fact("This page", account.url ?? "Not known", isLocal
        ? "Only this computer can connect. It is not part of your website, HTTPS or Tor."
        : "Computers in your private network can connect over HTTPS. It is not part of your website or Tor."),
      fact("From elsewhere", h("code", {}, `ssh -L ${value("admin.port")}:127.0.0.1:${value("admin.port")} you@server`),
        "Then open this address on your own computer. A VPN works as well. A private network protects the connection but does not replace the sign-in."),
      fact("To change it", ["Edit ", code("[admin]"), " in ", code("settings.toml"), ", then restart RustHost."],
        ["RustHost never opens a firewall or router port. If this page is off, ", code("rusthost-engine admin status"), " says why."]));
  });
  draw(byId("settings-body"), rows, () => {
    const origins = { default: "Default", "command-line": "Command line" };
    return [
      h("p", { class: "quiet" }, "The values this RustHost started with. Changes in ", code("settings.toml"), " count after a restart and are not shown here before."),
      h("div", {}, h("table", {},
        h("thead", {}, h("tr", {}, ["Setting", "Value", "Set by"].map((name) => h("th", { scope: "col" }, name)))),
        h("tbody", {}, rows.map((row) => h("tr", {},
          h("td", {}, h("code", {}, row.key)), h("td", {}, show(row)), h("td", {}, row.origin === "file" ? code("settings.toml") : origins[row.origin] ?? row.origin)))))),
    ];
  });
}

function fallback(setting) {
  if (setting.input === "switch") return setting.default === "true" ? "on" : "off";
  return [setting.default || "empty", setting.unit].filter(Boolean).join(" ");
}

const label = (setting) => sentence(setting.title).replace(/\.$/, "");

const code = (text) => h("code", {}, text);

const fact = (name, content, more) =>
  h("div", { class: "fact" }, h("dt", {}, name), h("dd", {}, content, h("span", { class: "quiet" }, more)));

function show({ value, unit }) {
  if (value === null || value === "") return "Not set";
  if (Array.isArray(value)) return value.length ? value.join(", ") : "None";
  if (typeof value === "boolean") return value ? "On" : "Off";
  return unit ? `${value} ${unit}` : String(value);
}
