// All options live in a single dialog. Closing a review discards its handle.
// Only the server holds the corresponding plugin confirmation.
import { Activity, button, buttons, byId, bytes, changed, confirm, facts, h, notice, openDialog, quoted, replace, state } from "./core.js";
import { withPassword } from "./packages.js";
import { pluginStatus, showPlugin } from "./plugins.js";

const id = "rusthost-backup";
const body = byId("backup-body");
const scope = { static: "Static site", app: "Application and data", "app-data": "Application data only", "awaiting-approval": "Awaiting approval", unavailable: "Unavailable" };
const secrets = { "kept-current": "Keep current secrets", "from-archive": "Use secrets from archive", "not-available": "No secrets available" };
const identity = { tls: "TLS certificates and keys", "onion-identity": "Tor onion identity" };
const extras = { settings: "Server and installed plugin settings", ...identity };
const sensitive = { "app-secrets": "Application secrets", ...identity };
const list = (items) => items.join(", ") || "None";
const size = (n) => n < 1024 ? bytes(n) : `${bytes(n)} (${n.toLocaleString()} bytes)`;
const site = (item) => [scope[item.kind ?? item.site], item.app?.id ?? item.app, item.app?.version ?? item.version].filter(Boolean).join(" · ");
const note = (text) => h("p", { class: "quiet" }, text);
const line = (text) => h("p", {}, text);
const downtime = "RustHost stops all hosting, including Tor, for this operation. Administration stays open. Hosting restarts after safety checks.";
const settings = () => button("Plugin settings", () => showPlugin(id), "link");
let activity;
let last;
let version;
let restart;

export function renew() {
  last = null;
  restart = null;
  body.replaceChildren();
  activity = new Activity(byId("backup-activity"));
  activity.clear();
}

const action = (label, work, kind, subject) => button(label, () => activity.only(work), kind, subject);
const recover = () => action("Run recovery", async () => {
  if (await confirm("Check for an interrupted restore?", [downtime, "Backup will settle any unfinished exchange. Keep the journal and staged files in place."], "Run recovery")) {
    await finish("Checking recovery", "backup-recover");
  }
});

export function update(status) {
  version = status.version;
  const reading = status.plugins;
  const plugin = reading?.value?.plugins.find((entry) => entry.id === id);
  const jobs = status.operations.filter((job) => job.subject === id && job.lane === "job");
  const active = jobs.find((job) => !job.is_finished);
  const completed = jobs.findLast((job) => job.is_finished);
  const reloaded = completed && completed.id !== restart;
  if (completed) restart = completed.id;
  const failed = ["unusable", "unhealthy"].includes(plugin?.state);
  const key = JSON.stringify([status.ready, Boolean(reading?.value), plugin?.enabled, plugin?.version, failed, reading?.problem, active?.id]);
  if (last === key) return reloaded;
  last = key;
  if (!status.ready) {
    replace(body, notice("warning", active ? "Hosting is paused for maintenance. Follow progress above." : "Hosting is stopped. Check the operation result before attempting recovery.", !active && recover()));
  } else if (reading?.problem || !reading?.value) {
    replace(body, note(reading?.problem ?? "Checking plugin status…"));
  } else if (!plugin) {
    replace(body, h("div", { class: "panel inner" }, line("Backup & Restore is optional. Install the Backup plugin to create or restore private archives."),
      h("a", { href: "#plugin-choose" }, "Install from a plugin file")));
  } else if (failed) {
    replace(body, notice("error", `Backup is unavailable. ${plugin.message ? quoted(plugin.message) : "Check plugin compatibility."}`, settings()));
  } else if (!plugin.enabled) {
    replace(body, notice("warning", "Backup is installed and turned off.", action("Enable Backup", async () => {
      await activity.run("Enabling Backup", "enable", id);
      changed();
    }, "primary")));
  } else if (active) {
    replace(body, note(`${active.title} in progress. Wait for the result before starting another operation.`));
  } else {
    replace(body, h("div", { class: "panel inner" }, h("div", { class: "toolbar" },
      state(...pluginStatus(plugin)), action("Open backups", refresh, "primary"), settings(), recover()),
    note("Open backups to check the destination and load the available archives.")));
  }
  return reloaded;
}

async function refresh() {
  const status = await activity.run("Checking backup destination", "backup-status");
  if (!status) return;
  const controls = [action("Refresh", refresh), settings(), recover()];
  const panel = h("div", { class: "panel" }, facts([
    ["Current site", site(status)], ["Hosting", status.running ? "Running" : "Stopped"],
    ["Application data", list(status.app_data)], ["Destination", status.destination],
    ["Recovery", status.recovery_needed ? "Required before continuing" : "No pending exchange"],
    ["Engine", `RustHost ${version}`],
  ]), h("div", { class: "inner" }, buttons(!status.recovery_needed && action("Create backup", () => create(status), "primary"), controls)));
  replace(body, panel);
  if (status.recovery_needed) return;
  const result = await activity.run("Listing backups", "backup-list");
  if (!result) return;
  body.append(h("h3", {}, "Available archives"), h("div", { class: "panel" },
    result.archives.length ? result.archives.map(row) : note("No archives in this destination yet. Create a backup or place a trusted .tar archive there."),
    result.omitted > 0 && note(`${result.omitted} older archives omitted by Backup.`)));
}

function row(item) {
  const name = item.archive;
  return h("div", { class: "row" }, h("div", { class: "row-head flat" },
    h("div", { class: "row-main" }, line(name), note([item.created, size(item.bytes), site(item)].filter(Boolean).join(" · "))),
    h("div", { class: "row-side" },
      action("Inspect", () => inspect(name, false), null, name),
      action("Verify", () => inspect(name, true), null, name),
      !item.problem && action("Restore…", () => restore(name), null, name))),
  item.problem && notice("error", quoted(item.problem)));
}

function options(names) {
  const boxes = Object.entries(names).map(([value, name]) => h("label", { class: "check" }, h("input", { type: "checkbox", value }), name));
  const fields = h("fieldset", {}, h("legend", {}, "Also include"), boxes);
  return { fields, selected: () => Array.from(fields.querySelectorAll(":checked"), (input) => input.value) };
}

async function create(status) {
  const target = h("select", { id: "backup-scope" }, h("option", { value: "site" }, "Current site and its data"),
    status.app_data.map((app) => h("option", { value: app }, `Data only · ${app}`)));
  const extra = options(sensitive);
  if (!await confirm("Create backup", [
    h("div", { class: "field" }, h("label", { for: "backup-scope" }, "What to back up"), target),
    `Destination · ${status.destination}`,
    notice("warning", "Archives are unencrypted and can contain private records. Anyone with an onion identity can impersonate that service."),
    extra.fields, "An active application pauses during its snapshot. Visitors receive 503 until it resumes. Including onion identity stops all hosting temporarily.",
  ], "Create backup")) return;
  await finish("Creating backup", "backup-create", { target: target.value, include: extra.selected() });
}

function manifest(name, item) {
  return facts([
    ["Archive", name], ["Created", item.created], ["Scope", site(item)], ["Archive format", item.format],
    ["Publisher", item.app?.publisher ?? "Not recorded"], ["Installed plugins", list(item.plugins.map((plugin) => `${plugin.id} ${plugin.version}`))],
    ["Sensitive extras", list(item.sensitive.map((part) => sensitive[part]))], ["Current engine", `RustHost ${version}`],
  ]);
}

async function inspect(archive, verify) {
  const result = await activity.run(verify ? "Verifying backup" : "Inspecting backup", verify ? "backup-verify" : "backup-inspect", { archive });
  if (!result) return;
  await openDialog(verify ? "Integrity verified" : "Archive description", [
    verify ? line(`Verified ${result.files} files · ${size(result.bytes)}`) : notice("warning", "Inspection reads the description only. Verify the archive to check integrity."),
    manifest(archive, result),
    note("The original engine version is not recorded. Restore preview checks compatibility with this installation. Only restore archives you trust."),
  ], [{ text: "Close", value: null }]);
}

const handling = (item) => [
  ["Application secrets", secrets[item.app_secrets]],
  ["Missing plugins", list(item.missing_plugins)],
];

async function restore(archive) {
  const extra = options(extras);
  if (!await confirm("Restore options", [
    archive, "Preview verifies this archive before you can approve a restore. Use a trusted source. Checksums alone cannot prove who made it.",
    extra.fields, "Restoring settings can change the public address, ports and site directory. Check the source configuration first.",
  ], "Verify and preview")) return;
  const include = extra.selected();
  const result = await activity.run("Verifying restore preview", "backup-preview", { archive, include });
  if (!result) return;
  const { preview, review } = result;
  const confirmed = await withPassword("Review verified restore", [
    manifest(archive, preview),
    facts([["Replace and retain previous copies", preview.replaces.length
      ? h("ul", { class: "items" }, preview.replaces.map((path) => h("li", {}, path))) : "Nothing currently present"],
      ["Restore extras", list(include.map((part) => extras[part]))], ...handling(preview),
      ["Hosting", preview.running ? "Running" : "Stopped"]], true),
    preview.missing_plugins.length && notice("warning", "The application may stay unavailable until required plugins are installed and enabled."),
    notice("warning", downtime),
  ].filter(Boolean), preview.replaces.length ? "Replace and restore" : "Restore backup", { restore: review });
  if (confirmed) await finish("Restoring backup", "backup-restore", { review, approval: confirmed.approval });
}

async function finish(title, type, data) {
  let result;
  for (;;) {
    try {
      result = await activity.run(title, type, data, type === "backup-restore" ? ["maintenance-busy"] : []);
      break;
    } catch (error) {
      // Only a refused reservation keeps the one-use approval valid. Never
      // repeat an exchange after a lost reply or without an explicit choice.
      if (!await confirm("Hosting is busy", [error.message, "You can retry this restore while the approval is valid."], "Retry restore")) return;
    }
  }
  // Discard the previous destination and list before another decision.
  last = null;
  replace(body, note("Checking current hosting status…"));
  changed();
  if (!result) return;
  activity.show(...backupOutcome(result));
}

export function backupOutcome(result) {
  if (result.preview) return ["warning", "Restore preview finished. Preview again to confirm in this tab."];
  if (result.format !== undefined) return ["good", `Verified ${result.files} files · ${size(result.bytes)}`];
  const status = result.activation;
  const rows = result.archive
    ? [["Archive created", result.archive], ["Size", size(result.bytes)], ["Files", result.files], ["Skipped", result.skipped]]
    : result.outcome ? [["Recovery outcome", result.outcome]]
      : [["File exchange complete", `${result.files} files restored`], ["Previous data", result.replaced ?? "Nothing replaced"], ...handling(result)];
  return [status?.ready === false || result.skipped || result.missing_plugins?.length ? "warning" : "good",
    h("div", {}, facts(rows, true), status && line(status.message))];
}
