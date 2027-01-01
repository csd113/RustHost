// Application packages: installing, replacing, checking and building them, and
// removing an application or its data.

import { Activity, ask, button, buttons, byId, bytes, changed, count, download, draw, facts, h, notice, openDialog, quoted, run, upload } from "./core.js";
import { askForKey, proceed } from "./install.js";
import { watchOffers } from "./plugins.js";

const activity = new Activity(byId("packages-activity"));

export const runtime = (app) => app.has_handler ? "Sandboxed Wasm" : "Static files from public/";

const list = (items) => h("ul", { class: "items" }, items.map(([text, sub]) => h("li", {}, text, sub && h("span", { class: "sub" }, sub))));
const section = (title, items) => items.length > 0 && [h("h4", {}, title), list(items.map((item) => [item].flat()))];

// Review and approval, for a package and for an application that is unpacked in
// the site folder. The review itself carries the current grants.

const WORDS = {
  install: ["Install", "Approve and install", "Application installed and running."],
  update: ["Update", "Approve and update", "Application updated and running."],
  downgrade: ["Downgrade", "Downgrade", "Downgrade complete. The older version is running."],
};

// Keep the exact interval from the manifest. Elapsed time rounds to whole units.
function schedule(ms) {
  if (!ms) return "On request";
  for (const [size, unit] of [[3_600_000, "hour"], [60_000, "minute"], [1_000, "second"]]) {
    if (ms === size) return `Every ${unit}`;
    if (ms % size === 0) return `Every ${(ms / size).toLocaleString()} ${unit}s`;
  }
  return `Every ${ms.toLocaleString()} ms`;
}

const discard = (plan) => run("discard-app", { plan }).catch(() => {});

function pluginDetails(plugin) {
  const installed = [
    plugin.installed,
    plugin.enabled ? "enabled" : "disabled",
    plugin.source ?? "local file",
    plugin.size != null && bytes(plugin.size),
    plugin.trust ?? "publisher unknown",
  ].filter(Boolean).join(", ");
  const advice = plugin.installed && !plugin.enabled
    ? "Enable the plugin under Plugins, then review the application again"
    : "Install a compatible .rhp file and its dependencies under Plugins, then review the application again";
  return [
    quoted(plugin.reason),
    plugin.operations.map(([operation, permission]) => permission ? `${permission} [${operation}]` : operation).join(", "),
    plugin.publisher && `Required publisher: ${plugin.publisher}`,
    plugin.installed && `Installed: ${installed}`,
    plugin.problem,
    plugin.problem && advice,
  ].filter(Boolean).join(". ");
}

// Only releases in trusted, locally cached catalogues. The plugin manager
// resolves their own dependencies and asks before running any native code.
function downloads(plugins) {
  const selections = [];
  const refresh = [];
  const fields = plugins.filter((plugin) => plugin.offers.length).map(({ id, offers }) => {
    const select = h("select");
    const keys = h("div");
    let current = [];
    const selected = () => current[select.selectedIndex - 1];
    selections.push(() => {
      const offer = selected();
      return offer && { id, version: offer.version, source: offer.source };
    });
    refresh.push((offerOf, isStale) => {
      const previous = selected();
      current = offers.filter(({ source, publisher, version }) => {
        const live = offerOf(id, source);
        return live && live.publisher === publisher && live.versions.includes(version);
      });
      select.disabled = !current.length;
      select.replaceChildren(h("option", {}, current.length ? "No download" : "No matching release available"),
        ...current.map((offer) => h("option", {}, `${offer.version} from ${offer.source} (${bytes(offer.size)})${isStale(offer.source) ? " · Stale catalogue" : ""}`)));
      select.selectedIndex = current.indexOf(previous) + 1;
      keys.replaceChildren(...current.filter((offer) => offer.publisher).map((offer) => h("p", { class: "quiet" }, `Signing key for ${offer.source} `, h("code", {}, offer.publisher))));
      select.dispatchEvent(new Event("change", { bubbles: true }));
    });
    return h("div", { class: "field wide" }, h("label", {}, `Download ${id}`, select), keys);
  });
  const wanted = () => selections.map((choice) => choice()).filter(Boolean);
  const any = () => selections.some((choice) => choice());
  return {
    any,
    stop: fields.length ? watchOffers((...args) => refresh.forEach((update) => update(...args))) : undefined,
    fields: fields.length > 0 && [
      h("h4", {}, "Available from trusted sources"),
      h("p", {}, "Select a plugin to review its permissions separately. After installation, RustHost checks which operations are available."),
      ...fields,
    ],
    actions: fields.length ? [{ text: "Download and review", ready: any, value: () => ({ wanted: wanted() }) }] : [],
  };
}

export async function review(shown, { plan, permissions, publisher }, uploadData, choices = new Map()) {
  const boxes = new Map();
  const offers = downloads(plan.plugins);
  const item = plan.package;
  const digest = item?.digest ?? plan.installed?.digest;
  // What was not allowed before stays off until somebody allows it.
  const choice = (name, { required, declined, problem }, text, sub) => {
    if (required) return h("li", {}, text, h("span", { class: "sub" }, `Required. ${sub}`));
    const checked = choices.get(name) ?? !declined;
    const box = h("input", { type: "checkbox", checked: !problem && checked, disabled: Boolean(problem) });
    boxes.set(name, box);
    return h("li", {}, h("label", { class: "check" }, box, h("span", {}, text, h("span", { class: "sub" }, `Optional. ${sub}${item && declined ? ". Not granted to the installed version" : ""}.`))));
  };
  const isBlocked = plan.problems.length > 0;
  const [verb, action, done] = item ? WORDS[item.kind] : ["", "Approve and start", "Application running."];
  const isDowngrade = item?.kind === "downgrade";
  const risk = isDowngrade && h("input", { type: "checkbox" });
  const answer = await openDialog(`${verb || "Review"} ${plan.name}${item?.from ? "" : ` ${plan.version}`}`, [
    ...plan.problems.map((problem) => notice("error", problem)),
    ...(item?.warnings ?? []).map((warning) => notice("warning", warning)),
    item?.from && h("p", {}, h("strong", {}, `Version ${item.from} → ${plan.version}`)),
    plan.description && h("p", {}, quoted(plan.description)),
    h("p", { class: "quiet" }, `ID: ${plan.id}. ${plan.license ? `License: ${plan.license}. ` : ""}`,
      item ? `${bytes(item.size)} on disk. ${item.trust}.` : plan.installed ? (publisher ? "Installed from a signed package." : "Installed from an unsigned package.") : "Unpacked in the site folder. No package signature to verify."),
    publisher && h("p", { class: "quiet" }, "Signing key ", h("code", {}, publisher)),
    digest && h("p", { class: "quiet" }, "Package digest ", h("code", {}, digest)),

    facts([
      ["Runtime", runtime(plan)],
      ["Database", plan.schema ? `Schema ${plan.schema}` : "No migrations", item && plan.schema > 0 && h("span", { class: "quiet" }, item.migrations ? `${count(item.migrations, "migration", "migrations")} to apply` : "No migrations to apply")],
      ["Private data", plan.keeps_data ? "Keep the existing database, files, settings and secrets." : "No data from an earlier installation."],
    ], true),
    section("New or changed requirements", item?.added ?? []),
    section("Requirements removed or replaced", item?.removed ?? []),
    section("Added or edited files to move to runtime/app/removed", item?.edited ?? []),
    plan.capabilities.length > 0 && h("h4", {}, "Permissions"),
    h("ul", { class: "items" }, plan.capabilities.map((need, index) => choice(
      `capability:${need.capability}`, need, `${permissions[index]} [${need.capability}]`, quoted(need.reason),
    ))),
    plan.plugins.length > 0 && h("h4", {}, "Plugin dependencies"),
    h("ul", { class: "items" }, plan.plugins.map((plugin) => choice(
      `plugin:${plugin.id}`, plugin, `${plugin.id} ${plugin.needs}`, pluginDetails(plugin),
    ))),
    offers.fields,
    section("Routes", plan.routes.map((route) => [`${route.methods.join(", ")} ${route.path}`, route.cross_origin && "Other websites may send requests here on a visitor’s behalf"])),
    section("Background tasks", plan.tasks.map((task) => [task.name, schedule(task.every)])),
    !plan.has_handler && !plan.capabilities.length && !plan.plugins.length && h("p", {}, "Static files only. No extra permissions required."),
    risk && [h("h4", {}, "Confirm downgrade"), h("label", { class: "check" }, risk, h("span", {}, `I accept that version ${plan.version} may misread or damage data saved by ${item.from}.`))],
  ].flat(Infinity).filter(Boolean), [
    { text: "Not now", value: null },
    ...offers.actions,
    { text: action, kind: isDowngrade ? "danger" : "primary", value: () => [...boxes].filter(([, box]) => !box.checked).map(([name]) => name), ready: () => !isBlocked && !offers.any() && (!risk || risk.checked) },
  ]).finally(offers.stop);
  if (answer?.wanted) {
    const installed = await proceed(shown, "prepare-plugins", answer);
    changed();
    const replace = item && item.kind !== "install";
    if (installed) {
      for (const [name, box] of boxes) if (!box.disabled) choices.set(name, box.checked);
      // A replacement needs its upload again. First installs can use the
      // checked, waiting package, even when discovered in the site folder.
      if (replace) return prepare(uploadData, choices, plan.plan);
      const checked = await shown.run("Checking the application again", "preview-app");
      if (checked) {
        if (item && checked.plan.plan !== plan.plan) await discard(plan.plan);
        checked.plan.waits = plan.waits;
        await review(shown, checked, uploadData, choices);
      }
    } else if (replace) {
      await discard(plan.plan);
    }
    return;
  }
  if (!answer) {
    // A new application can still get the settings that it lacks. A package in
    // the site folder waits there anyway.
    if (item && isBlocked && item.kind === "install") {
      shown.show("warning", "Installation is on hold. Resolve the issues listed in the review, then select Review package.");
    } else if (item && !plan.waits) {
      await discard(plan.plan);
    }
    changed();
    return;
  }
  const result = await shown.run(verb ? `${verb} ${plan.name}` : "Starting the application", "approve-app", { plan: plan.plan, without: answer });
  if (result !== undefined) shown.show("good", result ? [done, ...aside(result)] : done);
  changed();
}

const aside = ({ folder, files }) => [` RustHost moved these files to ${folder}: ${files.join(", ")}`];

async function takePackage(file, kind) {
  activity.progress("Uploading package", { fraction: 0 });
  let data;
  try {
    data = { upload: await upload(file, (fraction) => activity.progress("Uploading package", { fraction }), "/api/uploads/app"), kind };
  } catch (error) {
    activity.clear();
    if (error.code !== "signed-out") activity.show("error", error.message);
    return;
  }
  await prepare(data);
}

export const downloadUpdate = (sha256) => activity.only(() => prepare({ sha256 }));

async function prepare(data, choices, previous) {
  const type = data.sha256 ? "download-app-update" : "prepare-app";
  for (;;) {
    try {
      const prepared = await activity.run("Checking the package", type, data, data.sha256 ? [] : ["not-trusted"]);
      changed();
      if (previous) {
        await discard(previous);
        previous = null;
      }
      if (prepared) await review(activity, prepared, data, choices);
      return;
    } catch (error) {
      const key = /unknown publisher/.test(error.message) ? await askForKey(error.message) : null;
      if (!key) {
        if (previous) await discard(previous);
        activity.show("error", error.message);
        return;
      }
      data = { ...data, trust_key: key };
    }
  }
}

const reviewWaiting = () => activity.only(async () => {
  const waiting = await activity.run("Checking the package", "preview-app");
  if (waiting) await review(activity, { ...waiting, plan: { ...waiting.plan, waits: true } });
});

const discardWaiting = () => activity.only(async () => {
  if ((await activity.run("Discarding the package", "cancel-app", { publish_files: false })) !== undefined) {
    activity.show("good", "Review discarded. Any .rha file in the site folder remains there and may appear again after a restart.");
  }
  changed();
});

// Remove and delete. Both ask for the password, whoever is signed in.

export async function withPassword(title, content, text, action, needed) {
  let problem = null;
  for (;;) {
    const input = h("input", { id: "confirm-password", type: "password", autocomplete: "current-password", "aria-describedby": "confirm-help" });
    const typed = needed && h("input", { id: "confirm-id", autocomplete: "off", autocapitalize: "none", spellcheck: "false" });
    const password = await openDialog(title, [
      problem && notice("error", problem),
      ...content,
      typed && h("div", { class: "field" }, h("label", { for: "confirm-id" }, "Type ", h("code", {}, needed), " to confirm"), typed),
      h("div", { class: "field" }, h("label", { for: "confirm-password" }, "Administrator password"), input,
        h("p", { class: "quiet", id: "confirm-help" }, "Re-enter your RustHost password for each confirmation.")),
    ].filter(Boolean), [
      { text: "Cancel", value: null },
      { text, kind: "danger", value: () => input.value, ready: () => input.value !== "" && (!typed || typed.value.trim() === needed) },
    ]);
    if (password === null) return null;
    try {
      const { approval } = await ask("/api/authorize", { password, action });
      return { approval, typed: typed?.value };
    } catch (error) {
      if (error.code === "signed-out") return null;
      problem = error.message;
    }
  }
}

const remove = (app) => activity.only(async () => {
  const confirmed = await withPassword(`Remove ${app.id}?`, [
    h("p", {}, "RustHost stops the application and replaces it with the starter page."),
    h("p", {}, "The database, files, settings and secrets stay on this server. Reinstall to reuse them or delete the data separately."),
  ], "Remove", { action: "remove-app", app: app.id });
  if (!confirmed) return;
  const result = await activity.run(`Removing ${app.id}`, "remove-app", { id: app.id, approval: confirmed.approval });
  if (result !== undefined) activity.show("good", [`${app.id} was removed. Its data was kept.`, ...(result ? aside(result) : [])]);
  changed();
});

const deleteData = (kept) => activity.only(async () => {
  const confirmed = await withPassword(`Delete all data for ${kept.id}?`, [
    notice("error", "This permanently deletes the data below. RustHost keeps no copy and can’t undo this."),
    list(contents(kept).map((text) => [text])),
  ], "Delete permanently", { action: "delete-app-data", app: kept.id }, kept.id);
  if (!confirmed) return;
  if ((await activity.run(`Deleting data for ${kept.id}`, "delete-app-data", { id: kept.id, ...confirmed })) !== undefined) {
    activity.show("good", `Permanently deleted the data for ${kept.id}.`);
  }
  keptFor = undefined;
  changed();
});

const contents = (kept) => [
  `Database: ${bytes(kept.database)}`,
  `Stored files: ${count(kept.files, "file", "files")}, ${bytes(kept.file_bytes)}`,
  kept.has_settings && "Settings",
  kept.has_secrets && "Secrets",
].filter(Boolean);

// What can be done now depends on the site.

const picker = byId("package-file");
let picked = () => {};

function choose(take) {
  picked = take;
  picker.click();
}

const chooseFor = (kind) => () => choose((file) => activity.only(() => takePackage(file, kind)));

let skipped = false;

function skip(view, value) {
  skipped = value;
  drawActions(view);
  byId("packages-body").querySelector("button")?.focus();
}

function dropZone(view) {
  if (skipped) return h("div", { class: "inner" },
    h("p", {}, "You can install a package here while the site folder is empty."),
    button("Install application", () => skip(view, false)));
  const zone = h("div", { class: "drop" },
    h("p", {}, "Drop one ", h("code", {}, ".rha"), " file here"),
    buttons(button("Choose file", chooseFor("install"), null, "application package"), button("Skip for now", () => skip(view, true))),
    h("p", { class: "quiet" }, "Review permissions before installing. Your site stays unchanged until you approve."));
  const over = (isOver) => (event) => {
    event.preventDefault();
    zone.classList.toggle("over", isOver);
  };
  zone.addEventListener("dragover", over(true));
  zone.addEventListener("dragleave", over(false));
  zone.addEventListener("drop", (event) => {
    over(false)(event);
    if (event.dataTransfer.files.length !== 1) {
      activity.show("error", "Drop one .rha file at a time.");
      return;
    }
    const [file] = event.dataTransfer.files;
    if (file) activity.only(() => takePackage(file, "install"));
  });
  return zone;
}

function drawActions(view) {
  draw(byId("packages-body"), view && [view.state, view.app?.id, view.app?.version, view.packages, view.problem, skipped], () => {
    if (!view) return h("p", { class: "quiet" }, "Waiting for status…");
    if (view.state === "empty") return view.problem ? [notice("error", view.problem), dropZone(view)] : dropZone(view);
    if (view.state === "awaiting-approval") {
      return h("div", { class: "panel" }, h("div", { class: "inner" },
        h("p", {}, "A package is waiting for review. Uploaded packages expire after 10 minutes."),
        buttons(button("Review package", reviewWaiting, "primary"), button("Discard", discardWaiting, null, "application package"))));
    }
    if (view.app) {
      return h("div", { class: "panel" }, h("div", { class: "inner" },
        h("p", {}, `${view.app.id} ${view.app.version} is installed. To change versions, choose an `, h("code", {}, ".rha"), " file for this application."),
        buttons(
          button("Update", chooseFor("update"), null, "application"),
          button("Downgrade", chooseFor("downgrade"), null, "application"),
          button("Remove", () => remove(view.app), "danger", "application"))));
    }
    return h("div", { class: "panel" }, h("p", { class: "quiet" }, view.state === "static"
      ? "Installation requires an empty site folder. Move your site files elsewhere first."
      : "Approve the application above or return to static hosting."),
      view.packages.length > 0 && h("div", { class: "inner" }, notice("warning", `RustHost hasn’t installed these packages and won’t serve them from the site folder: ${view.packages.join(", ")}.`)));
  });
}

let kept = null;
let keptFor;

async function drawKept(view, isForced) {
  const key = view && JSON.stringify([view.state, view.app?.id]);
  if (!view || (key === keptFor && !isForced)) return;
  keptFor = key;
  try {
    kept = await run("kept-app-data");
  } catch {
    // The next status asks again.
    keptFor = undefined;
    return;
  }
  draw(byId("kept-data"), kept, () => kept.length > 0 && [
    h("h3", {}, "Saved application data"),
    h("div", { class: "panel flat" }, kept.map((data) => h("div", { class: "row" }, h("div", { class: "row-head" },
      h("div", { class: "row-main" }, h("p", {}, data.id, data.version && h("span", { class: "quiet" }, ` last used by version ${data.version}`)), h("span", { class: "sub" }, contents(data).join(", "))),
      h("div", { class: "row-side" }, button("Delete data", () => deleteData(data), "danger", data.id)))))),
  ]);
}

// Checking and building

const buildActivity = new Activity(byId("build-activity"));

function describe({ kind, permissions, ...found }) {
  const isApp = kind === "app";
  return [
    facts([
      ["Name", quoted(found.name), h("span", { class: "quiet" }, `${found.id} ${found.version}${isApp ? "" : ", a plugin"}`)],
      ["Size", bytes(found.size), isApp && h("span", { class: "quiet" }, count(found.files, "file", "files"))],
      found.digest && ["Package digest", h("code", {}, found.digest)],
      ["Signature", found.signature],
      isApp && ["Runtime", runtime(found)],
      isApp && found.license && ["License", found.license],
      isApp && ["Permissions", found.capabilities.length ? list(found.capabilities.map((need, index) => [`${permissions[index]} [${need.capability}]`, `${need.required ? "Required. " : "Optional. "}${quoted(need.reason)}`])) : "No additional permissions"],
      isApp && found.plugins.length > 0 && ["Plugins", list(found.plugins.map((text) => [text]))],
      isApp && found.routes.length > 0 && ["Routes", list(found.routes.map((text) => [text]))],
      isApp && found.tasks.length > 0 && ["Background tasks", list(found.tasks.map((text) => [text]))],
      isApp && found.schema > 0 && ["Database", `Schema ${found.schema}, ${count(found.schema, "migration", "migrations")} in the package`],
    ], true),
  ];
}

function showFound(message, found, ...actions) {
  buildActivity.show("good", message, ...actions);
  draw(byId("build-result"), [found, Date.now()], () => h("div", { class: "panel" }, describe(found)));
}

const forget = () => draw(byId("build-result"), null, () => null);

const check = (title, type, data) => buildActivity.only(async () => {
  forget();
  const found = await buildActivity.run(title, type, data);
  if (found) showFound("Folder checked. Ready to build a package.", found);
});

const build = (name) => buildActivity.only(async () => {
  forget();
  const built = await buildActivity.run(`Building ${name}`, "build-app", name);
  if (!built) return;
  showFound(`${built.name} (${bytes(built.bytes)}) is ready to download for 10 minutes.`, built.package,
    button("Download", () => save(built), null, built.name));
});

async function save(built) {
  const report = (fraction) => buildActivity.progress("Downloading package", { fraction });
  report(0);
  try {
    const link = h("a", { href: URL.createObjectURL(await download(built.file, built.bytes, report)), download: built.name });
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 60000);
    buildActivity.clear();
    buildActivity.show("good", `${built.name} was sent to your browser.`, button("Download again", () => save(built), null, built.name));
  } catch (error) {
    buildActivity.clear();
    if (error.code !== "signed-out") buildActivity.show("error", error.message);
  }
}

const inspectFile = () => choose((file) => buildActivity.only(async () => {
  forget();
  buildActivity.progress("Uploading package", { fraction: 0 });
  try {
    const id = await upload(file, (fraction) => buildActivity.progress("Uploading package", { fraction }), "/api/uploads/app");
    const found = await buildActivity.run("Checking the package", "inspect-upload", { upload: id });
    if (found) showFound("Package checks passed. Checksums verify file integrity only. RustHost verifies signatures separately before installation.", found);
  } catch (error) {
    buildActivity.clear();
    if (error.code !== "signed-out") buildActivity.show("error", error.message);
  }
}));

async function drawFolders() {
  const target = byId("build-folders");
  let folders;
  try {
    folders = await run("build-folders");
  } catch (error) {
    draw(target, error.message, () => notice("error", error.message));
    return;
  }
  const { names, is_allowed: isAllowed } = folders;
  draw(target, folders, () => {
    if (!names.length) {
      return h("p", { class: "quiet" }, isAllowed
        ? "No applications found. Check that an allowed folder or a direct subfolder contains app.toml."
        : ["In settings.toml under [packages], set ", h("code", {}, "build_folders = [\"/path/to/apps\"]"), " and restart RustHost. You can also run ", h("code", {}, "rusthost-engine package build <folder>"), "."]);
    }
    const select = h("select", { id: "build-folder" }, names.map((name) => h("option", { value: name }, name)));
    return [
      h("div", { class: "field" }, h("label", { for: "build-folder" }, "Application folder"), select,
        h("p", { class: "quiet" }, "Compile any WebAssembly component first. RustHost packages the files without running Cargo or application code.")),
      buttons(
        button("Build package", () => build(select.value), "primary"),
        button("Check folder", () => check(`Checking ${select.value}`, "inspect-folder", select.value))),
    ];
  });
}

export function update(status) {
  const view = status.app?.value;
  drawActions(view);
  drawKept(view, false);
}

export function renew() {
  keptFor = undefined;
  if (byId("build").open) drawFolders();
}

export function start() {
  picker.addEventListener("change", () => {
    const [file] = picker.files;
    picker.value = "";
    if (file) picked(file);
  });
  byId("inspect-file").addEventListener("click", inspectFile);
  byId("build").addEventListener("toggle", () => { if (byId("build").open) drawFolders(); });
}
