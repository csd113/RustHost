// Application packages: installing, replacing, checking and building them, and
// removing an application or its data.

import { Activity, ask, button, buttons, byId, bytes, changed, count, download, draw, duration, facts, h, notice, openDialog, quoted, run, upload } from "./core.js";
import { askForKey, proceed } from "./install.js";

const activity = new Activity(byId("packages-activity"));

export const runtime = (app) => app.has_handler ? "WebAssembly component, in a sandbox" : "Static files from public/";

const list = (items) => h("ul", { class: "items" }, items.map(([text, sub]) => h("li", {}, text, sub && h("span", { class: "sub" }, sub))));
const section = (title, items) => items.length > 0 && [h("h4", {}, title), list(items.map((item) => [item].flat()))];

// Review and approval, for a package and for an application that is unpacked in
// the site folder. `approved` is what was approved last.

const WORDS = {
  install: ["Install", "Allow and install", "The application is installed and runs."],
  update: ["Update", "Allow and update", "The application is updated and runs."],
  downgrade: ["Downgrade", "Downgrade", "The older version is installed and runs."],
};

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
    ? "Enable it under Plugins, then check the application again"
    : "You can install a compatible .rhp and its dependencies under Plugins, then check the application again";
  return [
    quoted(plugin.reason),
    ...plugin.operations.map(([operation, permission]) => permission ? `${permission} [${operation}]` : operation),
    plugin.publisher && `Publisher requested: ${plugin.publisher}`,
    plugin.installed && `Installed: ${installed}`,
    plugin.problem,
    plugin.problem && advice,
  ].filter(Boolean).join(". ");
}

// Only releases in trusted, locally cached catalogues. The plugin manager
// resolves their own dependencies and asks before running any native code.
function downloads(plugins) {
  const selections = [];
  const fields = plugins.filter((plugin) => plugin.offers.length).map(({ id, offers }) => {
    const select = h("select", {}, h("option", {}, "No download"),
      offers.map((offer) => h("option", {}, `${offer.version} from ${offer.source} (${bytes(offer.size)})`)));
    const selected = () => offers[select.selectedIndex - 1];
    selections.push(() => selected() && { id, version: selected().version, source: selected().source });
    return h("div", { class: "field wide" }, h("label", {}, `Get ${id}`, select),
      offers.map((offer) => h("p", { class: "quiet" }, `Publisher for ${offer.source} `, h("code", {}, offer.publisher))));
  });
  const wanted = () => selections.map((choice) => choice()).filter(Boolean);
  const any = () => selections.some((choice) => choice());
  return {
    any,
    fields: fields.length > 0 && [
      h("h4", {}, "Available from trusted sources"),
      h("p", {}, "Choose a download to review it separately. RustHost checks the operations again after installation."),
      ...fields,
    ],
    actions: fields.length ? [{ text: "Download and review", ready: any, value: () => ({ wanted: wanted() }) }] : [],
  };
}

export async function review(shown, { plan, permissions, publisher }, approved, uploadData, choices = new Map()) {
  const boxes = new Map();
  const offers = downloads(plan.plugins);
  const item = plan.package;
  const digest = item?.digest ?? plan.installed?.digest;
  // What was not allowed before stays off until somebody allows it.
  const before = !item && approved?.id === plan.id ? new Set([...approved.capabilities, ...approved.plugins]) : null;
  const choice = (name, { required, declined, problem }, text, sub) => {
    if (required) return h("li", {}, text, h("span", { class: "sub" }, sub));
    const checked = choices.get(name) ?? (item ? !declined : before?.has(name) ?? true);
    const box = h("input", { type: "checkbox", checked: !problem && checked, disabled: Boolean(problem) });
    boxes.set(name, box);
    return h("li", {}, h("label", { class: "check" }, box, h("span", {}, text, h("span", { class: "sub" }, `Optional. ${sub}${item && declined ? ". Off for the installed version" : ""}.`))));
  };
  const isBlocked = plan.problems.length > 0;
  const [verb, action, done] = item ? WORDS[item.kind] : ["", "Allow and start", "The application runs."];
  const isDowngrade = item?.kind === "downgrade";
  const risk = isDowngrade && h("input", { type: "checkbox" });
  const answer = await openDialog(`${verb} ${plan.name} ${item?.from ? "to " : ""}${plan.version}`.trim(), [
    ...plan.problems.map((problem) => notice("error", problem)),
    ...(item?.warnings ?? []).map((warning) => notice("warning", warning)),
    item?.from && h("p", {}, h("strong", {}, `From ${item.from} to ${plan.version}`)),
    plan.description && h("p", {}, quoted(plan.description)),
    h("p", { class: "quiet" }, `${plan.id}. ${plan.license ? `License: ${plan.license}. ` : ""}`,
      item ? `${bytes(item.size)} on disk. ${item.trust}.` : plan.installed ? (publisher ? "Installed from a signed package." : "Installed from an unsigned package.") : "It is unpacked in the site folder, and nobody signed it."),
    publisher && h("p", { class: "quiet" }, "Signed with ", h("code", {}, publisher)),
    digest && h("p", { class: "quiet" }, "Package digest ", h("code", {}, digest)),

    facts([
      ["Runtime", runtime(plan)],
      ["Database", `Schema ${plan.schema}`, item && h("span", { class: "quiet" }, `${count(item.migrations, "migration", "migrations")} to apply`)],
      ["Private data", plan.keeps_data ? "Reuse existing data, settings and stored files." : "Start with new application data."],
    ], true),
    section("New or changed requirements", item?.added ?? []),
    section("Requirements removed or replaced", item?.removed ?? []),
    section("Files that you added or changed. They move to runtime/app/removed", item?.edited ?? []),
    plan.capabilities.length > 0 && h("h4", {}, "What it may do"),
    h("ul", { class: "items" }, plan.capabilities.map((need, index) => choice(need.capability, need, `${permissions[index]} [${need.capability}]`, quoted(need.reason)))),
    plan.plugins.length > 0 && h("h4", {}, "Plugins it uses"),
    h("ul", { class: "items" }, plan.plugins.map((plugin) => choice(plugin.id, plugin, `${plugin.id} ${plugin.needs}`, pluginDetails(plugin)))),
    offers.fields,
    section("Addresses it answers", plan.routes.map((route) => [`${route.methods.join(", ")} ${route.path}`, route.cross_origin && "Pages of other sites may send requests for a visitor here"])),
    section("Work in the background", plan.tasks.map((task) => [task.name, task.every ? `Every ${duration(task.every / 1000)}` : "When the application asks for it"])),
    !plan.has_handler && !plan.capabilities.length && !plan.plugins.length && h("p", {}, "It has only files and asks for nothing."),
    risk && [h("h4", {}, "Please confirm"), h("label", { class: "check" }, risk, h("span", {}, `I want the older version ${plan.version}. What ${item.from} stored may not make sense to it.`))],
  ].flat(Infinity).filter(Boolean), [
    { text: "Not now", value: null },
    ...offers.actions,
    { text: action, kind: isDowngrade ? "danger" : "primary", value: () => [...boxes].filter(([, box]) => !box.checked).map(([name]) => name), ready: () => !isBlocked && !offers.any() && (!risk || risk.checked) },
  ]);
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
        await review(shown, checked, approved, uploadData, choices);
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
      shown.show("warning", "It waits for you. Solve what the review says, such as missing settings above, and review it again.");
    } else if (item && !plan.waits) {
      await discard(plan.plan);
    }
    changed();
    return;
  }
  const result = await shown.run(verb ? `${verb} ${plan.name}` : "Activating the application", "approve-app", { plan: plan.plan, without: answer });
  if (result !== undefined) shown.show("good", result ? [done, ...aside(result)] : done);
  changed();
}

const aside = ({ folder, files }) => [` These files of yours are now in ${folder}: ${files.join(", ")}`];

async function takePackage(file, kind) {
  activity.progress("Receiving the file", { fraction: 0 });
  let data;
  try {
    data = { upload: await upload(file, (fraction) => activity.progress("Receiving the file", { fraction }), "/api/uploads/app"), kind };
  } catch (error) {
    activity.clear();
    if (error.code !== "signed-out") activity.show("error", error.message);
    return;
  }
  await prepare(data);
}

async function prepare(data, choices, previous) {
  for (;;) {
    try {
      const prepared = await activity.run("Checking the package", "prepare-app", data, ["not-trusted"]);
      changed();
      if (previous) {
        await discard(previous);
        previous = null;
      }
      if (prepared) await review(activity, prepared, null, data, choices);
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
    activity.show("good", "Discarded. A package file in the site folder stays there.");
  }
  changed();
});

// Remove and delete. Both ask for the password, whoever is signed in.

async function withPassword(title, content, text, action, needed) {
  let problem = null;
  for (;;) {
    const input = h("input", { id: "confirm-password", type: "password", autocomplete: "current-password", "aria-describedby": "confirm-help" });
    const typed = needed && h("input", { id: "confirm-id", autocomplete: "off", autocapitalize: "none", spellcheck: "false" });
    const password = await openDialog(title, [
      problem && notice("error", problem),
      ...content,
      typed && h("div", { class: "field" }, h("label", { for: "confirm-id" }, "Type ", h("code", {}, needed), " to confirm"), typed),
      h("div", { class: "field" }, h("label", { for: "confirm-password" }, "Administrator password"), input,
        h("p", { class: "quiet", id: "confirm-help" }, "Needed every time, although you are signed in.")),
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
    h("p", {}, "The application stops, and its code leaves the site folder. Visitors see the placeholder page."),
    h("p", {}, "Its database, stored files, settings and secrets are kept. You can install it again or delete them later."),
  ], "Remove the application", { action: "remove-app", app: app.id });
  if (!confirmed) return;
  const result = await activity.run(`Removing ${app.id}`, "remove-app", { id: app.id, approval: confirmed.approval });
  if (result !== undefined) activity.show("good", [`${app.id} was removed. Its data was kept.`, ...(result ? aside(result) : [])]);
  changed();
});

const deleteData = (kept) => activity.only(async () => {
  const confirmed = await withPassword(`Delete all data of ${kept.id}?`, [
    notice("error", "This cannot be undone, and RustHost keeps no copy."),
    list(contents(kept).map((text) => [text])),
  ], "Delete for good", { action: "delete-app-data", app: kept.id }, kept.id);
  if (!confirmed) return;
  if ((await activity.run(`Deleting the data of ${kept.id}`, "delete-app-data", { id: kept.id, ...confirmed })) !== undefined) {
    activity.show("good", `The data of ${kept.id} was deleted.`);
  }
  keptFor = undefined;
  changed();
});

const contents = (kept) => [
  `Database: ${bytes(kept.database)}`,
  `Stored files: ${count(kept.files, "file", "files")}, ${bytes(kept.file_bytes)}`,
  kept.has_settings && "Its settings",
  kept.has_secrets && "Its secrets",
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
    h("p", {}, "You can use the site folder for static files. You can install an application here while it is empty."),
    button("Install application", () => skip(view, false)));
  const zone = h("div", { class: "drop" },
    h("p", {}, "Drop an ", h("code", {}, ".rha"), " file here, or"),
    buttons(button("Choose file", chooseFor("install"), null, "application package"), button("Skip for now", () => skip(view, true))),
    h("p", { class: "quiet" }, "Nothing starts before you have seen what the application may do. The site stays as it is until then."));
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
    if (!view) return h("p", { class: "quiet" }, "Not known yet.");
    if (view.state === "empty") return view.problem ? [notice("error", view.problem), dropZone(view)] : dropZone(view);
    if (view.state === "awaiting-approval") {
      return h("div", { class: "panel" }, h("div", { class: "inner" },
        h("p", {}, "A package is ready to be installed."),
        buttons(button("Review it", reviewWaiting, "primary"), button("Discard", discardWaiting, null, "application package"))));
    }
    if (view.app) {
      return h("div", { class: "panel" }, h("div", { class: "inner" },
        h("p", {}, `${view.app.id} ${view.app.version} is installed. Another version comes from an `, h("code", {}, ".rha"), " file of the same application."),
        buttons(
          button("Update", chooseFor("update"), null, "application"),
          button("Downgrade", chooseFor("downgrade"), null, "application"),
          button("Remove", () => remove(view.app), "danger", "application"))));
    }
    return h("div", { class: "panel" }, h("p", { class: "quiet" }, view.state === "static"
      ? "The site folder has files. A package is installed only into an empty one, so nothing of yours is ever replaced. Move your files away first."
      : "Approve the application above, or return to static files."),
      view.packages.length > 0 && h("div", { class: "inner" }, notice("warning", `These package files are in the site folder, and are neither installed nor served: ${view.packages.join(", ")}.`)));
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
    h("h3", {}, "Data of removed applications"),
    h("div", { class: "panel flat" }, kept.map((data) => h("div", { class: "row" }, h("div", { class: "row-head" },
      h("div", { class: "row-main" }, h("p", {}, data.id, data.version && h("span", { class: "quiet" }, ` last used by ${data.version}`)), h("span", { class: "sub" }, contents(data).join(", "))),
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
      isApp && ["May use", found.capabilities.length ? list(found.capabilities.map((need, index) => [`${permissions[index]} [${need.capability}]`, `${need.required ? "" : "Optional. "}${quoted(need.reason)}`])) : "Nothing beyond its own files"],
      isApp && found.plugins.length > 0 && ["Plugins", list(found.plugins.map((text) => [text]))],
      isApp && found.routes.length > 0 && ["Answers", list(found.routes.map((text) => [text]))],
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
  if (found) showFound("The folder is valid. You can build it.", found);
});

const build = (name) => buildActivity.only(async () => {
  forget();
  const built = await buildActivity.run(`Building ${name}`, "build-app", name);
  if (!built) return;
  showFound(`${built.name} is ready, ${bytes(built.bytes)}. It is kept here for ten minutes.`, built.package,
    button("Download", () => save(built), null, built.name));
});

async function save(built) {
  const report = (fraction) => buildActivity.progress("Sending the file", { fraction });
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
  buildActivity.progress("Receiving the file", { fraction: 0 });
  try {
    const id = await upload(file, (fraction) => buildActivity.progress("Receiving the file", { fraction }), "/api/uploads/app");
    const found = await buildActivity.run("Checking the package", "inspect-upload", { upload: id });
    if (found) showFound("The package is valid.", found);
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
        ? "The allowed folders have no application. One is a folder with an app.toml."
        : ["To build here, allow the folder of your applications in settings.toml and restart: ", h("code", {}, "[packages] build_folders = [\"/path/to/apps\"]"), ". Without that, use ", h("code", {}, "rusthost-engine package build <folder>"), "."]);
    }
    const select = h("select", { id: "build-folder" }, names.map((name) => h("option", { value: name }, name)));
    return [
      h("div", { class: "field" }, h("label", { for: "build-folder" }, "Folder of the application"), select,
        h("p", { class: "quiet" }, "Supply a compiled WebAssembly component. Building a package never runs Cargo or application source.")),
      buttons(
        button("Build package", () => build(select.value), "primary"),
        button("Check the folder", () => check(`Checking ${select.value}`, "inspect-folder", select.value))),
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
