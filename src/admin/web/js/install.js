// The review before anything is installed, and its confirmation. One way for
// catalogues, files, updates, downgrades and Tor.

import { bytes, changed, count, h, notice, openDialog, quoted, run } from "./core.js";

const CONSENTS = {
  unverified: "I trust this package although nobody signed it. RustHost cannot tell who made it or whether it was changed.",
  "reuse-data": "It may use the settings and state that another publisher's plugin may have left.",
  downgrade: "I accept the risks of an older version.",
};

const change = (item) => {
  if (item.change.update) return `Update from ${item.change.update.from} to ${item.version}`;
  if (item.change.downgrade) return `Downgrade from ${item.change.downgrade.from} to ${item.version}`;
  return item.change === "reinstall" ? `Install ${item.version} again` : `Install ${item.version}`;
};

const list = (items) => h("ul", { class: "items" }, items);
const point = (text, sub) => h("li", {}, text, sub && h("span", { class: "sub" }, sub));

export const install = (activity, type, data) => activity.only(() => proceed(activity, type, data));

const discard = (plan) => run("discard", { plan }).catch(() => {});

// Prepare, let the operator decide, and install. `activity` shows the progress.
export async function proceed(activity, type, data) {
  let extra = {};
  let replaced = null;
  for (;;) {
    let prepared;
    try {
      prepared = await activity.run("Checking packages", type, data && { ...data, ...extra }, ["not-trusted", "not-found"]);
    } catch (error) {
      if (error.code === "not-found") {
        const isCurrent = /is the newest version known/.test(error.message);
        activity.show(isCurrent ? "good" : "error", error.message);
        return;
      }
      const canName = (type === "prepare-upload" || type === "prepare-found") && /unknown publisher/.test(error.message);
      const key = canName ? await askForKey(error.message) : null;
      if (!key) {
        activity.show("error", canName ? "Nothing was installed." : error.message);
        return;
      }
      extra = { ...extra, trust_key: key };
      continue;
    } finally {
      // Not before: an uploaded file goes with its last plan.
      if (replaced) discard(replaced);
      replaced = null;
    }
    if (!prepared) return;
    const answer = await review(prepared, Boolean(data && type !== "prepare-tor"), extra.with ?? []);
    if (!answer) {
      discard(prepared.plan.id);
      return;
    }
    if (answer.again) {
      replaced = prepared.plan.id;
      extra = { ...extra, with: answer.again };
      continue;
    }
    const results = await activity.run("Installing", "commit", { plan: prepared.plan.id, ...answer.commit });
    if (results) report(activity, results, prepared.plan);
    changed();
    return results?.length > 0 && results.every((result) => !result.error);
  }
}

function report(activity, results, { items }) {
  const nameOf = ({ id }) => items.find((item) => item.id === id)?.name ?? id;
  const failed = results.some((result) => result.error);
  const partly = results.some((result) => result.note);
  activity.show(failed ? "error" : partly ? "warning" : "good", list(results.map((result) => point(
    result.error ? `${nameOf(result)} ${result.version} was not installed.` : `${nameOf(result)} ${result.version} is installed${result.enabled ? " and on" : " and off"}.`,
    result.error?.message ?? result.note))));
}

export async function askForKey(message) {
  const input = h("input", { id: "trust-key", autocomplete: "off", spellcheck: "false", "aria-describedby": "trust-key-help" });
  const answer = await openDialog("Unknown publisher", [
    notice("warning", message),
    h("div", { class: "field wide" }, h("label", { for: "trust-key" }, "Full public key of the publisher"), input,
      h("p", { class: "quiet", id: "trust-key-help" }, "Get it from the publisher directly, not from where you got the file. RustHost then checks that the file was signed with it.")),
  ], [{ text: "Cancel", value: null }, { text: "Check the signature", kind: "primary", value: () => input.value.trim(), ready: () => input.value.trim() !== "" }]);
  return answer || null;
}

function review({ plan, consents }, canAdd, chosen) {
  const needed = [...new Set(consents.flat())];
  const accepted = new Map();
  const withheld = new Map();
  const added = new Map();
  const isNew = plan.items.some((item) => item.change === "install");
  const enable = h("input", { type: "checkbox", id: "enable-new", checked: true });
  const isBlocked = plan.items.some((item) => item.rejected_settings.length > 0);
  const planned = new Set(plan.items.map((item) => item.id));

  const optional = plan.dependencies.filter((need) => !need.required && need.state === "available" && !planned.has(need.id));
  const dependencies = plan.dependencies.map((need) => {
    const box = canAdd && optional.includes(need) && h("input", { type: "checkbox", checked: chosen.includes(need.id) });
    if (box) added.set(need.id, box);
    const text = [
      h("span", {}, h("strong", {}, need.id), ` ${need.requirement}, ${need.required ? "required" : "optional"} for ${need.by}`),
      need.publisher && h("span", { class: "sub" }, "Publisher for calls ", h("code", {}, need.publisher)),
      h("span", { class: "sub" }, quoted(need.reason)),
      h("span", { class: "sub" }, [need.state, need.version && `version ${need.version}`, need.source && `from ${need.source}`, need.size !== null && bytes(need.size)].filter(Boolean).join(", ")),
    ];
    return h("li", {}, box ? h("label", { class: "check" }, box, h("span", {}, text)) : text);
  });

  // What was asked for comes last in the plan and first here.
  const shared = plan.items[0].warnings.filter((text) => plan.items.every((item) => item.warnings.includes(text)));
  const packages = [...plan.items].reverse().map((item) => h("div", { class: "package" },
    h("h3", {}, `${item.name}: ${change(item)}`),
    h("p", { class: "quiet" }, quoted(item.description)),
    ...item.warnings.filter((text) => !shared.includes(text)).map((text) => notice("warning", text)),
    item.rejected_settings.length > 0 && notice("error", `This version does not accept these saved settings. Change or reset them first: ${item.rejected_settings.join(", ")}`),
    h("p", {}, `Made by: ${item.trust}`),
    item.publisher && h("p", { class: "quiet" }, "Signed with ", h("code", {}, item.publisher)),
    h("p", { class: "quiet" }, `From ${item.source}, ${bytes(item.size)} on disk, for ${item.target}, ${item.lifecycle === "persistent" ? "runs all the time" : "runs only for a job"}`),
    (item.operations.length > 0 || item.host.length > 0 || item.calls.length > 0) && h("h4", {}, "What it may do"),
    list([
      ...item.operations.map((operation) => point([`${operation.permission} [${operation.id}]`, operation.new && item.change !== "install" && [" ", h("span", { class: "badge accent" }, "New")]], quoted(operation.summary))),
      ...item.host.filter((host) => host.required).map((host) => point(quoted(host.reason), `Service of RustHost: ${host.capability}`)),
      ...item.calls.map((call) => point(`Use ${call} of another plugin`)),
    ]),
    item.host.filter((host) => !host.required).map((host) => {
      const box = h("input", { type: "checkbox", checked: true });
      withheld.set(host.capability, box);
      return h("label", { class: "check" }, box, h("span", {}, `Allow: ${quoted(host.reason)}`, h("span", { class: "sub" }, `Optional service of RustHost: ${host.capability}`)));
    }),
    item.affected.length > 0 && [h("h4", {}, "Plugins that use it"), list(item.affected.map((other) =>
      point(`${other.id} needs ${other.requirement}`, other.fits ? "The older version fits." : "The older version does not fit. It may stop working.")))],
    item.notes && h("details", { class: "plain" }, h("summary", {}, "What's new"), h("p", { class: "notes" }, item.notes))));

  const isDowngrade = needed.includes("downgrade");
  const isUpdate = plan.items.every((item) => item.change.update);
  const many = plan.items.length > 1;
  const word = isDowngrade ? "Downgrade" : isUpdate ? "Update" : many ? "Install with dependencies" : "Install";
  const content = [
    ...shared.map((text) => notice("warning", text)),
    ...packages,
    dependencies.length > 0 && h("h4", {}, "Plugins it works with"),
    dependencies.length > 0 && list(dependencies),
    needed.length > 0 && h("h4", {}, "Please confirm"),
    ...needed.map((consent) => {
      const box = h("input", { type: "checkbox" });
      accepted.set(consent, box);
      return h("label", { class: "check" }, box, h("span", {}, CONSENTS[consent] ?? consent));
    }),
    isNew && h("label", { class: "check" }, enable, h("span", {}, "Switch it on after installing")),
    many && h("p", { class: "quiet" }, `${count(plan.items.length, "package", "packages")}, ${bytes(plan.items.reduce((sum, item) => sum + item.size, 0))} on disk together.`),
  ].filter(Boolean);
  // Those chosen before are part of the plan and have no box any more.
  const wanted = () => [...chosen.filter((id) => !added.has(id)), ...[...added].filter(([, box]) => box.checked).map(([id]) => id)];
  const hasNewWish = () => [...added].some(([, box]) => box.checked);
  const hint = h("p", { class: "quiet", role: "status" });
  for (const box of added.values()) {
    box.addEventListener("change", () => { hint.textContent = hasNewWish() ? "Download the chosen plugins to review them too." : ""; });
  }
  if (added.size) content.push(hint);
  const isReady = () => !isBlocked && [...accepted.values()].every((box) => box.checked) && !hasNewWish();
  return openDialog(`${word}: ${plan.items[plan.items.length - 1]?.name ?? "package"}`, content, [
    { text: "Cancel", value: null },
    ...(added.size ? [{ text: "Download the chosen plugins", value: () => ({ again: wanted() }), ready: hasNewWish }] : []),
    {
      text: word,
      kind: isDowngrade ? "danger" : "primary",
      ready: isReady,
      value: () => ({
        commit: {
          enable: enable.checked,
          accept: needed,
          without: [...withheld].filter(([, box]) => !box.checked).map(([capability]) => capability),
        },
      }),
    },
  ]);
}
