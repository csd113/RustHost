// The review before anything is installed, and its confirmation. One way for
// catalogues, files, updates, downgrades and Tor.

import { bytes, changed, count, h, notice, openDialog, quoted, run, sentence } from "./core.js";

const CONSENTS = {
  unverified: "I trust each unsigned package listed above. RustHost can’t verify who published these files or rule out tampering.",
  "reuse-data": "I trust the affected plugins to reuse the saved settings, secrets and state described above.",
  downgrade: "I accept the risk of data loss from downgrading.",
};

const change = (item) => {
  if (item.change.update) return `Update from ${item.change.update.from} to ${item.version}`;
  if (item.change.downgrade) return `Downgrade from ${item.change.downgrade.from} to ${item.version}`;
  return item.change === "reinstall" ? `Reinstall ${item.version}` : `Install ${item.version}`;
};

const list = (items) => h("ul", { class: "items" }, items);
const point = (text, sub) => h("li", {}, text, sub && h("span", { class: "sub" }, sub));

export function operationInfo(operation) {
  return [
    quoted(operation.summary),
    ...operation.inputs.map((slot) => `Input · ${slot}`),
    ...operation.outputs.map((slot) => `Output · ${slot}`),
  ].join(" · ");
}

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
      // Preparation can change the catalogue even if it fails or review is cancelled.
      if (type === "prepare-tor" || data?.refresh) changed();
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
    result.error ? `${nameOf(result)} ${result.version} was not installed.` : `${nameOf(result)} ${result.version} is installed${result.enabled ? " and enabled" : " and disabled"}.`,
    result.error?.message ?? result.note))));
}

export async function askForKey(message) {
  const input = h("input", { id: "trust-key", autocomplete: "off", spellcheck: "false", "aria-describedby": "trust-key-help" });
  const answer = await openDialog("Unknown publisher", [
    notice("warning", message),
    h("div", { class: "field wide" }, h("label", { for: "trust-key" }, "Publisher’s full public key"), input,
      h("p", { class: "quiet", id: "trust-key-help" }, "Get the key directly from the publisher through a separate, trusted channel. Compare the entire key. The short key ID alone can’t verify a signature.")),
  ], [{ text: "Cancel", value: null }, { text: "Verify signature", kind: "primary", value: () => input.value.trim(), ready: () => input.value.trim() !== "" }]);
  return answer || null;
}

function review({ plan, consents }, canAdd, chosen) {
  const needed = [...new Set(consents.flat())];
  const accepted = new Map();
  const withheld = [];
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
      need.publisher && h("span", { class: "sub" }, "Required publisher ", h("code", {}, need.publisher)),
      h("span", { class: "sub" }, quoted(need.reason)),
      h("span", { class: "sub" }, [need.state, need.version && `version ${need.version}`, need.source && `from ${need.source}`, need.size !== null && bytes(need.size)].filter(Boolean).join(", ")),
    ];
    return h("li", {}, box ? h("label", { class: "check" }, box, h("span", {}, text)) : text);
  });

  // What was asked for comes last in the plan and first here.
  const many = plan.items.length > 1;
  const shared = plan.items[0].warnings.filter((text) => plan.items.every((item) => item.warnings.includes(text)));
  const packages = [...plan.items].reverse().map((item) => h("div", { class: "package" },
    h("h3", {}, many ? `${item.name}: ${change(item)}` : item.change === "install" ? `Version ${item.version}` : change(item)),
    h("p", { class: "quiet" }, quoted(item.description)),
    ...item.warnings.filter((text) => !shared.includes(text)).map((text) => notice("warning", text)),
    item.rejected_settings.length > 0 && notice("error", `Change or reset these incompatible settings before installing: ${item.rejected_settings.join(", ")}`),
    h("p", {}, sentence(item.trust)),
    item.publisher && h("p", { class: "quiet" }, "Signing key ", h("code", {}, item.publisher)),
    h("p", { class: "quiet" }, `${item.source} · ${bytes(item.size)} on disk · ${item.target} · ${item.lifecycle === "persistent" ? "Runs continuously" : "Runs on demand"}`),
    (item.operations.length > 0 || item.host.length > 0 || item.calls.length > 0) && h("h4", {}, "Permissions and operations"),
    list([
      ...item.operations.map((operation) => point([`${operation.permission} [${operation.id}]`, operation.new && item.change !== "install" && [" ", h("span", { class: "badge accent" }, "New")]], operationInfo(operation))),
      ...item.host.filter((host) => host.required).map((host) => point(quoted(host.reason), `Required RustHost service: ${host.capability}`)),
      ...item.calls.map((call) => point(`Call ${call} on another plugin`)),
    ]),
    item.host.filter((host) => !host.required).map((host) => {
      const box = h("input", { type: "checkbox", checked: !item.withheld.includes(host.capability) });
      withheld.push([host.capability, box]);
      return h("label", { class: "check" }, box, h("span", {}, `Allow: ${quoted(host.reason)}`, h("span", { class: "sub" }, `Optional RustHost service: ${host.capability}`)));
    }),
    item.affected.length > 0 && [h("h4", {}, "Plugins that use it"), list(item.affected.map((other) =>
      point(`${other.id}${other.enabled ? "" : " (disabled)"} · ${other.required ? "required" : "optional"} · ${other.requirement}`,
        other.fits ? "Compatible. Calls may be interrupted during the change." : "Incompatible. This plugin will lose a feature.")))],
    item.notes && h("details", { class: "plain" }, h("summary", {}, "What's new"), h("p", { class: "notes" }, item.notes))));

  const isDowngrade = needed.includes("downgrade");
  const isUpdate = plan.items.every((item) => item.change.update);
  const word = isDowngrade ? "Downgrade" : isUpdate ? "Update" : many ? "Install all" : "Install";
  const content = [
    ...shared.map((text) => notice("warning", text)),
    ...packages,
    dependencies.length > 0 && h("h4", {}, "Plugin dependencies"),
    dependencies.length > 0 && list(dependencies),
    needed.length > 0 && h("h4", {}, "Confirmation"),
    ...needed.map((consent) => {
      const box = h("input", { type: "checkbox" });
      accepted.set(consent, box);
      return h("label", { class: "check" }, box, h("span", {}, CONSENTS[consent] ?? consent));
    }),
    isNew && h("label", { class: "check" }, enable, h("span", {}, "Enable new plugins after installation")),
    many && h("p", { class: "quiet" }, `${count(plan.items.length, "package", "packages")}, ${bytes(plan.items.reduce((sum, item) => sum + item.size, 0))} total on disk.`),
  ].filter(Boolean);
  // Those chosen before are part of the plan and have no box any more.
  const wanted = () => [...chosen.filter((id) => !added.has(id)), ...[...added].filter(([, box]) => box.checked).map(([id]) => id)];
  const hasNewWish = () => [...added].some(([, box]) => box.checked);
  const hint = h("p", { class: "quiet", role: "status" });
  for (const box of added.values()) {
    box.addEventListener("change", () => { hint.textContent = hasNewWish() ? "Download the selected plugins to review their permissions." : ""; });
  }
  if (added.size) content.push(hint);
  const isReady = () => !isBlocked && [...accepted.values()].every((box) => box.checked) && !hasNewWish();
  return openDialog(many ? "Review plugins" : `${word} ${plan.items[plan.items.length - 1]?.name ?? "package"}`, content, [
    { text: "Cancel", value: null },
    ...(added.size ? [{ text: "Download selected", value: () => ({ again: wanted() }), ready: hasNewWish }] : []),
    {
      text: word,
      kind: isDowngrade ? "danger" : "primary",
      ready: isReady,
      value: () => ({
        commit: {
          enable: enable.checked,
          accept: needed,
          without: withheld.filter(([, box]) => !box.checked).map(([capability]) => capability),
        },
      }),
    },
  ]);
}
