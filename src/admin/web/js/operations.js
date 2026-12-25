// Actions that run although no section of this page waits for them: after a
// reload, after a lost connection, or because another tab started them.

import { Activity, byId, changed, follow, h, operations, quoted, sentence } from "./core.js";

const lines = new Map();

const point = (text) => h("li", {}, text);

// An action can succeed as a whole and fail for some of its parts.
function outcome(title, result) {
  const parts = Array.isArray(result) ? result.filter((part) => part?.error) : [];
  if (parts.length) {
    return ["error", h("div", {}, h("p", {}, `${title}: not everything worked.`),
      h("ul", { class: "items" }, parts.map((part) => point(`${part.id ?? part.source}: ${sentence(part.error.message)}`))))];
  }
  if (result?.plan) return ["warning", `${title}: done, but nothing was installed or changed. Start it again to see the review and to decide.`];
  return ["good", `${title}: done.`];
}

async function adopt(operation) {
  const target = h("div", { class: "activity" });
  byId("operations").append(target);
  const activity = new Activity(target);
  lines.set(operation.id, activity);
  const title = operation.subject ? `${operation.title}, ${operation.subject}` : operation.title;
  activity.progress(title, operation);
  let shown;
  try {
    // The status has no result.
    shown = outcome(title, await follow({ ...operation, is_finished: false }, (state) => activity.progress(title, state)));
  } catch (error) {
    if (error.code === "signed-out") return;
    // The next status brings it back.
    if (error.code === "offline") target.remove();
    const text = operation.lane === "job" ? quoted(error.message) : sentence(error.message);
    shown = error.code === "cancelled" ? ["good", `${title}: cancelled.`] : ["error", `${title}: ${text}`];
  }
  if (lines.get(operation.id) === activity) lines.delete(operation.id);
  if (!target.isConnected) return;
  activity.show(...shown);
  changed();
}

export function update(list) {
  for (const operation of list) {
    const { id } = operation;
    const isMissed = operations.unfinished.has(id) || id > operations.unsure;
    const isOther = !operations.watched.has(id) && !operations.done.has(id) && !lines.has(id);
    // An action that is starting could be this one.
    if (isOther && operations.starting === 0 && (!operation.is_finished || isMissed)) adopt(operation);
    operations.latest = Math.max(operations.latest, id);
  }
  // Too old for the server to know how they ended.
  const known = new Set(list.map((operation) => operation.id));
  for (const id of operations.unfinished) if (!known.has(id) && !operations.watched.has(id)) operations.unfinished.delete(id);
}

export function renew() {
  lines.clear();
  byId("operations").replaceChildren();
}
