// A worker owns at most one submission. Keep polling after cancel so a job
// that won the race still counts as a success. Never resubmit a lost request.
const explanations = new Map(Object.entries({
  "not-installed": "The host reports this plugin is missing. Install it and review the app grant.",
  disabled: "The plugin is disabled. Enable it in administration.",
  "not-approved": "No grant for this operation. Check installation and review application permissions.",
  incompatible: "Check the plugin version, publisher and compatibility in administration.",
  unavailable: "The plugin is unavailable. Check its health and limits.",
  "unknown-operation": "The provider does not offer this operation.",
  "unsupported-input": "Unsupported or damaged input. Try the included sample.",
  "invalid-arguments": "Check the selected parameters and input type.",
  "rate-limit": "The local submission limit was reached. Wait a minute.",
  "limit-exceeded": "A file, storage or processing limit was reached.",
  "queue-full": "The host queue is full. Let existing jobs finish.",
  "timed-out": "The job exceeded its host deadline.",
  "plugin-crashed": "The worker stopped unexpectedly. Check plugin health.",
  "host-restarted": "The host restarted during processing.",
  "not-found": "This result expired or belongs to another browser session.",
  "session-changed": "The browser session changed. Reload before submitting.",
  "invalid-result": "The plugin response did not match the expected output.",
  "rusthost-search.index-missing": "Run Update to seed the sample index first.",
  network: "Connection lost. Work may still be running. Check administration.",
  "poll-limit": "Stopped waiting for a final status. Check administration.",
  "local-file": "Choose one nonempty file within the size limit.",
  sample: "The local sample could not be loaded."
}));

export function explain(code) {
  return explanations.get(code) ?? "Check the plugin settings, input and operator diagnostics.";
}

export async function request(path, token, body) {
  let response;
  try {
    response = await fetch(path, {
      method: token ? "POST" : "GET", body, redirect: "error", mode: "same-origin",
      headers: token ? {"X-CSRF-Token": token} : {}, signal: AbortSignal.timeout(30000)
    });
    const data = await response.json();
    if (response.ok) return data;
    throw new Error(data.code || "http-" + response.status, {cause: "refused"});
  } catch (error) {
    if (!response) throw new Error("network");
    if (error instanceof SyntaxError) throw new Error("http-" + response.status);
    throw error;
  }
}

export async function execute(form, token, run, update) {
  const started = performance.now();
  const elapsed = () => performance.now() - started;
  let path;
  let cancelError;
  let sent = false;
  try {
    const receipt = await request("/runs", token, form);
    if (receipt.state === "succeeded") return {...receipt, ms: elapsed()};
    if (!/^\d+$/.test(receipt.id)) throw new Error("invalid-result");
    path = "/runs/" + receipt.id;
    for (let poll = 0; poll < 900; poll++) {
      let data;
      if (run.stop.signal.aborted && !sent) {
        sent = true;
        try {
          data = await request(path + "/cancel", token);
        } catch (error) {
          cancelError = error.message;
        }
      }
      data ??= await request(path);
      if (["succeeded", "cancelled", "failed"].includes(data.state)) {
        return {...data, path, cancelError, ms: elapsed()};
      }
      if (!["queued", "running"].includes(data.state)) throw new Error("invalid-result");
      update(data, cancelError);
      await pause(poll < 10 ? 350 : 1000, sent ? null : run.stop.signal);
    }
    throw new Error("poll-limit");
  } catch (error) {
    // Unknown outcomes cannot free a slot for another submission.
    const unknown = !!path || error.cause !== "refused";
    if (unknown) run.halted = true;
    const outcome = unknown ? "unknown" : run.immediate ? "failed" : "refused";
    return {state: "failed", outcome, code: error.message, cancelError, ms: elapsed()};
  }
}

function pause(ms, signal) {
  return new Promise(resolve => {
    if (signal?.aborted) return resolve();
    const timer = setTimeout(wake, ms);
    function wake() {
      clearTimeout(timer);
      signal?.removeEventListener("abort", wake);
      resolve();
    }
    signal?.addEventListener("abort", wake);
  });
}

export function newRun(immediate) {
  return {stop: new AbortController(), halted: false, immediate};
}

export function describe(data) {
  const progress = Number.isFinite(data.fraction) ? Math.round(data.fraction * 100) + "%" : "";
  return [data.state, data.stage, progress].filter(Boolean).join(" · ");
}

export async function stress(panel, form, token, run, operation, count, concurrency, status) {
  const stats = panel.querySelector(".stats");
  const recent = panel.querySelector(".recent");
  const active = new Map();
  const causes = new Map();
  const totals = {succeeded: 0, failed: 0, cancelled: 0, refused: 0, unknown: 0};
  let submitted = 0;
  let latency = 0;
  const start = performance.now();
  stats.hidden = false;
  stats.querySelector("h3").textContent = operation;
  const bar = stats.querySelector("progress");
  bar.max = count;

  function report() {
    const elapsed = (performance.now() - start) / 1000;
    const done = totals.succeeded + totals.failed + totals.cancelled;
    bar.value = done + totals.refused + totals.unknown;
    const metrics = {
      Requested: count, Completed: done, Succeeded: totals.succeeded, Failed: totals.failed,
      Cancelled: totals.cancelled, Refused: totals.refused, Unknown: totals.unknown,
      Unsent: count - submitted, "Requested concurrency": concurrency,
      Elapsed: elapsed.toFixed(1) + " s",
      "Success/s": elapsed ? (totals.succeeded / elapsed).toFixed(2) : "—",
      "Mean end-to-end": done ? Math.round(latency / done) + " ms" : "—"
    };
    stats.querySelector("dl").replaceChildren(...Object.entries(metrics).map(([key, value]) => {
      const group = document.createElement("div");
      const title = document.createElement("dt");
      const number = document.createElement("dd");
      title.textContent = key;
      number.textContent = value;
      group.append(title, number);
      return group;
    }));
    stats.querySelector(".queue").textContent = [...active.values()].join(" · ");
    stats.querySelector(".failures").textContent = [...causes].map(([cause, n]) =>
      n + " × " + cause).join(" / ");
  }

  async function worker() {
    while (submitted < count && !run.stop.signal.aborted && !run.halted) {
      const number = ++submitted;
      active.set(number, "#" + number + " submitting");
      report();
      const data = await execute(form, token, run, (live, cancelError) => {
        active.set(number, "#" + number + " " + describe(live) + (cancelError ? " · cancel failed " + cancelError : ""));
      });
      active.delete(number);
      const outcome = data.outcome || data.state;
      totals[outcome]++;
      if (outcome !== "refused" && outcome !== "unknown") latency += data.ms;
      function record(reason, code) {
        const cause = reason + " · " + code + " — " + explain(code);
        causes.set(cause, (causes.get(cause) || 0) + 1);
        const entry = document.createElement("li");
        entry.textContent = operation + " #" + number + " · " + cause;
        const history = recent.querySelector("ol");
        history.prepend(entry);
        if (history.children.length > 5) history.lastChild.remove();
        recent.hidden = false;
      }
      if (data.state === "failed") record(outcome, data.code || "internal");
      if (data.cancelError) record("cancel failed", data.cancelError);
      status(data);
    }
  }

  const timer = setInterval(report, 250);
  try {
    await Promise.all(Array.from({length: Math.min(concurrency, count)}, worker));
  } finally {
    clearInterval(timer);
    report();
  }
  const end = run.halted ? "Tracking stopped" : run.stop.signal.aborted ? "Stopped" : "Complete";
  stats.querySelector("h3").textContent = operation + " · " + end;
}
