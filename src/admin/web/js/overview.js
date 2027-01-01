// What the instance is doing: facts, charts, storage and jobs.

import { Activity, button, byId, bytes, changed, count, date, draw, duration, facts, h, icon, quoted, run, state, svg } from "./core.js";

const WINDOW = 300;
const WIDTH = 440;
const HEIGHT = 144;
const EDGE = { left: 44, right: 8, top: 10, bottom: 20 };

const LISTENER_KINDS = { listening: "good", failed: "error", starting: "warning", stopping: "warning" };

export const TOR_STATES = {
  "not-installed": ["", "Not installed"],
  disabled: ["", "Off"],
  stopped: ["", "Stopped"],
  starting: ["warning", "Starting"],
  bootstrapping: ["warning", "Connecting to Tor"],
  publishing: ["warning", "Publishing the address"],
  published: ["good", "Published (plugin report)"],
  reconnecting: ["warning", "Reconnecting"],
  running: ["", "Running, publication unconfirmed"],
  stopping: ["warning", "Temporarily unavailable"],
  failed: ["error", "Failed"],
};

// A reading that has never been taken, or that is too old to trust.
export function age(reading, limit = 20) {
  if (!reading) return "Waiting for data.";
  if (reading.problem) return reading.value ? `Last update ${duration(reading.age)} ago. ${reading.problem}` : reading.problem;
  return reading.age > limit ? `Last update ${duration(reading.age)} ago.` : null;
}

function listener({ name, state: label, url, address, problem }) {
  const text = { off: "Off in settings", listening: `Listening on ${address}` }[label] ?? label[0].toUpperCase() + label.slice(1);
  return [name, state(LISTENER_KINDS[label], text), problem && h("span", { class: "quiet" }, problem), name === "HTTPS" && url && h("span", { class: "quiet" }, h("a", { href: url, target: "_blank", rel: "noreferrer" }, url))];
}

function drawFacts(status) {
  const { tor, site, certificate } = status;
  const shown = {
    ready: status.ready, listeners: status.listeners, site, url: status.site_url, certificate, version: status.version,
    tor: tor?.value?.state, torAge: age(tor),
  };
  draw(byId("overview-facts"), shown, () => {
    const [torKind, torLabel] = TOR_STATES[tor?.value?.state] ?? ["", "Waiting for data"];
    return facts([
      ["Website", status.site_url
        ? h("a", { href: status.site_url, target: "_blank", rel: "noreferrer" }, status.site_url)
        : "No local address", h("span", { class: "quiet" }, "RustHost doesn’t check access from other computers.")],
      ["Site folder", site ? `${count(site.files, "file", "files")}, ${bytes(site.bytes)}${site.partial ? " (partial)" : ""}` : "Waiting for data"],
      ...status.listeners.map(listener),
      ["Tor", state(torKind, torLabel), shown.torAge && h("span", { class: "quiet" }, shown.torAge)],
      ["Certificate", certificate
        ? [certificate.kind === "manual" ? "Manually configured" : "Self-signed (development)", h("span", { class: "quiet" }, certificate.expires ? `Valid until ${date(certificate.expires)}` : "Expiry date unknown")]
        : "No certificate information"],
      ["Uptime", h("span", { id: "uptime" })],
      ["Requests", h("span", { id: "requests" })],
    ]);
  });
  // These change all the time and must not disturb the rest.
  const write = (id, text) => { if (byId(id).textContent !== text) byId(id).textContent = text; };
  write("uptime", duration(status.uptime));
  write("requests", `${status.requests.toLocaleString()} answered, ${count(status.errors, "error", "errors")}`);
}

// One value over the last five minutes.
class Chart {
  constructor(target, { title, note, index, format, least }) {
    Object.assign(this, { title, index, format, least });
    this.now = h("p", { class: "chart-now numbers" });
    this.plot = svg("svg", { viewBox: `0 0 ${WIDTH} ${HEIGHT}`, role: "img", tabindex: "0", preserveAspectRatio: "none" });
    this.tip = h("div", { class: "tip numbers", hidden: true });
    this.spoken = h("p", { class: "visually-hidden", role: "status" });
    this.table = h("div", { class: "table-scroll", tabindex: "0", role: "region", "aria-label": `${title}, values` });
    this.details = h("details", { class: "plain quiet", ontoggle: () => this.fillTable() }, h("summary", {}, "Show data table"), this.table);
    target.append(h("div", { class: "chart-head" }, h("figcaption", {}, title, note && h("span", { class: "quiet" }, ` ${note}`)), this.now), h("div", { class: "plot" }, this.plot, this.tip), this.spoken, this.details);
    this.plot.addEventListener("pointermove", (event) => this.pointAt(event));
    this.plot.addEventListener("pointerleave", () => this.choose(null));
    this.plot.addEventListener("blur", () => this.choose(null));
    this.plot.addEventListener("keydown", (event) => {
      const step = { ArrowLeft: -1, ArrowRight: 1 }[event.key];
      if (!step || !this.points.length) return;
      event.preventDefault();
      const current = this.points.findIndex((point) => point === this.chosen);
      const next = current < 0 ? this.points.length - 1 : Math.min(Math.max(current + step, 0), this.points.length - 1);
      this.choose(this.points[next]);
      this.spoken.textContent = this.tip.textContent;
    });
    new ResizeObserver(([entry]) => {
      this.width = Math.max(Math.round(entry.contentRect.width), 160);
      this.render();
    }).observe(this.plot);
    this.width = WIDTH;
    this.points = [];
    this.samples = [];
  }

  update({ interval, samples, failed }) {
    this.gap = interval * 3;
    this.failed = failed;
    this.started = samples.length > 0;
    this.samples = samples.filter(([age]) => age <= WINDOW);
    this.render();
    if (this.details.open) this.fillTable();
  }

  render() {
    const values = this.samples.map((sample) => sample[this.index]).filter((value) => value !== null);
    const top = scale(Math.max(this.least, ...values));
    const right = this.width - EDGE.right;
    const bottom = HEIGHT - EDGE.bottom;
    const x = (age) => right - (age / WINDOW) * (right - EDGE.left);
    const y = (value) => bottom - (value / top) * (bottom - EDGE.top);
    // A time without a value is a gap, not a zero.
    this.points = [];
    let path = "";
    let last = null;
    for (const sample of this.samples) {
      const value = sample[this.index];
      if (value === null) { last = null; continue; }
      const point = { x: x(sample[0]), y: y(value), age: sample[0], value };
      path += `${last !== null && last - sample[0] <= this.gap ? "L" : "M"}${point.x.toFixed(1)} ${point.y.toFixed(1)}`;
      last = sample[0];
      this.points.push(point);
    }
    const lines = [0, 0.5, 1].map((part) => svg("g", {},
      svg("line", { class: "grid", x1: EDGE.left, x2: right, y1: y(top * part), y2: y(top * part) }),
      svg("text", { x: EDGE.left - 6, y: y(top * part) + 4, "text-anchor": "end" }, this.format(top * part, ""))));
    const sample = this.samples.at(-1);
    const latest = !this.failed && sample && sample[0] <= this.gap ? sample[this.index] : null;
    const peak = values.length ? Math.max(...values) : null;
    const waiting = !this.failed && (!this.started || (this.samples.length === 1 && sample[0] <= this.gap));
    const current = latest !== null ? `Latest ${this.format(latest)}`
      : waiting ? "Measuring…" : "Current reading unavailable";
    this.now.textContent = peak === null ? current : `${current}, peak ${this.format(peak)}`;
    this.plot.setAttribute("viewBox", `0 0 ${this.width} ${HEIGHT}`);
    this.plot.setAttribute("aria-label", `${this.title} during the last five minutes. ${this.now.textContent}. Use the left and right arrow keys to read each value.`);
    this.cursor = svg("g", {});
    this.plot.replaceChildren(...lines,
      svg("text", { x: EDGE.left, y: HEIGHT - 5 }, "5 min ago"),
      svg("text", { x: right, y: HEIGHT - 5, "text-anchor": "end" }, "now"),
      svg("path", { class: "series", d: path || "M0 0" }),
      // A line needs two values. The newest one is a point as well.
      ...this.points.slice(-1).map((point) => svg("circle", { class: "point", cx: point.x, cy: point.y, r: 3.5 })), this.cursor);
    if (this.chosen) this.choose(this.points.reduce((best, point) => (!best || Math.abs(point.x - this.chosen.x) < Math.abs(best.x - this.chosen.x) ? point : best), null));
  }

  pointAt(event) {
    const box = this.plot.getBoundingClientRect();
    const at = ((event.clientX - box.left) / box.width) * this.width;
    this.choose(this.points.reduce((best, point) => (!best || Math.abs(point.x - at) < Math.abs(best.x - at) ? point : best), null));
  }

  choose(point) {
    this.chosen = point;
    this.tip.hidden = !point;
    this.cursor.replaceChildren();
    if (!point) return;
    this.cursor.append(
      svg("line", { class: "cross", x1: point.x, x2: point.x, y1: EDGE.top, y2: HEIGHT - EDGE.bottom }),
      svg("circle", { class: "point", cx: point.x, cy: point.y, r: 4 }));
    this.tip.textContent = `${this.format(point.value)}, ${Math.round(point.age)} s ago`;
    const width = this.tip.offsetWidth;
    this.tip.style.left = `${Math.min(Math.max(point.x - width / 2, 0), this.width - width)}px`;
  }

  fillTable() {
    if (!this.details.open) return;
    const rows = this.points.filter((_, index) => (this.points.length - 1 - index) % 5 === 0).reverse();
    this.table.replaceChildren(h("table", {},
      h("thead", {}, h("tr", {}, h("th", { scope: "col" }, "Seconds ago"), h("th", { scope: "col" }, this.title))),
      h("tbody", {}, rows.map((point) => h("tr", {}, h("td", {}, Math.round(point.age)), h("td", {}, this.format(point.value)))))));
  }
}

// The next round number above `value`.
function scale(value) {
  const power = 10 ** Math.floor(Math.log10(value));
  return [1, 2, 5, 10].map((step) => step * power).find((step) => step >= value) ?? value;
}

const cpu = new Chart(byId("cpu-chart"), { title: "CPU", note: "100% is one core", index: 1, least: 5, format: (value) => `${value.toFixed(value < 10 && value > 0 ? 1 : 0)}%` });
const memory = new Chart(byId("memory-chart"), { title: "Memory (MiB)", index: 2, least: 1, format: (value, unit = " MiB") => `${value.toFixed(value < 10 && value > 0 ? 1 : 0)}${unit}` });

const size = (measured) => (measured ? `${measured.all ? "" : "At least "}${bytes(measured.bytes)}` : "Could not be measured");

function drawStorage(reading) {
  draw(byId("storage"), [reading?.value, reading?.problem, reading && Math.floor(reading.age / 60)], () => {
    if (!reading?.value) return h("p", { class: "quiet" }, reading?.problem ?? "Measuring…");
    const { available, total, app, plugins, arti_cache } = reading.value;
    return facts([
      ["Disk", total === null ? "Free space unavailable" : `${bytes(available)} free of ${bytes(total)}`],
      ["Plugins", size(plugins)],
      ["Arti cache", size(arti_cache), h("span", { class: "quiet" }, "Included in Plugins. Excludes onion identity and other Tor state.")],
      app && ["Application database", bytes(app.database)],
      app && ["Application files", size(app.files), h("span", { class: "quiet" }, "Includes uploads")],
      ["Measured", reading.age < 60 ? "Less than a minute ago" : `${duration(reading.age)} ago`, h("span", { class: "quiet" }, "Updated every minute while an administrator is signed in")],
    ]);
  });
}

const JOB_STATES = { queued: ["", "Queued"], running: ["good", "Running"], succeeded: ["good", "Completed"], failed: ["error", "Failed"], cancelled: ["", "Cancelled"] };

const SHOWN_JOBS = 20;
const jobRows = new Map();
let newest = 0;

function drawJobs(reading) {
  // The newest come first.
  const jobs = reading?.value ?? [];
  const shown = jobs.slice(0, SHOWN_JOBS);
  for (const id of jobRows.keys()) if (!shown.some((job) => job.id === id)) jobRows.delete(id);
  newest = jobs[0]?.id ?? 0;
  for (const job of shown) {
    if (!jobRows.has(job.id)) jobRows.set(job.id, new JobRow(job.id));
    jobRows.get(job.id).update(job, reading.age);
  }
  const number = (state) => jobs.filter((job) => job.state === state).length;
  draw(byId("jobs-summary"), [number("running"), number("queued"), jobs.length, age(reading), !reading?.value], () => {
    if (!reading?.value) return h("p", { class: "quiet" }, reading?.problem ?? "Waiting for data.");
    if (!jobs.length) return h("p", { class: "quiet" }, "No recent jobs. This list tracks jobs started with ", h("code", {}, "rusthost-engine plugin call"), ". Jobs submitted by applications aren’t listed.");
    const older = jobs.length - shown.length;
    return h("p", { class: "quiet" }, `${number("running")} running, ${number("queued")} queued.`,
      older > 0 && [` ${count(older, "older job is", "older jobs are")} hidden. Run `, h("code", {}, "rusthost-engine job list"), " for the full list."],
      age(reading) && ` ${age(reading)}`);
  });
  draw(byId("jobs"), shown.map((job) => job.id), () => shown.map((job) => jobRows.get(job.id).node));
}

class JobRow {
  constructor(id) {
    const line = h("div", { class: "activity" });
    const activity = new Activity(line);
    this.activity = activity;
    this.id = id;
    this.name = h("p", {});
    this.sub = h("p", { class: "sub numbers" });
    this.error = h("p", { class: "sub" });
    this.state = h("span", {});
    this.cancel = button("Cancel", () => activity.only(async () => {
      await activity.run("Cancelling", "cancel-job", id);
      changed();
    }), null, `job ${id}`);
    this.again = button("Retry", () => activity.only(async () => {
      const before = newest;
      activity.clear();
      this.refused = null;
      try {
        await run("retry-job", id);
      } catch (error) {
        if (error.code !== "signed-out") this.refused = { before, at: Date.now(), message: error.message };
      }
      changed();
    }), null, `job ${id}`);
    this.bar = h("progress", { max: 1, "aria-label": `Progress of job ${id}` });
    this.node = h("div", { class: "row" },
      h("div", { class: "row-head flat" },
        h("div", { class: "row-main" }, this.name, this.sub, this.error),
        h("div", { class: "row-side" }, this.state, this.cancel, this.again)),
      this.bar, line);
  }

  // `age` is how many seconds ago the list was read.
  update(job, age) {
    const isOpen = job.state === "queued" || job.state === "running";
    const isMeasured = typeof job.fraction === "number";
    // How far a finished job had come matters only if it did not succeed.
    const isPartial = job.state !== "succeeded";
    const hadFocus = document.activeElement === this.cancel;
    this.name.textContent = job.operation;
    this.sub.textContent = [`Job ${this.id}`, isPartial && job.stage && quoted(job.stage), isPartial && isMeasured && `${Math.floor(job.fraction * 100)}%`, duration(job.seconds)].filter(Boolean).join(", ");
    this.error.textContent = job.error?.message ?? "";
    this.state.replaceChildren(state(...(JOB_STATES[job.state] ?? ["", job.state])));
    this.cancel.hidden = !isOpen;
    this.again.hidden = job.operation.startsWith("rusthost-backup.") || job.state !== "failed" && job.state !== "cancelled";
    this.bar.hidden = !isOpen;
    if (isMeasured) this.bar.value = job.fraction;
    else this.bar.removeAttribute("value");
    if (hadFocus && !this.again.hidden) this.again.focus({ preventScroll: true });
    this.explain(age);
  }

  // A job that was started again has a row of its own, also for its failure. Only
  // if a later list has no new job is there nothing else that says why.
  explain(age) {
    if (!this.refused || Date.now() - (age + 1) * 1000 < this.refused.at) return;
    const { before, message } = this.refused;
    this.refused = null;
    if (newest === before) this.activity.show("error", message);
  }
}

const SECTIONS = { overview: "Overview", application: "Website and application", plugins: "Plugins", account: "Account" };

function drawWarnings(warnings) {
  const list = byId("warnings");
  list.hidden = warnings.length === 0;
  draw(list, warnings, () => warnings.map(({ level, section, text }) =>
    h("li", { class: `notice ${level}` }, icon(level), h("div", {}, text, " ",
      section !== "overview" && h("a", { href: `#${section}-title` }, `Go to ${SECTIONS[section]}`)))));
}

export function update(status) {
  drawWarnings(status.warnings);
  drawFacts(status);
  cpu.update(status.process);
  memory.update({ ...status.process, samples: status.process.samples.map(([at, used, held]) => [at, used, held === null ? null : held / 1048576]) });
  drawStorage(status.storage);
  drawJobs(status.jobs);
}
