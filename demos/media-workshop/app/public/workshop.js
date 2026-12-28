"use strict";

const select = (selector, parent = document) => parent.querySelector(selector);
const message = select("#message");
const account = select("#account");
const more = select("#more");
let token;
let before;

async function request(url, body) {
  const response = await fetch(url, {
    method: body ? "POST" : "GET",
    headers: token ? { "X-CSRF-Token": token } : {},
    body,
    cache: "no-store",
    signal: AbortSignal.timeout(body ? 300000 : 30000),
  });
  const data = response.headers.get("content-type")?.startsWith("application/json")
    ? await response.json() : null;
  if (response.ok && data) return data;
  if (data?.error) throw new Error(data.error);
  if (response.status === 413) throw new Error("Upload too large. Try a smaller file.");
  if (response.status === 403) throw new Error("Reload the page before trying again.");
  throw new Error("Service unavailable. Refresh to check your conversions.");
}

async function openSession() {
  const session = await request("/session");
  token = session.token;
  const both = session.image && session.video;
  const title = both ? "Convert media" : session.image ? "Image to WebP" : "Video to WebM";
  document.title = title + " · Media Workshop";
  if (!session.account) {
    select("#welcome h1").textContent = title;
    select("#intro").textContent = [
      session.image && "Turn JPEG or PNG images into WebP.",
      session.video && "Convert MP4 or WebM video to WebM.",
    ].filter(Boolean).join(" ");
    select("#switch").hidden = !session.registration;
    select("#welcome").hidden = false;
    return;
  }
  document.body.classList.toggle("single", !both);
  select("#name").textContent = session.account;
  select("#workspace h1").textContent = title;
  select("#user").hidden = select("#workspace").hidden = false;
  if (session.image) enable("image");
  if (session.video) enable("video");
  await historyPage();
}

const switchMode = select("#switch");
switchMode.onclick = () => {
  const create = account.getAttribute("action") === "/session";
  account.setAttribute("action", create ? "/account" : "/session");
  account.elements.password.autocomplete = create ? "new-password" : "current-password";
  select("h2", account).textContent = select("[type=submit]", account).textContent =
    create ? "Create account" : "Sign in";
  switchMode.textContent = create ? "Sign in instead" : "Create an account";
  select(".error", account).textContent = "";
  account.elements.name.focus();
};

account.onsubmit = async event => {
  event.preventDefault();
  const submit = select("[type=submit]", account);
  submit.disabled = switchMode.disabled = true;
  try {
    await request(account.action, new URLSearchParams(new FormData(account)));
    location.reload();
  } catch (error) {
    select(".error", account).textContent = error.message;
    submit.disabled = switchMode.disabled = false;
  }
};

select("#sign-out").onclick = async () => {
  try {
    await request("/session/end", new URLSearchParams());
    location.reload();
  } catch (error) {
    message.textContent = error.message;
  }
};

function enable(kind) {
  const section = select("#" + kind);
  const form = select("form", section);
  const drop = select(".drop", form);
  const input = form.elements.source;
  const submit = select("[type=submit]", form);
  const label = select("strong", drop);
  const prompt = label.textContent;
  const error = select(".error", form);
  section.hidden = false;

  input.onchange = () => {
    const file = input.files[0];
    label.textContent = file?.name || prompt;
    submit.hidden = !file;
    error.textContent = "";
  };

  function convert(files) {
    const file = files[0];
    if (files.length !== 1 || !input.accept.split(",").includes(file.type) || !file.size) {
      error.textContent = "Choose one nonempty file in a listed format.";
      return;
    }
    const data = new FormData(form);
    data.set("source", file);
    input.value = "";
    input.onchange();
    const item = card({ name: file.name, kind, bytes: file.size });
    select(".jobs", section).prepend(item);
    upload(item, form.action, data);
  }

  form.onsubmit = event => {
    event.preventDefault();
    convert(input.files);
  };
  drop.ondragover = event => {
    event.preventDefault();
    event.dataTransfer.dropEffect = "copy";
    drop.classList.add("dragging");
  };
  drop.ondragleave = event => {
    if (!drop.contains(event.relatedTarget)) drop.classList.remove("dragging");
  };
  drop.ondrop = event => {
    event.preventDefault();
    drop.classList.remove("dragging");
    convert(event.dataTransfer.files);
  };
}

function size(bytes) {
  return bytes.toLocaleString() + (bytes === 1 ? " byte" : " bytes");
}

function card(entry) {
  const item = select("#job").content.firstElementChild.cloneNode(true);
  item.dataset.kind = entry.kind;
  item.dataset.bytes = entry.bytes;
  select("h3", item).textContent = entry.name || "Upload";
  select(".format", item).textContent = entry.kind === "image" ? "WebP" : "WebM";
  select(".info", item).textContent = "Original · " + size(entry.bytes) + (entry.created ? " · " + entry.created + " UTC" : "");
  return item;
}

async function upload(item, url, body) {
  const status = select("[role=status]", item);
  status.textContent = "Uploading…";
  item.dataset.state = "uploading";
  try {
    const { id } = await request(url, body);
    follow(item, id);
  } catch (error) {
    item.dataset.state = "failed";
    status.textContent = error.message;
    select("progress", item).hidden = true;
  }
}

// One outstanding read per submission. A cancel invalidates an older read.
// Only a terminal reply can turn a cancellation request into "Cancelled".
function follow(item, id, saved) {
  const base = "/conversions/" + id;
  const cancel = select(".cancel", item);
  const refresh = select(".refresh", item);
  const bar = select("progress", item);
  const status = select("[role=status]", item);
  let timer, generation = 0, remaining = 180, stopping = false;
  item.dataset.id = id;

  function pause(reason) {
    bar.hidden = true;
    status.textContent = reason;
    refresh.hidden = false;
  }

  async function check(stop = false) {
    clearTimeout(timer);
    const current = ++generation;
    refresh.hidden = true;
    if (stop) {
      cancel.disabled = true;
      status.textContent = "Requesting cancellation…";
    }
    let data;
    try {
      data = await request(stop ? base + "/cancel" : base, stop ? new URLSearchParams() : null);
    } catch (error) {
      if (generation !== current) return;
      cancel.disabled = false;
      pause(error.message);
      return;
    }
    if (generation !== current) return;
    if (stop) stopping = true;
    display(data);
  }

  function display(data) {
    const { state, progress, details } = data;
    item.dataset.state = state;
    const active = state === "running" || state === "queued";
    bar.hidden = !active;
    cancel.hidden = !active || stopping;
    if (!active) {
      if (state === "succeeded") {
        const change = details.bytes - Number(item.dataset.bytes);
        const comparison = change ? size(Math.abs(change)) + (change < 0 ? " smaller" : " larger") : "Same size";
        status.textContent = "Ready · " + size(details.bytes) + " · " + comparison;
        preview(item, base, details);
      } else {
        status.textContent = state === "cancelled" ? "Cancelled" : data.error || "Conversion failed.";
      }
      return;
    }
    let stage = progress?.stage || (state === "queued" ? "Queued" : "Running");
    if (Number.isFinite(progress?.fraction)) {
      bar.value = progress.fraction;
      stage += " · " + Math.round(100 * progress.fraction) + "%";
    } else {
      bar.removeAttribute("value");
    }
    status.textContent = stopping ? "Cancellation requested · " + stage : stage;
    if (--remaining > 0) timer = setTimeout(check, remaining > 160 ? 250 : 2000);
    else pause("Automatic checks paused. Refresh to see the latest status.");
  }

  cancel.onclick = () => check(true);
  refresh.onclick = () => { remaining = 180; check(); };
  if (saved) display(saved);
  else check();
}

function preview(item, base, details) {
  const image = item.dataset.kind === "image";
  const media = document.createElement(image ? "img" : "video");
  const info = [details.width + " × " + details.height];
  if (image) {
    media.alt = "WebP preview of " + select("h3", item).textContent;
    media.loading = "lazy";
    info.push(details.lossless ? "Lossless" : "Lossy");
    if (details.alpha) info.push("Transparency");
  } else {
    media.controls = true;
    media.playsInline = true;
    media.preload = "metadata";
    media.setAttribute("aria-label", "WebM preview of " + select("h3", item).textContent);
    info.push(details.codec.toUpperCase(), details.audio ? "Opus" : "No audio");
    if (details.duration_us) info.push((details.duration_us / 1e6).toFixed(2) + " s");
    info.push(details.frames + " frames");
  }
  media.src = base + "/preview";
  select(".preview", item).replaceChildren(media);
  select(".metadata", item).textContent = info.join(" · ");
  const link = select(".download", item);
  link.href = base + "/download";
  link.textContent = image ? "Download WebP" : "Download WebM";
  select(".result", item).hidden = false;
}

async function historyPage() {
  more.disabled = true;
  try {
    const page = await request("/conversions" + (before ? "?before=" + before : ""));
    for (const entry of page.entries) {
      const item = card(entry);
      select("#history .jobs").append(item);
      follow(item, entry.id, entry.result);
      before = entry.id;
    }
    select("#empty").hidden = Boolean(before);
    more.hidden = !page.more;
    message.textContent = "";
  } catch (error) {
    message.textContent = error.message;
    more.hidden = false;
  } finally {
    more.disabled = false;
  }
}

more.onclick = historyPage;
openSession().catch(error => { message.textContent = error.message; });
