import {describe, execute, explain, newRun, request, stress} from "./runs.js";

const audio = "audio/mp4,audio/aac,audio/ogg,audio/opus,audio/mpeg,audio/flac,audio/wav,audio/x-wav";
const video = "video/mp4,video/webm";
const still = "image/png,image/jpeg,image/webp,image/heic,image/heif";
const types = {
  image: still + ",image/gif,image/bmp,image/tiff", animation: "image/gif,image/webp", still,
  audio, video, media: audio + "," + video, markdown: "text/markdown,text/plain,.md", pdf: "application/pdf"
};

function element(tag, text) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  return node;
}

function waveform(peak) {
  const canvas = element("canvas");
  canvas.width = 640;
  canvas.height = 160;
  canvas.setAttribute("aria-label", "Audio peaks by time bin");
  const context = canvas.getContext("2d");
  context.fillStyle = "#4542b4";
  const width = canvas.width / peak.length;
  peak.forEach((value, i) => {
    const height = Math.max(1, value * canvas.height);
    context.fillRect(i * width, (canvas.height - height) / 2, width - 1, height);
  });
  return canvas;
}

async function showResult(box, data) {
  if (data.state === "failed") {
    box.append(element("p", (data.code || "internal") + " — " + explain(data.code)));
    return;
  }
  if (data.state !== "succeeded") return;
  if (Array.isArray(data.result?.peak)) box.append(waveform(data.result.peak));
  box.append(element("pre", JSON.stringify(data.result, null, 2)));
  if (!data.file) return;
  const path = data.path + "/output";
  const {type, bytes} = data.file;
  const [kind, subtype] = type.split("/");
  const link = element("a", "Download " + type + " · " + bytes.toLocaleString() + " bytes");
  link.href = path;
  link.download = "result." + (kind === "text" ? "txt" : subtype);
  box.prepend(link);
  if (["image", "audio", "video"].includes(kind)) {
    const media = element(kind === "image" ? "img" : kind);
    media.alt = "Plugin output";
    media.controls = true;
    media.src = path;
    box.prepend(media);
  } else if (kind === "text" && bytes <= 524288) {
    try {
      const response = await fetch(path, {redirect: "error", signal: AbortSignal.timeout(15000)});
      if (!response.ok) throw new Error();
      // Even a Markdown renderer's output is untrusted.
      box.prepend(element("pre", await response.text()));
    } catch {
      box.prepend(element("p", "Preview unavailable. Check the download."));
    }
  }
}

function addPanel(plugin, token) {
  const panel = document.querySelector("#plugin").content.firstElementChild.cloneNode(true);
  const find = selector => panel.querySelector(selector);
  const tab = element("button", plugin.name);
  const last = element("small", "Not tried");
  tab.append(last);
  tab.onclick = () => {
    for (const item of document.querySelectorAll("nav button")) item.ariaCurrent = String(item === tab);
    for (const item of document.querySelectorAll("#panels section")) item.hidden = item !== panel;
  };
  document.querySelector("nav").append(tab);
  document.querySelector("#panels").append(panel);
  find("h1").textContent = plugin.name;
  find(".version").textContent = plugin.development ? "Development contract · ^0.1" : "Requested range · ^0.1";
  find(".note").textContent = plugin.note || "";
  const operation = find(".operation");
  const option = find(".option");
  const source = find(".source");
  const file = find("[type=file]");
  const single = find(".single");
  const start = find(".start");
  const state = find(".state");
  const bar = find(".response progress");
  const result = find(".result");
  let selected;
  let current;

  for (const op of plugin.operations) operation.add(new Option(op.name));
  operation.onchange = () => {
    selected = plugin.operations[operation.selectedIndex];
    find(".identifier").textContent = selected.id + (selected.immediate ? " · request" : " · job");
    option.replaceChildren(...Object.keys(selected.options).map(key => new Option(key)));
    option.onchange();
    find(".input").hidden = !selected.input;
    file.value = "";
    file.accept = types[selected.input] || "";
    source.replaceChildren();
    if (selected.sample) source.add(new Option("Sample · " + selected.sample, "sample"));
    source.add(new Option("Choose local file", "local"));
    source.onchange();
    find(".warning").textContent = selected.confirm || "";
    find(".limits").hidden = !!selected.confirm;
    find(".help").textContent = selected.confirm ? "This action cannot be repeated automatically." :
      "Repeat the selected request with up to 12 attempts and 3 in flight. Files up to 1 MiB. Latency includes upload, queue and polling. Outputs are discarded.";
    state.textContent = "Ready";
    state.dataset.state = "";
    result.replaceChildren(element("p", "Run an operation to see its output and duration."));
  };
  source.onchange = () => { file.hidden = source.value !== "local"; };
  option.onchange = () => { find(".arguments pre").textContent = JSON.stringify(selected.options[option.value], null, 2); };
  operation.onchange();

  async function payload(batch) {
    const form = new FormData();
    form.set("operation", selected.name);
    form.set("option", option.value);
    form.set("mode", batch ? "stress" : "single");
    if (selected.confirm) form.set("confirm", selected.id);
    if (selected.input) {
      let input = file.files[0];
      if (source.value === "sample") {
        const response = await fetch("/samples/" + selected.sample, {redirect:"error", signal: AbortSignal.timeout(15000)});
        if (!response.ok) throw new Error("sample");
        input = new File([await response.blob()], selected.sample, {type: response.headers.get("Content-Type").split(";")[0]});
      }
      if (!input?.size || input.size > (batch ? 1 : 16) * 1048576) throw new Error("local-file");
      form.set("source", input);
    }
    return form;
  }

  function status(data) {
    last.textContent = selected.name + " · " + (data.code || data.state);
    last.dataset.state = data.state;
  }

  function cancel() {
    current.stop.abort();
    find(".stop").disabled = true;
    find(".cancel").disabled = true;
    state.textContent = selected.immediate ? "Waiting for active requests" : "Stopping…";
  }
  find(".stop").onclick = cancel;
  find(".cancel").onclick = cancel;

  async function submit(batch) {
    if (current || (batch && selected.confirm)) return;
    const repeat = find(".repeat");
    const parallel = find(".parallel");
    if (batch) {
      if (!repeat.reportValidity() || !parallel.reportValidity()) return;
      if (![repeat.valueAsNumber, parallel.valueAsNumber].every(Number.isInteger) ||
          repeat.valueAsNumber < 1 || repeat.valueAsNumber > 12 ||
          parallel.valueAsNumber < 1 || parallel.valueAsNumber > 3) return;
    }
    if (selected.confirm && !window.confirm(selected.confirm)) return;
    current = newRun(selected.immediate);
    find(".request fieldset").disabled = true;
    find(".limits").disabled = true;
    single.disabled = true;
    find(".stop").disabled = batch || !!selected.immediate;
    find(".cancel").hidden = !batch;
    find(".cancel").disabled = false;
    state.textContent = batch ? "Stress test in progress" : "Submitting…";
    state.dataset.state = "";
    result.replaceChildren();
    try {
      const form = await payload(batch);
      if (current.stop.signal.aborted) {
        state.textContent = "Stopped before submission";
        return;
      }
      if (batch) {
        await stress(panel, form, token, current, selected.name + " · " + option.value,
          repeat.valueAsNumber, parallel.valueAsNumber, status);
        state.textContent = find(".stats h3").textContent;
        result.append(element("p", "See the stress test report below."));
        return;
      }
      bar.hidden = false;
      bar.removeAttribute("value");
      const data = await execute(form, token, current, (live, cancelError) => {
        state.textContent = describe(live) + (cancelError ? " · cancel failed " + cancelError : current.stop.signal.aborted ? " · stopping" : "");
        if (Number.isFinite(live.fraction)) bar.value = live.fraction;
        else bar.removeAttribute("value");
      });
      status(data);
      state.dataset.state = data.state;
      state.textContent = (data.outcome || data.state) + " · " + Math.round(data.ms) + " ms end-to-end";
      if (data.cancelError) result.append(element("p", "Cancel failed · " + data.cancelError));
      find(".stop").disabled = true;
      await showResult(result, data);
    } catch (error) {
      state.textContent = error.message === "local-file" ? explain("local-file") : explain("sample");
    } finally {
      current = null;
      bar.hidden = true;
      single.disabled = false;
      find(".stop").disabled = true;
      find(".cancel").hidden = true;
      find(".request fieldset").disabled = false;
      find(".limits").disabled = false;
    }
  }
  single.onclick = () => submit(false);
  start.onclick = () => submit(true);
}

try {
  const {registry, token} = await request("/session");
  for (const plugin of JSON.parse(registry)) addPanel(plugin, token);
  document.querySelector("nav button").click();
  document.querySelector("#loading").remove();
} catch {
  document.querySelector("#loading").textContent = "Cannot load the application. Check activation and reload.";
}
