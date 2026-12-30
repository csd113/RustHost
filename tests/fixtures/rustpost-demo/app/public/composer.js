import { avatar, postText, report, request, select, template } from "./api.js";

const form = select("#composer");
const { text, source, alt } = form.elements;
const submit = select("[type=submit]", form);
const error = select(".error", form);
const attach = select("#attach");
const detach = select("#detach");
const count = select("#count");
const submissions = select("#submissions");

function countText() {
  const length = [...text.value].length;
  count.textContent = length.toLocaleString() + " / 1,000";
  count.classList.toggle("over", length > 1000);
  error.textContent = "";
}

function attachment() {
  const file = source.files[0];
  if (!file) return null;
  const image = ["image/jpeg", "image/png", "image/gif"].includes(file.type);
  if (!image && !["video/mp4", "video/webm"].includes(file.type)) {
    throw new Error("Choose a JPEG, PNG, GIF, MP4 or WebM file.");
  }
  const limit = image ? 64 : 128;
  if (!file.size || file.size > limit * 1024 * 1024) {
    throw new Error("Choose a nonempty file up to " + limit + " MiB.");
  }
  return image ? "image" : "video";
}

function selection() {
  const file = source.files[0];
  select("#attachment").hidden = !file;
  select("span", attach).textContent = file ? "Change" : "Attach";
  select("#filename").textContent = file?.name || "";
  alt.value = error.textContent = "";
  try {
    attachment();
  } catch (problem) {
    report(error, problem.message);
  }
}

export async function compose(account, published) {
  avatar(form, account);
  // Recover before loading the feed. A job that finishes in between may
  // appear in both responses. The feed inserts each post only once.
  try {
    const saved = await request("/submissions");
    for (const item of saved.submissions) track(item, published);
  } catch (problem) {
    report(error, problem.message);
  }
  text.oninput = countText;
  source.onchange = selection;
  attach.onclick = () => source.click();
  detach.onclick = () => {
    source.value = "";
    selection();
    attach.focus();
  };
  form.onsubmit = async event => {
    event.preventDefault();
    error.textContent = "";
    select("#status").textContent = "";
    try {
      const draft = postText(text);
      const kind = attachment();
      if ([...alt.value.trim()].length > 300) throw new Error("Use up to 300 characters for the description.");
      const body = kind ? new FormData(form) : new URLSearchParams({ text: draft });
      submit.disabled = attach.disabled = detach.disabled = text.readOnly = alt.readOnly = true;
      submit.textContent = kind ? "Uploading…" : "Publishing…";
      const { id } = await request(kind ? "/posts/" + kind : "/posts", body);
      form.reset();
      selection();
      countText();
      text.focus();
      if (kind) track({ id, kind, text: draft }, published);
      else await published(id);
    } catch (problem) {
      report(error, problem.message);
    } finally {
      submit.disabled = attach.disabled = detach.disabled = text.readOnly = alt.readOnly = false;
      submit.textContent = "Publish";
    }
  };
  form.hidden = false;
}

function track(item, published) {
  const panel = template("#submission");
  const stage = select(".stage", panel);
  const bar = select("progress", panel);
  const cancel = select(".cancel", panel);
  const resume = select(".resume", panel);
  const dismiss = select(".dismiss", panel);
  const reuse = select(".reuse", panel);
  const url = "/submissions/" + item.id;
  const label = item.kind === "image" ? "image" : "video";
  select(".summary", panel).textContent = item.text;
  submissions.append(panel);
  let timer;
  let checking = false;
  let cancelNext = false;
  let remaining = 240;

  function pause(message) {
    stage.textContent = message;
    bar.hidden = cancel.hidden = true;
    resume.hidden = false;
  }

  function finished(result) {
    bar.hidden = cancel.hidden = resume.hidden = true;
    if (result.state === "published") {
      if (panel.contains(document.activeElement)) text.focus();
      panel.remove();
      published(item.id);
      return;
    }
    const cancelled = result.state === "cancelled";
    stage.textContent = cancelled ? "Conversion cancelled. Nothing was posted." : result.error;
    stage.classList.toggle("error", !cancelled);
    dismiss.hidden = reuse.hidden = false;
    if (panel.contains(document.activeElement)) dismiss.focus();
  }

  // One request at a time, even when Cancel is pressed during a poll.
  async function check() {
    if (checking) return;
    checking = true;
    const cancelling = cancelNext;
    cancelNext = false;
    try {
      const result = cancelling
        ? await request(url + "/cancel", new URLSearchParams())
        : await request(url);
      if (!["running", "queued"].includes(result.state)) {
        cancelNext = false;
        finished(result);
        return;
      }
      if (cancelNext) return;
      cancel.disabled = result.cancelling;
      const fallback = result.state === "queued" ? "Waiting to convert " + label : "Converting " + label;
      const title = cancel.disabled ? "Cancellation requested" : result.stage || fallback;
      const measured = Number.isFinite(result.fraction);
      if (measured) bar.value = result.fraction;
      else bar.removeAttribute("value");
      const labelText = measured ? title + " · " + Math.floor(100 * bar.value) + "%" : title;
      if (stage.textContent !== labelText) stage.textContent = labelText;
      if (--remaining === 0) {
        pause("Automatic checks paused. Check again for the latest result.");
        return;
      }
      timer = setTimeout(check, remaining > 220 ? 700 : 2500);
    } catch (problem) {
      if (!cancelNext) pause(problem.message);
    } finally {
      checking = false;
      if (cancelNext) check();
    }
  }

  cancel.onclick = () => {
    clearTimeout(timer);
    cancelNext = cancel.disabled = true;
    stage.textContent = "Requesting cancellation…";
    check();
  };
  resume.onclick = () => {
    remaining = 240;
    bar.hidden = cancel.hidden = false;
    resume.hidden = true;
    stage.textContent = "Checking " + label + "…";
    check();
  };
  reuse.onclick = () => {
    if (text.value || submit.disabled) {
      report(error, "Finish your current draft before reusing this text.");
      return;
    }
    text.value = item.text;
    countText();
    text.focus();
  };
  dismiss.onclick = async () => {
    dismiss.disabled = true;
    try {
      await request(url + "/dismiss", new URLSearchParams());
      panel.remove();
      text.focus();
    } catch (problem) {
      dismiss.disabled = false;
      report(error, problem.message);
    }
  };
  if (item.state === "failed" || item.state === "cancelled") {
    finished(item);
  } else {
    cancel.disabled = item.state === "cancelling";
    stage.textContent = cancel.disabled ? "Cancellation requested" : "Checking " + label + "…";
    check();
  }
}
