import { avatar, postText, report, request, select, session, template } from "./api.js";
import { compose } from "./composer.js";

const notice = select("#notice");
const status = select("#status");
const posts = select("#posts");
const empty = select("#empty");
const more = select("#more");
const confirm = select("#confirm");
const refresh = select("#refresh");
let before;
let loading;

function accounts({ account, registration }) {
  if (account) {
    select("#user").hidden = false;
    select(".handle").textContent = "@" + account;
    select("#sign-out").onclick = async event => {
      const button = event.currentTarget;
      button.disabled = true;
      try {
        await request("/session/end", new URLSearchParams());
        location.reload();
      } catch (error) {
        button.disabled = false;
        report(notice, error.message);
      }
    };
    return compose(account, published);
  }

  const dialog = select("#auth");
  const form = select("form", dialog);
  const submit = select("[type=submit]", form);
  const switchMode = select("#switch");
  const error = select(".error", form);
  function show(register) {
    form.setAttribute("action", register ? "/account" : "/session");
    submit.textContent = select("h2", form).textContent = register ? "Create account" : "Sign in";
    form.elements.password.autocomplete = register ? "new-password" : "current-password";
    switchMode.textContent = register ? "Sign in instead" : "Create an account";
    error.textContent = "";
    if (!dialog.open) dialog.showModal();
    form.elements.name.focus();
  }
  select("#guest").hidden = false;
  switchMode.hidden = select("#register").hidden = !registration;
  select("#sign-in").onclick = () => show(false);
  select("#register").onclick = () => show(true);
  select(".close", form).onclick = () => dialog.close();
  switchMode.onclick = () => show(form.getAttribute("action") === "/session");
  dialog.oncancel = event => { if (submit.disabled) event.preventDefault(); };
  dialog.onclose = () => form.reset();
  form.onsubmit = async event => {
    event.preventDefault();
    submit.disabled = switchMode.disabled = select(".close", form).disabled = true;
    error.textContent = "";
    try {
      await request(form.action, new URLSearchParams(new FormData(form)));
      location.reload();
    } catch (problem) {
      submit.disabled = switchMode.disabled = select(".close", form).disabled = false;
      report(error, problem.message);
    }
  };
}

function edit(article, post) {
  const form = template("#editor");
  const copy = select(".copy", article);
  const controls = select(".actions", article);
  const field = form.elements.text;
  controls.hidden = copy.hidden = true;
  field.value = post.text;
  copy.after(form);
  field.focus();

  function close() {
    form.remove();
    copy.hidden = controls.hidden = false;
    select(".edit", article).focus();
  }
  select(".close", form).onclick = close;
  form.onsubmit = async event => {
    event.preventDefault();
    const submit = select("[type=submit]", form);
    field.readOnly = submit.disabled = select(".close", form).disabled = true;
    try {
      const text = postText(field);
      await request("/posts/" + post.id + "/edit", new URLSearchParams({ text }));
      copy.textContent = post.text = text;
      select(".edited", article).hidden = false;
      close();
    } catch (error) {
      report(select(".error", form), error.message);
      field.readOnly = submit.disabled = select(".close", form).disabled = false;
    }
  };
}

function remove(article, id) {
  const submit = select("#remove");
  const message = select(".error", confirm);
  const keep = select(".close", confirm);
  message.textContent = "";
  keep.onclick = () => confirm.close();
  confirm.oncancel = event => { if (submit.disabled) event.preventDefault(); };
  submit.onclick = async () => {
    keep.disabled = submit.disabled = true;
    try {
      await request("/posts/" + id + "/delete", new URLSearchParams());
      confirm.close();
      const next = article.nextElementSibling || article.previousElementSibling;
      article.remove();
      empty.hidden = Boolean(posts.children.length) || !more.hidden;
      (next || select("#timeline")).focus();
      status.textContent = "Post deleted.";
    } catch (error) {
      report(message, error.message);
    } finally {
      keep.disabled = submit.disabled = false;
    }
  };
  confirm.showModal();
}

const date = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
const hour = new Intl.DateTimeFormat(undefined, { timeStyle: "short" });

function media(post) {
  const video = post.media.kind === "video";
  const element = document.createElement(video ? "video" : "img");
  const label = post.alt || (video ? "Video" : "Image") + " shared by @" + post.author;
  if (video) {
    element.controls = element.playsInline = true;
    element.preload = "metadata";
    element.setAttribute("aria-label", label);
  } else {
    element.loading = "lazy";
    element.alt = label;
  }
  element.width = post.media.width;
  element.height = post.media.height;
  element.onerror = () => {
    const message = document.createElement("p");
    message.className = "hint";
    message.textContent = "Attachment unavailable. " + label;
    element.replaceWith(message);
  };
  element.src = "/posts/" + post.id + "/media";
  return element;
}

function render(post) {
  const article = template("#post");
  article.dataset.id = post.id;
  article.dataset.published = post.published;
  avatar(article, post.author);
  select("h2", article).textContent = "@" + post.author;
  const time = select("time", article);
  const when = new Date(post.published);
  time.dateTime = when.toISOString();
  time.title = date.format(when);
  time.textContent = when.toDateString() === new Date().toDateString()
    ? "Today at " + hour.format(when) : time.title;
  select(".copy", article).textContent = post.text;
  if (post.media) select(".entry", article).append(media(post));
  select(".edited", article).hidden = !post.edited;
  if (post.mine) {
    select(".actions", article).hidden = false;
    select(".edit", article).onclick = () => edit(article, post);
    select(".delete", article).onclick = () => remove(article, post.id);
  }
  return article;
}

async function published(id) {
  try {
    const post = await request("/posts/" + id);
    await loading;
    const entries = Array.from(posts.children);
    if (!entries.some(item => item.dataset.id === id)) {
      const next = entries.find(({ dataset }) =>
        post.published > Number(dataset.published) ||
        (post.published === Number(dataset.published) && BigInt(post.id) > BigInt(dataset.id)));
      posts.insertBefore(render(post), next || null);
    }
    empty.hidden = true;
    status.textContent = "Your post is public.";
  } catch (error) {
    report(notice, "Post published. Refresh the feed to check it. " + error.message);
  }
}

async function loadPosts(older = false) {
  // A full refresh replaces the feed. Do not open an editor or a delete
  // dialog on a post that is about to be detached.
  const controls = older ? [] : posts.querySelectorAll(".edit, .delete");
  for (const button of controls) button.disabled = true;
  refresh.disabled = more.disabled = true;
  try {
    const page = await request("/posts" + (older ? "?before=" + before : ""));
    if (!older) posts.replaceChildren();
    const previous = posts.lastElementChild;
    for (const post of page.posts) {
      posts.append(render(post));
      before = post.published + "-" + post.id;
    }
    more.hidden = !page.more;
    empty.hidden = Boolean(posts.children.length);
    if (older) previous?.nextElementSibling?.focus();
    notice.textContent = status.textContent = "";
  } catch (error) {
    report(notice, error.message);
  } finally {
    for (const button of controls) button.disabled = false;
    select("#loading").hidden = true;
    refresh.disabled = more.disabled = false;
  }
}

async function start() {
  refresh.onclick = () => location.reload();
  const info = await session();
  await accounts(info);
  select("p", empty).textContent = info.account
    ? "Write the first post above. Anyone can read it."
    : info.registration ? "Join Postboard to share the first public post." : "Sign in to share the first post.";
  more.onclick = () => { loading = loadPosts(true); };
  refresh.onclick = () => {
    if (select(".editor")) {
      report(notice, "Save or cancel your edit before refreshing.");
      return;
    }
    loading = loadPosts();
  };
  loading = loadPosts();
}

start().catch(error => {
  select("#loading").hidden = true;
  report(notice, error.message);
});
