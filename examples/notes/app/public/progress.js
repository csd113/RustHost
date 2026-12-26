// Keep the cancel button, focus and scroll position while progress changes.
// The server renders a complete page so Refresh also works without scripting.
async function follow(section) {
    const refresh = section.querySelector("a");
    for (let count = 0; count < 60; count++) {
        await new Promise(resolve => setTimeout(resolve, 350));
        try {
            const response = await fetch(refresh.href, {
                cache: "no-store",
                redirect: "error",
                signal: AbortSignal.timeout(5000)
            });
            if (!response.ok) break;
            const page = new DOMParser().parseFromString(await response.text(), "text/html");
            const next = page.querySelector("#copy");
            if (!next) break;
            if (next.dataset.active !== "true") {
                const focused = section.contains(document.activeElement);
                section.replaceWith(next);
                if (focused) next.querySelector("a, button").focus();
                return;
            }
            section.querySelector("#reading").replaceChildren(...next.querySelector("#reading").childNodes);
        } catch {
            break;
        }
    }
    section.querySelector("#reading").append(" Automatic updates paused. Use Refresh status to check again.");
}

const live = document.querySelector('#copy[data-active="true"]');
if (live) follow(live);
