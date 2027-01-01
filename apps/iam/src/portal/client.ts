/// <reference lib="dom" />
/** The portal's own script. It never makes a decision, only sends what a form says. */
import { Failure, hold, outcome, send } from "../web/browser.ts";

const MESSAGES: Record<string, string> = {
  invalid_request: "Something in the form can't be used. Check it and try again.",
  not_found: "This no longer exists, or was already changed. Reload the page.",
  conflict: "Things changed in the meantime. Reload the page and start again.",
  already_exists:
    "This exists already: the email address, the group name, or the same access at the same time.",
  unchanged: "Nothing is different from before.",
  too_slow:
    "This took too long and was stopped. Nothing changed. Try again, or make smaller changes, one person at a time.",
  issuer_remembers:
    "The issuer still holds their name and address. They are deleted there within about 15 minutes after the removal. Try again then, and look at System information if it takes longer.",
  last_owner: "No other owner is ready to take over, so this one has to stay.",
  too_many_requests: "Too many changes are waiting. Finish them, or wait five minutes.",
  too_many_attempts: "Too many requests. Wait a minute, then try again.",
};
async function post<T>(path: string, body: unknown = {}): Promise<T> {
  try {
    return await send<T>(path, body, MESSAGES);
  } catch (error) {
    if (!(error instanceof Failure) || !["session_ended", "proof_required"].includes(error.code))
      throw error;
    // The sign-in that has to confirm the change is over, so the owner signs in again first.
    location.assign("/auth/login");
    throw new Failure("Your sign-in has ended. Signing in again.");
  }
}

type Request = Record<string, string | null | { permission: string; resourceId: string }[]>;
/** Dates are typed in UTC, as the pages show them. An empty one is sent as "none". */
function requestOf(form: HTMLFormElement): Request {
  const request: Request = {};
  for (const field of form.elements) {
    if (!(field instanceof HTMLInputElement || field instanceof HTMLSelectElement)) continue;
    if (!field.name || field.name === "rights" || field.matches(":disabled")) continue;
    // An empty choice is only possible where it means "none".
    if (field instanceof HTMLSelectElement && ["", "new"].includes(field.value)) continue;
    if (field.type === "datetime-local")
      request[field.name] = field.value ? new Date(`${field.value}Z`).toISOString() : null;
    else request[field.name] = field.value.trim();
  }
  // A disabled end date means that none was wanted, which has to be said.
  for (const box of form.querySelectorAll<HTMLInputElement>("[data-forever]:checked")) {
    const date = document.getElementById(box.dataset.forever ?? "") as HTMLInputElement;
    request[date.name] = null;
  }
  const boxes = [...form.querySelectorAll<HTMLInputElement>('input[name="rights"]:enabled')];
  if (boxes.length > 0)
    request.rights = boxes
      .filter((box) => box.checked)
      .map((box) => {
        const [permission = "", resourceId = ""] = box.value.split(" ");
        return { permission, resourceId };
      });
  return request;
}

interface Invitation {
  code: string;
  expiresAt: string;
}
/** The code is only ever in this page. Leaving it loses the code, so nothing moves on by itself. */
function showInvitation({ code, expiresAt }: Invitation, next: string) {
  const result = document.getElementById("result") as HTMLElement;
  const line = (tag: string, text: string) => {
    const element = document.createElement(tag);
    element.textContent = text;
    result.append(element);
    return element;
  };
  line("p", "Pass this code on yourself. It is shown once.");
  line("code", code).id = "code";
  line("p", `It works once, until ${expiresAt.slice(0, 16).replace("T", " ")} UTC.`);
  const copy = line("button", "Copy the code") as HTMLButtonElement;
  copy.type = "button";
  copy.className = "button";
  copy.addEventListener("click", async () => {
    // The code stays readable above, for when the browser does not allow this.
    const copied = await navigator.clipboard.writeText(code).then(
      () => true,
      () => false,
    );
    copy.textContent = copied ? "Copied" : "Couldn't copy. Select the code instead";
  });
  const link = line("a", "Done, go to this person") as HTMLAnchorElement;
  link.href = next;
  result.hidden = false;
}

/** Exactly the file, because the page holds nothing else there. */
for (const button of document.querySelectorAll<HTMLButtonElement>("[data-copies]")) {
  button.hidden = false;
  button.addEventListener("click", async () => {
    const source = document.getElementById(button.dataset.copies ?? "")?.textContent ?? "";
    const copied = await navigator.clipboard.writeText(source).then(
      () => true,
      () => false,
    );
    button.textContent = copied ? "Copied" : "Couldn't copy";
  });
}

/** Says once, on the page the owner returns to, that the change was made. */
const done = sessionStorage.getItem("done");
const banner = document.getElementById("done");
if (done && banner) {
  sessionStorage.removeItem("done");
  banner.textContent = `Done: ${done}`;
  banner.hidden = false;
}

async function run(element: HTMLElement, action: () => Promise<unknown>) {
  outcome.textContent = "";
  element.after(outcome);
  const release = hold(element);
  try {
    await action();
  } catch (error) {
    outcome.textContent = error instanceof Failure ? error.message : "No connection. Try again.";
  }
  release();
}

for (const form of document.querySelectorAll<HTMLFormElement>("form[data-change]"))
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const request = requestOf(form);
    void run(form, async () => {
      // Choosing a new group makes this another kind of change, which creates that group too.
      const creates = form.querySelector<HTMLElement>("[data-creates]:not(:disabled)");
      const type = creates?.dataset.creates ?? form.dataset.change;
      const { next } = await post<{ next: string }>("/api/v1/changes", { type, request });
      sessionStorage.setItem("began", location.pathname);
      location.assign(next);
    });
  });
/** Where the change was asked for, if that page still makes sense after it. */
const beganAt = () => {
  const path = sessionStorage.getItem("began") ?? "";
  return /^\/(people|groups|applications)\/[\w.-]+(\/access)?$/.test(path) ? path : null;
};
// The login site can't know where that was, so its way out leads here first.
if (location.hash === "#canceled") {
  const began = beganAt();
  if (began && began !== location.pathname) location.replace(began);
  else history.replaceState(null, "", location.pathname);
}
for (const form of document.querySelectorAll<HTMLFormElement>("form[data-apply]")) {
  const { apply = "", next: about = "" } = form.dataset;
  const make = () =>
    run(form, async () => {
      const made = await post<{ targetId: string; invitation?: Invitation }>(
        `/api/v1/changes/${apply}/apply`,
      );
      // Back to where this began. Something new has no page until it exists.
      const next = beganAt() ?? (about.endsWith("/") ? about + made.targetId : about);
      if (!made.invitation) {
        sessionStorage.setItem("done", form.dataset.done ?? "");
        return location.replace(next);
      }
      form.remove();
      showInvitation(made.invitation, next);
    });
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    void make();
  });
  // The owner has just confirmed exactly this. The button is for when it fails.
  void make();
}
for (const button of document.querySelectorAll<HTMLElement>('[data-action="logout"]'))
  button.addEventListener("click", () =>
    run(button, async () => {
      try {
        await send("/auth/logout", {}, MESSAGES);
      } catch (error) {
        // Closed already, in another tab. Signing in again would open it.
        if (!(error instanceof Failure) || error.code !== "session_ended") throw error;
      }
      location.assign("/signed-out");
    }),
  );
for (const button of document.querySelectorAll<HTMLElement>("[data-steps]"))
  button.addEventListener("click", () =>
    run(button, async () => {
      await post("/api/v1/steps", { hidden: button.dataset.steps === "hidden" });
      location.reload();
    }),
  );
/** One dialog serves a whole list. What it is about comes from the button that opened it. */
for (const button of document.querySelectorAll<HTMLButtonElement>("[data-opens]"))
  button.addEventListener("click", () => {
    const dialog = document.getElementById(button.dataset.opens ?? "") as HTMLDialogElement;
    const fill: Record<string, string> = JSON.parse(button.dataset.fill ?? "{}");
    for (const [name, value] of Object.entries(fill))
      (dialog.querySelector(`input[name="${name}"]`) as HTMLInputElement).value = value;
    const about = dialog.querySelector(".about") as HTMLElement;
    about.textContent = button.dataset.about ?? "";
    about.hidden = !about.textContent;
    outcome.textContent = "";
    dialog.showModal();
  });
for (const button of document.querySelectorAll<HTMLElement>("[data-closes]"))
  button.addEventListener("click", () => button.closest("dialog")?.close());
/** Asks for those the list had no room for, and keeps what is chosen and what isn't in any list. */
for (const field of document.querySelectorAll<HTMLInputElement>("[data-finds]")) {
  const select = document.getElementById(field.dataset.for ?? "") as HTMLSelectElement;
  let waiting: ReturnType<typeof setTimeout>;
  let latest = 0;
  const find = async () => {
    latest += 1;
    const asked = latest;
    const query = new URLSearchParams({ q: field.value.trim() });
    const response = await fetch(`/api/v1/choices/${field.dataset.finds}?${query}`).catch(
      () => null,
    );
    const found: { id: string; text: string }[] | null = response?.ok
      ? await response.json().catch(() => null)
      : null;
    // A slower answer to an earlier question must not replace a later one.
    if (!found || asked !== latest) return;
    const chosen = select.value;
    for (const option of [...select.options])
      if (!["", "new", chosen].includes(option.value)) option.remove();
    for (const { id, text } of found) if (id !== chosen) select.add(new Option(text, id));
  };
  field.addEventListener("input", () => {
    clearTimeout(waiting);
    waiting = setTimeout(() => void find(), 250);
  });
  // Enter would send the form before anything is chosen.
  field.addEventListener("keydown", (event) => {
    if (event.key === "Enter") event.preventDefault();
  });
}
for (const select of document.querySelectorAll<HTMLSelectElement>("[data-sends]"))
  select.addEventListener("change", () => select.form?.requestSubmit());

for (const box of document.querySelectorAll<HTMLInputElement>("[data-forever]"))
  box.addEventListener("change", () => {
    const date = document.getElementById(box.dataset.forever ?? "") as HTMLInputElement;
    date.disabled = box.checked;
  });
for (const select of document.querySelectorAll<HTMLSelectElement>("[data-shows]")) {
  const part = document.getElementById(select.dataset.shows ?? "") as HTMLFieldSetElement;
  const update = () => {
    part.hidden = part.disabled = select.value !== select.dataset.when;
  };
  select.addEventListener("change", update);
  update();
}
