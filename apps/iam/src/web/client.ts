/// <reference lib="dom" />
import {
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  startAuthentication,
  startRegistration,
} from "@simplewebauthn/browser";
import type { MethodId } from "../authentication.ts";
import { isPlain } from "../plain.ts";
import { Failure, hold, outcome, send } from "./browser.ts";

const MESSAGES: Record<string, string> = {
  invalid_invitation: "That code can't be used. Ask for a new one.",
  verification_failed: "That passkey couldn't be verified. Try again.",
  session_ended: "Your session has ended. Reload the page to continue.",
  request_expired: "This request has expired. Go back to the application and start again.",
  weak_password:
    "Choose a longer or less predictable password. It needs 12 characters and can't contain your name.",
  proof_required: "Sign in with a passkey to do this.",
  not_found: "This request is no longer waiting. Go back and start again.",
  last_key: "This passkey can't be removed. Add another one first.",
  last_owner: "This passkey can't be removed. Add another one first.",
  too_many_attempts: "Too many attempts. Wait a minute, then try again.",
};
const post = <T>(path: string, body: unknown = {}) => send<T>(path, body, MESSAGES);

async function authenticate(target: {
  purpose: string;
  credentialId?: string;
  operationId?: string;
  loginChallenge?: string;
}) {
  const begun = await post<{ ceremony: string; options: PublicKeyCredentialRequestOptionsJSON }>(
    "/passkeys/authentication/options",
    target,
  );
  const response = await startAuthentication({ optionsJSON: begun.options });
  const { purpose, loginChallenge } = target;
  return post<{ next?: string }>("/passkeys/authentication/verify", {
    purpose,
    ceremony: begun.ceremony,
    response,
    ...(loginChallenge ? { loginChallenge } : {}),
  });
}
/** Checked before the browser makes a passkey, or a refused name would leave one on the device. */
function keyName(form: HTMLElement): string {
  const name = field(form, "label");
  if (!isPlain(name))
    throw new Failure("That name has hidden characters or combined emoji. Choose a simpler one.");
  return name;
}
async function register(flow: "enroll" | "add_key", label: string) {
  const begun = await post<{ ceremony: string; options: PublicKeyCredentialCreationOptionsJSON }>(
    "/passkeys/registration/options",
    { flow },
  );
  const response = await startRegistration({ optionsJSON: begun.options });
  return post("/passkeys/registration/verify", {
    flow,
    ceremony: begun.ceremony,
    label,
    response,
  });
}

/** Signs in with each method the server may list, and says where to go next. */
const methods: Record<
  MethodId,
  (target: { loginChallenge?: string }) => Promise<{ next?: string }>
> = {
  passkey: (target) => authenticate({ purpose: "login", ...target }),
  password: (target) =>
    typed(() =>
      post("/password/login", {
        email: raw("email").trim(),
        password: raw("password"),
        code: digits("code"),
        ...target,
      }),
    ),
};
/** Something typed was wrong. The server does not say what. */
async function typed<T>(task: () => Promise<T>): Promise<T> {
  try {
    return await task();
  } catch (error) {
    if (!(error instanceof Failure) || error.code !== "verification_failed") throw error;
    throw new Failure("Those details don't match. Check them and use a new code.", error.code);
  }
}
const raw = (id: string) => (document.getElementById(id) as HTMLInputElement | null)?.value ?? "";
const digits = (id: string) => raw(id).replace(/\s/g, "");

/** What the sign-in page asks after the choice of a method, one view each. */
const QUESTIONS: Partial<Record<MethodId, string[]>> = { password: ["email", "password", "code"] };
let view = "method";
const chosen = () =>
  (document.querySelector<HTMLInputElement>('input[name="method"]:checked')?.value ??
    "") as MethodId;
const views = () => ["method", ...(QUESTIONS[chosen()] ?? [])];
function show(next: string) {
  const moved = next !== view;
  view = next;
  for (const part of document.querySelectorAll<HTMLElement>("[data-view]")) {
    part.hidden = part.dataset.view !== view;
    // The browser checks only the fields that can be seen.
    if (part instanceof HTMLFieldSetElement && part.className === "fields")
      part.disabled = part.hidden;
  }
  const back = document.querySelector<HTMLElement>('[data-action="back"]');
  if (back) back.hidden = view === "method";
  if (moved) document.getElementById(view)?.focus();
}

/** An action that leaves the page as it is, for the next input. */
const STAY = "stay";
const actions: Record<string, (element: HTMLElement) => Promise<unknown>> = {
  async back() {
    show(views()[views().indexOf(view) - 1] ?? "method");
    return STAY;
  },
  async login() {
    const following = views()[views().indexOf(view) + 1];
    if (following) {
      show(following);
      return STAY;
    }
    // Present when an application sent the person here. The server decides where they go next.
    const loginChallenge = new URLSearchParams(location.search).get("login_challenge");
    const method = methods[chosen()];
    if (!method) return STAY;
    const { next } = await method(loginChallenge ? { loginChallenge } : {});
    location.assign(next ?? "/");
  },
  async redeem(form) {
    await post("/enrollment/redeem", { invitation: field(form, "invitation") });
    location.assign("/enroll");
  },
  async enroll(form) {
    await register("enroll", keyName(form));
    location.assign("/enroll");
  },
  async "set-password"(form) {
    const setup = field(form, "setup");
    await typed(() =>
      post("/enrollment/password", {
        setup,
        password: raw("new-password"),
        code: digits("new-code"),
      }),
    );
    location.assign("/enroll");
  },
  async finish() {
    try {
      await post("/enrollment/finish");
    } catch (error) {
      // The operator asked for more meanwhile. The page says how many.
      if (error instanceof Failure && error.code === "last_key") return location.assign("/enroll");
      throw error;
    }
    location.assign("/login");
  },
  async "add-key"(form) {
    const name = keyName(form);
    // Step-up rotates the session cookie, not the page token.
    await authenticate({ purpose: "add_key" });
    await register("add_key", name);
    location.reload();
  },
  async "rename-key"(form) {
    await post(`/credentials/${form.dataset.id}/rename`, { label: keyName(form) });
    location.reload();
  },
  async "revoke-key"(button) {
    const id = button.dataset.id ?? "";
    await authenticate({ purpose: "revoke_key", credentialId: id });
    await post(`/credentials/${id}/revoke`);
    location.reload();
  },
  async "end-session"(button) {
    await post(`/sessions/${button.dataset.id}/end`);
    location.reload();
  },
  async confirm(form) {
    await authenticate({ purpose: "operation", operationId: form.dataset.id ?? "" });
    const { next } = form.dataset;
    if (next) location.assign(next);
    else outcome.textContent = "Confirmed. Go back to the application to continue.";
  },
  async logout() {
    await post("/logout");
    location.assign("/signed-out");
  },
};
const field = (form: HTMLElement, name: string) =>
  String(new FormData(form as HTMLFormElement).get(name) ?? "").trim();

async function perform(element: HTMLElement) {
  const action = actions[element.dataset.action ?? ""];
  if (!action) return;
  outcome.textContent = "";
  // Show the outcome next to what was pressed.
  if (element.parentElement?.tagName === "LI") element.parentElement.append(outcome);
  else element.after(outcome);
  const release = hold(element);
  try {
    if ((await action(element)) === STAY) release();
  } catch (error) {
    // The browser reports a dismissed or timed-out prompt as an ordinary error.
    outcome.textContent =
      error instanceof Failure ? error.message : "The passkey prompt was closed. Nothing changed.";
    release();
    // A code that was tried is no good for the next attempt.
    const code = document.querySelector<HTMLInputElement>("#code:enabled");
    if (code) {
      code.value = "";
      code.focus();
    }
  }
}
for (const element of document.querySelectorAll<HTMLElement>("[data-action]"))
  element.addEventListener(element.tagName === "FORM" ? "submit" : "click", (event) => {
    event.preventDefault();
    void perform(element);
  });

show("method");
