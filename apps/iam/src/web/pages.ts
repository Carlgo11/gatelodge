import { html } from "hono/html";
import { encode } from "uqr";
import type { EnrollmentState } from "../passkeys.ts";
import type { PasswordSetup } from "../passwords.ts";
import type { SessionView } from "../sessions.ts";
import type { Brand } from "./branding.ts";
import type { OfferedMethod } from "./methods.ts";
import {
  attribution,
  type Content,
  counted,
  documentOf,
  mark,
  outcome,
  type Shell,
} from "./shell.ts";

/** One centered pane for one thing to do. */
export const page = (
  shell: Shell,
  title: string,
  body: Content,
  script: "app" | "portal" = "app",
) =>
  documentOf(
    shell,
    title,
    { style: "app", script },
    html`<div class="pane">
      <header>${mark(shell.brand)}</header>
      <main>
        <h1>${title}</h1>
        ${body} ${outcome}
      </main>
      <footer>
        <p>${shell.brand.messages.help}</p>
        ${shell.brand.supportEmail ? html`<p><a href="mailto:${shell.brand.supportEmail}">${shell.brand.supportEmail}</a></p>` : ""}
        ${shell.brand.attribution ? attribution : ""}
      </footer>
    </div>`,
  );

const methodRow = (method: OfferedMethod, chosen: boolean, destination: string) => html`<label>
  <span>
    <strong>${method.label}</strong>
    <small>${method.usable ? method.description : `Not accepted by ${destination}`}</small>
  </span>
  <input type="radio" name="method" value="${method.id}" ${chosen ? "checked" : ""} ${method.usable ? "" : "disabled"} />
</label>`;

/**
 * One question at a time. The script moves between the views and sends all answers together, so the
 * page never tells which of them was wrong.
 */
const passwordViews = html`<fieldset class="fields" data-view="email" disabled hidden>
    <label for="email">Email address</label>
    <input id="email" name="email" type="email" required autocomplete="username" autocapitalize="off" spellcheck="false" maxlength="254" />
  </fieldset>
  <fieldset class="fields" data-view="password" disabled hidden>
    <label for="password">Password</label>
    <input id="password" name="password" type="password" required autocomplete="current-password" maxlength="128" />
  </fieldset>
  <fieldset class="fields" data-view="code" disabled hidden>
    <label for="code">Code from your authenticator app</label>
    <input id="code" name="code" required autocomplete="one-time-code" inputmode="numeric" pattern="[0-9 ]{6,7}" maxlength="7" title="6 digits" />
  </fieldset>`;

export const loginPage = (
  shell: Shell,
  view: { methods: OfferedMethod[]; application?: string; canSignOut?: boolean },
) => {
  const { signInTitle, signInMessage } = shell.brand.messages;
  const first = view.methods.find((method) => method.usable);
  const destination = view.application ?? "this page";
  return page(
    shell,
    signInTitle,
    html`${view.application ? html`<p>To continue to <strong>${view.application}</strong></p>` : ""}
      ${signInMessage ? html`<p data-view="method">${signInMessage}</p>` : ""}
      <form method="post" data-action="login">
        <fieldset class="methods" data-view="method">
          <legend>Sign-in method</legend>
          ${view.methods.map((method) => methodRow(method, method === first, destination))}
        </fieldset>
        ${view.methods.some((method) => method.id === "password" && method.usable) ? passwordViews : ""}
        <button ${first ? "" : "disabled"}>Continue</button>
        <button type="button" class="plain" data-action="back" hidden>Back</button>
      </form>
      ${
        view.canSignOut
          ? html`<div class="notice" data-view="method">
              <p>You are still signed in from before.</p>
              <button type="button" data-action="logout">Sign out</button>
            </div>`
          : ""
      }`,
  );
};

const FAILED: Record<string, [title: string, text: string]> = {
  unavailable: [
    "This didn't work",
    "Something went wrong on our side. Wait a moment, then try again.",
  ],
  // The same whether it is unknown, removed or turned off, because anyone can ask.
  application_closed: [
    "This application can't be opened",
    "Trying it again won't help. Ask whoever runs it, and give them the reference below.",
  ],
};
/** Fixed text only. It must not repeat anything from a link. */
export const errorPage = (brand: Brand, correlationId: string, code: string) => {
  const [title, text] = FAILED[code] ?? [
    "This didn't work",
    "This link has expired or was already used. Go back to the application and start again.",
  ];
  return page(
    { brand, csrf: "" },
    title,
    html`<p>${text}</p>
      <p><a href="/">Go to your apps</a></p>
      <p class="quiet">Reference: ${correlationId}</p>`,
  );
};

/** For whoever comes from Administration, which can't end the sign-in itself. */
export const signOutPage = (shell: Shell) =>
  page(
    shell,
    "Sign out?",
    html`<p>This ends your sign-in in this browser, and Administration with it.</p>
      <form method="post" data-action="logout"><button>Sign out</button></form>
      <p><a href="/">Back to My apps</a></p>`,
  );
export const signedOutPage = (brand: Brand) =>
  page(
    { brand, csrf: "" },
    "You're signed out",
    html`<p>Some apps keep a sign-in of their own. Sign out there as well if others use this computer.</p>
      <p><a href="/login">Sign in again</a></p>`,
  );

export const invitationPage = (shell: Shell) =>
  page(
    shell,
    "Use an invitation",
    html`<p>Paste the code you were given. It works once and expires after 15 minutes.</p>
      <form method="post" data-action="redeem">
        <label for="invitation">Invitation code</label>
        <input id="invitation" name="invitation" required autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="100" />
        <button>Continue</button>
      </form>
      <p class="quiet">Already set up? <a href="/login">Sign in</a></p>`,
  );

/** Drawn here, so the secret never leaves this service for another one. */
function qrCode(text: string) {
  const { data, size } = encode(text, { border: 2 });
  const path = data
    .flatMap((row, y) => row.map((dark, x) => (dark ? `M${x} ${y}h1v1h-1z` : "")))
    .join("");
  return html`<svg class="qr" viewBox="0 0 ${size} ${size}" role="img" aria-label="QR code for your authenticator app"><path d="${path}" /></svg>`;
}

const passkeyForm = (
  first = true,
  button = "Create passkey",
) => html`<form method="post" data-action="enroll">
  <label for="label">Name this passkey</label>
  <input id="label" name="label" required maxlength="100" placeholder="For example: ${first ? "Work laptop" : "Security key"}" />
  <button>${button}</button>
</form>`;
const passwordForm = (
  { setup, secret, uri }: PasswordSetup,
  email: string,
) => html`<form method="post" data-action="set-password">
  <input type="hidden" name="setup" value="${setup}" />
  <input name="email" value="${email}" autocomplete="username" readonly hidden />
  <label for="new-password">Choose a password</label>
  <input id="new-password" name="password" type="password" required autocomplete="new-password" minlength="12" maxlength="128" aria-describedby="rule" />
  <p class="quiet hint" id="rule">At least 12 characters, without your name in it.</p>
  <p>Scan this with an authenticator app, then enter the code it shows.</p>
  ${qrCode(uri)}
  <p class="quiet">Can't scan it? Enter this key in the app:<br /><code>${secret.match(/.{1,4}/g)?.join(" ")}</code></p>
  <label for="new-code">Code from the app</label>
  <input id="new-code" name="code" required autocomplete="one-time-code" inputmode="numeric" pattern="[0-9 ]{6,7}" maxlength="7" />
  <button>Save password</button>
</form>`;

const readyList = (added: EnrollmentState["added"]) =>
  added.length === 0
    ? ""
    : html`<section aria-labelledby="added">
        <h2 id="added">Ready to use</h2>
        <ul>${added.map((credential) => html`<li><div><strong>${credential.label}</strong></div></li>`)}</ul>
      </section>`;
const finishForm = (label = "Finish", plain = false) =>
  html`<form method="post" data-action="finish"><button ${plain ? html`class="plain"` : ""}>${label}</button></form>`;

/** Owners have passkeys only. One who has enough is offered a spare before they finish. */
const ownerEnrollmentPage = (
  shell: Shell,
  session: SessionView,
  { needed, remaining, added }: EnrollmentState,
) => {
  const first = added.length === 0;
  const chosen =
    needed > 1
      ? html`<p>Owners here need <strong>${counted(needed)}</strong> passkeys. Your operator has chosen that. ${first ? "Use separate devices or security keys." : "Use another device or a security key."}</p>`
      : "";
  if (first)
    return page(
      shell,
      needed > 1 ? "Create your passkeys" : "Create your passkey",
      html`<p>This sets up the account <strong>${session.email}</strong>.</p>
        <p>A passkey replaces a password. It is kept on this device, in a password manager or on a security key.</p>
        ${chosen} ${passkeyForm()}`,
    );
  if (remaining > 0)
    return page(
      shell,
      `Add ${counted(remaining)} more passkey${remaining === 1 ? "" : "s"}`,
      html`${readyList(added)} ${chosen} ${passkeyForm(false)}`,
    );
  if (added.length === 1)
    return page(
      shell,
      "Your passkey works",
      html`${readyList(added)}
        <section aria-labelledby="more">
          <h2 id="more">Add a spare (recommended)</h2>
          <p>If you lose your only passkey, an operator has to restore your account on the server. So use another device or a security key. Two passkeys in the same password manager are lost together.</p>
          ${passkeyForm(false, "Create another passkey")}
        </section>
        ${finishForm("Finish with one passkey", true)}`,
    );
  return page(
    shell,
    "Your passkeys work",
    html`${readyList(added)} ${finishForm()}
      <p>Or add another one.</p>
      ${passkeyForm(false, "Create another passkey")}`,
  );
};

export const enrollmentPage = (
  shell: Shell,
  session: SessionView,
  state: EnrollmentState,
  setup?: PasswordSetup,
) => {
  const { isOwner, added } = state;
  if (isOwner) return ownerEnrollmentPage(shell, session, state);
  return page(
    shell,
    "Set up how you sign in",
    html`<p>This sets up the account <strong>${session.email}</strong>.</p>
      ${readyList(added)}
      ${
        added.length > 0
          ? html`${finishForm()}
              <p>Or add another way to sign in. A spare helps if you lose one.</p>`
          : ""
      }
      <details name="method" ${added.length === 0 ? "open" : ""}>
        <summary><strong>Passkey</strong><small>Recommended. Nothing to remember or type</small></summary>
        ${passkeyForm()}
      </details>
      ${
        setup
          ? html`<details name="method">
              <summary><strong>Password and code</strong><small>Needs an authenticator app. Some applications don't accept it</small></summary>
              ${passwordForm(setup, session.email)}
            </details>`
          : ""
      }`,
  );
};
