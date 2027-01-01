import { html } from "hono/html";
import { wordsFor } from "../claims.ts";
import type { MyApp, MyApps } from "../myself.ts";
import type { OwnerNeeds } from "../owner-passkeys.ts";
import type { CredentialView } from "../passkeys.ts";
import { card, icon, kindOf, portalPage, type Signed, square, tile } from "../portal/layout.ts";
import type { ActiveSession, SessionView } from "../sessions.ts";
import { counted, fact, when } from "./shell.ts";

/** What a person can open. An address comes from the configuration, never from the catalog. */
export const appsPage = (
  shell: Signed,
  apps: MyApp[],
  address: (id: string) => string | null,
  /** The client IDs of those with a picture of their own. */
  icons: { has(id: string): boolean } = new Set(),
) =>
  portalPage(
    shell,
    { title: "My apps", on: "login" },
    apps.length === 0
      ? html`<p>You have no apps yet.</p>`
      : html`<ul class="apps">${apps.map((app) => {
          const to = address(app.clientId);
          return html`<li class="card app">
            ${icons.has(app.clientId) ? html`<img class="glow" src="/icons/${app.clientId}" alt="" /><img class="tile" src="/icons/${app.clientId}" alt="" />` : tile(app.name)}
            <div class="grow">
              ${to ? html`<a class="whole" href="${to}">${app.name}</a>` : html`<strong>${app.name}</strong>`}
              ${Object.keys(app.claims).length > 0 ? html`<small>Gets your ${wordsFor(app.claims)}</small>` : ""}
            </div>
            ${to ? icon("out") : ""}
          </li>`;
        })}</ul>`,
  );

const keyRow = (key: CredentialView) => html`<li data-credential="${key.id}">
  <details class="more">
    <summary class="row">${square("key")}<div class="grow"><strong>${key.label}</strong>
      <small>${key.synced === null ? "Password and code" : `Passkey · ${key.synced ? "Can be synced" : "Stays on one device"}`} · ${key.lastUsedAt ? html`Last used ${when(key.lastUsedAt)}` : "Never used"}</small></div>${icon("next")}</summary>
    <div class="pad">
      <form method="post" data-action="rename-key" data-id="${key.id}">
        <label for="name-${key.id}">Name</label>
        <input id="name-${key.id}" name="label" value="${key.label}" required maxlength="100" autocomplete="off" />
        <button>Rename</button>
      </form>
      <button type="button" class="link danger" data-action="revoke-key" data-id="${key.id}" aria-label="Remove ${key.label}">Remove</button>
    </div>
  </details>
</li>`;

/** What an owner should know who would be locked out, or held up, by a lost passkey. */
const passkeyNote = ({ isOwner, keys, needed }: OwnerNeeds) =>
  !isOwner || (keys >= needed && keys > 1)
    ? ""
    : html`<div class="calm-note"><p>${
        keys < needed
          ? html`<strong>Owners here need ${counted(needed)} passkeys, and you have ${counted(keys)}.</strong>
              You can still sign in, but not remove any. Add another one on another device, such as a security key.`
          : html`<strong>You have one passkey.</strong> If you lose it, an operator has to restore your
              account on the server. Add a second one on another device, such as a security key.`
      }</p></div>`;
/** It must not promise what would be refused. */
const lostOne = ({ isOwner, keys, needed }: OwnerNeeds) =>
  keys < 2
    ? ""
    : html`<p class="note">Lost one? ${
        isOwner && keys <= needed
          ? "Add another one first, and then remove it here."
          : `Remove it here. ${keys === 2 ? "The other keeps" : "The others keep"} working.`
      }</p>`;

export const profilePage = (
  shell: Signed,
  { session, me, needs }: { session: SessionView; me: MyApps; needs: OwnerNeeds },
  keys: CredentialView[],
  sessions: ActiveSession[],
) =>
  portalPage(
    shell,
    { title: "My profile", on: "login" },
    html`${passkeyNote(needs)}<div class="columns">
      <div>
        ${card(
          "keys",
          "Ways to sign in",
          html`<ul>${keys.map(keyRow)}
            <li><details class="more">
              <summary class="row">${square("plus")}<div class="grow"><strong>Add a passkey</strong></div>${icon("next")}</summary>
              <div class="pad">
                <form method="post" data-action="add-key">
                  <label for="label">Name for a new passkey</label>
                  <input id="label" name="label" required maxlength="100" autocomplete="off" />
                  <button>Add passkey</button>
                </form>
              </div>
            </details></li>
          </ul>${lostOne(needs)}`,
        )}
        ${card(
          "sessions",
          "Where you're signed in",
          html`<ul>${sessions.map(
            (item) => html`<li class="row" data-session="${item.current ? "current" : "other"}">
              ${square("screen")}<div class="grow">${item.current ? "This browser" : "Another browser"}
                <small>Signed in ${when(item.createdAt)}${item.applications.length > 0 ? ` · ${item.applications.join(", ")}` : ""}</small></div>
              ${item.current ? "" : html`<button type="button" class="link danger" data-action="end-session" data-id="${item.id}">End session</button>`}
            </li>`,
          )}</ul>`,
        )}
      </div>
      <div>
        ${card(
          "account",
          "Account",
          html`<dl class="facts pad">
            ${fact("Name", session.displayName)} ${fact("Email address", session.email)}
            ${fact("Type", kindOf(me))}
            ${me.sponsor ? fact("Sponsor", me.sponsor) : ""}
            ${me.expiresAt ? fact("Account ends", when(me.expiresAt)) : ""}
          </dl>`,
        )}
      </div>
    </div>`,
  );
