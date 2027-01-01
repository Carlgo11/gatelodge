import { html } from "hono/html";
import type { Portrait } from "../directory.ts";
import type { NoPolicies, PolicyReport } from "../policies.ts";
import { type Content, documentOf, mark, outcome, type Shell } from "../web/shell.ts";

export interface Signed extends Shell {
  person: Portrait;
  /** Null for everyone who may not open the portal. */
  portal: string | null;
  login: string;
  /** Not for someone who signed in with a password. */
  profile: boolean;
  /** Only in the portal, for whoever may read them. */
  policies?: PolicyReport | NoPolicies;
}
type Section = "apps" | "profile" | "people" | "applications" | "groups" | "audit";
const SECTIONS: Record<Section, { name: string; path: string; on: "login" | "portal" }> = {
  apps: { name: "My apps", path: "/", on: "login" },
  profile: { name: "Profile", path: "/profile", on: "login" },
  people: { name: "People", path: "/people", on: "portal" },
  applications: { name: "Applications", path: "/applications", on: "portal" },
  groups: { name: "Groups", path: "/groups", on: "portal" },
  audit: { name: "Audit log", path: "/audit", on: "portal" },
};

const PATHS = {
  next: "m9 6 6 6-6 6",
  close: "M6 6l12 12M6 18 18 6",
  search: "M20 20l-5-5M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0",
  plus: "M5 12h14M12 5v14",
  key: "M14 4a6 6 0 1 1-3 10l-6 6H2v-4l6-6a6 6 0 0 1 6-6ZM15 8h.1",
  screen: "M2 4H22V17H2ZM12 17v4M8 21h8",
  group: "M15 20v-2a6 5 0 0 0-12 0v2M13 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0M17 4q6 3 0 6M18 14q4 1 4 6",
  log: "M3 11a9 9 0 1 1 1 6M3 5v6h6M12 7v5l3 2",
  code: "m8 7-5 5 5 5M16 7l5 5-5 5",
  out: "M7 17 17 7M8 7h9v9",
} as const;
export const icon = (name: keyof typeof PATHS) =>
  html`<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="${PATHS[name]}" /></svg>`;
export const square = (name: keyof typeof PATHS) => html`<span class="square">${icon(name)}</span>`;
const letters = (name: string) =>
  name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => [...part][0]?.toUpperCase())
    .join("");
export const face = (name: string) =>
  html`<span class="face" aria-hidden="true">${letters(name)}</span>`;
/** Always the same color for the same application. Inline styles are not allowed here. */
export const tile = (name: string) => {
  const tint = [...name].reduce((sum, part) => sum + (part.codePointAt(0) ?? 0), 0) % 6;
  return html`<span class="tile tint-${tint}" aria-hidden="true">${[...name][0]?.toUpperCase()}</span>`;
};

interface Head {
  title: string;
  /** Where the page belongs, and whether it is the page of the section itself. */
  section?: Section;
  inside?: boolean;
  about?: Content | string;
  actions?: Content | string;
  /** The site that shows the page. Its script runs there, and signing out ends its session. */
  on?: "login" | "portal";
  /** A question to answer first. The page leads nowhere else. */
  asking?: boolean;
}
export const portalPage = (
  shell: Signed,
  { title, section, inside = false, about = "", actions = "", on = "portal", asking }: Head,
  body: Content,
) => {
  const { person, portal, login, profile } = shell;
  const shown = Object.entries(SECTIONS).filter(
    ([id, tab]) => (tab.on === "login" || portal) && (id !== "profile" || profile),
  );
  const to = (tab: (typeof SECTIONS)[Section]) =>
    `${tab.on === on ? "" : tab.on === "login" ? login : portal}${tab.path}`;
  const me = html`${face(person.name)}<span>${person.name}</span>`;
  return documentOf(
    shell,
    title,
    { style: "portal", script: on === "login" ? "app" : "portal" },
    html`<header>
        <div class="top">
          <a class="brand" href="${to(SECTIONS.apps)}">${mark(shell.brand)}</a>
          ${
            asking
              ? ""
              : html`<nav aria-label="Pages">
            ${shown.map(([id, tab]) => html`<a href="${to(tab)}" ${id === section ? html`aria-current="${inside ? "true" : "page"}"` : ""}>${tab.name}</a>`)}
          </nav>`
          }
          <div class="me">
            ${profile && !asking ? html`<a href="${to(SECTIONS.profile)}" aria-label="Your profile, ${person.name}">${me}</a>` : html`<div>${me}</div>`}
            ${asking ? "" : html`<button type="button" class="link" data-action="logout">Sign out</button>`}
          </div>
        </div>
      </header>
      <main ${asking ? html`class="asking"` : ""}>
        ${section && inside ? html`<a class="back" href="${to(SECTIONS[section])}">${icon("next")}${SECTIONS[section].name}</a>` : ""}
        <p id="done" role="status" hidden></p>
        ${shell.policies && "problem" in shell.policies ? html`<p class="warning">The policy files are wrong, so nobody can open an application. <a href="/policies">See why</a></p>` : ""}
        <div class="title">
          <div><h1>${title}</h1>${about ? html`<p>${about}</p>` : ""}</div>
          ${actions}
        </div>
        ${body} ${outcome}
      </main>`,
  );
};

export const kindOf = ({ owner, guest }: { owner: boolean; guest: boolean }) =>
  owner ? "Owner" : guest ? "Guest" : "Member";
export const card = (id: string, title: string, content: Content) =>
  html`<section class="card" aria-labelledby="${id}"><h2 id="${id}">${title}</h2>${content}</section>`;
/** One line of a card: a picture, a name with something about it, and what can be done with it. */
export const row = (
  picture: Content | string,
  name: Content | string,
  about: Content | string,
  end: Content | string = "",
) =>
  html`<li class="row">${picture}<div class="grow">${name}${about ? html`<small>${about}</small>` : ""}</div>${end}</li>`;
export const link = (href: string, text: string) =>
  html`<a class="whole" href="${href}">${text}</a>`;

/** Opens a dialog. `fill` puts values into its form, so a list of many needs only one dialog. */
export const opens = (
  dialog: string,
  text: string,
  {
    fill = {},
    about = "",
    look = "link",
  }: { fill?: Record<string, string>; about?: string; look?: string } = {},
) =>
  html`<button type="button" class="${look}" data-opens="${dialog}" data-about="${about}" data-fill="${JSON.stringify(fill)}" ${about ? html`aria-label="${text} ${about}"` : ""}>${text}</button>`;
/** A line at the end of a card that opens a dialog. */
export const opening = (dialog: string, text: string) =>
  html`<li class="row">${square("plus")}<div class="grow"><button type="button" class="whole" data-opens="${dialog}">${text}</button></div>${icon("next")}</li>`;
/** Only asks. What is asked for is shown and confirmed on the login site. */
export const dialog = (id: string, title: string, hint: string, form: Content) =>
  html`<dialog id="${id}" aria-labelledby="${id}-title">
    <h2 id="${id}-title">${title}</h2>
    <p class="about" hidden></p>
    ${hint ? html`<p>${hint}</p>` : ""}
    ${form}
    <button type="button" class="close" data-closes aria-label="Close">${icon("close")}</button>
  </dialog>`;
