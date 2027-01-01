import { html } from "hono/html";
import type { Portrait } from "../directory.ts";
import type { NoPolicies, PolicyReport } from "../policies.ts";
import { type Content, documentOf, mark, outcome, type Shell } from "../web/shell.ts";

export interface Signed extends Shell {
  person: Portrait & { email: string };
  /** Null for everyone who may not open the portal. */
  portal: string | null;
  login: string;
  /** Not for someone who signed in with a password. */
  profile: boolean;
  /** The client IDs of the applications with a picture of their own. */
  icons?: { has(id: string): boolean };
  /** Only in the portal, where the look does not say whose installation this is. */
  organization?: string | null;
  /** Only in the portal, for whoever may read them. */
  policies?: PolicyReport | NoPolicies;
}
type Section = "overview" | "people" | "groups" | "applications" | "audit" | "system";
const SECTIONS: Record<Section, { name: string; picture: keyof typeof PATHS }> = {
  overview: { name: "Overview", picture: "screen" },
  people: { name: "People", picture: "person" },
  groups: { name: "Groups", picture: "group" },
  applications: { name: "Applications", picture: "apps" },
  audit: { name: "Audit log", picture: "log" },
  system: { name: "System information", picture: "info" },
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
  person: "M16 8a4 4 0 1 1-8 0 4 4 0 1 1 8 0M4 21a8 7 0 0 1 16 0",
  apps: "M4 4h6v6H4ZM14 4h6v6h-6ZM4 14h6v6H4ZM14 14h6v6h-6Z",
  info: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 11v5M12 8h.1",
  leave: "M10 4H4v16h6M9 12h11M16 8l4 4-4 4",
  tools: "M4 6h16M4 12h16M4 18h16",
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
/** Its icon, or a letter that always has the same color. Inline styles are not allowed here. */
export const tile = ({ icons }: Signed, clientId: string, name: string) => {
  if (icons?.has(clientId)) return html`<img class="tile" src="/icons/${clientId}" alt="" />`;
  const tint = [...name].reduce((sum, part) => sum + (part.codePointAt(0) ?? 0), 0) % 6;
  return html`<span class="tile tint-${tint}" aria-hidden="true">${[...name][0]?.toUpperCase()}</span>`;
};

interface Head {
  title: string;
  /** Beside the title. */
  picture?: Content;
  /** Where the page belongs in Administration, and whether it is only below that section. */
  section?: Section;
  inside?: boolean;
  about?: Content | string;
  actions?: Content | string;
  /** The site that shows the page. Its script runs there, and signing out ends its session. */
  on?: "login" | "portal";
  /** A question to answer first. The page leads nowhere else. */
  asking?: boolean;
}
/** A disclosure with ordinary links, so it opens without a script and the keys work as on any page. */
const accountMenu = ({ person, portal, login, profile }: Signed, on: "login" | "portal") => {
  const at = on === "login" ? "" : login;
  return html`<details class="menu">
    <summary aria-label="Account, ${person.name}">${face(person.name)}<span>${person.name}</span>${icon("next")}</summary>
    <ul>
      <li class="self">${person.name}<small>${person.email}</small></li>
      ${profile ? html`<li><a href="${at}/profile">${icon("person")}My profile</a></li>` : ""}
      <li><a href="${at}/">${icon("apps")}My apps</a></li>
      ${on === "login" && portal ? html`<li><a href="${portal}">${icon("tools")}Administration</a></li>` : ""}
      ${
        on === "login"
          ? html`<li class="apart"><button type="button" data-action="logout">${icon("leave")}Sign out</button></li>`
          : html`<li class="apart"><button type="button" data-action="logout">${icon("close")}<span>Close administration<small>Doesn't sign you out</small></span></button></li>
            <li><a href="${login}/sign-out">${icon("leave")}Sign out</a></li>`
      }
    </ul>
  </details>`;
};
const sections = (current: Section | undefined, inside: boolean) =>
  html`<nav class="sections" aria-label="Administration"><ul>${Object.entries(SECTIONS).map(
    ([id, { name, picture }]) =>
      html`<li><a href="/${id}" ${id === current ? html`aria-current="${inside ? "true" : "page"}"` : ""}>${icon(picture)}${name}</a></li>`,
  )}</ul></nav>`;

export const portalPage = (
  shell: Signed,
  {
    title,
    picture,
    section,
    inside = false,
    about = "",
    actions = "",
    on = "portal",
    asking,
  }: Head,
  body: Content,
) => {
  const { person } = shell;
  const administers = on === "portal";
  const here = section && SECTIONS[section];
  const main = html`<main ${asking ? html`class="asking"` : ""}>
    ${section && here && inside ? html`<a class="back" href="/${section}">${icon("next")}${here.name}</a>` : ""}
    <p id="done" role="status" hidden></p>
    ${shell.policies && "problem" in shell.policies ? html`<p class="warning">The policy files are wrong, so nobody can open an application. <a href="/policies">See why</a></p>` : ""}
    <div class="title">
      <div class="headline">${picture ?? ""}<div><h1>${title}</h1>${about ? html`<p>${about}</p>` : ""}</div></div>
      ${actions}
    </div>
    ${body} ${outcome}
  </main>`;
  return documentOf(
    shell,
    title,
    { style: "portal", script: on === "login" ? "app" : "portal" },
    html`<header ${administers ? html`class="admin"` : ""}>
        <div class="top">
          <a class="brand" href="/">${mark(shell.brand)}</a>
          ${administers ? html`<span class="place-name">Administration</span>` : ""}
          ${(administers || asking) && shell.organization ? html`<span class="organization">${shell.organization}</span>` : ""}
          ${asking ? html`<div class="asked">${face(person.name)}<span>${person.name}</span></div>` : accountMenu(shell, on)}
        </div>
      </header>
      ${
        administers
          ? html`<details class="switch">
                <summary class="here">${here ? html`${icon(here.picture)}${here.name}` : html`${icon("tools")}Sections`}${icon("next")}</summary>
                ${sections(section, inside)}
              </details>
              <div class="frame">${sections(section, inside)}${main}</div>`
          : main
      }`,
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
