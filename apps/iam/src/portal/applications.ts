import { html } from "hono/html";
import { type Claims, wordsFor } from "../claims.ts";
import { type Config, PORTAL_CLIENT } from "../config.ts";
import {
  type ApplicationDetail,
  type ApplicationRow,
  AUDIT_VIEWS,
  type AuditQuery,
  type AuditRow,
} from "../directory.ts";
import { type Content, fact } from "../web/shell.ts";
import {
  card,
  face,
  icon,
  link,
  opening,
  portalPage,
  row,
  type Signed,
  square,
  tile,
} from "./layout.ts";
import { limiting, policiesAt, reportOf } from "./needs.ts";
import {
  choosePerson,
  counted,
  eventRow,
  filter,
  granting,
  held,
  joining,
  KEY_KINDS,
  needed,
  none,
  opened,
  VIEWS,
} from "./pages.ts";

const isPortal = ({ clientId }: { clientId: string }) => clientId === PORTAL_CLIENT;
export const applicationsPage = (shell: Signed, applications: ApplicationRow[]) =>
  portalPage(
    shell,
    {
      title: "Applications",
      section: "applications",
      actions: html`<div class="actions"><a class="button quiet" href="/policies">${icon("code")}Policies</a>
        <a class="button" href="/connect">${icon("plus")}Connect an application</a></div>`,
    },
    html`${
      applications.every(isPortal)
        ? html`<section class="card empty">${square("apps")}<h2>No applications connected</h2>
            <p>An application is described in a file and deployed with the installation, so nobody can redirect sign-ins from this page. We help you write the file.</p></section>`
        : ""
    }
    <section class="card" aria-label="Applications">
      <ul>
        ${applications.map((app) =>
          row(
            tile(shell, app.clientId, app.name),
            link(`/applications/${app.clientId}`, app.name),
            `${app.enabled ? "" : "Nobody now, "}${counted(app.enabled ? app.people : app.kept, "person", "people")}${app.enabled ? "" : " once it is on"} · ${counted(app.groups, "group", "groups")}`,
            html`${app.enabled ? "" : html`<span class="badge" data-state="suspended">Turned off</span>`}${icon("next")}`,
          ),
        )}
      </ul>
    </section>`,
  );

const TABS = {
  "": "Overview",
  access: "Access",
  configuration: "Configuration",
  requirements: "Policy requirements",
  activity: "Activity",
} as const;
const at = ({ clientId }: ApplicationDetail, view: keyof typeof TABS) =>
  `/applications/${clientId}${view ? `/${view}` : ""}`;
const pageOf = (shell: Signed, app: ApplicationDetail, view: keyof typeof TABS, body: Content) =>
  portalPage(
    shell,
    {
      title: app.name,
      picture: tile(shell, app.clientId, app.name),
      section: "applications",
      inside: true,
      about: app.enabled ? "" : "Turned off. Nobody can use it. The access given in it is kept.",
      actions:
        view !== "access" && !isPortal(app)
          ? html`<a class="button" href="${at(app, "access")}">Give access</a>`
          : "",
    },
    html`<nav class="tabs" aria-label="${app.name}">${Object.entries(TABS).map(
      ([id, name]) =>
        html`<a href="${at(app, id as keyof typeof TABS)}" ${id === view ? html`aria-current="page"` : ""}>${name}</a>`,
    )}</nav>
    ${body}`,
  );

const minutes = (n: number) =>
  n % 60 === 0 ? counted(n / 60, "hour", "hours") : counted(n, "minute", "minutes");
const rulesOf = (app: ApplicationDetail) => {
  const facts: [string, Content | string][] = [
    ["Signs in with", app.methods.map((method) => KEY_KINDS[method] ?? method).join(", ")],
    ["Longest session", minutes(app.absoluteMinutes)],
    ["Idle limit", minutes(app.idleMinutes)],
  ];
  if (app.verifiedMinutes !== null)
    facts.push(["Accepts a sign-in no older than", minutes(app.verifiedMinutes)]);
  if (app.needsDevice) facts.push(["Device checks", "Required"]);
  return facts;
};
const factsOf = (facts: [string, Content | string][]) =>
  html`<dl class="facts pad">${facts.map(([name, value]) => fact(name, value))}</dl>`;

/** What is registered, given, needed and decided are four things, and none stands for another. */
export const applicationPage = (
  shell: Signed,
  app: ApplicationDetail,
  { refused, whole }: { refused: number; whole: boolean },
) => {
  const isLimited = limiting(shell);
  const limited = app.rights.filter((right) => isLimited([right])).length;
  const people = counted(app.total, "person", "people");
  const given = isPortal(app)
    ? "Only owners can open this"
    : `${app.enabled ? people : `Nobody now, ${people} once it is on`} · ${counted(app.groupTotal, "group", "groups")}`;
  const policies = !reportOf(shell)
    ? "The policy files are wrong, so nobody gets in"
    : isPortal(app)
      ? "What owners need besides"
      : limited === 0
        ? "Nothing besides the assigned access, as far as this service can read them"
        : `Policies limit ${limited} of ${counted(app.rights.length, "kind", "kinds")} of access`;
  return pageOf(
    shell,
    app,
    "",
    html`<div class="columns">
      <div>${card(
        "how",
        "Who gets in",
        html`<ul>
            ${row(square("info"), html`<strong>Registered</strong>`, app.enabled ? "Yes, and turned on" : "Yes, but turned off")}
            ${row(square("group"), link(at(app, "access"), "Assigned access"), given, icon("next"))}
            ${row(square("code"), link(at(app, "requirements"), "Policy requirements"), policies, icon("next"))}
            ${row(square("log"), link(at(app, "activity"), "Activity"), `${whole ? "" : "At least "}${refused} refused in the last 7 days`, icon("next"))}
          </ul>
          <p class="note">Having access assigned is not the same as getting in. Each request is decided when it is made.</p>`,
      )}</div>
      <div>${card("facts", "Settings", factsOf(rulesOf(app)))}</div>
    </div>`,
  );
};

export const accessPage = (shell: Signed, app: ApplicationDetail) => {
  const open = app.rights.length > 0;
  const holders = app.enabled ? app.people : app.kept;
  return pageOf(
    shell,
    app,
    "access",
    html`${card(
      "groups",
      "Groups",
      html`<ul>${app.groups.map((group) => row(square("group"), link(`/groups/${group.id}`, group.label), held(group.rights), icon("next")))}
          ${open ? opening("grant.add", "Give a group access") : ""}</ul>
        ${isPortal(app) ? none("Only owners can open this.") : ""}
        ${app.groupTotal > app.groups.length ? html`<p class="note">Showing ${app.groups.length} of ${app.groupTotal}.</p>` : ""}`,
    )}
    ${card(
      "holders",
      app.enabled ? "People" : "Who gets access back",
      html`${app.enabled || holders.length === 0 ? "" : html`<p class="note">Not now, but once it is on, unless their access is changed before.</p>`}
        <ul>${holders.map((person) => row(face(person.name), link(`/people/${person.id}`, person.name), held(person.rights), icon("next")))}
          ${open ? opening("membership.add", "Give someone access") : ""}</ul>
        ${holders.length === 0 && !open ? none("Nobody.") : ""}
        ${app.total > holders.length ? html`<p class="note">Showing ${holders.length} of ${app.total}.</p>` : ""}`,
    )}
    ${open ? granting(shell, {}, app.rights, app.everyGroup) : ""}
    ${
      open
        ? joining(shell, "Give someone access", {}, choosePerson(app.everyone), {
            rights: app.rights,
            groups: app.groups.map((group) => ({
              ...group,
              gives: [held(group.rights)],
              rights: group.all,
            })),
          })
        : ""
    }`,
  );
};

/** One line for each thing that can be given. */
export const requirementsPage = (shell: Signed, app: ApplicationDetail) => {
  const all = isPortal(app) ? [{ ...opened(app.clientId), resource: "" }] : app.rights;
  const only = html`<small>${isPortal(app) ? "Only being an owner" : "Only the grant"}</small>`;
  return pageOf(
    shell,
    app,
    "requirements",
    card(
      "requirements",
      "Policy requirements",
      reportOf(shell)
        ? html`<ul>${all.map((item) => html`<li class="row"><div class="grow"><strong>${held([item])}</strong>${needed(shell, item, { whole: true }) || only}</div></li>`)}</ul>
          <p class="note"><a href="${policiesAt({ application: app.clientId })}">See these policies</a></p>`
        : none("Not known, because the policy files are wrong."),
    ),
  );
};

interface InFiles {
  client: Config["clients"][number] | undefined;
  /** Null if the files don't say. */
  differences: { what: string; refused: boolean }[] | null;
}
const addresses = (list: readonly string[]) =>
  html`${list.map((address, i) => html`${i > 0 ? html`<br />` : ""}<code>${address}</code>`)}`;
const describeLearned = (claims: Claims) => {
  const names = Object.entries(claims).map(
    ([name, source]) => `${name} (${wordsFor({ [name]: source })})`,
  );
  return names.length > 0 ? `Their ID, ${names.join(", ")}` : "Only their ID";
};
export const configurationPage = (
  shell: Signed,
  app: ApplicationDetail,
  { client, differences }: InFiles,
) => {
  const portal = isPortal(app);
  const facts: [string, Content | string][] = [["Client ID", html`<code>${app.clientId}</code>`]];
  if (client && client.callbacks.length > 0)
    facts.push(["Returns people to", addresses(client.callbacks)]);
  if (client?.launch) facts.push(["Opens at", addresses([client.launch])]);
  if (client?.hidden) facts.push(["In My apps", "Hidden"]);
  if (client?.icon) facts.push(["Icon", client.icon]);
  if (client?.confirmed)
    facts.push(["Returns after a confirmation to", addresses([client.confirmed])]);
  facts.push(...rulesOf(app), ["Nonce", app.nonce === "required" ? "Required" : "Not needed"]);
  if (app.challenge === "session")
    facts.push(["Code challenge", "Can be repeated within one sign-in"]);
  if (!portal) facts.push(["Learns about people", describeLearned(app.claims)]);
  const applying = differences?.every(({ refused }) => !refused);
  return pageOf(
    shell,
    app,
    "configuration",
    html`${
      !portal && !client
        ? html`<div class="calm-note"><p><strong>No file describes it, so it is closed.</strong> Put its file back, or <code>state: removed</code> into it to end it.</p></div>`
        : client && client.state !== "enabled"
          ? html`<div class="calm-note"><p><strong>Its file turns it off.</strong> It says <code>state: ${client.state}</code>.</p></div>`
          : ""
    }
    ${
      differences && differences.length > 0
        ? html`<div class="calm-note"><p><strong>The files and what is registered differ.</strong></p>
            <ul>${differences.map(({ what, refused }) => html`<li>${what}${refused ? " (can't be done)" : ""}</li>`)}</ul>
            ${applying ? html`<p>To finish the change, run <code>ssoctl app apply</code>.</p>` : html`<p>Nothing of this is applied before what can't be done is put back in its file.</p>`}</div>`
        : ""
    }
    ${card(
      "configuration",
      "Configuration",
      html`${factsOf(facts)}${differences || portal ? "" : html`<p class="note">Whether the files say the same isn't known here. <code>ssoctl app plan</code> tells.</p>`}`,
    )}
    ${card(
      "change",
      "How to change it",
      html`<ol class="commands">
          <li><strong>Edit</strong> ${portal ? html`<code>portal</code> in <code>installation.yaml</code>` : html`the file with <code>${app.clientId}</code> in the folder <code>applications</code>`} of the installation.</li>
          <li><strong>Upgrade</strong> with the files of all applications.</li>
          <li><strong>Apply it.</strong> This shows the change and asks first.<pre tabindex="0">ssoctl app apply</pre></li>
        </ol>
        <p class="note">It can't be changed here, so that nobody who takes over a session can send sign-ins elsewhere. Your operator has the guide in docs/administration/applications.md.</p>`,
    )}`,
  );
};

/** Recorded decisions only. Nothing here tries what would happen. */
export const activityPage = (
  shell: Signed,
  app: ApplicationDetail,
  { events, older }: { events: AuditRow[]; older: string | null },
  view: NonNullable<AuditQuery["view"]>,
) =>
  pageOf(
    shell,
    app,
    "activity",
    html`<form class="tools" action="${at(app, "activity")}">${filter(
      "view",
      "Show",
      view,
      AUDIT_VIEWS.map((id): [string, string] => [id, id === "changes" ? "Changes" : VIEWS[id]]),
    )}<button>Show</button></form>
      <section class="card" aria-label="Events">
        <ul>${events.map((event) => eventRow(shell, event))}</ul>
        ${events.length === 0 ? none("Nothing here.") : ""}
      </section>
      ${older ? html`<p><a href="${at(app, "activity")}?${new URLSearchParams({ view, before: older })}">Older events</a></p>` : ""}
      <p>Sign-ins and changes of people and groups are in the <a href="/audit">audit log</a>, and so are refusals without a known resource.</p>`,
  );
