import { html } from "hono/html";
import type { ChangeType, PreparedChange } from "../changes.ts";
import { PORTAL_CLIENT } from "../config.ts";
import {
  type ApplicationDetail,
  type ApplicationRow,
  AUDIT_VIEWS,
  type AuditQuery,
  type AuditRow,
  type Choices,
  type Delivery,
  type Giveable,
  type GroupDetail,
  type GroupRow,
  LISTED,
  PERSON_STATES,
  type Period,
  type PersonDetail,
  type PersonRow,
  type PersonState,
  type Right,
  type Sponsor,
} from "../directory.ts";
import { ERASED } from "../enrollment.ts";
import { NO_POLICIES } from "../policy-start.ts";
import type { Brand } from "../web/branding.ts";
import { afterwards, askedFor, becomes, CHANGE_NAMES } from "../web/confirm.ts";
import { page as panePage } from "../web/pages.ts";
import { type Content, fact, when } from "../web/shell.ts";
import {
  card,
  dialog,
  face,
  icon,
  kindOf,
  link,
  opening,
  opens,
  portalPage,
  row,
  type Signed,
  square,
  tile,
} from "./layout.ts";
import { alsoNeeds, LIMITS, limiting, policiesAt, reportOf } from "./needs.ts";
import { eventName, readable, shortVersion, titled } from "./words.ts";

const FAILED: [title: string, text: string] = [
  "This didn't work",
  "Something went wrong on our side. Wait a moment, then try again.",
];
const MESSAGES: Record<string, [title: string, text: string]> = {
  access_denied: [
    "This account can't open Administration",
    "Only owners can. Sign in with an owner's passkey, or ask an owner for help.",
  ],
  no_transaction: ["Start again", "This sign-in was already used or began in another browser."],
  not_found: ["Not found", "This no longer exists, or the change was already made or has expired."],
  too_slow: ["This took too long", "Search for something more specific, or try again."],
  unavailable: FAILED,
  // What the issuer passes on when nothing could decide.
  temporarily_unavailable: FAILED,
};
/** Fixed text only. It must not repeat anything from a link. */
export const messagePage = (brand: Brand, code: string, correlationId?: string) => {
  const [title, text] = MESSAGES[code] ?? ["This didn't work", "Go back and try again."];
  return panePage(
    { brand, csrf: "" },
    title,
    html`<p>${text}</p>
      <p>${code === "not_found" ? html`<a href="/">Back to Administration</a>` : html`<a href="/auth/login">Sign in to Administration</a>`}</p>
      ${correlationId ? html`<p class="quiet">Reference: ${correlationId}</p>` : ""}`,
    "portal",
  );
};

export const closedPage = (brand: Brand, login: string) =>
  panePage(
    { brand, csrf: "" },
    "Administration is closed",
    html`<p>This did not end your sign-in.</p>
      <p><a href="${login}/">My apps</a> · <a href="${login}/sign-out">Sign out</a></p>`,
    "portal",
  );

const STATES: Record<PersonRow["state"], string> = {
  pending: "Invited",
  active: "Active",
  suspended: "Suspended",
  recovering: "Recovering",
  removed: "Removed",
  expired: "Expired",
};
const right = ({ application, resource, action }: Right) =>
  resource ? `${application}, ${resource}: ${action}` : `Open ${application}`;
/** Nothing to say about access that is open-ended and has started. */
const period = ({ from, until }: Period) => {
  const later = from > new Date();
  return html`${later ? html`From ${when(from)}` : ""}${later && until ? " " : ""}${until ? html`Until ${when(until)}` : ""}`;
};
/** Said where something is taken away, so that whoever does it knows why it was given. */
const given = (what: string, reason: string | null) =>
  reason ? `${what}. Given for: ${reason}` : what;
const badge = (state: PersonState) =>
  html`<span class="badge" data-state="${state}">${STATES[state]}</span>`;
const counted = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;
/** What someone holds in one application, in a line. */
const held = (rights: { resource: string; action: string }[]) =>
  [
    ...(rights.some((item) => !item.resource) ? ["Open"] : []),
    ...rights
      .filter((item) => item.resource)
      .map((item) => `${item.resource}: ${item.action}`)
      .sort(),
  ].join(", ");
export const none = (text: Content | string) => html`<p class="none">${text}</p>`;
/** Asks the server, because lists are cut there. Choosing something sends the form at once. */
export const tools = (
  action: string,
  { search, placeholder }: { search: string; placeholder: string },
  filter: Content | string = "",
) => html`<form class="tools" method="get" action="${action}" role="search">
  <div class="search">${icon("search")}<label for="q" class="hidden">${placeholder}</label>
    <input id="q" name="q" type="search" value="${search}" placeholder="${placeholder}" maxlength="200" /></div>
  ${filter}
</form>`;
const filter = (name: string, label: string, chosen: string, options: [string, string][]) =>
  html`<label class="hidden" for="${name}">${label}</label>
  <select id="${name}" name="${name}" data-sends>
    ${options.map(([value, text]) => html`<option value="${value}" ${value === chosen ? "selected" : ""}>${text}</option>`)}
  </select>`;

const reasonField = (id: string) => html`<label for="${id}">Reason (optional)</label>
  <input id="${id}" name="reason" maxlength="500" autocomplete="off" />`;
/** Access without an end has to be chosen. Leaving the date out is not enough. */
const periodFields = (id: string) => html`<fieldset>
  <legend class="hidden">How long</legend>
  <label for="${id}-from">Starts, UTC (optional)</label>
  <input id="${id}-from" name="validFrom" type="datetime-local" />
  <label for="${id}-until">Ends, UTC</label>
  <input id="${id}-until" name="validUntil" type="datetime-local" required />
  <label class="check"><input type="checkbox" data-forever="${id}-until" /> No end date</label>
</fieldset>`;
/** Asks for one change. The server shows it back on the login site before anything happens. */
const change = (type: ChangeType, fixed: Record<string, string>, fields: Content) =>
  html`<form method="post" data-change="${type}">
    ${Object.entries(fixed).map(([name, value]) => html`<input type="hidden" name="${name}" value="${value}" />`)}
    ${fields}
    <button>Review</button>
  </form>`;

export const peoplePage = (
  shell: Signed,
  { people, total }: { people: PersonRow[]; total: number },
  { search, state }: { search: string; state: PersonState | undefined },
) =>
  portalPage(
    shell,
    {
      title: "People",
      section: "people",
      actions: html`<a class="button" href="/invite">${icon("plus")}Invite someone</a>`,
    },
    html`${tools(
      "/people",
      { search, placeholder: "Search by name or email address" },
      filter("state", "Status", state ?? "", [
        ["", "All statuses"],
        ...PERSON_STATES.map((id): [string, string] => [id, STATES[id]]),
      ]),
    )}
      <section class="card" aria-label="People">
        <table>
          <thead><tr><th>Name</th><th class="wide">Account</th><th>Status</th><th class="wide">Groups</th><td></td></tr></thead>
          <tbody>
            ${people.map(
              (person) => html`<tr>
                <td><div class="who">${face(person.name)}<div class="grow">${link(`/people/${person.id}`, person.name)}<small>${person.email}</small></div></div></td>
                <td class="wide">${kindOf(person)}</td><td>${badge(person.state)}</td><td class="wide">${person.groups}</td>
                <td>${icon("next")}</td>
              </tr>`,
            )}
          </tbody>
        </table>
        ${people.length === 0 ? none(search || state ? "Nobody matches that. Try something else." : "Nobody here.") : ""}
      </section>
      ${total > people.length ? html`<p>Showing ${LISTED} of ${total}. Search to find the others.</p>` : ""}`,
  );

export const invitePage = (shell: Signed, { sponsors, groups }: Choices) =>
  portalPage(
    shell,
    { title: "Invite someone", section: "people", inside: true },
    html`<section class="card narrow pad" aria-label="Invitation">
      ${change(
        "person.invite",
        {},
        html`<label for="email">Email address</label>
          <input id="email" name="email" type="email" required maxlength="254" autocomplete="off" />
          <label for="displayName">Name</label>
          <input id="displayName" name="displayName" required maxlength="200" autocomplete="off" />
          <label for="kind">Kind of account</label>
          <select id="kind" name="kind" data-shows="guest" data-when="sponsored_guest">
            <option value="member">Member</option>
            <option value="sponsored_guest">Guest, with a sponsor and an end date</option>
          </select>
          <fieldset id="guest" hidden disabled>
            <legend class="hidden">Guest</legend>
            <label for="sponsorId">Sponsor</label>
            ${finder("sponsors", "sponsorId", sponsors)}
            <select id="sponsorId" name="sponsorId" required>
              <option value="">Choose who answers for them</option>
              ${personOptions(sponsors)}
            </select>
            <label for="expiresAt">Account ends, UTC</label>
            <input id="expiresAt" name="expiresAt" type="datetime-local" required />
          </fieldset>
          ${groups.length > 0 ? chooseGroup(shell, "invite-group", groups, { none: "No group yet" }) : ""}`,
      )}</section>`,
  );

const BLOCKS: Record<string, string> = {
  account_pending: "They haven't finished setting up their account.",
  account_suspended: "Their account is suspended.",
  account_recovering: "Their account is being recovered.",
  account_expired: "Their account has expired.",
  account_removed: "Their account was removed.",
  sponsor_inactive: "Their sponsor's account is no longer active.",
  application_disabled: "The application is turned off.",
  device_evidence_missing: "The application requires device checks, which don't exist yet.",
  not_admitted: "No group lets them open the application, so its other access has no effect.",
};
const KEY_KINDS: Record<string, string> = { passkey: "Passkey", password: "Password and code" };

/** What can be done with an account, in the state it is in. */
function accountChanges({ state, owner, email, invitationUntil }: PersonDetail) {
  const offered: { type: ChangeType; name: string; hint: string; silent?: true }[] = [];
  const usable = state === "active" || state === "suspended";
  if (state === "active")
    offered.push(
      {
        type: "person.sign_out",
        name: "Sign out everywhere",
        hint: "They can sign in again at once",
      },
      {
        type: "person.suspend",
        name: "Suspend",
        hint: "Blocks them until you end the suspension",
      },
    );
  if (state === "suspended")
    offered.push({
      type: "person.resume",
      name: "End suspension",
      hint: "They sign in again with what they had",
    });
  if (usable && !owner)
    offered.push({
      type: "person.wipe",
      name: "Wipe sign-in methods",
      hint: "For lost keys or a suspected takeover. Also ends all their access",
    });
  if (state === "pending" && !owner) {
    offered.push({
      type: "person.reinvite",
      name: "New invitation",
      hint: "The earlier code stops working",
      silent: true,
    });
    if (invitationUntil)
      offered.push({
        type: "person.cancel_invitation",
        name: "Cancel invitation",
        hint: "The code stops working",
        silent: true,
      });
  }
  // Someone whose account has expired may still be any of these underneath.
  if (state !== "removed")
    offered.push({
      type: "person.remove",
      name: "Remove for good",
      hint: "They can never come back to this account",
    });
  if (state === "removed" && email !== ERASED)
    offered.push({
      type: "person.erase",
      name: "Erase name and address",
      hint: "Replaces them for good. The account stays, without a name",
      silent: true,
    });
  return offered;
}
const DANGEROUS: ChangeType[] = [
  "person.suspend",
  "person.wipe",
  "person.remove",
  "person.erase",
  "group.archive",
];
/** Lines that each open the dialog for one change. */
const changeRow = (type: ChangeType, name: string) =>
  html`<li class="row"><div class="grow"><button type="button" class="${DANGEROUS.includes(type) ? "whole danger" : "whole"}" data-opens="${type}">${name}</button></div>${icon("next")}</li>`;

/** One button for all that was given together, because it ends together. */
const endingDirect = (path: PersonDetail["access"][number]["paths"][number], application: string) =>
  opens("access.end", "End", {
    about: given(`${application}, given directly`, path.reason),
    look: "link danger",
    fill: { groupId: path.groupId },
  });
const needed = (
  shell: Signed,
  { clientId, kind, key, action }: Pick<Giveable, "clientId" | "kind" | "key" | "action">,
  how?: Parameters<typeof alsoNeeds>[2],
) => alsoNeeds(shell, { application: clientId, kind, key, action }, how);
/** Opening an application, which is a resource of its own. */
const opened = (clientId: string) => ({
  clientId,
  kind: "application",
  key: "self",
  action: "open",
});
const accessRow = (shell: Signed, app: PersonDetail["access"][number]) => html`<li>
  <details class="more">
    <summary class="row">${tile(app.name)}<div class="grow"><strong>${app.name}</strong>
      <small>${app.can.length > 0 ? held(app.can) : "No access now"}</small>
      ${app.blocked.map((why) => html`<small class="blocked">${BLOCKS[why] ?? why}</small>`)}
    </div>${icon("next")}</summary>
    <ul class="paths">
      ${app.paths.map(
        (path, i) => html`<li>${right({ ...path, application: app.name })}
          <small>${path.direct ? "Given directly" : html`<a href="/groups/${path.groupId}">${path.group}</a>`}${path.until || path.from > new Date() ? " · " : ""}${period(path)}</small>
          ${needed(shell, path)}
          ${path.direct && app.paths[i + 1]?.groupId !== path.groupId ? endingDirect(path, app.name) : ""}</li>`,
      )}
      ${app.paths.length === 0 ? html`<li>Every owner has this. ${needed(shell, opened(PORTAL_CLIENT))}</li>` : ""}
    </ul>
  </details>
</li>`;

/** Everything that can be given, to tick. Opening the application comes along by itself. */
const chooseRights = (
  shell: Signed,
  form: string,
  rights: Giveable[],
) => html`<fieldset class="rights">
  <legend>Access</legend>
  ${rights.map((item, i) => {
    const id = `${form}-needs-${i}`;
    const needs = needed(shell, item, { id });
    return html`<label class="check"><input type="checkbox" name="rights" value="${item.permission} ${item.resourceId}" ${needs ? html`aria-describedby="${id}"` : ""} /> ${right(item)}</label>${needs}`;
  })}
</fieldset>`;
/** Gives someone access by themselves, or puts them in a group that gives it. */
const joining = (
  shell: Signed,
  title: string,
  fixed: Record<string, string>,
  choice: Content | string,
  directly?: Pick<Choices, "rights" | "groups">,
  hint = "",
) =>
  dialog(
    "membership.add",
    title,
    hint,
    change(
      "membership.add",
      fixed,
      html`${choice}
        ${directly?.groups.length ? chooseGroup(shell, "groupId", directly.groups, { none: "No group", shows: "directly", when: "" }) : ""}
        ${directly ? html`<fieldset id="directly" data-creates="access.give">${chooseRights(shell, "membership", directly.rights)}</fieldset>` : ""}
        ${periodFields("membership")} ${reasonField("membership-reason")}`,
    ),
  );
const personOptions = (people: Sponsor[], chosen?: string) =>
  people
    .slice(0, LISTED)
    .map(
      ({ id, name, email }) =>
        html`<option value="${id}" ${id === chosen ? "selected" : ""}>${optionText({ name, detail: email })}</option>`,
    );
const choosePerson = (
  people: Sponsor[],
  optional = false,
) => html`<label for="principalId">Person${optional ? " (optional)" : ""}</label>
  ${finder("people", "principalId", people)}
  <select id="principalId" name="principalId" ${optional ? "" : "required"}>
    <option value="">${optional ? "Nobody yet" : "Choose a person"}</option>
    ${personOptions(people)}
  </select>`;
const NEW = "new";
interface GroupChoice {
  /** What leaving it out is called, where that is possible. */
  none?: string;
  /** A part of the form that belongs to one of the choices. */
  shows?: string;
  when?: string;
  create?: boolean;
}
const chooseGroup = (
  shell: Signed,
  id: string,
  groups: Choices["groups"],
  { none, shows, when = "", create }: GroupChoice = {},
) => {
  const isLimited = limiting(shell);
  return html`<label for="${id}">Group</label>
  ${finder("groups", id, groups)}
  <select id="${id}" name="groupId" ${none ? "" : "required"} ${shows ? html`data-shows="${shows}" data-when="${when}"` : ""}>
    ${create && groups.length === 0 ? "" : html`<option value="">${none ?? "Choose a group"}</option>`}
    ${create ? html`<option value="${NEW}">New group</option>` : ""}
    ${groups.slice(0, LISTED).map((group) => html`<option value="${group.id}">${optionText({ name: group.label, detail: group.gives.join(", ") }, isLimited(group.rights))}</option>`)}
  </select>`;
};
/** A list that was cut says so, and gets a field that searches all of it. */
const finder = (kind: "people" | "sponsors" | "groups", select: string, offered: unknown[]) =>
  offered.length > LISTED
    ? html`<label class="hidden" for="${select}-find">Search ${kind}</label>
        <input id="${select}-find" type="search" data-finds="${kind}" data-for="${select}" placeholder="Search to find more" maxlength="200" autocomplete="off" />`
    : "";
export const optionText = (
  { name, detail }: { name: string; detail: string },
  isLimited = false,
) => {
  const about = [detail, isLimited ? LIMITS : ""].filter(Boolean).join("; ");
  return about ? `${name} (${about})` : name;
};
/** Gives a group something. Where the group is chosen, it can be one that this creates. */
const granting = (
  shell: Signed,
  fixed: Record<string, string>,
  rights: Giveable[],
  groups?: Choices["groups"],
) =>
  dialog(
    "grant.add",
    "Give a group access",
    "",
    change(
      "grant.add",
      fixed,
      html`${
        groups
          ? html`${chooseGroup(shell, "grant-group", groups, { shows: "new-group", when: NEW, create: true })}
            <fieldset id="new-group" data-creates="group.create" hidden disabled>
              <legend class="hidden">New group</legend>
              <label for="new-label">Group name</label>
              <input id="new-label" name="label" required maxlength="100" autocomplete="off" />
            </fieldset>`
          : ""
      }
        ${chooseRights(shell, "grant", rights)} ${periodFields("grant")} ${reasonField("grant-reason")}`,
    ),
  );
const inputTime = (date: Date | null) => date?.toISOString().slice(0, 16) ?? "";
const editing = (person: PersonDetail) =>
  dialog(
    "person.edit",
    "Change someone's details",
    person.owner ? "An owner's address can't be changed. Recovery depends on it." : "",
    change(
      "person.edit",
      { principalId: person.id },
      html`<label for="edit-name">Name</label>
        <input id="edit-name" name="displayName" value="${person.name}" required maxlength="200" autocomplete="off" />
        <label for="edit-email">Email address</label>
        <input id="edit-email" name="email" type="email" value="${person.email}" required maxlength="254" autocomplete="off" ${person.owner ? "readonly" : ""} />
        ${
          person.guest
            ? html`<label for="edit-sponsor">Sponsor</label>
              ${finder("sponsors", "edit-sponsor", person.sponsors)}
              <select id="edit-sponsor" name="sponsorId" required>
                ${person.sponsor && !person.sponsors.some(({ id }) => id === person.sponsor?.id) ? html`<option value="${person.sponsor.id}" selected>${person.sponsor.name} (no longer active)</option>` : ""}
                ${personOptions(person.sponsors, person.sponsor?.id)}
              </select>
              <label for="edit-ends">Account ends, UTC</label>
              <input id="edit-ends" name="expiresAt" type="datetime-local" value="${inputTime(person.expiresAt)}" required />
              <p>Group memberships keep their own end dates.</p>`
            : ""
        }
        ${reasonField("edit-reason")}`,
    ),
  );

const takingOut = (hidden: string) =>
  dialog(
    "membership.end",
    "Take someone out of a group",
    "",
    change(
      "membership.end",
      { groupId: hidden, membershipId: "" },
      reasonField("membership-end-reason"),
    ),
  );

export const personPage = (shell: Signed, person: PersonDetail, choices: Choices) => {
  const who = { principalId: person.id };
  const changes = accountChanges(person);
  const editable = person.state !== "removed";
  const facts: [string, Content | string][] = [
    ["Status", badge(person.state)],
    ["Type", kindOf(person)],
    ["Email address", person.email],
  ];
  if (person.sponsor)
    facts.push([
      "Sponsor",
      html`<a href="/people/${person.sponsor.id}">${person.sponsor.name}</a>`,
    ]);
  if (person.expiresAt) facts.push(["Account ends", when(person.expiresAt)]);
  if (person.invitationUntil) facts.push(["Invitation works until", when(person.invitationUntil)]);
  return portalPage(
    shell,
    {
      title: person.name,
      section: "people",
      inside: true,
      actions: html`<a class="button quiet" href="/audit?view=all&person=${person.id}">${icon("log")}Activity</a>`,
    },
    html`<div class="columns">
      <div>
        ${card(
          "access",
          "Assigned access",
          html`${person.access.length > 0 && reportOf(shell) ? html`<p class="note">Policies decide each time access is asked for. <a href="/policies">See them</a></p>` : ""}
            <ul>${person.access.map((app) => accessRow(shell, app))}
              ${editable ? opening("membership.add", "Give access") : ""}</ul>
            ${person.access.length === 0 && !editable ? none("None.") : ""}`,
        )}
        ${card(
          "methods",
          "Ways to sign in",
          html`<ul>${person.credentials.map((item) =>
            row(
              square("key"),
              item.label,
              html`${KEY_KINDS[item.kind] ?? item.kind} · ${item.lastUsedAt ? html`Last used ${when(item.lastUsedAt)}` : "Never used"}`,
            ),
          )}</ul>
            ${person.credentials.length === 0 ? none("None yet.") : ""}`,
        )}
        ${card(
          "sessions",
          "Where they're signed in",
          html`<ul>${person.sessions.map((item) =>
            row(
              square("screen"),
              html`Signed in ${when(item.signedInAt)}`,
              item.applications.join(", "),
            ),
          )}</ul>
            ${person.sessions.length === 0 ? none("Nowhere.") : ""}`,
        )}
      </div>
      <div>
        ${card(
          "groups",
          "Groups",
          html`<ul>
            ${person.memberships.map((item) =>
              row(
                "",
                html`<a href="/groups/${item.groupId}">${item.group}</a>`,
                period(item),
                opens("membership.end", "Remove", {
                  about: given(`from ${item.group}`, item.reason),
                  look: "link danger",
                  fill: { groupId: item.groupId, membershipId: item.id },
                }),
              ),
            )}
          </ul>
          ${person.memberships.length === 0 ? none("None.") : ""}`,
        )}
        ${card(
          "account",
          "Account",
          html`<dl class="facts pad">${facts.map(([name, value]) => fact(name, value))}</dl>
            ${editable ? html`<ul class="after">${changeRow("person.edit", "Edit details")}</ul>` : ""}`,
        )}
        ${changes.length > 0 ? card("manage", "Change this account", html`<ul>${changes.map(({ type, name }) => changeRow(type, name))}</ul>`) : ""}
      </div>
    </div>
    ${person.memberships.length > 0 ? takingOut("") : ""}
    ${
      person.access.some(({ paths }) => paths.some(({ direct }) => direct))
        ? dialog(
            "access.end",
            "End someone's access",
            "",
            change("access.end", { ...who, groupId: "" }, reasonField("access-end-reason")),
          )
        : ""
    }
    ${editable ? joining(shell, "Give access", who, "", choices) : ""}
    ${editable ? editing(person) : ""}
    ${changes.map(({ type, hint, silent }) =>
      dialog(
        type,
        CHANGE_NAMES[type],
        `${hint}.`,
        change(type, who, silent ? html`` : reasonField(`${type}-reason`)),
      ),
    )}`,
  );
};

export const groupsPage = (
  shell: Signed,
  { groups, total }: { groups: GroupRow[]; total: number },
  { people, rights }: Choices,
  search: string,
) =>
  portalPage(
    shell,
    {
      title: "Groups",
      section: "groups",
      actions: html`<button type="button" class="button" data-opens="group.create">${icon("plus")}New group</button>`,
    },
    html`${tools("/groups", { search, placeholder: "Search groups" })}
      <section class="card" aria-label="Groups">
        <ul>
          ${groups.map((group) =>
            row(
              square("group"),
              link(`/groups/${group.id}`, group.label),
              `${counted(group.members, "person", "people")} · ${counted(group.grants, "kind of access", "kinds of access")}`,
              icon("next"),
            ),
          )}
        </ul>
        ${groups.length === 0 ? none(search ? "No group matches that." : "No groups yet.") : ""}
      </section>
      ${total > groups.length ? html`<p>Showing ${groups.length} of ${total}. Search to find the others.</p>` : ""}
      ${dialog(
        "group.create",
        "New group",
        "",
        change(
          "group.create",
          {},
          html`<label for="label">Name</label><input id="label" name="label" required maxlength="100" autocomplete="off" />
            ${chooseRights(shell, "group", rights)} ${choosePerson(people, true)}
            ${periodFields("group")} ${reasonField("group-reason")}`,
        ),
      )}`,
  );

export const groupPage = (shell: Signed, group: GroupDetail) => {
  const on = { groupId: group.id };
  const { archived } = group;
  return portalPage(
    shell,
    {
      title: group.label,
      section: "groups",
      inside: true,
      about: archived ? "Archived. Gives nothing." : "",
    },
    html`<div class="columns">
      <div>
        ${card(
          "grants",
          "Access",
          html`<ul>
            ${group.grants.map((item) =>
              row(
                tile(item.application),
                html`${right(item)}${needed(shell, item)}`,
                period(item),
                opens("grant.end", "End", {
                  about: given(right(item), item.reason),
                  look: "link danger",
                  fill: { grantId: item.id },
                }),
              ),
            )}
            ${archived ? "" : opening("grant.add", "Give access")}
          </ul>
          ${archived && group.grants.length === 0 ? none("Nothing.") : ""}`,
        )}
      </div>
      <div>
        ${card(
          "members",
          "People",
          html`<ul>
            ${group.members.map((item) =>
              row(
                face(item.name),
                html`<a href="/people/${item.personId}">${item.name}</a>`,
                html`${item.email}${item.until || item.from > new Date() ? " · " : ""}${period(item)}`,
                opens("membership.end", "Remove", {
                  about: given(item.name, item.reason),
                  look: "link danger",
                  fill: { membershipId: item.id },
                }),
              ),
            )}
            ${archived ? "" : opening("membership.add", "Add someone")}
          </ul>
          ${group.members.length === 0 ? none("Nobody yet.") : ""}
          ${group.total > group.members.length ? html`<p class="note">Showing ${group.members.length} of ${group.total}. Find the others under People.</p>` : ""}`,
        )}
        ${
          archived
            ? ""
            : card(
                "manage",
                "Change this group",
                html`<ul>
                  ${changeRow("group.rename", "Rename")}
                  ${changeRow("group.archive", "Archive for good")}
                </ul>`,
              )
        }
      </div>
    </div>
    ${group.members.length > 0 ? takingOut(group.id) : ""}
    ${
      group.grants.length > 0
        ? dialog(
            "grant.end",
            "End a group's access",
            "",
            change("grant.end", { ...on, grantId: "" }, reasonField("grant-end-reason")),
          )
        : ""
    }
    ${
      archived
        ? ""
        : html`${granting(shell, on, group.rights)}
          ${joining(
            shell,
            "Add someone",
            on,
            choosePerson(group.people),
            undefined,
            limiting(shell)(group.grants)
              ? "Policies limit some of what this group gives. See Access."
              : "",
          )}
          ${dialog(
            "group.rename",
            "Rename a group",
            "",
            change(
              "group.rename",
              on,
              html`<label for="label">New name</label>
                <input id="label" name="label" value="${group.label}" required maxlength="100" autocomplete="off" />
                ${reasonField("rename-reason")}`,
            ),
          )}
          ${dialog("group.archive", "Archive a group for good", "Ends everything it gives.", change("group.archive", on, reasonField("archive-reason")))}`
    }`,
  );
};

export const applicationsPage = (shell: Signed, applications: ApplicationRow[]) =>
  portalPage(
    shell,
    {
      title: "Applications",
      section: "applications",
      actions: html`<a class="button quiet" href="/policies">${icon("code")}Policies</a>`,
    },
    html`<section class="card" aria-label="Applications">
      <ul>
        ${applications.map((app) =>
          row(
            tile(app.name),
            link(`/applications/${app.clientId}`, app.name),
            `${app.enabled ? "" : "Nobody now, "}${counted(app.enabled ? app.people : app.kept, "person", "people")}${app.enabled ? "" : " once it is on"} · ${counted(app.groups, "group", "groups")}`,
            html`${app.enabled ? "" : html`<span class="badge" data-state="suspended">Turned off</span>`}${icon("next")}`,
          ),
        )}
      </ul>
    </section>`,
  );

/** One line for each thing that can be given. */
const requirements = (shell: Signed, { clientId, rights }: ApplicationDetail) => {
  const isPortal = clientId === PORTAL_CLIENT;
  const all = isPortal ? [{ ...opened(clientId), resource: "" }] : rights;
  const only = html`<small>${isPortal ? "Only being an owner" : "Only the grant"}</small>`;
  return card(
    "requirements",
    "Policy requirements",
    html`<ul>${all.map((item) => html`<li class="row"><div class="grow"><strong>${held([item])}</strong>${needed(shell, item, { whole: true }) || only}</div></li>`)}</ul>
      <p class="note"><a href="${policiesAt({ application: clientId })}">See these policies</a></p>`,
  );
};
const minutes = (n: number) =>
  n % 60 === 0 ? counted(n / 60, "hour", "hours") : counted(n, "minute", "minutes");
export const applicationPage = (shell: Signed, app: ApplicationDetail) => {
  const facts: [string, string][] = [
    ["Client ID", app.clientId],
    ["Signs in with", app.methods.map((method) => KEY_KINDS[method] ?? method).join(", ")],
    ["Idle limit", minutes(app.idleMinutes)],
    ["Longest session", minutes(app.absoluteMinutes)],
  ];
  if (app.verifiedMinutes !== null)
    facts.push(["Accepts a sign-in no older than", minutes(app.verifiedMinutes)]);
  if (app.needsDevice) facts.push(["Device checks", "Required"]);
  const open = app.rights.length > 0;
  const holders = app.enabled ? app.people : app.kept;
  return portalPage(
    shell,
    {
      title: app.name,
      section: "applications",
      inside: true,
      about: app.enabled ? "" : "Turned off. Nobody can use it. The access given in it is kept.",
      actions: html`<a class="button quiet" href="/audit?${new URLSearchParams({ view: "all", q: app.name })}">${icon("log")}Activity</a>`,
    },
    html`<div class="columns">
      <div>
        ${card(
          "groups",
          "Groups",
          html`<ul>${app.groups.map((group) => row(square("group"), link(`/groups/${group.id}`, group.label), held(group.rights), icon("next")))}
              ${open ? opening("grant.add", "Give a group access") : ""}</ul>
            ${app.clientId === "admin" ? none("Only owners can open this.") : ""}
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
      </div>
      <div>
        ${reportOf(shell) ? requirements(shell, app) : ""}
        ${card(
          "configuration",
          "Configuration",
          html`<dl class="facts pad">${facts.map(([name, value]) => fact(name, value))}</dl>`,
        )}
      </div>
    </div>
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

const VIEWS: Record<(typeof AUDIT_VIEWS)[number], string> = {
  changes: "Changes and sign-ins",
  refusals: "Refusals",
  decisions: "Access decisions",
  all: "Everything",
};
const DELIVERED: Record<Delivery["status"], string> = {
  waiting: "Waiting",
  repeating: "Sent, repeats once",
  delivered: "Done",
  failed: "Failed. Run the retry command",
};
/** Identifiers say nothing here. The names they stand for are shown next to them. */
const IDENTIFIER = /^[0-9a-f]{8}-[0-9a-f-]{27}/;
/** Which policies a decision was made under. The digest beside a shortened version is the whole one. */
function policiesOf(details: AuditRow["details"]): AuditRow["details"] {
  const { expectedPolicy, expectedPolicyDigest: digest, ...others } = details;
  // Both, because a version from before it held the digest could have had this name.
  if (expectedPolicy === NO_POLICIES && digest === NO_POLICIES)
    return {
      expectedPolicies: "None. The policy files of this service were wrong, so nobody was let in",
      ...others,
    };
  const version = String(expectedPolicy);
  return version.endsWith(`_${digest}`)
    ? { ...details, expectedPolicy: shortVersion(version) }
    : details;
}
/** Which condition it was is not known. This leads to all that can apply, as they are today. */
function policyFor(shell: Signed, { resource, target, details }: AuditRow): [string, Content][] {
  const report = reportOf(shell);
  if (!report || !resource) return [];
  const { application, clientId, kind, key } = resource;
  const action = String(details.requested);
  const what = right({ application, resource: kind === "application" ? "" : target, action });
  const { expectedPolicy } = details;
  const isSame = expectedPolicy === report.revision;
  const link = html`<a href="${policiesAt({ action, key, application: clientId, kind })}">${what}${isSame ? "" : ", as it is now"}</a>`;
  const since =
    isSame || !expectedPolicy
      ? ""
      : html`<small>Decided under ${shortVersion(String(expectedPolicy))}. The expected version has changed since.</small>`;
  return [["Policy for", html`${link}${since}`]];
}
const eventRow = (shell: Signed, event: AuditRow) => {
  const facts: [string, Content | string][] = [
    ["Who", event.actor],
    ["On", event.target || "Nothing with a name"],
    ["When", when(event.at)],
    [
      "Outcome",
      event.denied ? `Refused${event.reason ? `, ${readable(event.reason)}` : ""}` : "Done",
    ],
    ...(event.reason === "policy" ? policyFor(shell, event) : []),
    ...Object.entries(policiesOf(event.details))
      .filter(([name, value]) => name !== "version" && !IDENTIFIER.test(String(value)))
      .map(([name, value]): [string, string] => [
        titled(name),
        Array.isArray(value) ? value.join(", ") : String(value),
      ]),
    ["Number", event.sequence],
    ["Reference", event.reference],
  ];
  return html`<li><details class="more">
    <summary class="row">${square("log")}<div class="grow"><strong>${eventName(event.type, event.details)}</strong>
      <small>${[event.actor, event.target].filter((name, i, all) => name && all.indexOf(name) === i).join(" · ")} · ${when(event.at)}</small></div>
      ${event.denied ? html`<span class="badge" data-state="denied">Refused</span>` : ""}${icon("next")}</summary>
    <dl class="facts pad">${facts.map(([name, value]) => fact(name, value))}</dl>
  </details></li>`;
};
export const auditPage = (
  shell: Signed,
  {
    events,
    older,
    deliveries,
  }: { events: AuditRow[]; older: string | null; deliveries: Delivery[] },
  { view = "changes", person, search = "", from, until }: AuditQuery,
) => {
  const day = (date: Date | undefined) => date?.toISOString().slice(0, 10) ?? "";
  // The last day that counts, not the moment after it.
  const days = { from: day(from), until: day(until && new Date(until.getTime() - 1)) };
  const unsent = deliveries.filter((item) => item.status !== "delivered");
  const kept = {
    view,
    ...(person ? { person } : {}),
    ...(search ? { q: search } : {}),
    ...Object.fromEntries(Object.entries(days).filter(([, value]) => value)),
  };
  return portalPage(
    shell,
    { title: "Audit log", section: "audit" },
    html`${tools(
      "/audit",
      { search, placeholder: "Search names, events or a reference" },
      html`${filter(
        "view",
        "Show",
        view,
        AUDIT_VIEWS.map((id): [string, string] => [id, VIEWS[id]]),
      )}
      <div class="day"><label for="from">From</label><input id="from" name="from" type="date" value="${days.from}" /></div>
      <div class="day"><label for="until">To</label><input id="until" name="until" type="date" value="${days.until}" /></div>
      <button>Show</button>
      ${person ? html`<input type="hidden" name="person" value="${person}" /><a href="/audit?view=${view}">Show everyone</a>` : ""}`,
    )}
      <section class="card" aria-label="Events">
        <ul>${events.map((event) => eventRow(shell, event))}</ul>
        ${events.length === 0 ? none("Nothing here.") : ""}
      </section>
      ${older ? html`<p><a href="/audit?${new URLSearchParams({ ...kept, before: older })}">Older events</a></p>` : ""}
      ${
        unsent.length > 0
          ? card(
              "deliveries",
              "Sign-outs still being sent",
              html`<ul>${unsent.map((item) =>
                row(
                  face(item.person),
                  item.person,
                  html`${eventName(item.type)} · ${when(item.at)}`,
                  html`<span class="badge" data-state="${item.status}">${DELIVERED[item.status]}</span>`,
                ),
              )}</ul>`,
            )
          : ""
      }`,
  );
};

export const changePage = (
  shell: Signed,
  change: PreparedChange & { confirmed: boolean },
  confirm: string,
) =>
  portalPage(
    shell,
    {
      title: CHANGE_NAMES[change.type],
      section: change.type.startsWith("person.") ? "people" : "groups",
      inside: true,
    },
    html`<div class="card narrow pad">${
      change.confirmed
        ? html`<form method="post" data-apply="${change.id}" data-next="${afterwards(change)}" data-done="${CHANGE_NAMES[change.type]}"><button>Make this change</button></form>`
        : html`<p>This still has to be confirmed.</p><p><a class="button" href="${confirm}">Confirm with your passkey</a></p>`
    }
      <div id="result" hidden></div>
      <div id="asked">${askedFor(change)}<h2>What becomes different</h2>${becomes(change)}</div></div>`,
  );
