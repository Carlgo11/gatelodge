import { html } from "hono/html";
import type { AskedOperation, ChangeType, PersonEffect, PreparedChange } from "../changes.ts";
import { icon, portalPage, type Signed } from "../portal/layout.ts";
import { page } from "./pages.ts";
import { type Content, fact, type Shell, when } from "./shell.ts";

/** What each change is called, everywhere it appears. */
export const CHANGE_NAMES: Record<ChangeType, string> = {
  "person.invite": "Invite someone",
  "person.edit": "Change someone's details",
  "person.reinvite": "Replace an invitation",
  "person.cancel_invitation": "Cancel an invitation",
  "person.wipe": "Wipe sign-in methods and invite again",
  "person.suspend": "Suspend someone",
  "person.resume": "End a suspension",
  "person.remove": "Remove someone for good",
  "person.erase": "Erase someone's name and address",
  "person.sign_out": "Sign someone out everywhere",
  "access.give": "Give someone access",
  "access.end": "End someone's access",
  "group.create": "Create a group",
  "group.rename": "Rename a group",
  "group.archive": "Archive a group for good",
  "membership.add": "Add someone to a group",
  "membership.end": "Take someone out of a group",
  "grant.add": "Give a group access",
  "grant.end": "End a group's access",
};
const FACTS: Record<string, string> = {
  person: "Person",
  group: "Group",
  membership: "In the group",
  access: "Access",
  period: "Period",
  sponsor: "Sponsor",
  displayName: "Name",
  name: "Name",
  address: "Email address",
  receivers: "Applications that get the address",
  usedBefore: "Used before",
  ends: "Account ends",
  setup: "Their setup",
  email: "Email address",
  label: "Name",
  reason: "Reason",
};
const list = (heading: string, items: string[]) =>
  items.length > 0
    ? html`<dt>${heading}</dt>
        ${items.map((item) => html`<dd>${item}</dd>`)}`
    : "";
const effectOf = (effect: PersonEffect) => html`<li>
  <strong>${effect.person}</strong>
  <dl class="effects">
    ${list("Gains", effect.gains)} ${list("Loses", effect.loses)} ${list("Keeps", effect.keeps)}
    ${list("Will get", effect.willGain ?? [])} ${list("Won't get", effect.willLose ?? [])}
    ${list("Still gets", effect.stillGets ?? [])}
    ${list("Joins", effect.joins)} ${list("Leaves", effect.leaves)}
  </dl>
</li>`;

/** Those beyond the first page. What any of them gains or loses is named, though not who. */
const andOthers = ({ others, rest }: PreparedChange["effects"]) => {
  const some = Object.values(rest).some((part) => part.length > 0);
  return html`<div class="others"><p>And ${others} more ${others === 1 ? "person" : "people"}${some ? ". Among them:" : "."}</p>
    ${
      some
        ? html`<dl class="effects">
            ${list("Gains", rest.gains)} ${list("Loses", rest.loses)}
            ${list("Will get", rest.willGain)} ${list("Won't get", rest.willLose)}
          </dl>`
        : ""
    }</div>`;
};

/** Several kinds of access come one to a line. */
const lines = (text: string) =>
  text.includes("\n") ? html`${text.split("\n").map((line) => html`<span>${line}</span>`)}` : text;

/**
 * Whether the list of who gains or loses what says this already. A right that someone keeps doesn't
 * count, because that says nothing about it being given or ended here.
 */
const isShown = (name: string, value: string, people: PersonEffect[]) => {
  if (name === "person") return people.some(({ person }) => person === value);
  if (name !== "access" && name !== "group") return false;
  // A group can have the name of an application, so only lines of the same sort count.
  const said = people.flatMap(({ joins, leaves, gains, willGain, loses, willLose }) =>
    name === "group" ? [...joins, ...leaves] : [...gains, ...willGain, ...loses, ...willLose],
  );
  return value
    .split("\n")
    .every((line) =>
      said.some(
        (other) =>
          other === line ||
          (other.startsWith(line) && /^( from | until |, once )/.test(other.slice(line.length))),
      ),
    );
};
/** The stored copy in words: what was asked for and isn't said with what becomes different. */
export function askedFor({ type, request, effects }: PreparedChange): Content {
  const { reason = null, ...all } = request as Record<string, string | null>;
  // What an edit changes stands with what becomes different.
  const asked: Record<string, string | null> = type === "person.edit" ? {} : all;
  const known: Record<string, string | null> =
    type === "person.edit"
      ? { person: effects.about.person ?? null }
      : { ...effects.about, ...asked };
  const facts: [string, Content | string][] = Object.entries(FACTS)
    .filter(([name]) => known[name] && !isShown(name, String(known[name]), effects.people))
    .map(([name, called]) => [called, lines(String(known[name]))]);
  if (asked.kind) facts.push(["Kind", asked.kind === "member" ? "Member" : "Guest"]);
  if (asked.expiresAt) facts.push(["Account ends", when(new Date(asked.expiresAt))]);
  if ("validUntil" in asked) {
    if (asked.validFrom) facts.push(["Starts", when(new Date(asked.validFrom))]);
    facts.push(["Ends", asked.validUntil ? when(new Date(asked.validUntil)) : "No end date"]);
  }
  if (reason) facts.push(["Reason", reason]);
  return facts.length > 0
    ? html`<dl class="facts">${facts.map(([name, value]) => fact(name, value))}</dl>`
    : html``;
}
/** What becomes different, and for whom. */
export function becomes({ type, effects }: PreparedChange): Content {
  // Not a list of sessions. One more sign-in before the confirmation must not get in the way of this.
  const ends =
    ["person.sign_out", "person.suspend", "person.remove", "person.wipe"].includes(type) ||
    effects.about.signIns;
  const edited =
    type === "person.edit"
      ? Object.entries(FACTS).filter(([name]) => name !== "person" && effects.about[name])
      : [];
  return html`${edited.length > 0 ? html`<dl class="facts">${edited.map(([name, called]) => fact(called, effects.about[name] ?? ""))}</dl>` : ""}
    ${effects.about.address && !effects.about.setup ? html`<p>With a password they sign in under the new address. Passkeys keep working.</p>` : ""}
    ${ends ? html`<p>Ends every sign-in they have by then, in every application.</p>` : ""}
    ${type === "person.erase" ? html`<p>This can't be undone. The audit log goes on without their name. Records of changes keep it for up to a year.</p>` : ""}
    ${effects.about.suspension ? html`<p>Once they have set up again, they are no longer suspended.</p>` : ""}
    ${
      effects.people.length > 0
        ? html`<ul class="changed">${effects.people.map(effectOf)}</ul>
            ${effects.others > 0 ? andOthers(effects) : ""}`
        : type === "person.erase"
          ? ""
          : html`<p>Nobody's access changes.</p>`
    }`;
}
/** Back to what the change was about. A new person or group is added to the address afterwards. */
export const afterwards = ({ type, request }: PreparedChange) => {
  const { groupId, principalId } = request as Record<string, string | undefined>;
  if (type === "person.invite") return "/people/";
  if (type === "group.create") return "/groups/";
  if (type === "access.end") return `/people/${principalId}`;
  if (groupId) return `/groups/${groupId}`;
  return principalId ? `/people/${principalId}` : "/people/";
};

const confirmForm = (id: string, next: string | null, picture: Content | string = "") => html`<form
  method="post"
  data-action="confirm"
  data-id="${id}"
  data-next="${next ?? ""}"
>
  <button>${picture}Confirm with your passkey</button>
</form>`;

/** Looks like the portal it came from, but only the login site can ask for the passkey. */
export const confirmChangePage = (shell: Signed, change: PreparedChange, portal: string) =>
  portalPage(
    shell,
    { title: `${CHANGE_NAMES[change.type]}?`, on: "login", asking: true },
    html`<div class="card ask">
      <div class="pad">${becomes(change)} ${askedFor(change)}</div>
      <div class="answer">
        ${confirmForm(change.id, `${portal}/changes/${change.id}`, icon("key"))}
        <a class="button quiet" href="${portal}${afterwards(change).replace(/\/$/, "")}#canceled">Cancel</a>
      </div>
    </div>`,
  );

export const confirmOperationPage = (
  shell: Shell,
  id: string,
  operation: AskedOperation,
  next: string | null,
) =>
  page(
    shell,
    `Confirm for ${operation.application}?`,
    html`<dl class="facts">
        ${fact("Action", operation.action)}
        ${fact("On", operation.resource)}
        ${Object.entries(operation.change).map(([name, value]) => fact(name, value))}
      </dl>
      ${confirmForm(id, next)}
      <p class="quiet">Waits until ${when(operation.expiresAt)}. Close this page to leave it undone.</p>`,
  );
