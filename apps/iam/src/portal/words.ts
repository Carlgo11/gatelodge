import type { EventType } from "../audit.ts";
import { CHANGE_NAMES } from "../web/confirm.ts";

/** What happened, in the words of the pages. Anything without words shows its own name. */
const EVENTS: Record<EventType, string> = {
  "access.decided": "Asked for access",
  "access.ended": "Access taken from someone",
  "access.given": "Access given to someone",
  "application.changed": "Application changed",
  "application.disabled": "Application turned off",
  "application.enabled": "Application turned on",
  "application.policy_changed": "Application rules changed",
  "application.registered": "Application registered",
  "application.removed": "Application removed",
  "application_session.ended": "Signed out of an application",
  "authentication.failed": "Couldn't sign in",
  "authentication.succeeded": "Signed in",
  "change.applied": "Change made",
  "change.prepared": "Change asked for",
  "credential.added": "Way to sign in added",
  "credential.code_rejected": "Wrong code entered",
  "credential.locked": "Password sign-in paused after wrong codes",
  "credential.unreadable": "A stored code secret couldn't be read",
  "credential.renamed": "Way to sign in renamed",
  "credential.revoked": "Way to sign in removed",
  "grant.added": "Access given to a group",
  "grant.revoked": "Access taken from a group",
  "group.archived": "Group archived",
  "group.created": "Group created",
  "group.renamed": "Group renamed",
  "installation.activated": "First owner set up",
  "installation.bootstrap_rotated": "First owner's code replaced",
  "installation.initialized": "Service installed",
  "installation.restored": "Everything ended after a restore",
  "invitation.canceled": "Invitation canceled",
  "invitation.redeemed": "Invitation code used",
  "invitation.reissued": "Invitation replaced",
  "membership.added": "Added to a group",
  "membership.revoked": "Taken out of a group",
  "operation.applied": "Confirmed action carried out",
  "owner.added": "Owner added",
  "owner.passkeys_changed": "Number of passkeys for owners changed",
  "owner.recovery_started": "Owner recovery started",
  "principal.access_ended": "Access ended",
  "principal.activated": "Account set up",
  "principal.edited": "Details changed",
  "principal.erased": "Name and address erased",
  "principal.invited": "Invited",
  "principal.removed": "Removed for good",
  "principal.reset": "Sign-in methods wiped",
  "principal.resumed": "Suspension ended",
  "principal.signed_out": "Signed out everywhere",
  "principal.suspended": "Suspended",
  "revocation.retried": "Sign-out sent again",
  "session.ended": "Signed out",
};
export const readable = (type: string) =>
  type
    .replaceAll(/[._]/g, " ")
    .replaceAll(/[a-z][A-Z]/g, ([a = "", b = ""]) => `${a} ${b.toLowerCase()}`);
export const titled = (type: string) =>
  readable(type).replace(/^./, (first) => first.toUpperCase());
/** The words for a name that came from the database, if there are any. */
const wordsFor = <Name extends string>(words: Record<Name, string>, name: string) =>
  Object.entries<string>(words).find(([known]) => known === name)?.[1];
export function eventName(type: string, details: Record<string, unknown> = {}): string {
  const change = wordsFor(CHANGE_NAMES, String(details.kind));
  if (type === "change.applied" && change) return `Change made: ${change}`;
  if (type === "authentication.succeeded" && details.purpose && details.purpose !== "login")
    return "Confirmed with a passkey";
  return wordsFor(EVENTS, type) ?? titled(type);
}
/** The kinds of event whose words contain this, so that people find what they read. */
export const eventsNamed = (search: string): string[] =>
  Object.entries(EVENTS)
    .filter(([, words]) => words.toLowerCase().includes(search.trim().toLowerCase()))
    .map(([type]) => type);
/** A version ends in the digest of its files. Its start is enough to tell two apart by eye. */
export const shortVersion = (revision: string) =>
  revision.replace(/(?<=_[0-9a-f]{12})[0-9a-f]{52}$/, "…");
