import { correlation } from "./correlation.ts";
import { countEvent } from "./metrics.ts";
import { after, type Context, MINUTE, Refused, type Tx } from "./runtime.ts";

export type Actor =
  { kind: "principal"; id: string } | { kind: "operator" } | { kind: "anonymous" };

/** Everything that can be on the record. The portal has words for each. */
export type EventType =
  | "access.decided"
  | "access.ended"
  | "access.given"
  | "application.disabled"
  | "application.changed"
  | "application.enabled"
  | "application.policy_changed"
  | "application.registered"
  | "application.removed"
  | "application_session.ended"
  | "authentication.failed"
  | "authentication.succeeded"
  | "change.applied"
  | "change.prepared"
  | "credential.added"
  | "credential.code_rejected"
  | "credential.locked"
  | "credential.renamed"
  | "credential.revoked"
  | "credential.unreadable"
  | "grant.added"
  | "grant.revoked"
  | "group.archived"
  | "group.created"
  | "group.renamed"
  | "installation.activated"
  | "installation.bootstrap_rotated"
  | "installation.initialized"
  | "installation.restored"
  | "invitation.canceled"
  | "invitation.redeemed"
  | "invitation.reissued"
  | "membership.added"
  | "membership.revoked"
  | "operation.applied"
  | "owner.added"
  | "owner.passkeys_changed"
  | "owner.recovery_started"
  | "principal.access_ended"
  | "principal.activated"
  | "principal.edited"
  | "principal.erased"
  | "principal.invited"
  | "principal.removed"
  | "principal.reset"
  | "principal.resumed"
  | "principal.signed_out"
  | "principal.suspended"
  | "revocation.retried"
  | "session.ended";

export interface AuditEvent {
  at: Date;
  type: EventType;
  actor: Actor;
  targetId?: string;
  outcome?: "success" | "denied";
  reason?: string;
  correlationId?: string;
  /** Identifiers and flags only. Never secrets, assertions or contact data. */
  details?: Record<string, string | number | boolean | readonly string[]>;
}

/** Runs in the caller's transaction, so a failed audit write undoes the change. */
export async function audit(tx: Tx, event: AuditEvent): Promise<void> {
  const { reason, ...rest } = event.details ?? {};
  // Someone who gave no reason left nothing to record.
  const details = reason ? event.details : rest;
  await tx`
    INSERT INTO iam.audit_events
      (occurred_at, event_type, actor_kind, actor_id, target_id, outcome, reason_code, correlation_id, details)
    VALUES (${event.at}, ${event.type}, ${event.actor.kind},
      ${event.actor.kind === "principal" ? event.actor.id : null}, ${event.targetId ?? null},
      ${event.outcome ?? "success"}, ${event.reason ?? null},
      ${event.correlationId ?? correlation()}, ${JSON.stringify(details)}::text::jsonb)`;
  countEvent(event);
}

/**
 * Anyone can cause refusals at will. Beyond this many a minute, only the service log has them.
 * Counted per person, kind, reason and application, so a known person's cannot be hidden by others.
 * Everyone who is not signed in counts as one, because nothing trustworthy tells them apart.
 */
const REFUSALS_PER_MINUTE = 100;

/** Runs a change. A refusal undoes it, and is then recorded in a transaction of its own. */
export async function auditRefusal<T>(
  context: Context,
  event: Omit<AuditEvent, "at" | "outcome" | "reason">,
  change: () => Promise<T>,
): Promise<T> {
  try {
    return await change();
  } catch (error) {
    if (error instanceof Refused)
      await context.sql.begin(async (tx) => {
        const at = context.runtime.now();
        const { actor, type, details } = event;
        const [recent] = await tx<[{ refusals: number }]>`
          SELECT count(*)::int AS refusals FROM iam.audit_events
          WHERE outcome = 'denied' AND event_type = ${type} AND occurred_at > ${after(at, -MINUTE)}
            AND actor_kind = ${actor.kind} AND reason_code = ${error.code}
            AND actor_id IS NOT DISTINCT FROM ${actor.kind === "principal" ? actor.id : null}::uuid
            AND details->>'client' IS NOT DISTINCT FROM ${details?.client ?? null}::text`;
        if (recent.refusals >= REFUSALS_PER_MINUTE)
          return countEvent({ ...event, outcome: "denied" });
        await audit(tx, { ...event, at, outcome: "denied", reason: error.code });
      });
    throw error;
  }
}
