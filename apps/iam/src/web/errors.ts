import type { Refusal } from "../runtime.ts";

/** What the outside learns. Verification failures all look the same. */
export const PUBLIC: Record<Refusal, [status: 400 | 401 | 403 | 404 | 409 | 429, code: string]> = {
  invalid_invitation: [400, "invalid_invitation"],
  invalid_ceremony: [400, "verification_failed"],
  invalid_credential: [400, "verification_failed"],
  weak_password: [400, "weak_password"],
  invalid_input: [400, "invalid_request"],
  invalid_session: [401, "session_ended"],
  proof_required: [403, "proof_required"],
  not_authorized: [403, "forbidden"],
  not_found: [404, "not_found"],
  last_credential: [409, "last_key"],
  last_owner: [409, "last_owner"],
  already_initialized: [409, "conflict"],
  not_pending: [409, "conflict"],
  invalid_operation: [409, "conflict"],
  too_many_operations: [429, "too_many_requests"],
  too_slow: [409, "too_slow"],
  unchanged: [409, "unchanged"],
  stale_version: [409, "conflict"],
  issuer_remembers: [409, "issuer_remembers"],
  conflict: [409, "already_exists"],
};

/** A request refused before it reached a domain service. */
export class Rejected extends Error {
  constructor(
    readonly status: 400 | 401 | 403 | 429 | 503,
    readonly code: string,
  ) {
    super(code);
  }
}
