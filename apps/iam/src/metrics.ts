// Numbers for a monitoring system. Labels are words of this program only, never anything that a
// request, a person or the settings brought, so the page names nobody and does not grow with use.
import type { AuditEvent } from "./audit.ts";

interface Kind {
  type: "counter" | "gauge" | "histogram";
  help: string;
}
const KINDS = {
  gatelodge_start_time_seconds: { type: "gauge", help: "When this process started." },
  gatelodge_requests_total: { type: "counter", help: "Answered requests." },
  gatelodge_request_seconds: { type: "histogram", help: "Time until the answer." },
  gatelodge_events_total: { type: "counter", help: "Events for the audit log." },
  gatelodge_sign_ins_total: { type: "counter", help: "Completed sign-ins." },
  gatelodge_sign_in_refusals_total: {
    type: "counter",
    help: "Sign-ins to applications that were refused, by the reason in the log.",
  },
  gatelodge_decisions_total: { type: "counter", help: "Access decisions." },
  gatelodge_policy_last_answer_timestamp_seconds: {
    type: "gauge",
    help: "When the policy service last gave an answer that counts.",
  },
  gatelodge_policy_last_failure_timestamp_seconds: {
    type: "gauge",
    help: "When the policy service last gave none.",
  },
  gatelodge_certificate_expiry_timestamp_seconds: {
    type: "gauge",
    help: "When a certificate that the login service uses ends.",
  },
  gatelodge_database_up: { type: "gauge", help: "Whether the database answered." },
  gatelodge_sign_outs: { type: "gauge", help: "Sign-outs the issuer has not confirmed." },
} satisfies Record<string, Kind>;
type Name = keyof typeof KINDS;
type Labels = Record<string, string>;

const PARTS = ["sign-in", "portal", "private api"] as const;
const SECONDS = [0.05, 0.25, 1, 5];
/** "refused" is without a decision, such as for a session that has ended. */
const DECISIONS = ["allow", "deny", "step_up", "unavailable", "refused"];

/** The name of a histogram has an ending here, as in the format. */
type Series = Name | `${Name}_${"bucket" | "sum" | "count"}`;
const key = (series: Series, labels: Labels) => {
  const inside = Object.entries(labels).map(([name, value]) => `${name}="${value}"`);
  return inside.length > 0 ? `${series}{${inside.join(",")}}` : series;
};
/** Since the start of the process, which is what this format expects. */
const counts = new Map<string, number>();
const count = (series: Series, labels: Labels, by = 1) => {
  const at = key(series, labels);
  counts.set(at, (counts.get(at) ?? 0) + by);
};
// Otherwise the first one of a kind would not look like an increase.
for (const decision of DECISIONS) count("gatelodge_decisions_total", { decision }, 0);
for (const method of ["passkey", "password"]) count("gatelodge_sign_ins_total", { method }, 0);
for (const part of PARTS)
  for (const answer of ["2xx", "3xx", "4xx", "5xx"])
    count("gatelodge_requests_total", { part, answer }, 0);

/** Every event that the audit log gets, and those it is spared because there are too many. */
export function countEvent({ type, outcome = "success", details = {} }: Omit<AuditEvent, "at">) {
  count("gatelodge_events_total", { type, outcome });
  if (type === "access.decided") {
    const decision = DECISIONS.find((one) => one === details.decision) ?? "refused";
    count("gatelodge_decisions_total", { decision });
  }
  if (type === "authentication.succeeded" && details.purpose === "login")
    count("gatelodge_sign_ins_total", {
      method: details.method === "password" ? "password" : "passkey",
    });
}
/** The reason has to be one of a fixed list. */
export const countRefusal = (reason: string) =>
  count("gatelodge_sign_in_refusals_total", { reason });

/** Counts the lines about requests on their way to the log. */
export const counted =
  (part: (typeof PARTS)[number], log: (line: object) => void) => (line: object) => {
    const { status, ms, route } = line as { status?: unknown; ms?: unknown; route?: unknown };
    // The cluster asks for its own sake.
    if (typeof status === "number" && typeof ms === "number" && route !== "/health") {
      count("gatelodge_requests_total", { part, answer: `${Math.floor(status / 100)}xx` });
      for (const limit of SECONDS)
        count(
          "gatelodge_request_seconds_bucket",
          { part, le: String(limit) },
          ms <= limit * 1000 ? 1 : 0,
        );
      count("gatelodge_request_seconds_bucket", { part, le: "+Inf" });
      count("gatelodge_request_seconds_sum", { part }, ms / 1000);
      count("gatelodge_request_seconds_count", { part });
    }
    log(line);
  };

export interface States {
  startedAt: Date;
  readonly policies: { answeredAt: Date | null; failedAt: Date | null };
  certificates: readonly (readonly [string, Date])[];
  /** From the database. */
  signOuts: () => Promise<{ waiting: number; failed: number }>;
}
const FRESH = 15_000;

/** The one page. Only the proxy beside this service can reach it, and it asks for a certificate. */
export function createMetrics(
  states: States,
  { now, patience = 3000 }: { now: () => Date; patience?: number },
) {
  let last: { at: number; signOuts: Promise<{ waiting: number; failed: number } | null> } | null =
    null;
  const signOuts = () => {
    const at = now().getTime();
    if (!last || at - last.at >= FRESH) {
      const late = Bun.sleep(patience).then(() => null);
      last = { at, signOuts: Promise.race([states.signOuts().catch(() => null), late]) };
    }
    return last.signOuts;
  };
  const write = async () => {
    const lines = new Map(counts);
    const state = (name: Name, value: number | Date | null, labels: Labels = {}) => {
      if (value !== null)
        lines.set(key(name, labels), value instanceof Date ? value.getTime() / 1000 : value);
    };
    const waiting = await signOuts();
    const { answeredAt, failedAt } = states.policies;
    state("gatelodge_start_time_seconds", states.startedAt);
    state("gatelodge_policy_last_answer_timestamp_seconds", answeredAt);
    state("gatelodge_policy_last_failure_timestamp_seconds", failedAt);
    state("gatelodge_database_up", waiting ? 1 : 0);
    for (const [name, value] of Object.entries(waiting ?? {}))
      state("gatelodge_sign_outs", value, { state: name });
    for (const [file, ends] of states.certificates)
      state("gatelodge_certificate_expiry_timestamp_seconds", ends, { file });
    return Object.entries(KINDS)
      .flatMap(([name, { type, help }]) => {
        const own = [...lines].filter(([series]) =>
          new RegExp(`^${name}(_bucket|_sum|_count)?(\\{|$)`).test(series),
        );
        return own.length === 0
          ? []
          : [
              `# HELP ${name} ${help}`,
              `# TYPE ${name} ${type}`,
              ...own.map(([series, value]) => `${series} ${value}`),
            ];
      })
      .join("\n")
      .concat("\n");
  };
  return async (request: Request): Promise<Response> => {
    if (request.method !== "GET" || new URL(request.url).pathname !== "/metrics")
      return new Response("not found\n", { status: 404 });
    return new Response(await write(), {
      headers: { "content-type": "text/plain; version=0.0.4; charset=utf-8" },
    });
  };
}
