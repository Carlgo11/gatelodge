import { z } from "zod";
import type { Signals } from "./signals.ts";

/**
 * Facts IAM has already established about one person, one resource and one action. No ID is among
 * them: access for one person belongs in grants, where it can be seen and revoked.
 */
export interface PolicyInput {
  /** Names from the catalog: the application's client ID, and a key that is unique within its kind. */
  resource: { kind: string; application: string; key: string };
  action: string;
  /** Actions with a live grant on exactly this resource. */
  actionsHere: string[];
  /** A fresh proof bound to this exact operation exists. */
  boundProof: boolean;
  signals: Signals;
}
/** Resolves only when the accepted policy revision answered. Anything else throws. */
export type PolicyEvaluator = (input: PolicyInput) => Promise<"allow" | "deny">;

/** No trustworthy answer. Never treat it as a denial by policy or as permission. */
export class PolicyUnavailable extends Error {
  override readonly name = "PolicyUnavailable";
}

interface PolicyService {
  origin: string;
  revision: string;
  tls?: { ca: string[]; cert: string; key: string };
  timeout?: number;
}
const MAX_ANSWER = 16 * 1024;
/** The policy service wants IDs. The same for everyone, so that no rule can depend on them. */
const PERSON = "person";
const RESOURCE = "resource";

async function readLimited(response: Response): Promise<string> {
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of response.body ?? []) {
    size += chunk.byteLength;
    if (size > MAX_ANSWER) throw new PolicyUnavailable("answer too large");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

/** The answer must repeat the question. A missing revision looks like a denial, so check the source. */
function answerTo(id: string, revision: string, { resource, action }: PolicyInput) {
  return z.strictObject({
    requestId: z.literal(id),
    cerbosCallId: z.string().optional(),
    results: z.tuple([
      z.strictObject({
        resource: z.strictObject({
          id: z.literal(RESOURCE),
          kind: z.literal(resource.kind),
          policyVersion: z.literal(revision),
        }),
        actions: z.strictObject({ [action]: z.enum(["EFFECT_ALLOW", "EFFECT_DENY"]) }),
        meta: z.strictObject({
          actions: z.strictObject({
            [action]: z.strictObject({
              matchedPolicy: z.literal(`resource.${resource.kind}.v${revision}`),
            }),
          }),
        }),
      }),
    ]),
  });
}

export function cerbosEvaluator(service: PolicyService): PolicyEvaluator {
  return async (input) => {
    const requestId = crypto.randomUUID();
    const { resource, action, actionsHere, boundProof, signals } = input;
    const { kind, application, key } = resource;
    const question = {
      requestId,
      includeMeta: true,
      principal: {
        id: PERSON,
        roles: ["authenticated"],
        attr: { actionsHere, boundProof, signals },
      },
      resources: [
        {
          actions: [action],
          resource: {
            id: RESOURCE,
            kind,
            policyVersion: service.revision,
            attr: { application, key },
          },
        },
      ],
    };
    try {
      const response = await fetch(`${service.origin}/api/check/resources`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(question),
        redirect: "error",
        signal: AbortSignal.timeout(service.timeout ?? 1000),
        ...(service.tls ? { tls: service.tls } : {}),
      });
      if (response.status !== 200) throw new PolicyUnavailable(`status ${response.status}`);
      const answer = answerTo(requestId, service.revision, input).parse(
        JSON.parse(await readLimited(response)),
      );
      return answer.results[0].actions[action] === "EFFECT_ALLOW" ? "allow" : "deny";
    } catch (error) {
      if (error instanceof PolicyUnavailable) throw error;
      throw new PolicyUnavailable(error instanceof Error ? error.name : "unknown");
    }
  };
}

/** Remembers when a trustworthy answer last came, and when one last did not. The evaluator accepts only the expected revision. */
export function noticing(evaluator: PolicyEvaluator, now: () => Date, first = () => {}) {
  let answered: Date | null = null;
  let failed: Date | null = null;
  return {
    evaluator: (async (input) => {
      const answer = await evaluator(input).catch((error) => {
        failed = now();
        throw error;
      });
      const isFirst = answered === null;
      answered = now();
      if (isFirst) first();
      return answer;
    }) satisfies PolicyEvaluator,
    answeredAt: () => answered,
    failedAt: () => failed,
  };
}
