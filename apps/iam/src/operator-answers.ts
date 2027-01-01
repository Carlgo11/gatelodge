// What the operator program and the services say to other programs. ssoctl reads both, so a change here
// is a change for older versions of it.
import { z } from "zod";

export const APPLICATION_STATES = ["enabled", "disabled", "removed"] as const;
export type ApplicationState = (typeof APPLICATION_STATES)[number];
const state = z.enum(APPLICATION_STATES);

const application = z.strictObject({
  clientId: z.string(),
  /** What the settings say. Null if they do not have it. */
  settings: state.nullable(),
  /** What is registered. Null if it never was. */
  database: state.nullable(),
  /** What applying the settings would do, or why it can't. */
  changes: z.array(z.strictObject({ what: z.string(), refused: z.boolean() })),
  /** Those that would work again if it were enabled now. */
  openSessions: z.int().nonnegative(),
  /** Those that are not revoked and not over, given to groups or to one person. */
  grants: z.int().nonnegative(),
});
export type ApplicationAnswer = z.infer<typeof application>;

/** The database has the same limits. */
export const OWNER_PASSKEYS = { least: 1, most: 5 } as const;
/** Null if an owner can't need that many. */
export const readOwnerPasskeys = (text: string): number | null =>
  /^[1-5]$/.test(text) ? Number(text) : null;
const ownerPasskeys = z.strictObject({
  /** How many passkeys an owner needs. */
  needed: z.int().min(OWNER_PASSKEYS.least).max(OWNER_PASSKEYS.most),
  /** Owners who are set up and not suspended. */
  active: z.int().nonnegative(),
  /** How many of those have fewer than 1, 2, 3, 4 and 5. */
  fewer: z.array(z.int().nonnegative()).length(OWNER_PASSKEYS.most),
});
export type OwnerPasskeys = z.infer<typeof ownerPasskeys>;
const passkeys = (number: number) => `${number} passkey${number === 1 ? "" : "s"}`;
export const needsPasskeys = (number: number) => `An owner needs ${passkeys(number)}`;
/** What is now, or what a change would mean. */
export function describeOwnerPasskeys(
  { needed, active, fewer }: OwnerPasskeys,
  wanted = needed,
): string[] {
  const below = fewer[wanted - 1] ?? 0;
  return [
    wanted === needed
      ? needsPasskeys(needed)
      : `${needsPasskeys(needed)} now, and ${wanted} after this`,
    `${below} of ${active} active owner${active === 1 ? "" : "s"} ${below === 1 ? "has" : "have"} fewer than that`,
    ...(below > 0
      ? [
          "They can still sign in. Until they have enough, they can't remove a passkey, and don't count as an owner who is ready",
        ]
      : []),
    ...(below > 0 && below === active
      ? ["No owner can suspend or remove another before one of them has enough"]
      : []),
  ];
}

const answered = { version: z.literal(1), command: z.string() };
/**
 * How a command that shows a one-time code ends, if nothing was changed: refused, used wrongly, or left
 * with Ctrl-C while it still asked. Any other code but 0 can come after the change.
 */
export const OWNER_EXIT = { usage: 2, refused: 10, interrupted: 130 } as const;

/** The last line of the output with --json, for a command that ended by itself. */
export const operatorAnswer = z.discriminatedUnion("result", [
  z.strictObject({ ...answered, result: z.literal("refused"), message: z.string() }),
  z.strictObject({
    ...answered,
    /** "nothing": it already was as asked. */
    result: z.enum(["done", "nothing"]),
    applications: z.array(application).optional(),
    /** Only from "plan-applications", for "apply-applications --expect=DIGEST". */
    digest: z.string().optional(),
    /** Only from "owner-passkeys". After a change, as it is then. */
    ownerPasskeys: ownerPasskeys.optional(),
    /** Only from "distrust-restored". */
    restored: z
      .strictObject({
        /** Everyone who needs a new invitation or recovery. */
        people: z.int().nonnegative(),
        /** Addresses of owners who were suspended. Recovering them ends that. */
        suspendedOwners: z.array(z.string()),
      })
      .optional(),
    /** Only from "status". */
    status: z
      .strictObject({
        /** Which restore each database is from, and whether what came back was ended. */
        loaded: z.strictObject({
          iam: z.string().nullable(),
          hydra: z.string().nullable(),
          ended: z.boolean(),
        }),
        /** Migrations this version has and the database does not. */
        pendingMigrations: z.int().nonnegative(),
        owners: z.strictObject({
          active: z.int().nonnegative(),
          recovering: z.int().nonnegative(),
          /** The first owner never finished the setup. */
          bootstrapPending: z.boolean(),
        }),
        /** Sign-outs that wait for the issuer, and those that were given up. */
        deliveries: z.strictObject({
          waiting: z.int().nonnegative(),
          failed: z.int().nonnegative(),
          oldestWaitingSince: z.iso.datetime().nullable(),
        }),
      })
      .optional(),
  }),
]);
export type OperatorAnswer = z.infer<typeof operatorAnswer>;

/** What is said about the answers of the policy service, everywhere in the same words. */
export const POLICY_VERDICTS = {
  good: "answer as expected",
  /** Can be right: the recovery policies do it, and others can need a signal that no question has. */
  strict: "do what must hold, but refuse someone with a grant. That can be right",
  wrong: "do not answer as they should",
} as const;

/**
 * Whether so little is left of a certificate that somebody should look. Almost a third, so that a
 * renewal that starts at exactly a third gets some hours. nginx has the same number in certificates.sh.
 */
export const isExpiring = (from: number, end: number, now: number) =>
  end - now <= (end - from) * 0.33;

/**
 * One line of JSON in the log of whoever uses a certificate: at the start, daily while it is about to
 * expire, and at most hourly while new files can't be used. "file" is a name of this project, never a
 * path from the settings, and nothing in it comes from the certificate but its date.
 */
export const certificateEvent = z.strictObject({
  event: z.enum([
    "certificate.loaded",
    "certificate.expiring",
    "certificate.rejected",
    "certificate.restarting",
  ]),
  file: z.enum(["public", "service", "client", "service-ca", "database-ca"]),
  expiresAt: z.iso.datetime().optional(),
  /** Only for "certificate.rejected". */
  reason: z.enum(["unreadable", "pair", "names", "dates", "chain", "configuration"]).optional(),
});
export type CertificateEvent = z.infer<typeof certificateEvent>;
