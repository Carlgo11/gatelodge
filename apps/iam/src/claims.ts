import { z } from "zod";

/** Where the value of a claim can come from. Nothing else of a person is ever sent. */
const SOURCES = ["name", "email", "roles"] as const;
type Source = (typeof SOURCES)[number];
/** The claim's name in the ID token, and its source. None by default. */
export type Claims = Record<string, Source>;

/** A role is a resource of this kind, and whoever may do this with it has the role. */
export const ROLE = { kind: "role", action: "hold" } as const;
/** Each one is a question to the policy service at every sign-in. */
export const MOST_ROLES = 20;

/** The protocol's own names, and those of the issuer. */
const PROTOCOL =
  "iss sub aud exp nbf iat jti nonce sid acr amr azp auth_time at_hash c_hash s_hash rat events cnf act may_act scope scp client_id ext email_verified verified_email phone_number_verified sub_id sub_jwk typ";
/** Applications match accounts by these, and names here are not unique. */
const USER_NAMES =
  "preferred_username username user_name user user_id userid nickname login upn uid oid mail unique_name";
/** What the standard gives another meaning. */
const PROFILE =
  "given_name family_name middle_name profile picture website gender birthdate zoneinfo locale phone_number address updated_at";
/** An empty list counts as true in some languages, and these are in every object. */
const MISLEADING = "is_admin admin constructor prototype";
export const REFUSED_NAMES = [PROTOCOL, USER_NAMES, PROFILE, MISLEADING].flatMap((names) =>
  names.split(" "),
);
const NAME = /^[a-z][a-z0-9_]{0,62}$/;

export const claimsSchema = z
  .unknown()
  .superRefine((given, context) => {
    // A record leaves out a name such as "__proto__" without a word, so names are looked at first.
    for (const name of typeof given === "object" && given ? Object.keys(given) : [])
      if (!NAME.test(name) || REFUSED_NAMES.includes(name))
        context.addIssue({
          code: "custom",
          message: "is not a name a claim can have here",
          // Anything else could be text of any kind.
          path: NAME.test(name) ? [name] : [],
        });
  })
  .pipe(z.record(z.string(), z.enum(SOURCES)))
  // A display name must never arrive as an address, or an address as a role.
  .refine(
    (claims) =>
      Object.entries(claims).every(([name, source]) =>
        name === "name" || name === "email" ? source === name : source === "roles",
      ),
    "gives a claim the wrong source: name takes name, email takes email, and any other name takes roles",
  );

export const describeClaims = (claims: Claims) =>
  Object.entries(claims)
    .sort(([a], [b]) => (a < b ? -1 : 1))
    .map(([name, source]) => `${name}:${source}`)
    .join(" ") || "none";
const WORDS: Record<Source, string> = {
  name: "name",
  email: "email address",
  roles: "roles in it",
};
/** What a person is told about it, such as "name and email address". */
export function wordsFor(claims: Claims): string {
  const words = SOURCES.filter((source) => sends(claims, source)).map((source) => WORDS[source]);
  return words.length < 2 ? words.join("") : `${words.slice(0, -1).join(", ")} and ${words.at(-1)}`;
}
export const sends = (claims: Claims, source: Source) => Object.values(claims).includes(source);
