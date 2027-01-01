import { expect, test } from "bun:test";
import { claimsSchema } from "../src/claims.ts";
import { checkCatalog } from "../src/registry.ts";

const problems = (claims: object, change: object = {}, clientId = "wiki") =>
  checkCatalog(
    [{ clientId, state: "enabled" }],
    [{ clientId, name: "Wiki", resources: [], actions: {}, claims, ...change }],
    ["passkey"],
  ).problems.map(({ path, message }) => `${path.join(".")} ${message}`);
const roles = (count: number, action = "hold") => ({
  resources: Array.from({ length: count }, (_, n) => ({
    kind: "role",
    key: `r${n}`,
    label: `R${n}`,
  })),
  actions: { role: [action] },
});

test("CL1 only a name, an address and roles can be sent, each under a name that fits", () => {
  for (const right of [{}, { name: "name" }, { name: "name", email: "email" }])
    expect(problems(right)).toEqual([]);
  expect(problems({ groups: "roles", my_roles: "roles" }, roles(20))).toEqual([]);
  for (const wrong of [
    { name: "email" },
    { email: "name" },
    { groups: "email" },
    { display: "name" },
    { groups: "memberships" },
    { Groups: "roles" },
    { "urn:x": "roles" },
  ])
    expect(problems(wrong, roles(1)), JSON.stringify(wrong)).not.toEqual([]);
});

test("CL1 names of the protocol, and names that accounts are matched by, are refused", () => {
  for (const name of [
    ..."sub iss aud exp nonce sid acr amr azp auth_time at_hash email_verified".split(" "),
    ..."preferred_username username nickname login upn user_id userid oid mail is_admin constructor".split(
      " ",
    ),
  ])
    expect(claimsSchema.safeParse({ [name]: "roles" }).success, name).toBe(false);
  const said = (given: unknown) => claimsSchema.safeParse(given).error?.issues[0];
  expect(said(JSON.parse('{"__proto__":"roles"}'))?.message).toContain(
    "not a name a claim can have",
  );
  expect(said({ sub: "roles" })).toMatchObject({
    path: ["sub"],
    message: "is not a name a claim can have here",
  });
  for (const other of [null, [], "x"]) expect(claimsSchema.safeParse(other).success).toBe(false);
});

test("CL1 roles need resources to hold, at most 20, and the portal gets nothing", () => {
  expect(problems({ groups: "roles" })[0]).toContain("needs resources of kind role");
  expect(problems({ groups: "roles" }, roles(1, "read"))[0]).toContain("hold");
  expect(problems({ groups: "roles" }, roles(21))[0]).toContain("20 roles at most");
  expect(problems({ name: "name" }, {}, "admin")).toContain("claims the portal gets none");
});
