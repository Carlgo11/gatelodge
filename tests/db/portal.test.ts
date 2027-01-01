import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { check } from "../../apps/iam/src/access.ts";
import { listDifferences } from "../../apps/iam/src/directory.ts";
import { redeem } from "../../apps/iam/src/enrollment.ts";
import type { Issuer } from "../../apps/iam/src/issuer.ts";
import {
  type NoPolicies,
  type PolicyReport,
  requirePolicyReader,
  showPolicies,
} from "../../apps/iam/src/policies.ts";
import { createPortal } from "../../apps/iam/src/portal/app.ts";
import { SignInFailed } from "../../apps/iam/src/portal/signin.ts";
import { readEntries, registerApplication } from "../../apps/iam/src/registry.ts";
import { MINUTE } from "../../apps/iam/src/runtime.ts";
import { SELECTORS } from "../../apps/iam/src/selectors.ts";
import { endSession, takeOutOfService } from "../../apps/iam/src/sessions.ts";
import { createApp } from "../../apps/iam/src/web/app.ts";
import { loadAppIcons } from "../../apps/iam/src/web/app-icons.ts";
import { brandingSchema, loadBrands } from "../../apps/iam/src/web/branding.ts";
import { tokenFor } from "../../apps/iam/src/web/shared.ts";
import { Browser, config, ORIGIN } from "./browser.ts";
import { freshDatabase, outcome } from "./database.ts";
import { anotherOwner } from "./owners.ts";
import { people } from "./people.ts";
import { PORTAL, world } from "./world.ts";

const ADMIN = "https://admin.example.test";
const organization = { name: "Example Organization", colors: { accent: "#ff0044" } };
const brand = await loadBrands(brandingSchema.parse(organization));
const report: PolicyReport = {
  revision: `office_1_${"d".repeat(64)}`,
  digest: "d".repeat(64),
  uncovered: [],
  files: [{ name: "application.yaml", text: "# <b>only the source</b>\n" }],
  startedAt: new Date("2030-01-01T00:00:00Z"),
  answeredAt: null,
  timeZone: "UTC",
  selectors: SELECTORS,
};
const transaction = { state: "s", nonce: "n", verifier: "v" };

let db: Awaited<ReturnType<typeof freshDatabase>>;
let w: Awaited<ReturnType<typeof world>>;
let app: ReturnType<typeof createPortal>;
let portal: Browser;
let login: Browser;
let shown: PolicyReport | NoPolicies;
let answer: () => Promise<{ subject: string; reference: string }>;
beforeEach(async () => {
  db = await freshDatabase();
  w = await world(db);
  await registerApplication(db.operator, PORTAL);
  const signIn = {
    begin: async () => ({ url: "https://issuer.example.test/oauth2/auth?x=1", transaction }),
    finish: async () => answer(),
  };
  shown = report;
  const policies = () => shown;
  app = createPortal({ config, context: db.runtime, brand, signIn, policies, script: "" });
  portal = new Browser(app, ADMIN);
  login = new Browser(
    createApp({
      config,
      context: db.runtime,
      policy: w.policy,
      script: "",
      brand,
      issuer: {} as Issuer,
    }),
  );
});
afterEach(() => db.close());

/** Through the issuer, with its part played here. */
async function enter(key = w.boss.key, subject = w.boss.id) {
  const session = await people(db).login(key);
  const { reference } = await w.refer(key, "admin", session);
  answer = async () => ({ subject, reference });
  await portal.open("/auth/login");
  const { response, text } = await portal.open("/auth/callback?code=c&state=s");
  signedIn(session);
  // For the token in the page.
  await portal.open("/people");
  return { response, text, reference, session };
}
const secret = () => portal.cookies.get("__Host-sso-portal") ?? "";
const carry = (secret: string) => portal.cookies.set("__Host-sso-portal", secret);
const signedIn = (session: string) => login.cookies.set("__Host-sso-session", session);
const page = async (path: string) => {
  const { response, text } = await portal.open(path);
  return { status: response.status, to: response.headers.get("location"), text };
};
const prepare = (type: string, request: object) =>
  portal.post("/api/v1/changes", { type, request });
const confirm = async (id: string) => {
  await login.open("/login");
  const shown = await login.open(`/confirm?id=${id}`);
  const done = await login.authenticate({ purpose: "operation", operationId: id }, w.boss.key);
  return { shown, done };
};
const kim = { email: "kim@example.test", displayName: "Kim", kind: "member" };
const reason = "Synthetic change";

describe("P05 getting into the portal", () => {
  test("an owner does, with a secret that the issuer never saw", async () => {
    const { response, reference } = await enter();
    expect([response.status, response.headers.get("location")]).toEqual([302, "/"]);
    expect(secret()).not.toBe(reference);
    expect(secret()).toHaveLength(43);
    expect((await page("/people")).text).toContain("owner@example.test");
    // What the issuer has stored opens nothing any more.
    carry(reference);
    expect((await page("/people")).to).toBe("/auth/login");
  });

  test("what the issuer passed on opens nothing, even if the browser never brings it", async () => {
    const { reference } = await w.refer(w.boss.key, "admin");
    carry(reference);
    portal.csrf = tokenFor(reference);
    expect((await page("/people")).to).toBe("/auth/login");
    expect((await prepare("person.suspend", { principalId: w.robin.id, reason })).status).toBe(401);
  });

  test("a refusal, an answer about someone else and a used transaction do not", async () => {
    const other = await enter(w.boss.key, w.robin.id);
    expect([other.response.status, secret()]).toEqual([403, ""]);
    answer = async () => {
      throw new SignInFailed("access_denied");
    };
    await portal.open("/auth/login");
    const refused = await page("/auth/callback?error=access_denied");
    expect(refused.status).toBe(403);
    expect(refused.text).toContain("Only owners can");
    expect((await page("/auth/callback?code=c")).text).toContain("already used");
    expect(secret()).toBe("");
  });

  test("a new sign-in ends the earlier portal session", async () => {
    await enter();
    const before = secret();
    await enter();
    const after = secret();
    carry(before);
    expect((await page("/people")).to).toBe("/auth/login");
    carry(after);
    expect((await page("/people")).status).toBe(200);
  });

  test("every route refuses everyone but an owner with a live portal session", async () => {
    const open = ["/auth/login", "/auth/callback", "/signed-out"];
    const routes = app.routes.filter(
      ({ method, path }) =>
        method !== "ALL" &&
        !path.includes("*") &&
        !path.startsWith("/assets/") &&
        !open.includes(path),
    );
    // A route added later is covered without being listed. This only proves that the list is not empty.
    expect(routes.length).toBeGreaterThanOrEqual(12);
    await w.admitted("team", [[w.robin.id], [w.boss.id]]);
    const { session } = await enter();
    const ended = secret();
    await endSession(db.runtime, session);
    const visitors = {
      nobody: "",
      guessed: "x".repeat(43),
      "a member of another application": (await w.open(w.robin.key)).reference,
      "an owner's session elsewhere": (await w.open(w.boss.key)).reference,
      "an ended session": ended,
    };
    for (const [who, cookie] of Object.entries(visitors))
      for (const { method, path } of routes) {
        carry(cookie);
        portal.csrf = tokenFor(cookie);
        const at = path.replace(":id", w.robin.id);
        const label = `${who}: ${method} ${path}`;
        if (method === "GET") {
          const seen = await page(at);
          // The start page only leads to one that asks.
          expect([seen.status, path === "/" ? "/auth/login" : seen.to], label).toEqual([
            302,
            "/auth/login",
          ]);
          expect(seen.text, label).toBe("");
        } else if (path === "/auth/logout" && cookie) {
          expect((await portal.post(at)).status, label).toBe(200);
        } else expect((await portal.post(at)).status, label).toBe(401);
      }
    // Signing out of the portal is only for the portal's own session.
    expect(await outcome(w.open(w.robin.key))).toBe("succeeded");
  });

  test("W1-2 closing administration leaves the sign-in, and the link to sign out ends nothing", async () => {
    await enter();
    expect((await portal.post("/auth/logout")).json).toEqual({ next: "/signed-out" });
    const closed = (await page("/signed-out")).text;
    expect(closed).toContain("This did not end your sign-in");
    for (const path of ["/", "/sign-out"]) expect(closed).toContain(`href="${ORIGIN}${path}"`);
    expect((await login.open("/")).response.status).toBe(200);

    await enter();
    const asked = await login.open("/sign-out");
    expect(asked.text).toContain('data-action="logout"');
    // Following a link, from wherever, ends nothing.
    expect((await page("/people")).status).toBe(200);
  });

  test("W1-2 signing out on the login site closes administration at once", async () => {
    await enter();
    await login.open("/sign-out");
    expect((await login.post("/logout")).status).toBe(200);
    expect((await page("/people")).to).toBe("/auth/login");
  });

  test("W5-1 administration and its confirmations look like Gatelodge, the rest like the organization", async () => {
    await enter();
    const { json } = await prepare("person.invite", kim);
    const own = [
      await page("/people"),
      await page("/signed-out"),
      await login.open(`/confirm?id=${json.next.split("id=")[1]}`),
    ];
    for (const { text } of own) expect(text).toContain("| Gatelodge</title>");
    for (const path of ["/", "/profile", "/sign-out"])
      expect((await login.open(path)).text).toContain("| Example Organization</title>");
    // No page names a stylesheet with other colors than its own.
    const styles = async (browser: Browser, text: string) => {
      const at = /href="([^"]*brand\.css)"/.exec(text)?.[1] ?? "";
      return (await browser.open(at)).text;
    };
    expect(await styles(portal, own[0]?.text ?? "")).not.toContain("#ff0044");
    expect(await styles(login, own[2]?.text ?? "")).not.toContain("#ff0044");
    for (const path of ["/", "/sign-out"])
      expect(await styles(login, (await login.open(path)).text)).toContain("#ff0044");
    // Said as a fact, for whoever looks after several.
    for (const { text } of [own[0], own[2]].flatMap((one) => one ?? []))
      expect(text).toContain('<span class="organization">Example Organization</span>');
  });

  test("W1-3 system information shows nothing from the private network", async () => {
    await enter();
    const { status, text } = await page("/system");
    expect(status).toBe(200);
    expect(text).toContain(config.issuer);
    for (const secret of ["internal", "/etc/", "postgres", "iam_runtime", "10.10.0.2"])
      expect(text).not.toContain(secret);
  });

  test("a suspended owner is out at once", async () => {
    const second = await anotherOwner(db, w.boss.id);
    await enter(second.key, second.id);
    expect((await page("/people")).status).toBe(200);
    await takeOutOfService(db.runtime, w.boss.id, second.id, "suspended");
    expect((await page("/people")).to).toBe("/auth/login");
    expect((await prepare("person.invite", kim)).status).toBe(401);
  });

  test("the portal answers on its own host only, and the login site on its own", async () => {
    await enter();
    expect((await portal.send("/people", { headers: { host: "id.example.test" } })).status).toBe(
      421,
    );
    const elsewhere = await login.send("/people", { headers: { host: "admin.example.test" } });
    expect(elsewhere.status).toBe(404);
    expect((await portal.send("/security")).status).toBe(404);
  });
});

describe("PV1 reading the policies this service expects", () => {
  test("an owner sees them with their digest, and nothing there changes anything", async () => {
    await enter();
    const { status, text } = await page("/policies");
    expect(status).toBe(200);
    for (const part of ["office_1", "d".repeat(64), "application.yaml"])
      expect(text).toContain(part);
    const source = await page("/policies/source?file=application.yaml");
    expect([source.status, source.text.includes("&lt;b&gt;only the source")]).toEqual([200, true]);
    const at = app.routes.filter(({ path }) => path.includes("polic"));
    expect(at.map(({ method, path }) => `${method} ${path}`)).toEqual([
      "GET /policies",
      "GET /policies/source",
      "GET /policies/source/download",
    ]);
  });

  test("the source can be downloaded as it is, and nothing but the files there are", async () => {
    await enter();
    const { response, text } = await portal.open("/policies/source/download?file=application.yaml");
    expect([response.status, text]).toEqual([200, "# <b>only the source</b>\n"]);
    const { headers } = response;
    expect(headers.get("content-disposition")).toBe('attachment; filename="application.yaml"');
    expect(headers.get("content-type")).toBe("text/plain; charset=utf-8");
    expect(headers.get("x-content-type-options")).toBe("nosniff");
    for (const path of ["/policies/source", "/policies/source/download"])
      for (const file of ["", "../iam.json", "other.yaml"])
        expect((await page(`${path}?file=${file}`)).status, `${path} ${file}`).toBe(404);
  });

  test("PV11 what is needed is said for the names the policies use, wherever access is given", async () => {
    await enter();
    const rule = (action: string, expr: string) => ({
      actions: [action],
      effect: "EFFECT_ALLOW",
      roles: ["authenticated"],
      condition: { match: { expr } },
    });
    const policy = (resource: string, ...rules: object[]) => ({
      name: `${resource}.yaml`,
      text: JSON.stringify({
        apiVersion: "api.cerbos.dev/v1",
        resourcePolicy: { version: report.revision, resource, rules },
      }),
    });
    const here = 'R.attr.application == "demo" && R.attr.key == "staging"';
    const files = [
      policy("application", rule("open", '"open" in P.attr.actionsHere')),
      policy("project", rule("deploy", `${here} && P.attr.boundProof == true`)),
    ];
    shown = { ...report, files };
    const grants: [string, string][] = [
      ["application.open", w.demo.admission],
      ["project.deploy", w.staging],
    ];
    const { groupId } = await w.group("operators", grants, [[w.robin.id]]);
    const says = "A passkey check for exactly this operation";
    for (const path of [
      `/people/${w.robin.id}`,
      "/groups",
      `/groups/${groupId}`,
      "/applications/demo/access",
      "/applications/demo/requirements",
    ])
      expect((await page(path)).text, path).toContain(says);
    // Its project has another name, so no rule is about it.
    const other = (await page("/applications/other/requirements")).text;
    expect([other.includes(says), other.includes("Always refused by the policies")]).toEqual([
      false,
      true,
    ]);
    expect((await page("/applications/admin/requirements")).text).toContain("Only being an owner");
    // Also in what a form finds by name, and only for groups that it is true of.
    await w.group("openers", [["application.open", w.demo.admission]], [[w.robin.id]]);
    const found = async (name: string) =>
      (JSON.parse((await page(`/api/v1/choices/groups?q=${name}`)).text) as { text: string }[]).map(
        ({ text }) => text,
      );
    expect(await found("operators")).toEqual(["operators (Demo; policies limit some of it)"]);
    expect(await found("openers")).toEqual(["openers (Demo)"]);
    const picks = (await page("/applications/demo/access")).text;
    expect(picks).toMatch(/operators \([^)]*; policies limit some of it\)/);
    expect(picks).not.toMatch(/openers \([^)]*policies/);
    // A refusal by policy leads to what can apply to exactly that.
    const never = { evaluator: async () => "deny" as const };
    const { reference } = await w.open(w.robin.key);
    const target = { action: "deploy", resourceId: w.staging };
    await check(db.runtime, { ...w.policy, ...never }, "demo", reference, target);
    const { text } = await page("/audit?view=refusals");
    expect(text).toContain(
      "/policies?action=deploy&amp;key=staging&amp;application=demo&amp;kind=project",
    );
    expect(text).toContain("as it is now");
  });

  test("PV7 an owner with the portal open is told that they are wrong, and goes on working", async () => {
    await enter();
    shown = { problem: "project.yaml: wrong", startedAt: new Date("2030-01-01T00:00:00Z") };
    const { status, text } = await page("/policies");
    expect(status).toBe(200);
    expect(text).toContain("Nobody can open an application");
    expect(text).toContain("project.yaml: wrong");
    expect((await page("/people")).text).toContain("so nobody can open an application");
    expect((await prepare("person.invite", kim)).status).toBe(201);
    portal.cookies.clear();
    expect((await page("/policies")).to).toBe("/auth/login");
  });

  test("one place decides who may, and it accepts only owners in the portal", async () => {
    await enter();
    await w.admitted("team", [[w.robin.id], [w.boss.id]]);
    const read = (clientId: string, reference: string) =>
      outcome(showPolicies(db.runtime, { clientId, reference }, () => report));
    expect(await read("admin", secret())).toBe("succeeded");
    const elsewhere = (await w.open(w.boss.key)).reference;
    expect(await read("demo", elsewhere)).toBe("not_authorized");
    expect(await read("admin", elsewhere)).toBe("invalid_session");
    expect(await read("admin", "")).toBe("invalid_session");
    // Nothing is read for someone who is refused.
    const now = db.clock.now();
    const asked = { clientId: "admin", reference: elsewhere };
    expect(await outcome(requirePolicyReader(db.runtime.sql, now, db.runtime.open, asked))).toBe(
      "invalid_session",
    );
    const untouched = () => {
      throw new Error("read");
    };
    expect(await outcome(showPolicies(db.runtime, asked, untouched))).toBe("invalid_session");
  });
});

describe("S02 a change from the form to the result", () => {
  test("is shown by the login site, confirmed there, and made once", async () => {
    await enter();
    const prepared = await prepare("person.invite", kim);
    const { id } = prepared.json;
    expect(prepared).toMatchObject({
      status: 201,
      json: { next: `https://id.example.test/confirm?id=${id}` },
    });
    const early = await portal.post(`/api/v1/changes/${id}/apply`);
    expect([early.status, early.json.error]).toEqual([403, "proof_required"]);
    const { shown, done } = await confirm(id);
    expect(shown.text).toContain("kim@example.test");
    expect(shown.text).toContain(`data-next="${ADMIN}/changes/${id}"`);
    expect(done.status).toBe(200);
    // Coming back shows the change. Only a request of its own makes it.
    expect((await page(`/changes/${id}`)).text).toContain("Make this change");
    expect((await page("/people?q=kim")).text).not.toContain("kim@example.test");
    const made = await portal.post(`/api/v1/changes/${id}/apply`);
    expect(made.status).toBe(200);
    expect(await outcome(redeem(db.runtime, made.json.invitation.code))).toBe("succeeded");
    const again = await portal.post(`/api/v1/changes/${id}/apply`);
    expect([again.status, again.json.invitation]).toEqual([409, undefined]);
    expect((await page(`/changes/${id}`)).status).toBe(404);
    expect((await page(`/people/${made.json.targetId}`)).text).toContain("Invited");
  });

  test("only the browser session that began it can confirm it", async () => {
    await enter();
    const { id } = (await prepare("person.invite", kim)).json;
    for (const key of [w.robin.key, w.boss.key]) {
      signedIn(await people(db).login(key));
      const { shown, done } = await confirm(id);
      expect(shown.response.status).toBe(409);
      expect(shown.text).not.toContain("kim@example.test");
      expect(done.status).toBe(404);
    }
    login.cookies.delete("__Host-sso-session");
    expect((await login.open(`/confirm?id=${id}`)).response.status).toBe(401);
    for (const query of ["", "?id=x", `?id=${id}&id=${id}`])
      expect((await login.open(`/confirm${query}`)).response.status, query).toBe(409);
  });

  test("requests from other sites and without the page's token change nothing", async () => {
    await enter();
    await page("/people");
    const body = { type: "person.invite", request: kim };
    for (const headers of [
      { origin: "https://evil.test" },
      { origin: "https://id.example.test" },
      { origin: null },
      { "x-csrf-token": null },
      { "x-csrf-token": "wrong" },
    ])
      expect((await portal.send("/api/v1/changes", { body, headers })).status).toBe(403);
    const plain = { "content-type": "text/plain" };
    expect((await portal.send("/api/v1/changes", { body, headers: plain })).status).toBe(400);
    expect(await db.count("changes")).toBe(0);
  });

  test("the reference someone is given finds what is on the record about it", async () => {
    await enter();
    const { json } = await prepare("person.suspend", { principalId: w.boss.id, reason });
    const { error, correlationId } = json;
    expect(error).toBe("last_owner");
    const { text } = await portal.open(`/audit?q=${correlationId}`);
    expect(text).toContain("Refused");
    expect(text).toContain(correlationId);
    expect((await portal.open(`/audit?q=${crypto.randomUUID()}`)).text).toContain("Nothing here.");
    // Days are in UTC, and the last one counts whole.
    const today = db.runtime.runtime.now().toISOString().slice(0, 10);
    const day = await portal.open(`/audit?view=refusals&from=${today}&until=${today}`);
    expect(day.text).toContain("Refused");
    expect((await portal.open("/audit?view=refusals&until=2020-01-01")).text).toContain(
      "Nothing here.",
    );
    expect((await page("/audit?from=yesterday")).status).toBe(400);
    for (const at of ["infinity", "294276-12-31", "0044-03-15 BC"])
      await db.runtime.sql`INSERT INTO iam.outbox (event_type, payload, created_at, due_at)
        VALUES ('principal.access_ended', '{}', ${at}::text::timestamptz, now())`;
    const odd = await page("/audit");
    expect([odd.status, odd.text.includes("Unknown")]).toEqual([200, true]);
  });

  test("the last owner and unknown values are refused in words of their own", async () => {
    await enter();
    const self = await prepare("person.suspend", { principalId: w.boss.id, reason });
    expect([self.status, self.json.error]).toEqual([409, "last_owner"]);
    const actor = { ...kim, actorId: w.robin.id };
    expect((await prepare("person.invite", actor)).json.error).toBe("invalid_request");
    expect((await prepare("owner.add", {})).json.error).toBe("invalid_request");
    // Reloading would never help with these.
    const taken = await prepare("person.invite", { ...kim, email: "robin@example.test" });
    expect([taken.status, taken.json.error]).toEqual([409, "already_exists"]);
  });

  test("a change is shown only in the portal session it was prepared in", async () => {
    await enter();
    const { id } = (await prepare("person.invite", kim)).json;
    expect((await page(`/changes/${id}`)).status).toBe(200);
    const { reference } = await w.open(w.boss.key, "admin");
    carry(reference);
    expect((await page("/people")).status).toBe(200);
    expect((await page(`/changes/${id}`)).status).toBe(404);
  });

  test("waiting changes and requests are limited", async () => {
    await enter();
    for (let i = 0; i < 20; i++) expect((await prepare("person.invite", kim)).status).toBe(201);
    let last = await prepare("person.invite", kim);
    expect([last.status, last.json.error]).toEqual([429, "too_many_requests"]);
    for (let i = 0; i < 100; i++) last = await prepare("owner.add", {});
    expect([last.status, last.json.error]).toEqual([429, "too_many_attempts"]);
  });

  test("an attempt from a portal session that is over leaves an audit record", async () => {
    const second = await anotherOwner(db, w.boss.id);
    await enter(second.key, second.id);
    await takeOutOfService(db.runtime, w.boss.id, second.id, "suspended");
    await prepare("person.invite", kim);
    const id = crypto.randomUUID();
    await portal.post(`/api/v1/changes/${id}/apply`);
    // No change was attempted here.
    for (const path of ["/people", `/api/v1/changes/${id}`]) await portal.post(path);
    carry("x".repeat(43));
    portal.csrf = tokenFor("x".repeat(43));
    expect((await prepare("person.invite", kim)).status).toBe(401);
    const rows =
      await db.root`SELECT event_type, reason_code, actor_id, details->>'change' FROM iam.audit_events
      WHERE outcome = 'denied' AND event_type LIKE 'change.%' ORDER BY sequence`;
    expect(rows.map((row: object) => Object.values(row))).toEqual([
      ["change.prepared", "invalid_session", second.id, null],
      ["change.applied", "invalid_session", second.id, id],
    ]);
  });

  test("a login session that ended for new sign-ins sends the owner to sign in first", async () => {
    await enter();
    await db.root`UPDATE iam.sessions SET idle_expires_at = ${db.clock.now()}`;
    expect((await page("/people")).status).toBe(200);
    const refused = await prepare("person.invite", kim);
    expect([refused.status, refused.json.error]).toEqual([403, "proof_required"]);
  });

  test("an application's operation is shown from the stored copy too", async () => {
    const grants: [string, string][] = [
      ["application.open", w.demo.admission],
      ["project.deploy", w.staging],
    ];
    await w.group("operators", grants, [[w.robin.id]]);
    const { session, reference } = await w.open(w.robin.key);
    const target = { action: "deploy", resourceId: w.staging, change: { version: "<b>7</b>" } };
    const asked = await check(db.runtime, w.policy, "demo", reference, target);
    if (asked.outcome !== "step_up") throw new Error(asked.outcome);
    signedIn(session);
    const { text } = await login.open(`/confirm?id=${asked.operation}`);
    for (const part of ["Confirm for Demo?", "deploy", "staging", "&lt;b&gt;7&lt;/b&gt;"])
      expect(text).toContain(part);
    // The same person in another sign-in sees nothing of it.
    signedIn(await people(db).login(w.robin.key));
    const elsewhere = await login.open(`/confirm?id=${asked.operation}`);
    expect([elsewhere.response.status, elsewhere.text.includes("staging")]).toEqual([409, false]);
    signedIn(session);
    await login.open("/login");
    const target2 = { purpose: "operation", operationId: asked.operation };
    expect((await login.authenticate(target2, w.robin.key)).status).toBe(200);
  });
});

describe("the portal's pages", () => {
  test("W5-8 show the icon of an application wherever they name it", async () => {
    const { icons } = await loadAppIcons([{ clientId: "demo", icon: "grafana" }]);
    const signIn = { begin: async () => ({ url: "", transaction }), finish: async () => answer() };
    const policies = () => shown;
    const drawing = new Browser(
      createPortal({ config, context: db.runtime, brand, signIn, policies, icons, script: "" }),
      ADMIN,
    );
    expect((await drawing.open("/icons/demo")).response.headers.get("location")).toBe(
      "/auth/login",
    );
    await enter();
    drawing.cookies = portal.cookies;
    const { groupId } = await w.admitted("team", [[w.robin.id]]);
    for (const path of [
      "/applications",
      "/applications/demo",
      "/applications/demo/access",
      `/groups/${groupId}`,
      `/people/${w.robin.id}`,
    ])
      expect((await drawing.open(path)).text, path).toContain(
        '<img class="tile" src="/icons/demo" alt="" />',
      );
    const shownIcon = await drawing.send("/icons/demo");
    expect([shownIcon.status, shownIcon.headers.get("content-type")]).toEqual([
      200,
      "image/svg+xml",
    ]);
    for (const path of ["/icons/other", "/icons/none"])
      expect((await drawing.open(path)).response.status, path).toBe(404);
    expect((await page("/applications/demo")).text).not.toContain("/icons/");
  });

  test("all open, escape what people typed and carry the security headers", async () => {
    await enter();
    const { groupId } = await w.admitted("<i>team</i>", [[w.robin.id]]);
    await db.root`UPDATE iam.principals SET display_name = '<script>x</script>' WHERE id = ${w.robin.id}`;
    const paths = [
      "/overview",
      "/people",
      `/people/${w.robin.id}`,
      "/people?state=removed",
      "/invite",
      "/groups",
      `/groups/${groupId}`,
      "/applications",
      "/audit",
      "/audit?view=all",
      "/applications/demo",
      "/applications/demo/access",
      "/applications/demo/configuration",
      "/applications/demo/requirements",
      "/applications/demo/activity",
      "/applications/demo/activity?view=all",
      "/applications/admin/configuration",
      "/connect",
      "/groups?q=%3Ci%3E",
      "/audit?view=all&q=%3Cscript%3E",
      `/audit?view=all&person=${w.robin.id}`,
      "/people?q=%3Cscript%3E",
      "/audit?from=2030-01-01&until=2030-01-02",
      "/api/v1/choices/groups?q=x",
    ];
    for (const path of paths) {
      const { response, text } = await portal.open(path);
      expect(response.status, path).toBe(200);
      expect(text, path).not.toMatch(/<script>x|<i>team/);
      expect(response.headers.get("content-security-policy")).toContain("default-src 'none'");
      expect(response.headers.get("cache-control")).toBe("no-store");
    }
    for (const path of [
      "/people/x",
      `/people/${crypto.randomUUID()}`,
      "/groups/x",
      "/applications/x",
      "/applications/demo/x",
      "/applications/x/activity",
      "/api/v1/choices/owners",
    ])
      expect((await page(path)).status, path).toBe(404);
  });

  const wiki =
    "name=%3Ci%3EWiki%3C%2Fi%3E&id=wiki&callback=https%3A%2F%2Fwiki.example.test%2Fcb&launch=&idle=60";
  const from = (site: string) => ({ headers: { "sec-fetch-site": site } });
  test("W4-4 the wizard writes a file, keeps nothing and takes no answers from elsewhere", async () => {
    await enter();
    const count = async () =>
      (
        await db.root`SELECT (SELECT count(*) FROM iam.applications) AS a,
        (SELECT count(*) FROM iam.changes) AS c, (SELECT count(*) FROM iam.audit_events) AS e`
      )[0];
    const before = await count();
    const shown = await portal.send(`/connect/file?${wiki}`, from("same-origin"));
    const text = await shown.text();
    expect([shown.status, text.includes("<i>Wiki")]).toEqual([200, false]);
    const file = await portal.send(`/connect/download?${wiki}`, from("same-origin"));
    expect(file.headers.get("content-disposition")).toContain('filename="wiki.yaml"');
    expect(await file.text()).toContain('callbacks: ["https://wiki.example.test/cb"]');
    for (const step of ["file", "download"])
      for (const site of ["cross-site", "same-site", "none", ""]) {
        const { status, headers } = await portal.send(`/connect/${step}?${wiki}`, from(site));
        expect([status, headers.get("location")], site).toEqual([302, "/connect"]);
      }
    const filled = await portal.send(`/connect?${wiki}`, from("cross-site"));
    expect(await filled.text()).not.toContain("wiki.example.test");
    // Also one that the settings no longer name.
    await registerApplication(db.operator, { ...PORTAL, clientId: "wiki", name: "Old" });
    const taken = await portal.send(`/connect/download?${wiki}`, from("same-origin"));
    expect([taken.status, (await taken.text()).includes("is in use, or was once")]).toEqual([
      400,
      true,
    ]);
    const after = await count();
    expect([after.c, after.a, after.e]).toEqual([before.c, `${+before.a + 1}`, `${+before.e + 1}`]);
  });
  test("W4-4 nobody but an owner gets the file", async () => {
    for (const path of ["/connect", `/connect/file?${wiki}`, `/connect/download?${wiki}`])
      expect((await portal.send(path, from("same-origin"))).status, path).toBe(302);
  });

  test("W4-3 activity shows what was decided about this application only", async () => {
    await w.admitted("team", [[w.robin.id]]);
    await enter();
    const { reference } = await w.open(w.robin.key);
    const ask = (action: string, resourceId: string) =>
      check(db.runtime, w.policy, "demo", reference, { action, resourceId });
    await ask("open", w.demo.admission);
    await ask("deploy", w.staging);
    const seen = async (path: string) => (await page(path)).text.match(/<details class="more">/g);
    const decisions = await seen("/applications/demo/activity");
    const refusals = await seen("/applications/demo/activity?view=refusals");
    expect(decisions?.length).toBeGreaterThan(refusals?.length ?? 0);
    expect(refusals).toHaveLength(1);
    expect(await seen("/applications/other/activity?view=refusals")).toBeNull();
    expect((await page("/applications/demo")).text).toContain("1 refused in the last 7 days");
    // Access given to a group in it is a change of it.
    expect((await page("/applications/demo/activity?view=changes")).text).toContain(
      "Access given to a group",
    );
  });

  test("W4-2 the configuration says where files and database differ, and not what it can't know", async () => {
    await enter();
    const path = "/applications/demo/configuration";
    const unknown = (await page(path)).text;
    expect(unknown).toContain("isn't known here");
    expect(unknown).toContain("https://demo.example.test/auth/callback");
    const configured = ["admin", "demo", "other"].map((clientId) => ({
      clientId,
      state: "enabled" as const,
    }));
    const entry = (clientId: string, name: string, policy = {}) => ({
      ...{ clientId, name, policy, resources: [], actions: {} },
    });
    const catalog = readEntries(
      configured,
      [
        entry("admin", PORTAL.name),
        entry("demo", "Demo", { idleMinutes: 15 }),
        entry("other", "X"),
      ],
      ["passkey"],
    );
    const signIn = { begin: async () => ({ url: "", transaction }), finish: async () => answer() };
    const policies = () => shown;
    const knowing = new Browser(
      createPortal({ config, context: db.runtime, brand, signIn, policies, catalog, script: "" }),
      ADMIN,
    );
    knowing.cookies = portal.cookies;
    const { text } = await knowing.open(path);
    expect(text).toMatch(/idleMinutes changes from \d+ to 15/);
    expect(text).toContain("Nothing of this is applied before");
    expect(text).not.toContain("To finish the change");
    expect(text).toContain("be done)");
    expect((await knowing.open("/applications/admin/configuration")).text).not.toContain("differ.");
    expect((await knowing.open("/overview")).text).toContain("Its file asks for what can");
    const found = async (removed: string[]) =>
      (await listDifferences(db.runtime, secret(), { entries: [], held: [] }, removed)).map(
        ({ clientId, kind }) => [clientId, kind],
      );
    expect(await found(["demo"])).toEqual([["demo", "unfinished"]]);
    await db.root`UPDATE iam.applications SET enabled = false, removed_at = now() WHERE client_id = 'demo'`;
    expect(await found(["demo"])).toEqual([]);
    expect((await knowing.open("/overview")).text).toContain("was removed for good");
  });

  test("W3-1 the first steps follow from facts, and end by themselves", async () => {
    await db.root`UPDATE iam.principals SET state = 'pending' WHERE id = ${w.robin.id}`;
    await enter();
    const steps = async () => {
      const { text } = await page("/overview");
      const list = /<ol class="steps">.*?<\/ol>/s.exec(text)?.[0];
      return list
        ? [...list.matchAll(/<span class="step" (data-done)?/g)].map(([, d]) => !!d)
        : null;
    };
    const keys = (await db.root`SELECT iam.usable_keys(${w.boss.id})::int AS n`)[0].n > 1;
    expect(await steps()).toEqual([true, keys, true, false, false, false]);
    await db.root`UPDATE iam.principals SET state = 'active' WHERE id = ${w.robin.id}`;
    await w.admitted("team", [[w.robin.id]]);
    expect(await steps()).toEqual([true, keys, true, true, true, false]);
    // Put away in this browser only, and back again.
    expect((await portal.post("/api/v1/steps", { hidden: true })).status).toBe(200);
    expect(portal.cookies.get("__Host-sso-steps")).toBe("hidden");
    expect(await steps()).toBeNull();
    expect((await page("/overview")).text).toContain("Show the first steps");
    await portal.post("/api/v1/steps", { hidden: false });
    expect(await steps()).toHaveLength(6);
    await w.open(w.robin.key);
    expect(await steps()).toBeNull();
    expect((await page("/overview")).text).not.toContain("Show the first steps");
    // An installation that was in use is never new again.
    await db.root`UPDATE iam.grants SET revoked_at = now()`;
    await db.root`UPDATE iam.principals SET state = 'suspended' WHERE id = ${w.robin.id}`;
    expect(await steps()).toBeNull();
  });

  test("W3-2 the overview says what is wrong, and where it can't look", async () => {
    await w.admitted("team", [[w.robin.id]]);
    await w.open(w.robin.key);
    await enter();
    const overview = async () => (await page("/overview")).text;
    shown = { ...report, startedAt: new Date(db.clock.now().getTime() - 2 * MINUTE) };
    const calm = await overview();
    expect(calm).toContain("No answer since the start");
    for (const said of ["Not checked here", "Backups", "ssoctl status", "Not known here"])
      expect(calm).toContain(said);
    expect(calm).toContain("The policy service has not answered");
    shown = { ...report, answeredAt: db.clock.now() };
    const after = await overview();
    expect(after).not.toContain("has not answered");
    shown = { problem: "project.yaml: secret detail", startedAt: db.clock.now() };
    const wrong = await overview();
    expect(wrong).toContain("The policy files are wrong");
    expect(wrong).not.toContain("secret detail");
    expect(wrong).not.toContain("Nothing that this service can see");
  });

  test("W4-5 people and groups come in pages, also past the end", async () => {
    await enter();
    await db.root`INSERT INTO iam.groups (id, label, created_at)
      SELECT gen_random_uuid(), 'Team ' || lpad(n::text, 3, '0'), now() FROM generate_series(1, 120) n`;
    const second = (await page("/groups?q=team&page=2")).text;
    expect(second).toContain("51 to 100 of 120");
    expect([second.includes("Team 050"), second.includes("Team 051")]).toEqual([false, true]);
    expect(second).toContain('href="/groups?q=team&amp;page=3"');
    expect((await page("/groups?page=9")).to).toBe("/groups");
    for (const odd of ["0", "-1", "x", "1e9", "99999999"])
      expect((await page(`/groups?page=${odd}`)).text, odd).toContain("1 to 50 of 120");
  });

  test("using it never extends the login session, and another site's link extends nothing", async () => {
    await enter();
    const idle = async (table: string) =>
      Number((await db.root.unsafe(`SELECT max(idle_expires_at) AS at FROM iam.${table}`))[0].at);
    const before = [await idle("sessions"), await idle("rp_sessions")];
    db.clock.advance(5 * MINUTE);
    const click = (site: string) => ({
      headers: { "sec-fetch-user": "?1", "sec-fetch-site": site },
    });
    await portal.send("/people", click("cross-site"));
    await portal.send("/people");
    expect([await idle("sessions"), await idle("rp_sessions")]).toEqual(before);
    await portal.send("/people", click("same-origin"));
    await page("/people");
    await prepare("person.invite", kim);
    expect(await idle("sessions")).toBe(before[0] as number);
    expect(await idle("rp_sessions")).toBe((before[1] as number) + 5 * MINUTE);
  });
});
