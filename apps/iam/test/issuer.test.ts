import { afterAll, expect, test } from "bun:test";
import { hydraIssuer, hydraSessions } from "../src/issuer.ts";

let respond: () => Response | Promise<Response>;
const server = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  // Where a redirect would lead, everything looks right.
  fetch: ({ url }) =>
    url.endsWith("/elsewhere") ? Response.json({ ...consent, redirect_to: next }) : respond(),
});
afterAll(() => server.stop(true));

const issuer = "https://issuer.example.test";
const service = {
  origin: `http://127.0.0.1:${server.port}`,
  tls: { ca: [], cert: "", key: "" },
  timeout: 200,
};
const hydra = hydraIssuer({ ...service, issuer });
const sessions = hydraSessions(service);

const login = {
  client: { client_id: "demo" },
  request_url: `${issuer}/oauth2/auth?x=1`,
  subject: "robin",
  skip: true,
  session_id: "sid",
};
const consent = {
  ...login,
  consent_request_id: "r",
  requested_scope: ["openid"],
  context: { session: "s", event: "e" },
};
const next = `${issuer}/oauth2/auth?login_verifier=v`;
const acceptLogin = () =>
  hydra.acceptLogin("c", {
    subject: "robin",
    context: { session: "s", event: "e" },
    acr: "a",
    amr: [],
    rememberSeconds: 60,
  });
const acceptConsent = () =>
  hydra.acceptConsent("c", {
    scopes: ["openid"],
    reference: "r",
    claims: { name: "Robin" },
    rememberSeconds: 60,
  });

test("a sound answer is understood", async () => {
  respond = () => Response.json(login);
  expect(await hydra.login("c")).toMatchObject({ clientId: "demo", skip: true, sid: "sid" });
  respond = () => Response.json(consent);
  expect(await hydra.consent("c")).toMatchObject({ id: "r", clientId: "demo", scopes: ["openid"] });
  respond = () => Response.json({ redirect_to: next });
  for (const accept of [acceptLogin, acceptConsent]) expect(await accept()).toBe(next);
});

const faults: Record<string, () => Response | Promise<Response>> = {
  "no JSON": () => new Response("<html>"),
  "an empty object": () => Response.json({}),
  "a list": () => Response.json([login]),
  "a client without a name": () => Response.json({ ...login, client: {} }),
  "a server error": () => Response.json({ ...login, redirect_to: next }, { status: 500 }),
  "another success": () => Response.json({ ...login, redirect_to: next }, { status: 202 }),
  "a redirect": () => Response.redirect(`${service.origin}/elsewhere`, 302),
  "a late answer": () =>
    Bun.sleep(400).then(() => Response.json({ ...consent, redirect_to: next })),
};
for (const [name, fault] of Object.entries(faults))
  test(`X01 an issuer with ${name} is unavailable`, async () => {
    respond = fault;
    const answers = [() => hydra.login("c"), () => hydra.consent("c"), acceptLogin, acceptConsent];
    for (const call of answers)
      expect(await call().catch((error) => error.name)).toBe("IssuerUnavailable");
    // The worker tries these again after any error.
    await expect(sessions.endSession("sid")).rejects.toThrow();
    await expect(sessions.endPerson("robin")).rejects.toThrow();
  });

test("X01 a remembered login has to be stated outright", async () => {
  for (const change of [{ skip: "true" }, { skip: undefined }, { session_id: "" }]) {
    respond = () => Response.json({ ...login, ...change });
    expect(await hydra.login("c").catch((error) => error.name)).toBe("IssuerUnavailable");
  }
});

test("X01 the browser is sent nowhere but back to the issuer", async () => {
  for (const to of [
    "https://evil.example.test/oauth2/auth",
    `${issuer}.evil.example.test/oauth2/auth`,
    "http://issuer.example.test/oauth2/auth",
    `${issuer}/oauth2/auth/../../elsewhere`,
    "/oauth2/auth",
    "javascript:alert(1)",
  ]) {
    respond = () => Response.json({ redirect_to: to });
    for (const accept of [acceptLogin, acceptConsent])
      expect(await accept().catch((error) => error.name), to).toBe("IssuerUnavailable");
  }
});
