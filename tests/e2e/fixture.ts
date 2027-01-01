// Compatibility probe (B03). Synthetic login, consent and relying party on one test-only server.
import { join } from "node:path";
import {
  type AuthenticationResponseJSON,
  generateAuthenticationOptions,
  generateRegistrationOptions,
  type RegistrationResponseJSON,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type WebAuthnCredential,
} from "@simplewebauthn/server";
import * as oidc from "openid-client";

const LOGIN = "https://id.example.test";
const DEMO = "https://demo.example.test";
const HYDRA = "https://hydra-admin.internal:8445/admin/oauth2/auth";

const tlsFile = (name: string) => Bun.file(`/tls/service/${name}`).text();
const ca = await tlsFile("ca.pem");
const identity = async (name: string) => ({
  ca,
  cert: await tlsFile(`${name}.pem`),
  key: await tlsFile(`${name}.key`),
});
const iam = await identity("iam");
const worker = await identity("revocation-worker");

interface HydraRequest {
  skip: boolean;
  subject: string;
  requested_scope: string[];
  session_id?: string;
  request_url: string;
}
/** Never leaves this process. */
const accessTokens = new Map<string, string>();
/** What Hydra told the login application about each authorization request, by its state. */
interface Observed {
  sid: string | undefined;
  skip: boolean;
  login: string;
  consent?: string;
}
const observed = new Map<string, Observed>();
const stateOf = (request: HydraRequest) =>
  new URL(request.request_url).searchParams.get("state") ?? "";
async function hydra<T>(path: string, body?: unknown): Promise<T> {
  const response = await fetch(`${HYDRA}${path}`, {
    tls: iam,
    ...(body ? { method: "PUT", body: JSON.stringify(body) } : {}),
    headers: { "content-type": "application/json" },
  });
  if (!response.ok) throw new Error(`hydra ${path.split("?")[0]} returned ${response.status}`);
  return (await response.json()) as T;
}
const settle = (
  kind: "login" | "consent",
  verdict: "accept" | "reject",
  challenge: string,
  body: unknown,
) =>
  hydra<{ redirect_to: string }>(
    `/requests/${kind}/${verdict}?${kind}_challenge=${encodeURIComponent(challenge)}`,
    body,
  );

const bundle = await Bun.build({
  entrypoints: [join(import.meta.dir, "fixture.client.ts")],
  target: "browser",
});
const script = await bundle.outputs[0]?.text();
if (!script) throw new Error("client bundle failed");

// Hydra drops these on SSO reuse unless the login app sends them again.
const evidence = { acr: "urn:sso:probe:uv", amr: ["user"] };
const denied = new Set<string>();
/** People whose next remembered login is sent back for a new one, as after a mismatch. */
const restart = new Set<string>();
const credentials = new Map<string, { user: string; credential: WebAuthnCredential }>();
const challenges = new Map<string, { challenge: string; user: string }>();
const transactions = new Map<
  string,
  {
    verifier: string;
    state: string;
    nonce: string;
    age?: number;
    wrongVerifier: boolean;
    once: boolean;
  }
>();

const page = (body: string) =>
  new Response(`<!doctype html><title>probe</title>${body}`, {
    headers: { "content-type": "text/html", "cache-control": "no-store" },
  });
const resultPage = (result: object) =>
  page(
    `<pre id="result">${Bun.escapeHTML(JSON.stringify(result)).replaceAll("&quot;", '"')}</pre>`,
  );
/** The issuer's error code, if it refuses. */
const outcomeOf = (attempt: Promise<unknown>) =>
  attempt.then(
    () => "accepted",
    (error) => (error instanceof oidc.ResponseBodyError ? error.error : "unexpected"),
  );
/** Ends sessions as the worker does, and answers with the status. */
const end = async (sessions: string) => {
  const response = await fetch(`${HYDRA}/sessions/${sessions}`, { method: "DELETE", tls: worker });
  return new Response(String(response.status));
};
const cookie = (request: Request, name: string) =>
  new Bun.CookieMap(request.headers.get("cookie") ?? "").get(name) ?? "";
const setCookie = (name: string, value: string) =>
  `__Host-${name}=${value}; Secure; HttpOnly; Path=/; SameSite=Lax`;

let discovered: Promise<oidc.Configuration> | undefined;
const provider = () => {
  discovered ??= Bun.file("/run/secrets/demo-client")
    .text()
    .then((secret) =>
      oidc.discovery(
        new URL("https://issuer.example.test"),
        "demo",
        undefined,
        oidc.ClientSecretBasic(secret.trim()),
      ),
    );
  return discovered;
};

async function login(request: Request, url: URL): Promise<Response> {
  const session = cookie(request, "__Host-probe");
  if (url.pathname === "/login") {
    const challenge = url.searchParams.get("login_challenge") ?? "";
    const pending = await hydra<HydraRequest>(
      `/requests/login?login_challenge=${encodeURIComponent(challenge)}`,
    );
    observed.set(stateOf(pending), {
      sid: pending.session_id,
      skip: pending.skip,
      login: challenge,
    });
    if (pending.skip && restart.delete(pending.subject)) {
      const again = new URL(pending.request_url);
      again.searchParams.set("prompt", "login");
      return Response.redirect(again.href, 303);
    }
    if (pending.skip) {
      const next = await settle("login", "accept", challenge, {
        subject: pending.subject,
        ...evidence,
      });
      return Response.redirect(next.redirect_to, 303);
    }
    return page(`<button id="signin">Sign in</button><p id="status"></p>
      <script type="module" src="/client.js"></script>`);
  }
  if (url.pathname === "/consent") {
    const challenge = url.searchParams.get("consent_challenge") ?? "";
    const pending = await hydra<HydraRequest>(
      `/requests/consent?consent_challenge=${encodeURIComponent(challenge)}`,
    );
    const seen = observed.get(stateOf(pending));
    if (seen) seen.consent = challenge;
    if (denied.has(pending.subject)) {
      const refused = await settle("consent", "reject", challenge, { error: "access_denied" });
      return Response.redirect(refused.redirect_to, 303);
    }
    const next = await settle("consent", "accept", challenge, {
      grant_scope: pending.requested_scope.filter((scope) => scope === "openid"),
      // Silent requests need remembered consent. Hydra still calls this endpoint every time.
      remember: true,
      remember_for: 3600,
      session: { id_token: { "urn:sso:session_ref": crypto.randomUUID() } },
    });
    return Response.redirect(next.redirect_to, 303);
  }
  if (url.pathname === "/enroll")
    return page(`<button id="enroll">Enroll</button><p id="status"></p>
      <script type="module" src="/client.js"></script>`);
  if (url.pathname === "/client.js")
    return new Response(script, { headers: { "content-type": "text/javascript" } });

  if (request.method !== "POST" || request.headers.get("origin") !== LOGIN)
    return new Response("rejected", { status: 403 });

  if (url.pathname === "/register/options" || url.pathname === "/signin/options") {
    const user = crypto.randomUUID();
    const id = crypto.randomUUID();
    const options =
      url.pathname === "/register/options"
        ? await generateRegistrationOptions({
            rpName: "Probe",
            rpID: "id.example.test",
            userName: `synthetic-${user.slice(0, 8)}`,
            userID: new TextEncoder().encode(user),
            attestationType: "none",
            authenticatorSelection: { residentKey: "required", userVerification: "required" },
          })
        : await generateAuthenticationOptions({
            rpID: "id.example.test",
            userVerification: "required",
          });
    challenges.set(id, { challenge: options.challenge, user });
    return Response.json(options, { headers: { "set-cookie": setCookie("probe", id) } });
  }

  const pending = challenges.get(session);
  challenges.delete(session);
  if (!pending) return new Response("no challenge", { status: 400 });
  const expected = {
    expectedChallenge: pending.challenge,
    expectedOrigin: LOGIN,
    expectedRPID: "id.example.test",
    requireUserVerification: true,
  };

  if (url.pathname === "/register/verify") {
    const response = (await request.json()) as RegistrationResponseJSON;
    const wrong = await verifyRegistrationResponse({
      ...expected,
      response,
      expectedOrigin: DEMO,
    }).then(
      (result) => result.verified,
      () => false,
    );
    const result = await verifyRegistrationResponse({ ...expected, response });
    if (!result.verified) return new Response("unverified", { status: 400 });
    const { credential, userVerified } = result.registrationInfo;
    credentials.set(credential.id, { user: pending.user, credential });
    return Response.json({ verified: true, userVerified, acceptedWrongOrigin: wrong });
  }

  if (url.pathname === "/signin/verify") {
    const body = (await request.json()) as {
      response: AuthenticationResponseJSON;
      loginChallenge: string;
    };
    const known = credentials.get(body.response.id);
    if (!known) return new Response("unknown credential", { status: 400 });
    const attempt = (change: object) =>
      verifyAuthenticationResponse({
        ...expected,
        response: body.response,
        credential: known.credential,
        ...change,
      }).then(
        (result) => result.verified,
        () => false,
      );
    const forged = await Promise.all([
      attempt({ expectedOrigin: DEMO }),
      attempt({ expectedRPID: "example.test" }),
      attempt({ expectedChallenge: "AAAA" }),
    ]);
    const handle = Buffer.from(body.response.response.userHandle ?? "", "base64url").toString();
    if (forged.some(Boolean) || handle !== known.user || !(await attempt({})))
      return new Response("unverified", { status: 400 });
    const next = await settle("login", "accept", body.loginChallenge, {
      subject: known.user,
      remember: true,
      remember_for: 3600,
      ...evidence,
    });
    return Response.json({ next: next.redirect_to });
  }
  return new Response("not found", { status: 404 });
}

async function demo(request: Request, url: URL): Promise<Response> {
  const config = await provider();
  const subject = url.searchParams.get("subject") ?? "";
  if (url.pathname === "/start") {
    const id = crypto.randomUUID();
    const verifier = oidc.randomPKCECodeVerifier();
    const [state, nonce] = [oidc.randomState(), oidc.randomNonce()];
    const age = url.searchParams.get("max_age");
    const prompt = url.searchParams.get("prompt");
    const wrongVerifier = url.searchParams.has("wrong_verifier");
    transactions.set(id, {
      verifier,
      state,
      nonce,
      wrongVerifier,
      once: url.searchParams.has("once"),
      ...(age ? { age: Number(age) } : {}),
    });
    const parameters: Record<string, string> = {
      redirect_uri: `${DEMO}/callback`,
      scope: url.searchParams.get("scope") ?? "openid",
      state,
      nonce,
      ...(age ? { max_age: age } : {}),
      ...(prompt ? { prompt } : {}),
    };
    if (!url.searchParams.has("without_pkce")) {
      parameters.code_challenge = await oidc.calculatePKCECodeChallenge(verifier);
      parameters.code_challenge_method = "S256";
    }
    return new Response(null, {
      status: 303,
      headers: {
        location: oidc.buildAuthorizationUrl(config, parameters).href,
        "set-cookie": setCookie("rp", id),
      },
    });
  }
  if (url.pathname === "/callback") {
    const id = cookie(request, "__Host-rp");
    const pending = transactions.get(id);
    transactions.delete(id);
    if (!pending) return new Response("no transaction", { status: 400 });
    const failed = url.searchParams.get("error");
    if (failed) return resultPage({ error: failed });
    const current = new URL(url.pathname + url.search, DEMO);
    const checks = {
      expectedState: pending.state,
      expectedNonce: pending.nonce,
      idTokenExpected: true,
      ...(pending.age === undefined ? {} : { maxAge: pending.age }),
    };
    const exchange = (pkceCodeVerifier: string) =>
      oidc.authorizationCodeGrant(config, current, { ...checks, pkceCodeVerifier });
    if (pending.wrongVerifier)
      return resultPage({ error: await outcomeOf(exchange(oidc.randomPKCECodeVerifier())) });
    const tokens = await exchange(pending.verifier);
    const reused =
      !pending.once &&
      (await exchange(pending.verifier).then(
        () => true,
        () => false,
      ));
    const claims = tokens.claims();
    const seen = observed.get(pending.state);
    // Presents both used challenges again, as a retry after a lost answer would.
    const replay = async (kind: "login" | "consent") => {
      const challenge = seen?.[kind] ?? "";
      const body =
        kind === "login" ? { subject: claims?.sub, ...evidence } : { grant_scope: ["openid"] };
      const path = `/requests/${kind}/accept?${kind}_challenge=${encodeURIComponent(challenge)}`;
      const response = await fetch(`${HYDRA}${path}`, {
        method: "PUT",
        tls: iam,
        body: JSON.stringify(body),
      });
      return response.status;
    };
    const provider = {
      sid: seen?.sid,
      skip: seen?.skip,
      lengths: [seen?.login.length, seen?.consent?.length],
      replayed: [await replay("login"), await replay("consent")],
    };
    accessTokens.set(String(claims?.sub), tokens.access_token);
    // Claim values and timing only. Tokens stay on the server.
    return resultPage({
      claims,
      provider,
      codeReused: reused,
      refreshToken: Boolean(tokens.refresh_token),
    });
  }
  if (url.pathname === "/deny") {
    denied.add(subject);
    return new Response("denied");
  }
  if (url.pathname === "/restart") {
    restart.add(subject);
    return new Response("will restart");
  }
  if (url.pathname === "/refresh")
    return new Response(await outcomeOf(oidc.refreshTokenGrant(config, "ory_rt_synthetic")));
  if (url.pathname === "/sid") {
    // Known before the browser returns to the issuer with its accepted login.
    return new Response(observed.get(url.searchParams.get("state") ?? "")?.sid);
  }
  if (url.pathname === "/token") {
    // Whether the issuer still honors the newest access token of this person.
    // The edge does not offer this route, so ask past it as only the edge could.
    const response = await fetch("https://hydra-admin.internal:8444/userinfo", {
      tls: await identity("edge"),
      headers: { authorization: `Bearer ${accessTokens.get(subject)}` },
    });
    return new Response(String(response.status));
  }
  if (url.pathname === "/revoke-consent")
    return end(`consent?subject=${encodeURIComponent(subject)}&all=true`);
  if (url.pathname === "/revoke") {
    const sid = url.searchParams.get("sid");
    const chosen = sid === null ? { subject } : { sid };
    return end(`login?${new URLSearchParams(chosen)}`);
  }
  return new Response("not found", { status: 404 });
}

Bun.serve({
  port: 3000,
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/health") return new Response("ok");
    try {
      if (url.hostname === "id.example.test") return await login(request, url);
      if (url.hostname === "demo.example.test") return await demo(request, url);
    } catch (error) {
      // Query strings and bodies stay out of the log.
      const known = error instanceof Error ? `${error.name}: ${error.message}` : "unknown";
      console.error(`${url.hostname}${url.pathname} ${known}`);
      return new Response("probe error", { status: 500 });
    }
    return new Response("unknown host", { status: 421 });
  },
});
