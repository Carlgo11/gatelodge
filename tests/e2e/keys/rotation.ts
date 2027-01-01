// How the pinned issuer, the demo application and the portal treat changed signing keys. Runs beside
// the issuer, with the real checks of both applications and a clock the test controls.
import { afterEach, expect, setSystemTime, test } from "bun:test";
import {
  admin,
  atIssuer,
  create,
  ID_TOKENS,
  ISSUER,
  type Jwk,
  parties,
  published,
  remove,
  SUBJECT,
  stored,
} from "./issuer.ts";

const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
const decode = (part = "") => JSON.parse(Buffer.from(part, "base64url").toString());
const signerOf = (token: string): string => decode(token.split(".")[0]).kid;
const newest = async () => (await stored())[0] as Jwk;
const publicHalf = ({ kty, n, e, alg, use, kid }: Jwk) => ({ kty, n, e, alg, use, kid });

/** What whoever holds a stolen key can make: the same claims for longer, signed with that key. */
async function sign(key: Jwk, token: string) {
  const claims = decode(token.split(".")[1]);
  const content = `${encode({ alg: "RS256", kid: key.kid })}.${encode({ ...claims, exp: claims.exp + 3600 })}`;
  const algorithm = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
  const { kty, n, e, d, p, q, dp, dq, qi } = key;
  const jwk = { kty, n, e, d, p, q, dp, dq, qi } as JsonWebKey;
  const secret = await crypto.subtle.importKey("jwk", jwk, algorithm, false, ["sign"]);
  const signature = await crypto.subtle.sign(algorithm.name, secret, Buffer.from(content));
  return `${content}.${Buffer.from(signature).toString("base64url")}`;
}

/** One application process: its own key cache, and a count of how often it asks for the keys. */
async function start(name: keyof typeof parties) {
  const seen = { idToken: "", accessToken: "", keyRequests: 0 };
  let forger: Jwk | undefined;
  const party = await parties[name](async (url, init) => {
    const response = await atIssuer(url, init);
    if (url.endsWith("/jwks.json")) seen.keyRequests++;
    if (!url.endsWith("/oauth2/token")) return response;
    const answer = (await response.json()) as { id_token: string; access_token: string };
    if (forger) answer.id_token = await sign(forger, answer.id_token);
    seen.idToken = answer.id_token;
    seen.accessToken = answer.access_token;
    return Response.json(answer);
  });
  const signIn = () =>
    party.signIn().then(
      ({ subject }) => (subject === SUBJECT ? "accepted" : "someone else"),
      (error) => error.message as string,
    );
  return {
    seen,
    signIn,
    /** The answer to a sign-in whose ID token is signed with this key instead. */
    async withTokenFrom(key: Jwk) {
      forger = key;
      const outcome = await signIn();
      forger = undefined;
      return outcome;
    },
  };
}
const later = (from: number, seconds: number) => setSystemTime(new Date(from + seconds * 1000));
afterEach(() => {
  setSystemTime();
});

test("O07 an ID token has every claim that the edge says it has", async () => {
  const demo = await start("demo");
  await demo.signIn();
  const described = /"claims_supported": (\[.+?\])/.exec(
    await Bun.file("/run/discovery.conf").text(),
  );
  expect(Object.keys(decode(demo.seen.idToken.split(".")[1]))).toEqual(
    expect.arrayContaining(JSON.parse(described?.[1] ?? "")),
  );
});

test("R02 the newest private key signs at once, and the old one stays published", async () => {
  const demo = await start("demo");
  await demo.signIn();
  const old = signerOf(demo.seen.idToken);
  // Opaque access tokens are not signed, but the issuer makes and publishes a key for them as well.
  const before = (await published()).map((key) => key.kid);
  expect(before).toHaveLength(2);
  const { keys } = await create("plain");
  // Whoever may add a key also receives its private half.
  expect(keys[0]?.d).toBeString();
  await demo.signIn();
  expect(signerOf(demo.seen.idToken)).toBe("plain");
  expect((await published()).map((key) => key.kid).sort()).toEqual([...before, "plain"].sort());
  expect(before).toContain(old);
  expect((await published()).some((key) => key.d)).toBe(false);
});

test.each(["demo", "admin"] as const)(
  "R02 a key that signs at once is refused by %s until its cache is a minute old",
  async (name) => {
    const app = await start(name);
    const begun = Date.now();
    later(begun, 0);
    expect(await app.signIn()).toBe("accepted");
    await create(crypto.randomUUID());
    expect(await app.signIn()).toBe("verification_failed");
    later(begun, 58);
    expect(await app.signIn()).toBe("verification_failed");
    expect(app.seen.keyRequests).toBe(1);
    later(begun, 62);
    expect(await app.signIn()).toBe("accepted");
    expect(app.seen.keyRequests).toBe(2);
  },
);

test.each(["demo", "admin"] as const)(
  "R02 a key published a minute before it signs is accepted by %s at once",
  async (name) => {
    const app = await start(name);
    const begun = Date.now();
    later(begun, 0);
    await app.signIn();
    const old = signerOf(app.seen.idToken);
    const next = (await create("next", "scratch")).keys[0] as Jwk;
    expect((await admin("DELETE", "/keys/scratch")).status).toBe(204);
    const kid = crypto.randomUUID();
    const path = `/keys/${ID_TOKENS}/${kid}`;
    expect((await admin("PUT", path, { ...publicHalf(next), kid })).status).toBe(200);
    // Published, but the old one still signs.
    expect((await published()).map((key) => key.kid)).toContain(kid);
    expect(await app.signIn()).toBe("accepted");
    expect(signerOf(app.seen.idToken)).toBe(old);
    // This cache is from before, and old enough by now to be replaced when an unknown key turns up.
    later(begun, 62);
    expect((await admin("PUT", path, { ...next, kid })).status).toBe(200);
    expect(await app.signIn()).toBe("accepted");
    expect(signerOf(app.seen.idToken)).toBe(kid);
  },
);

test.each(["demo", "admin"] as const)(
  "R02 a token signed with a deleted key passes at %s until its cache is five minutes old",
  async (name) => {
    const app = await start(name);
    const begun = Date.now();
    later(begun, 0);
    await app.signIn();
    const stolen = await newest();
    await create(crypto.randomUUID());
    expect(await remove(stolen.kid)).toBe(204);
    expect((await published()).map((key) => key.kid)).not.toContain(stolen.kid);
    expect(await app.withTokenFrom(stolen)).toBe("accepted");
    later(begun, 298);
    expect(await app.withTokenFrom(stolen)).toBe("accepted");
    later(begun, 302);
    expect(await app.withTokenFrom(stolen)).toBe("verification_failed");
    // A restarted process has no cache, so it refuses from the start.
    setSystemTime();
    const restarted = await start(name);
    expect(await restarted.withTokenFrom(stolen)).toBe("verification_failed");
    expect(await restarted.signIn()).toBe("accepted");
  },
);

test("R02 one ordinary sign-in with the new key makes an application drop the deleted one", async () => {
  const demo = await start("demo");
  const begun = Date.now();
  later(begun, 0);
  await demo.signIn();
  const stolen = await newest();
  await create(crypto.randomUUID());
  await remove(stolen.kid);
  later(begun, 62);
  expect(await demo.withTokenFrom(stolen)).toBe("accepted");
  expect(await demo.signIn()).toBe("accepted");
  expect(await demo.withTokenFrom(stolen)).toBe("verification_failed");
});

test("R02 deleting the key leaves access tokens alone, and ending consents revokes them", async () => {
  const demo = await start("demo");
  await demo.signIn();
  const authorization = `Bearer ${demo.seen.accessToken}`;
  const userinfo = async () =>
    (await atIssuer(`${ISSUER}/userinfo`, { headers: { authorization } })).status;
  const old = await newest();
  await create(crypto.randomUUID());
  await remove(old.kid);
  expect(await userinfo()).toBe(200);
  const sessions = `/oauth2/auth/sessions/consent?subject=${SUBJECT}&all=true`;
  expect((await admin("DELETE", sessions)).status).toBe(204);
  expect(await userinfo()).toBe(401);
});

// Neither the edge nor the login service offers this route. This is about the issuer alone.
test("R02 a sign-out hint works only with the key that signs now", async () => {
  const demo = await start("demo");
  await demo.signIn();
  const hint = demo.seen.idToken;
  const signOut = async (token: string) => {
    const response = await atIssuer(`${ISSUER}/oauth2/sessions/logout?id_token_hint=${token}`);
    const target = new URL(response.headers.get("location") ?? "");
    return target.searchParams.get("error") ?? target.pathname;
  };
  const done = "/oauth2/fallbacks/logout/callback";
  expect(await signOut(hint)).toBe(done);
  const old = await newest();
  await create(crypto.randomUUID());
  // Refused although the old key is still published.
  expect((await published()).map((key) => key.kid)).toContain(old.kid);
  expect(await signOut(hint)).toBe("invalid_request");
  await demo.signIn();
  expect(await signOut(demo.seen.idToken)).toBe(done);
  await remove(old.kid);
  expect(await signOut(hint)).toBe("invalid_request");
});

test.each(["demo", "admin"] as const)(
  "R02 after a stolen key the runbook leaves nothing of it that works at %s",
  async (name) => {
    const before = await start(name);
    await before.signIn();
    const stolen = await newest();
    const authorization = `Bearer ${before.seen.accessToken}`;
    const userinfo = async () =>
      (await atIssuer(`${ISSUER}/userinfo`, { headers: { authorization } })).status;
    expect(await before.withTokenFrom(stolen)).toBe("accepted");
    expect(await userinfo()).toBe(200);

    // The whole set goes at once, so not even a key that was only published stays behind.
    expect((await admin("DELETE", `/keys/${ID_TOKENS}`)).status).toBe(204);
    await create(crypto.randomUUID());
    const sessions = `/oauth2/auth/sessions/consent?subject=${SUBJECT}&all=true`;
    expect((await admin("DELETE", sessions)).status).toBe(204);
    const restarted = await start(name);

    expect((await published()).map((key) => key.kid)).not.toContain(stolen.kid);
    expect(await restarted.withTokenFrom(stolen)).toBe("verification_failed");
    expect(await userinfo()).toBe(401);
    expect(await restarted.signIn()).toBe("accepted");
    expect(await restarted.withTokenFrom(stolen)).toBe("verification_failed");
  },
);

test("R02 the issuer makes a new key when the whole set is deleted", async () => {
  const before = (await stored()).map((key) => key.kid);
  expect((await admin("DELETE", `/keys/${ID_TOKENS}`)).status).toBe(204);
  const demo = await start("demo");
  expect(await demo.signIn()).toBe("accepted");
  const after = (await stored()).map((key) => key.kid);
  expect(after).toHaveLength(1);
  expect(before).not.toContain(after[0] as string);
});

test("R02 no workload's certificate reaches the keys through the proxy", async () => {
  const file = (name: string) => Bun.file(`/tls/${name}`).text();
  const ca = await file("ca.pem");
  for (const who of ["iam", "revocation-worker", "hydra-provisioner", "edge", "demo"]) {
    const tls = { ca, cert: await file(`${who}.pem`), key: await file(`${who}.key`) };
    for (const path of ["", `/${ID_TOKENS}`, `/${ID_TOKENS}/plain`])
      for (const method of ["GET", "POST", "PUT", "DELETE"]) {
        const url = `https://hydra-admin.internal:8445/admin/keys${path}`;
        expect((await fetch(url, { method, tls })).status, `${who} ${method} ${path}`).toBe(403);
      }
  }
});
