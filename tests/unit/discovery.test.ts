import { expect, test } from "bun:test";
import { join } from "node:path";

const read = (path: string) => Bun.file(join(import.meta.dir, "../..", path)).text();
const NGINX = "deploy/helm/gatelodge/files/nginx";
const shared = await read(`${NGINX}/discovery.conf`);
const chart = await read(`${NGINX}/edge.conf.tpl`);
const site = await read("deploy/dev/nginx/edge.conf");
const compose = await read("deploy/dev/compose.yml");
const HOST = "issuer.example.test";
/** What nginx sends for a server with this name. */
const text = /return 200 '([^']+)';/.exec(shared)?.[1] ?? "";
const described = JSON.parse(text.replaceAll("$server_name", HOST));

test("O07 the issuer describes only what works here", () => {
  expect(described).toEqual({
    issuer: `https://${HOST}`,
    authorization_endpoint: `https://${HOST}/oauth2/auth`,
    token_endpoint: `https://${HOST}/oauth2/token`,
    jwks_uri: `https://${HOST}/.well-known/jwks.json`,
    scopes_supported: ["openid"],
    response_types_supported: ["code"],
    response_modes_supported: ["query"],
    grant_types_supported: ["authorization_code"],
    subject_types_supported: ["public"],
    id_token_signing_alg_values_supported: ["RS256"],
    token_endpoint_auth_methods_supported: ["client_secret_basic"],
    code_challenge_methods_supported: ["S256"],
    claims_supported: [
      ...["iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "acr", "amr", "sid"],
      "urn:sso:session_ref",
      // Only for an application whose catalog entry says so.
      ...["name", "email", "email_verified"],
    ],
    claims_parameter_supported: false,
    request_parameter_supported: false,
    // Left out, this one would mean true.
    request_uri_parameter_supported: false,
  });
  // No other variable, so nothing a visitor sends can end up in it. nginx takes at most 4 KB here.
  expect(text.replaceAll("$server_name", "")).not.toContain("$");
  expect(text.length).toBeLessThan(3000);
});

test("O07 both edges serve that file, and open exactly the routes it names", () => {
  expect(chart).toContain('.Files.Get "files/nginx/discovery.conf"');
  expect(site).toContain("include /etc/nginx/discovery.conf;");
  expect(compose).toContain("files/nginx/discovery.conf:/etc/nginx/discovery.conf:ro");
  const named = Object.values(described)
    .filter((value) => typeof value === "string")
    .map((value) => new URL(value).pathname)
    .filter((path) => path !== "/")
    .sort();
  for (const [name, edge] of Object.entries({ chart, site })) {
    // The first server refuses unknown names, and the one after it is the issuer.
    const issuer = edge.split(/^server \{$/m)[2] ?? "";
    const open = [...issuer.matchAll(/^\s*location (.+?) \{/gm)].map(([, path]) => path);
    expect(open.sort(), name).toEqual(["/", ...named.map((path) => `= ${path}`)].sort());
    expect(issuer, name).toContain("location / { return 404; }");
  }
});
