import { afterAll, beforeAll, expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  type CheckOptions,
  checkSettings,
  decodeLogo,
  isOwnVersion,
  type Settings,
} from "../src/check-settings.ts";
import { configProblems, openApplications } from "../src/config.ts";

const wiki = {
  clientId: "wiki",
  serviceIdentity: "wiki",
  callbacks: ["https://wiki.example.test/cb"],
};
const git = { clientId: "git", serviceIdentity: "git", callbacks: ["https://git.example.test/cb"] };
const files = { certificateFile: "/tls.crt", keyFile: "/tls.key" };
const iam = (change: object = {}) => ({
  issuer: "https://issuer.example.test",
  loginOrigin: "https://id.example.test",
  adminOrigin: "https://admin.example.test",
  rpId: "id.example.test",
  trustedProxies: ["127.0.0.1"],
  trustRoots: ["/ca.crt"],
  policyVersion: "r1_x",
  issuerAdmin: { origin: "https://hydra.sso.svc:8445", ...files },
  policyService: { origin: "https://pdp.sso.svc:8443", policies: "/policies", ...files },
  database: {
    ...{ host: "db.example.test", port: 5432, name: "iam", user: "iam_runtime" },
    ...{ passwordFile: "/password", tls: { mode: "verify", caFile: "/ca.crt" } },
  },
  portal: { clientSecretFile: "/secret", issuerOrigin: "https://hydra.sso.svc:8444" },
  clients: [wiki],
  ...change,
});
const portal = { clientId: "admin", name: "Administration", resources: [], actions: {} };
const entry = (clientId: string, change: object = {}) => ({
  ...{ clientId, name: clientId, policy: {}, resources: [], actions: {} },
  ...change,
});
const settings = (config: object = {}, change: Partial<Settings> = {}): Settings => ({
  iam: iam(config),
  applications: [portal, entry("wiki")],
  policies: { version: "r1_x", own: false },
  ...change,
});
const client = (change: object) => settings({ clients: [{ ...wiki, ...change }] });
const catalog = (change: object) => settings({}, { applications: [portal, entry("wiki", change)] });
const both = settings(
  { clients: [wiki, git] },
  { applications: [portal, entry("wiki"), entry("git")] },
);
const check = (
  next: Settings,
  installed: Settings | null = null,
  options: Partial<CheckOptions> = {},
) => checkSettings(next, installed, { emergency: false, ...options });
const LIST = settings();
const MAP = settings({}, { map: true });

test("U1-1 complete settings have no problem, new or unchanged", () => {
  for (const installed of [null, LIST, MAP]) expect(check(settings(), installed)).toEqual([]);
  expect(check(both, LIST)).toEqual([]);
});

test("U1-1 a logo that Kubernetes could not decode is no logo", () => {
  expect(decodeLogo("aGk=")).toEqual(new Uint8Array([104, 105]));
  for (const text of ["aGk", "a Gk=", "aGk=\n", "aGk*"]) expect(decodeLogo(text)).toBeEmpty();
});

test("O05 an application may leave out the nonce, but never the portal", () => {
  expect(check(catalog({ nonce: "optional" }))).toEqual([]);
  const applications = [{ ...portal, nonce: "optional" }, entry("wiki")];
  expect(check(settings({}, { applications }))).toEqual([
    { level: "wrong", where: "portal.nonce", message: "the portal always needs a nonce" },
  ]);
});

test("O06 a sign-in may repeat a challenge only where the nonce is optional, so never the portal's", () => {
  expect(check(catalog({ nonce: "optional", challenge: "session" }))).toEqual([]);
  const applications = [{ ...portal, challenge: "session" }, entry("wiki")];
  expect(check(settings({}, { applications }))).toEqual([
    {
      level: "wrong",
      where: "portal.challenge",
      message: "session goes only with nonce: optional",
    },
  ]);
});

test("W5-8 an icon that does not exist is a warning, because no picture is worth an upgrade", () => {
  const found = (icon: string, branding = {}) =>
    check(settings({ clients: [{ ...wiki, icon }], branding })).map(({ level, where }) => [
      level,
      where,
    ]);
  const folder = { iconsFolder: "/run/sso/icons" };
  expect(found("grafana")).toEqual([]);
  expect(found("wiki.svg", folder)).toEqual([]);
  expect(found("nosuchicon")).toEqual([["warning", "applications.wiki.icon"]]);
  expect(found("wiki.svg")).toEqual([["warning", "applications.wiki.icon"]]);
  expect(found("https://example.test/a.svg")).toEqual([["wrong", "applications.wiki.icon"]]);
});

const project = { kind: "project", key: "a", label: "A" };
const id = "5a5a5a5a-0000-4000-8000-000000000001";
/** Everything that stops the login service from starting, and the setting to look at. */
const stops: [string, string, Settings][] = [
  ["launch on another host", "applications.wiki.launch", client({ launch: "https://x.test/" })],
  [
    "idle above absolute",
    "sessions",
    settings({ sessions: { absoluteMinutes: 30, idleMinutes: 60 } }),
  ],
  [
    "a short session",
    "sessions.absoluteMinutes",
    settings({ sessions: { absoluteMinutes: 3, idleMinutes: 1 } }),
  ],
  ["an unknown time zone", "timeZone", settings({ timeZone: "Mars/Base" })],
  ["too many checks", "checksPerMinute", settings({ checksPerMinute: 2_000_000 })],
  [
    "a color by name",
    "branding.colors.accent",
    settings({ branding: { colors: { accent: "red" } } }),
  ],
  ["a long name", "branding.name", settings({ branding: { name: "x".repeat(61) } })],
  [
    "credentials in an address",
    "applications.wiki.callbacks.0",
    client({ callbacks: ["https://u:canary@wiki.test/cb"] }),
  ],
  [
    "a query in an address",
    "applications.wiki.callbacks.0",
    client({ callbacks: ["https://wiki.test/cb?canary=1"] }),
  ],
  [
    "a callback on the login host",
    "applications.wiki.callbacks",
    client({ callbacks: ["https://id.example.test/cb"] }),
  ],
  [
    "a callback below the login host",
    "applications.wiki.callbacks",
    client({ callbacks: ["https://a.id.example.test/cb"] }),
  ],
  [
    "one identity for two",
    "applications.git.serviceIdentity",
    settings(
      { clients: [wiki, { ...git, serviceIdentity: "wiki" }] },
      { applications: both.applications },
    ),
  ],
  [
    "one callback for two",
    "applications.git.callbacks",
    settings(
      { clients: [wiki, { ...git, callbacks: wiki.callbacks }] },
      { applications: both.applications },
    ),
  ],
  ["one host for two sites", "hosts.login", settings({ adminOrigin: "https://id.example.test" })],
  ["a wrong login host", "hosts.login", settings({ rpId: "id", loginOrigin: "https://id" })],
  ["an unknown kind of logo", "branding.logo", settings({ branding: { logoFile: "/logo.gif" } })],
];
/** Everything that registration refuses without asking the database. */
const refusals: [string, string, Settings][] = [
  [
    "idle above absolute",
    "applications.wiki.policy",
    catalog({ policy: { absoluteMinutes: 10, idleMinutes: 20 } }),
  ],
  [
    "a method that is off",
    "applications.wiki.policy.methods",
    catalog({ policy: { methods: ["password"] } }),
  ],
  [
    "an ID that is none",
    "applications.wiki.resources.0.id",
    catalog({ resources: [{ ...project, id: "x" }], actions: { project: ["read"] } }),
  ],
  [
    "a kind with capitals",
    "applications.wiki.resources.0.kind",
    catalog({ resources: [{ ...project, kind: "Project" }] }),
  ],
  [
    "a resource without actions",
    "applications.wiki.resources.0.kind",
    catalog({ resources: [project] }),
  ],
  ["a long name", "applications.wiki.name", catalog({ name: "x".repeat(201) })],
  ["a name with a line break", "applications.wiki.name", catalog({ name: "Wiki\nforged" })],
  [
    "a kind of the service",
    "applications.wiki.actions.iam",
    catalog({ actions: { iam: ["read"] } }),
  ],
  [
    "one resource twice",
    "applications.wiki.resources.1.key",
    catalog({ resources: [project, project], actions: { project: ["read"] } }),
  ],
  [
    "one ID twice",
    "applications.wiki.resources.1.id",
    catalog({
      resources: [
        { ...project, id },
        { ...project, key: "b", id },
      ],
      actions: { project: ["read"] },
    }),
  ],
  [
    "other actions for one kind",
    "applications.git.actions.project",
    settings(
      { clients: [wiki, git] },
      {
        applications: [
          portal,
          entry("wiki", { actions: { project: ["read"] } }),
          entry("git", { actions: { project: ["write"] } }),
        ],
      },
    ),
  ],
  [
    "limits of the portal",
    "portal",
    settings(
      {},
      {
        applications: [
          { ...portal, policy: { absoluteMinutes: 5, idleMinutes: 9 } },
          entry("wiki"),
        ],
      },
    ),
  ],
  [
    "an application without an entry",
    "applications.wiki",
    settings({}, { applications: [portal] }),
  ],
];
test.each(stops)("U1-1 %s stops the service, so it is always refused", (_, where, next) => {
  for (const emergency of [false, true]) {
    const problems = check(next, null, { emergency });
    expect(problems).toContainEqual({ level: "wrong", where, message: expect.any(String) });
    expect(JSON.stringify(problems)).not.toContain("canary");
  }
});
test.each(refusals)("U1-1 %s is refused, but not in an emergency", (_, where, next) => {
  const problem = (level: "wrong" | "warning") => ({ level, where, message: expect.any(String) });
  expect(check(next)).toContainEqual(problem("wrong"));
  const urgent = check(next, null, { emergency: true });
  expect(urgent).toContainEqual(problem("warning"));
  expect(urgent.filter(({ level }) => level === "wrong")).toEqual([]);
});

test("U1-2 a changed host is refused until the new one is confirmed, also in an emergency", () => {
  const login = settings({ loginOrigin: "https://new.example.test", rpId: "new.example.test" });
  const issuer = settings({ issuer: "https://other.example.test" });
  for (const emergency of [false, true])
    for (const [next, where, host, effect] of [
      [login, "hosts.login", "new.example.test", "passkey"],
      [issuer, "hosts.issuer", "other.example.test", "Every application"],
    ] as const) {
      for (const confirmChange of [[], ["id.example.test"]])
        expect(check(next, MAP, { emergency, confirmChange })).toEqual([
          { level: "wrong", where, message: expect.stringContaining(effect) },
        ]);
      expect(check(next, MAP, { emergency, confirmChange: [host] })).toEqual([]);
    }
  expect(check(settings({ adminOrigin: "https://portal.example.test" }), MAP)).toEqual([]);
});

test("U1-2 what is installed but cannot be read is no first installation", () => {
  const broken: Settings = { iam: undefined, applications: undefined };
  expect(check(settings(), broken).map(({ level, where }) => [level, where])).toEqual([
    ["wrong", "hosts.issuer"],
    ["wrong", "hosts.login"],
    ["warning", "applications"],
  ]);
  const confirmChange = ["issuer.example.test", "id.example.test"];
  expect(check(settings(), broken, { confirmChange }).map(({ level }) => level)).toEqual([
    "warning",
  ]);
});

test("U1-2 the change from the list to the map loses no application", () => {
  const problem = (level: "wrong" | "warning") => [
    { level, where: "applications.git", message: expect.stringContaining("missing") },
  ];
  expect(check(settings(), both)).toEqual(problem("wrong"));
  expect(check(settings(), both, { emergency: true })).toEqual(problem("warning"));
  // Afterwards too. Whoever removes one says so.
  const forgotten = check(settings(), { ...both, map: true });
  expect(forgotten).toEqual(problem("wrong"));
  expect(forgotten[0]?.message).toContain("state: removed");
  expect(check(settings(), { ...both, map: true }, { emergency: true })).toEqual(
    problem("warning"),
  );
});

/** An installation with a second application in this state. */
const withGit = (state?: "enabled" | "disabled" | "removed"): Settings => {
  const said = state ? { state } : {};
  const callbacks = state === "removed" ? {} : { callbacks: git.callbacks };
  const second = { clientId: "git", serviceIdentity: "git", ...callbacks, ...said };
  const listed = state === "removed" ? { clientId: "git", ...said } : entry("git", said);
  return {
    ...settings({ clients: [wiki, second] }, { applications: [portal, entry("wiki"), listed] }),
    map: true,
  };
};

/** Only the database knows under which rules it would come back. */
const rulesFirst = {
  level: "warning" as const,
  where: "applications.git.state",
  message: expect.stringMatching(/ssoctl app apply.*register-applications/),
};

test("U2-4 an application is disabled or removed by its state", () => {
  for (const state of ["disabled", "removed"] as const) {
    expect(check(withGit(state), withGit())).toEqual([]);
    expect(check(withGit(state), withGit(state))).toEqual([]);
    expect(check(withGit(state))).toEqual([]);
  }
  expect(check(withGit(), withGit("disabled"))).toEqual([rulesFirst]);
  expect(check(withGit("removed"), withGit("disabled"))).toEqual([]);
  // One that is closed may still list a method that is turned off. One that is open may not.
  const typed = (state: "enabled" | "disabled") => {
    const next = withGit(state);
    const policy = { methods: ["passkey", "password"] };
    return { ...next, applications: [portal, entry("wiki"), entry("git", { state, policy })] };
  };
  expect(check(typed("disabled"), withGit())).toEqual([]);
  expect(check(typed("enabled"), withGit())).toMatchObject([
    { level: "wrong", where: "applications.git.policy.methods" },
  ]);
  // Both files have to agree.
  const torn = { ...withGit("removed"), applications: withGit().applications };
  expect(check(torn)).toMatchObject([{ level: "wrong", where: "applications.git.state" }]);
});

test("U2-5 a removed application comes back only on purpose, and is not forgotten silently", () => {
  for (const state of ["enabled", "disabled"] as const)
    for (const emergency of [false, true]) {
      const back = check(withGit(state), withGit("removed"), { emergency });
      expect(back).toMatchObject([{ level: "wrong", where: "applications.git.state" }]);
      expect(back[0]?.message).toContain("confirmReturn: true");
      const meant = { emergency, confirmReturn: ["git"] };
      expect(check(withGit(state), withGit("removed"), meant)).toEqual(
        state === "enabled" ? [rulesFirst] : [],
      );
    }
  // Without its file nobody would be asked when an old one comes back.
  const forgotten = (emergency: boolean, confirmForget?: string[]) =>
    check(settings(), withGit("removed"), { emergency, ...(confirmForget && { confirmForget }) });
  for (const confirm of [undefined, ["wiki"]]) {
    const found = forgotten(false, confirm);
    const problem = found.find(({ where }) => where === "applications.git");
    expect(problem?.level).toBe("wrong");
    for (const part of ["remove-application", "confirmForget", "backup"])
      expect(problem?.message).toContain(part);
    // One that is still here is no part of this.
    expect(found.some(({ where }) => where === "confirmForget")).toBe(confirm !== undefined);
  }
  expect(forgotten(true)).toMatchObject([{ level: "warning", where: "applications.git" }]);
  for (const emergency of [false, true]) expect(forgotten(emergency, ["git"])).toEqual([]);
  // It speaks only for one that was removed, and not in advance.
  for (const state of ["enabled", "disabled"] as const)
    expect(check(settings(), withGit(state), { confirmForget: ["git"] })).toMatchObject([
      { level: "wrong", where: "applications.git" },
    ]);
  expect(check(withGit("removed"), withGit(), { confirmForget: ["git"] })).toMatchObject([
    { level: "wrong", where: "confirmForget" },
  ]);
  const early = { confirmReturn: ["git"] };
  expect(check(withGit("removed"), withGit("removed"), early)).toMatchObject([
    { level: "wrong", where: "applications.git.confirmReturn" },
  ]);
});

test("U2-4 a closed application whose list of actions is another one stops nobody", () => {
  const pair = (gitState: "enabled" | "disabled", gitFirst: boolean) => {
    const one = entry("wiki", { actions: { project: ["read", "deploy"] } });
    const two = entry("git", {
      ...{ state: gitState, actions: { project: ["read"] } },
      resources: [{ ...project, id }],
    });
    const three = entry("zoo", {
      ...{ actions: { project: ["read", "deploy"] }, resources: [{ ...project, key: "b", id }] },
    });
    const zoo = { ...git, clientId: "zoo", serviceIdentity: "zoo", callbacks: ["https://z.test/"] };
    return settings(
      { clients: [wiki, { ...git, state: gitState }, zoo] },
      { applications: [portal, ...(gitFirst ? [two, one, three] : [one, two, three])] },
    );
  };
  for (const first of [true, false]) {
    expect(check(pair("disabled", first))).toEqual([]);
    const found = check(pair("enabled", first));
    expect(found).toHaveLength(first ? 3 : 2);
    // Whoever reads it learns which two do not fit together.
    expect(found[0]?.message).toContain(first ? "git" : "wiki");
  }
});

test("U2-5 a removed application needs no address, and keeps its names", () => {
  const removed = { ...wiki, state: "removed" };
  const problems = (...clients: object[]) =>
    configProblems(iam({ clients })).map(({ path }) => path.join("."));
  expect(problems({ clientId: "git", serviceIdentity: "git", state: "removed" }, wiki)).toEqual([]);
  // Its address may already belong to its successor, but its certificate may still be valid.
  expect(problems(removed, { ...wiki, clientId: "new", serviceIdentity: "new" })).toEqual([]);
  expect(problems(removed, { ...wiki, clientId: "new" })).toHaveLength(1);
  expect(problems(removed, { ...wiki, serviceIdentity: "new" })).toHaveLength(1);
  expect(problems({ ...wiki, callbacks: [] })).toEqual(["clients.0.callbacks"]);
  expect(problems({ ...wiki, state: "paused" })).toEqual(["clients.0.state"]);
  expect(problems({ ...removed, clientId: "admin" })).toEqual(["clients.0.clientId"]);
});

test("U2-6 only what is enabled in the settings is let in, and always the portal", () => {
  const clients = [
    { ...wiki, state: "enabled" as const },
    { ...git, state: "disabled" as const },
    { ...git, clientId: "old", state: "removed" as const },
  ];
  expect(openApplications({ clients })).toEqual(["admin", "wiki"]);
  expect(openApplications({ clients: [] })).toEqual(["admin"]);
});

test("U1-1 own policies are not dropped by accident", () => {
  const version = `office_1_${"0".repeat(64)}`;
  const own = settings({ policyVersion: version }, { policies: { version, own: true } });
  expect(check(settings(), own)).toEqual([
    { level: "wrong", where: "policies", message: expect.stringContaining(version) },
  ]);
  expect(check(settings(), own, { emergency: true })[0]?.level).toBe("warning");
  expect(check(own, own)).toEqual([]);
  expect(check(own, LIST)).toEqual([]);
  // Dropped on purpose: whoever calls leaves them out.
  const { policies: _, ...dropped } = settings();
  expect(check(dropped, own)).toEqual([]);
  expect(["r1", "r1_x", "r12_x", version, "recovery_1_x", "r1x"].map(isOwnVersion)).toEqual([
    ...[false, false, false, true, true, true],
  ]);
});

test("U1-1 passwords are not turned off while an application still accepts them", () => {
  const accepts = { policy: { methods: ["passkey", "password"] } };
  const installed = settings(
    { passwords: { keyFile: "/key" } },
    { applications: [portal, entry("wiki", accepts)] },
  );
  expect(check(settings(), installed)).toEqual([
    { level: "wrong", where: "passwords.enabled", message: expect.stringContaining("wiki") },
  ]);
  // Only that application would be closed, so it does not stand in the way of a recovery.
  expect(check(settings(), installed, { emergency: true })[0]?.level).toBe("warning");
  expect(check(settings({ passwords: { keyFile: "/key" } }), installed)).toEqual([]);
  // The files say so, but only the database knows whether it was registered.
  const taken = settings({ passwords: { keyFile: "/key" } });
  const reminder = [
    {
      level: "warning" as const,
      where: "passwords.enabled",
      message: expect.stringMatching(/ssoctl app apply.*register-applications/),
    },
  ];
  expect(check(settings(), taken)).toEqual(reminder);
  expect(
    check(settings({}, { applications: [portal], iam: iam({ clients: [] }) }), {
      ...installed,
      map: true,
    }).filter(({ where }) => where === "passwords.enabled"),
  ).toEqual(reminder);
});

const svg = new TextEncoder().encode("<svg xmlns='http://www.w3.org/2000/svg'/>");
test("U1-3 a logo that cannot be used is refused, but not in an emergency", () => {
  const logo = (name: string, body: Uint8Array) =>
    settings({ branding: { logoFile: `/branding/logo.${name}` } }, { logo: body });
  expect(check(logo("svg", svg))).toEqual([]);
  const large = new Uint8Array(96 * 1024 + 1);
  large.set(svg);
  expect(check(logo("svg", large.subarray(0, -1)))).toEqual([]);
  for (const next of [logo("png", svg), logo("svg", large), logo("svg", new Uint8Array())]) {
    const found = (emergency: boolean) =>
      check(next, null, { emergency }).map(({ level, where }) => [level, where]);
    expect(found(false)).toEqual([["wrong", "branding.logo"]]);
    expect(found(true)).toEqual([["warning", "branding.logo"]]);
  }
  // The chart leaves it out in an emergency, so nothing says what it should be.
  const left = settings({}, { logo: new Uint8Array([1]) });
  expect(check(left, null, { emergency: true }).map(({ level }) => level)).toEqual(["warning"]);
  expect(check(settings({}, { logo: svg }), null, { emergency: true })).toEqual([]);
});

test("W5-3 a logo for dark pages is checked too, and shares the room with the other one", () => {
  const files = { logoFile: "/branding/logo.svg", logoDarkFile: "/branding/logo-dark.svg" };
  const sized = (size: number) => {
    const image = new Uint8Array(size);
    image.set(svg);
    return image;
  };
  const found = (logo: Uint8Array, logoDark: Uint8Array) =>
    check(settings({ branding: files }, { logo, logoDark })).map(({ where }) => where);
  const half = 48 * 1024;
  expect(found(sized(half), sized(half))).toEqual([]);
  expect(found(sized(half), sized(half + 1))).toEqual(["branding.logoDark"]);
  expect(found(svg, new Uint8Array([1]))).toEqual(["branding.logoDark"]);
  const alone = check(settings({ branding: { logoDarkFile: "/branding/logo-dark.svg" } }));
  expect(alone.map(({ where }) => where)).toEqual(["branding.logoDark"]);
});

test("U1-1 no text from the settings can forge a line", () => {
  const evil = "x\nWRONG hosts.login: forged\u202e";
  const next = settings(
    { [evil]: 1, clients: [{ ...wiki, clientId: evil, [evil]: 1 }] },
    { applications: [portal, entry(evil, { [evil]: 1, actions: { [evil]: [evil] } })] },
  );
  const installed = settings(
    { loginOrigin: evil },
    { applications: [entry(evil), entry(`${evil}2`)] },
  );
  const problems = check(next, installed);
  expect(problems.length).toBeGreaterThan(4);
  for (const { where, message } of problems) expect(where + message).not.toMatch(/[\n\u202e]/);
});

let folder: string;
beforeAll(async () => {
  folder = await mkdtemp(join(tmpdir(), "sso-settings-"));
});
afterAll(() => rm(folder, { recursive: true }));
/** The program of the job, with the files the chart gives it. */
async function run(name: string, next: Settings, more: object, installed?: Record<string, string>) {
  const at = (path: string) => join(folder, name, path);
  await Bun.write(at("installed/..data"), "");
  await Bun.write(at("new/iam.json"), JSON.stringify(next.iam));
  await Bun.write(at("new/applications.json"), JSON.stringify(next.applications));
  const { logo, ...options } = more as { logo?: string };
  const plain = { emergency: false, confirmChange: [], dropOwn: false };
  await Bun.write(at("new/options.json"), JSON.stringify({ ...plain, ...options }));
  if (logo !== undefined) await Bun.write(at("new/logo"), logo);
  for (const [file, text] of Object.entries(installed ?? {}))
    await Bun.write(at(`installed/${file}`), text);
  const program = join(import.meta.dir, "../src/settings-job.ts");
  const child = Bun.spawnSync([process.execPath, program, at("new"), at("installed")]);
  return { code: child.exitCode, said: child.stdout.toString() + child.stderr.toString() };
}
const written = ({ iam, applications }: Settings) => ({
  "iam.json": JSON.stringify(iam),
  "applications.json": JSON.stringify(applications),
});
test("U1-1 the job says what is wrong, and refuses only that", async () => {
  expect(await run("first", settings(), {})).toEqual({
    code: 0,
    said: "The settings can be used.\n",
  });
  const missing = await run("missing", settings(), {}, written(both));
  expect(missing.code).toBe(1);
  expect(missing.said).toContain("WRONG applications.git: ");
  expect(missing.said).toContain("Nothing has changed.");
  const map = { ...written(both), "applications-format": "map" };
  expect((await run("still-missing", settings(), {}, map)).code).toBe(1);
  const gone = { ...written(withGit("removed")), "applications-format": "map" };
  expect((await run("removed", withGit("removed"), {}, map)).code).toBe(0);
  expect((await run("back", withGit(), {}, gone)).said).toContain("WRONG applications.git.state: ");
  expect((await run("returned", withGit(), { confirmReturn: ["git"] }, gone)).code).toBe(0);
  const branding = { branding: { logoFile: "/logo.svg" } };
  const logo = Buffer.from(svg).toString("base64");
  expect((await run("logo", settings(branding), { logo })).code).toBe(0);
  for (const [name, text] of Object.entries({ cut: logo.slice(1), odd: `${logo}*`, none: "" })) {
    const { code, said } = await run(name, settings(branding), { logo: text });
    expect(code, name).toBe(1);
    expect(said).toContain("WRONG branding.logo: ");
    const urgent = await run(`${name}-urgent`, settings(), { logo: text, emergency: true });
    expect(urgent.code, name).toBe(0);
    expect(urgent.said).toContain("WARNING branding.logo: ");
  }
  const own = written(settings({ policyVersion: "office_1" }));
  expect((await run("forgotten", settings(), {}, own)).said).toContain("WRONG policies: ");
  const dropped = await run(
    "dropped",
    settings(),
    { dropOwn: true },
    {
      ...own,
      "applications-format": "map",
    },
  );
  expect(dropped.code).toBe(0);
  const broken = await run("broken", settings(), {}, { "iam.json": "{" });
  expect(broken.said).toContain("WRONG hosts.login: ");
  // It starts a program many times.
}, 60_000);
