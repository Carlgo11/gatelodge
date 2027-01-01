import { expect, test } from "bun:test";
import { portalPage, type Signed } from "../src/portal/layout.ts";
import { type Installation, systemPage } from "../src/portal/system.ts";
import { appsPage } from "../src/web/home.ts";
import { mainOf, report, shell, textOf } from "./portal-shell.ts";

const part = (markup: string, pattern: RegExp) => pattern.exec(markup)?.[0] ?? "";
const menuOf = (markup: string) => part(markup, /<details class="menu".*?<\/details>/s);
const sectionsOf = (markup: string) => part(markup, /<nav.*?<\/nav>/s);
const linksIn = (markup: string) =>
  [...markup.matchAll(/<a [^>]*href="([^"]+)"[^>]*>(.*?)<\/a>/gs)].map(([, to, text = ""]) => [
    textOf(text),
    to,
  ]);
const LOGIN = shell.login;
const ADMIN = "https://admin.example.test";
const mine = async (change: Partial<Signed>) =>
  String(await appsPage({ ...shell, ...change }, [], () => null));
const people = async (change: Partial<Signed> = {}) =>
  String(
    await portalPage({ ...shell, ...change }, { title: "People", section: "people" }, "" as never),
  );

test("W1-1 the menu on personal pages offers only what the server lets this person open", async () => {
  for (const [change, expected] of [
    [
      {},
      [
        ["My profile", "/profile"],
        ["My apps", "/"],
        ["Administration", ADMIN],
      ],
    ],
    [
      { portal: null },
      [
        ["My profile", "/profile"],
        ["My apps", "/"],
      ],
    ],
    // Signed in with a password.
    [{ portal: null, profile: false }, [["My apps", "/"]]],
  ] as [Partial<Signed>, string[][]][]) {
    const markup = await mine(change);
    expect(linksIn(menuOf(markup))).toEqual(expected);
    expect(menuOf(markup)).toMatch(/<button[^>]*data-action="logout"[^>]*>.*Sign out/s);
    expect(textOf(menuOf(markup))).toContain("Ada Example ada@example.test");
    expect(markup).not.toContain("<nav");
  }
});

test("W1-1 administration names itself, lists its sections and marks the one that is open", async () => {
  const markup = await people();
  expect(linksIn(sectionsOf(markup))).toEqual([
    ["Overview", "/overview"],
    ["People", "/people"],
    ["Groups", "/groups"],
    ["Applications", "/applications"],
    ["Audit log", "/audit"],
    ["System information", "/system"],
  ]);
  expect(sectionsOf(markup).match(/aria-current/g)).toHaveLength(1);
  expect(sectionsOf(markup)).toContain('href="/people" aria-current="page"');
  expect(part(markup, /<header.*?<\/header>/s)).toContain("Administration");
  // On a narrow screen one line names the section that is open.
  expect(textOf(part(markup, /<summary class="here".*?<\/summary>/s))).toBe("People");
});

test("W1-2 closing administration and signing out are two entries, and the second only asks", async () => {
  const menu = menuOf(await people());
  expect(linksIn(menu)).toEqual([
    ["My profile", `${LOGIN}/profile`],
    ["My apps", `${LOGIN}/`],
    ["Sign out", `${LOGIN}/sign-out`],
  ]);
  expect(menu.match(/<button/g)).toHaveLength(1);
  expect(textOf(part(menu, /<button.*?<\/button>/s))).toBe(
    "Close administration Doesn't sign you out",
  );
});

test("W1-1 a question that has to be answered first leads nowhere else", async () => {
  const markup = String(
    await portalPage(shell, { title: "Sure?", on: "login", asking: true }, "" as never),
  );
  expect(markup).not.toMatch(/<nav|class="menu"|data-action="logout"/);
  expect(linksIn(part(markup, /<header.*?<\/header>/s))).toHaveLength(1);
});

test("W1-1 names are never markup", async () => {
  const person = { id: "", name: "<b>Ada</b>", email: '"><i>@example.test' };
  expect(menuOf(await mine({ person }))).not.toMatch(/<b>|<i>/);
});

const installation: Installation = {
  login: LOGIN,
  issuer: "https://issuer.example.test",
  passwords: false,
  sessions: { absoluteMinutes: 480, idleMinutes: 45 },
  ownerPasskeys: 2,
};
test("W1-3 system information says what the service was started with, and what it can't know", async () => {
  const text = textOf(
    mainOf(await systemPage({ ...shell, policies: report() }, installation, report())),
  );
  for (const said of [
    `People sign in at ${LOGIN}`,
    "Issuer, for applications https://issuer.example.test",
    "Passwords with a code Off",
    "A sign-in lasts at most 8 hours",
    "And without use 45 minutes",
    "Passkeys an owner needs 2",
    "Expected version office_1_54442b8a2cc4…",
    "Last answered 2026-01-02 05:06 UTC",
    "Not checked here",
  ])
    expect(text).toContain(said);
});
test("W1-3 broken policies are named without what is wrong with them", async () => {
  const broken = { problem: "/etc/secret/path", startedAt: new Date() };
  const markup = mainOf(await systemPage({ ...shell, policies: broken }, installation, broken));
  expect(textOf(markup)).toContain("Files Wrong");
  expect(markup).not.toContain("/etc/secret/path");
  const on = { ...installation, passwords: true };
  expect(textOf(mainOf(await systemPage(shell, on, report({ answeredAt: null }))))).toMatch(
    /Passwords with a code On .*Last answered Not since the start/,
  );
});
