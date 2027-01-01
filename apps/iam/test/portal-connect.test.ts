import { expect, test } from "bun:test";
import { config } from "../../../tests/db/browser.ts";
import { checkSettings } from "../src/check-settings.ts";
import {
  type Answers,
  answersOf,
  connectPage,
  fileFor,
  problemsWith,
} from "../src/portal/connect.ts";
import { mainOf, shell } from "./portal-shell.ts";

const wiki: Answers = {
  name: "Wiki",
  clientId: "wiki",
  callback: "https://wiki.example.org/auth/callback",
  launch: "https://wiki.example.org/",
  idleMinutes: 60,
  nonce: true,
};
const wrong = (change: Partial<Answers>, taken = false) =>
  Object.keys(problemsWith(config, { ...wiki, ...change }, taken));

test("W4-4 what the wizard takes, the check before a deployment takes too", () => {
  for (const change of [
    {},
    { launch: "", nonce: false },
    { name: `"quoted": {x} # \\ 'y' Ünï, [a]` },
    { clientId: "null" },
    { clientId: "0x10" },
    { clientId: "1" },
  ]) {
    const answers = { ...wiki, ...change };
    expect(wrong(change)).toEqual([]);
    const { applications } = Bun.YAML.parse(fileFor(answers)) as {
      applications: Record<string, Record<string, unknown>>;
    };
    expect(Object.keys(applications)).toEqual([answers.clientId]);
    const { serviceIdentity, callbacks, launch, ...entry } = applications[answers.clientId] ?? {};
    expect([serviceIdentity, entry.name]).toEqual([answers.clientId, answers.name]);
    const { clientId } = answers;
    const client = { clientId, serviceIdentity, callbacks, ...(launch ? { launch } : {}) };
    const admin = { clientId: "admin", name: "Administration", resources: [], actions: {} };
    const iam = { ...config, clients: [client] };
    const all = [admin, { clientId, resources: [], actions: {}, ...entry }];
    expect(checkSettings({ iam, applications: all }, null, { emergency: false })).toEqual([]);
  }
});

test("W4-4 what a deployment would refuse is refused beside its field", () => {
  for (const name of ["", "a\nb: c", "a\u202eb", "x".repeat(201)])
    expect(wrong({ name })).toEqual(["name"]);
  for (const clientId of [
    "",
    "Wiki",
    "-x",
    "x-",
    "a b",
    "a;b",
    "demo",
    "admin",
    "iam",
    "x".repeat(64),
  ])
    expect(wrong({ clientId }), clientId).toEqual(["clientId"]);
  expect(wrong({}, true)).toEqual(["clientId"]);
  for (const callback of [
    ...["", "http://wiki.example.org/cb", "https://wiki.example.org/cb?a=b", "javascript:alert(1)"],
    ...["https://demo.example.test/auth/callback", "https://id.example.test/cb"],
    ...["https://x.id.example.test/cb", "https://admin.example.test/cb", "https://10.0.0.1/cb"],
  ])
    expect(wrong({ callback, launch: "" }), callback).toEqual(["callback"]);
  expect(wrong({ launch: "https://elsewhere.example.org/" })).toEqual(["launch"]);
});

test("W4-4 the form shows again what was typed, as text", async () => {
  const typed = answersOf((name) => (name === "idle" ? "7" : `"><script>${name}`));
  expect(typed.idleMinutes).toBe(30);
  const markup = mainOf(await connectPage(shell, typed, problemsWith(config, typed, false)));
  expect(markup).not.toContain("<script>");
  expect(markup.match(/aria-invalid/g)).toHaveLength(3);
  for (const [, ids = ""] of markup.matchAll(/aria-describedby="([^"]+)"/g))
    for (const id of ids.split(" ")) expect(markup).toContain(`id="${id}"`);
});
