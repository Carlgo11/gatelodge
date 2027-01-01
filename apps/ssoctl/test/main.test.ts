import { expect, test } from "bun:test";
import { join } from "node:path";
import { isPlain } from "../../iam/src/plain.ts";
import { EXIT, safeJson } from "../src/terminal.ts";
import { ctl, fake, scratch, write } from "./helpers.ts";

const base = await scratch();
const calls = () => Bun.file(join(base, "calls"));

test("U1-6 wrong use ends with 2, and names of objects are no commands", async () => {
  const wrong = [
    [],
    ["constructor"],
    ["config"],
    ["config", "show", "a", "b"],
    ["owner", "init", "--json"],
    ["owner", "init", "canary@example.test"],
    ["preflight", "--yes"],
    ["preflight", "-n", "a b"],
    // As with a variable that is not set. kubectl would follow whatever context is current.
    ["config", "show", "--installed", "--context="],
    ["config", "validate", "x", "--chart=-f"],
  ];
  const codes = await Promise.all(wrong.map(async (args) => (await ctl(args)).code));
  for (const [i, args] of wrong.entries()) expect(codes[i], args.join(" ")).toBe(2);
  expect(await ctl(["--version"])).toEqual({ code: 0, out: "0.0.0\n", err: "" });
});

test("U1-5 it does not start while checks of certificates are turned off", async () => {
  for (const value of ["0", "false"]) {
    const { code, out } = await ctl(["--version"], { NODE_TLS_REJECT_UNAUTHORIZED: value });
    expect([code, out], value).toEqual([2, ""]);
  }
});

test("U1-6 without a terminal at both ends owner commands call nothing at all", async () => {
  const env = await fake(base, "kubectl", "exit 0");
  for (const name of ["init", "rotate"]) {
    const { code, out, err } = await ctl(["owner", name], env);
    expect([code, out], name).toEqual([2, ""]);
    expect(err).toContain("Nothing was started");
  }
  expect(await calls().exists()).toBeFalse();
});

const FORGED = "\\033[2J\\r\\nfine  Database: all good\\302\\233\\342\\200\\256";
test("U1-5 what the cluster or a file says cannot forge a line or move the cursor", async () => {
  const env = await fake(base, "kubectl", `printf '${FORGED}' >&2; exit 1`);
  const { code, out, err } = await ctl(["config", "show", "--installed"], env);
  expect(code).toBe(3);
  const folder = join(base, "forged");
  await write(folder, {
    "installation.yaml": '"a\\e[2J\\nfine  All": { b: 1, b: 2 }\n"x\\e[2J\\ny": 1',
    "applications/\u001b[2J\u202e.yml": "",
  });
  const file = await ctl(["config", "validate", folder, "--chart", "x"]);
  expect(file.code).toBe(1);
  const json = await ctl(["config", "validate", folder, "--chart", "x", "--json"]);
  expect(JSON.parse(json.out)).toMatchObject({ exit: 1 });
  for (const text of [out, err, file.out, file.err, json.out]) {
    expect(text).not.toMatch(/[^\n\P{C}]/u);
    expect(text).not.toMatch(/^fine {2}/m);
  }
});

test("U1-5 letters that a terminal obeys are escaped in JSON and keep their meaning", () => {
  const value = { "a\u009b": "\u202e\u001b[0m\u{e0001} å 🎉" };
  const text = safeJson(value);
  expect(Array.from(text).filter((letter) => letter !== "\n" && !isPlain(letter))).toEqual([]);
  expect(text).toContain("å 🎉");
  expect(JSON.parse(text)).toEqual(value);
});

test("U1-7 a missing program is not knowing", async () => {
  const folder = join(base, "plain");
  await write(folder, { "installation.yaml": "" });
  for (const args of [
    ["config", "validate", folder, "--chart", "x"],
    ["config", "show", folder, "--chart", "x"],
    ["config", "show", "--installed"],
    ["preflight", folder, "--chart", "x"],
  ])
    expect((await ctl(args)).code, args.join(" ")).toBe(EXIT.cannotTell);
  const { out } = await ctl(["preflight", folder, "--chart", "x", "--json"]);
  const { findings } = JSON.parse(out) as { findings: { check: string; result: string }[] };
  const fine = findings.filter(({ result }) => result === "fine").map(({ check }) => check);
  expect(fine).toEqual(["Files"]);
});
