// The evaluation site as someone without a checkout gets it: one file in an empty folder.
import { chmod, copyFile, mkdir, mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildEvaluation, LOCAL_IMAGES } from "../../scripts/build-evaluation.ts";
import { must } from "../e2e/steps.ts";
import { codeFrom, inTerminal } from "../e2e/terminal.ts";
import { ROOT, run, startCleaning, track } from "../integration/stack.ts";

const project = `sso-ev-${crypto.randomUUID().slice(0, 8)}`;
const work = await mkdtemp(join(tmpdir(), "sso-evaluate-"));
const folder = join(work, "site");
const exchange = join(work, "exchange");
const file = join(folder, "compose.yml");
const base = ["docker", "compose", "-p", project, "-f", file];
const docker = [...base, "-f", join(ROOT, "tests/evaluate/no-port.yml")];
const compose = (...args: string[]) => run([...docker, ...args]);
const check = (condition: boolean, message: string) => {
  if (!condition) throw new Error(message);
};
let last = performance.now();
const took = (what: string) => {
  const now = performance.now();
  console.log(`${((now - last) / 1000).toFixed(1).padStart(6)} s  ${what}`);
  last = now;
};

/** Starts the site as the guide says, and returns what the screen showed. */
async function start() {
  // Docker returns by itself, once the last step has said what to do next.
  const child = track(
    Bun.spawn([...docker, "up"], {
      detached: true,
      stdout: "pipe",
      stderr: "pipe",
      timeout: 150_000,
    }),
  );
  const [stdout, stderr, code] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ]);
  return { code, screen: stdout.replace(/^\S+ +\| /gm, ""), problem: stderr.slice(-1500) };
}
async function running() {
  const listed = await must(compose("ps", "--services", "--status", "running"), "listing services");
  return listed.trim().split("\n").sort().join(" ");
}
async function left() {
  const label = ["--filter", `label=com.docker.compose.project=${project}`];
  const lists = await Promise.all([
    run(["docker", "ps", "-aq", ...label]),
    run(["docker", "volume", "ls", "-q", ...label]),
    run(["docker", "network", "ls", "-q", ...label]),
  ]);
  if (lists.some(({ code }) => code !== 0)) throw new Error("Docker did not say what is left");
  return lists.map(({ stdout }) => stdout.trim()).join("");
}

let code = 1;
try {
  await Promise.all([mkdir(folder), mkdir(exchange)]);
  await chmod(exchange, 0o777);
  const builds = [
    ["-t", LOCAL_IMAGES.iam, "."],
    ["-t", LOCAL_IMAGES.demo, "-f", "apps/demo/Dockerfile", "."],
    ["-t", "sso-e2e-browser:local", "tests/e2e"],
  ];
  await Promise.all(builds.map((args) => must(run(["docker", "build", "-q", ...args]), "build")));
  await Bun.write(file, await buildEvaluation(LOCAL_IMAGES));
  check((await readdir(folder)).length === 1, "the folder has to hold only the one file");
  took("images built");

  // The file itself, without what this test changes. The stack under test publishes nothing.
  const resolved = JSON.parse(await must(run([...base, "config", "--format", "json"]), "config"));
  type Resolved = { ports?: object[]; volumes?: { type: string }[] };
  const services = Object.values(resolved.services as Record<string, Resolved>);
  const ports = services.flatMap((service) => service.ports ?? []);
  check(
    JSON.stringify(ports) ===
      '[{"mode":"ingress","host_ip":"127.0.0.1","target":443,"published":"443","protocol":"tcp"}]',
    `U1-9: something else is published: ${JSON.stringify(ports)}`,
  );
  const kinds = new Set(services.flatMap(({ volumes = [] }) => volumes.map(({ type }) => type)));
  check([...kinds].join() === "volume", `U1-9: mounts from this machine: ${[...kinds]}`);

  const first = await start();
  check(first.code === 0, `the site did not start: ${first.screen}${first.problem}`);
  const said = first.screen.indexOf("Never use it for real accounts");
  check(said >= 0 && said < first.screen.indexOf("The site runs"), "U1-10: no warning comes first");
  const everything = await running();
  check(/\bedge\b.*\biam\b/.test(everything), `not everything runs: ${everything}`);
  took("site started for the first time");

  const ca = join(folder, "sso-evaluation.crt");
  await must(compose("cp", "demo:/run/demo/public-ca.pem", ca), "copying the certificate");
  await copyFile(ca, join(work, "ca-before.pem"));
  const piped = await compose("run", "--rm", "-T", "operator", "init");
  check(piped.code === 2 && piped.stdout === "", "U1-9: a pipe must get no code");
  const operator = [...docker, "run", "--rm", "operator", "init"];
  const owner = await inTerminal(operator, ["owner@example.test", "Robin Owner"]);
  const secret = codeFrom(owner.screen);
  check(owner.screen.includes("https://id.sso.localhost/enroll"), "the code has no address");
  await Bun.write(join(exchange, "owner"), secret);
  took("certificate copied and owner made");

  // A key of either authority would let whoever finds it make certificates that browsers accept.
  const volumes = (await must(compose("config", "--volumes"), "listing volumes"))
    .trim()
    .split("\n");
  const inspect = `set -euo pipefail
    cd /v
    for f in $(grep -rl "PRIVATE KEY" .); do openssl pkey -in "$f" -pubout | grep -v -- ----- | tr -d '\\n'; echo " key"; done
    for f in $(find . -name "*ca.pem"); do openssl x509 -in "$f" -noout -pubkey | grep -v -- ----- | tr -d '\\n'; echo " ca"; done
    openssl x509 -in demo-files/public-ca.pem -noout -ext nameConstraints`;
  const mounts = volumes
    .filter((name) => name !== "database")
    .flatMap((name) => ["-v", `${project}_${name}:/v/${name}:ro`]);
  const nginx = resolved.services.edge.image as string;
  const look = ["docker", "run", "--rm", "--network", "none", ...mounts, nginx, "bash", "-c"];
  const found = await must(run([...look, inspect]), "looking for keys");
  const having = (kind: string) =>
    [...found.matchAll(new RegExp(`^(\\S+) ${kind}$`, "gm"))].map((match) => match[1]);
  const authorities = new Set(having("ca"));
  check(authorities.size === 2 && having("key").length >= 9, "the search found too little");
  check(!having("key").some((key) => authorities.has(key)), "U1-9: the key of a CA was kept");
  check(
    /Name Constraints: critical\s+Permitted:\s+DNS:sso\.localhost\s+Excluded:\s+IP:/.test(found),
    `U1-9: the authority is not limited to its names: ${found.slice(-400)}`,
  );
  last = performance.now();

  const edge = (await must(compose("ps", "-q", "edge"), "finding the edge")).trim();
  const repo = (path: string) => ["-v", `${join(ROOT, path)}:/repo/${path}:ro`];
  const tests = await run([
    ...["docker", "run", "--rm", "--init", "--ipc", "host", "--user", "pwuser"],
    ...[
      "--network",
      `container:${edge}`,
      "-e",
      "PLAYWRIGHT_CONFIG=tests/evaluate/playwright.config.ts",
    ],
    ...repo("tests"),
    ...repo("node_modules"),
    ...repo("package.json"),
    ...["-v", `${ca}:/tls/public-ca.pem:ro`, "-v", `${exchange}:/exchange`],
    ...["--entrypoint", "/repo/tests/e2e/browser.sh", "sso-e2e-browser:local"],
  ]);
  console.log(tests.stdout);
  check(tests.code === 0, `the browser test failed: ${tests.stderr.slice(-1500)}`);
  took("everything in the browser");

  // By name, because Compose leaves out the services that stay quiet on the screen.
  const names = Object.keys(resolved.services);
  const logs = await must(compose("logs", "--no-color", ...names), "reading the logs");
  check(logs.includes("Registered at the issuer"), "the logs are missing");
  check(![logs, first.screen].some((text) => text.includes(secret)), "U1-9: a log has the code");

  const ids = () => must(compose("ps", "-q", "edge", "iam", "postgres"), "listing containers");
  const before = await ids();
  const twice = await start();
  check(twice.code === 0 && twice.screen.includes("Its data is still there"), "no second start");
  check((await ids()) === before, "U1-9: a second start replaced the running site");
  took("started again while it runs");

  const uninitialized = async () => {
    const again = await inTerminal(operator, ["second@example.test", "Second"]);
    return !again.screen.includes("already initialized");
  };
  await must(compose("stop"), "stopping");
  check((await running()) === "", "the site did not stop");
  took("stopped");
  const second = await start();
  check(second.code === 0 && (await running()) === everything, "it did not start after a stop");
  took("started again after the stop");
  check(!(await uninitialized()), "U1-9: a restart lost the owner");
  await must(compose("down"), "taking it down without its volumes");
  const third = await start();
  check(third.code === 0, `the site did not come back from its volumes: ${third.problem}`);
  check(!(await uninitialized()), "U1-9: the volumes lost the owner");
  await must(compose("cp", "demo:/run/demo/public-ca.pem", ca), "copying the certificate");
  const same = (await Bun.file(ca).text()) === (await Bun.file(join(work, "ca-before.pem")).text());
  check(same, "U1-9: a restart made another CA");

  // Another release must not go on with the secrets and policies of this one.
  const original = await Bun.file(file).text();
  await Bun.write(file, original.replace(/ISSUED_WITH: \S+/, "ISSUED_WITH: another0version0"));
  const other = await start();
  check(other.code !== 0, "U1-9: another version took over the site");
  check(other.screen.includes("another version of the file"), "it does not say why");
  await Bun.write(file, original);
  last = performance.now();

  startCleaning();
  await must(run([...base, "down", "-v"]), "removing the site");
  check((await left()) === "", "U1-9: the removal left something behind");
  took("removed");
  code = 0;
} catch (error) {
  console.error(error instanceof Error ? error.message : error);
} finally {
  startCleaning();
  // Also what a failed start is still making.
  for (let attempt = 0; attempt < 3; attempt++) {
    await compose("--profile", "*", "down", "-v", "--remove-orphans", "--timeout", "2");
    if ((await left()) === "") break;
    await Bun.sleep(500);
  }
  await rm(work, { recursive: true, force: true });
}
process.exit(code);
