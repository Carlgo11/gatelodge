// Builds ssoctl for every system it is released for, each with its checksum.
//   bun scripts/build-ssoctl.ts FOLDER [--version=1.2.3] [--chart=oci://...] [--only=linux-x64]
import { chmod, mkdir, rename, rm } from "node:fs/promises";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { readMigrations } from "../apps/iam/src/migrations.ts";
import { packageManager } from "../package.json";

const ROOT = join(import.meta.dir, "..");
const BUN = "1.5.0";
/** The official programs of that release. The older kind of x64 runs on every such computer. */
const RUNTIMES: Record<string, { archive: string; sha256: string }> = {
  "linux-x64": {
    archive: "bun-linux-x64-baseline",
    sha256: "95e57eecbe15d4570b0353bad0e9eee33656c8a4e533aee867781adbe2da701d",
  },
  "linux-arm64": {
    archive: "bun-linux-aarch64",
    sha256: "24f0230bcb70747cf48920197a22ba4e057d67636381a3a764b6a77f7062f159",
  },
  "darwin-x64": {
    archive: "bun-darwin-x64-baseline",
    sha256: "4a680c67c2534ead464546ef32f541a74de6559790ff9876e029e937d0dfc4ec",
  },
  "darwin-arm64": {
    archive: "bun-darwin-aarch64",
    sha256: "f194c2c97c18cf3b1e55b5be86bcc6f31d8fb614e196da266986df44027e6e67",
  },
};
/** Without these the program would read and run files from the folder it is started in. */
export const SAFE = ["dotenv", "bunfig", "tsconfig", "package-json"].map(
  (what) => `--no-compile-autoload-${what}`,
);

async function must(command: string[]) {
  const child = Bun.spawn(command, { cwd: ROOT, stdout: "pipe", stderr: "pipe" });
  const [stdout, stderr, code] = await Promise.all([
    new Response(child.stdout).bytes(),
    new Response(child.stderr).text(),
    child.exited,
  ]);
  if (code !== 0) throw new Error(`${command.slice(0, 3).join(" ")}: ${stderr}`);
  return stdout;
}
const sha256 = (bytes: Uint8Array) => new Bun.CryptoHasher("sha256").update(bytes).digest("hex");

/** Kept for the next time, and checked every time. */
async function runtime(name: string): Promise<string> {
  const { archive, sha256: expected } = RUNTIMES[name] ?? { archive: "", sha256: "" };
  const cache = join(ROOT, "dist/bun", BUN);
  await mkdir(cache, { recursive: true });
  const zip = join(cache, `${archive}.zip`);
  if (!(await Bun.file(zip).exists()) || sha256(await Bun.file(zip).bytes()) !== expected) {
    const url = `https://github.com/oven-sh/bun/releases/download/bun-v${BUN}/${archive}.zip`;
    const response = await fetch(url, { signal: AbortSignal.timeout(300_000) });
    if (!response.ok) throw new Error(`${url} answered ${response.status}`);
    const bytes = await response.bytes();
    if (sha256(bytes) !== expected) throw new Error(`${archive}.zip is not the expected one`);
    const part = `${zip}.${crypto.randomUUID()}`;
    await Bun.write(part, bytes);
    await rename(part, zip);
  }
  const program = join(cache, `${archive}.${crypto.randomUUID()}`);
  await Bun.write(program, await must(["unzip", "-p", zip, `${archive}/bun`]));
  await chmod(program, 0o755);
  return program;
}

export async function build(
  name: string,
  folder: string,
  { version = "0.0.0", chart = "", flags = SAFE } = {},
): Promise<string> {
  const outfile = join(resolve(folder), `ssoctl-${name}`);
  const embedded = await runtime(name);
  const migrations = (await readMigrations(join(ROOT, "migrations/iam"))).map(
    ({ name, sha256 }) => ({ name, sha256 }),
  );
  try {
    await must([
      ...[process.execPath, "build", "--compile", `--target=bun-${name}`],
      ...[`--compile-executable-path=${embedded}`, ...flags],
      ...["--define", `SSOCTL_VERSION=${JSON.stringify(version)}`],
      ...["--define", `SSOCTL_CHART=${JSON.stringify(chart)}`],
      ...["--define", `SSOCTL_MIGRATIONS=${JSON.stringify(migrations)}`],
      ...["apps/ssoctl/src/main.ts", "--outfile", outfile],
    ]);
  } finally {
    await rm(embedded, { force: true });
  }
  return outfile;
}

if (import.meta.main) {
  const { positionals, values } = parseArgs({
    allowPositionals: true,
    options: {
      version: { type: "string" },
      chart: { type: "string" },
      only: { type: "string" },
    },
  });
  const [folder, ...more] = positionals;
  const names = values.only ? [values.only] : Object.keys(RUNTIMES);
  if (!folder || more.length > 0 || names.some((name) => !Object.hasOwn(RUNTIMES, name)))
    throw new Error("usage: build-ssoctl.ts FOLDER [--version=V] [--chart=REF] [--only=SYSTEM]");
  if (Bun.version !== BUN || packageManager !== `bun@${BUN}`)
    throw new Error(`Build with Bun ${BUN}, and update its checksums here with every new version`);
  await mkdir(folder, { recursive: true });
  const sums: string[] = [];
  for (const name of names) {
    const program = await build(name, folder, {
      ...(values.version ? { version: values.version } : {}),
      ...(values.chart ? { chart: values.chart } : {}),
    });
    sums.push(`${sha256(await Bun.file(program).bytes())}  ssoctl-${name}`);
    console.log(sums.at(-1));
  }
  await Bun.write(join(folder, "SHA256SUMS"), `${sums.join("\n")}\n`);
}
