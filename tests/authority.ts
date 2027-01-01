// Certificate authorities for tests, which also make what no real one would: certificates that have
// expired, are not valid yet or have the wrong name.
import { mkdtemp } from "node:fs/promises";
import { join } from "node:path";
import { run } from "./integration/stack.ts";

const HOUR = 3_600_000;
const stamp = (at: number) => new Date(at).toISOString().replace(/\.\d+/, "").replace(/[-:T]/g, "");

export interface Wanted {
  /** The common name. */
  cn: string;
  hosts?: string[];
  usage?: "serverAuth" | "clientAuth";
  /** What openssl makes the key with, such as ["rsa:2048"]. P-256 without it. */
  newKey?: string[];
  /** Hours from now. */
  from?: number;
  to?: number;
}
export interface Pair {
  cert: string;
  key: string;
}
export interface Authority extends Pair {
  issue(wanted: Wanted): Promise<Pair>;
}

const curve = (name: string) => ["ec", "-pkeyopt", `ec_paramgen_curve:${name}`];
/** nginx loads the two curves, and then no connection works. */
export const WEAK_KEYS = [["rsa:1024"], ["rsa:2047"], curve("P-224"), curve("secp256k1")];
export const GOOD_KEYS = [["rsa:2048"], curve("P-384"), curve("P-521"), ["ed25519"]];

async function openssl(...args: string[]): Promise<string> {
  const { code, stdout, stderr } = await run(["openssl", ...args]);
  if (code !== 0) throw new Error(`openssl ${args[0]}: ${stderr}`);
  return stdout;
}
const EC = ["-nodes", "-newkey", ...curve("P-256")];

/** Works in a folder of its own below the given one. A renewed one keeps its key. */
export async function authority(below: string, key?: string): Promise<Authority> {
  const folder = await mkdtemp(join(below, "ca-"));
  const at = (name: string) => join(folder, name);
  const text = (name: string) => Bun.file(at(name)).text();
  if (key) await Bun.write(at("ca.key"), key);
  await openssl(
    ...["req", "-x509", "-days", "2", "-subj", "/CN=Test CA", "-out", at("ca.pem")],
    ...["-addext", "keyUsage=critical,keyCertSign,cRLSign"],
    ...(key ? ["-new", "-key", at("ca.key")] : [...EC, "-keyout", at("ca.key")]),
  );
  let made = 0;
  return {
    cert: await text("ca.pem"),
    key: await text("ca.key"),
    async issue({ cn, hosts = [], usage = "serverAuth", newKey, from = -1, to = 24 }) {
      const name = `leaf-${made++}`;
      await openssl(
        ...["req", ...["-nodes", "-newkey", ...(newKey ?? curve("P-256"))], "-subj", `/CN=${cn}`],
        ...["-keyout", at(`${name}.key`), "-out", at(`${name}.csr`)],
      );
      // One for each, because several are made at the same time.
      await Bun.write(at(`${name}.txt`), "");
      await Bun.write(
        at(`${name}.cnf`),
        `[ca]\ndefault_ca = one\n[one]\ndatabase = ${at(`${name}.txt`)}\nnew_certs_dir = ${folder}
default_md = sha256\npolicy = any\nrand_serial = yes\n[any]\ncommonName = supplied\n`,
      );
      const names = hosts.length > 0 ? hosts.map((host) => `DNS:${host}`).join() : `URI:urn:${cn}`;
      await Bun.write(
        at(`${name}.ext`),
        `basicConstraints=critical,CA:false\nextendedKeyUsage=${usage}\nsubjectAltName=${names}\n`,
      );
      await openssl(
        ...["ca", "-batch", "-notext", "-config", at(`${name}.cnf`)],
        ...["-cert", at("ca.pem"), "-keyfile", at("ca.key"), "-extfile", at(`${name}.ext`)],
        ...[
          "-startdate",
          stamp(Date.now() + from * HOUR),
          "-enddate",
          stamp(Date.now() + to * HOUR),
        ],
        ...["-in", at(`${name}.csr`), "-out", at(`${name}.pem`)],
      );
      return { cert: await text(`${name}.pem`), key: await text(`${name}.key`) };
    },
  };
}
