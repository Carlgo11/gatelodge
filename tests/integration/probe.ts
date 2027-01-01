import { compose, type Stack } from "./stack.ts";

const raw = process.env.SSO_STACK;
if (!raw) throw new Error("run with: bun run test:integration");
export const stack: Stack = JSON.parse(raw);

export type Probe = "intruder" | "neighbor" | "insider";
export interface Answer {
  connected: boolean;
  status: number;
  body: string;
}

/** curl from inside a probe container. */
export async function curl(from: Probe, url: string, ...args: string[]): Promise<Answer> {
  const format = "\\n%{time_connect} %{http_code}";
  const limits = ["--connect-timeout", "2", "--max-time", "8"];
  const command = ["curl", "-sS", "--path-as-is", ...limits, "-w", format, ...args, url];
  const { stdout, stderr } = await compose(stack, "exec", "-T", from, ...command);
  const split = stdout.lastIndexOf("\n");
  const match = /^([\d.]+) (\d+)$/.exec(stdout.slice(split + 1));
  if (!match) throw new Error(`probe did not run: ${stderr}`);
  return {
    connected: Number(match[1]) > 0,
    status: Number(match[2]),
    body: stdout.slice(0, split),
  };
}

export const as = (identity: string) => [
  ...["--cacert", "/tls/ca.pem"],
  ...["--cert", `/tls/${identity}.pem`, "--key", `/tls/${identity}.key`],
];

export const json = (method: string, body: unknown) => [
  ...["-X", method, "-H", "content-type: application/json", "-d", JSON.stringify(body)],
];

export async function psql(role: string, secret: string, database: string, statement: string) {
  const connect = `PGPASSWORD=$(cat /run/secrets/sso/${secret}) exec psql -h 127.0.0.1 -U ${role} -d ${database} -v ON_ERROR_STOP=1 -tAc "$1"`;
  return compose(stack, "exec", "-T", "postgres", "sh", "-c", connect, "sh", statement);
}
