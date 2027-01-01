// Stands for kubectl and the cluster behind it. What there is lies in a file, and so does what was asked.
import { appendFileSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { ApplicationAnswer, OwnerPasskeys } from "../../iam/src/operator-answers.ts";

export interface Cluster {
  /** The answers that the operator's program gives. */
  applications: ApplicationAnswer[];
  /** What the issuer knows. */
  clients: string[];
  failed: number;
  owners: OwnerPasskeys;
  chart: string;
  image: string;
  /** The operator's job. */
  job: { metadata: { name: string; uid: string; annotations?: Record<string, string> } } | null;
  /** Commands whose connection breaks, before or after they did their work. */
  broken: Record<string, "before" | "after">;
  /** Commands that never answer. */
  silent: string[];
  /** Commands that the cluster does not allow. */
  forbidden: string[];
  /** Any other object, by kind and name, and lists by kind. */
  objects: Record<string, unknown>;
  /** How many of each component run. Without it, whatever "objects" says. */
  replicas: Record<string, number> | null;
  /** Of the issuer. */
  hydraSystem: string;
  /** Sign-outs that the issuer does not have yet. */
  waiting: number;
  /** The marks that the last load left, and for which one everything was ended. */
  ended: string | null;
  pendingMigrations: number;
  activeOwners: number;
  /** What a call says in place of its answer. The first whose words are all in it counts. */
  odd: Odd[];
  /** By component, container and "previous". */
  logs: Record<string, string>;
}
interface Odd {
  when: string;
  /** Whether it still does its work, and says only this about it. */
  works?: boolean;
  silent?: boolean;
  stdout?: string;
  stderr?: string;
  code?: number;
}
export const EMPTY: Cluster = {
  applications: [],
  clients: [],
  failed: 0,
  owners: { needed: 1, active: 2, fewer: [0, 1, 2, 2, 2] },
  chart: "0.0.0",
  image: "0.0.0",
  job: null,
  broken: {},
  silent: [],
  forbidden: [],
  objects: {},
  replicas: null,
  hydraSystem: "a".repeat(64),
  waiting: 0,
  ended: null,
  pendingMigrations: 0,
  activeOwners: 2,
  odd: [],
  logs: {},
};

const refuse = (stderr: string, code = 1): never => {
  process.stderr.write(`${stderr}\n`);
  process.exit(code);
};
const print = (value: unknown) => console.log(JSON.stringify(value));

const digestOf = ({ applications }: Cluster) =>
  new Bun.CryptoHasher("sha256").update(JSON.stringify(applications)).digest("hex");
/** One command inside a pod. */
function inPod(folder: string, state: Cluster, save: () => void, command: string[]) {
  const markOf = (database: string) => {
    const path = join(folder, `mark-${database}`);
    return existsSync(path) ? readFileSync(path, "utf8").trim() : null;
  };
  const [name = "", id = ""] = command;
  if (state.forbidden.includes(name))
    refuse(`Error from server (Forbidden): pods "x" is forbidden: User "a" cannot create it`);
  if (state.silent.includes(name)) return Bun.sleepSync(60_000);
  if (state.broken[name] === "before") refuse("error: unexpected EOF");
  const answer = (result: string, more: object) => {
    save();
    if (state.broken[name] === "after") refuse("error: unexpected EOF");
    print({ version: 1, command: name, result, ...more });
    if (result === "refused") refuse("command terminated with exit code 1");
  };
  const one = state.applications.find(({ clientId }) => clientId === id);
  if (name === "plan-applications")
    answer("done", { applications: state.applications, digest: digestOf(state) });
  else if (name === "status")
    answer("done", {
      applications: state.applications,
      status: {
        loaded: {
          iam: markOf("iam"),
          hydra: markOf("hydra"),
          ended: state.ended !== null && state.ended === markOf("iam"),
        },
        pendingMigrations: state.pendingMigrations,
        owners: { active: state.activeOwners, recovering: 0, bootstrapPending: false },
        deliveries: { waiting: state.waiting, failed: state.failed, oldestWaitingSince: null },
      },
    });
  else if (name === "owner-passkeys") {
    const { owners } = state;
    if (id.startsWith("--")) return answer("done", { ownerPasskeys: owners });
    if (command[2] !== `--expect=${owners.needed},${owners.fewer[Number(id) - 1]}`)
      return answer("refused", { message: "It is not as it was shown any more" });
    owners.needed = Number(id);
    answer("done", { ownerPasskeys: owners });
  } else if (name === "apply-applications") {
    if (command[1] !== `--expect=${digestOf(state)}`)
      return answer("refused", { message: "Something else would change now" });
    for (const each of state.applications) {
      each.changes = each.changes.filter(({ refused }) => refused);
      each.database ??= each.settings;
    }
    answer("done", { applications: state.applications });
  } else if (name === "distrust-restored") {
    if (id !== "--confirm=id.example.test") return answer("refused", { message: "Another host" });
    const load = command.find((one) => one.startsWith("--load="))?.slice("--load=".length) ?? null;
    if (load === null || load !== markOf("iam") || load !== markOf("hydra"))
      return answer("refused", { message: "It is not as it was shown any more" });
    state.ended = load;
    state.activeOwners = 0;
    answer("done", { restored: { people: 3, suspendedOwners: ["canary@example.test"] } });
  } else if (name === "retry-revocations") {
    console.log(`Queued again: ${state.failed}`);
    state.failed = 0;
    save();
  } else if (!one) answer("refused", { message: "unknown" });
  else if (name === "enable-application") {
    if (command[2] !== `--expect=${one.openSessions},${one.grants}`)
      return answer("refused", { message: "The numbers have changed" });
    one.database = "enabled";
    answer("done", {});
  } else if (name === "disable-application") {
    one.database = "disabled";
    answer("done", {});
  } else if (name === "remove-application" && command[2] === `--confirm=${id}`) {
    Object.assign(one, { database: "removed", openSessions: 0, grants: 0 });
    answer("done", {});
  } else refuse("command terminated with exit code 2", 2);
}
/** As Hydra v26.2.0 answers. */
function hydra(state: Cluster, save: () => void, [verb = "", , id = ""]: string[]) {
  if (state.broken[`hydra ${verb}`] === "before") refuse("error: unexpected EOF");
  if (verb === "list")
    return print({ items: state.clients.map((client_id) => ({ client_id })), is_last_page: true });
  if (["hydra.openid.id-token", "hydra.jwt.access-token"].includes(id)) return console.log(id);
  if (!state.clients.includes(id))
    refuse(
      '{\n  "error": "Unable to locate the resource",\n  "error_description": ""\n}\nFailed to execute API request, see error above.\ncommand terminated with exit code 1',
    );
  if (verb === "delete") state.clients = state.clients.filter((client) => client !== id);
  save();
  if (state.broken[`hydra ${verb}`] === "after") refuse("error: unexpected EOF");
  print(verb === "get" ? { client_id: id } : id);
}

function main(folder: string, args: string[], quiet = false) {
  if (!quiet) appendFileSync(join(folder, "calls"), `${args.join(" ")}\n`);
  const path = join(folder, "cluster.json");
  const state = JSON.parse(readFileSync(path, "utf8")) as Cluster;
  const save = () => writeFileSync(path, JSON.stringify(state));
  const odd = state.odd.find(({ when }) => args.join(" ").includes(when));
  if (odd && !quiet) {
    if (odd.works) {
      const { log } = console;
      const { write } = process.stdout;
      console.log = () => {};
      process.stdout.write = () => true;
      main(folder, args, true);
      console.log = log;
      process.stdout.write = write;
    }
    if (odd.silent) return Bun.sleepSync(60_000);
    process.stdout.write(odd.stdout ?? "");
    process.stderr.write(odd.stderr ?? "");
    process.exit(odd.code ?? 0);
  }
  const [verb = "", ...words] = args.filter((one) => !/^--(context|namespace)=/.test(one));
  // The name comes last, after what could be options.
  const last = verb !== "exec" && words.includes("--") ? (words.at(-1) ?? "") : undefined;
  const [kind = "", name = "", ...rest] =
    last === undefined ? words : verb === "logs" ? [last] : [words[0] ?? "", last, ...words];
  if (verb === "config") return console.log("test");
  if (verb === "auth") return console.log("somebody");
  if (state.forbidden.includes(`${verb} ${kind}`))
    refuse(`Error from server (Forbidden): ${kind} is forbidden: User "a" cannot ${verb} it`);
  if (verb === "create") {
    const wanted = JSON.parse(readFileSync(0, "utf8"));
    if (wanted.metadata.name === state.job?.metadata.name)
      refuse('Error from server (AlreadyExists): jobs.batch "x" already exists');
    wanted.metadata.uid = crypto.randomUUID();
    if (wanted.metadata.name === "sso-operator") {
      state.job = wanted;
      save();
    }
    appendFileSync(join(folder, "jobs"), `${JSON.stringify(wanted)}\n`);
    return print(wanted);
  }
  if (verb === "delete") {
    const { preconditions } = JSON.parse(readFileSync(0, "utf8"));
    if (state.job?.metadata.uid === preconditions.uid) state.job = null;
    return save();
  }
  if (verb === "exec") {
    const command = rest.slice(rest.indexOf("--") + 1);
    const at = (part: string) => command.findIndex((one) => one.endsWith(part));
    if (args.includes("hydra")) return hydra(state, save, command.slice(1));
    if (at("ssoctl/src/main.ts") >= 0) return console.log(state.image);
    return inPod(folder, state, save, command.slice(at("operator.ts") + 1));
  }
  if (verb === "logs") {
    const container = args[args.indexOf("-c") + 1];
    const key = `${kind}/${container}${args.includes("--previous") ? "/previous" : ""}`;
    return process.stdout.write(state.logs[key] ?? "");
  }
  if (verb === "scale") {
    const replicas = Number(args.find((one) => one.startsWith("--replicas="))?.split("=")[1]);
    for (const one of args.filter((word) => word.startsWith("deployment/")))
      if (state.replicas) state.replicas[one.replace("deployment/gatelodge-", "")] = replicas;
    return save();
  }
  if (verb !== "get") return refuse(`unexpected: ${args.join(" ")}`);
  if (state.replicas && kind.startsWith("deployment")) {
    const all = Object.entries(state.replicas).map(([component, replicas]) => ({
      metadata: {
        name: `gatelodge-${component}`,
        labels: { "app.kubernetes.io/component": component },
      },
      spec: {
        replicas,
        template: {
          spec: {
            containers: [
              {
                name: component,
                env: [
                  {
                    name: "SECRETS_SYSTEM",
                    valueFrom: { secretKeyRef: { name: "keys", key: "hydra-system" } },
                  },
                ],
              },
            ],
          },
        },
      },
      status: { readyReplicas: replicas, updatedReplicas: replicas },
    }));
    return print(
      kind === "deployments" ? { items: all } : all.find((one) => one.metadata.name === name),
    );
  }
  if (state.replicas && kind === "secret")
    return process.stdout.write(Buffer.from(state.hydraSystem).toString("base64"));
  if (state.replicas && kind === "pods" && !args.some((one) => /component=|job-name=/.test(one)))
    return print({
      items: Object.entries(state.replicas).flatMap(([component, replicas]) =>
        replicas > 0
          ? [
              {
                metadata: {
                  name: `${component}-pod`,
                  uid: component,
                  labels: { "app.kubernetes.io/component": component },
                },
              },
            ]
          : [],
      ),
    });
  if (kind === "cronjob")
    return print({
      metadata: { name, uid: "1", labels: { "helm.sh/chart": `gatelodge-${state.chart}` } },
      spec: { jobTemplate: { spec: {} } },
    });
  if (kind === "job") return state.job?.metadata.name === name ? print(state.job) : undefined;
  if (kind === "pods" && rest.concat(name).some((one) => one.startsWith("job-name="))) {
    const created = readFileSync(join(folder, "jobs"), "utf8").trim().split("\n");
    return print({
      items: created.map((line) => ({
        metadata: { name: "pod", uid: "2", ownerReferences: [JSON.parse(line).metadata] },
        status: { containerStatuses: [{ name: "operator", ready: true }] },
      })),
    });
  }
  const label = rest.concat(name).find((one) => one.includes("component="));
  const found =
    state.objects[label ? `${kind} ${label.split("component=")[1]}` : `${kind} ${name}`] ??
    state.objects[kind];
  if (kind === "pods" && !found && label)
    return print({
      items: [
        {
          metadata: { name: "pod", uid: "3" },
          status: {
            containerStatuses: [
              { name: label.split("component=")[1], ready: true, state: { running: {} } },
            ],
          },
        },
      ],
    });
  if (typeof found === "string") return process.stdout.write(found);
  if (found !== undefined) print(found);
  else if (/s$/.test(kind)) print({ items: [] });
}
if (import.meta.main) main(process.argv[2] ?? "", process.argv.slice(3));
