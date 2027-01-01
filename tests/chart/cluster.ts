// A disposable Kubernetes cluster in one container, on a network without a way out.
import { chmod, mkdir, rm } from "node:fs/promises";
import { join } from "node:path";
import { ROOT, run, startCleaning } from "../integration/stack.ts";
import { helmCommand } from "./helm.ts";

export const K3S =
  "rancher/k3s:v1.37.4-k3s1@sha256:df13d70f3ae9f8b4fc60516ef6c78d6f7da7367e41016611ed9a7f2e9b804f9a";
const CERT_MANAGER =
  "cert-manager:v1.22.0@sha256:dbc23aaa355e78f3c7e0d4d0fdeb677935bcd5d999b02675d05ee57a7c134016";
/** What the cluster itself runs, under the names it uses. */
const PLATFORM = [
  "rancher/mirrored-pause:3.10.2@sha256:f548e0e8e3dc1896ca956272154dde3314e8cc4fde0a57577ee9fa1c63f5baf4",
  "rancher/mirrored-coredns-coredns:1.15.0@sha256:0a9d8c8ddf34347eb59aad9a8784f0710de88d6d112726d11d271f9bc6daca26",
  "rancher/klipper-lb:v0.4.18@sha256:fb8981e8c235a6e276dc94033948e60f1a82219c579629b957dfa1d640b64a72",
  "quay.io/jetstack/cert-manager-controller:v1.22.0@sha256:cf1702d844d598bb53e8a4dd4effe4f841b3794859283f82fb8f450dd0e46802",
  "quay.io/jetstack/cert-manager-webhook:v1.22.0@sha256:22153db422d5069ee492b77d62891e4b8b9ab9dd11f18eaee0ff24d4af89ee5b",
  "quay.io/jetstack/cert-manager-cainjector:v1.22.0@sha256:bdadc8b553f396f148ad62586b573f8faf47a1e4fc4891114374e1ac387aa7ca",
];

export interface Cluster {
  /** The name of the container and its network, and the first part of every other name. */
  name: string;
  /** Private files of this run. */
  work: string;
  /** Its installation, which goes on while a suite prepares other things. Nothing has certificates before. */
  certManager: Promise<void>;
}
/** Runs a command and fails with its output. */
export async function must(command: string[], input?: string): Promise<string> {
  const { code, stdout, stderr } = await run(command, {}, input);
  if (code !== 0) throw new Error(`${command.join(" ").slice(0, 300)}\n${stdout}${stderr}`);
  return stdout;
}
/** Retries only while something starts. */
export async function until(what: string, ready: () => Promise<boolean>, seconds = 90) {
  const end = performance.now() + seconds * 1000;
  while (!(await ready())) {
    if (performance.now() > end) throw new Error(`waited too long for ${what}`);
    await Bun.sleep(300);
  }
}
const inside = (cluster: Cluster, ...command: string[]) => [
  "docker",
  "exec",
  "-i",
  cluster.name,
  ...command,
];
export const kubectl = (cluster: Cluster, args: string[], input?: string) =>
  must(inside(cluster, "kubectl", ...args), input);
export const tryKubectl = (cluster: Cluster, args: string[]) =>
  run(inside(cluster, "kubectl", ...args));
export const helmIn = (cluster: Cluster, ...args: string[]) =>
  run(
    helmCommand(
      [
        ...["--network", `container:${cluster.name}`],
        ...["-v", `${cluster.work}:/work`, "-e", "KUBECONFIG=/work/kubeconfig"],
      ],
      args,
    ),
  );

/** Puts images into the cluster under the given names. A name may include the digest. */
export async function load(cluster: Cluster, images: { from: string; as: string }[]) {
  const temporary = images.map((_, i) => `${cluster.name}/${crypto.randomUUID()}:${i}`);
  await Promise.all(
    images.map(async ({ from }, i) => {
      if ((await run(["docker", "image", "inspect", from])).code !== 0)
        await must(["docker", "pull", "-q", from]);
      await must(["docker", "tag", from, temporary[i] ?? ""]);
    }),
  );
  const copy = `docker save ${temporary.join(" ")} | docker exec -i ${cluster.name} ctr -n k8s.io images import -`;
  await must(["bash", "-o", "pipefail", "-c", copy]);
  const tagging = images.map(({ as }, i) => {
    // Kubernetes looks for the name without the tag when there is a digest.
    const [, name, tag, digest] = /^(.+?)(:[^:@/]+)?(@sha256:.+)?$/.exec(as) ?? [];
    const full = name?.split("/")[0]?.includes(".") ? name : `docker.io/${name}`;
    const target = `${full}${digest ?? tag}`;
    return `ctr -n k8s.io images tag docker.io/${temporary[i]} ${target}`;
  });
  await must(inside(cluster, "sh", "-ec", tagging.join("\n")));
}
/** The digest under which the cluster knows an image that was only built here. */
export async function build(cluster: Cluster, version: string) {
  const tag = `${cluster.name}/gatelodge:${version}`;
  await must(["docker", "build", "-q", "--label", `chart-test=${version}`, "-t", tag, ROOT]);
  return tag;
}
export async function loadBuilt(cluster: Cluster, tag: string) {
  await load(cluster, [{ from: tag, as: tag }]);
  const listed = await must(
    inside(cluster, "ctr", "-n", "k8s.io", "images", "ls", `name==docker.io/${tag}`),
  );
  const digest = /sha256:[0-9a-f]{64}/.exec(listed)?.[0];
  if (!digest) throw new Error(`no digest for ${tag}`);
  const names = [`docker.io/${tag}`, `docker.io/${tag.replace(/:.*/, "")}@${digest}`];
  await must(inside(cluster, "ctr", "-n", "k8s.io", "images", "tag", ...names));
  return digest;
}

/** Runs the callback with a cluster that has cert-manager, and always removes it. */
export async function withCluster<T>(
  use: (cluster: Cluster) => Promise<T>,
  /** More options for the server, such as one that turns network policies off. */
  ...options: string[]
): Promise<T> {
  const name = `sso-chart-${crypto.randomUUID().slice(0, 8)}`;
  const base = join(ROOT, "deploy/dev/.generated");
  const installing = Promise.withResolvers<void>();
  const cluster = { name, work: join(base, name), certManager: installing.promise };
  await mkdir(join(cluster.work, "exchange"), { recursive: true, mode: 0o700 });
  await chmod(join(cluster.work, "exchange"), 0o777);
  try {
    const pulled = must(
      helmCommand(
        ["-v", `${cluster.work}:/work`],
        ["pull", `oci://quay.io/jetstack/charts/${CERT_MANAGER}`, "-d", "/work"],
      ),
    );
    await must(["docker", "network", "create", "--internal", name]);
    const sites = ["issuer", "id", "admin"].map((site) => `${site}.example.test`);
    await must([
      ...["docker", "run", "-d", "--privileged", "--name", name, "--network", name],
      ...sites.flatMap((site) => ["--network-alias", site]),
      ...["--tmpfs", "/run", "--tmpfs", "/var/run", K3S, "server"],
      ...["--disable", "traefik,metrics-server,local-storage", "--disable-helm-controller"],
      // Without a way out there is no default route to find it by.
      ...["--flannel-iface", "eth0"],
      ...options,
    ]);
    const node = ["get", "nodes", "-o", "jsonpath={..conditions[?(@.type=='Ready')].status}"];
    await until("the node", async () => (await tryKubectl(cluster, node)).stdout === "True");
    const kubeconfig = await must(inside(cluster, "cat", "/etc/rancher/k3s/k3s.yaml"));
    await Bun.write(join(cluster.work, "kubeconfig"), kubeconfig, { mode: 0o600 });
    const install = async () => {
      const platform = PLATFORM.map((image) => ({ from: image, as: image.replace(/@.*/, "") }));
      await load(cluster, platform);
      await pulled;
      // Helm names the file after the digest.
      const archive = `/work/${CERT_MANAGER.replace(/:v[^@]+/, "").replace("sha256:", "sha256-")}.tgz`;
      const installed = await helmIn(
        cluster,
        ...["install", "cert-manager", archive, "--wait"],
        ...["-n", "cert-manager", "--create-namespace", "--set", "crds.enabled=true"],
        ...["--set", "startupapicheck.enabled=false"],
      );
      if (installed.code !== 0) throw new Error(`cert-manager: ${installed.stderr}`);
    };
    installing.resolve(install());
    const [result] = await Promise.all([use(cluster), cluster.certManager]);
    return result;
  } finally {
    startCleaning();
    await run(["docker", "rm", "-fv", name, `${name}-browser`]);
    const network = await run(["docker", "network", "rm", name]);
    const tags = await run([
      ...["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"],
      ...["--filter", `reference=${name}/*`],
    ]);
    await run(["docker", "rmi", ...tags.stdout.split("\n").filter(Boolean)]);
    await rm(cluster.work, { recursive: true, force: true });
    if (network.code !== 0) console.error(`${name} was not removed completely`);
  }
}
