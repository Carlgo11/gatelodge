// U3-1: what visitors notice after the login service was replaced.
import { type Cluster, kubectl, until } from "./cluster.ts";
import { check, lines, step } from "./steps.ts";

const NS = ["-n", "sso"];
const inInsider = (cluster: Cluster, script: string) =>
  kubectl(cluster, ["exec", ...NS, "insider", "--", "sh", "-c", script]);
/**
 * New connections for as long as "going" is there. Very many until the login service is replaced, so
 * that some are on their way to it then, and afterwards so few that the edge has ports left. It can use
 * those again after a minute. Each line says when its requests began, and what came back.
 */
const ASK = `cd /tmp; : > going; : > many
  for n in $(seq 100); do printf 'url = "https://id.example.test/assets/app.css"\\noutput = "/dev/null"\\n'; done > urls
  for w in 1 2 3 4; do while [ -e going ]; do
    if [ -e many ]; then together=75 pause=0; else together=10 pause=1; fi
    at=$(cut -d' ' -f1 /proc/uptime)
    codes=$(curl -sk -Z --parallel-max $together --max-time 20 -K urls -w '%{http_code}\\n' \
      --connect-to id.example.test:443:gatelodge-edge.sso.svc:443 | sort | uniq -c | tr -s ' \\n' ' ')
    echo "$at $codes"; sleep $pause
  done & done; wait`;

/** The node sends some new connections to the old address for two minutes, because it remembers them. */
export async function replaceLogin(cluster: Cluster) {
  const now = async () => Number(await inInsider(cluster, "cut -d' ' -f1 /proc/uptime"));
  const asking = inInsider(cluster, ASK);
  // Its failure is thrown below.
  asking.catch(() => {});
  await Bun.sleep(5000);
  const began = await now();
  const login = "deployment/gatelodge-iam";
  await kubectl(cluster, ["rollout", "restart", ...NS, login]);
  await kubectl(cluster, ["rollout", "status", ...NS, login, "--timeout=2m"]);
  const answers = async () =>
    (await inInsider(
      cluster,
      "curl -sk -o /dev/null -w '%{http_code}' --connect-to id.example.test:443:gatelodge-edge.sso.svc:443 https://id.example.test/assets/app.css",
    )) === "200";
  await inInsider(cluster, "rm /tmp/many");
  await until("the new login service to answer", answers, 20);
  const ready = await now();
  await Bun.sleep(90_000);
  await inInsider(cluster, "rm /tmp/going");
  let [asked, failed, missed] = [0, 0, 0];
  for (const line of lines(await asking)) {
    const [at, ...counts] = line.trim().split(/\s+/).map(Number);
    for (let i = 0; i < counts.length; i += 2) {
      const [count = 0, code] = [counts[i], counts[i + 1]];
      if (at !== undefined && at > ready) {
        asked += count;
        if (code !== 200) failed += count;
      } else if (code !== 200) missed += count;
    }
  }
  const rate = Math.round(asked / 90);
  step(
    `the login service is replaced in ${(ready - began).toFixed(1)} s, with ${missed} requests failed. Afterwards ${failed} of ${asked}, ${rate} a second`,
  );
  check(failed === 0, `${failed} requests failed after the login service was ready`);
  check(missed > 0 && asked > 10_000, "too few requests to notice anything");
}
