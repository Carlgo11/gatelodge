// U3-5: the page and the alerts of the guide, read by Prometheus's own checker.
import { expect, test } from "bun:test";
import { counted, createMetrics } from "../../apps/iam/src/metrics.ts";
import { ROOT } from "../integration/stack.ts";

const PROMETHEUS =
  "prom/prometheus:v3.9.1@sha256:1f0f50f06acaceb0f5670d2c8a658a599affe7b0d8e78b898c1035653849a702";
async function promtool(files: Record<string, string>, ...args: string[]) {
  const write = Object.entries(files).map(
    ([name, text]) => `echo ${Buffer.from(text).toString("base64")} | base64 -d > /tmp/${name}`,
  );
  const script = [...write, "cd /tmp", args.join(" ")].join(" && ");
  const child = Bun.spawn(
    ["docker", "run", "--rm", "--network", "none", "--entrypoint", "sh", PROMETHEUS, "-c", script],
    { stdout: "pipe", stderr: "pipe" },
  );
  const [out, err, code] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ]);
  return { code, text: out + err };
}
const guide = await Bun.file(`${ROOT}/docs/operations/metrics.md`).text();
const blocks = [...guide.matchAll(/```yaml\n(.*?)```/gs)].map(([, block = ""]) => block);
const rules = blocks.find((block) => block.startsWith("groups:")) ?? "";

test("U3-5 the page is in the format, and the guide names everything in it", async () => {
  counted("portal", () => {})({ route: "/", status: 200, ms: 1 });
  const page = await createMetrics(
    {
      startedAt: new Date(),
      policies: { answeredAt: new Date(), failedAt: new Date() },
      certificates: [["client", new Date()]],
      database: async () => 1,
      signOuts: async () => ({ waiting: 0, failed: 0 }),
    },
    { now: () => new Date() },
  )(new Request("http://x/metrics"));
  const text = await page.text();
  const checked = await promtool({ page: text }, "promtool check metrics < page");
  expect(checked).toMatchObject({ code: 0 });
  for (const [, name] of text.matchAll(/^# TYPE gatelodge_(\S+)/gm))
    expect(guide).toContain(`\`${name}\``);
});

test("U3-5 each alert of the guide comes when it should, and none on a quiet day", async () => {
  const quiet = {
    'up{job="gatelodge"}': "1x120",
    gatelodge_database_up: "1x120",
    'gatelodge_decisions_total{decision="unavailable"}': "0x120",
    'gatelodge_sign_outs{state="failed"}': "0x120",
    'gatelodge_sign_outs{state="waiting"}': "0x120",
    'gatelodge_certificate_expiry_timestamp_seconds{file="client"}': "9000000x120",
    'gatelodge_events_total{type="authentication.failed",outcome="denied"}': "0+1x120",
  };
  const wrong: Record<string, [keyof typeof quiet, string]> = {
    GatelodgeSilent: ['up{job="gatelodge"}', "0x120"],
    GatelodgeDatabaseAway: ["gatelodge_database_up", "0x120"],
    GatelodgeNoDecisions: ['gatelodge_decisions_total{decision="unavailable"}', "0x55 1x65"],
    GatelodgeSignOutsFailed: ['gatelodge_sign_outs{state="failed"}', "1x120"],
    GatelodgeSignOutsWaiting: ['gatelodge_sign_outs{state="waiting"}', "3x120"],
    GatelodgeCertificateEnds: [
      'gatelodge_certificate_expiry_timestamp_seconds{file="client"}',
      "2000000x120",
    ],
    GatelodgeManyFailedSignIns: [
      'gatelodge_events_total{type="authentication.failed",outcome="denied"}',
      "0+10x120",
    ],
  };
  const names = [...rules.matchAll(/alert: (\S+)/g)].map(([, name]) => name ?? "");
  expect(names.sort()).toEqual(Object.keys(wrong).sort());
  const day = (series: Record<string, string>, comes: string | null) => ({
    interval: "1m",
    input_series: Object.entries(series).map(([name, values]) => ({ series: name, values })),
    // Asks with the query, because a test of an alert has to repeat its labels and texts.
    promql_expr_test: [
      {
        expr: 'count by (alertname) (ALERTS{alertstate="firing"})',
        eval_time: "60m",
        exp_samples: comes ? [{ labels: `{alertname="${comes}"}`, value: 1 }] : [],
      },
    ],
  });
  const tests = [
    day(quiet, null),
    ...Object.entries(wrong).map(([name, [series, values]]) =>
      day({ ...quiet, [series]: values }, name),
    ),
  ];
  const suite = JSON.stringify({ rule_files: ["rules.yml"], evaluation_interval: "1m", tests });
  const result = await promtool(
    { "rules.yml": rules, "suite.yml": suite },
    "promtool test rules suite.yml",
  );
  expect(result.code, result.text).toBe(0);
});
