import { expect, test } from "bun:test";
import { counted, createMetrics, type States } from "../src/metrics.ts";

const states = (more: Partial<States> = {}): States => ({
  startedAt: new Date(1_000),
  policies: { answeredAt: new Date(2_000), failedAt: null },
  certificates: [["client", new Date(3_000)]],
  database: async () => 1,
  signOuts: async () => ({ waiting: 2, failed: 1 }),
  ...more,
});
const at = { now: () => new Date(60_000) };
const ask = (app: ReturnType<typeof createMetrics>, path = "/metrics", method = "GET") =>
  app(new Request(`http://127.0.0.1:3002${path}`, { method }));
const page = async (app: ReturnType<typeof createMetrics>) => (await ask(app)).text();

test("U3-4 says what the service knows, with zeros for what never happened", async () => {
  const text = await page(createMetrics(states(), at));
  for (const line of [
    "gatelodge_start_time_seconds 1",
    "gatelodge_policy_last_answer_timestamp_seconds 2",
    'gatelodge_certificate_expiry_timestamp_seconds{file="client"} 3',
    "gatelodge_database_up 1",
    'gatelodge_sign_outs{state="waiting"} 2',
    'gatelodge_sign_outs{state="failed"} 1',
    'gatelodge_decisions_total{decision="unavailable"} 0',
    'gatelodge_events_total{type="authentication.failed",outcome="denied"} 0',
  ])
    expect(text.split("\n")).toContain(line);
  // It never failed, which is not the same as at the beginning of 1970.
  expect(text).not.toContain("gatelodge_policy_last_failure_timestamp_seconds ");
});

test("U3-4 answers without the database, also one that is silent", async () => {
  for (const signOuts of [
    () => Promise.reject(new Error("x")),
    () => new Promise<never>(() => {}),
  ]) {
    const show = (more: Partial<States>) =>
      page(createMetrics(states({ signOuts, ...more }), { ...at, patience: 20 }));
    const text = await show({ database: signOuts });
    expect(text).toContain("gatelodge_database_up 0\n");
    expect(text).not.toContain("gatelodge_sign_outs{");
    // Counting can take too long while everything else works.
    expect(await show({})).toContain("gatelodge_database_up 1\n");
  }
});

test("U3-3 asks the database at most every 15 seconds, however often someone looks", async () => {
  let [asked, time] = [0, 0];
  const signOuts = async () => {
    asked++;
    return { waiting: 0, failed: 0 };
  };
  const app = createMetrics(states({ signOuts }), { now: () => new Date(time) });
  await Promise.all(Array.from({ length: 20 }, () => page(app)));
  time = 14_999;
  await page(app);
  expect(asked).toBe(1);
  time = 15_000;
  await page(app);
  expect(asked).toBe(2);
});

test("U3-3 counts requests by part and kind, never by what was asked for", async () => {
  const app = createMetrics(states(), at);
  const lines: object[] = [];
  const log = counted("private api", (line) => lines.push(line));
  log({ route: "/internal/v1/secret-route", status: 503, ms: 300, client: "some-client" });
  log({ refused: "not_found" });
  expect(lines).toHaveLength(2);
  // As the cluster asks whether the service lives.
  counted("sign-in", () => {})({ route: "/", status: 421, ms: 1 });
  const text = await page(app);
  expect(text).toMatch(/gatelodge_requests_total\{part="private api",answer="5xx"\} [1-9]/);
  expect(text).toMatch(/gatelodge_request_seconds_bucket\{part="private api",le="0.25"\} 0/);
  expect(text).toMatch(/gatelodge_request_seconds_bucket\{part="private api",le="1"\} [1-9]/);
  expect(text).toContain('gatelodge_requests_total{part="sign-in",answer="4xx"} 0\n');
  expect(text).not.toMatch(/secret-route|some-client/);
});

test("U3-2 answers nothing but this one page", async () => {
  const app = createMetrics(states(), at);
  expect((await ask(app, "/")).status).toBe(404);
  expect((await ask(app, "/internal/v1/check", "POST")).status).toBe(404);
  expect((await ask(app, "/metrics", "POST")).status).toBe(404);
});
