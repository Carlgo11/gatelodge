import { expect, test } from "bun:test";
import { checkSources, localTime, type SignalSource } from "../src/signals.ts";

test.each([
  ["2030-01-07T06:30:00Z", { weekday: 1, hour: 7, minute: 30 }],
  // Summer time.
  ["2030-07-07T22:05:00Z", { weekday: 1, hour: 0, minute: 5 }],
  ["2030-01-06T12:00:00Z", { weekday: 7, hour: 13, minute: 0 }],
])("%s in Stockholm", (at, expected) => {
  expect(localTime(new Date(at), "Europe/Stockholm")).toMatchObject(expected);
});

test("X02 the service does not start with a source that leaves out what it supplies", () => {
  const source: SignalSource = {
    name: "country",
    provider: "The address the edge saw at sign-in",
    maxAgeSeconds: 3600,
    attributes: { code: { type: "text" }, network: { type: "text", optional: true } },
    read: async () => null,
  };
  expect(() => checkSources([source])).not.toThrow();
  const attributes = (value: unknown) => ({ attributes: value });
  for (const change of [
    { name: "" },
    { name: "now" },
    { provider: "" },
    { maxAgeSeconds: 0 },
    { maxAgeSeconds: Number.POSITIVE_INFINITY },
    { maxAgeSeconds: undefined },
    attributes(undefined),
    attributes({}),
    attributes({ code: { type: "date" } }),
    attributes({ "country code": { type: "text" } }),
    // There is no default for a missing value.
    attributes({ code: { type: "text", default: "SE" } }),
  ])
    expect(
      () => checkSources([{ ...source, ...change } as never]),
      JSON.stringify(change),
    ).toThrow();
});
