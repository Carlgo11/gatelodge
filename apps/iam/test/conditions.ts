import type { Condition } from "../src/selectors.ts";
import type { SignalSource } from "../src/signals.ts";

// Sources and conditions for tests. No real source exists yet.

export const SOURCES: Omit<SignalSource, "read">[] = [
  {
    name: "country",
    provider: "The address the edge saw at sign-in",
    maxAgeSeconds: 28_800,
    attributes: {
      code: {
        type: "text",
        name: "Country",
        values: { SE: "Sweden", NO: "Norway" },
        unknown: ["XX", "T1"],
      },
    },
  },
  {
    name: "device",
    provider: "The device management",
    maxAgeSeconds: 3600,
    attributes: {
      managed: { type: "boolean", name: "Managed device" },
      score: { type: "number" },
      tags: { type: "texts", name: "Device tags", optional: true },
      os: { type: "text", name: "System" },
    },
  },
];

interface Case {
  condition: Condition;
  words: string;
  /** Signals besides the usual ones with which it holds, and with which it doesn't. */
  yes: object[];
  no: object[];
}
const c = (
  selector: string,
  operator: Condition["operator"],
  values: Condition["values"],
  words: string,
  yes: object[],
  no: object[],
): Case => ({ condition: { selector, operator, values }, words, yes, no });
const code = (value: unknown) => ({ country: { code: value } });
const device = (value: object) => ({ device: value });
const at = (hour: number, minute = 0) => ({
  local: { weekday: 3, hour, minute, zone: "UTC" },
});
const day = (weekday: number) => ({ local: { weekday, hour: 12, minute: 0, zone: "UTC" } });
/** The usual time is 12:00. */
const signIn = (time: string, method = "passkey") => ({
  signIn: { method, time: `2030-01-02T${time}Z` },
});
/** What no condition about a text may take for an answer. */
const NO_TEXT = ["", null, 5, true, [], ["NO"], { NO: 1 }];

export const CONDITIONS: Case[] = [
  c(
    "country.code",
    "is",
    ["SE"],
    "Country is Sweden",
    [code("SE")],
    [code("NO"), ...NO_TEXT.map(code)],
  ),
  c(
    "country.code",
    "oneOf",
    ["SE", "NO", "DK"],
    'Country is Sweden, Norway or "DK"',
    [code("SE"), code("DK")],
    [code("FI"), ...NO_TEXT.map(code)],
  ),
  c(
    "country.code",
    "isNot",
    ["SE"],
    "Country is known, and not Sweden",
    [code("NO")],
    [code("SE"), code("XX"), code("T1"), ...NO_TEXT.map(code)],
  ),
  c(
    "country.code",
    "noneOf",
    ["SE", "DK"],
    'Country is known, and not Sweden or "DK"',
    [code("NO")],
    [code("SE"), code("DK"), code("XX"), ...NO_TEXT.map(code)],
  ),
  c("device.score", "is", [5], "device.score is 5", [device({ score: 5 })], [device({ score: 6 })]),
  c(
    "device.score",
    "less",
    [-5],
    "device.score is less than -5",
    [device({ score: -6 })],
    [device({ score: -5 }), device({ score: "-6" }), device({ score: null })],
  ),
  c(
    "device.score",
    "atMost",
    [5],
    "device.score is at most 5",
    [device({ score: 5 })],
    [device({ score: 5.5 }), device({ score: "" }), device({ score: null })],
  ),
  c(
    "device.score",
    "more",
    [5],
    "device.score is more than 5",
    [device({ score: 6 })],
    [device({ score: 5 }), device({ score: "6" }), device({ score: null })],
  ),
  c(
    "device.score",
    "atLeast",
    [5],
    "device.score is at least 5",
    [device({ score: 5 })],
    [device({ score: 4.9 }), device({ score: [6] })],
  ),
  c(
    "device.score",
    "between",
    [0, 5],
    "device.score is from 0 to 5",
    [device({ score: 0 }), device({ score: 5 })],
    [device({ score: -1 }), device({ score: 6 }), device({ score: null })],
  ),
  c(
    "device.managed",
    "is",
    [true],
    "Managed device is yes",
    [device({ managed: true })],
    [device({ managed: false }), device({ managed: "true" }), device({ managed: null })],
  ),
  c(
    "device.managed",
    "is",
    [false],
    "Managed device is no",
    [device({ managed: false })],
    [device({ managed: true }), device({ managed: null }), device({ managed: 0 })],
  ),
  c(
    "device.tags",
    "containsAny",
    ["a", "b"],
    'Device tags has any of "a" or "b"',
    [device({ tags: ["b", "c"] })],
    [device({ tags: [] }), device({ tags: ["c"] }), device({ tags: null }), device({ tags: "a" })],
  ),
  c(
    "device.tags",
    "containsAll",
    ["a", "b"],
    'Device tags has all of "a" and "b"',
    [device({ tags: ["b", "a", "c"] })],
    [device({ tags: [] }), device({ tags: ["a"] }), device({ tags: "ab" })],
  ),
  c(
    "device.tags",
    "containsNone",
    ["a", "b"],
    'Device tags is known, and has none of "a" or "b"',
    [device({ tags: [] }), device({ tags: ["c"] })],
    [
      device({ tags: ["b"] }),
      device({ tags: null }),
      device({ tags: "c" }),
      device({ tags: { c: 1 } }),
    ],
  ),
  c(
    "local.weekday",
    "oneOf",
    [1, 2, 3, 4, 5],
    "Monday to Friday",
    [day(1), day(5)],
    [day(6), day(7)],
  ),
  c("local.weekday", "oneOf", [6, 7], "Saturday or Sunday", [day(6), day(7)], [day(1), day(5)]),
  c(
    "local.time",
    "between",
    [7 * 60, 18 * 60],
    "From 07:00 to 18:00",
    [at(7), at(17, 59)],
    [at(6, 59), at(18)],
  ),
  c(
    "local.time",
    "between",
    [7 * 60 + 30, 18 * 60 + 15],
    "From 07:30 to 18:15",
    [at(7, 30), at(8, 0), at(18, 14)],
    [at(7, 29), at(18, 15), at(19, 0)],
  ),
  c(
    "local.time",
    "between",
    [22 * 60, 6 * 60 + 30],
    "From 22:00 to 06:30",
    [at(22), at(0), at(6, 29)],
    [at(21, 59), at(6, 30), at(12)],
  ),
  c("local.time", "between", [0, 6 * 60], "Before 06:00", [at(0), at(5, 59)], [at(6)]),
  c(
    "local.time",
    "between",
    [22 * 60 + 5, 24 * 60],
    "22:05 or later",
    [at(22, 5), at(23, 59)],
    [at(22, 4), at(0)],
  ),
  c(
    "signIn.method",
    "is",
    ["passkey"],
    "Sign-in method is Passkey",
    [signIn("08:00:00")],
    [signIn("08:00:00", "password")],
  ),
  c(
    "signIn.passkeyAge",
    "within",
    ["5m"],
    "Passkey check within the last 5 minutes",
    [signIn("11:55:01")],
    [signIn("11:55:00"), signIn("11:59:00", "password")],
  ),
  c(
    "signIn.age",
    "within",
    ["1h"],
    "Sign-in within the last 1 hour",
    [signIn("11:00:01", "password")],
    [signIn("11:00:00", "password")],
  ),
  {
    condition: { selector: "boundProof", operator: "is", values: [true] },
    words: "A passkey check for exactly this operation",
    yes: [],
    no: [],
  },
];
