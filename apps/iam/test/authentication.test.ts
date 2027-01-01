import { expect, test } from "bun:test";
import { acceptable, contextOf, type EventRow, METHOD_IDS } from "../src/authentication.ts";

const event: EventRow = {
  id: "e",
  method: "webauthn",
  user_verified: true,
  assurance_version: 1,
  occurred_at: new Date("2030-01-01T00:00:00Z"),
};

test("X01 what a method proves comes from this build, never from its event", () => {
  const boastful = { ...event, acr: "urn:example:hardware", amr: ["hwk"], time: new Date() };
  expect(contextOf(boastful)).toEqual({
    eventId: "e",
    method: "passkey",
    time: event.occurred_at,
    acr: "urn:sso:assurance:passkey-verified",
    amr: ["pop", "user"],
  });
});

test.each<[string, Partial<EventRow>]>([
  ["an unknown method", { method: "retina" }],
  ["the name of a method instead of its event", { method: "passkey" }],
  ["a property every object has", { method: "constructor" }],
  ["a passkey without user verification", { user_verified: false }],
  ["a password that claims it", { method: "password_totp" }],
  ["an earlier meaning", { assurance_version: 0 }],
  ["a later meaning", { assurance_version: 2 }],
])("X01 %s is no evidence", (_, change) => {
  expect(() => contextOf({ ...event, ...change })).toThrow("Unknown authentication event");
});

test("X01 a method counts only when it is known, turned on, listed and asked for", () => {
  expect(acceptable(["retina", "password"], METHOD_IDS, [])).toEqual(["password"]);
  expect(acceptable(["retina"], METHOD_IDS, [])).toEqual([]);
  expect(acceptable(["passkey", "password"], ["passkey"], [])).toEqual(["passkey"]);
  const madeUp = ["urn:example:hardware"];
  expect(acceptable(["passkey", "password"], METHOD_IDS, madeUp)).toEqual([]);
});
