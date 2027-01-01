import type { Question } from "./simulate.ts";

// Made by the page and for the made-up cases, so it imports nothing that runs.

/** A Wednesday. What rules see of a clock is set apart from it. */
const NOW = Date.parse("2030-01-02T12:00:00Z");
export type Value = string | number | boolean | string[] | undefined;
/** What can differ between two requests in the same place. An age is in seconds. */
export type Facts = Record<string, Value>;
export const USUAL: Facts = {
  method: "password",
  age: 7200,
  weekday: 3,
  time: 12 * 60,
  proof: false,
  granted: true,
};
/** In the form that the login service sends. */
export function questionFor(
  place: { kind: string; application: string; key: string },
  action: string,
  facts: Facts,
): Question {
  const { method, age, weekday, time, proof, granted, ...known } = facts;
  const sources: Record<string, Record<string, Value>> = {};
  for (const [id, value] of Object.entries(known)) {
    const [source = "", fact = ""] = id.split(".");
    if (value !== undefined) sources[source] = { ...sources[source], [fact]: value };
  }
  return {
    resource: place,
    action,
    actionsHere: granted ? [action] : [],
    boundProof: proof === true,
    signals: {
      now: new Date(NOW).toISOString(),
      local: {
        weekday: Number(weekday),
        hour: Math.floor(Number(time) / 60),
        minute: Number(time) % 60,
        zone: "UTC",
      },
      signIn: {
        method: method === "passkey" ? "passkey" : "password",
        time: new Date(NOW - Number(age) * 1000).toISOString(),
      },
      ...(sources as Record<string, Record<string, string>>),
    },
  };
}
