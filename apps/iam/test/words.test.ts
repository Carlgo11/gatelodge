import { expect, test } from "bun:test";
import { eventName, eventsNamed } from "../src/portal/words.ts";

test("A03 a search finds events by the words on the page", () => {
  expect(eventsNamed("added to a")).toEqual(["membership.added"]);
  expect(eventsNamed(" SUSPENDED ")).toEqual(["principal.suspended"]);
  expect(eventsNamed("no such words")).toEqual([]);
  expect(eventName("something.new")).toBe("Something new");
});
