// What the operator program asks for at a terminal. Each answer is checked when it is given, so that
// nobody answers the rest in vain. The change itself checks everything again.
import { canonicalEmail, fits, isEmail, LENGTHS } from "./enrollment.ts";
import { Refused } from "./runtime.ts";

/** What is wrong with an answer, or null. */
type Mistake = (answer: string) => string | null;
const between =
  (limits: readonly [number, number]): Mistake =>
  (answer) =>
    fits(answer, limits)
      ? null
      : `That has ${answer.length} characters. It needs ${limits[0]} to ${limits[1]}.`;
const email: Mistake = (answer) =>
  isEmail(canonicalEmail(answer)) ? null : "That is not an email address.";
export const MISTAKES = {
  email,
  name: between(LENGTHS.name),
  reason: between(LENGTHS.reason),
  /** One of these owners. */
  ownerIn:
    (addresses: string[]): Mistake =>
    (answer) =>
      email(answer) ??
      (addresses.includes(canonicalEmail(answer)) ? null : "No owner here has that address."),
};

/** So often nothing in a row is taken for the end of the input. */
const ENOUGH = 3;
/** Asks again until the answer is right. A question reads Enter alone and the end of the input alike. */
export const asking =
  (read: (question: string) => string | null, say: (line: string) => void) =>
  (question: string, mistake: Mistake): string => {
    for (let empty = 0; ; ) {
      const answer = read(question)?.trim() ?? "";
      empty = answer === "" ? empty + 1 : 0;
      const wrong = mistake(answer);
      if (wrong === null) return answer;
      say(wrong);
      if (empty === ENOUGH) throw new Refused("invalid_input");
    }
  };
