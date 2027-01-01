// Used by the services and in the browser, so it imports nothing.
/** Control characters, broken Unicode and characters that reorder text or can't be seen. */
const MISLEADING =
  /[\p{Cc}\p{Cs}\p{Zl}\p{Zp}\p{Bidi_Control}\p{Default_Ignorable_Code_Point}\u2800\ufff9-\ufffb]/u;
/** These only choose how the emoji before them looks. */
const EMOJI_STYLE = /(\p{Extended_Pictographic})[\ufe0e\ufe0f]/gu;

/** A name must not mislead its reader. */
export const isPlain = (value: string) => !MISLEADING.test(value.replace(EMOJI_STYLE, "$1"));
/** The same for free text, which may hold the joiners that some languages and emoji need. */
export const isReadable = (value: string) =>
  value.isWellFormed() && isPlain(value.replace(/[\u200c\u200d]/g, ""));
/** For a message that quotes something nobody checked, so that it cannot forge a line of a log. */
export const defused = (value: string) =>
  Array.from(value, (letter) => (isPlain(letter) ? letter : "?")).join("");
