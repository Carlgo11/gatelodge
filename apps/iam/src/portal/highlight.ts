import { raw } from "hono/html";

const PARTS =
  /(?<comment>(?<!\S)#[^\r\n]*)|(?<text>(?<![^\s[{(,:])(?:"(?:\\[\s\S]|[^"\\])*"|'(?:[^']|'')*'))|(?<key>(?<=^[ -]*|[{,] ?)[\w.-]+(?=\s*:(?:\s|$)))|(?<number>(?<![\w.:/-])\d+(?:\.\d+)?(?![\w.:/-]))/gm;
const ESCAPES: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
  // As a character it would become a line feed in the page.
  "\r": "&#13;",
};
const escaped = (text: string) => text.replace(/[&<>"'\r]/g, (letter) => ESCAPES[letter] ?? "");

/**
 * A file with colors and a mark for each line. The text in the page stays exactly the file. This is
 * no parser: what could be a comment inside quotes, or the other way round, gets no color.
 */
export function highlighted(source: string) {
  let markup = "";
  let end = 0;
  for (const { index, 0: part, groups = {} } of source.matchAll(PARTS)) {
    const [type] = Object.entries(groups).find(([, found]) => found !== undefined) ?? [];
    const isUnclear = type === "text" && /\n|\s#/.test(part);
    markup += escaped(source.slice(end, index));
    markup += isUnclear ? escaped(part) : `<span class="${type}">${escaped(part)}</span>`;
    end = index + part.length;
  }
  markup += escaped(source.slice(end));
  // Nothing colored has a line feed in it, so each line is complete.
  return raw(markup.replace(/[^\n]*\n|[^\n]+$/g, (line) => `<span class="line">${line}</span>`));
}
