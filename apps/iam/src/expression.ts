// The conditions in policies are written in CEL. This reads the part of it that has only one meaning,
// for the words on the Policies page and for the check of what a policy may rely on.

/** So that no expression takes long. */
const MAX_EXPRESSION = 2000;

export interface Token {
  type: "text" | "path" | "number" | "sign";
  /** For a text what is between the quotes, otherwise as written. */
  value: string;
  start: number;
  end: number;
}
/** Null for anything but plain CEL. Escapes, comments, "?" and ":" are left out on purpose. */
export function tokensOf(source: string): Token[] | null {
  if (source.length > MAX_EXPRESSION || /"""|'''/.test(source)) return null;
  const next =
    /[ \t\r\n]*(?:"([^"\\\r\n]*)"|'([^'\\\r\n]*)'|([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)|(0|[1-9]\d*)|(&&|\|\||[=!<>]=|[<>()[\].,!+*%-]))/y;
  const tokens: Token[] = [];
  const open: string[] = [];
  const trimmed = source.replace(/[ \t\r\n]+$/, "");
  while (next.lastIndex < trimmed.length) {
    const from = next.lastIndex;
    const found = next.exec(trimmed);
    if (!found) return null;
    const [all, double, single, path, number, sign = ""] = found;
    const type =
      path !== undefined ? "path" : number !== undefined ? "number" : sign ? "sign" : "text";
    const start = from + all.length - all.trimStart().length;
    const value = double ?? single ?? path ?? number ?? sign;
    tokens.push({ type, value, start, end: next.lastIndex });
    if (sign === "(") open.push(")");
    if (sign === "[") open.push("]");
    if ((sign === ")" || sign === "]") && open.pop() !== sign) return null;
  }
  return open.length > 0 ? null : tokens;
}

/** The parts between an operator that is not inside brackets. */
export function split(tokens: Token[], operator: string): Token[][] {
  const parts: Token[][] = [[]];
  let depth = 0;
  for (const token of tokens) {
    const sign = token.type === "sign" ? token.value : "";
    if (sign === "(" || sign === "[") depth++;
    if (sign === ")" || sign === "]") depth--;
    if (sign === operator && depth === 0) parts.push([]);
    else parts.at(-1)?.push(token);
  }
  return parts;
}
/** Without brackets that surround all of it. */
export function unwrap(tokens: Token[]): Token[] {
  let depth = 0;
  for (const [i, { type, value }] of tokens.entries()) {
    if (type === "sign" && value === "(") depth++;
    if (type === "sign" && value === ")") depth--;
    // The first bracket closes here, or there is none.
    if (depth === 0) return i > 0 && i === tokens.length - 1 ? unwrap(tokens.slice(1, -1)) : tokens;
  }
  return tokens;
}
