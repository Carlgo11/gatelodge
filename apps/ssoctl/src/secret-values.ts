/** These name a Secret. Its contents do not belong there. */
const REFERENCES = /^(secrets\.\w+|database\.caSecret|edge\.tlsSecret)$/;
/** Digests and other long values that are meant to be there. */
const KNOWN = [
  /^(image\.digest|images\.\w+)$/,
  /^policies\.(version|files\.)/,
  /^branding\.logo(Dark)?\.data$/,
];
const NAMES = /passw(or)?d|passphrase|secret|token|private.?key|credential|api.?key|^dsn$/i;
const SHAPES = [
  /-----BEGIN [A-Z ]*PRIVATE KEY/,
  // A password in an address.
  /:\/\/[^\s/:@]*:[^\s/@]+@/,
  /^(gh[pousr]_|github_pat_|glpat-|xox[abp]-|AKIA|eyJ)/,
];
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
/** Letters and digits without an end: nobody writes that by hand. Names have parts. */
const random = (text: string) =>
  !UUID.test(text) &&
  ((/^[\w+/=-]{24,}$/.test(text) && [/\d/, /[a-z]/, /[A-Z]/].every((some) => some.test(text))) ||
    (/^\S+$/.test(text) &&
      text.split(/[-/_.]/).some((part) => /^(?=.*\d)(?=.*[a-z])[a-z0-9]{20,}$/i.test(part))));

/** A guess. It finds common mistakes and cannot find every secret. */
export function looksSecret(path: string[], value: unknown): boolean {
  if (Array.isArray(value) || (typeof value === "object" && value !== null))
    return Object.entries(value).some(([key, inner]) => looksSecret([...path, key], inner));
  if (typeof value !== "string" || value === "") return false;
  if (SHAPES.some((shape) => shape.test(value))) return true;
  const place = path.join(".");
  if (KNOWN.some((known) => known.test(place))) return false;
  if (REFERENCES.test(place)) return random(value);
  return NAMES.test(path.at(-1) ?? "") || random(value);
}
