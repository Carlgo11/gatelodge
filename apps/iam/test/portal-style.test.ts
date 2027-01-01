import { expect, test } from "bun:test";
import { contrast } from "../src/web/branding.ts";

const read = (name: string) => Bun.file(new URL(`../src/web/${name}`, import.meta.url)).text();
const both = (css: string, name: string) => {
  const [, light = "", dark = ""] =
    new RegExp(`--${name}: light-dark\\((#[0-9a-f]{6}), (#[0-9a-f]{6})\\)`).exec(css) ?? [];
  return [light, dark] as const;
};
const over = (ground: string, light: string, share: number) =>
  `#${[1, 3, 5]
    .map((at) => {
      const [a, b] = [ground, light].map((hex) => Number.parseInt(hex.slice(at, at + 2), 16));
      return Math.round((a ?? 0) * (1 - share) + (b ?? 0) * share)
        .toString(16)
        .padStart(2, "0");
    })
    .join("")}`;

test("text in the portal can be read on every ground, whatever the organization's colors", async () => {
  const [base, css] = [await read("base.css"), await read("portal.css")];
  const share = Number(/body::before \{\s*opacity: ([0-9.]+)/.exec(css)?.[1]);
  const [ground, ink, quiet, bad] = ["ground", "ink", "quiet"]
    .map((name) => both(base, name))
    .concat([both(css, "bad")]) as [Pair, Pair, Pair, Pair];
  // The worst light behind the page is black on light and white on dark.
  for (const [scheme, light] of [
    [0, "#000000"],
    [1, "#ffffff"],
  ] as const)
    for (const text of [ink, quiet, bad])
      expect(contrast(text[scheme], over(ground[scheme], light, share))).toBeGreaterThanOrEqual(
        4.5,
      );
  for (const name of ["good", "warn", "bad", "calm"])
    for (const scheme of [0, 1] as const)
      expect(
        contrast(both(css, name)[scheme], both(css, `${name}-on`)[scheme]),
        name,
      ).toBeGreaterThanOrEqual(4.5);
  const tints = [...css.matchAll(/\.tint-\d \{\s*background: (#[0-9a-f]{6})/g)];
  expect(tints).toHaveLength(6);
  for (const [, tint = ""] of tints) expect(contrast("#ffffff", tint)).toBeGreaterThanOrEqual(4.5);
});
test("W5-8 text on the card of an application can be read, whatever the color of its brand", async () => {
  const [base, css] = [await read("base.css"), await read("portal.css")];
  const glow = /\n\.glow \{[^}]*\}/.exec(css)?.[0] ?? "";
  const share = Number(/opacity: ([0-9.]+)/.exec(glow)?.[1]);
  expect(share).toBeGreaterThan(0);
  const [pane, ink, quiet] = ["pane-solid", "ink", "quiet"].map((name) => both(base, name)) as [
    Pair,
    Pair,
    Pair,
  ];
  // The worst brand is black on light and white on dark, as strong as it is at the edge.
  for (const [scheme, brand] of [
    [0, "#000000"],
    [1, "#ffffff"],
  ] as const)
    for (const text of [ink, quiet])
      expect(contrast(text[scheme], over(pane[scheme], brand, share))).toBeGreaterThanOrEqual(4.5);
});
type Pair = readonly [string, string];
