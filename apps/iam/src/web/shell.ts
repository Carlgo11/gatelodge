import { html } from "hono/html";
import { type Brand, PROJECT } from "./branding.ts";

export type Content = ReturnType<typeof html>;
/** The database also has dates that a browser does not, and gives some of them as a number. */
const isShown = (date: Date) => date instanceof Date && /^\d{4}$/.test(`${date.getUTCFullYear()}`);
export const when = (date: Date | null) => {
  if (!date) return "Never";
  if (!isShown(date)) return "Unknown";
  const text = date.toISOString();
  return html`<time datetime="${text}">${text.slice(0, 16).replace("T", " ")} UTC</time>`;
};
/** For a field, which stays empty where there is no such date. */
export const inputTime = (date: Date | null) =>
  date && isShown(date) ? date.toISOString().slice(0, 16) : "";
/** A small number as a word. */
export const counted = (number: number) =>
  ["zero", "one", "two", "three", "four", "five"][number] ?? String(number);
/** One line of a `<dl class="facts">`. */
export const fact = (name: string, value: Content | string) =>
  html`<div><dt>${name}</dt><dd>${value}</dd></div>`;

/** Its stylesheet and script. The last is the policy workspace, a program of its own. */
type Look = "app" | "portal" | "workspace";
export interface Shell {
  brand: Brand;
  csrf: string;
}
/** The house and the G of icon.svg, in the colors of the page. */
const house = html`<svg viewBox="9 7 46 48" fill="none" stroke="currentColor" stroke-width="8" stroke-linejoin="round"><path d="M48 25 32 13 16 25v25h32V36H34" /></svg>`;
/** The device decides between two logos, unless the appearance is fixed. */
const logo = ({ at, name, appearance, logoDark }: Brand) => {
  const image = html`<img src="${at}/${logoDark && appearance === "dark" ? "logo-dark" : "logo"}" alt="${name}" />`;
  return logoDark && appearance === "auto"
    ? html`<picture><source srcset="${at}/logo-dark" media="(prefers-color-scheme: dark)" />${image}</picture>`
    : image;
};
export const mark = (brand: Brand) =>
  brand.logo
    ? logo(brand)
    : html`<span aria-hidden="true">${brand.name === PROJECT ? house : [...brand.name][0]}</span><strong>${brand.name}</strong>`;
/** At the foot of a page that carries somebody else's name. */
export const attribution = html`<p class="attribution"><span aria-hidden="true">${house}</span>${PROJECT}</p>`;
/** What every page needs, whatever it looks like. */
export const documentOf = (
  { brand, csrf }: Shell,
  title: string,
  { style, script }: { style: Look; script?: Look },
  body: Content,
) => html`<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <meta name="csrf" content="${csrf}" />
    <title>${title} | ${brand.name}</title>
    <link rel="icon" href="${brand.at}/icon" />
    <link rel="stylesheet" href="/assets/base.css" />
    <link rel="stylesheet" href="/assets/${style}.css" />
    <link rel="stylesheet" href="${brand.at}/brand.css" />
    ${script ? html`<script type="module" src="/assets/${script}.js"></script>` : ""}
  </head>
  <body>${body}</body>
</html>`;
/** The script writes here. It needs a script to work at all. */
export const outcome = html`<p id="status" role="status" aria-live="polite"></p>
  <noscript><p class="error">This page needs JavaScript. Turn it on for this site and reload.</p></noscript>`;
