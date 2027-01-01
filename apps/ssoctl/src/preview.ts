import { join } from "node:path";
import type { z } from "zod";
import app from "../../iam/src/web/app.css" with { type: "text" };
import base from "../../iam/src/web/base.css" with { type: "text" };
import { type Brand, type brandingSchema, loadBrands } from "../../iam/src/web/branding.ts";
import { latin, latinExt } from "../../iam/src/web/fonts.ts";
import { appsPage } from "../../iam/src/web/home.ts";
import { offered } from "../../iam/src/web/methods.ts";
import { errorPage, invitationPage, loginPage } from "../../iam/src/web/pages.ts";
import portal from "../../iam/src/web/portal.css" with { type: "text" };

type Branding = z.infer<typeof brandingSchema>;
const ENDINGS: Record<string, string> = {
  "image/svg+xml": ".svg",
  "image/png": ".png",
  "image/webp": ".webp",
};
const PAGES = { "sign-in": "Sign-in", enroll: "Invitation", error: "Error", apps: "My apps" };
const APPS = ["Calendar", "Handbook", "Invoices"].map((name) => ({
  ...{ clientId: name, name },
  rights: [],
  claims: {},
}));

const imagesOf = ({ logo, logoDark, icon, background }: Brand) =>
  Object.entries({ logo, "logo-dark": logoDark, icon, background }).flatMap(([name, image]) =>
    image ? [{ name, image, ending: ENDINGS[image.type] ?? "" }] : [],
  );

/** The service's own pages and styles, as files. Nothing in them runs, sends or leads anywhere. */
async function writeScheme(branding: Branding, scheme: "light" | "dark", folder: string) {
  const fixed = <T extends string | undefined>(one: T) => (one === "auto" ? scheme : one);
  const { signIn, apps, problems } = await loadBrands({
    ...branding,
    appearance: fixed(branding.appearance),
    apps: { ...branding.apps, appearance: fixed(branding.apps.appearance) },
  });
  const write = (name: string, content: string | Uint8Array | Blob) =>
    Bun.write(join(folder, name), content);
  const styles = { base, app, portal };
  for (const [name, css] of Object.entries(styles))
    await write(`assets/${name}.css`, css.replaceAll("/assets/", ""));
  await write("assets/latin.woff2", await Bun.file(latin).bytes());
  await write("assets/latin-ext.woff2", await Bun.file(latinExt).bytes());
  for (const brand of [signIn, apps]) {
    const at = brand.at.slice(1);
    const images = imagesOf(brand);
    for (const { name, image, ending } of images) await write(`${at}/${name}${ending}`, image.body);
    const background = images.find(({ name }) => name === "background");
    const css = brand.css.replace(
      `${brand.at}/background`,
      `background${background?.ending ?? ""}`,
    );
    await write(`${at}/brand.css`, css);
  }
  const shell = { brand: signIn, csrf: "" };
  const person = { id: "", name: "Kim Lund", email: "kim@example.org" };
  const home = { ...shell, brand: apps, person, portal: null, login: "", profile: true };
  const pages: Record<keyof typeof PAGES, unknown> = {
    "sign-in": await loginPage(shell, {
      methods: offered(["passkey"], ["passkey"]),
      application: "Handbook",
    }),
    enroll: await invitationPage(shell),
    error: await errorPage(signIn, "00000000-0000-4000-8000-000000000000", "application_closed"),
    apps: await appsPage(home, APPS, () => "#"),
  };
  for (const [name, page] of Object.entries(pages)) {
    let text = String(page)
      .replace(/<script.*?<\/script>|<noscript>.*?<\/noscript>/gs, "")
      .replace(/(<a [^>]*?href=)"[^"]*"/g, '$1"#"');
    for (const brand of [signIn, apps])
      for (const { name: image, ending } of imagesOf(brand))
        text = text.replaceAll(`"${brand.at}/${image}"`, `"${brand.at}/${image}${ending}"`);
    await write(`${name}.html`, text.replaceAll('"/assets/', '"assets/'));
  }
  return problems;
}

/** Writes the pages for light and dark devices, and one that shows all of them. */
export async function writePreview(branding: Branding, folder: string): Promise<string[]> {
  const problems: string[] = [];
  for (const scheme of ["light", "dark"] as const)
    problems.push(...(await writeScheme(branding, scheme, join(folder, scheme))));
  const frame = (scheme: string, page: string, kind: string) =>
    `<iframe class="${kind}" title="${scheme}, ${kind}" src="${scheme}/${page}.html" sandbox="allow-same-origin" loading="lazy"></iframe>`;
  const shown = Object.entries(PAGES).map(
    ([page, title]) =>
      `<h2>${title}</h2>${["light", "dark"].map((scheme) => `<h3>On a ${scheme} device</h3><div>${frame(scheme, page, "wide")}${frame(scheme, page, "phone")}</div>`).join("")}`,
  );
  await Bun.write(
    join(folder, "index.html"),
    `<!doctype html>
<html lang="en">
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Branding preview</title>
<style>
  body { margin: 2rem; font: 1rem/1.5 system-ui, sans-serif; color-scheme: light dark; }
  div { display: flex; gap: 1.5rem; overflow-x: auto; }
  iframe { flex: none; height: 46rem; border: 1px solid #888; border-radius: 0.5rem; }
  .wide { width: 72rem; }
  .phone { width: 24.4rem; }
</style>
<h1>Branding preview</h1>
<p>Made-up people and apps. Nothing here works. Administration is not shown, because it always looks like Gatelodge.</p>
${shown.join("\n")}
</html>
`,
  );
  return [...new Set(problems)];
}
