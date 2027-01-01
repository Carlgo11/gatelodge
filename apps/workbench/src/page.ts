import { html } from "hono/html";
import type { Brand } from "../../iam/src/web/branding.ts";
import { type Content, documentOf, mark, outcome } from "../../iam/src/web/shell.ts";

// The frame. Everything about a draft is put into it by the browser, as text and never as markup.

const TITLE = "Policy workspace";
const frame = (brand: Brand, csrf: string, body: Content) =>
  documentOf(
    { brand, csrf },
    TITLE,
    csrf ? { style: "workspace", script: "workspace" } : { style: "workspace" },
    body,
  );
const top = (brand: Brand, end: Content | string = "") =>
  html`<header><a class="brand" href="/">${mark(brand)}</a><span class="place-name">${TITLE}</span>${end}</header>`;

export const signInPage = (brand: Brand, problem = "") =>
  frame(
    brand,
    "",
    html`${top(brand)}<main class="narrow">
      <h1>${TITLE}</h1>
      ${problem ? html`<p class="error" role="alert">${problem}</p>` : ""}
      <p>Write and try policies here. Nothing in it changes the ones in use.</p>
      <p><a class="main" href="/auth/login">Sign in</a></p>
    </main>`,
  );

const tool = (id: string, text: string, look = "") =>
  html`<button type="button" id="${id}" class="${look}">${text}</button>`;
export const workspacePage = (brand: Brand, csrf: string) =>
  frame(
    brand,
    csrf,
    html`${top(brand, tool("sign-out", "Sign out", "quiet"))}<main>
      <div class="title">
        <div><h1>${TITLE}</h1><p><strong class="proposed">Proposed</strong> Only in this page until you export it.</p></div>
        <div class="tools">
          ${tool("import", "Import files")}${tool("compare", "Compare")}${tool("source", "Source")}${tool("export", "Export", "main")}
        </div>
      </div>
      <input type="file" id="files" multiple accept=".yaml" hidden />
      <input type="file" id="others" multiple accept=".yaml" hidden />
      ${outcome}
      <div id="expired" class="warning" role="alert" hidden>
        <p>Your sign-in has ended. Your draft is still here. <a href="/auth/login" target="_blank">Sign in in another tab</a>, then go on.</p>
      </div>
      <div class="columns">
        <section aria-labelledby="rules-title"><h2 id="rules-title">Rules</h2><div id="rules"></div></section>
        <aside>
          <section class="card" aria-labelledby="try-title"><h2 id="try-title">Try a request</h2><div id="try"></div></section>
          <section class="card" aria-labelledby="cases-title"><h2 id="cases-title">Test cases</h2><div id="cases"></div></section>
        </aside>
      </div>
      <dialog id="dialog" aria-labelledby="dialog-title"></dialog>
    </main>`,
  );
