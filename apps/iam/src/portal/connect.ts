import { html } from "hono/html";
import { type Config, configProblems, enabledMethods } from "../config.ts";
import { checkCatalog } from "../registry.ts";
import { card, portalPage, type Signed } from "./layout.ts";

export interface Answers {
  name: string;
  clientId: string;
  callback: string;
  launch: string;
  idleMinutes: number;
  /** Whether the application sends one. */
  nonce: boolean;
}
type Problems = Partial<Record<keyof Answers, string>>;
const IDLE: [number, string][] = [
  [15, "15 minutes"],
  [30, "30 minutes"],
  [60, "1 hour"],
  [240, "4 hours"],
  [480, "8 hours"],
];
export function answersOf(given: (name: string) => string | undefined): Answers {
  const typed = (name: string) => (given(name) ?? "").trim().slice(0, 500);
  const idle = Number(typed("idle"));
  return {
    name: typed("name"),
    clientId: typed("id"),
    callback: typed("callback"),
    launch: typed("launch"),
    idleMinutes: IDLE.some(([known]) => known === idle) ? idle : 30,
    nonce: typed("nonce") !== "none",
  };
}
const queryOf = ({ name, clientId, callback, launch, idleMinutes, nonce }: Answers) =>
  new URLSearchParams({
    ...{ name, id: clientId, callback, launch, idle: `${idleMinutes}` },
    ...(nonce ? {} : { nonce: "none" }),
  });

const settingsOf = ({ name, clientId, callback, launch, idleMinutes, nonce }: Answers) => ({
  client: {
    clientId,
    serviceIdentity: clientId,
    callbacks: [callback],
    ...(launch ? { launch } : {}),
  },
  entry: {
    clientId,
    name,
    policy: { idleMinutes, methods: ["passkey"] },
    nonce: nonce ? "required" : "optional",
    resources: [],
    actions: {},
  },
});
const FIELDS: Record<string, keyof Answers> = {
  clientId: "clientId",
  serviceIdentity: "clientId",
  callbacks: "callback",
  launch: "launch",
  name: "name",
};
const TEXTS: Partial<Record<keyof Answers, string>> = {
  name: "Give it a name of at most 200 characters.",
  clientId:
    "Use small letters, digits and hyphens, at most 63, and begin and end with a letter or digit. Another application or a part of this service may have it already.",
};
/** The same checks as of a deployment, with this application beside those that are there. */
export function problemsWith(config: Config, answers: Answers, taken: boolean): Problems {
  const { client, entry } = settingsOf(answers);
  const index = config.clients.length;
  const found = [
    ...configProblems({ ...config, clients: [...config.clients, client] })
      .filter(({ path }) => path[0] === "clients" && path[1] === index)
      .map(({ path, message }) => ({ path: path.slice(2), message })),
    ...checkCatalog(
      [{ clientId: answers.clientId, state: "enabled" }],
      [entry],
      enabledMethods(config),
    ).problems,
  ];
  const problems: Problems = {};
  for (const { path, message } of found) {
    const field = FIELDS[String(path[0])] ?? "clientId";
    problems[field] ??=
      TEXTS[field] ??
      `This ${message}.`
        .replace("This duplicate", "This is a duplicate")
        .replace("This callback", "This is a callback");
  }
  // The chart uses it in names that must not end so.
  if (answers.clientId.endsWith("-") && TEXTS.clientId) problems.clientId = TEXTS.clientId;
  if (taken) problems.clientId = "This client ID is in use, or was once. Choose another one.";
  return problems;
}

/** Words that YAML reads as something else than text. */
const ODD = /^(true|false|yes|no|on|off|y|n|null)$/;
const word = (text: string) =>
  /^[a-z][a-z0-9-]*$/.test(text) && !ODD.test(text) ? text : JSON.stringify(text);
export function fileFor({ name, clientId, callback, launch, idleMinutes, nonce }: Answers): string {
  return [
    "applications:",
    `  ${word(clientId)}:`,
    `    serviceIdentity: ${word(clientId)}`,
    `    name: ${JSON.stringify(name)}`,
    `    callbacks: [${JSON.stringify(callback)}]`,
    ...(launch ? [`    launch: ${JSON.stringify(launch)}`] : []),
    `    policy: { idleMinutes: ${idleMinutes}, methods: [passkey] }`,
    ...(nonce ? [] : ["    nonce: optional"]),
    "",
  ].join("\n");
}

export const connectPage = (shell: Signed, answers: Answers, problems: Problems) => {
  const field = (
    id: string,
    key: "name" | "clientId" | "callback" | "launch",
    label: string,
    hint: string,
    isNeeded = true,
  ) => {
    const problem = problems[key];
    const about = [hint && `${id}-hint`, problem && `${id}-problem`].filter(Boolean).join(" ");
    return html`<label for="${id}">${label}</label>
      <input id="${id}" name="${id}" value="${answers[key]}" maxlength="500" autocomplete="off" spellcheck="false" ${isNeeded ? "required" : ""} ${about ? html`aria-describedby="${about}"` : ""} ${problem ? html`aria-invalid="true"` : ""} />
      ${problem ? html`<p class="problem" id="${id}-problem">${problem}</p>` : ""}
      ${hint ? html`<p class="hint" id="${id}-hint">${hint}</p>` : ""}`;
  };
  return portalPage(
    shell,
    {
      title: "Connect an application",
      section: "applications",
      inside: true,
      about: "Step 1 of 2. This writes a file for you to deploy. Nothing is changed or saved here.",
    },
    html`<section class="card narrow pad"><form action="/connect/file">
      ${Object.keys(problems).length > 0 ? html`<p class="problem" role="alert">Something has to be corrected.</p>` : ""}
      ${field("name", "name", "Name people see", "")}
      ${field("id", "clientId", "Client ID", "A short name in small letters. It can never change.")}
      ${field("callback", "callback", "Where the application takes people back after signing in", "The application's guide calls this a callback or redirect address. It has to match exactly.")}
      ${field("launch", "launch", "Where people open it (optional)", "On the same host. Without it people see the application, but no link.", false)}
      <label for="idle">End a session after this long without use</label>
      <select id="idle" name="idle">${IDLE.map(([value, text]) => html`<option value="${value}" ${value === answers.idleMinutes ? "selected" : ""}>${text}</option>`)}</select>
      <details class="advanced" ${answers.nonce ? "" : "open"}><summary>Advanced</summary>
        <label class="check"><input type="checkbox" name="nonce" value="none" ${answers.nonce ? "" : "checked"} /> The application sends no nonce</label>
        <p class="hint">Only if its guide or an error message says so. It weakens one protection.</p></details>
      <button>Write the file</button>
    </form></section>`,
  );
};

export const filePage = (shell: Signed, answers: Answers, issuer: string) => {
  const { clientId } = answers;
  const query = queryOf(answers);
  return portalPage(
    shell,
    {
      title: "Your file is ready",
      section: "applications",
      inside: true,
      about: "Step 2 of 2. The application is not connected until all of this is done.",
      actions: html`<div class="actions"><a class="button quiet" href="/connect?${query}">Change the answers</a>
        <a class="button" href="/connect/download?${query}">Download</a></div>`,
    },
    html`${card("file", "Proposed file", html`<pre class="file" tabindex="0">${fileFor(answers)}</pre>`)}
    ${card(
      "deploy",
      "Deploy it",
      html`<ol class="commands">
        <li><strong>Save the file</strong> as <code>applications/${clientId}.yaml</code> in your installation folder, then check it.<pre tabindex="0">ssoctl config validate ../installation --chart deploy/helm/gatelodge</pre></li>
        <li><strong>Make a client secret</strong> and load it into the cluster. You also give it to the application. It never passes through this page.<pre tabindex="0">ssoctl app secret ${clientId} ../${clientId}-secret.yaml
kubectl -n gatelodge patch secret gatelodge-clients --patch-file ../${clientId}-secret.yaml</pre></li>
        <li><strong>Upgrade</strong> with the files of all your applications, this one included.</li>
        <li><strong>Register it.</strong> This shows what will change and asks first. The application then appears under Applications.<pre tabindex="0">ssoctl app apply</pre></li>
        <li><strong>Set up the application</strong> with its client ID, its secret and the issuer <code>${issuer}</code>. Then <a href="/groups">give a group access</a>.</li>
      </ol>
      <p class="note">The commands assume the namespace <code>gatelodge</code>. The guide is docs/getting-started/first-application.md, and docs/administration/applications.md has every setting.</p>`,
    )}`,
  );
};
