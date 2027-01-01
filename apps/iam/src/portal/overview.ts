import { html } from "hono/html";
import type { Difference, Overview } from "../directory.ts";
import { type Content, fact, when } from "../web/shell.ts";
import { card, face, portalPage, row, type Signed, square } from "./layout.ts";
import { reportOf } from "./needs.ts";
import { counted, none } from "./pages.ts";
import { unknownHere } from "./system.ts";
import { eventName } from "./words.ts";

interface Shown {
  facts: Overview;
  /** Applications that differ from their files. Null if the files could not be read. */
  differences: Difference[] | null;
  /** In the files, whether registered or not. */
  named: string[];
  /** The steps were put away in this browser. */
  hidden: boolean;
}
const MINUTE = 60_000;
/** Only what is known to be so. What can't be seen from here is never in this list, and never fine. */
function attention(shell: Signed, { facts, differences, named }: Shown, isSetUp: boolean) {
  const rows: Content[] = [];
  const add = (
    picture: Parameters<typeof square>[0],
    what: string,
    why: Content | string,
    end: Content,
  ) => rows.push(row(square(picture), html`<strong>${what}</strong>`, why, end));
  const to = (href: string, text: string) => html`<a class="link" href="${href}">${text}</a>`;
  const profile = to(`${shell.login}/profile`, "Add a spare");
  if (facts.keys < facts.needed)
    add(
      "key",
      "You have fewer passkeys than an owner needs here",
      `You have ${facts.keys} of ${facts.needed}`,
      profile,
    );
  else if (facts.keys < 2 && isSetUp)
    add(
      "key",
      "You have only one passkey",
      "If you lose it, an operator has to restore your account",
      profile,
    );
  const report = reportOf(shell);
  const { answeredAt = null, failedAt = null } = report ?? {};
  if (!report)
    add(
      "code",
      "The policy files are wrong",
      "Nobody can open an application",
      to("/policies", "See why"),
    );
  else {
    if (answeredAt && failedAt && failedAt > answeredAt)
      add(
        "code",
        "The policy service did not answer last time",
        html`At ${when(failedAt)}. Without its answers nobody can open an application`,
        to("/policies", "See the policies"),
      );
    if (!report.answeredAt && facts.at.getTime() - report.startedAt.getTime() > MINUTE)
      add(
        "code",
        "The policy service has not answered",
        "Without its answers nobody can open an application",
        to("/policies", "See the policies"),
      );
    if (report.uncovered.length > 0)
      add(
        "code",
        "Some kinds of access have no policy",
        "Nobody can use them",
        to("/policies", "Which ones"),
      );
  }
  if (facts.sent.failed > 0)
    add(
      "leave",
      `${counted(facts.sent.failed, "sign-out", "sign-outs")} could not be delivered`,
      "Run the operator's retry command",
      to("/audit", "Audit log"),
    );
  for (const { clientId, name, kind } of differences ?? []) {
    const details = to(`/applications/${clientId}/configuration`, "What differs");
    const [what, why, end] = {
      new: ["is not registered yet", "To finish it, run ssoctl app apply", ""],
      apply: ["differs from its settings file", "To finish it, run ssoctl app apply", details],
      stuck: ["differs from its settings file", "Its file asks for what can't be done", details],
      gone: ["was removed for good", "But a file still describes it. It needs a new client ID", ""],
      unfinished: [
        "is closed, but not removed yet",
        `Its access and sessions end with ssoctl app remove ${clientId}`,
        "",
      ],
    }[kind] as [string, string, Content];
    add("apps", `${name} ${what}`, why, end);
  }
  for (const { clientId, name } of facts.applications)
    if (!named.includes(clientId))
      add(
        "apps",
        `${name} is in no settings file`,
        "So it is closed",
        to(`/applications/${clientId}/configuration`, "How to go on"),
      );
  return rows;
}

function steps({ login }: Signed, { done, keys }: Overview) {
  const list: { done: boolean; what: string; about?: Content | string; end?: Content }[] = [
    { done: true, what: "Create your owner account" },
    {
      done: keys > 1,
      what: "Add a spare passkey (recommended)",
      about: "You have one. If you lose it, an operator has to restore your account on the server.",
      end: html`<a class="button quiet" href="${login}/profile">Go to my profile</a>`,
    },
    {
      done: done.application,
      what: "Connect an application",
      about:
        "You describe it in a file and deploy that with the installation. We help you write the file. The last part needs access to the server or cluster.",
      end: html`<a class="button quiet" href="/connect">Connect an application</a>`,
    },
    {
      done: done.group,
      what: "Make a group and give it access",
      about: "Everyone in the group can then ask to open the application.",
      end: html`<a class="button quiet" href="/groups">Go to groups</a>`,
    },
    {
      done: done.person,
      what: "Invite someone into the group",
      about:
        "You get a code to pass on yourself. This service sends no email. It is done once they have set up their account.",
      end: html`<a class="button quiet" href="/invite">Invite someone</a>`,
    },
    {
      done: done.session,
      what: "Try it",
      about: html`Open the application from <a href="${login}/">My apps</a>. It is done once somebody has signed in to it.`,
    },
  ];
  return html`<section class="card" aria-labelledby="start">
    <div class="split"><h2 id="start">Get started</h2><button type="button" class="link" data-steps="hidden">Hide these steps</button></div>
    <ol class="steps">${list.map(
      (step, i) => html`<li class="row">
        <span class="step" ${step.done ? "data-done" : ""}>${step.done ? html`<span class="hidden">Done</span>✓` : i + 1}</span>
        <div class="grow"><strong>${step.what}</strong>${step.done ? "" : html`${step.about ? html`<p>${step.about}</p>` : ""}${step.end ?? ""}`}</div></li>`,
    )}</ol>
  </section>`;
}
const many = (n: number) => (n === 0 ? "None" : n >= 1000 ? "1000 or more" : `${n}`);

export const overviewPage = (shell: Signed, shown: Shown) => {
  const { facts, differences, hidden } = shown;
  const { done, sent, owners, applications } = facts;
  const isSetUp = done.application && done.group && done.person && done.session;
  const starting = !isSetUp && !hidden;
  const rows = attention(shell, shown, !starting);
  const report = reportOf(shell);
  const unlike =
    (differences?.length ?? 0) +
    applications.filter(({ clientId }) => !shown.named.includes(clientId)).length;
  const on = applications.filter(({ enabled }) => enabled).length;
  const off = applications.length - on;
  return portalPage(
    shell,
    {
      title: starting ? `Welcome, ${shell.person.name}` : "Overview",
      section: "overview",
      about: starting ? "A few steps until people can sign in to your first application." : "",
    },
    html`${starting ? steps(shell, facts) : ""}
    <div class="columns">
      <div>
        ${
          rows.length > 0 || !starting
            ? card(
                "attention",
                "Needs attention",
                rows.length > 0
                  ? html`<ul>${rows}</ul>`
                  : none(
                      "Nothing that this service can see. It can't see everything: look at “Not checked here” too.",
                    ),
              )
            : ""
        }
        ${card(
          "recent",
          "Latest changes",
          html`${
            facts.recent.length > 0
              ? html`<ul>${facts.recent.map((event) =>
                  row(
                    face(event.actor),
                    eventName(event.type, event.details),
                    html`${[event.actor, event.target].filter((name, i, all) => name && all.indexOf(name) === i).join(" · ")} · ${when(event.at)}`,
                  ),
                )}</ul>`
              : none("None lately.")
          }<p class="note"><a href="/audit">Audit log</a></p>`,
        )}
      </div>
      <div>
        ${card(
          "known",
          "What this service can see",
          html`<dl class="facts pad">
              ${fact("Policy service", !report ? "Not asked, because the policy files are wrong" : report.answeredAt ? html`Last answered ${when(report.answeredAt)}` : "No answer since the start")}
              ${fact("Connected applications", applications.length === 0 ? "None" : `${on} on${off > 0 ? `, ${off} off` : ""}`)}
              ${fact("Compared with their files", differences === null ? "Not known here" : unlike === 0 ? "The same" : `${unlike} differ`)}
              ${fact("Sign-outs not yet delivered", many(sent.waiting))}
              ${fact("Owners", `${owners}`)}
            </dl>
            <p class="note">As of ${when(facts.at)}. Reload the page to check again. Files are read when the service starts.</p>`,
        )}
        ${unknownHere}
        ${!isSetUp && hidden ? html`<p><button type="button" class="link" data-steps="shown">Show the first steps</button></p>` : ""}
      </div>
    </div>`,
  );
};
