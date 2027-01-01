import { html } from "hono/html";
import type { NoPolicies, PolicyReport } from "../policies.ts";
import { fact, when } from "../web/shell.ts";
import { card, portalPage, row, type Signed } from "./layout.ts";
import { shortVersion } from "./words.ts";

/** Settings that anyone who signs in could find out. Nothing about the private network belongs here. */
export interface Installation {
  login: string;
  issuer: string;
  passwords: boolean;
  sessions: { absoluteMinutes: number; idleMinutes: number };
  /** How many an owner needs. */
  ownerPasskeys: number;
}
const lasting = (minutes: number) => {
  const [count, unit] = minutes % 60 === 0 ? [minutes / 60, "hour"] : [minutes, "minute"];
  return `${count} ${unit}${count === 1 ? "" : "s"}`;
};

/** The same wherever facts are shown, so that a missing one is not taken for a good one. */
export const unknownHere = card(
  "unknown",
  "Not checked here",
  html`<ul>
            ${row("", "Certificates, versions and running services", html`Run <code>ssoctl status</code> where you manage the installation`)}
            ${row("", "Backups", "This service doesn't know whether any exist")}
          </ul>`,
);

export const systemPage = (
  shell: Signed,
  { login, issuer, passwords, sessions, ownerPasskeys }: Installation,
  policies: PolicyReport | NoPolicies,
) =>
  portalPage(
    shell,
    {
      title: "System information",
      section: "system",
      about: "Read only. An operator changes these in the installation folder.",
    },
    html`<div class="columns">
      <div>
        ${card(
          "sign-in",
          "Sign-in",
          html`<dl class="facts pad">
              ${shell.organization ? fact("Organization", shell.organization) : ""}
              ${fact("People sign in at", html`<code>${login}</code>`)}
              ${fact("Issuer, for applications", html`<code>${issuer}</code>`)}
              ${fact("Passwords with a code", passwords ? "On" : "Off")}
              ${fact("Passkeys an owner needs", `${ownerPasskeys}`)}
              ${fact("A sign-in lasts at most", lasting(sessions.absoluteMinutes))}
              ${fact("And without use", lasting(sessions.idleMinutes))}
            </dl>
            <p class="note">Each application has limits of its own.</p>`,
        )}
        ${card(
          "policies",
          "Policies",
          html`<dl class="facts pad">
              ${
                "problem" in policies
                  ? fact("Files", "Wrong")
                  : html`${fact("Expected version", html`<code>${shortVersion(policies.revision)}</code>`)}
                    ${fact("Last answered", policies.answeredAt ? when(policies.answeredAt) : "Not since the start")}`
              }
            </dl>
            <p class="note"><a href="/policies">See the policies</a></p>`,
        )}
      </div>
      <div>
        ${unknownHere}
      </div>
    </div>`,
  );
