import { mkdir, open } from "node:fs/promises";
import { join } from "node:path";
import application from "../../../policies/application.yaml" with { type: "text" };
import applicationTest from "../../../policies/application_test.yaml" with { type: "text" };
import project from "../../../policies/project.yaml" with { type: "text" };
import projectTest from "../../../policies/project_test.yaml" with { type: "text" };
import role from "../../../policies/role.yaml" with { type: "text" };
import roleTest from "../../../policies/role_test.yaml" with { type: "text" };
import type { Outcome } from "./findings.ts";
import { MAIN } from "./folder.ts";
import { EXIT } from "./terminal.ts";

const FILES = {
  "README.md": `# An installation of Gatelodge

This version is in early development, not audited, and not for production.

| Place | What it is |
|---|---|
| ${MAIN} | Ordinary settings of the Helm chart |
| applications/ | One file for each application |
| profiles/ | Only what differs, for example for a second installation |
| policies/ | Your own policies. Empty: those of the project apply |
| policies/tests/ | Tests of your policies, named ..._test.yaml |
| branding/ | logo.png, logo.webp or logo.svg, and logo-dark for dark pages |
| generated/ | Made by ssoctl from policies/ and branding/. Never edit it, but keep it in Git |

Later files win: ${MAIN}, applications, generated, then one profile. Passwords and keys never
belong here. "ssoctl secrets create" makes them, and only outside this folder.

    ssoctl config validate .       # with --chart FOLDER if you built ssoctl yourself
`,
  [MAIN]: `# Settings of this installation. Everything the chart knows is in its values.yaml.
# Fill in what is empty, then run: ssoctl config validate

# Three different names. Passkeys belong to the login host and do not follow you to another one, and
# no other site may sit below it.
hosts:
  issuer: ""
  login: ""
  admin: ""

database:
  # The name in the server's certificate.
  host: ""
  # The Secret with the CA of that certificate, in ca.crt.
  caSecret: database-ca
  # Where that name leads. Nothing else is reachable: [{ ipBlock: { cidr: 192.0.2.10/32 } }]
  peers: []

edge:
  # The Secret with the certificate browsers see. It has to cover the three hosts.
  tlsSecret: public-tls

# A released chart names its image already. Otherwise give the one you built.
# image:
#   repository: registry.example.com/gatelodge
#   digest: sha256:...
`,
  "applications/example.yaml": `# Copy this file for each application, and take the "# " away. The name of the file means nothing.
# applications:
#   # The client ID. It cannot be changed later.
#   wiki:
#     # The name in its certificate, in small letters.
#     serviceIdentity: wiki
#     name: Wiki
#     # Exactly where the application takes people back after signing in.
#     callbacks: [https://wiki.example.com/auth/callback]
#     # Where people open it.
#     launch: https://wiki.example.com/
`,
  "profiles/example.yaml": `# Only what differs from the other files. Used with --profile example.
# hosts:
#   issuer: issuer.staging.example.com
#   login: id.staging.example.com
#   admin: admin.staging.example.com
`,
};
const POLICIES = {
  "policies/application.yaml": application,
  "policies/project.yaml": project,
  "policies/role.yaml": role,
  "policies/tests/application_test.yaml": applicationTest,
  "policies/tests/project_test.yaml": projectTest,
  "policies/tests/role_test.yaml": roleTest,
};
const FOLDERS = ["applications", "profiles", "policies/tests", "branding", "generated"];

/** Makes what is missing and leaves alone what is there. */
export async function init(folder: string, withPolicies: boolean): Promise<Outcome> {
  const made: string[] = [];
  const kept: string[] = [];
  for (const name of FOLDERS) await mkdir(join(folder, name), { recursive: true });
  for (const [name, text] of Object.entries({ ...FILES, ...(withPolicies ? POLICIES : {}) })) {
    try {
      const file = await open(join(folder, name), "wx", 0o644);
      await file.writeFile(text).finally(() => file.close());
      made.push(name);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      kept.push(name);
    }
  }
  return {
    exit: EXIT.done,
    lines: [
      ...made.map((name) => `Made ${name}`),
      ...kept.map((name) => `Kept ${name}, which was there`),
      `Next: fill in ${MAIN}, then run ssoctl config validate`,
      ...(withPolicies ? ["Pack the policies with ssoctl policy pack --name office_1"] : []),
    ],
    data: { made, kept },
  };
}
