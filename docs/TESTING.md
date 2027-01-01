# Testing

Start with a test that fails for the right reason, then make it pass. Test the denied path as well as the allowed one. Use plain tests for rules and clocks, a real PostgreSQL for locking, real Cerbos for policies, and the real issuer with a browser for protocol flows. Never mock the part whose security the test claims to prove.

## Commands

| Command | What it runs | Docker |
|---|---|---|
| `bun run check` | Strict types, lint and formatting | No |
| `bun run test:unit` | Unit tests, with a clock the test controls. Also follows the links in the documentation | No |
| `bun run test:policy` | Compiles the policies with the pinned Cerbos and runs their test cases | Yes |
| `bun run test:cerbos` | Keeps a known fault of the pinned Cerbos on record, and fails when a version behaves differently. Compares the check of expressions with what Cerbos does. Compares the made-up cases of the [policy workspace](administration/policies.md#check-a-change-before-you-pack-it) with its decisions, and runs its image without a network. `SEED=2` makes up other expressions and rules | Yes |
| `bun run test:db` | Domain and HTTP suites on a disposable PostgreSQL, with a fresh database for each test | Yes |
| `bun run test:integration` | Isolated services, migrations, and what each workload may reach | Yes |
| `bun run test:e2e` | How the pinned Hydra behaves, with a stand-in for the login service. Repeat it before changing Hydra's version | Yes |
| `bun run test:login` | Owner bootstrap, passkey replacement and offline recovery in a browser | Yes |
| `bun run test:sso` | Sign-in to two demo applications and the portal in a browser, with every real service | Yes |
| `bun run test:workspace` | The policy workspace in its image: sign-in with the real login service, building, trying, importing and exporting policies in a browser, with the keyboard and on a phone | Yes |
| `bun run test:keys` | Rotates the issuer's signing keys under open sessions, and recovers an owner with the issuer stopped. Takes about four minutes | Yes |
| `bun run test:restore` | Restores both databases from a backup under a running installation, and makes the result safe to open | Yes |
| `bun run test:render` | The rendered Helm chart and its nginx, without a cluster | Yes |
| `bun run test:chart` | Installs, uses, upgrades and removes the Helm chart in disposable clusters, one for each part and two at a time. `bun run test:chart restore` runs one part: `upgrade`, `restore`, `renew` for the certificates of single services, `ca`, or `replace` for requests while the login service is replaced | Yes |
| `bun run test:evaluate` | Starts the [evaluation site](getting-started/evaluate.md) from its one file in an empty folder, follows the guide in a browser, restarts and removes it | Yes |
| `bun run test:ssoctl` | Builds `ssoctl`, starts it in a hostile folder, and uses it with the real Helm and kubectl in four disposable clusters. One of them does not enforce network policies. Downloads Bun's official program once. The parts are `everyday`, `others` and `recover` | Yes |
| `bun run verify` | All of the above and `bun audit`. Prints the versions used. `--stacks=2` limits how many use Docker at once | Yes |

- `bun run test:db tests/db/groups.test.ts` runs one file.
- The suites create their own containers, certificates and secrets, publish no ports and remove everything afterwards. [What they need](../CONTRIBUTING.md#set-up).
- A suite must fail if its infrastructure is missing or no test ran. Never turn off TLS verification, and never retry an authorization failure until it passes.
- The browser suites use Chromium with a virtual authenticator. It says nothing about real devices. Try real passkeys by hand.
- Test data is synthetic. A test must not need a private network, an outside account or a physical key.

GitHub runs the suites on each push to `main` and each pull request, except `test:chart` and `test:ssoctl`. Those need a Kubernetes cluster and take long, so they run before every release, which publishes nothing if one fails. Start the CI workflow by hand to run them earlier. If you change the chart, the operator or `ssoctl`, run them yourself and say so in the pull request. On each push and pull request GitHub also looks for secrets in all commits, runs `bun audit`, and scans the image for serious vulnerabilities that have a fix. A release scans the published image again on both platforms, and adds an SBOM and signed statements of where the image and the chart were built.

## Acceptance register

| ID | Layer | Required result |
|---|---|---|
| B01 | Unit/config | Valid canonical origins load. Wildcards, wrong RP ID, missing roots, insecure issuer or arbitrary forwarded host cannot change trust. |
| B02 | Integration | Unrelated container cannot reach admin, DB or PDP. Login service cannot register clients. Trusted RP cannot use another RP's handle. |
| B03 | Spike | Pinned Bun verifies a browser-created credential and assertion. Pinned Hydra completes code + PKCE for a disposable RP. Capture compatibility results without tokens. |
| I01 | DB/E2E | Concurrent bootstrap creates one pending owner. One verified key and *Finish* activate it, or as many distinct ones as the operator asked for. Reinitialization and last-owner removal fail. |
| I02 | DB/E2E | Reused, canceled, expired and replaced invites fail. Two parallel redemptions yield exactly one restricted session. Abandonment gives no application access. |
| I03 | Unit/E2E | Wrong ceremony, challenge, origin, RP ID, user handle or absent UV fails. Parallel submission has one winner. A previously used credential cannot register to a second account. |
| I04 | Integration | Zero-counter authenticator follows verifier rules. Revoked keys and stale session epochs fail. Adding a key requires existing proof. |
| I05 | E2E/ops | Replacing a key, new one first, and offline owner recovery work. A recovered owner needs as many passkeys as any other, and *Finish*. Old sessions, keys, invites and proofs do not survive recovery. The operator is told of a wrong answer when it is given, not after the last question. |
| I07 | DB/E2E | Only the offline role adds an owner, with an account of their own. They need as many passkeys as the first one, and *Finish*. Ownership moves by adding one and removing another. The last owner who is set up stays. |
| I06 | DB | Only an owner can wipe an ordinary person's setup. Credentials, password secrets, sessions and memberships end, and the same person can enroll again. Whatever an abandoned enrollment set up does not survive the next invitation. |
| K01 | Unit/DB/E2E | A password works only together with a code, each code works once, and all failures look alike, also with a wrong key file. It opens only applications and requests that accept it. A stronger one asks for a passkey, or fails when silent. |
| K02 | DB/E2E | No password is stored before its authenticator app has shown a valid code. Weak passwords and owners are refused. Secrets are neither readable in the database nor logged. |
| K03 | DB | A password session cannot open the profile, change or rename credentials, end other sessions or verify an operation. Only a passkey removes a password. |
| S01 | Unit/DB | Rotate identifiers. Expire exactly at idle, absolute and account boundaries. A token refresh cannot extend proof freshness. |
| S02 | E2E | Owner confirms one exact mutation. Changing target, payload, session or actor or replaying the proof fails. A canceled verification causes no change. |
| S03 | E2E | Removing membership denies the next demo request with an existing session. An unrelated application remains allowed. Suspension blocks both. |
| S04 | DB/E2E | Policy checks, polling, silent requests and reused sign-ins never extend the SSO idle window or change the authentication time. Only a verified passkey or a deliberate request on the login site extends it. |
| S05 | DB | Each application's sessions end exactly at its own idle and absolute limit. Shortening a limit applies at once. Activity in one application moves only its own idle clock and never revives an ended session. |
| S06 | DB | Sign-out, suspension, removal, recovery and key revocation end application sessions, also after the SSO session went idle. Idle SSO sessions with live application sessions stay listed and can be ended. |
| S07 | DB/E2E | Every application session keeps the authentication event it was opened with. A forced login for one application gives it new evidence and leaves others signed in with their old evidence. Requests older than an allowed age, or needing unsupported assurance, are refused. |
| P01 | Policy/DB | Staging deploy plus production read never grants production deploy. Missing action, resource, group or admission denies. |
| P02 | Policy/DB | Two independent grant paths allow. Revoking one leaves access through the other. End of the second window denies without a scheduled job. |
| P03 | Integration | An active grant never overrides disabled client, expired sponsored guest (for example, a contractor), suspended sponsor, revoked session or missing required device evidence. |
| P04 | Integration | Timeout, error, wrong revision or malformed PDP output produces no protected action. Ineligible users receive no step-up challenge. |
| P05 | Policy/API | A group cannot confer ownership. Ordinary users cannot enumerate other people, change grants, access audit or edit their own authorization facts. |
| P06 | Policy/DB | A policy can weigh time, sign-in and further signals to allow, ask for a new sign-in or deny. A missing, failed or late signal denies, and a policy that could turn that around is refused. So do two conditions that group the same expressions in different ways, because Cerbos mixes them up. So does anything in a policy file that the service does not know, such as derived roles and constants. An answer older than five seconds changes nothing. Nobody is asked again right after signing in. |
| P07 | Unit/DB | Every decision in the audit log names the policy revision and the digest of the files the service expected, and claims nothing about what the policy service loaded. The digest covers every file that can change a decision. A name of this project, such as `r1`, stands only for what the project released. |
| PV1 | Unit/DB/E2E | An owner can read the policies the service expects: a line for each rule with action, place and what it needs besides the grant, and the source, byte for byte, also as a download. Nobody else can, and nothing there changes, activates or reloads them. The page never claims that they were verified. What cannot be said exactly is shown as written. A rule whose names can never all fit says that it never applies. A filter that cannot be used is named. Kinds without a policy, files without words and rules for another version are named, and in conditions with words also signals that nothing supplies. Policy files with hidden characters are refused. |
| PV3 | Unit | Every version of policy files holds a digest of their content. A version that does not belong to the content, files that name different ones, another role than the one IAM sends, a missing policy for applications and a name of this project for other files are refused. |
| PV4 | Unit | What is copied for Cerbos is what was checked, byte for byte. Nothing is copied if anything is refused, and nothing from before stays. |
| PV5 | Unit/DB | The policy service gets named facts: kind, application, key, actions, proof and signals. It gets no ID of a person or resource. An answer counts only while these facts and the resource are the same. |
| PV6 | Unit/Policy | A policy that uses anything but these facts is refused with a reason, however it is written: IDs, whole objects, computed names, the clock of Cerbos and other functions, also through a variable or an imported file. The same goes for an application or key that is not in the catalog, and for a key without its application. For what is accepted, the real Cerbos gives the same answer whatever the IDs and its clock are. |
| PV7 | Unit/DB/Integration/E2E | With missing, broken or other policy files than the configured version, the service starts and people can sign in. No application opens, the portal included, whether the sign-in is new, remembered or silent. Checks, step-up and confirmed operations give `unavailable`, and the issuer stores no code, token or consent. The start log has the reason, and the audit log says none. With the right files everything works again. |
| PV8 | Unit/Integration | The service asks the policy service in the background whether an owner can open the portal, someone with a grant an application, and someone without one not. It starts and lets people sign in before there is an answer, and asks again until there is one. The command that asks the same fails if the first or last answer is wrong or missing. |
| PV9 | Chart/Integration | Policy files are checked against their version before Cerbos starts, and it reads only the checked copy. In Kubernetes a job checks and compiles them before an upgrade changes anything. A broken file or a wrong version fails the upgrade, and sign-in and decisions go on. With the job skipped, Cerbos does not start with such files, and people can sign in but open nothing. Values that leave out the installed policies are refused too. With Compose, Cerbos starts only after a checker compared the policy files with the version in `iam.json`. It reads only the checked copy and cannot change it. Broken files, files changed after packing and files of another version are refused, and a Cerbos that is running goes on. |
| PV10 | Chart/E2E/Integration | Valid policies that refuse everyone do not stop an upgrade, but whoever upgrades sees a warning. The recovery policies replace them without the portal or a sign-in. They let owners open the portal and nothing else. Going back to earlier files gives the same version as before. With Compose, valid policies that refuse everyone are replaced by the recovery policies, without the portal or a sign-in. The portal then opens for owners and nothing else opens, although no policy covers the other kinds. The earlier policies come back the same way. |
| PV11 | Unit/Policy/DB/E2E | Where access is given or shown, the portal says what the policies need besides the grant for exactly that application, resource and action. Rules are alternatives. A condition or file without words is named with a link to its source, and never counted as met or left out. For policies that a program made up, "nothing more" is allowed by the real Cerbos with only the grant, "refused" is denied with everything supplied, and the lines of the list allow what Cerbos allows. Long conditions are cut short, with the number left out and a link to all of them. A time names its zone. A refusal by policy in the audit log leads to what can apply to it now, says if the version has changed, and never names a condition. With wrong policy files every page of the portal warns, and none says what is needed. |
| PV12 | Unit/DB/E2E | The portal lists the latest ten versions that the service was started with, when each first answered, and starts with wrong files. A restart with the same files adds nothing. The service cannot change or delete an entry, and it starts and decides the same if none can be written. No entry says that a version was verified. |
| A01 | DB | Stale preview or concurrent grant removal blocks a pending sensitive operation. No duplicate writes under retry. |
| A02 | DB | Concurrent owner changes preserve a recoverable owner. An audit failure rolls back mutations. A worker crash after delivery is retry-safe. |
| A03 | E2E | Owner invites, creates group, grants, assigns, previews both sources, removes one path, suspends, resumes and finally removes. Old principal remains terminal. |
| A04 | CI | Scan redacted app/proxy logs, audit, errors and retained CI artifacts for synthetic canaries. No bearer strings or raw credential material escape. |
| A05 | DB | A change record is deleted a year after the change was made, or 90 days after one that nobody confirmed ran out. Only the worker can delete one. It cannot read what the record says, and the database refuses an earlier deletion. |
| A06 | DB/E2E | An owner can erase the name and address of a removed person, and only of a removed one. The account and its audit entries stay without them. |
| CL1 | Unit | The catalog can send only a name, an address and roles, each under a name that fits. Names of the protocol and names that applications match accounts by are refused. Roles need resources, 20 at most. The portal gets nothing. |
| CL2 | DB | The ID token gets what the entry says at that moment, an address always as unproved. Roles are those held and allowed now. No role is an empty list. Without an answer about a role there is no sign-in. The audit log has names of claims and IDs of roles, never a value. |
| CL3 | DB | Only the offline role changes what an application gets, on the record. Whoever invites somebody or changes an address sees which applications get it, and whether a removed person had it. |
| CL4 | DB | What the issuer keeps of a sign-in is deleted when that sign-in can no longer be used. A removed person is erased only after the issuer forgot them. |
| CL5 | E2E | With Hydra, an application gets its claims in the signed ID token and another gets none. A role that was taken away is gone at the next sign-in. Hydra's database has no name left once the worker is done, and an unknown consent is no failure. |
| O01 | Protocol | Code flow succeeds. Wrong state, nonce, issuer, audience, signature, redirect, verifier or reused code fails at the relevant component. |
| O02 | E2E | Two first-party clients reuse eligible SSO. Each gets only its own claims. A silent request without eligible evidence fails without a prompt or loop. |
| O03 | Protocol | Explicit login and zero max age require new authentication. Reused sessions never manufacture fresh evidence. Stale remembered consent cannot restore a revoked grant. |
| O04 | Integration | Logout kills local references, queues downstream work and reports unconfirmed revocation accurately. Verify the fate of an existing external token separately. |
| O05 | Unit/DB/E2E | A sign-in without a nonce is refused unless the catalog names the application as an exception. Only the offline role can change that, in both directions, and the audit log records it. It applies at the next sign-in, also to one under way. PKCE S256, callback, state and a nonce that is sent are checked as before. The portal can never be an exception, in the catalog or in the database. |
| O06 | DB/E2E | An application without a nonce can use a code challenge for one completed sign-in only, silent ones included. The second is refused with a reason, and opens and audits nothing. Attempts that do not complete use nothing up. The same request can be answered again if the issuer missed the answer. Digests go after 30 days, and only the worker can delete them. |
| O07 | Unit/Integration/E2E | The issuer's public description lists only what works here. Its addresses and signing algorithms are the issuer's, and its addresses are exactly the routes that the edge opens. The demo application signs in with it. |
| U1-4 | DB/E2E | A sign-in that is refused because of the request names a fixed reason, in the service log with the configured client's ID and as a sentence for the application. Nothing from the request gets into either, nothing about a person is explained, and nothing is audited. Nobody can fill the log with one reason or hide another behind it. |
| U2-8 | Unit/Chart | A renewed certificate for browsers or between services is used without a person, with every request answered while nginx loads it. One that is broken, expired, not valid yet, for another name, with another key or from another CA never replaces a working one, and the log names the file and the reason. nginx does not start with one either. The login service and the worker end themselves only for files that they could start with, once, and in development and the evaluation site never. They wait while the database does not answer. A key that no connection works with is refused, and a full volume is reported. With a new private CA everything finds its way back alone. The CA of the database can be changed in the order of the guide without a failed request beyond the restarts. If the program that looks for new files dies, only that container starts again. |
| X01 | Contract | Disabled, incompatible, late or faulty extensions cannot issue permissions or trigger weaker fallback. Unknown method cannot satisfy a privileged check. |
| X02 | Unit/DB | A signal source declares its provider, its facts with their types and how old they may be, or the service does not start. A fact that is missing, undeclared, of another type or too old leaves out the whole answer. |
| R01 | Ops | Restore to an isolated instance. Verify independent recovery, reject old credentials revoked after the backup and reconcile outstanding work. |
| R02 | Ops | Routine signing-key rotation preserves valid sessions within the configured window. Compromise drill rejects affected tokens and validates emergency access. |
| D01 | Chart/E2E | A clean cluster that enforces restricted pods installs the built image with the chart. The owner bootstraps and signs in to the portal. An upgrade to another image with one more application keeps the session and the passkeys working. Unrelated pods reach only the edge, and each workload only what it needs. A certificate for another or unknown workload gets 403, and none or one from another CA gets 400. |
| U1-1 | Unit/Chart | Whatever the login service would not start with, and whatever registration refuses without asking the database, is refused before an upgrade replaces anything, and the old login service goes on. The message names the application and the setting, and no text from the settings can forge a line of it. The chart's schema refuses wrong session limits, addresses and colors at once, and the service would refuse the same ones. |
| U1-2 | Unit/Chart | A list of applications, a list that a file with a map follows, and another login or issuer host stop the upgrade. The same upgrade is refused again, and a correct one then works. A missing application is refused once the map is installed too. A forgotten client secret leaves out only its own application and is named. |
| U1-3 | Unit/Chart | With the recovery policies, an upgrade gets through although the logo and the operator's own policies cannot be used, and the login service starts. Another login host is still refused. |
| U1-5 | Unit/Program | A hostile `.env`, `bunfig.toml`, `tsconfig.json` or `package.json` in the current folder, or a `helm` or `kubectl` there, changes nothing in the built `ssoctl`. The same program built without its safe options is affected. It does not start with checks of certificates turned off. Text from files or the cluster cannot forge its output. |
| U1-6 | Unit/Chart | With redirected input or output `ssoctl owner` starts nothing and makes no code. A second start is refused, names who holds the operator and ends nothing. Ctrl-C removes the job and creates nobody. A lost connection is an unknown outcome with the next step, and so are a lost database and Ctrl-C after the last question. A job of somebody else with the same name stays. |
| U1-7 | Unit/Chart | `ssoctl preflight` says "cannot tell" without the right or program to look, never "fine". It finds a missing entry in a Secret, a role with too many rights, a database it cannot reach under the chart's rules, a changed host and a cluster that does not enforce network rules. It leaves nothing behind, and the rights in the guide are enough. |
| U1-8 | Unit/E2E | The evaluation site starts from one file in an empty folder and published images, without the repository. The file is made from the same sources as development and the chart, and a file that differs from them is found out. |
| U1-9 | Unit/E2E | Following the guide, someone trusts one certificate, makes the owner, signs in to the portal, invites a person and lets them into the demo. Access taken away stops the next request. Containers are as isolated as in development, each service holds only its own secrets, and no key of a certificate authority is kept. Only port 443 of this machine is open. A restart keeps everything, another version of the file changes nothing, and the removal leaves no container, volume or network. No log has the owner's code. |
| U1-10 | Unit/E2E | The evaluation file, the first screen and the guide say that this is an early version, neither audited nor ready for production. |
| U2-1 | Unit/Chart | Without a terminal and `--yes` a change starts nothing. With one it shows its plan and asks, and anything but a yes, Ctrl-C and the end of the input included, changes nothing. After a broken connection or Ctrl-C during the change the outcome is unknown, with the next step, and the change can be repeated. A plan that changed during the question is refused. A silent cluster can be left with Ctrl-C at any time, and a silent clean-up does not hide a change that is done. Reading is then "cannot tell". Every job has a deadline and is gone afterwards. A new client secret goes into a new private file only. |
| U2-2 | Unit/Chart | While one operator is at work, a second change is refused, names the first and ends nothing of it. `app plan` and `status --database` go on. |
| U2-3 | Unit/Chart | With another version of the chart or image, every change is refused before it begins, and reading warns. |
| U2-4 | Unit/DB/Chart | An application missing from the settings stops the upgrade, and everyone can still sign in. One that is disabled or removed, in the settings or the database, stops neither the upgrade nor the registration of others, also if its actions do not fit with theirs. One that accepts a method that is turned off stays closed alone. |
| U2-5 | Unit/DB/Chart | After an older backup is restored, an application whose file says removed is closed before any command has run. A removed one comes back only if its file says that this is meant, its file may go only if the values name it, and once it is removed in the database its ID is refused. |
| U2-6 | Unit/DB/E2E | Settings and database both have to say enabled. If either does not, sign-in is refused, also silent, remembered or under way, and so are sessions, decisions, operations and their confirmation. The portal works without an entry. Whoever opens an application that is off, removed or unknown gets one and the same page, and a silent request goes back to the application. The portal shows who gets access back apart from who has it. No file enables what the operator disabled. Enabling applies the current rules in the same transaction or is refused, also if it was enabled already, and asks nothing about other applications that are wrong. Registration applies the rules of a disabled one. A disabled portal is named at every start and stays so until the operator enables it. |
| U2-7 | Unit/Chart | `ssoctl status` works while the login service and the policy service are down and says what follows from it. It names a certificate that has ended, will end soon, is for other names, was refused or is not used yet. What it could not see is never fine. Every application that is off is named, whichever side turned it off, and nobody is told to correct one that is off on purpose. A name from the cluster never becomes an option of `kubectl`. `ssoctl diagnose` begins with the cause. Neither shows a private key, an address of a person or a line of a log. The rights in the guide are enough. |
| U2-9 | Unit/DB/Chart | `ssoctl app remove` needs the client ID typed, says how many grants and sessions end, and is done only when the database and the issuer have both forgotten the application. Cut off at any point, it can be repeated until then. It changes nothing while the settings do not say `removed` or the issuer cannot be seen. Removing an application ends its grants, those given to one person too, and its sessions, and nothing of another application. It needs the state in the settings and the ID twice, can be repeated, and is audited. The portal cannot be removed. Afterwards no role can give anything in it, and a change that was confirmed before gives nothing. |
| U2-10 | Unit/Chart | Every `ssoctl owner` command shows its code only in a terminal and has neither `--yes` nor `--json`. A recovery without the address typed a second time changes nothing. |
| U3-1 | Chart | Once a replaced login service answers, no request fails, although the node goes on sending some new connections to the old address for two minutes. |
| U3-2 | Unit/Chart | Without `metrics.enabled` there is no port, rule, certificate or listener. With it, only the certificate `metrics-reader` gets the page, and it opens nothing else. |
| U3-3 | Unit/DB | The metrics of a used installation name no person, application, group or ID, and looking often doesn't burden the database. |
| U3-4 | Unit | Without the database, also a silent one, the page still answers and says so. What never happened isn't given a date. |
| U3-5 | Render | The page is in Prometheus's format. Each alert of the guide comes when it should, and none on a quiet day. |
| W1-1 | Unit/E2E | The account menu offers Administration to owners only, and the profile only after a sign-in with a passkey. Administration marks the section that is open. Menu and sections work with the keyboard and on a phone. A page that asks for a confirmation leads nowhere else. |
| W1-2 | Unit/DB/E2E | Closing Administration leaves the sign-in. Signing out from there asks on the login site and ends both. Opening that page, or a request from another site or without the page's token, ends nothing. |
| W1-3 | Unit/DB/E2E | System information is for owners and shows no internal host, file name, account or reason why policies are wrong. |
| W2-1 | DB/E2E | One verified passkey and *Finish* activate an owner and the installation. None does not, and neither does the passkey without *Finish*. An owner who pauses goes on in the same session, and is offered a spare. |
| W2-2 | DB | The last usable passkey of an active owner cannot be revoked: in the service, with the service's own database role, in one statement or with two attempts at once. Also when another owner is ready. |
| W2-3 | Unit/DB/E2E/Chart | Only the offline role changes how many passkeys an owner needs, within 1 to 5, after it was shown what that means. If that changed meanwhile, it is refused. It is audited. It holds for the first owner, a further owner and recovery, and at *Finish* rather than when a passkey is added. |
| W2-4 | DB | After the number is raised, owners below it still sign in, cannot revoke a passkey, and can come back from a suspension. They do not count as ready. Somebody who never finished cannot get around the number with a suspension. The profile says what is missing, and which passkeys can be synced. |
| W2-5 | DB | An update from 0024 leaves owners as they are. What the version before writes still works. Taken back, two are needed again. |
| W3-1 | Unit/DB | The first steps follow from facts and end by themselves. Hiding them is a cookie of this browser, and never hides what is wrong. |
| W3-2 | Unit/DB | The overview names what is wrong and never calls anything fine that it did not see. It shows no reason why policy files are wrong. |
| W4-1 | Unit/E2E | The pages of an application keep apart what is registered, assigned, needed by policies and decided. |
| W4-2 | DB | The configuration page says where files and database differ, what can't be changed, and when it doesn't know. |
| W4-3 | DB | Activity shows recorded decisions and changes of this application only. |
| W4-4 | Unit/DB/E2E | The wizard's file passes the check before a deployment, whatever the name holds. What a deployment would refuse is refused beside its field. It changes and stores nothing, is for owners only, and ignores answers in a link from another site. |
| W4-5 | DB | People and groups come in pages of 50. |
| W5-1 | Unit/DB | With every setting of the branding given, Administration and the confirmation of its changes load no image and no color of the organization. They say its name and keep its text for help. |
| W5-2 | Unit/DB | Sign-in and My apps can look different. What is missing comes from the shared settings. Without any setting all pages look like Gatelodge. |
| U4-1 | Unit/Chart | `ssoctl backup create` makes a private folder with a manifest, or leaves none. It takes no password as an argument and refuses a connection that somebody could read. |
| U4-2 | Unit/Chart | `ssoctl backup verify` refuses a changed or missing file, and restores a good backup for real where nobody can reach it. Without Docker it cannot tell. |
| U4-3 | Unit/Chart | A restore that fails or is cut off leaves everything closed, says so, and goes on there. Nothing starts before what came back is ended. |
| U4-4 | Unit | Changed files, a backup from a later version and another `hydra-system` are refused before anything stops. `preflight` refuses an earlier chart. |
| U4-5 | Unit/Chart | The restore asks a person what only they know, checks the answer where it can, and lists the reviews in the portal. |
| U4-6 | Chart | After a lost database a whole restore in a cluster ends with an installation that runs, with only the rights the guide names. |
| W5-3 | Unit/Chart | A logo of another kind than its name says, or two that are too large together, are refused before an upgrade and by `ssoctl`, with the setting named. |
| W5-4 | Unit | Text keeps its contrast with extreme colors. The background is only behind the sign-in pages, and the service starts without it if it is missing. |
| W5-6 | Unit | The mark of Gatelodge at the foot stands only beside an organization's branding, and can be turned off. |
| W5-7 | Unit/Program | The preview uses the service's own pages, runs nothing, loads nothing from elsewhere and leaves the installation folder alone. |
| G01 | Unit | Every link between pages, every heading a link names, and every page and heading that a program, setting or comment names is there. |

### Not covered yet

- U1-2: the suite uses Helm. Argo CD 3.6 and Flux 2.10 were tried once by hand, with another login host and with policies that were left out. Nobody tried a list of applications or a whole installation with them. The settings of an earlier chart are imitated by removing the line that only the new chart writes.
- U2-5: the restored database in the suite is a copy of the rows. The chart suite restores a real dump, but checks the closed application there through the plan only.
- U2-9: deleting the client at the issuer is a step by hand and not part of the case.
- U4: the suite gives `ssoctl` the programs of PostgreSQL from a container, and reaches the server through a tunnel. Nobody has restored a large database, one of a provider, or an installation that Argo CD or Flux applies.
- **R02** covers signing keys. The password key and Hydra's system secret cannot be replaced yet.
- X01 is tested with stand-ins, because no signal source or third sign-in method exists. A source that blocks the whole process, or misuses its privileges, is not covered. Review has to catch that.
- P06: the service refuses `none` and `has(`, but not every other way to write a policy that allows what is unknown. [Test each denied case without signals](AUTHORIZATION.md#policies).
- P07 and PV9: files are checked before Cerbos starts. Nothing tells IAM whether that happened, so it only calls them expected.
- `ssoctl` for macOS and ARM is built, and nobody has recorded running it.
- **U2-8**: the suite renews certificates by asking cert-manager to, and its cluster looks at changed Secrets every ten seconds rather than every minute. Nobody has watched a renewal at its real time, or on a cluster with several nodes.
- W5-3: the check of an image looks at how the file begins, and not for script or addresses in an SVG. The pages forbid both, whatever a file holds.
- Real passkeys on real devices have no recorded results. [The list](#real-passkeys) is empty.
- **W2-5**: the suite writes what the version before would write. That version's own programs and database tests were run once by hand on 0025. Only the tests that expect two passkeys from the database failed.
- **U1-8 to U1-10** cover the evaluation site. Released images and the release workflow have never been used. Nobody has tried the site in Firefox, Safari, macOS or Windows. The suite publishes no port, because someone else may use 443, so it checks the address in the file.

## Real passkeys

The suites use simulated passkeys, one of them synced. Try these by hand: make an owner with one, sign in, and look at what the profile says about syncing. Write down the browser and system with the result. Nothing is known to work before it is in this table.

| Kind of passkey | Result |
|---|---|
| Security key with a PIN | Not tried |
| Windows Hello | Not tried |
| iCloud Keychain on macOS and iOS | Not tried |
| Google Password Manager on Android and in Chrome | Not tried |
| 1Password or another password manager | Not tried |
| A phone, with the code on the screen of a computer | Not tried |

## Browser release scenario

Go through this by hand before a release, with one browser for the owner and one for another person. The browser suites cover parts of it, but not in one run.

1. Bootstrap the owner with one passkey and *Finish*. Then add a spare on the profile.
2. Invite the person. Give a group admission to the demo application and read access to staging, and add the person until tomorrow. Give access to the second application through another group.
3. The person enrolls on the invitation page and signs in to both applications with one passkey prompt. Reading staging works. Deploying, and reading production, do not.
4. Look at the person's access, its source and its end. Take them out of the first group. The next request to the demo application fails, although its session was open. The second application still works.
5. Give staging deploy. Let the person ask for a deployment, and end the grant while the passkey prompt is open. Finish the prompt. **Nothing may be deployed.** Find the denial in the audit log by its ID.
6. Give it back and repeat with a new request. Exactly one deployment appears.
7. Suspend the person. Both applications refuse them, and the sign-outs reach the issuer.
