# Authorization

A check answers one question: may this person perform this action on this exact resource, now, through this application, with this evidence?

## Groups and grants

- A **membership** puts one person in one group. A **grant** gives one group one permission on one resource. Both have a period.
- **Direct access** gives one person something without a group they share with others. It is stored as a group of one without a name, so the same rules decide about it. The database lets nobody else in. The portal shows it with the person, never among the groups. What is given at once in one application ends at once.
- Groups are flat. There is no nesting, hierarchy, wildcard or default group.
- A **permission** is a kind of resource and an action, such as `project.read`. `read` never implies `deploy`.
- Nothing in an application works without the permission `application.open`, and that gives nothing else.
- Periods are half open: `start <= now < end`. A guest's membership must end no later than the account.
- **Owners** are assigned directly, outside this model. An owner administers people, groups and grants, and gets no access to applications from it. No grant can confer ownership or open the portal.

If two groups give the same right, removing one leaves the other. The portal shows both.

| Target | Action | Group that grants it | Evidence | Outcome |
|---|---|---|---|---|
| staging | read | staging-operators | live session | allow |
| staging | deploy | staging-operators | no fresh passkey check | step up |
| staging | deploy | staging-operators | passkey check for this deployment | allow |
| production | read | production-reviewers | live session | allow |
| production | deploy | none | passkey check for this deployment | deny |

## How a check is decided

1. **Who asks.** The application is known by its certificate, the person by that application's own session reference. A person's ID, groups or roles in a request are never accepted.
2. **Vetoes.** Denied if the application is disabled or removed, in the settings or in the database, the account or its sponsor is not active, required device evidence is missing, or the resource or action is unknown.
3. **Grants.** Admission to the application, then membership, same group, grant, exact resource and action, all read at one moment.
4. **Policy.** Cerbos gets one role, `authenticated`, and [the facts](#facts) IAM established. Memberships are not sent as roles, because an allow for one role could defeat a restriction on another. The answer must repeat the question and name the accepted revision. Cerbos answers a question about an unknown revision with an ordinary denial, so IAM checks which policy matched.
5. **Commit.** The facts are read again under the locks. A changed fact denies. A policy answer older than five seconds counts as unavailable, because a policy may have weighed the time.

A missing or malformed answer, an error or a timeout of one second is `unavailable`, never permission. Decisions are not cached. The caller learns only the outcome and an ID. Reason, paths, expected policies and evidence age go to the audit log under that ID.

A step-up is offered only when a passkey check would lead to an allow. The offer itself allows nothing.

The portal shows what grants give. A policy can still ask for more or refuse.

## Facts

This is all a policy can rely on:

| Fact | Content |
|---|---|
| `request.principal.attr.actionsHere` | The action asked about, if a live grant or ownership gives it on exactly this resource |
| `request.principal.attr.boundProof` | Whether a passkey confirmed exactly this operation |
| `request.principal.attr.signals` | [Signals](#signals) |
| `request.resource.kind` | The kind of resource |
| `request.resource.attr.application` | The client ID of the application. The portal is `admin` |
| `request.resource.attr.key` | The key of the resource, such as `staging`. For the kind `application` it is `self` |

- **No policy learns who the person is.** Cerbos gets the same ID for everyone, and the same for every resource. Access for one person belongs in a grant, where it can be seen and revoked.
- **A key or a signal must not identify a person.** No program can check that, so look for it when you review the catalog of applications or a signal source.
- Names of applications and keys come from the catalog of applications. A misspelt one is refused, because `!= "wkii"` would allow silently. Without a catalog, only `admin` can be named.
- Two applications can use the same key. So a rule that names a key also names its application, with `==` or `in`, joined by `&&` or `all`.

```yaml
expr: request.resource.attr.application == "demo" && request.resource.attr.key == "staging"
```

## Signals

A policy can also weigh signals, sent as `request.principal.attr.signals`. It can only narrow what grants allow.

| Signal | Content |
|---|---|
| `now` | The server's time in UTC |
| `local` | `weekday` (1 is Monday), `hour`, `minute` and `zone`, in the configured `timeZone` |
| `signIn` | `method` and `time` of the authentication this session came from |

No other source exists. [Extensions](EXTENSIONS.md#signal-sources) says how to add one, such as a country or device posture.

- When a policy would allow opening an application right after a passkey check, the person is asked to sign in again, unless the last check is less than a minute old. A silent request gets `login_required`. For an action inside an application, better evidence is a passkey check bound to that action.
- A source that fails, has no answer, takes more than half a second or [answers in the wrong form](EXTENSIONS.md#signal-sources) is left out. A rule that needs it then does not match, so it denies.
- Signals are weighed when an application is opened and at each `/check`, not by `/session`, and they do not end sessions. A check applies only the rules for its kind of resource. Repeat a condition for every kind where it should keep holding.
- The audit log names the signals that were present, not their values, which can be personal.
- Use `local` for the time of day. Cerbos has no time zone names, and a rule that uses one denies everyone.

[An example](../examples/policies/application.yaml) combines country, office hours, device and a recent sign-in.

## Policies

The policies are in [`policies/`](../policies/project.yaml). A rule matches when `actionsHere`, the actions with a live grant on this resource, contains the action. A sensitive action also requires `boundProof`, which is true only for the one operation a passkey confirmed.

- Rules may only use `EFFECT_ALLOW`. A rule that cannot be evaluated is skipped, so a denying rule with a missing signal would let people in. IAM checks its copy of the files at startup.
- **Say what is allowed, never what is not.** "Not from these countries" lets everyone in when the country is unknown. IAM refuses `none` and `has(`, which do that. It cannot find every way to write it, such as `!("country" in signals)`, so test every denied case again without each signal. **Leaving a signal out must never turn a denial into an allow.**
- **Not the same expressions grouped in two ways.** Cerbos 0.52.0 to 0.58.0 can take one condition for another if both list the same expressions in the same order, and then allow what should be refused. Such a pair is refused. Listing them in another order is enough.
- **Only what IAM knows.** A file holds either one resource policy or exported variables. A policy has a version, a resource, variables and rules. Names start with a letter. A rule has actions and roles by name, the effect and a condition. Anything else is refused, such as scopes, wildcards, output, constants or derived roles. With the last two, Cerbos mixes up conditions in more ways. Hidden characters are refused as well.
- **Only known expressions.** IAM refuses the rest and says why. An expression can hold:
  - the facts above, written in one piece, also with the short forms `P` and `R`
  - variables from the same file or one it imports, as `V.name` or `variables.name`
  - texts without escapes, whole numbers, `true`, `false` and lists of these
  - `&&`, `||`, `!`, `==`, `!=`, `<`, `<=`, `>`, `>=`, `in`, brackets, and `+` and `-` for times
  - the functions `timestamp` and `duration`
- For the time, use `signals.now`. `now()` and `timeSince()` are refused, because a test could not set that clock.
- Application and key stand to the left of `==`, `!=` or `in`, with texts to the right, and never in a variable.
- Every kind of resource needs its own policy.
- The kind `role`, with the action `hold`, decides [which roles an application is told about](integrations/claims.md#roles) at each sign-in. Otherwise it is like any other.
- Active policies are files that IAM can only read. No page or command of IAM changes, activates or reloads them. Deploy the same files to Cerbos and IAM, set `policyVersion` and restart both. While they disagree on the version, every decision is `unavailable`.
- **Your own policies** need a name of your own, such as `office_1`. Copy [`policies/`](../policies/project.yaml), change the copy, its tests too, and pack it: `bun apps/iam/src/policy-tool.ts pack FOLDER office_1 applications.json`. That writes a version into every file: the name and a digest of the content. `applications.json` is your catalog of applications. Without it, policies can name no application but the portal. Pack again after every change. Names like `r1` and `recovery_1` belong to this project and are refused for other files.
- **A checker stands in front of Cerbos.** `policy-tool.ts copy FOLDER TARGET VERSION applications.json` copies the files only if they are what the version says. Cerbos reads only that copy and does not start without it. A kind of resource that no policy covers is a warning. Nobody can do anything in it: a check answers `unavailable`.
- **Policies of this project:** pack them under the next `r` name, add the version to `RELEASED` in `policy-package.ts`, add cases to the `_test.yaml` file and run `bun run test:policy`.

### Expected policies

A version is a name and the SHA-256 digest of the files, such as `office_1_54442b8a…`, with all 64 characters. `policy-tool.ts pack FOLDER NAME` writes it into every file, and `show FOLDER` prints it. The digest covers every byte of every file except the tests, and leaves out only the version itself, because that holds the digest. It does not cover the settings or version of Cerbos, or `timeZone`.

With every decision the audit log records `expectedPolicy`, the version, and `expectedPolicyDigest`, of IAM's own copy. Entries from before versions held a digest show the name as it was typed, with a digest that was worked out in another way.

The portal shows the same files to owners, under *Applications*, *Policies*. What it shows is what was hashed. It gives the version and the digest, warns about kinds of resource without a policy, and says when Cerbos last answered with this version. A condition it cannot put into words exactly is shown as written.

Where access is given, the portal also says what the rules need besides the grant. For that it fills in only the application, the key and the grant, and evaluates nothing else. So it says "Also needs", and never that someone gets in.

**None** means that IAM could not use its files: the folder or the catalog is missing, a file is refused, or `policyVersion` is not the version of the files. IAM starts all the same, so that people can sign in. Every decision is then `unavailable`, for every application and the portal, and nothing new is opened, offered or applied.

- The first log line has `"policies": "none"` and the `problem`. The audit log has `none` for both the version and the digest.
- Sessions that applications had before go on, as in any outage of Cerbos, and each check they make is `unavailable`. An owner who has the portal open can go on working there, and reads the problem under Policies.
- Deploy files that work, with their version, and restart both services.

**Questions at the start.** IAM asks Cerbos in the background whether an owner may open the portal, whether someone with a grant may open an application and whether someone without one may. It writes `policyAnswers` to the log, with `problems` or `warnings` if an answer is not the expected one. If Cerbos does not answer for half a minute, the log says so, and once more when it does. IAM starts and works whatever the answers are.

`policy-tool.ts ask` asks the same with the configuration in `SSO_CONFIG`. `ask ORIGIN REVISION APPLICATIONS [TIMEZONE]` asks a Cerbos without TLS. Both wait up to half a minute and exit with 0 only if owners can open the portal and someone without a grant is refused in one application, the first in the catalog. They ask as someone who used a passkey this moment, so a policy about office hours answers for the time it is now.

**Expected is not verified.** Cerbos repeats the version in its answer, but it does not say which content it loaded. A [checker](#policies) compares the files before Cerbos starts, but IAM cannot see whether it ran.

## Not built yet

- Administrators with limited rights. Only owners administer.
- Device evidence. An application registered with `requiresDeviceEvidence` refuses everyone.
- Grants to services instead of people.
