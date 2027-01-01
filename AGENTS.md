# Instructions for implementation agents

Read [README.md](README.md), [security boundaries](docs/THREAT-MODEL.md) and [test cases](docs/TESTING.md) first. Then read the domain files relevant to your task. Most of the design is built. The "Not built yet" lists under `docs` name what is missing. Do not claim any component exists until you can run it.

## Keep the service portable

Build a reusable open-source IAM and SSO service. Read [Contributing](CONTRIBUTING.md) before adding a deployment dependency or integration. Keep application names, domains, organization policies and sample grants in configuration or fixtures. Never require access to a maintainer’s environment. Work on optional deployment examples only when assigned explicitly.

## Work in small, testable changes

1. Pick the first unmet acceptance case unless assigned a specific one. Name one observable behavior and cite its acceptance ID. Record the expected rejection as well as success.
2. Write the smallest failing test. Run it and explain the actual failure. A missing dependency or unrelated build error does not count as a useful red test.
3. Implement the minimum behavior. Run the focused case, refactor, then run relevant suites including integration or browser checks. Tests for policy changes accompany the policy.
4. Update affected contracts, threat entries and migration/recovery notes. Report changed files, commands and results, unresolved risks and the next failing case. Separate verified results from planned work.
5. Do not mark work complete with skipped acceptance cases. Where infrastructure is unavailable, state which checks remain unverified. Keep commits reviewable. Do not mix a provider switch or unrelated framework upgrade into feature work.

## Engineering rules

- Use strict TypeScript, Bun workspaces and a committed lockfile. Validate all network/configuration input at runtime. Isolate time, randomness, persistence and remote clients behind narrow typed interfaces. Use platform CSPRNGs and maintained protocol libraries.
- Route handlers translate HTTP. Domain services authorize and mutate. Only repository adapters write their own tables. Apply SQL migrations explicitly with a separate migration identity. Never introspect or update Hydra tables from IAM code.
- Enforce every protected operation server-side, including list/export, API, bulk and worker paths. Derive actor, resource scope and evidence from trusted state. Default to denial for missing, expired or unknown facts. Never accept client-supplied roles, timestamps or assurance.
- A password may only ever exist and work together with a second factor, as described in [identity](docs/IDENTITY.md#passwords). It never manages passkeys, serves owners or approves sensitive operations. Do not add a password alone, open registration, trusted email linking, implicit superuser, allow-all dev mode, unsigned tokens or a route to bypass passkeys for tests.
- No production credentials, real user records or changes to live deployments in tests. Use disposable isolated infrastructure. Do not commit generated keys, session traces, tokens or secrets.
- Keep provider-specific payloads in adapters. Extend through reviewed, explicitly enabled code. Before changing a trust boundary, propose it to the maintainer with alternatives and a rollback.
- If an example conflicts with an invariant, follow the invariant and correct the example. If a security-sensitive behavior is unspecified, deny safely, document the gap and continue independent work.

The [test commands](docs/TESTING.md) all exist. Do not fabricate passing output or add empty success scripts.
