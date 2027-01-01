# Contributing

Report vulnerabilities [privately](SECURITY.md), never in an issue.

## Set up

Install Bun 1.5.0. For all but the first two test commands you also need Docker with Compose, `bash` and `openssl`.

```sh
bun install --frozen-lockfile
bun run check
bun run test:unit
bun run verify
```

`verify` runs [every suite](docs/TESTING.md). `bun run format` fixes formatting.

**A development site** on this machine needs Linux, Chromium, `certutil` and port 443 free. Run `bun install` first, or Docker makes a `node_modules` that belongs to root:

```sh
deploy/dev/local.sh up       # login site, portal and two demo applications
deploy/dev/local.sh owner    # creates the owner and shows a code for /enroll
deploy/dev/local.sh browser  # opens a browser with a profile of its own
deploy/dev/local.sh down     # removes the site and its data
```

People sign in at `https://sso.gatelodge.local` and manage the site at `https://admin.gatelodge.local`. The browser above finds these names by itself. For Chrome, `local.sh trust` makes it trust the site and prints the line for `/etc/hosts`. Without that line, a `.local` name is looked up on your network.

It publishes port 443 on this machine only and is for made-up data. `SSO_LOCAL_PORT` picks another port, and `SSO_LOCAL_NAME` makes a second site that shares nothing with the first. Give them with every command. For other commands, such as `recover-owner`, see [the operator](docs/operations/operator.md#with-docker-compose). `down` leaves copies of the database, if any were made, and says where.

## Make a change

The [engineering rules](AGENTS.md) apply to people and coding agents alike.

- **Start with a failing test** for one behavior, and test what must be refused too. Name the acceptance case from the [register](docs/TESTING.md#acceptance-register). Add a case if none fits.
- **Update the docs** the change affects, and the [threat model](docs/THREAT-MODEL.md) if it moves a trust boundary. Propose such a move in an issue before building it.
- **Keep it general.** Host names, organization policies and private infrastructure do not belong in defaults, examples or CI.
- **Extensions** follow [their own rules](docs/EXTENSIONS.md). Say what they need access to, what data they disclose and what happens when they fail or are turned off.
- **Never commit** secrets, generated keys, session traces or real people's data.

In the pull request, describe the behavior, the trust boundaries it touches, the test cases, and how the test failed before. Add migration and rollback notes if stored data changes. Say what you tested by hand and what you could not test.

Contributions are published under [GPL-3.0-only](LICENSE), like the rest, and those to `apps/demo` under the [MIT license](apps/demo/LICENSE). Do not copy code from the other parts into the demo.

## Release

For maintainers. A tag such as `v0.3.0` on `main` runs every suite, then publishes the image and the chart to GitHub's registry, and [`ssoctl`](docs/operations/ssoctl.md) on the release page. These repository settings keep others from doing that. Make them before the first tag:

- **Tags:** a ruleset for `v*` that lets only maintainers create them, and nobody move or delete them.
- **Environment `release`:** a required reviewer, and only tags `v*`.
- **Branch `main`:** changes through pull requests with passing checks only.
- **Actions:** a read-only default token, approval before workflows of outside contributors run, and actions pinned to a commit.
- **Security:** private vulnerability reporting, which [SECURITY.md](SECURITY.md) relies on, secret scanning and push protection.
