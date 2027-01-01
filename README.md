<img src="apps/iam/src/web/icon.svg" width="72" alt="" />

# Gatelodge

Self-hosted single sign-on and access management for one organization. People sign in once with a passkey and open the applications their groups give them. Owners decide who may do what, and until when, in a web portal.

> **Early development. Not independently audited, and not ready for production.** Do not protect real accounts with it. There is no release yet, and nobody has recorded results with real passkeys. Everything below works in the test environment.

It is for people who run their own infrastructure and want live access decisions, not only a login page. It needs **PostgreSQL**, **Ory Hydra** and **Cerbos**, which run next to it. If you want one container that does everything, this is not it.

## What it does

- **Passkey sign-in** to any number of applications over OpenID Connect. Password with an authenticator app is optional, off by default and chosen for each application.
- **Members and guests.** Invitations are codes that an owner passes on. A guest has a sponsor and an end date.
- **Access through groups**, for one action on one resource, with an optional start and end.
- **Live checks.** An application can ask before each action, so that access taken away stops the next request.
- **Step-up.** An application can require a new passkey check for one exact change, such as a deployment.
- **A portal** where an owner sees the effect of every change before confirming it with a passkey, and an audit log.
- **Offline recovery** of the owner, without email or a back door on the network.

## Try it

This starts everything with two demo applications on your own computer. It needs port 443 and Docker 28 or newer, because an older one could open the site to your network. Until there is a release, build the images from a checkout:

```sh
docker build -t gatelodge:local .
docker build -t gatelodge-demo:local -f apps/demo/Dockerfile .
cd deploy/evaluate
docker compose up
```

Then go on there with [the certificate and the first owner](docs/getting-started/evaluate.md#start).

## Install it

On Kubernetes, with the Helm chart and the program `ssoctl`. It uses cert-manager, or certificates of your own. You bring the PostgreSQL server and the certificate for browsers. In short:

```sh
ssoctl init ../installation                       # then fill in installation.yaml
ssoctl secrets create ../secrets                  # then load them into the cluster and the database
ssoctl preflight ../installation --chart deploy/helm/gatelodge
helm install gatelodge deploy/helm/gatelodge -n gatelodge -f ../installation/installation.yaml --wait
ssoctl app apply                                  # registers the portal
ssoctl owner init
```

[Install on Kubernetes](docs/deployment/install.md) has every step. Then [connect your first application](docs/getting-started/first-application.md).

| Way to run it | For |
|---|---|
| [Evaluation site](docs/getting-started/evaluate.md) | A look, on your own computer |
| [Kubernetes with `ssoctl`](docs/deployment/install.md) | The ordinary installation |
| [Plain Helm, Argo CD or Flux](docs/deployment/gitops.md) | Those who deploy from Git |
| [Development site](CONTRIBUTING.md#set-up) | Changing the code |

A plain server without Kubernetes is possible, but there is no guide for the whole of it. [`deploy/dev`](deploy/dev/compose.yml) shows the parts.

## Will my application work?

It must use OpenID Connect with PKCE and a client secret, and accept a permanent ID as the way to recognize people. [A name, an address and roles](docs/integrations/claims.md) can come with it, if you say so for that application. [Compatibility](docs/integrations/compatibility.md) says what was tested and what does not work.

## What it does not do

- Proved email addresses, memberships of groups in tokens, refresh tokens, or back-channel logout. An application that only speaks OIDC [notices a change at its next sign-in](docs/integrations/requirements.md#limits-of-clients-that-only-speak-oidc).
- SAML, LDAP, or sign-in through another identity provider.
- Administrators with limited rights. There are owners and everybody else.
- Email. It sends none.
- An administration API for scripts.
- Run without interruption during an upgrade, or on two nodes at once.
- Languages other than English.

## Documentation

| I want to | Read |
|---|---|
| Look at it | [Try it out](docs/getting-started/evaluate.md) |
| Install it | [Kubernetes](docs/deployment/install.md) · [plain Helm and GitOps](docs/deployment/gitops.md) · [upgrade and roll back](docs/deployment/upgrade.md) |
| Connect an application | [The first one](docs/getting-started/first-application.md) · [compatibility](docs/integrations/compatibility.md) · [what an application must do](docs/integrations/requirements.md) · [names, addresses and roles](docs/integrations/claims.md) · [live checks and step-up](docs/integrations/check-api.md) |
| Manage it | [People and access](docs/administration/people.md) · [applications](docs/administration/applications.md) · [the portal](docs/administration/portal.md) · [your own policies](docs/administration/policies.md) · [branding](docs/administration/branding.md) |
| Operate it | [Back up and restore](docs/operations/backup-restore.md) · [certificates and keys](docs/operations/certificates.md) · [metrics](docs/operations/metrics.md) · [`ssoctl`](docs/operations/ssoctl.md) · [operator commands](docs/operations/operator.md) |
| Find out what is wrong | [Troubleshooting](docs/operations/troubleshooting.md) |
| Know how it works | [Architecture and settings](docs/ARCHITECTURE.md) · [accounts and sign-in](docs/IDENTITY.md) · [authorization](docs/AUTHORIZATION.md) · [OIDC](docs/OIDC.md) · [storage](docs/DATA.md) · [threat model](docs/THREAT-MODEL.md) |
| Change it | [Contributing](CONTRIBUTING.md) · [testing](docs/TESTING.md) · [extensions](docs/EXTENSIONS.md) |

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## License

[GPL-3.0-only](LICENSE). The demo application in `apps/demo` is under the [MIT license](apps/demo/LICENSE), so that you can copy from it.
