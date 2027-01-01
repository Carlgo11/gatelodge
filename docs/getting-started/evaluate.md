# Try it out

This starts the whole service on your own computer, with a portal and two demo applications. You need Docker and one file.

> **For evaluation only. Never use it for real accounts.** This is an early version. It is not independently audited and not ready for production. Use made-up names and addresses.

To run it for others, see [Install](../deployment/install.md).

## Before you start

- **Docker 28 or newer**, with Compose. `docker version` and `docker compose version` tell you. Docker Desktop has both. **Do not use an older one:** the site is open only to this computer, and that protection relies on Docker 28. Before it, other computers in your network could reach such ports.
- **Port 443** free on this computer.
- A download of about 400 MB, 1 GB of disk space and 400 MB of memory.
- **Two different passkeys for the owner**, such as your computer's own and a security key, a phone or a password manager. The same one does not count twice. [Without a second one](#only-one-passkey), Chrome can simulate them.

Only Chromium has been tested, with simulated passkeys. Firefox and Safari may work, but nobody has confirmed it.

## Start

1. Download `compose.yml` from the [releases](../../../../releases) page into an empty folder. It names every image by its digest. You can [check where it was made](../deployment/install.md#check-a-release).

   **There is no release yet.** Until then, [build the images from a checkout](../../README.md#try-it) and use its folder `deploy/evaluate` for everything below.
2. In that folder:

   ```sh
   docker compose up
   ```

   The first start downloads the images. When the site runs, the screen lists the next steps, and the site goes on in the background.

3. Get the certificate, and [let your browser trust it](#trust-the-certificate):

   ```sh
   docker compose cp demo:/run/demo/public-ca.pem sso-evaluation.crt
   ```

4. Make the owner. The address can be made up, such as `owner@example.com`:

   ```sh
   docker compose run --rm operator init
   ```

   It shows a code that works once. Do not send the output to a file. Open <https://id.sso.localhost/enroll>, enter the code and add two passkeys.

5. Sign in to the portal at <https://admin.sso.localhost>.

## Try this first

1. **Invite someone.** In the portal, choose *People*, then *Invite someone*. Confirm with your passkey, and copy the code.
2. **Be that person.** Open <https://id.sso.localhost/enroll> in another browser profile or a private window, enter the code and add a passkey.
3. **Open the demo** as that person at <https://demo.sso.localhost>, and sign in. It is refused, because nobody has given access. The same goes for the owner.
4. **Give access.** On the person's page in the portal, choose *Give access*, tick *Demo, Staging: read* and *No end date*, and confirm. As the person, sign in to the demo again. It opens.
5. **Take it away.** On the person's page, open *Demo* and end the access. Then only reload the demo in the other window. **The next request is refused**, although the person was signed in.

Give access to *Other* as well, and <https://other.sso.localhost> opens without another passkey prompt. That is the single sign-on.

## Trust the certificate

The setup makes a certificate authority of your own, named *Gatelodge evaluation CA*. It is valid for 30 days and only for names below `sso.localhost`. Its key was deleted right after the certificates were made, so nobody can make more. Never click through a certificate warning instead: browsers refuse passkeys then.

| Where | Trust it | Remove it again |
|---|---|---|
| Chrome and Chromium on Linux | See the commands below | See below |
| Chrome and Safari on macOS | `security add-trusted-cert -r trustRoot -p ssl -k ~/Library/Keychains/login.keychain-db sso-evaluation.crt` | `security delete-certificate -t -c "Gatelodge evaluation CA" ~/Library/Keychains/login.keychain-db` |
| Chrome and Edge on Windows | `certutil -user -addstore Root sso-evaluation.crt` | `certutil -user -delstore Root "Gatelodge evaluation CA"` |
| Firefox | *Settings*, *Privacy & Security*, *View Certificates*, *Authorities*, *Import*. Tick *identify websites* | The same list. Select it, then *Delete or Distrust* |

On Linux, Chrome reads a store in your home folder. `certutil` is in the package `libnss3-tools` (Debian, Ubuntu), `nss-tools` (Fedora) or `nss` (Arch). Start Chrome once before, and restart it afterwards. Chrome from Snap or Flatpak keeps a store of its own.

```sh
# Trust
certutil -d sql:$HOME/.pki/nssdb -A -t C,, -n "Gatelodge evaluation CA" -i sso-evaluation.crt
# Remove
certutil -d sql:$HOME/.pki/nssdb -D -n "Gatelodge evaluation CA"
```

The Linux commands are tested. The others follow the documentation of each system.

## Stop, go on, remove

| | Command | Data |
|---|---|---|
| Stop | `docker compose stop` | Stays |
| Go on | `docker compose up` | As you left it, with the same certificate |
| **Remove everything** | `docker compose down -v` | **Gone**, with all accounts and secrets |

- To remove the downloaded images too, use `docker compose down -v --rmi all`.
- The removal cannot reach your browser. [Remove the certificate](#trust-the-certificate) there, and the passkeys in your password manager or system settings.
- After 30 days the site refuses to start, because its certificates have expired. Remove it and start again.

## If something goes wrong

| What you see | What to do |
|---|---|
| `address already in use` or `port is already allocated` | Something else uses port 443, such as a web server. The other parts of the site run, but nobody can reach them. Stop the other program, wait a few seconds, and run `docker compose up` again. On Linux, `sudo ss -ltnp 'sport = :443'` names it. Another port does not work, because the addresses are part of the passkeys and sign-ins. If the other program has to stay and uses only one address, [use another address of this computer](#if-port-443-is-taken) |
| `Additional property content is not allowed` | Compose is older than 2.23.1. Update Docker |
| `require Docker Engine v25 or later` | Docker is too old. Update it |
| "This site was made with another version of the file" | There is a site from another release. Run `docker compose down -v`, then start again |
| `postgres` fails after you interrupted the first start | The database may be only half made. Run `docker compose down -v`, then start again |
| `could not find an available, non-overlapping IPv4 address pool` | Docker has no networks left, and this needs ten. `docker network prune` removes those that nothing uses |
| A certificate warning | The browser does not trust the certificate yet, or knows one from an earlier site. Restart the browser after adding it |
| Anything else | `docker compose ps -a` shows which part failed, and `docker compose logs iam` its log. Name the service, because Compose leaves out the quiet ones |

**Started twice?** The site has one name on your computer, whatever folder the file is in. A second `docker compose up` finds the running site and changes nothing.

### If port 443 is taken

On Linux the site can use another address of the same computer. The other program must listen on its own address only, not on all of them. Put this into `compose.override.yml` next to `compose.yml`, and start again:

```yaml
services:
  edge:
    ports: !override ["127.0.0.2:443:443"]
```

Browsers send every `localhost` name to `127.0.0.1`, so start a Chromium of its own that is told otherwise:

```sh
chromium --user-data-dir="$(mktemp -d)" --host-resolver-rules="MAP *.sso.localhost 127.0.0.2"
```

### Only one passkey

Chrome can simulate passkeys for a try. Open the developer tools on the enrollment page, choose *More tools*, *WebAuthn*, and tick *Enable virtual authenticator environment*. Add an authenticator with `ctap2`, resident keys and user verification. After the first passkey, remove it and add another for the second. They are gone when the developer tools close, so keep them open.

## Connect an application of your own

This site is made for a look, and has no command for it. To connect an application for longer, [install the service](../deployment/install.md). If you want to try one anyway, this is what it needs:

- **To be registered.** The list of applications is made by the setup and is part of `compose.yml`.
- **An address below `sso.localhost`.** Otherwise the browser treats it as another site.
- **A way to the issuer.** Most programs in containers send `issuer.sso.localhost` to themselves. The demo has a small relay next to it for that, `relay-demo` in `compose.yml`. It shares the network of the application, listens on port 443 there and passes everything on to `edge`, still encrypted. Your application needs one of its own, and has to join the network `apps`.
- **The certificate.** The application must trust `sso-evaluation.crt`, in Node.js and Bun with `NODE_EXTRA_CA_CERTS`. Never turn off the certificate check.

## What is inside

The same containers as in a real installation: the login service, its worker, PostgreSQL, Ory Hydra, Cerbos and the proxies between them. They use private networks and certificates for each service, as in [the architecture](../ARCHITECTURE.md). Only the edge has a port, and only on `127.0.0.1`. A container without a network makes all secrets once, and each service sees only its own. No setting of the login service is weaker for this site.

`compose.yml` is made from the files of the project by `scripts/build-evaluation.ts`. In a checkout of the release's tag, `bun scripts/build-evaluation.ts --check FILE` tells whether yours is the same.
