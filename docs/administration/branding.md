# Branding

Administrators operate Gatelodge, and everyone else signs in to their organization. So the pages have three looks:

| Pages | Look |
|---|---|
| Sign-in, invitation, setting up, signing out, errors, confirming something for an application | Yours |
| My apps and My profile | Yours, with colors of their own if you like, or that of Gatelodge |
| Administration, and confirming a change made there | Always that of Gatelodge. Your name stands beside the label, and your text for help stays |

Everything is optional and comes from the `branding` block of the [service configuration](../ARCHITECTURE.md#configuration). Restart the service after a change. A mistake stops the start and names the field.

```json
"branding": {
  "name": "Example",
  "logoFile": "/etc/sso/logo.svg",
  "logoDarkFile": "/etc/sso/logo-dark.svg",
  "backgroundFile": "/etc/sso/background.webp",
  "appearance": "auto",
  "colors": {
    "accent": "#c2185b",
    "backdrop": ["#5a1846", "#ff7f8f", "#ffd9a0"]
  },
  "messages": {
    "signInTitle": "Welcome to Example",
    "signInMessage": "Use your work passkey.",
    "help": "Lost your passkey? Call the service desk on extension 4400."
  },
  "supportEmail": "help@example.org",
  "attribution": true,
  "apps": { "branded": true, "colors": { "accent": "#5a1846" } }
}
```

| Field | Meaning | Default |
|---|---|---|
| `name` | Shown in the window title and, with its first letter as a tile, in place of a logo. At most 60 characters | Gatelodge, with the mark of the project |
| `logoFile` | Absolute path to an SVG, PNG or WebP file of at most 256 KB, readable by the service. Also the icon of the browser tab, so a square one looks best there | None. The tab has the icon of the project |
| `logoDarkFile` | The same for dark pages. Needs `logoFile` too | `logoFile` everywhere |
| `backgroundFile` | A PNG or WebP picture of at most 700 KB behind the sign-in pages, in place of `backdrop`. My apps never shows it, because text lies on the ground there | None |
| `iconsFolder` | Absolute path of the folder with the [icons of applications](applications.md#in-my-apps) that are files of yours | None |
| `appearance` | `auto` follows the visitor's device. `light` and `dark` are fixed | `auto` |
| `colors.accent` | Buttons and links, as `#rrggbb` | Pale on dark, dark on light |
| `colors.backdrop` | The light behind the glass: top left, top right, bottom right | Blue, plum, teal |
| `messages.signInTitle` | Heading of the sign-in page. At most 60 characters | Sign in |
| `messages.signInMessage` | Text above the sign-in methods. At most 280 characters | None |
| `messages.help` | Text at the bottom of the pages. At most 280 characters | Need help? Contact your administrator. |
| `supportEmail` | A link below that text. Anyone can read these pages, also without an account | None |
| `attribution` | A small mark of Gatelodge at the bottom of the sign-in pages. Only beside a name or logo of your own | `true` |
| `apps.branded` | `false` gives My apps and My profile the look of Gatelodge | `true` |
| `apps.appearance`, `apps.colors` | As above, for these pages only | What is set above |

- Text on the accent becomes black or white, whichever reads better. Links are darkened or lightened until they are readable. The pane stays readable on any background.
- With `auto`, check the logo on both a light and a dark page, give a second one, or fix `appearance`.
- The corners of a logo are rounded, as those of every icon here. Leave some room around a wordmark.
- Messages are plain text on one line. HTML is shown as typed. There is no custom CSS or script, and pages load nothing from other sites.
- Error and security texts are fixed, so branding cannot hide why something was refused, or what somebody is confirming. They exist in English only.
- If the background is missing or can't be used, the service starts without it and says so in the log as `branding`.

## See it first

`ssoctl branding preview ../installation` writes pages that show sign-in, an invitation, an error and My apps, wide and narrow, light and dark. Open the file it names in a browser. It uses the service's own pages, needs no cluster, and takes the images from the `branding` folder, where the background is `background.webp` or `.png`.

## Logos with Helm

The chart takes the images themselves in place of `logoFile` and `logoDarkFile`, in base64. Together they may have 96 KB before that. Put `logo.svg`, `.png` or `.webp`, and `logo-dark` if you have one, into the `branding` folder of [your installation](../operations/ssoctl.md#the-folder). This writes `generated/branding.yaml`, which you give to every upgrade:

```sh
ssoctl branding pack ../installation
```

Without `ssoctl`:

```sh
{ echo "branding:"; echo "  logo:"; echo "    type: svg"; echo "    data: $(base64 < logo.svg | tr -d '\n')"; } > branding.yaml
```

`type` is `svg`, `png` or `webp`. The second one is called `logoDark`. An image that cannot be used stops the upgrade before anything changes. While `policies.recovery` or `stopped` is set, logos and background are left out.

## A background with Helm

A picture is too large for the settings of a release, so you make a ConfigMap for it and name that:

```sh
kubectl -n gatelodge create configmap gatelodge-background --from-file=background.webp
```

```yaml
branding:
  background: { configMap: gatelodge-background, type: webp }
```

Its entry has to be called `background.webp` or `background.png`. Helm doesn't see what is in it. After another picture, restart the login service.

## Sign-in methods

Each application lists the methods it accepts in the [entry](applications.md#the-entry).

| Method | What it proves |
|---|---|
| `passkey` | A passkey with user verification, on this device, a phone or a security key |
| `password` | A password and a code from an authenticator app, [always together](../IDENTITY.md#passwords). Off by default |

The sign-in page shows every method that is turned on. One the application does not accept stays visible but cannot be chosen. The profile and the portal accept only passkeys. That cannot be configured.

People set up their account at `/enroll` with the invitation they were given. The sign-in page does not link there, so send the address along with the code.
