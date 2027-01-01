# Branding

The login site and the portal take their look from the optional `branding` block of the [service configuration](../ARCHITECTURE.md#configuration). Restart the service after a change. A mistake stops the start and names the field.

```json
"branding": {
  "name": "Example",
  "logoFile": "/etc/sso/logo.svg",
  "appearance": "auto",
  "colors": {
    "accent": "#c2185b",
    "backdrop": ["#5a1846", "#ff7f8f", "#ffd9a0"]
  },
  "messages": {
    "signInTitle": "Welcome to Example",
    "signInMessage": "Use your work passkey.",
    "help": "Lost your passkey? Call the service desk on extension 4400."
  }
}
```

| Field | Meaning | Default |
|---|---|---|
| `name` | Shown in the window title and, with its first letter as a tile, in place of a logo. At most 60 characters | Gatelodge, with the mark of the project |
| `logoFile` | Absolute path to an SVG, PNG or WebP file of at most 256 KB, readable by the service. Also the icon of the browser tab, so a square one looks best there | None. The tab has the icon of the project |
| `appearance` | `auto` follows the visitor's device. `light` and `dark` are fixed | `auto` |
| `colors.accent` | Buttons and links, as `#rrggbb` | Pale on dark, dark on light |
| `colors.backdrop` | The light behind the glass: top left, top right, bottom right | Blue, plum, teal |
| `messages.signInTitle` | Heading of the sign-in page. At most 60 characters | Sign in |
| `messages.signInMessage` | Text above the sign-in methods. At most 280 characters | None |
| `messages.help` | Text at the bottom of every page. At most 280 characters | Need help? Contact your administrator. |

- Text on the accent becomes black or white, whichever reads better. Links are darkened or lightened until they are readable.
- With `auto`, check the logo on both a light and a dark page, or fix `appearance`.
- Messages are plain text on one line. HTML is shown as typed. There is no custom CSS or script, and pages load nothing from other sites.
- Error and security texts are fixed, so branding cannot hide why something was refused. They exist in English only.

## A logo with Helm

The chart takes the image itself instead of `logoFile`, in base64 and at most 96 KB before that. Put `logo.svg`, `.png` or `.webp` into the `branding` folder of [your installation](../operations/ssoctl.md#the-folder). This writes `generated/branding.yaml`, which you give to every upgrade:

```sh
ssoctl branding pack ../installation
```

Without `ssoctl`:

```sh
{ echo "branding:"; echo "  logo:"; echo "    type: svg"; echo "    data: $(base64 < logo.svg | tr -d '\n')"; } > branding.yaml
```

`type` is `svg`, `png` or `webp`. An image that cannot be used stops the upgrade before anything changes. While `policies.recovery` or `stopped` is set, the logo is left out.

## Sign-in methods

Each application lists the methods it accepts in the [entry](applications.md#the-entry).

| Method | What it proves |
|---|---|
| `passkey` | A passkey with user verification, on this device, a phone or a security key |
| `password` | A password and a code from an authenticator app, [always together](../IDENTITY.md#passwords). Off by default |

The sign-in page shows every method that is turned on. One the application does not accept stays visible but cannot be chosen. The profile and the portal accept only passkeys. That cannot be configured.

People set up their account at `/enroll` with the invitation they were given. The sign-in page does not link there, so send the address along with the code.
