# Security and upgrade notes

These instructions apply to builds from this checkout. Published binaries may differ.

## Upgrading

- Update Windows and Android together. Pair each phone again. The app discards old plaintext pairing records. Recreate iPhone Shortcuts because the webhook now has its own key, limited to forwarding verification codes. Keep that URL private.
- The Windows app uses DPAPI under the current Windows account for saved phone credentials, the generated server key, the local scripting key, pins, snippets and new clipboard images. The Android app requires working Android Keystore storage to save a pairing.
- Existing pins migrate on successful load. On normal startup, eligible legacy PNGs in the app’s clipboard directory migrate in the background. Inaccessible files, reparse points and images over 32 MiB may remain in plaintext. Existing backups and copies outside the app are unaffected. DPAPI cannot protect against code running as the same signed-in user.
- Startup registration and automatic installation of Windows updates default to off for new settings. Existing saved choices remain in effect. Release checks can still contact GitHub.

## Phones and browser sharing

PC Deck is off by default. Use a trusted private network. The app checks Windows network categories and requires a private IPv4 address. A public network profile or a failed profile check blocks access. The default HTTPS port is 47825. Port 47826 UDP supports discovery, which reveals PC metadata on the local network. The old HTTP service on port 47824 is closed.

Android verifies the PC certificate fingerprint. Prefer scanning the QR directly from the PC. Pairing codes are valid for two minutes, are consumed once and lock after five failed attempts. Confirm only a pairing you initiated. An approved phone has substantial control, including keyboard and pointer input, launchers and power actions by default. Revoke lost devices in Settings.

Safari and browser file transfers require a certificate the phone trusts for the PC’s current IP address. A generated self-signed identity works for pinned Android connections. For browsers, provision a trusted server certificate with a matching IP subject alternative name and a private key in the Windows user’s Personal certificate store. Set `DeckCertificateThumbprint` to its thumbprint and restart. Do not bypass browser warnings.

Opening Send Files starts a five-minute share. Closing the card or switching away from the file tab revokes new requests. Reopen the card to get a fresh link. Anyone with the link can access the shelf during that time. Copied text starts off for each share. Paired iPhone downloads use a separate file-only cookie renewed while the Deck page is active.

## Settings without new controls

Exit the app before editing `%LOCALAPPDATA%\OpenPixel\settings.json`. If local app data is unavailable the fallback is `OpenPixelData` beside the executable. Restart to apply changes.

| Setting | Behavior |
| --- | --- |
| `DeckDefaults` | A permissions object. `Shelf`, `Apps`, `Input` and `Power` default to true. `ClipboardHistory` and `ManageDevices` default to false. |
| `DeckDevices` | Maps device IDs from the authenticated `/deck/devices` endpoint to complete permissions objects. Omitted properties use built-in defaults. A new pairing gets a new ID. |
| `MonitorCodingSessions` and `ShowPromptPreviews` | Opt in separately to background transcript monitoring and displaying prompt text. |
| `UsageSources` | Local usage sources. Defaults are `Codex`, `Claude`, `Gemini` and `Freebuff`. Use an empty list to exclude all four. Previously cached totals may still display. |
| `AllowUsageBalanceQueries` | Allows provider balance lookups with credentials supplied to OpenPixel. Off by default. |
| `AllowWeatherLocationLookup` | Allows IP location lookup for automatic weather. Set false and configure a city to avoid sending IP location queries. |
| `LoopbackApiEnabled` | Controls the scripting listener on 127.0.0.1, port 47823 by default. |

Permission switches limit the corresponding API routes. Treat input control as broad access to the signed-in desktop. Enabling clipboard history shares recent content including potentially sensitive text. OTP forwarding and phone notifications can independently write to the PC.

Local scripts should use the OpenPixel CLI where available. Direct HTTP clients need an `Authorization` header with the `Bearer` scheme except for the root health check. The token is the hex encoding of the current-user DPAPI result from `scripting.key`, after removing the ASCII prefix `OpenPixel-DPAPI-v1:` and using UTF-8 entropy `scripting`. Keep credentials out of URLs and logs.

## Release and verification

- Windows publishing via `release.ps1` requires a trusted RSA code-signing certificate with an accessible private key, selected by `-SigningThumbprint`. The release signs the app and installer, embeds the publisher certificate and supplies a detached `.zip.sig` over the tag, filename and archive digest. Keep signing keys outside the repository. Developer builds without an embedded certificate cannot install in-app updates. Older unsigned rollback packages are rejected.
- Android releases require `OPENPIXEL_APK_KEYSTORE` and `OPENPIXEL_APK_PASSWORD`. Development signing is for testing only. Android checks package identity, signer and increasing version code.
- On Windows with .NET 10 and Android Studio, run `App\test_deck_protocol.ps1` for the JVM tests and `tests\Checks` suite. Use `dotnet restore OpenPixel.csproj --locked-mode` and `dotnet list OpenPixel.csproj package --vulnerable --include-transitive --no-restore` for the application dependency audit.
- Run the full desktop E2E suite in a disposable Windows profile or VM. Its fixture changes startup registration, replaces app data and restores the taskbar. Test physical phones, browser certificate trust, signed upgrades and rollback, desktop UI, and sustained idle and active resource use before publishing.
