# Desktop updates

The desktop app uses Tauri's signed updater. A release-only configuration points the app at
`https://downloads.aifree.sg/desktop/stable.json`. The app keeps the public verification key in
the signed executable and verifies every downloaded update before it installs anything. The
embedded release configuration enables the updater on every platform.

## Release prerequisites

The following are external release inputs and are intentionally absent from the repository:

1. `TAURI_SIGNING_PRIVATE_KEY` holds the durable private key for all desktop updater releases.
   Store it as a protected GitHub Actions secret. Losing it prevents future releases from updating
   installed clients.
2. `AIFREE_UPDATER_PUBLIC_KEY` holds the matching public key. The release workflow embeds it in
   each release build. It is separate from the private key and may be stored as a protected secret
   for release configuration.
3. `downloads.aifree.sg` serves immutable package files at
   `/desktop/<version>/<target>/<file>` and the current manifest at `/desktop/stable.json` over HTTPS.
   Its public R2 bucket CORS policy must permit `GET` from both `https://aifree.sg` and
   `https://app.aifree.sg`; the browser download chooser reads only the public manifest with no
   credentials. Purge the custom-domain cache after changing that policy.
4. macOS builds use the main-only GitHub `release` environment. Set `MACOS_TEAM_ID` as an environment
   variable. Store the Developer ID Application and Developer ID Installer identities together in a
   password-protected PKCS#12 archive using the `MACOS_SIGNING_CERTIFICATES_P12` (base64) and
   `MACOS_SIGNING_CERTIFICATES_PASSWORD` environment secrets. Set `MACOS_NOTARY_PRIVATE_KEY` to the
   App Store Connect `.p8` contents and provide the matching `MACOS_NOTARY_KEY_ID` and
   `MACOS_NOTARY_ISSUER_ID` environment secrets.
5. Windows builds use Azure Artifact Signing through OIDC in the same `release` environment. The
   signing principal needs the Certificate Profile Signer role on the selected profile. The workflow
   verifies the Windows Authenticode signatures before signing the installer for updates. Linux
   packages rely on the updater signature.

The 0.1.0 application and the Windows and macOS packages of 0.2.5 require a one-time manual
installation of the current package before the app can receive later updates.

## Publishing

Run **desktop-release** on `main` with a new SemVer version. The workflow builds each supported
platform, bundles `aifree`, sing-box and frpc with the application, signs the updater package, and
creates `stable.json`. macOS is a universal `arm64` + `x86_64` application: the app and all three
helpers are checked for both architectures. The same signed application archive is registered for
both `darwin-aarch64` and `darwin-x86_64` updater keys; its first-install DMG is published as
`darwin-universal`. The manifest job verifies that every platform has exactly one package and
signature. The release configuration sets `requireSignedVersion`, so the updater rejects a package
whose signed version differs from the manifest version. The workflow binds any manually produced
Debian signature to the same release version.

Download `aifree-stable-update-<version>`. The macOS job signs the universal app and its helpers
with Developer ID Application and signs the package inside the DMG with Developer ID Installer.
It notarizes and staples both the app and the DMG, signs the final app archive for Tauri, and
checks the Installer signature before uploading. The DMG opens Installer, which installs the app
and registers `/usr/local/bin/aifree`. Upload every versioned installer and updater artifact before
replacing `stable.json`, and verify every published object URL, including `installers`, before
that replacement.
The manifest references AppImage and Debian packages on Linux, NSIS on Windows, and one universal
macOS application-bundle archive. The release artifact also includes the universal `.dmg` and `.deb`
first-install packages. Windows uses Tauri's passive installer mode and may show installer progress
while it applies the update.

For a Windows packaging correction before the version is published, the `windows_only` input
rebuilds both signed NSIS installers. Reuse the other platforms' artifacts only if their
source and build configuration match, and regenerate the manifest with the verified replacement files.

The desktop workflow also builds standalone Linux CLI archives using `cli-release.yml`. For a CLI-only release,
dispatch that workflow on `main`, then publish the two verified archives and their checksums at
`/cli/releases/<version>/linux-<arch>/` on the download host. Publish the tagged read-only script at
`/cli/releases/<version>/doctor.sh` and point both marketing download pages to the new files. Publish a GitHub
release tagged `cli/v<version>` and keep the desktop release as GitHub's latest by passing `--latest=false`.
The [client instructions](../client/README.md) describe the SSH install and service setup.

On Linux, Tauri selects the updater payload that matches the installed bundle type. An AppImage
replaces the AppImage. A Debian installation uses `pkexec` to run `dpkg`, so the desktop user may
receive an administrator-credential prompt before the package update completes.

## Client behavior

The app checks for a signed update at launch and when you reopen it from the system tray. A
home-screen notice opens the update settings. Select Download update while connected, then
install once the signature check succeeds. The verified package stays available for this app
session. Disconnect and install explicitly stops an active tunnel and waits for teardown before
running the installer. If rule protection remains active, turn it off in Settings before
installing so the updater can replace the bundled helper.

The background check runs again after six hours when the app is up to date. An offer that the
user leaves to the scheduler can install automatically after it has been shown and the tunnel
is idle. Manually starting the download leaves installation to the user. Later defers an offer
for the current session, and an explicit check reopens it. Background failures refresh the
signed manifest with bounded backoff.

Before replacing the stable manifest, test it through a separate update feed. Confirm that an
updater-capable earlier build detects the new manifest, installs it after disconnecting, restarts,
and reconnects with the existing device session. Open a fresh terminal and confirm `aifree --version` matches the
updated app. On a Mac originally installed through a drag-and-drop DMG, run the Installer once to register the
command. Repeat package and command verification for macOS, Windows, and Linux.

## Validation history

The development check covers the macOS Apple Silicon Rust test suite, the updater-enabled compile
path with a generated release configuration, and fixture validation for the release configuration,
seven installer entries, and both macOS updater keys. Earlier Apple Silicon updater validation used
an ephemeral signing key and a local-only feed. A 0.2.0 application downloaded the signed 0.2.1
application archive, replaced itself, restarted, and reported 0.2.1. The test key, app, and feed
were removed afterward.

The local universal DMG passed image verification and contained `arm64` and `x86_64` slices in
the app and all three helpers. The helpers ran natively and under Rosetta, and the test updater
signature verified against the universal archive and its version. That test bundle did not use
Developer ID signing or notarization. The release still needs acceptance on an Apple silicon
Mac and an Intel Mac after signing and notarization.

Windows x64, Windows ARM64, Linux x64, and Linux ARM64 installer and restart behavior remain
release-acceptance checks. In particular, a Windows ARM64 cross-build or artifact is not evidence
that the installer completed on Windows ARM64.
