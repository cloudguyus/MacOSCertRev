# CertScribe Privacy Policy

Last updated: 19 December 2026

CertScribe is a native macOS app for inspecting X.509 certificates. This policy describes what the app does with data on your Mac.

## Data collection

CertScribe does not collect personal data.

The app has:

- no accounts
- no analytics or telemetry
- no advertising
- no tracking
- no crash-reporting service operated by the publisher

Certificate files you open stay on your Mac. CertScribe reads them into memory for the current session so it can show the certificate, chain, and trust result. It does not import certificates or private keys into Keychain.

## Network use

CertScribe makes network requests only when you turn on **Fetch intermediates**.

That option is off by default. When it is on, macOS trust evaluation may download a missing intermediate certificate from a CA server listed in the certificate's Authority Information Access (AIA) extension. Those requests go to the CA hosts named in that certificate. CertScribe does not send the certificate, its private key, or any personal data to the publisher.

When **Fetch intermediates** is off, trust evaluation uses the certificates in the file and the local trust store only.

## Files and permissions

CertScribe is sandboxed. It reads a certificate file only after you open it, drop it on the window, or ask Finder to open it with CertScribe. Access is read-only.

The sidebar divider position may be remembered in the app's own preferences on this Mac. That preference stays on the device and is not sent anywhere.

## Children

CertScribe is a utilities app for inspecting certificate files. It does not knowingly collect personal data from anyone, including children.

## Changes

If this policy changes, the updated text will be published with the app and in this repository.

## Contact

Questions about this policy can be filed on the project repository: [https://github.com/cloudguyus/MacOSCertRev](https://github.com/cloudguyus/MacOSCertRev).
