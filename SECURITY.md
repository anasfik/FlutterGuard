# Security policy

This policy covers FlutterGuard's Android app, shared analysis engine, CLI, and the handling and export of scan results.

Please report a suspected vulnerability privately by emailing [work@gwhyyy.com](mailto:work@gwhyyy.com). Do not open a public issue or pull request containing vulnerability details, credentials, or private user data.

Scan only apps you own or are authorized to test. Do not upload private or third-party APKs, real secrets, unredacted scan output, or private evidence to public issues. Suspected findings in apps scanned by FlutterGuard should be disclosed to their respective owners, not published here; only defects in FlutterGuard itself belong in this security channel.

A static artifact finding is evidence to interpret, not proof of exploitable behavior. Treat deliberately revealed or sensitive exports as private.

A useful report includes:

- The app/CLI version, Android version or JVM environment, and scan mode.
- A minimal synthetic or owned APK fixture (or a redacted summary of how to reproduce it). Do not send an actual sensitive APK unless a secure, authorized transfer is arranged.
- The expected versus observed behavior, affected rule or report field, and possible security or privacy impact.

When practical, reproduce against the latest published release and state the exact version you tested. Coordinate disclosure with the maintainer before publishing technical details. There is no guaranteed response or fix deadline.

For ordinary bugs, feature requests, or usage questions without sensitive information, use [GitHub Issues](https://github.com/anasfik/FlutterGuard/issues).
