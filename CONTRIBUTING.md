# Contributing to FlutterGuard

Thanks for improving FlutterGuard's Android app, shared JVM engine, and CLI. Start with [GitHub Issues](https://github.com/anasfik/FlutterGuard/issues) for bugs and proposals. Report sensitive security problems privately as described in [SECURITY.md](SECURITY.md).

## Build and test

Use JDK 17 or newer; Android app builds also require an Android SDK configured with `local.properties`. For the CLI and its regression tests:

```sh
./gradlew --no-daemon :cli:test
./gradlew --no-daemon :cli:installDist
```

For app changes, build an owned debug APK:

```sh
./gradlew --no-daemon :app:assembleDebug
```

See [docs/cli.md](docs/cli.md) for the CLI and output contract and [the APK scan workflow](.github/workflows/apk-scan.yml) for the existing CI fixture.

## Evidence and privacy

- Keep changes focused; add tests for changed detector behavior, confidence classifications, evidence identity, and output safety.
- Distinguish confirmed artifact facts from leads and informational inventory. Do not inflate confidence or interpret a static match as proof of exploitability.
- Use synthetic or owned fixtures only, with no private third-party APKs or secrets. Check that no raw recovered value, private path, or other sensitive data appears in exported reports or logs.
- Preserve offline Android behavior and the documented CLI consent and non-interactive behavior. Explain any changes to report formats or CLI exit codes.
- Document user-visible changes and report checks actually run. Use debug builds for verification; do not commit signing keys or credentials.
