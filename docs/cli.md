# FlutterGuard CLI

Headless scanner for a single APK. Same analysis engine as the Android app,
plain JVM runtime, no Android SDK or device required.

```bash
flutterguard scan INPUT.apk --json OUTPUT.json [--sarif OUTPUT.sarif] [--fail-on confirmed]
```

Build the launcher distribution:

```bash
./gradlew :cli:installDist
cli/build/install/flutterguard/bin/flutterguard --help  # prints the usage line, exit 2
```

Requires JDK 17 or newer. The distribution bundles the engine, `org.json` and
`kotlinx-coroutines-core`; nothing is downloaded at runtime.

## Exit codes

| Code | Meaning |
|------|---------|
| `0`  | Scan completed; gate not requested or not hit. |
| `1`  | Scan completed and the requested gate was hit (`--fail-on confirmed` with at least one `CONFIRMED` finding). |
| `2`  | Invalid arguments, unreadable/unsupported input, scan failure (including cancellation), or output failure. |

A gate hit is evaluated only after both outputs are published, so `1` can never
hide a scan or write error. A `CONFIRMED` finding means the artifact itself
proves the configuration (see the in-app confidence model); it is not an
exploitability verdict.

## Output safety

- `--json` and `--sarif` may not be the input APK, a symlink to it, a hardlink
  or a symlinked-parent alias of it (`Files.isSameFile` plus resolved-path
  comparison). The input is opened read-only and is never truncated.
- An existing output file is refused with exit 2. New output is staged as
  sibling temporary files, `fsync`ed, then published with atomic moves; a
  destination that appears while the scan is running is refused rather than
  replaced, and a failed publication rolls back anything already published.
  Temporary files are removed on failure.
- Progress and errors go to stderr. Commands such as
  `flutterguard scan app.apk --json report.json > /dev/null` therefore lose no
  diagnostics. stdout stays empty; the report lives in the `--json` file.
- Progress lines carry a stage name and percentage only. No recovered value,
  snippet, host or file content is ever printed. Interrupting the CLI thread
  cancels the scan and exits 2.

## JSON

`--json` is the engine's redacted report, schema `flutterguard/report/2`
(`ReportExport.toJson`, `sensitive = false`). Detected secret values are masked;
they are never written to disk by the CLI.

## SARIF 2.1.0

`--sarif` emits one run to the GitHub code-scanning shape:

- `tool.driver.name = "FlutterGuard"`,
  `informationUri = "https://flutterguard.dev/"`,
  `rules[]` = one entry per distinct reported finding id, with
  `shortDescription.text` (title), `help.text` (remediation) and
  `defaultConfiguration.level` (strongest level seen for that id).
- `results[]` = `ruleId`, `ruleIndex`, `level`, `message.text` (scrubbed detail,
  falling back to the title), `partialFingerprints` and one location.
- `partialFingerprints["flutterguardEvidence/v1"] = "<findingId>|<evidence.source>"`.
  Identity only: never a secret value, a snippet or a hash of one.
- Locations point at the scanned APK as a `file:` URI and carry **no**
  `region`/line data. The artifact is a binary; inventing source positions
  would be false precision.
- Levels: `CONFIRMED` + `CRITICAL|HIGH` → `error`; `CONFIRMED` + `MEDIUM|LOW` →
  `warning`; `CONFIRMED` + `INFO` and every `SUSPECTED` → `note`;
  `INFORMATIONAL` inventory is omitted by default.
- The document is parsed and structurally checked (`version`, `runs`,
  `tool.driver`, every `ruleId` resolving to a rule, `ruleIndex` in range)
  before it is written. A validation or write failure is exit 2.

## Consent-based usage event

The CLI can send one fixed usage event after a completed `scan` (exit `0` or the
gate's exit `1`). It is off by default and only works with current-policy
affirmative consent:

```json
{"schema":1,"event":"cli.completed"}
```

That is the entire body — no scan results, package or file names, findings,
counts, timings, paths, identifiers or host details. The endpoint is fixed at
`https://flutterguard.dev/api/events`; there is no flag, environment variable or
config field to change it. Requests are bounded (1s connect, 2s total), never
redirected, retried or queued to disk. A send failure can never change the exit
code, stdout, stderr or published reports.

On the first interactive scan the CLI asks on the console for consent. Only `y`
or `yes` count as acceptance; `n`, `no`, EOF and anything else default to no.
Acceptance is persisted before the event is sent, so it is not asked again; a
decline is persisted too. The preference lives at
`$XDG_CONFIG_HOME/flutterguard/analytics.json`, or
`~/.config/flutterguard/analytics.json` when `XDG_CONFIG_HOME` is unset. It is a
versioned, atomic write containing exactly `{"version":1,"consent":true}` (or
`false`). Missing, unreadable, corrupt and other-version files stay off.

Manage it explicitly without running a scan:

```bash
flutterguard analytics status    # report the current preference; sends nothing
flutterguard analytics enable    # opt in; sends nothing
flutterguard analytics disable   # revoke; sends nothing
```

None of the `analytics` commands emit an event; `enable` does not send one
either. CI and other non-interactive invocations never prompt or send, even when
a previous opt-in is stored — this includes `CI=true` and `GITHUB_ACTIONS=true`.
The CLI does not infer consent from a buffered input stream.

The network endpoint necessarily sees the source IP of the request. The
application adds no identity or scan-derived header and the service does not
store the IP, but the event is **not anonymous to network operators**; do not
describe it as anonymous tracking.

## Continuous integration

`.github/workflows/apk-scan.yml` checks out the repository, sets up JDK 17, runs
`:cli:test`, builds the CLI distribution, builds FlutterGuard's own debug APK as
the owned fixture, scans it into JSON + SARIF, retains both as workflow
artifacts for 14 days, and (in a separate job) uploads the SARIF to code
scanning. Only that upload job requests `security-events: write` (plus
`actions: read`, which `upload-sarif` needs on private repositories); fork pull
requests skip it, which does not fail the job. The benchmark step runs only where
its pre-built fixtures exist: the three required `benchmark-app/dist/*.apk`
samples are built locally and are not committed, so a fresh checkout skips the
step instead of failing on missing samples.

The workflow does not use `--fail-on`: FlutterGuard's debug build legitimately
contains `CONFIRMED` findings (debuggable manifest, debug certificate), so the
gate would reject the repository's own fixture. Gate usage belongs to the
project being scanned.

## Limits

- Local structural validation is not GitHub acceptance. Code-scanning ingestion,
  alert display and deduplication by fingerprint are unverified until the
  workflow actually runs on GitHub with those permissions.
- One APK per invocation; split APK sets are not assembled here.
- The report is static artifact evidence. It never proves runtime behaviour or
  exploitability, and the SARIF locations never imply recovered source code.
