## What changed and why

<!-- Link related public issues and explain the change. -->

## Verification

<!-- List the commands you ran, the platform/version, and the result. Explain any skipped checks. -->

Suggested checks where applicable:

- `./gradlew --no-daemon :cli:test`
- `./gradlew --no-daemon :cli:installDist`
- `./gradlew --no-daemon :app:assembleDebug`

## Checklist

- [ ] Added or updated regression tests for behavior changes, or explained why none were needed.
- [ ] Documented API, behavior, configuration, compatibility, or user-visible changes where applicable.
- [ ] Reviewed the diff for credentials, private data, and sensitive logs.
- [ ] Preserved evidence-confidence and output redaction guarantees, or documented and tested the intended changes.
- [ ] Used only synthetic or authorized fixtures.
