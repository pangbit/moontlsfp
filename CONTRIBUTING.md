# Contributing

Keep changes focused. Use English Conventional Commits and commit tests
with behavior changes. Cite the specification or independent reference
behind each compatibility change.

Run `moon fmt --check`, `moon check --target native --deny-warn`,
`moon test --target native --deny-warn`, and `moon info` before review.
Track public interface changes. Fixtures must be synthetic or explicitly
redistributable; never commit real captures, credentials, or private logs.

When adding or removing a release file, update both `.moonignore` and
`RELEASE_FILES` in `tools/check_package.py`. Run `python3 tools/check_package.py`
to verify the ZIP and exercise the public API in a standalone consumer.
