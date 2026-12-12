# Contributing

Keep changes focused. Use English Conventional Commits and commit tests
with behavior changes. Cite the specification or independent reference
behind each compatibility change.

Run `moon fmt --check`, `moon check --target native --deny-warn`,
`moon test --target native --deny-warn`, and `moon info` before review.
Track public interface changes. Fixtures must be synthetic or explicitly
redistributable; never commit real captures, credentials, or private logs.
