# ADR 0001: Major Third-Party Go Libraries

## Context

This app uses the standard library when possible. It adds a library only when
the standard library does not supply the function. Each library must:

- Be pure Go, because this app is one static binary built with
  `CGO_ENABLED=0`.
- Be well maintained, with a small list of open issues.
- Have few transitive dependencies.

## Decision

- `mdobak/go-xerrors`: Errors that record a stack trace when they occur, to
  help diagnose problems.
- `nobl9/govy`: Config validation. It defines rules in code, not in struct
  tags, so the rules can be more fine-grained and the errors for an invalid
  config file are clearer. `go-playground/validator` has many open issues and
  more transitive dependencies.
- `quic-go/quic-go`: The QUIC protocol. The standard library has no
  production-ready QUIC support.
- `shoenig/test`: Short test assertions. `stretchr/testify` has many open
  issues and more transitive dependencies.
- `tebeka/atexit`: Cleanup on exit, for example to unset the system proxy.
- `modernc.org/sqlite`: Pure-Go SQLite for the rules database. No cgo.

## Consequences

- This app stays one pure-Go binary that cross-compiles for all targets.
- Update this ADR when a major library is added, removed, or replaced.
