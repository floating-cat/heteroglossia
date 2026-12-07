# AGENTS.md

Guidance for coding agents that work in this repository.

## Project

heteroglossia (`hg`) is a single Go binary that acts as a proxy client or a
proxy server, depending on its JSON config. A client takes HTTP/SOCKS5 traffic
and routes it (by domain/IP rules) to `direct`, `reject`, or a remote hg server
over one of four carrier protocols: Shadowsocks 2022, Trojan, NaiveProxy, or
SunnyQUIC.

Before adding a dependency or a protocol feature, read `docs/adr/`. ADR 0001
covers major third-party libraries, and ADR 0002 lists features that this app
deliberately does not implement.

## Commands

```sh
# Build
go build ./...
# Run tests
go test -timeout 5s ./...
# Run linters
golangci-lint run --timeout 1m
# Run with client/server configuration
go run . -db domain-ip-set-rules-sample.db client_example.conf.json
go run . -db domain-ip-set-rules-sample.db server_example.conf.json
```

## Layout

```text
main.go                       Entry point: parses the config, starts the
                              inbound servers, the router, and the updaters
conf/                         Config structs, validation, and rule matchers
transport/                    Inbounds, router, and outbound carriers
  ss_carrier/                 Shadowsocks 2022 carrier
  tr_carrier/                 Trojan carrier
  np_carrier/                 NaiveProxy carrier
  sq_carrier/                 SunnyQUIC carrier
util/                         Shared helpers: errors, log, net, TLS, updater,
                              system proxy, and test helpers
  testutil/                   Shared client/server test templates
docs/adr/                     Architecture decision records (ADRs)
docs/notes.md                 Other known limitations
misc/                         Internal install, snapshot build, and manual
                              test scripts, plus the test TLS cert and key
.agents/skills/asd-ste100     ASD-STE100 skill (git submodule)
client_example.conf.json      Sample client config
server_example.conf.json      Sample server config
domain-ip-set-rules-sample.db Sample rules DB
```

## Conventions

- Don't use an `if` statement with an initializer.
- Comments:
  1. Wrap at 80 columns.
  2. Write them in ASD-STE100 with the skill in `.agents/skills/asd-ste100`.
  3. Never write "you".
  4. Keep spec quotes verbatim.
  5. Explain "why", not "what". Write no comment for obvious code.
- Errors: use `util/errors`, not the standard `errors` package.
  `errors.New` and `errors.Newf` capture stacks. `errors.WithStack` wraps
  foreign errors (`errors.WithStack2` for `(value, error)` pairs).
  `errors.Append` joins errors.
- Logging: use `util/log` (`log.Info`, `log.InfoWithError`,
  `log.WarnWithError`, `log.Error`, `log.Fatal`) with key/value pairs.
- Tests: use `github.com/shoenig/test/must` for assertions.
- Docs (`docs/`): refer to the project as "this app", not "hg" or
  "heteroglossia".
