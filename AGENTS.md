# Agent instructions

This repository has three programs: `http-proxy` (`./src`), `reverse-proxy` (`./cmd/reverse-proxy`), and `agent` (`./cmd/agent`). Users must experience them as one product.

## Project stage

This project is in alpha. Breaking changes to config keys, commands and flags are fine. Drop old names without adding aliases.

Docs, examples and comments describe the current behaviour as if it had always worked that way. Do not write "previously", "changed from", or migration notes.

## Consistency

- When changing user-facing behaviour in one program, check the other two and apply the change wherever it makes sense.
- Put shared behaviour in `internal/` instead of copying it between programs.
- If a program needs to behave differently, confirm with the user first.

## Command line

- Define each program with `cli.Program`. Commands, flags, help, exit codes, signals, and version output belong in `internal/cli`.
- Do not add flags or commands to only one program. Settings belong in the config file.

## Config

- Load files with `internal/configfile`, and use its helpers for listen addresses, time values, relative paths, and field paths in errors.
- Use `snake_case` keys. The same concept has the same key, shape, default, and validation in every program.
- Reuse the shared types and validators for credentials, proxy URLs, certificates, and CA files. Credentials go in an `auth` object, never in a URL.

## Error messages

- The shape is `<program>: <command>: config <path>: <field>: <problem>`, leaving out parts that don't apply. Add each prefix once.
- Start in lowercase with no trailing period. Say what is wrong and, where useful, what is expected.
- Reuse existing wording for the same kind of problem, such as `is required` or `must not be empty`.

## Behaviour

- Validate the whole configuration before applying a reload. A failed reload leaves the active configuration unchanged. Opening listen addresses is the only part of a reload that may apply partially.
- A reload adds and removes listen addresses. It closes removed addresses first, disconnecting their connections, then opens added ones. Unchanged addresses keep their listener and connections.
- A failure to open a listen address is logged at `error` and the reload carries on. The comparison is against the addresses that are open, not the previous configuration, so the next reload retries.
- Reject reloads that switch a listener between HTTP and HTTPS.
- Log only through `internal/logging`, never with the `log` package or by printing to standard error. Use a level: `error` for failed reloads and unexpected stops, `warn` for insecure settings and failures that are worked around, `info` for listening or connection targets, connection state changes with their reason, reloads, and shutdown, and `debug` for diagnostic detail. Do not prefix messages with `warning:`.
- Give every `http.Server` `ErrorLog: logger.ErrorLog()`. Log keys, such as `log.level`, are the same in every program and are parsed by `logging.Parse`.
- Of the `log` settings, a reload may change only `log.level` and `log.access.enabled`.
- When a reload changes a setting that applies only to later connections, log a `warn` saying so. When it changes one that needs a new connection to apply, reconnect or disconnect, and log the reason at `info`.
- Never fail silently. Never log passwords.

## Documentation

- `README.md` gets end users started: install, configure, run, verify. `docs/` has one page per topic. `CONTRIBUTING.md` covers building from source, tests, and other developer work.
- When you change user-facing behaviour, update the `docs/` page that covers it and the example of every program it affects.
- Each program's example in `examples/` documents every key that program accepts: what it does, whether it is required, its default, and what a reload does with it. The docs explain behaviour and link to the examples. They do not repeat defaults or per-key reload outcomes.
- Examples are valid configurations, but they need not load as they are, because that depends on the environment they run in: files that must exist, ports that must be free, permissions to read or bind, and so on. Set a key that names a real file, such as `tls.cert`, if it is required, and comment it out if it is optional. Comment out only that key, never the object around it or its siblings.
- Keep each detail in one place, and link to it from elsewhere.

## Before finishing

- Update `README.md`, `docs/`, `CONTRIBUTING.md`, `examples/`, and tests in the same change, as they apply.
- Run `gofmt -l .`, `go vet ./...`, and `go test ./...`.
