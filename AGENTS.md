# Agent instructions

This repository has three programs: `http-proxy` (`./src`), `reverse-proxy` (`./cmd/reverse-proxy`), and `agent` (`./cmd/agent`). Users must experience them as one product.

## Consistency

- When changing user-facing behaviour in one program, check the other two and apply the change wherever it makes sense.
- Put shared behaviour in `internal/` instead of copying it between programs.
- If a program needs to behave differently, confirm with the user first.

## Command line

- Define each program with `cli.Program`. Commands, flags, help, exit codes, signals, and version output belong in `internal/cli`.
- Do not add flags or commands to only one program. Settings belong in the config file.

## Config

- Load files with `internal/configfile`, and use its helpers for listen addresses, durations, relative paths, and field paths in errors.
- Use `snake_case` keys. The same concept has the same key, shape, default, and validation in every program.
- Reuse the shared types and validators for credentials, proxy URLs, certificates, and CA files. Credentials go in an `auth` object, never in a URL.

## Error messages

- The shape is `<program>: <command>: config <path>: <field>: <problem>`, leaving out parts that don't apply. Add each prefix once.
- Start in lowercase with no trailing period. Say what is wrong and, where useful, what is expected.
- Reuse existing wording for the same kind of problem, such as `is required` or `must not be empty`.

## Behaviour

- Validate the whole configuration before applying a reload. A failed reload leaves the active configuration unchanged.
- Reject reloads that change a listen address or switch a listener between HTTP and HTTPS.
- Log to standard error: listening or connection targets, warnings (prefixed `warning:`), connection state changes with their reason, reloads, and shutdown.
- Never fail silently. Never log passwords.

## Before finishing

- Update `README.md`, `examples/`, and tests in the same change.
- Run `gofmt -l .`, `go vet ./...`, and `go test ./...`.
