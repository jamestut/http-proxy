# Contributing

This repository has three programs: `http-proxy` in `./src`, `reverse-proxy` in `./cmd/reverse-proxy`, and `agent` in `./cmd/agent`. They must behave as one product. [AGENTS.md](AGENTS.md) has the rules that they share, for the command line, the configuration, error messages, logging, and reload.

## Build from source

You need Go 1.26.11, the version in `go.mod`. Set `GOTOOLCHAIN` to use it for builds and checks that you run by hand. Go downloads that version if you do not have it. Build each program with `go build`:

```sh
export GOTOOLCHAIN=go1.26.11
go build -o http-proxy ./src
go build -o reverse-proxy ./cmd/reverse-proxy
go build -o agent ./cmd/agent
```

A binary from a plain `go build` reports the version `dev` and an unknown build date when you run `<program> version`.

## Build the release binaries

`build.sh` builds all three programs for macOS ARM64, Linux ARM64, and Linux x64 into `dist/`. It sets `GOTOOLCHAIN` itself, so it always builds with Go 1.26.11. It names each file `<program>-<os>-<arch>`, where `<os>-<arch>` is `darwin-arm64`, `linux-arm64`, or `linux-x64`.

```sh
./build.sh
```

Add `--archive` to package each binary as a `.tar.xz` archive. This produces the `.tar.xz` files that users download from the releases page. It needs the `tar` and `xz` commands.

The script builds without cgo, so the binaries do not depend on system libraries. It stamps each binary with the build time in UTC and a version:

- A tag on the current commit, if the working tree is clean and the commit has a tag.
- Otherwise the short hash of the current commit.
- A `-dev` suffix after the short hash if the working tree has uncommitted changes. A tag on the commit does not count then.
- `unknown`, outside a Git repository.

## Make a release

1. Check that the working tree is clean and that the checks below pass.
2. Tag the commit, such as `git tag v0.1.2`, and push the tag.
3. Remove `dist/`, so that no file from an earlier build is left. `xz` refuses to overwrite an existing `.tar.xz` file, so the build stops if one is left, and an old file could be uploaded with the new ones.
4. On a clean tree at that commit, run `./build.sh --archive`. The version in the binaries is the tag only if the tree is clean.
5. Create a release on GitHub for the tag, and upload the files `dist/*.tar.xz` to it.

## Checks

Run these before you finish a change, with `GOTOOLCHAIN` set as in [Build from source](#build-from-source). Each must pass, and `gofmt` must print nothing:

```sh
gofmt -l .
go vet ./...
go test ./...
```

## Documentation

Update the documentation and the tests in the same change as the code.

- `README.md` is for people who want to start using the project. It covers getting started and links to every page in `docs/`. Developer information, such as building and releasing, goes in this file.
- Each topic has one page in `docs/`. Link to a topic instead of repeating it.
- Every configuration key is in the example file of each program that accepts it, in `examples/`. A comment above the key says what it does, whether it is required or optional, its default, and what a reload does with it. The examples are valid configurations, but whether one loads as it is depends on the environment: files that must exist, ports that must be free, permissions to read or bind. Required keys that name real files are set, and optional ones, such as `proxy.tls` and `agent_listener.tls`, stay commented out.
- The pages in `docs/` explain behaviour. They link to the examples and do not repeat per-key defaults or per-key reload outcomes.
- Write plain ASCII, with short sentences. Do not wrap Markdown paragraphs. Write each error message exactly as the program prints it.

A `//` line in an example is a commented-out config line when, after the slashes, an optional space, and any more whitespace, its text starts with `"`, `{`, `}`, `[`, or `]`. Every other `//` line is prose. Never start a line of prose with one of those characters, such as a quoted value like `"info"`, or the tests treat it as config. Keep a commented-out line valid, so that it works when you uncomment it.

The tests keep the documentation honest. The tests check each example with every commented-out line uncommented and the files that it names provided. It must have every key that its program accepts, live or commented out. The tests also check the links to `docs/` pages in the examples. Another test checks that every link in `README.md`, `CONTRIBUTING.md`, and `docs/` points at a file and a heading that exist, and that every `examples/` file that the text names exists.
