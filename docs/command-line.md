# Command line

All three programs use the same commands, options, exit codes, and signals.

## Commands

```text
<program> run -c <path>     Start the program with a configuration file
<program> reload -c <path>  Reload the configuration of the instance started with <path>
<program> version           Show the version, build date, and Go version
<program> help              Show the help
```

`--config` is the long form of `-c`, and `run` and `reload` require it. A relative path is made absolute from the directory where you run the command. The file is JSON with comments. See [Configuration](configuration.md).

`run` stays in the foreground until the program stops. `reload` asks a running program to read its configuration file again. See [Reload](reload.md).

`version` prints the version, the build date, and the version of Go that built the binary. A binary from a release has the version of its release. A binary from a plain `go build` prints `dev`. See [Contributing](../CONTRIBUTING.md).

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The command succeeded. A program that stops after `SIGINT` or `SIGTERM` also exits with `0`. |
| `1` | The command failed. For example, the configuration is invalid, an address cannot be opened, or `reload` found no running program. |
| `2` | Invalid usage, such as a missing `--config`, an unknown command, or an unexpected argument. |

An `agent` that another agent replaces, or that the reverse proxy no longer has an upstream for, exits with `0`. See [Agent connections](reverse-proxy.md#agent-connections).

## Signals

| Signal | Effect |
| --- | --- |
| `SIGINT`, `SIGTERM` | Stop the program. Ctrl+C sends `SIGINT`. The program logs `received SIGTERM; shutting down` and exits. See [Shutdown](logging.md#shutdown) for what it does with open connections. |
| `SIGHUP` | Reload the configuration. A failed reload is logged and the program keeps running. |

## One instance per configuration file

A program runs one instance for each configuration file. Starting a second one with the same file fails:

```text
http-proxy: run: another instance is already running with config /etc/http-proxy/config.json
```

The program and the absolute path of the file identify the instance. Two paths that lead to the same file, such as one through a symbolic link, count as two instances.

## Control socket

A running program listens on a private Unix socket. The `reload` command connects to it, so it must find the socket of the program that you started with the same configuration file.

The socket is in a directory that only your user can use:

- `$XDG_RUNTIME_DIR/http-proxy/` if the variable `XDG_RUNTIME_DIR` is set.
- Otherwise, `http-proxy-<UID>/` under the temporary directory, which is `$TMPDIR`, or `/tmp` if that is not set.

The file name comes from the program name and the absolute path of the configuration file.

Run `reload` as the same user as the running program, and with the same environment, in particular `XDG_RUNTIME_DIR` and `TMPDIR`. A different user or a different value for these looks in a different directory and finds nothing. This matters when a service manager starts the program, because its environment is usually not the one of your shell. See [Run under a service manager](reverse-proxy.md#run-under-a-service-manager).

If `reload` cannot find the running program, it fails with:

```text
http-proxy: reload: no running instance uses config /etc/http-proxy/config.json
```

The program is not running, or it was started with a different path to the file, or `reload` looks in another directory. Check the three in that order.
