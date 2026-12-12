# Native application launcher

`run.sh` manages sekscan's local dashboard as a background process on Linux.
It requires Bash, `flock`, `curl`, and Go for builds. It can be invoked from any
directory. The existing application executable and direct CLI remain available.

```sh
cp .env.example .env  # first setup only; run.sh also creates it if absent
# Edit .env for your workspace, port, and application settings.
./run.sh build
./run.sh start
./run.sh status
./run.sh logs
./run.sh logs --follow
./run.sh restart
./run.sh stop
./run.sh clean
```

The default URL is `http://127.0.0.1:8080`. `start` builds automatically only if
`.run/sekscan` is missing; after source changes run `stop`, `build`, then `start`.
`build` verifies Go modules, runs tests/vet by default, and builds without changing
module declarations. Set `SEKSCAN_BUILD_TESTS=false` to skip tests/vet. `build`
refuses to replace a running dashboard binary. Go must satisfy `go.mod`.

`stop` sends SIGTERM and waits for graceful shutdown. The launcher records the
PID and Linux process start time and checks the executable before signaling it.
It refuses to force-kill a process that exceeds `SEKSCAN_STOP_TIMEOUT`.
Concurrent lifecycle commands are serialized with `flock`.

`clean` stops the dashboard and removes only `.run/sekscan`, temporary build
output, the PID file, and `.run/app.log`. It preserves `.env`, workspace settings,
databases, reports, scanner installations and caches. Logs append across starts;
`logs` shows the last `SEKSCAN_LOG_LINES` lines and `logs --follow` follows output.

## Configuration

`.env.example` lists launcher settings. `.env` is ignored by Git and created with
private permissions. An alternate file can be selected with:

```sh
SEKSCAN_ENV_FILE=/path/to/settings.env ./run.sh start
```

The file uses literal `KEY=value` lines, optionally enclosed in matching single
or double quotes. Blank lines and whole-line comments are allowed. Do not use
`export`, inline comments, shell substitutions, multiline values or variable
references: the launcher deliberately does not execute or interpolate them.
File values override inherited environment values. Relative paths start at the
repository directory, including paths from an alternate environment file.

To seed a new workspace, put compact application JSON in `SEKSCAN_SETTINGS_JSON`.

```dotenv
SEKSCAN_PORT=8090
SEKSCAN_WORKSPACE=.
SEKSCAN_SETTINGS_JSON='{"version":2,"project":{"namespace":"engineering"},"checks":{"kics":true},"policy":{"fail_at":"high"}}'
```

On the first `start` or `cli`, the launcher validates the initial JSON and
creates `.run-settings.json` in the workspace. All subsequent launches read
that file. Changes to `SEKSCAN_SETTINGS_JSON` no longer overwrite it. Edit
`.run-settings.json` directly or use Settings. The launcher preserves a
separate `sekscan.json` if present. To select a different existing file, set
`SEKSCAN_CONFIG_FILE` in `.env`. The selected file becomes the active file
for the dashboard editor and CLI. Restart after changing launcher or login
variables.

`SEKSCAN_PROJECT` optionally filters history. `SEKSCAN_REPORT_DIR` instead serves
an existing report directory; leave `SEKSCAN_PROJECT` empty for report mode.
The dashboard remains loopback-only, with its existing Host/Origin checks.

Database credentials belong in `SEKSCAN_DB_DSN`, with storage driver/settings in
the JSON. Do not put credentials directly in JSON. The loader also accepts
`GITHUB_TOKEN`, `GH_TOKEN`, `TRIVY_*`, `SYFT_*`, `GRYPE_*`, `AWS_*`, `AZURE_*`, Go
proxy/private-module settings, and HTTP proxy settings. Scanner subprocesses
still use sekscan's existing environment filtering.

## Settings editor

Open **Settings** in the unfiltered local dashboard. It opens without a key.
Only use this dashboard on a trusted machine. Other users and processes with
access to the loopback server can edit executable settings and start scans.
Keep it off shared networks and reverse proxies.

- **Registries** lets you add, inspect, edit and delete
  [registry profiles](IMAGES.md#registry-profiles) and preview or run image scans.
  Deleting a profile preserves its scan history.
- **Scan defaults** controls checks, timeout and failure severity. **Automatic**
  follows installed tools. **Always on** and **Off** persist a choice even if the
  installation changes. Select **Automatic** and save to clear a previous override.
- **Edit JSON** edits the complete selected file, including paths, storage,
  tools, extensions, policies and exceptions. Use **Reload from disk** after
  editing in another program. If the file changed on disk, a stale save or
  scan request is rejected. Reloading discards any unsaved changes.

The editor validates the draft, writes the previous bytes to a private,
timestamped file in `.sekscan-backups/` beside the active config, then replaces
the active file atomically. A failed backup leaves the original intact. The UI
shows the backup location. To restore one, paste its contents into **Edit JSON**
and save. This also backs up the version being replaced. Direct writes by an
external text editor bypass the app's backup step. The dashboard requires a
regular config file and a private backup directory. Protect and retain backups
according to your local policy.

The CLI reads the active file on each invocation. Dashboard registry tasks
read it when launched. Restart the dashboard after changes to workspace paths,
namespace or storage. Running tasks keep their original settings. The editor
is absent from project-filtered views, standalone reports and servers without a
selected config file. For a native installation, use `sekscan init` before
`sekscan serve` to initialize a file if needed.

## Scans and preparation

Starting the dashboard does not perform scans or download scanners. Use `cli`
to run application commands with the same environment, workspace, and config:

```sh
./run.sh cli prepare --all --yes
./run.sh cli scan dir:/path/to/project --project my-project
./run.sh cli history projects --json
```

Do not supply conflicting `--home`/`--config` flags to `cli`. CLI commands run in
the foreground and retain their exit codes (including policy failures). Only the
dashboard started by `start` is controlled by `stop`.

## Launcher validation

Run the lifecycle integration tests against a built application:

```sh
SEKSCAN_TEST_BINARY="$PWD/.run/sekscan" \
  python3 -m unittest discover -s scripts/tests -p test_run.py -v
```

Tests use temporary directories and loopback ports. They cover startup, restart,
shutdown, log access, settings propagation, invalid settings, occupied ports,
literal environment parsing, stale PID handling, and preserving data during clean.

The default workspace is the directory containing `run.sh`. Direct binary use
defaults to the executable’s directory. Set `SEKSCAN_WORKSPACE` in `.env` or pass
`--home` to the binary to select another directory. Existing data in an older
`workspace/` directory is preserved; select that directory to reuse it.
