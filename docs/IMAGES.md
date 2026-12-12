# Docker and registry images

Choose a source explicitly to control where sekscan gets an image. The app
runs natively. Neither mode starts a container.

| Target | Source | Requirements |
|---|---|---|
| `docker:my-app:build-17` | [Docker image save](https://docs.docker.com/reference/cli/docker/image/save/) from your selected Docker daemon | Docker CLI on PATH and permission to use the daemon. A missing image fails locally. |
| `registry:ghcr.io/example/my-app:build-17` | [crane pull](https://github.com/google/go-containerregistry/blob/main/cmd/crane/doc/crane_pull.md) into a temporary archive | Managed crane, registry access and any required credentials. No Docker daemon is needed. |
| `docker-archive:./image.tar` | A saved image | Readable local file. Works without Docker or crane. |

## Run a first inventory

These examples use the native launcher and its workspace. If you use the
executable directly, replace `./run.sh cli` with `./sekscan` and supply the
same `--home` throughout.

```sh
./run.sh cli deps install syft crane --yes
./run.sh cli docker:my-app:build-17 --project my-app-local --inventory-only --offline --out ./local-report
./run.sh cli registry:alpine:3.22 --project alpine --inventory-only --registry-auth anonymous --out ./registry-report
```

Local image scans need Syft. Install crane for registry access. The initial
managed pin is [0.22.1](https://github.com/google/go-containerregistry/releases/tag/v0.22.1).
`prepare --all --yes` includes crane. Single scans can use
`--install-missing --yes` while online. Batch runs require prior preparation.
For a normal assessment, prepare the configured checks and omit
`--inventory-only`. Offline mode requires prepared tools and data and rejects
registry pulls. The local Docker CLI honors its selected context and
`DOCKER_HOST`. Select a local endpoint when working offline.

## Select credentials

`--registry-auth` applies to registry targets, including in a mixed batch.
It takes precedence over `SEKSCAN_REGISTRY_AUTH` in the environment.

| Mode | Behavior |
|---|---|
| `auto` (default) | Use the configured username and password or token for the exact registry host and port. Other registries receive anonymous requests. |
| `anonymous` | Use an empty, isolated Docker config, even if a login or environment credentials exist. |
| `env` | Require matching host, username and exactly one password or token. A mismatch fails before the pull. |
| `docker` | Use the existing [Docker login](https://docs.docker.com/reference/cli/docker/login/) through [crane's Docker keychain](https://github.com/google/go-containerregistry/blob/main/pkg/authn/README.md). Select this for multiple logged-in registries. A public image may still be accessible without a matching login. |

For a private registry, supply these variables in the process environment or
in the launcher's local `.env`. Replace the placeholders with a pull-only login.
Use `SEKSCAN_REGISTRY_PASSWORD` in place of `SEKSCAN_REGISTRY_TOKEN` for a password.
The token is used as the login password together with the username expected by
the registry. Keep the file private and out of version control.

```dotenv
SEKSCAN_REGISTRY_AUTH=env
SEKSCAN_REGISTRY_HOST=registry.example.org:5000
SEKSCAN_REGISTRY_USERNAME=reader
SEKSCAN_REGISTRY_TOKEN=replace-with-a-pull-token
```

```sh
./run.sh cli registry:registry.example.org:5000/team/app:v2 --project team-app --inventory-only
```

Use `docker.io` for unqualified Docker Hub images. Host names exclude URL
schemes, paths and user information. Never put passwords or tokens into
arguments, image references, project names, batch files or settings JSON.
An existing Docker login can be used without copying its credentials.

```sh
./run.sh cli registry:ghcr.io/example/app:v2 --registry-auth docker --project app --inventory-only
```

Docker mode explicitly permits access to the user's Docker configuration
and credential helpers on PATH. Use an absolute `DOCKER_CONFIG` directory if
the login is stored outside the usual location. A helper may require additional
OS access. For automation, use environment mode with a scoped credential.
Ordinary environment and anonymous pulls use a private temporary Docker
configuration removed before scanning. Acquisition stderr is withheld even
when scanner diagnostics are enabled. Treat the image and resulting reports as
sensitive because image content and metadata can contain private information.

## Registry profiles

In the local dashboard, open **Settings → Registries**. Select **Add registry**
and enter its host, login mode, and either a list of relative image references
or a catalog scope. Save, then select **Preview images** to check the plan.
**Download and scan** resolves the selection again and runs the configured
checks. Select **Inventory only** for package and SBOM collection. You can
cancel an active run or open its stored scans as they finish.

You can also edit the `registries` array directly in the
[active configuration](RUNNING.md#settings-editor). The
[example configuration](../examples/registries.json) includes a public registry,
a host with a dedicated login, and an existing Docker login. Add only the
profiles you use and keep other settings in place.

```json
{
  "registries": [
    {"name": "public", "host": "docker.io", "images": ["library/alpine"]},
    {
      "name": "prod", "host": "registry.example.org:5000",
      "auth": "env", "credentials": "PROD",
      "discover": true, "prefix": "team",
      "images": ["team/service:2.1.0"]
    }
  ]
}
```

Profile authentication defaults to `anonymous`. Use `docker` to reuse an
existing Docker login. With `env` or `auto`, the optional uppercase
`credentials` key selects a group in the process environment or launcher's
`.env`. For the `prod` profile above, supply these variables.

```dotenv
SEKSCAN_REGISTRY_PROD_HOST=registry.example.org:5000
SEKSCAN_REGISTRY_PROD_USERNAME=reader
SEKSCAN_REGISTRY_PROD_TOKEN=replace-with-a-pull-token
```

Use `SEKSCAN_REGISTRY_PROD_PASSWORD` instead of the token for a password.
A second profile can have its own key and host binding, even on the same host.
Omit `credentials` to use the ungrouped variables above. Never put secrets
in JSON. A group configured for a different host or port causes `env`
to fail and `auto` to use anonymous access.

### Image selection

- Supply one relative reference per repository in `images`. Tags and
  `@sha256:` digests are literal. You can pin an exception to catalog discovery
  by listing that repository explicitly.
- Enable `discover` to request the registry's
  [repository catalog](https://distribution.github.io/distribution/spec/api/#listing-repositories).
  An optional `prefix` such as `team` matches `team` and `team/...`.
  Without a prefix, the entire visible catalog is in scope. Catalog visibility
  depends on the registry and account. Use explicit images when listing is
  disabled. Up to 1,000 targets can run per batch.
- For untagged repositories, `strategy: "stable"` (default) chooses the
  highest numeric `X.Y.Z` or `vX.Y.Z`, ignoring prereleases and variant
  suffixes. It falls back to the literal `latest` tag when present.
  Use `"strategy": "latest"` to follow that tag without listing tags. Neither
  strategy uses upload time. A denied tag listing requires a pin or the
  `latest` strategy.
- The stable project key is `profile/repository`. A new tag updates the
  latest scan for that project. Use distinct profiles to track different
  platforms or release lines separately. The optional profile `platform`
  overrides the registry default.
- Resolution errors are reported as incomplete. Other matching repositories
  still run. Each pull uses a temporary archive, which is deleted after
  scanning. The app does not import images into Docker or run a background
  polling service.

### Run profiles from the CLI

```sh
./run.sh cli registries --plan
./run.sh cli registries --inventory-only
./run.sh cli registries public
./run.sh cli registries public --image library/alpine:3.22 --inventory-only
```

The optional profile name narrows the run. With a name, `--image` replaces
the configured repository selection for this invocation, bypassing discovery.
An untagged override still follows the selected strategy. `--plan` performs
any needed catalog and tag queries without downloading layers or writing
reports. It does not check pull permissions for pinned references. Use
`--json` for the final batch summary. CLI reports default to
`registry-reports/<batch-id>/` and support `--out`. Dashboard runs use
`registry-reports/<batch-id>/` under the configured data directory.
Prepare the tools and data for your enabled checks before running a batch.

## Identity, platforms and history

Use a tag or an immutable `repository@sha256:<64 lowercase hex characters>`
reference. For direct targets, an untagged name selects `latest`. Registry pulls select
`linux/<host architecture>` by default. Override with `SEKSCAN_IMAGE_PLATFORM`,
`--platform linux/arm64` or the batch entry's `platform`. Local Docker uses
the daemon default unless a platform is explicitly requested. Local platform
selection needs a Docker version supporting `image save --platform`.

Each explicit image target is exported once. Syft and Trivy use the same
temporary archive, and Grype uses the generated SBOM when enabled. Custom
extensions use the `docker-archive` target kind for these snapshots. Allow
temporary disk space for the full archive. The archive is removed when the
scan returns. A failed export is an incomplete scan with exit code 2.

Open **Scan health** to see the image reference, source, requested platform
and recorded identity. Both explicit sources use the existing `image` history
filter. Use distinct project keys for local and published images when both
should appear in the latest dependency or license reports. See the
[mixed batch example](BATCH.md#image-entries).

The original `image:NAME` syntax retains scanner-managed source selection.
Choose `--image-source docker` or `--image-source registry` to opt into the
same explicit acquisition workflows as the corresponding prefixes.
