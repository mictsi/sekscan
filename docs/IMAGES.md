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

In **Settings → Registries**, select **Add registry**. Enter the registry host
and login mode. Leave **Images** empty to include all repositories in the
visible catalog. Entering a specific image on a new profile narrows the scope.
Check **Include all repositories in scope** to combine discovery with pins.

For [kthse on Docker Hub](https://hub.docker.com/u/kthse), paste the user URL
into **Registry host or Docker Hub profile**. The editor fills in `docker.io`
and namespace `kthse`. No login is needed for public images. The [example
config](../examples/docker-hub.json) also works directly.

Save, then select **Preview images** to check the resolved references and
any incomplete listings. **Download and scan** resolves the selection again
and runs the configured checks. Select **Inventory only** for package and
SBOM collection. You can cancel an active run or open its stored scans as
they finish.

You can also edit the `registries` array directly in the
[active configuration](RUNNING.md#settings-editor). The
[example configuration](../examples/registries.json) includes a public registry,
a host with a dedicated login, and an existing Docker login. Add only the
profiles you use and keep other settings in place.

```json
{
  "registries": [
    {"name": "kthse", "host": "https://hub.docker.com/u/kthse"},
    {"name": "mirror", "host": "registry.example.org", "strategy": "all"},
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

Omitting `images` enables discovery. Other registries must expose a
[repository catalog](https://distribution.github.io/distribution/spec/api/#listing-repositories)
to the selected login. A `prefix` such as `team` matches `team` and `team/...`.
Without a prefix the whole visible catalog is in scope. If listing is disabled,
supply explicit images. One entry per repository is allowed. Set `"discover": true`
alongside an image list to include the catalog and pin exceptions. Explicit tags
and `@sha256:` digests take precedence over version selection.

Docker Hub discovery uses the public [namespace](https://docs.docker.com/reference/api/hub/latest/operations/listNamespaceRepositories/)
and [tags](https://docs.docker.com/reference/api/hub/latest/operations/listRepositoryTags/)
APIs. Use a user URL or set `"host": "docker.io", "prefix": "kthse"`.
A plain name such as `kth-nodejs-api` expands to `kthse/kth-nodejs-api`.
Discovery requires a namespace. Give private Docker Hub repositories explicitly
and choose a login for their tag listings and pulls. The public listing client
does not send your registry credentials. A listing over 100 pages of 100 entries
is reported as incomplete.

| Version selection | Behavior for repositories without a pin |
|---|---|
| Automatic (omit `strategy`) | Most recent push for anonymous Docker Hub namespaces. Highest stable release with a fallback to `latest` elsewhere. |
| `"all"` | Scan every published tag, including prereleases and variants. Tags sharing a digest get separate reports. |
| `"newest"` | Use Docker Hub push time, falling back to last updated time. Requires anonymous Docker Hub access. |
| `"stable"` | Select the highest numeric `X.Y.Z` or `vX.Y.Z`, then the literal `latest` tag if no stable tag exists. |
| `"latest"` | Pull the literal `latest` tag without listing tags. |

**All published tags** or `--all-tags` overrides the strategy for one run.
Preview first. Large registries may require substantial transfer time and
report storage. Each tag uses the profile's platform or the platform default.
Untagged manifests are outside the tag listing.

One-version scans keep a project key per repository. All-tag scans use a
separate project per tag so versions stay visible in the latest dependency
and license reports. The usual key is `profile/repository:tag`. Long keys
and tags with uppercase letters get a hash suffix. Matching profile and
Docker Hub namespace names appear only once.

Resolution errors are reported as incomplete. Other matching repositories
still run. Each pull uses a temporary archive, which is deleted after
scanning. The app does not import images into Docker or run a background
polling service.

### Run profiles from the CLI

```sh
./run.sh cli registries --plan
./run.sh cli registries kthse --all-tags --plan
./run.sh cli registries kthse --all-tags
./run.sh cli registries kthse --image kth-nodejs-api:2.4 --inventory-only
./run.sh cli registries mirror --inventory-only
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
