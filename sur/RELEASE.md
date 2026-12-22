# Publishing Shellagram SUR containers as a GitHub Release

Route: GitHub Releases, pinned tag `sur-v0.1.0`, one release per app repo
(`marcusdhaynes/Shellagram`), assets renamed `Shellagram-sur-v0.1.0-<platform>[-unsigned].<ext>`
plus `SHA256SUMS`. Web/main are untouched; everything here is `sur/**`
plus one workflow file.

Why not the connector: the GitHub MCP connector has no create-release or
artifact-download tool, and unauthenticated artifact-zip API calls return
401. So publishing runs inside GitHub Actions, where `GITHUB_TOKEN` with
`permissions: contents: write, actions: write` can download a run's
artifacts and create/refresh the release via the `gh` CLI
(`sur/publish-release.sh`).

## One-time browser step (connector App gets 403 on workflow files)

1. Open `marcusdhaynes/Shellagram` on GitHub, branch `sur-containers`.
2. Add file `.github/workflows/sur-release.yml` with the exact contents of
   `sur/ci/sur-release.yml` on that branch (copy verbatim; do not rename
   the workflow — it must stay distinct from `sur-matrix.yml`).
3. Commit directly to `sur-containers`. Do not touch `main`.

## Publish

Actions tab → **SUR release** → Run workflow (branch `sur-containers`):

- `run_id`: a green SUR containers run to publish from
  (green Dec 21, 2026 SUR containers CI), or empty for the latest successful run.
- `rebuild`: true dispatches a fresh SUR containers run, waits for it,
  and publishes that instead (ignores `run_id`).
- Defaults are correct for this app: tag `sur-v0.1.0`,
  app `Shellagram`, signed_android `false`,
  target `sur-containers`.

First publish creates tag `sur-v0.1.0` at `sur-containers` and a
prerelease with the renamed assets + `SHA256SUMS`. Re-running refreshes
assets (`--clobber`) and notes under the same pinned tag; the tag never
moves. Bump the `tag` input only for a deliberate new container version.

## Signing labels

Platform binaries are **unsigned** (filename `-unsigned`, notes say so):
no Authenticode, no Apple notarization, iOS IPA unsigned/not directly
installable, Android unsigned unless this app's `signed_android` default
is true (Pheme only). The universal bundle's SUR manifest is signed only
if the signing secret was provisioned in the source run; containers
verify the pinned key and refuse unsigned/wrongly signed updates.
Verify downloads with `sha256sum -c SHA256SUMS`.

## Local equivalent

```sh
GH_TOKEN=<token with contents:write, actions:read> \
  bash sur/publish-release.sh --repo marcusdhaynes/Shellagram --app Shellagram \
  --run-id <green-run-id>   # or --latest, or --rebuild (actions:write)
bash sur/publish-release.sh --repo marcusdhaynes/Shellagram --app Shellagram \
  --artifacts-dir <downloaded-artifacts> --dry-run   # rename/checksum only
```
