# Vuln Sentinel

A GitHub Action, written in Rust, that runs every day and:

1. **Collects** the newest advisories from CVE (NVD), OSV, ENISA EUVD, the GitHub Advisory Database, OpenSSF Malicious Packages, Vulners, Sploitus and AttackerKB. Each advisory is mapped to the OWASP Top 10 through its CWE. The results go into `reports/{date}.md`.
2. **Scans** every repository you own or reach through your organizations: lockfiles on the default branch are matched against the full OSV database, and hits that come from that day's advisories are highlighted.
3. **Opens tickets**: one issue per vulnerable package in the affected repo, plus one rolling tracker issue in your ops repo.
4. **Fixes**: upgrades each package to the minimal fixed version with the ecosystem's own tool and opens one PR per repo for manual review and merge.
5. **Verifies** again until every finding from that day is resolved, then **archives** the report, the raw advisories and the resolution metrics into `archive/{date}/`.

## Quick start

Only public repositories are scanned and reported. A repository that is private, internal or whose visibility cannot be confirmed is left out, and one that turns private is removed from state, reports, archives, coverage files and tracker issues on the next run. Git history and issue edit history keep what was written earlier. Then, in your ops repository:

```bash
gh secret set SENTINEL_TOKEN   # classic PAT: repo, workflow, read:org (authorize SSO for orgs if required)
# optional feeds
gh secret set VULNERS_API_KEY
gh secret set ATTACKERKB_API_KEY
gh secret set NVD_API_KEY
```

Copy [`examples/daily.yml`](examples/daily.yml) and [`examples/verify.yml`](examples/verify.yml) into `.github/workflows/`.

```yaml
- uses: actions/checkout@v4
- uses: dennislee928/vuln-sentinel@v1
  with:
    token: ${{ secrets.SENTINEL_TOKEN }}
    mode: run          # run | collect | scan | ticket | fix | fix-build | fix-push | verify | archive
    auto-merge: "false"
    merge-without-checks: "false"
```

The workflow needs `permissions: contents: write, issues: write`. The action commits `reports/`, `state/` and `archive/` back to the ops repository.

For a GitHub App installation token, set `auth-mode: app` in the action's `with` block. The default `auth-mode: pat` preserves PAT enumeration through `/user/repos`; App mode lists only repositories accessible to the installation token through `/installation/repositories`, including pagination of the `repositories` array. See [GitHub's installation API documentation](https://docs.github.com/en/rest/apps/installations#list-repositories-accessible-to-the-app-installation).

For remediation, grant the installation **Contents: write**, **Pull requests: write**, and **Issues: write** on the target repositories. Installation access alone does not imply write access: `permissions.admin` is not used to authorize fixes. In PAT mode, an explicit `permissions.push: false` skips remediation. In App mode that field is ignored, because installation listings report user-style permissions that are always false for a Bot; GitHub enforces the installation token's permissions during branch pushes and PR creation. A scan-only installation needs Contents read access. The bot does not change repository settings to enable auto-merge or bypass branch protections.

**Write identity.** `ticket`, `fix`, `verify`, `archive` and `run` refuse to write to GitHub unless the token is an App installation token. The token must be able to list `/installation/repositories`, which user tokens can't, and GitHub must name its owner as `vuln-sentinel-fix-bot`, so the Actions `GITHUB_TOKEN` and other apps are refused. So every issue, branch, PR and review comes from `vuln-sentinel-fix-bot[bot]`, never from a personal account. A PAT can still scan, or run any command with `--dry-run`. `--allow-user-writes` (`allow-user-writes: "true"`) opts out for PAT-only setups; the daily bot never sets it.

An installation token covers one account, and only the repositories selected for that installation. Repository and issue listings fail rather than return a partial list when pagination is cut short or `total_count` disagrees.

### Coverage

`vuln-sentinel coverage` shows which scan targets the App can actually remediate. It compares the repositories a PAT sees (with the usual `--owners`, `--include-forks` and similar filters) against every App installation, listed with the App's own JWT. It writes `reports/coverage-<date>.md` and `.json`.

```sh
VS_TOKEN=<PAT> VS_APP_ID=<app id> VS_APP_PRIVATE_KEY_FILE=app.pem vuln-sentinel coverage
```

Each target gets one of four statuses:

- **fixable:** the token was granted Contents, Pull requests and Issues write, and the repository has an active Actions workflow.
- **scan-only:** a permission is missing, there's no CI, or the repository is archived.
- **not selected:** the owner has an installation that doesn't include the repository.
- **not installed:** the owner has no installation at all.

Only a human can widen repository access or install the App on an organization; the report lists exactly what to change.

## Sources

| Source | How | Key |
|---|---|---|
| CVE (NVD) | NVD CVE API 2.0, by publish date | optional `NVD_API_KEY` |
| OSV | `modified_id.csv` per ecosystem, newly published records | – |
| ENISA EUVD | `euvdservices.enisa.europa.eu/api/search` | – |
| GitHub Advisory Database | `GET /advisories` | – |
| OpenSSF | `ossf/malicious-packages` new reports | – |
| OWASP | CWE → OWASP Top 10:2025 classification of everything collected | – |
| Vulners | Lucene search API (CVEs + exploits) | `VULNERS_API_KEY` |
| AttackerKB | Topics API (exploitability assessments) | `ATTACKERKB_API_KEY` |
| Sploitus | Exploit search (best effort, no official API) | – |

A source that is missing its key, or that errors, is shown in the report as *skipped* or *error*. It never fails the run.

## Supported lockfiles and fixers

`fix` and `run` use these fixers:

| Ecosystem | Files | Fix |
|---|---|---|
| Rust | `Cargo.lock` | `cargo update -p name@old --precise fixed` |
| npm / Yarn / pnpm | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` | bump the direct dependency, or add `overrides` / `resolutions` / `pnpm.overrides`, then regenerate the lockfile with scripts disabled |
| Go | `go.mod` | `go get mod@fixed && go mod tidy` |
| Python | `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`* | rewrite the pin / `poetry update --lock` / `uv lock --upgrade-package` |
| Ruby | `Gemfile.lock` | `bundle lock --update name` |
| PHP | `composer.lock` | `composer update name --with-dependencies --no-install` |
| Dart | `pubspec.lock` | `dart pub upgrade name` |

\* Scanned only. When no fix exists, or the fixer can't apply one, the issue gets a note.

When fixing and pushing run in [separate jobs](#fixing-and-pushing-in-separate-jobs), only `Cargo.lock`, `package-lock.json` (version 3), `go.mod` and `requirements*.txt` without file hashes are upgraded.

A requirements file that includes (`-r`) or is constrained by (`-c`) a file the scan does not read — any file not named `requirements*.txt`, or a URL — keeps its findings open, because a pin may have moved there. The same holds for closing issues the state does not know of, which also waits while a requirements line is left out (a local path, a URL or a template placeholder), and leaves alone a package the requirements name without an exact `==` version.

A change is committed only after re-parsing the lockfile confirms the vulnerable version is gone.

## Merge policy

Set `fix-reviewers` and `fix-assignees` (comma-separated GitHub logins) to request human review and assign fix PRs. The scoped token supplied through `token` is used for pushes, PR creation and review requests; use `auth-mode: app` with an installation token for Bot authorship. `fix-packages` optionally limits remediation to named packages while scans and reports continue to include every finding. Fix PRs link related issues without closing keywords, so issues close only after verification finds the vulnerable versions gone from the default branch. An issue closed by hand as completed is opened again while the finding exists. To accept a finding on purpose, close its issue with **Close as not planned**: it stays closed, no fix PR is opened for it, the tracker lists it as accepted, and a later advisory for the same package gets a new issue. A package keeps one open issue: if an accepted one is opened again after a newer one exists, it is closed with a pointer to the newer one.

- Automatic merging defaults to **off** in both the Action and CLI. Production remediation workflows should explicitly set `auto-merge: "false"` and `merge-without-checks: "false"`.
- vuln-sentinel never uses GitHub's server-side auto-merge and never changes repository settings. Auto-merge already queued on a tracked fix PR is cancelled.
- If you explicitly opt into `auto-merge: true`, `verify` merges a fix PR only after every login in `fix-reviewers` approved its current head commit and all checks pass. With no reviewer configured, nothing is merged. Repositories with no CI also need `merge-without-checks: true`.
- Fixers run with a cleared environment, a temporary HOME, no git credential helper and a clone that holds no token; the push is made from a second clone. In a single-job or local run (`fix`, `run`) that does not protect the token: code a fixer runs can leave a process behind that changes the second clone or reads the token. Use the two jobs below to keep them apart. Fixers still run code from the target repository as the same user (`cargo update` honours `.cargo/config.toml`, for example `build.rustc`; Bundler and Yarn run repository code too). Git gets no password program and only `https` and `file` remotes, and a repository's `.npmrc` cannot replace the git that npm runs. None of this is a sandbox: repository code can still read the files and keychains your user can read, so run `fix` on a disposable runner, not on a personal computer.
- Yarn zero-install and offline-mirror repositories: only manifest and lock files are committed, so changed `.yarn/cache` or mirror archives are left behind and the PR's install fails. Update those by hand.
- A dry run writes no file, issue, branch or pull request.
- If a fix PR is closed without merging, its findings go back to *open* and are retried. After `max-fix-attempts` tries the package is left to a human.

## Fixing and pushing in separate jobs

Fixing runs code from the target repository. To keep it away from the write token, run the halves in two jobs on two runners:

1. `mode: fix-build` with a token that can only read (`commit-results: "false"`). Pass it the state file from your scan job. It writes the changed manifest and lock files to `bundle-dir`; upload that as an artifact. Give this job no other secret, no App private key, `permissions: contents: read`, `persist-credentials: false` on checkout, and no Actions cache that another job restores.
2. `mode: fix-push` with the write token, after downloading the artifact. It runs no repository code, and treats the bundle as untrusted: only manifest and lock file names, regular files, bounded size, no path outside the repository, the same base commit. It checks itself that each change removes the vulnerable version, and writes the commit messages and PR text from its own state.

The split run is also stricter about what it accepts. `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `Gemfile.lock`, `composer.lock` and `pubspec.lock` are left to a person, and the issue says so. In the four supported formats a change is pushed only if it is allowed, and otherwise left to a person with the reason in the issue:

- An existing npm package may change its version, address, integrity value, dependency lists and the descriptive fields `funding`, `engines`, `license`, `deprecated`, `libc`, `os` and `cpu`, under the same name and registry. Its `bin`, `scripts`, `hasInstallScript` and `workspaces` may not change.
- A new package comes from the public registry with an integrity value. A new npm package may not declare a `bin`.
- A dependency is asked for by a version range: no path, archive, URL, alias or tag.
- Go takes no new module.
- Every release a lock file gains (`name@version`, also a new version of a known package) is looked up in the official npm registry or crates.io index. Its name, version and integrity value must be the registry's, and the upgraded package (a release that `^target` takes, so no other major and no prerelease of a later version) must require it, directly or through other new releases. The pull request lists them.
- An npm release that the registry shows with an install script or a `binding.gyp` is refused, unless the lock file already had an install script for that package.
- A package from a private registry cannot be checked, so an upgrade that adds a release of one is left to a person. Its name is not sent to the public registry.
- If a registry cannot be reached, nothing that needs it is pushed, no attempt is used, and an open fix PR is left as it is, with a comment on it naming the upgrades that could not be checked.

For Cargo, the index says nothing about `build.rs` or procedural macros, which both run when a crate is built: a new crate cannot be checked for them.

Known limit: "requires it" means that some release being checked asks for that name in a range the new version satisfies. Where npm or Cargo would install it is not worked out, so a hand-over can put another published release, within a required range, in a place where it changes what an unrelated package gets. The pull request lists every added release; check that the list is what the upgrade needs.

A refused upgrade takes no place in `max-fix-groups`. None of these rules apply to `fix` or `run`.

The npm fixer puts back, as they were, the lock entries of releases npm did not change: an older npm would otherwise drop fields a newer one wrote, such as `libc`, and the change would be refused. Known limit: `peer` is restored too, so a package the upgrade turned from a peer into an ordinary dependency stays marked as a peer; `npm ci --omit=peer` would skip it.

`fix-push` adds a "Fix results" section to the job summary: each upgrade tried, and whether it was made, refused or failed. Nothing is listed for a private repository, and addresses are left out.

`fix-build` stops running fixers after 20 minutes for one repository and hands over what finished, so give its job more than that (the example uses 30). The upgrades it did not get to use no attempt. One that ran for half of that time or more and still did not finish counts as failed. An open fix PR that proposes an unfinished upgrade is neither rebuilt nor closed, and gets a comment saying so; an upgrade that keeps not finishing leaves the PR at `max-fix-attempts`.

### In the target repository

A fix PR runs the target's CI before anyone has reviewed it. Install there with `npm ci --ignore-scripts`, so a dependency's install script does not run, and give that workflow no secret and a read-only token. Run the build steps a package really needs explicitly.

[`.github/workflows/fix-target.yml`](.github/workflows/fix-target.yml) is a complete example. A private target needs a read-only token limited to that repository for the first job; do not mint it there from the App key. The PR still contains what the fixers produced, so review it before merging.

## Lifecycle

```
collect ─► scan ─► ticket ─► fix ─► (wait) ─► verify ─► fix ─► … ─► archive
                                     ▲________________________________│ every 4h
```

A day is archived once every finding first seen on it is resolved, meaning it no longer appears on the default branch. An issue that cannot be closed because its repository is archived or has issues switched off does not hold its day: it stays recorded as open, the tracker lists it, and it is closed once that changes. `archive/{date}/` then holds `report.md`, `advisories.json`, `findings.json`, `metrics.json` and `metrics.md`: counts per source and severity, tickets, PRs, auto-merges, and mean/max time to resolve.

## Inputs

See [`action.yml`](action.yml). The main ones: `auth-mode`, `owners`, `repos`, `exclude`, `include-forks`, `include-archived`, `auto-merge`, `merge-without-checks`, `dry-run`, `window-hours`, `max-new-issues`, `max-fix-repos`, `max-fix-groups`, `max-iterations`, `poll-minutes`.

## Local use

```bash
cargo build --release
VS_TOKEN=$(gh auth token) ./target/release/vuln-sentinel run --dry-run --limit 5
# For an installation token, also set VS_AUTH_MODE=app (default: pat).
```

## License

MIT
