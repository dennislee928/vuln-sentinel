//! A lock file handed over by the fix job can name any release a registry
//! publishes. Before one is pushed, every release it adds is looked up in the
//! official registry: it must be what the registry publishes under that name and
//! version, and the upgraded package must require it, directly or through other
//! added releases.
use crate::github::GitHub;
use anyhow::{bail, ensure, Context, Result};
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

/// Registries that serve what the public npm registry publishes.
const NPM_PUBLIC: [&str; 2] = [crate::verify::NPM_REGISTRY, "https://registry.npmmirror.com"];

/// Said for any failure to reach a registry, so an issue is written once.
const UNREACHABLE: &str = "the official registry could not be reached; it is tried again next run";

/// Marks a refusal that says nothing about the change itself.
#[derive(Debug)]
pub struct Unreachable;

impl std::fmt::Display for Unreachable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(UNREACHABLE)
    }
}

impl std::error::Error for Unreachable {}

/// One release as a lock file names it.
#[derive(Default, Clone)]
struct Locked {
    /// The tarball or checksum recorded for it.
    integrity: String,
    /// Where it comes from.
    source: String,
    install_script: bool,
}

type Releases = BTreeMap<(String, String), Vec<Locked>>;

/// (name, range) pairs a release asks for.
type Wanted = Vec<(String, String)>;

/// The releases `after` adds to the lock file `path`, as `name@version`, if each
/// is accepted. Files that are no lock file add none.
pub async fn check_added(gh: &GitHub, path: &str, before: &str, after: &str, package: &str, target: &str) -> Result<Vec<String>> {
    let cargo = match path.rsplit('/').next().unwrap_or(path) {
        "package-lock.json" => false,
        "Cargo.lock" => true,
        _ => return Ok(Vec::new()),
    };
    let read = if cargo { cargo_releases } else { npm_releases };
    let (old, new) = (read(before)?, read(after)?);
    // A release is the base file's own only from the same place with the same
    // content: a name and version can be in the file from two registries.
    let known = |key: &(String, String), l: &Locked| {
        old.get(key).is_some_and(|copies| copies.iter().any(|c| c.source == l.source && c.integrity == l.integrity))
    };
    let added: BTreeSet<&(String, String)> = new.iter().filter(|(k, copies)| copies.iter().any(|l| !known(k, l))).map(|(k, _)| k).collect();
    if added.is_empty() {
        return Ok(Vec::new());
    }
    let mut wanted: BTreeMap<(String, String), Wanted> = BTreeMap::new();
    for key in &added {
        let (name, version) = (key.0.as_str(), key.1.as_str());
        // An install script the base already ran for this name is not new.
        let ran = old.iter().any(|((n, _), copies)| n == name && copies.iter().any(|c| c.install_script));
        for locked in new[*key].iter().filter(|l| !known(key, l)) {
            let asks =
                if cargo { crate_release(gh, name, version, locked).await? } else { npm_release(gh, name, version, locked, ran).await? };
            wanted.insert((*key).clone(), asks);
        }
    }
    // From the upgraded package, through what the registry says each one asks for.
    let mut reached = BTreeSet::new();
    let mut queue = Vec::new();
    // Only the upgraded release itself starts the walk: what `^target` takes, so
    // neither another major of it nor a prerelease of some later version.
    let upgraded = |v: &str| v == target || satisfies(v, &format!("^{target}"), cargo);
    for key in new.keys().filter(|(n, v)| n == package && upgraded(v)) {
        reached.insert(key);
        let asks = match wanted.get(key) {
            Some(asks) => asks.clone(),
            None if cargo => crate_release(gh, &key.0, &key.1, &new[key][0]).await?,
            None => npm_release(gh, &key.0, &key.1, &new[key][0], true).await?,
        };
        queue.push(asks);
    }
    while let Some(asks) = queue.pop() {
        for (name, range) in asks {
            for key in added.iter().filter(|(n, v)| *n == name && satisfies(v, &range, cargo)) {
                if reached.insert(*key) {
                    queue.push(wanted[*key].clone());
                }
            }
        }
    }
    if let Some((name, version)) = added.iter().find(|k| !reached.contains(**k)).map(|k| (&k.0, &k.1)) {
        bail!("{name} {version} is added, but {package} {target} does not require it");
    }
    Ok(added.iter().map(|(n, v)| format!("{n}@{v}")).collect())
}

async fn fetch(gh: &GitHub, url: &str) -> Result<Option<String>> {
    gh.public_get(url).await.map_err(|e| {
        tracing::warn!("{url}: {e:#}");
        anyhow::Error::new(Unreachable)
    })
}

// ---- npm ----

fn npm_releases(lock: &str) -> Result<Releases> {
    let lock: Value = serde_json::from_str(lock)?;
    let mut out = Releases::new();
    for (key, entry) in lock["packages"].as_object().context("no packages")? {
        let Some(at) = key.rfind("node_modules/") else { continue };
        let name = entry["name"].as_str().unwrap_or(&key[at + 13..]);
        let text = |k: &str| entry[k].as_str().unwrap_or_default().to_string();
        let locked = Locked { integrity: text("integrity"), source: text("resolved"), install_script: entry["hasInstallScript"] == true };
        out.entry((name.to_string(), text("version"))).or_default().push(locked);
    }
    Ok(out)
}

async fn npm_release(gh: &GitHub, name: &str, version: &str, locked: &Locked, ran: bool) -> Result<Wanted> {
    let plain = |s: &str| !s.is_empty() && s != "." && s != ".." && s.chars().all(|c| c.is_ascii_alphanumeric() || "._~-+".contains(c));
    let bare = name.strip_prefix('@').map_or(plain(name), |s| s.split_once('/').is_some_and(|(a, b)| plain(a) && plain(b)));
    ensure!(bare && plain(version), "{name:?} {version:?} is not a registry release");
    // Asking the public registry about a private package would name it there.
    ensure!(
        NPM_PUBLIC.iter().any(|r| locked.source.starts_with(&format!("{r}/"))),
        "{name} {version} is not from the public registry, so it cannot be checked"
    );
    let url = format!("{}/{name}/{version}", gh.npm_registry());
    let doc = fetch(gh, &url).await?.with_context(|| format!("the registry publishes no {name} {version}"))?;
    let doc: Value = serde_json::from_str(&doc).map_err(|_| anyhow::Error::new(Unreachable))?;
    ensure!(doc["name"] == name && doc["version"] == version, "the registry names {name} {version} differently");
    ensure!(doc["dist"]["integrity"] == locked.integrity.as_str(), "{name} {version}: the integrity value is not the registry's");
    let scripted = ["preinstall", "install", "postinstall"].iter().any(|s| doc["scripts"].get(s).is_some())
        || doc["gypfile"] == true
        || doc["hasInstallScript"] == true;
    ensure!(!scripted || ran, "{name} {version} runs a script or builds native code on install");
    let mut asks = Wanted::new();
    for section in ["dependencies", "optionalDependencies", "peerDependencies"] {
        for (dependency, spec) in doc[section].as_object().into_iter().flatten() {
            let spec = spec.as_str().unwrap_or_default();
            // `npm:other@range` installs `other` under another name.
            match spec.strip_prefix("npm:").and_then(|s| s.rsplit_once('@')) {
                Some((other, range)) => asks.push((other.to_string(), range.to_string())),
                None => asks.push((dependency.clone(), spec.to_string())),
            }
        }
    }
    Ok(asks)
}

// ---- Cargo ----

fn cargo_releases(lock: &str) -> Result<Releases> {
    let lock = serde_json::to_value(lock.parse::<toml::Table>()?)?;
    let mut out = Releases::new();
    // Local packages have no source.
    for p in lock["package"].as_array().into_iter().flatten().filter(|p| p.get("source").is_some()) {
        let text = |k: &str| p[k].as_str().unwrap_or_default().to_string();
        let locked = Locked { integrity: text("checksum"), source: text("source"), install_script: false };
        out.entry((text("name"), text("version"))).or_default().push(locked);
    }
    Ok(out)
}

/// The sparse index says nothing about build scripts or procedural macros, both
/// of which run when the crate is built.
async fn crate_release(gh: &GitHub, name: &str, version: &str, locked: &Locked) -> Result<Wanted> {
    ensure!(!name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'), "{name:?} is not a crate");
    ensure!(crate::verify::CRATES_IO.contains(&locked.source.as_str()), "{name} {version} is not from crates.io, so it cannot be checked");
    let lower = name.to_ascii_lowercase();
    let dir = match lower.len() {
        1 => "1".to_string(),
        2 => "2".to_string(),
        3 => format!("3/{}", &lower[..1]),
        _ => format!("{}/{}", &lower[..2], &lower[2..4]),
    };
    let url = format!("{}/{dir}/{lower}", gh.crates_index());
    let index = fetch(gh, &url).await?.with_context(|| format!("crates.io has no crate {name}"))?;
    let release = index
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|r| r["vers"] == version)
        .with_context(|| format!("crates.io publishes no {name} {version}"))?;
    ensure!(release["name"] == name, "crates.io names {name} differently");
    ensure!(release["cksum"] == locked.integrity.as_str(), "{name} {version}: the checksum is not the one of crates.io");
    Ok(release["deps"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|d| d["kind"] != "dev")
        .filter_map(|d| Some((d["package"].as_str().or_else(|| d["name"].as_str())?.to_string(), d["req"].as_str()?.to_string())))
        .collect())
}

// ---- version ranges ----

/// A version with its missing or wildcard parts left out.
struct Partial<'a> {
    parts: Vec<u64>,
    pre: Option<&'a str>,
}

fn partial(s: &str) -> Option<Partial<'_>> {
    let s = s.strip_prefix('v').unwrap_or(s);
    let s = s.split('+').next()?;
    let (core, pre) = s.split_once('-').map_or((s, None), |(a, b)| (a, Some(b)));
    let mut parts = Vec::new();
    for part in core.split('.') {
        if matches!(part, "x" | "X" | "*") {
            break;
        }
        parts.push(part.parse().ok()?);
    }
    (parts.len() <= 3).then_some(Partial { parts, pre })
}

impl Partial<'_> {
    fn full(&self) -> String {
        let at = |i: usize| self.parts.get(i).copied().unwrap_or(0);
        let pre = self.pre.map(|p| format!("-{p}")).unwrap_or_default();
        format!("{}.{}.{}{pre}", at(0), at(1), at(2))
    }

    /// The first release after every one that starts with the first `n` parts.
    fn after(&self, n: usize) -> String {
        let mut next = [0u64; 3];
        for (i, part) in self.parts.iter().take(n).enumerate() {
            next[i] = *part;
        }
        next[n - 1] += 1;
        format!("{}.{}.{}", next[0], next[1], next[2])
    }
}

/// Semantic version order: prerelease identifiers compare as numbers where both
/// are numbers, so `rc.10` follows `rc.2`.
fn order(a: &str, b: &str) -> Ordering {
    fn split(v: &str) -> (Vec<u64>, Option<&str>) {
        let v = v.strip_prefix('v').unwrap_or(v);
        let v = v.split('+').next().unwrap_or(v);
        let (core, pre) = v.split_once('-').map_or((v, None), |(a, b)| (a, Some(b)));
        (core.split('.').map(|p| p.parse().unwrap_or(0)).collect(), pre)
    }
    let ((a, pre_a), (b, pre_b)) = (split(a), split(b));
    let at = |v: &[u64], i: usize| v.get(i).copied().unwrap_or(0);
    let core = (0..3).map(|i| at(&a, i).cmp(&at(&b, i))).find(|o| *o != Ordering::Equal);
    core.unwrap_or_else(|| match (pre_a, pre_b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(a), Some(b)) => {
            // Numbers come before words; a shorter list before a longer one.
            let key = |s: &str| {
                s.split('.').map(|p| p.parse::<u64>().map_or_else(|_| (1, 0, p.to_string()), |n| (0, n, String::new()))).collect::<Vec<_>>()
            };
            key(a).cmp(&key(b))
        }
    })
}

fn comparator(version: &str, op: &str, p: &Partial) -> bool {
    let n = p.parts.len();
    let at_least = |low: &str| order(version, low) != Ordering::Less;
    let below = |high: &str| order(version, high) == Ordering::Less;
    if n == 0 {
        return !matches!(op, "<" | ">");
    }
    match op {
        "^" => {
            let kept = p.parts.iter().position(|x| *x != 0).map_or(n, |i| i + 1);
            at_least(&p.full()) && below(&p.after(kept))
        }
        "~" | "~>" => at_least(&p.full()) && below(&p.after(n.min(2))),
        ">=" => at_least(&p.full()),
        ">" if n < 3 => at_least(&p.after(n)),
        ">" => order(version, &p.full()) == Ordering::Greater,
        "<" => below(&p.full()),
        "<=" if n < 3 => below(&p.after(n)),
        "<=" => order(version, &p.full()) != Ordering::Greater,
        _ if n < 3 => at_least(&p.full()) && below(&p.after(n)),
        _ => order(version, &p.full()) == Ordering::Equal,
    }
}

/// Whether `version` is in `range`, as npm or Cargo reads it. What cannot be
/// read is not satisfied.
fn satisfies(version: &str, range: &str, cargo: bool) -> bool {
    let Some(v) = partial(version).filter(|v| v.parts.len() == 3) else { return false };
    range.split("||").any(|set| {
        let words: Vec<&str> = set.split(|c: char| c.is_whitespace() || c == ',').filter(|w| !w.is_empty()).collect();
        let mut comparators: Vec<(&str, Partial)> = Vec::new();
        if let [low, "-", high] = words.as_slice() {
            let (Some(low), Some(high)) = (partial(low), partial(high)) else { return false };
            comparators.extend([(">=", low), ("<=", high)]);
        } else {
            let mut op = "";
            for word in words {
                let at = word.find(|c: char| !"^~<>=".contains(c)).unwrap_or(word.len());
                if at == word.len() {
                    op = word;
                    continue;
                }
                let (mut this, rest) = word.split_at(at);
                if this.is_empty() {
                    this = std::mem::take(&mut op);
                }
                // A bare version means "compatible with" to Cargo, exactly it to npm.
                if this.is_empty() && cargo && !rest.contains(['x', 'X', '*']) {
                    this = "^";
                }
                let Some(p) = partial(rest) else { return false };
                comparators.push((this, p));
            }
        }
        // A prerelease is only asked for by naming one of the same version.
        let named = v.pre.is_none() || comparators.iter().any(|(_, p)| p.pre.is_some() && p.parts == v.parts);
        named && comparators.iter().all(|(op, p)| comparator(version, op, p))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::github::tests::{json_response, mock_with};
    use serde_json::json;

    /// A registry holding `docs`, path and body, and what was asked of it.
    fn registry(docs: Vec<(&'static str, String)>) -> (GitHub, impl FnOnce() -> Vec<String>) {
        let missing = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let (server, finish) = mock_with(move |request| {
            let path = request.split(' ').nth(1).unwrap_or_default();
            docs.iter().find(|(p, _)| *p == path).map_or_else(|| missing.to_string(), |(_, body)| json_response(body, ""))
        });
        let mut gh = server.clone();
        gh.registry = Some(server.api_base());
        (gh, finish)
    }

    fn integrity(name: &str, version: &str) -> String {
        format!("sha512-{}{version}", name.replace(['@', '/', '-'], ""))
    }

    fn locked(name: &str, version: &str) -> (String, Value) {
        let base = name.rsplit('/').next().unwrap();
        let resolved = format!("https://registry.npmjs.org/{name}/-/{base}-{version}.tgz");
        (format!("node_modules/{name}"), json!({"version": version, "resolved": resolved, "integrity": integrity(name, version)}))
    }

    fn lock(entries: &[(String, Value)]) -> String {
        json!({"packages": entries.iter().cloned().collect::<serde_json::Map<_, _>>()}).to_string()
    }

    fn published(name: &str, version: &str, more: Value) -> String {
        let mut doc = json!({"name": name, "version": version, "dist": {"integrity": integrity(name, version)}});
        for (k, v) in more.as_object().unwrap() {
            doc[k] = v.clone();
        }
        doc.to_string()
    }

    /// `p` 1.0.1 needs `q` ^2, which needs `@s/r` under another name.
    fn docs(q: Value) -> Vec<(&'static str, String)> {
        let mut q_doc = json!({"optionalDependencies": {"alias": "npm:@s/r@~3.1.0"}});
        for (k, v) in q.as_object().unwrap() {
            q_doc[k] = v.clone();
        }
        vec![
            ("/p/1.0.1", published("p", "1.0.1", json!({"dependencies": {"q": "^2.0.0"}}))),
            ("/q/2.0.0", published("q", "2.0.0", q_doc)),
            ("/@s/r/3.1.4", published("@s/r", "3.1.4", json!({}))),
        ]
    }

    async fn npm(docs: Vec<(&'static str, String)>, change: impl FnOnce(&mut Vec<(String, Value)>)) -> Result<Vec<String>> {
        let (gh, finish) = registry(docs);
        let before = [locked("p", "1.0.0"), locked("z", "1.0.0")];
        let mut after = vec![locked("p", "1.0.1"), locked("z", "1.0.0"), locked("q", "2.0.0"), locked("@s/r", "3.1.4")];
        change(&mut after);
        let found = check_added(&gh, "web/package-lock.json", &lock(&before), &lock(&after), "p", "1.0.1").await;
        finish();
        found
    }

    async fn refusal(docs: Vec<(&'static str, String)>, change: impl FnOnce(&mut Vec<(String, Value)>)) -> String {
        format!("{:#}", npm(docs, change).await.expect_err("accepted"))
    }

    #[tokio::test]
    async fn what_the_upgraded_package_requires_is_accepted_and_listed() {
        assert_eq!(npm(docs(json!({})), |_| {}).await.unwrap(), ["@s/r@3.1.4", "p@1.0.1", "q@2.0.0"]);
        // The public mirror publishes the same files.
        let mirrored = |after: &mut Vec<(String, Value)>| {
            after[2].1["resolved"] = json!("https://registry.npmmirror.com/q/-/q-2.0.0.tgz");
        };
        npm(docs(json!({})), mirrored).await.unwrap();
    }

    #[tokio::test]
    async fn what_the_upgraded_package_does_not_require_is_refused() {
        // Nothing asks for it.
        let mut with_extra = docs(json!({}));
        with_extra.push(("/evil/9.0.0", published("evil", "9.0.0", json!({}))));
        let why = refusal(with_extra, |after| after.push(locked("evil", "9.0.0"))).await;
        assert!(why.contains("evil 9.0.0 is added, but p 1.0.1 does not require it"), "{why}");
        // Asked for, but not in that version: an unrelated release of a locked package.
        let mut newer = docs(json!({}));
        newer.push(("/z/2.0.0", published("z", "2.0.0", json!({}))));
        assert!(refusal(newer, |after| after[1] = locked("z", "2.0.0")).await.contains("does not require"));
    }

    #[tokio::test]
    async fn a_release_must_be_the_one_the_registry_publishes() {
        let why = refusal(docs(json!({})), |after| after[2].1["integrity"] = json!("sha512-other")).await;
        assert!(why.contains("integrity"), "{why}");
        let mut renamed = docs(json!({}));
        renamed[1].1 = published("other", "2.0.0", json!({}));
        assert!(refusal(renamed, |_| {}).await.contains("differently"));
        let mut gone = docs(json!({}));
        gone.remove(1);
        assert!(refusal(gone, |_| {}).await.contains("publishes no q 2.0.0"));
    }

    #[tokio::test]
    async fn a_new_release_that_runs_something_on_install_is_refused() {
        for script in [
            json!({"scripts": {"postinstall": "x"}}),
            json!({"scripts": {"preinstall": "x"}}),
            json!({"gypfile": true}),
            json!({"hasInstallScript": true}),
        ] {
            let why = refusal(docs(script.clone()), |_| {}).await;
            assert!(why.contains("q 2.0.0 runs a script"), "{script}: {why}");
        }
        npm(docs(json!({"scripts": {"test": "x", "prepare": "x"}})), |_| {}).await.unwrap();
        // One the base already installed with a script may be upgraded.
        let (gh, finish) = registry(vec![("/p/1.0.1", published("p", "1.0.1", json!({"scripts": {"install": "x"}})))]);
        let (mut old, new) = (locked("p", "1.0.0"), locked("p", "1.0.1"));
        old.1["hasInstallScript"] = json!(true);
        check_added(&gh, "package-lock.json", &lock(&[old]), &lock(&[new]), "p", "1.0.1").await.unwrap();
        finish();
    }

    #[tokio::test]
    async fn a_private_package_is_not_asked_about() {
        let (gh, finish) = registry(vec![]);
        let mut private = locked("p", "1.0.1");
        private.1["resolved"] = json!("https://npm.corp.example/p/-/p-1.0.1.tgz");
        let why = check_added(&gh, "package-lock.json", &lock(&[]), &lock(&[private]), "p", "1.0.1").await.unwrap_err();
        assert!(why.to_string().contains("cannot be checked"), "{why}");
        assert!(finish().is_empty());
    }

    #[tokio::test]
    async fn a_registry_that_cannot_be_asked_is_told_apart() {
        let unreachable = GitHub::new(reqwest::Client::builder().no_proxy().build().unwrap(), "t".into());
        let why = check_added(&unreachable, "package-lock.json", &lock(&[]), &lock(&[locked("p", "1.0.1")]), "p", "1.0.1").await;
        assert!(why.unwrap_err().downcast_ref::<Unreachable>().is_some());
    }

    #[tokio::test]
    async fn a_release_from_another_place_is_not_taken_for_the_base_files_own() {
        let from = |source: &str, version: &str| {
            format!("\n[[package]]\nname = \"p\"\nversion = \"{version}\"\nsource = \"{source}\"\nchecksum = \"{version}\"\n")
        };
        let (io, corp) = (crate::verify::CRATES_IO[0], "registry+https://crates.corp.example/index");
        let lock = |corp_version: &str| format!("version = 4\n{}{}", from(io, "1.0.1"), from(corp, corp_version));
        let (gh, finish) = registry(vec![]);
        let why = check_added(&gh, "Cargo.lock", &lock("1.0.0"), &lock("1.0.1"), "p", "1.0.1").await.unwrap_err();
        assert!(why.to_string().contains("cannot be checked"), "{why}");
        assert!(finish().is_empty());
    }

    fn crates(packages: &[(&str, &str, &str)]) -> String {
        let mut text = "version = 4\n".to_string();
        for (name, version, checksum) in packages {
            let source = crate::verify::CRATES_IO[0];
            text +=
                &format!("\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = \"{source}\"\nchecksum = \"{checksum}\"\n");
        }
        text
    }

    #[tokio::test]
    async fn crates_are_checked_against_the_index() {
        let line = |name: &str, vers: &str, deps: Value| json!({"name": name, "vers": vers, "cksum": name, "deps": deps}).to_string();
        let index = || {
            vec![
                (
                    "/1/p",
                    line(
                        "p",
                        "1.0.1",
                        json!([{"name": "renamed", "package": "qq", "req": "2", "kind": "normal"},
                    {"name": "devonly", "req": "*", "kind": "dev"}]),
                    ),
                ),
                ("/2/qq", line("qq", "2.3.0", json!([]))),
                ("/de/vo/devonly", line("devonly", "1.0.0", json!([]))),
            ]
        };
        let run = |after: String| async move {
            let (gh, finish) = registry(index());
            let found = check_added(&gh, "Cargo.lock", &crates(&[("p", "1.0.0", "p")]), &after, "p", "1.0.1").await;
            finish();
            found.map_err(|e| e.to_string())
        };
        let honest = crates(&[("p", "1.0.1", "p"), ("qq", "2.3.0", "qq")]);
        assert_eq!(run(honest).await.unwrap(), ["p@1.0.1", "qq@2.3.0"]);
        let why = run(crates(&[("p", "1.0.1", "p"), ("qq", "2.3.0", "other")])).await.unwrap_err();
        assert!(why.contains("checksum"), "{why}");
        let why = run(crates(&[("p", "1.0.1", "p"), ("devonly", "1.0.0", "devonly")])).await.unwrap_err();
        assert!(why.contains("does not require"), "{why}");
    }

    #[test]
    fn ranges_are_read_as_npm_and_cargo_read_them() {
        let yes = [
            ("1.2.3", "1.2.3"),
            ("1.9.0", "^1.2.3"),
            ("0.2.9", "^0.2.3"),
            ("0.0.3", "^0.0.3"),
            ("1.2.9", "~1.2.3"),
            ("2.5.0", ">= 2.1.2 < 3.0.0"),
            ("1.4.0", "1.x || >=2.5.0 <3"),
            ("2.0.0", "1.2.3 - 2.0.0"),
            ("2.3.9", "1.2 - 2.3"),
            ("3.0.0", "*"),
            ("3.0.0", ""),
            ("1.3.0", ">1.2"),
            ("1.2.9", "<=1.2"),
            ("1.0.0-rc.2", "^1.0.0-rc.1"),
            ("1.2.5", "1.2"),
            ("1.0.0-rc.10", ">=1.0.0-rc.2"),
        ];
        for (version, range) in yes {
            assert!(satisfies(version, range, false), "{version} {range}");
        }
        let no = [
            ("1.2.4", "1.2.3"),
            ("2.0.0", "^1.2.3"),
            ("0.3.0", "^0.2.3"),
            ("0.0.4", "^0.0.3"),
            ("1.3.0", "~1.2.3"),
            ("3.0.0", ">= 2.1.2 < 3.0.0"),
            ("2.4.0", "1.x || >=2.5.0 <3"),
            ("1.2.9", ">1.2"),
            ("2.0.0-rc.1", "^1.2.3"),
            ("1.5.0-rc.1", "^1.2.3"),
            ("1.0.0", "latest"),
            ("1.0.0", "file:../x"),
            ("1.0.0-rc.2", ">=1.0.0-rc.10"),
        ];
        for (version, range) in no {
            assert!(!satisfies(version, range, false), "{version} {range}");
        }
        // Cargo: a bare version is a caret range, and comparators are comma-separated.
        assert!(satisfies("1.9.0", "1.2.3", true) && !satisfies("2.0.0", "1.2.3", true) && !satisfies("0.3.0", "0.2", true));
        assert!(satisfies("1.5.0", ">=1.2, <2", true) && satisfies("1.2.7", "=1.2", true) && satisfies("1.9.0", "1.*", true));
    }

    #[tokio::test]
    async fn another_major_of_the_upgraded_package_does_not_start_the_walk() {
        let mut with_next = docs(json!({}));
        with_next.push(("/p/2.0.0", published("p", "2.0.0", json!({}))));
        let add = |after: &mut Vec<(String, Value)>| {
            let mut next = locked("p", "2.0.0");
            next.0 = "node_modules/q/node_modules/p".into();
            after.push(next);
        };
        let why = refusal(with_next, add).await;
        assert!(why.contains("p 2.0.0 is added, but p 1.0.1 does not require it"), "{why}");
    }

    #[tokio::test]
    async fn a_prerelease_of_a_later_version_does_not_start_the_walk() {
        let mut with_pre = docs(json!({}));
        with_pre.push(("/p/1.9.0-x.1", published("p", "1.9.0-x.1", json!({}))));
        let add = |after: &mut Vec<(String, Value)>| {
            let mut pre = locked("p", "1.9.0-x.1");
            pre.0 = "node_modules/q/node_modules/p".into();
            after.push(pre);
        };
        let why = refusal(with_pre, add).await;
        assert!(why.contains("p 1.9.0-x.1 is added, but p 1.0.1 does not require it"), "{why}");
    }
}
