//! Dependency extraction from lockfiles and pinned manifests.
use crate::model::Dep;
use anyhow::{bail, Result};
use serde_json::Value;

/// Returns the parser ecosystem for a path, if we understand that file.
pub fn kind(path: &str) -> Option<&'static str> {
    if path.split('/').any(|seg| matches!(seg, "node_modules" | "vendor" | ".git" | "target" | "dist")) {
        return None;
    }
    let file = path.rsplit('/').next().unwrap_or(path);
    Some(match file {
        "Cargo.lock" => "cargo",
        "package-lock.json" | "npm-shrinkwrap.json" => "npm",
        "yarn.lock" => "yarn",
        "pnpm-lock.yaml" => "pnpm",
        "go.mod" => "go",
        "poetry.lock" => "poetry",
        "uv.lock" => "uv",
        "Pipfile.lock" => "pipfile",
        "Gemfile.lock" => "bundler",
        "composer.lock" => "composer",
        "pubspec.lock" => "pub",
        f if f.starts_with("requirements") && f.ends_with(".txt") => "requirements",
        _ => return None,
    })
}

/// Parse a dependency file. A file that cannot be parsed is an error, never an
/// empty list: an empty list would close every finding recorded for it.
pub fn parse(path: &str, content: &str) -> Result<Vec<Dep>> {
    let Some(k) = kind(path) else { return Ok(vec![]) };
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    recognise(k, content)?;
    let raw: Vec<(&str, String, String)> = match k {
        "cargo" => toml_packages(content, true)?.into_iter().map(|(n, v)| ("crates.io", n, v)).collect(),
        "poetry" | "uv" => toml_packages(content, false)?.into_iter().map(|(n, v)| ("PyPI", n, v)).collect(),
        "npm" => npm(content)?.into_iter().map(|(n, v)| ("npm", n, v)).collect(),
        "yarn" => yarn(content).into_iter().map(|(n, v)| ("npm", n, v)).collect(),
        "pnpm" => pnpm(content).into_iter().map(|(n, v)| ("npm", n, v)).collect(),
        "go" => gomod(content).into_iter().map(|(n, v)| ("Go", n, v)).collect(),
        "pipfile" => pipfile(content)?.into_iter().map(|(n, v)| ("PyPI", n, v)).collect(),
        "requirements" => requirements(content).into_iter().map(|(n, v)| ("PyPI", n, v)).collect(),
        "bundler" => gemfile(content).into_iter().map(|(n, v)| ("RubyGems", n, v)).collect(),
        "composer" => composer(content)?.into_iter().map(|(n, v)| ("Packagist", n, v)).collect(),
        "pub" => pubspec(content).into_iter().map(|(n, v)| ("Pub", n, v)).collect(),
        _ => vec![],
    };
    let mut deps: Vec<Dep> = raw
        .into_iter()
        .filter(|(_, n, v)| !n.is_empty() && !v.is_empty())
        .map(|(e, name, version)| Dep { ecosystem: e.into(), name, version, file: path.into() })
        .collect();
    deps.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    deps.dedup();
    Ok(deps)
}

/// Refuse content that is not what the file name says: the line-based parsers
/// would read it as zero packages. A valid file without packages passes.
fn recognise(kind: &str, content: &str) -> Result<()> {
    // UTF-16 arrives as NUL or replacement characters; a Git LFS pointer holds no packages.
    if content.contains(['\0', '\u{fffd}']) || content.starts_with("version https://git-lfs.github.com/spec/") {
        bail!("not a UTF-8 text lockfile");
    }
    let mut lines = content.lines().map(str::trim_end);
    let top = |l: &str| !l.is_empty() && !l.starts_with([' ', '\t', '#']);
    let known = match kind {
        "yarn" => lines.filter(|l| top(l)).all(|l| l.ends_with(':')),
        "pnpm" => {
            // Even a project without dependencies has more than the version line;
            // a file holding only that may be truncated.
            let sections =
                ["importers:", "packages:", "snapshots:", "specifiers:", "dependencies:", "devDependencies:", "optionalDependencies:"];
            let versioned = lines.clone().any(|l| l.starts_with("lockfileVersion:"));
            if versioned && !lines.any(|l| sections.iter().any(|s| l.starts_with(s))) {
                bail!("pnpm lockfile without any section: truncated, or no dependencies");
            }
            versioned
        }
        "go" => lines.any(|l| l.starts_with("module ") || l.starts_with("module\t")),
        "bundler" => lines.any(|l| matches!(l, "GEM" | "GIT" | "PATH" | "PLUGIN SOURCE" | "PLATFORMS" | "DEPENDENCIES")),
        "pub" => lines.any(|l| l.starts_with("packages:") || l.starts_with("sdks:")),
        "requirements" => requirement_lines(content)?,
        _ => true,
    };
    if !known {
        bail!("not a recognised {kind} file");
    }
    Ok(())
}

/// Whether every line is an option, a URL, a path or starts like a requirement.
fn requirement_lines(content: &str) -> Result<bool> {
    let line =
        regex::Regex::new(r"^(-|\.|/|\$\{|[a-z][a-z0-9+.-]*://|[A-Za-z0-9][A-Za-z0-9._-]*\s*(\[[^\]]*\]\s*)?($|[<>=!~;@(,\\#]|--))")?;
    Ok(logical_lines(content).all(|(_, l)| line.is_match(l) || unpinned(l).is_some()))
}

/// Lines that start a requirement: not blank, a comment or a `\` continuation.
fn logical_lines(content: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut continued = false;
    content.lines().map(str::trim).enumerate().filter_map(move |(i, l)| {
        let skip = continued || l.is_empty() || l.starts_with('#');
        continued = l.ends_with('\\');
        (!skip).then_some((i + 1, l))
    })
}

/// A line that names no package version: a path without a leading `./`, or a
/// placeholder of a project template.
fn unpinned(line: &str) -> Option<&'static str> {
    if ["{{", "{%", "{#", "<%"].iter().any(|p| line.starts_with(p)) {
        return Some("template placeholder");
    }
    let first = line.split_whitespace().next()?;
    let drive = first.len() > 2 && first.as_bytes()[0].is_ascii_alphabetic() && matches!(&first[1..3], ":\\" | ":/");
    let relative = first.split_once(['/', '\\']).is_some_and(|(dir, rest)| {
        !dir.is_empty() && !rest.is_empty() && dir.chars().all(|c| c.is_ascii_alphanumeric() || "._~-".contains(c))
    });
    (drive || relative).then_some("local path")
}

/// Whether a requirements file takes a package from a path or a URL: which
/// package and version that is, is not known. `-e .` is the project itself.
pub fn direct_references(path: &str, content: &str) -> bool {
    kind(path) == Some("requirements")
        && logical_lines(content.trim_start_matches('\u{feff}')).any(|(_, line)| {
            if let Some(rest) = ["--editable", "-e"].iter().find_map(|option| line.strip_prefix(option)) {
                let target = rest.trim_start_matches([' ', '\t', '=']).split_whitespace().next();
                return !target.is_some_and(|t| t == "." || t.starts_with(".["));
            }
            // `name @ url` and `name @ file:path`; a marker after `;` is not one.
            let named = line.split([';', '#']).next().unwrap_or_default();
            let path_or_url = ["./", "../", "/", "${"].iter().any(|start| line.starts_with(start)) || line.contains("://");
            !line.starts_with('-') && (path_or_url || named.contains('@'))
        })
}

/// A package name as PyPI compares it.
pub fn pypi_name(name: &str) -> String {
    name.to_ascii_lowercase().replace(['_', '.'], "-")
}

/// The packages a requirements file names without saying which version: none at
/// all, a range or a wildcard.
pub fn unpinned_names(path: &str, content: &str) -> Vec<String> {
    if kind(path) != Some("requirements") {
        return vec![];
    }
    logical_lines(content.trim_start_matches('\u{feff}'))
        .filter(|(_, line)| unpinned(line).is_none() && !requirements(line).iter().any(|(_, version)| !version.contains('*')))
        .filter_map(|(_, line)| {
            let name = line.split(|c: char| !(c.is_ascii_alphanumeric() || "._-".contains(c))).next()?;
            name.starts_with(|c: char| c.is_ascii_alphanumeric()).then(|| pypi_name(name))
        })
        .collect()
}

/// The files a requirements file includes (`-r`) or is constrained by (`-c`):
/// the line, and the path in the repository when the line names one.
pub fn includes(path: &str, content: &str) -> Vec<(usize, Option<String>)> {
    if kind(path) != Some("requirements") {
        return vec![];
    }
    logical_lines(content.trim_start_matches('\u{feff}'))
        .filter_map(|(n, line)| {
            let rest = ["--requirement", "--constraint", "-r", "-c"].iter().find_map(|option| line.strip_prefix(option))?;
            let target = rest.trim_start_matches([' ', '\t', '=']).split_whitespace().next();
            Some((n, target.and_then(|target| beside(path, target))))
        })
        .collect()
}

/// `target` as a path from the repository root, read from the directory of
/// `file`. None for a URL, a variable or anything outside the repository.
fn beside(file: &str, target: &str) -> Option<String> {
    if target.starts_with(['/', '#']) || target.contains([':', '$', '\\']) {
        return None;
    }
    let mut parts: Vec<&str> = file.split('/').collect();
    parts.pop();
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            name => parts.push(name),
        }
    }
    Some(parts.join("/"))
}

/// The lines of a dependency file that are left out, and why.
pub fn skipped(path: &str, content: &str) -> Vec<String> {
    if kind(path) != Some("requirements") {
        return vec![];
    }
    logical_lines(content.trim_start_matches('\u{feff}')).filter_map(|(n, l)| Some(format!("line {n} skipped: {}", unpinned(l)?))).collect()
}

fn toml_packages(content: &str, registry_only: bool) -> Result<Vec<(String, String)>> {
    let v = content.parse::<toml::Table>()?;
    Ok(v.get("package")
        .and_then(|p| p.as_array())
        .into_iter()
        .flatten()
        .filter(|p| !registry_only || p.get("source").and_then(|s| s.as_str()).map(|s| s.starts_with("registry+")).unwrap_or(false))
        .filter(|p| {
            // uv.lock marks workspace members with `source = { editable/virtual = ... }`
            !p.get("source").and_then(|s| s.as_table()).map(|t| t.contains_key("editable") || t.contains_key("virtual")).unwrap_or(false)
        })
        .filter_map(|p| Some((p.get("name")?.as_str()?.to_string(), p.get("version")?.as_str()?.to_string())))
        .collect())
}

fn npm(content: &str) -> Result<Vec<(String, String)>> {
    let v: Value = serde_json::from_str(content)?;
    let mut out = Vec::new();
    if let Some(pkgs) = v["packages"].as_object() {
        for (path, p) in pkgs {
            let Some(idx) = path.rfind("node_modules/") else { continue };
            if p["link"] == true {
                continue;
            }
            let name = p["name"].as_str().map(str::to_string).unwrap_or_else(|| path[idx + 13..].to_string());
            if let Some(ver) = p["version"].as_str() {
                out.push((name, ver.to_string()));
            }
        }
    } else {
        fn walk(deps: &Value, out: &mut Vec<(String, String)>) {
            for (name, d) in deps.as_object().into_iter().flatten() {
                if let Some(v) = d["version"].as_str() {
                    out.push((name.clone(), v.to_string()));
                }
                walk(&d["dependencies"], out);
            }
        }
        walk(&v["dependencies"], &mut out);
    }
    Ok(out)
}

/// Split `@scope/name@range` / `name@npm:x@range` into the package name.
fn yarn_name(spec: &str) -> &str {
    let spec = spec.trim().trim_matches('"');
    let at = if let Some(rest) = spec.strip_prefix('@') { rest.find('@').map(|i| i + 1) } else { spec.find('@') };
    at.map(|i| &spec[..i]).unwrap_or(spec)
}

fn yarn(content: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for line in content.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') {
            current = line.trim_end_matches(':').split(", ").next().map(|s| yarn_name(s).to_string());
            if current.as_deref() == Some("__metadata") {
                current = None;
            }
            continue;
        }
        let t = line.trim();
        let ver = t.strip_prefix("version ").or_else(|| t.strip_prefix("version: "));
        if let (Some(name), Some(v)) = (&current, ver) {
            out.push((name.clone(), v.trim_matches('"').to_string()));
        }
    }
    out
}

fn pnpm(content: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut in_packages = false;
    for line in content.lines() {
        if !line.starts_with(' ') && !line.is_empty() {
            in_packages = line.trim_end() == "packages:" || line.trim_end() == "snapshots:";
            continue;
        }
        if !in_packages || !line.starts_with("  ") || line.starts_with("   ") {
            continue;
        }
        let key = line.trim();
        let key = key.strip_suffix("{}").unwrap_or(key).trim_end(); // snapshots: `'name@1.0.0': {}`
        let key = key.trim_end_matches(':').trim_matches(|c| c == '\'' || c == '"');
        let key = key.split('(').next().unwrap_or(key); // peer suffixes: name@1.0.0(react@18)
        let key = key.strip_prefix('/').unwrap_or(key);
        // v6+: name@ver, v5: name/ver
        // Skip a scope prefix (`@scope/`), then the first `@` or `/` ends the name.
        let name_start = if key.starts_with('@') { key.find('/').map(|i| i + 1).unwrap_or(key.len()) } else { 0 };
        let split = key[name_start..].find(['@', '/']).map(|i| i + name_start);
        if let Some(i) = split {
            let (n, v) = (&key[..i], &key[i + 1..]);
            if v.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                out.push((n.to_string(), v.split('_').next().unwrap_or(v).to_string()));
            }
        }
    }
    out
}

/// The lines of one go.mod directive, both `name x` and `name ( x )` forms.
fn go_lines<'a>(content: &'a str, directive: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut in_block = false;
    for line in content.lines() {
        let l = line.split("//").next().unwrap_or("").trim();
        if in_block {
            if l == ")" {
                in_block = false;
            } else if !l.is_empty() {
                out.push(l);
            }
        } else if let Some(rest) = l.strip_prefix(directive).filter(|r| r.starts_with([' ', '\t', '('])) {
            match rest.trim() {
                "(" => in_block = true,
                spec => out.push(spec),
            }
        }
    }
    out
}

/// The modules a build uses: requirements with `replace` directives applied. A
/// module replaced by a local directory is not a published version.
fn gomod(content: &str) -> Vec<(String, String)> {
    let replaces: Vec<(Vec<&str>, Vec<&str>)> = go_lines(content, "replace")
        .into_iter()
        .filter_map(|l| l.split_once("=>"))
        .map(|(a, b)| (a.split_whitespace().collect(), b.split_whitespace().collect()))
        .collect();
    go_lines(content, "require")
        .into_iter()
        .filter_map(|s| {
            let mut it = s.split_whitespace();
            let (m, v) = (it.next()?, it.next()?);
            let matching = |versioned: bool| {
                replaces.iter().find(|(old, _)| old.first() == Some(&m) && if versioned { old.get(1) == Some(&v) } else { old.len() == 1 })
            };
            let (m, v) = match matching(true).or_else(|| matching(false)) {
                Some((_, new)) => (*new.first()?, *new.get(1)?),
                None => (m, v),
            };
            Some((m.to_string(), v.trim_end_matches("+incompatible").to_string()))
        })
        .collect()
}

fn pipfile(content: &str) -> Result<Vec<(String, String)>> {
    let v: Value = serde_json::from_str(content)?;
    Ok(["default", "develop"]
        .iter()
        .flat_map(|s| v[*s].as_object().cloned().unwrap_or_default())
        .filter_map(|(n, d)| Some((n, d["version"].as_str()?.trim_start_matches("==").to_string())))
        .collect())
}

fn requirements(content: &str) -> Vec<(String, String)> {
    content
        .lines()
        .filter_map(|l| {
            let l = l.split('#').next()?.split(';').next()?.trim();
            let (name, ver) = l.split_once("==")?;
            let name = name.split('[').next()?.trim();
            let ver = ver.trim_start().split([',', ' ']).next()?.trim();
            (!name.is_empty() && !name.starts_with('-')).then(|| (name.to_string(), ver.to_string()))
        })
        .collect()
}

fn gemfile(content: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut in_specs = false;
    for line in content.lines() {
        if !line.starts_with(' ') {
            in_specs = false;
        }
        if line.trim() == "specs:" {
            in_specs = true;
            continue;
        }
        // exactly 4 spaces = a resolved gem; 6 = its requirements
        if in_specs && line.starts_with("    ") && !line.starts_with("     ") {
            if let Some((n, rest)) = line.trim().split_once(" (") {
                let v = rest.trim_end_matches(')');
                let v = v.split('-').next().unwrap_or(v); // platform suffix: 1.2.3-x86_64-linux
                out.push((n.to_string(), v.to_string()));
            }
        }
    }
    out
}

fn composer(content: &str) -> Result<Vec<(String, String)>> {
    let v: Value = serde_json::from_str(content)?;
    Ok(["packages", "packages-dev"]
        .iter()
        .flat_map(|k| v[*k].as_array().cloned().unwrap_or_default())
        .filter_map(|p| Some((p["name"].as_str()?.to_string(), p["version"].as_str()?.trim_start_matches('v').to_string())))
        .filter(|(_, v)| !v.starts_with("dev-"))
        .collect())
}

fn pubspec(content: &str) -> Vec<(String, String)> {
    // sdk/path packages are included too; they simply produce no OSV matches.
    let mut out = Vec::new();
    let mut in_packages = false;
    let mut current: Option<String> = None;
    for line in content.lines() {
        if !line.starts_with(' ') {
            in_packages = line.trim_end() == "packages:";
            continue;
        }
        if !in_packages {
            continue;
        }
        if line.starts_with("  ") && !line.starts_with("   ") {
            current = Some(line.trim().trim_end_matches(':').trim_matches('"').to_string());
        } else if let Some(v) = line.trim().strip_prefix("version: ") {
            if let Some(n) = current.take() {
                out.push((n, v.trim_matches('"').to_string()));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(path: &str, content: &str) -> Vec<String> {
        parse(path, content).unwrap().into_iter().map(|d| format!("{}@{}", d.name, d.version)).collect()
    }

    #[test]
    fn skips_vendored_paths() {
        assert_eq!(kind("node_modules/x/package-lock.json"), None);
        assert_eq!(kind("svc/requirements-dev.txt"), Some("requirements"));
    }

    #[test]
    fn cargo_lock() {
        let c = r#"
[[package]]
name = "mycrate"
version = "0.1.0"

[[package]]
name = "tokio"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
        assert_eq!(names("Cargo.lock", c), vec!["tokio@1.0.0"]);
    }

    #[test]
    fn npm_v3_and_v1() {
        let v3 = r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.20"},
            "node_modules/a/node_modules/@s/b":{"version":"1.0.0"},"node_modules/local":{"link":true}}}"#;
        assert_eq!(names("package-lock.json", v3), vec!["@s/b@1.0.0", "lodash@4.17.20"]);
        let v1 = r#"{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}}}}"#;
        assert_eq!(names("package-lock.json", v1), vec!["a@1.0.0", "b@2.0.0"]);
    }

    #[test]
    fn yarn_classic_and_berry() {
        let classic = "# yarn lockfile v1\n\n\"@babel/core@^7.0.0\", \"@babel/core@^7.1.0\":\n  version \"7.2.0\"\n  resolved \"x\"\n\nlodash@^4.17.0:\n  version \"4.17.20\"\n";
        assert_eq!(names("yarn.lock", classic), vec!["@babel/core@7.2.0", "lodash@4.17.20"]);
        let berry = "__metadata:\n  version: 6\n\n\"lodash@npm:^4.17.0\":\n  version: 4.17.21\n  resolution: \"lodash@npm:4.17.21\"\n";
        assert_eq!(names("yarn.lock", berry), vec!["lodash@4.17.21"]);
    }

    #[test]
    fn pnpm_versions() {
        let c = "lockfileVersion: '9.0'\n\npackages:\n\n  '@types/node@20.1.0':\n    resolution: {}\n\n  lodash@4.17.20:\n    resolution: {}\n\nsnapshots:\n\n  react-dom@18.2.0(react@18.2.0):\n    dependencies: {}\n";
        assert_eq!(names("pnpm-lock.yaml", c), vec!["@types/node@20.1.0", "lodash@4.17.20", "react-dom@18.2.0"]);
        let v5 = "lockfileVersion: 5.4\npackages:\n  /lodash/4.17.20:\n    resolution: {}\n  /@scope/pkg/1.0.0_react@18:\n    dev: false\n";
        assert_eq!(names("pnpm-lock.yaml", v5), vec!["@scope/pkg@1.0.0", "lodash@4.17.20"]);
    }

    #[test]
    fn unparseable_files_are_errors() {
        for path in ["Cargo.lock", "poetry.lock", "uv.lock", "package-lock.json", "Pipfile.lock", "composer.lock"] {
            assert!(parse(path, "<<<<<<< HEAD {").is_err(), "{path}");
        }
    }

    #[test]
    fn unrecognised_line_based_files_are_errors() {
        let lfs = "version https://git-lfs.github.com/spec/v1\noid sha256:4d7a\nsize 12345\n";
        let utf16 = "\u{fffd}\u{fffd}f\0l\0a\0s\0k\0";
        for path in ["yarn.lock", "pnpm-lock.yaml", "go.mod", "requirements.txt", "Gemfile.lock", "pubspec.lock"] {
            for content in [lfs, utf16, "<html><body>rate limited</body></html>", "<<<<<<< HEAD\n"] {
                assert!(parse(path, content).is_err(), "{path}: {content:?}");
            }
        }
    }

    #[test]
    fn a_good_header_does_not_excuse_unreadable_bytes() {
        assert!(parse("pnpm-lock.yaml", "lockfileVersion: '9.0'\n\0p\0a\0c\0k\0\n").is_err());
        assert!(parse("go.mod", "module x\nrequire \u{fffd}\u{fffd}\n").is_err());
    }

    #[test]
    fn a_pnpm_lockfile_of_only_its_header_is_an_error() {
        for content in ["lockfileVersion: '9.0'\n", "lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n"] {
            assert!(parse("pnpm-lock.yaml", content).is_err(), "{content:?}");
        }
    }

    #[test]
    fn requirement_lines_that_name_no_version_are_skipped_not_fatal() {
        let c =
            "libs/local-pkg\ndownloads/x.tar.gz\nlibs\\pkg\nC:\\Program Files\\x.whl\n{{ cookiecutter.extra }}\n{% if x %}\nattrs==1.0.0\n";
        assert_eq!(names("requirements.txt", c), vec!["attrs@1.0.0"]);
        let why = skipped("requirements.txt", c);
        assert_eq!(why.len(), 6, "{why:?}");
        assert_eq!((why[0].as_str(), why[4].as_str()), ("line 1 skipped: local path", "line 5 skipped: template placeholder"));
        for content in ["<html>\n</html>\n", "{\"message\": \"Not Found\"}\n", "rate limit exceeded\n"] {
            assert!(parse("requirements.txt", content).is_err(), "{content:?}");
        }
    }

    #[test]
    fn empty_but_valid_files_are_not_errors() {
        for (path, content) in [
            ("requirements.txt", ""),
            ("requirements.txt", "# none yet\n-r base.txt\n"),
            ("requirements.txt", "\u{feff}requests>=2 \\\n    --hash=sha256:ab\ngit+https://example.com/x.git\n./pkg\nattrs\n"),
            ("yarn.lock", ""),
            ("yarn.lock", "# yarn lockfile v1\n"),
            ("pnpm-lock.yaml", "lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n"),
            ("go.mod", "module x\n\ngo 1.22\n"),
            ("Gemfile.lock", "GEM\n  specs:\n\nPLATFORMS\n  ruby\n"),
            ("pubspec.lock", "packages: {}\nsdks:\n  dart: any\n"),
        ] {
            assert_eq!(parse(path, content).unwrap(), vec![], "{path}: {content:?}");
        }
    }

    #[test]
    fn pnpm_snapshot_keys_with_empty_maps() {
        let c = "lockfileVersion: '9.0'\nsnapshots:\n\n  '@xmldom/xmldom@0.9.10': {}\n\n  lodash@4.17.20: {}\n";
        assert_eq!(names("pnpm-lock.yaml", c), vec!["@xmldom/xmldom@0.9.10", "lodash@4.17.20"]);
    }

    #[test]
    fn go_mod_replacements() {
        let c = "module x\n\nrequire (\n\tgolang.org/x/net v0.23.0\n\texample.com/a v1.0.0\n\texample.com/b v1.0.0\n\texample.com/c v1.0.0\n)\n\nreplace golang.org/x/net => golang.org/x/net v0.17.0\n\nreplace (\n\texample.com/a v1.0.0 => example.com/fork v1.1.0\n\texample.com/b => ../b\n\texample.com/c v0.9.0 => example.com/fork-c v2.0.0\n)\n";
        assert_eq!(names("go.mod", c), vec!["example.com/c@v1.0.0", "example.com/fork@v1.1.0", "golang.org/x/net@v0.17.0"]);
    }

    #[test]
    fn spaces_around_a_pin() {
        assert_eq!(names("requirements.txt", "Django == 4.2.1 ; python_version>'3'\n"), vec!["Django@4.2.1"]);
    }

    #[test]
    fn go_mod() {
        let c = "module x\n\ngo 1.22\n\nrequire github.com/a/b v1.2.3\n\nrequire (\n\tgolang.org/x/net v0.17.0 // indirect\n\tgithub.com/c/d v2.0.0+incompatible\n)\n";
        assert_eq!(names("go.mod", c), vec!["github.com/a/b@v1.2.3", "github.com/c/d@v2.0.0", "golang.org/x/net@v0.17.0"]);
    }

    #[test]
    fn python_files() {
        let req = "# c\nDjango[argon2]==4.2.1 ; python_version>'3'\nrequests>=2\n-r other.txt\nflask==2.0.0 # pin\n";
        assert_eq!(names("requirements.txt", req), vec!["Django@4.2.1", "flask@2.0.0"]);
        let pip = r#"{"default":{"requests":{"version":"==2.25.0"}},"develop":{"pytest":{"version":"==7.0.0"}}}"#;
        assert_eq!(names("Pipfile.lock", pip), vec!["pytest@7.0.0", "requests@2.25.0"]);
        let poetry = "[[package]]\nname = \"jinja2\"\nversion = \"3.1.2\"\n";
        assert_eq!(names("poetry.lock", poetry), vec!["jinja2@3.1.2"]);
    }

    #[test]
    fn ruby_php_dart() {
        let gem = "GEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.15.0-x86_64-linux)\n      racc (~> 1.4)\n    rack (2.2.3)\n\nPLATFORMS\n  ruby\n";
        assert_eq!(names("Gemfile.lock", gem), vec!["nokogiri@1.15.0", "rack@2.2.3"]);
        let comp = r#"{"packages":[{"name":"guzzlehttp/guzzle","version":"v7.4.0"}],"packages-dev":[{"name":"x/y","version":"dev-main"}]}"#;
        assert_eq!(names("composer.lock", comp), vec!["guzzlehttp/guzzle@7.4.0"]);
        let pubs = "packages:\n  http:\n    dependency: \"direct main\"\n    source: hosted\n    version: \"0.13.5\"\nsdks:\n  dart: \">=3.0.0\"\n";
        assert_eq!(names("pubspec.lock", pubs), vec!["http@0.13.5"]);
    }
}
