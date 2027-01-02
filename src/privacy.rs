//! Keeping private repositories out of every output.
//!
//! A repository is public only when GitHub says so. One that is private,
//! internal or no longer visible to the token is removed from state, reports,
//! archives, coverage files and tracker issues.
use crate::github::GitHub;
use crate::repos;
use crate::state::State;
use anyhow::Result;
use futures::{stream, StreamExt};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            files(&entry.path(), out)?;
        } else if matches!(entry.path().extension().and_then(|e| e.to_str()), Some("md" | "json")) {
            out.push(entry.path());
        }
    }
    Ok(())
}

fn named_repos(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(m) => {
            for (k, v) in m {
                match (k.as_str(), v) {
                    ("repo", Value::String(s)) => {
                        out.insert(s.clone());
                    }
                    ("repositories", Value::Array(a)) => out.extend(a.iter().filter_map(Value::as_str).map(str::to_string)),
                    _ => named_repos(v, out),
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|v| named_repos(v, out)),
        _ => {}
    }
}

/// Every repository that state or an earlier output names.
pub fn referenced(state: &State, dirs: &[&Path]) -> Result<BTreeSet<String>> {
    let mut out: BTreeSet<String> = state.findings.values().map(|t| t.finding.repo.clone()).collect();
    out.extend(state.clean_scans.keys().cloned());
    let mut paths = Vec::new();
    for d in dirs {
        files(d, &mut paths)?;
    }
    for p in paths.iter().filter(|p| p.extension().is_some_and(|e| e == "json")) {
        if let Ok(v) = serde_json::from_str::<Value>(&std::fs::read_to_string(p)?) {
            named_repos(&v, &mut out);
        }
    }
    Ok(out)
}

/// The subset of `names` that GitHub does not confirm as public. Errors never
/// include a repository name, because logs may be public.
pub async fn hidden(gh: &GitHub, names: BTreeSet<String>, concurrency: usize) -> Result<BTreeSet<String>> {
    let checked: Vec<(String, Result<bool>)> = stream::iter(names)
        .map(|name| async move {
            let public = repos::is_public_repo(gh, &name).await;
            (name, public)
        })
        .buffer_unordered(concurrency.max(1))
        .collect()
        .await;
    let mut out = BTreeSet::new();
    for (name, public) in checked {
        if !public? {
            out.insert(name);
        }
    }
    Ok(out)
}

fn name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_')
}

/// Whether `text` names `repo`, as a whole name and ignoring case.
pub fn mentions(text: &str, repo: &str) -> bool {
    let (text, repo) = (text.to_ascii_lowercase(), repo.to_ascii_lowercase());
    text.match_indices(&repo).any(|(i, _)| {
        let before = text[..i].chars().next_back();
        let mut after = text[i + repo.len()..].chars();
        let next = after.next();
        let continues = next.is_some_and(name_char) || (next == Some('.') && after.next().is_some_and(name_char));
        !before.is_some_and(|c| name_char(c) || c == '.') && !continues
    })
}

/// Drop every line that names a hidden repository.
pub fn scrub_text(text: &str, hidden: &BTreeSet<String>) -> String {
    text.split_inclusive('\n').filter(|line| !hidden.iter().any(|r| mentions(line, r))).collect()
}

/// The repository an entry belongs to: `repo`, or `finding.repo` as in archives.
fn entry_repo(v: &Value) -> Option<&Value> {
    v.get("repo").or_else(|| v.get("finding")?.get("repo"))
}

fn scrub_value(v: &mut Value, hidden: &BTreeSet<String>) {
    let is_hidden = |v: &Value| v.as_str().is_some_and(|s| hidden.iter().any(|r| mentions(s, r)));
    match v {
        Value::Array(a) => {
            // An entry about a hidden repository goes as a whole, path and note included.
            a.retain(|v| !is_hidden(v) && !entry_repo(v).is_some_and(is_hidden));
            a.iter_mut().for_each(|v| scrub_value(v, hidden));
        }
        Value::Object(m) => {
            m.retain(|k, v| !hidden.iter().any(|r| mentions(k, r)) && !entry_repo(v).is_some_and(is_hidden));
            m.values_mut().for_each(|v| scrub_value(v, hidden));
        }
        Value::String(s) if hidden.iter().any(|r| mentions(s, r)) => s.clear(),
        _ => {}
    }
}

/// Rewrite earlier reports, archives and coverage files without hidden repositories.
pub fn scrub_files(dirs: &[&Path], hidden: &BTreeSet<String>) -> Result<()> {
    let mut paths = Vec::new();
    for d in dirs {
        files(d, &mut paths)?;
    }
    for p in paths {
        let old = std::fs::read_to_string(&p)?;
        if !hidden.iter().any(|r| mentions(&old, r)) {
            continue;
        }
        let new = match serde_json::from_str::<Value>(&old) {
            Ok(mut v) if p.extension().is_some_and(|e| e == "json") => {
                scrub_value(&mut v, hidden);
                serde_json::to_string_pretty(&v)? + "\n"
            }
            _ => scrub_text(&old, hidden),
        };
        std::fs::write(&p, new)?;
    }
    Ok(())
}

/// Repositories listed in the tracker issues. A read-only run may already have
/// dropped one from state and files, so the trackers are checked themselves.
pub async fn tracker_names(gh: &GitHub, state: &State, tracker_repo: &str) -> Result<BTreeSet<String>> {
    let line = regex::Regex::new(r"(?m)^- (?:\[.\] )?`([\w.-]+/[\w.-]+)`")?;
    let mut out = BTreeSet::new();
    for number in state.days.values().filter_map(|d| d.tracker_issue).chain(state.tracker_issue) {
        let path = format!("/repos/{tracker_repo}/issues/{number}");
        let Some(issue) = gh.get_opt::<Value>(&path).await? else { continue };
        out.extend(line.captures_iter(issue["body"].as_str().unwrap_or_default()).map(|c| c[1].to_string()));
    }
    Ok(out)
}

/// Remove hidden repositories from the tracker issues this state knows about.
pub async fn scrub_trackers(gh: &GitHub, state: &State, tracker_repo: &str, hidden: &BTreeSet<String>) -> Result<()> {
    for number in state.days.values().filter_map(|d| d.tracker_issue).chain(state.tracker_issue) {
        let path = format!("/repos/{tracker_repo}/issues/{number}");
        let Some(issue) = gh.get_opt::<Value>(&path).await? else { continue };
        let old = issue["body"].as_str().unwrap_or_default();
        let new = scrub_text(old, hidden);
        if new != old {
            gh.patch(&path, &json!({ "body": new })).await?;
        }
    }
    Ok(())
}

pub fn purge_state(state: &mut State, hidden: &BTreeSet<String>) {
    state.findings.retain(|_, t| !hidden.contains(&t.finding.repo));
    state.clean_scans.retain(|repo, _| !hidden.contains(repo));
    state.unpinned.retain(|repo, _| !hidden.contains(repo));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::github::tests::{json_response, mock};

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn whole_names_only() {
        assert!(mentions("| `Org/app` |", "org/app"));
        assert!(mentions("see https://github.com/org/app/issues/1.", "org/app"));
        assert!(mentions("fixed in org/app.", "org/app"));
        assert!(!mentions("`org/app-web`", "org/app"));
        assert!(!mentions("`org/app.js`", "org/app"));
        assert!(!mentions("`my-org/app`", "org/app"));
    }

    #[test]
    fn earlier_outputs_are_rewritten() {
        let dir = tempfile::tempdir().unwrap();
        let day = dir.path().join("archive/2026-01-01");
        std::fs::create_dir_all(&day).unwrap();
        std::fs::write(day.join("report.md"), "# r\n| `me/secret` | pkg |\n| `me/open` | pkg |\n").unwrap();
        std::fs::write(day.join("findings.json"), r#"[{"finding":{"repo":"me/secret"}},{"finding":{"repo":"me/open"}}]"#).unwrap();
        std::fs::write(
            dir.path().join("archive/coverage.json"),
            r#"{"rows":[{"repo":"me/secret"}],"installations":[{"repositories":["me/secret","me/open"]}]}"#,
        )
        .unwrap();
        let root = dir.path().join("archive");
        assert_eq!(referenced(&State::default(), &[&root]).unwrap(), set(&["me/open", "me/secret"]));
        std::fs::write(
            root.join("2026-01-01/findings.json"),
            r#"[{"finding":{"repo":"me/secret","file":"deep/secret-path.lock"},"status":"open","note":"secret note"},{"finding":{"repo":"me/open"}}]"#,
        )
        .unwrap();
        scrub_files(&[&root], &set(&["me/secret"])).unwrap();
        let left: Value = serde_json::from_str(&std::fs::read_to_string(root.join("2026-01-01/findings.json")).unwrap()).unwrap();
        assert_eq!(left, json!([{"finding": {"repo": "me/open"}}]));
        for f in ["2026-01-01/report.md", "2026-01-01/findings.json", "coverage.json"] {
            let text = std::fs::read_to_string(root.join(f)).unwrap();
            assert!(!text.contains("secret"), "{f}: {text}");
        }
        assert_eq!(referenced(&State::default(), &[&root]).unwrap(), set(&["me/open"]));
    }

    #[test]
    fn a_clean_scan_of_a_hidden_repository_is_forgotten() {
        let mut state = State::default();
        for repo in ["me/secret", "me/open"] {
            state.clean_scans.insert(repo.into(), chrono::Utc::now());
            state.unpinned.insert(repo.into(), set(&["p"]));
        }
        // With no finding and no output naming it, the map is all that holds the name.
        assert_eq!(referenced(&state, &[]).unwrap(), set(&["me/open", "me/secret"]));
        purge_state(&mut state, &set(&["me/secret"]));
        let saved = serde_json::to_string(&state).unwrap();
        assert!(!saved.contains("me/secret") && saved.contains("me/open"), "{saved}");
    }

    #[tokio::test]
    async fn private_internal_and_unseen_repositories_are_hidden() {
        let not_found = "HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string();
        for (response, public) in [
            (json_response(r#"{"private":false,"visibility":"public"}"#, ""), true),
            (json_response(r#"{"private":true,"visibility":"private"}"#, ""), false),
            (json_response(r#"{"private":false,"visibility":"internal"}"#, ""), false),
            (not_found, false),
        ] {
            let (gh, finish) = mock(vec![response.clone()]);
            assert_eq!(hidden(&gh, set(&["me/x"]), 1).await.unwrap().is_empty(), public, "{response}");
            finish();
        }
    }
}
