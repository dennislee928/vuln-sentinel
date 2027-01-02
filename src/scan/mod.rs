//! Repository exposure scanning: find lockfiles via the git tree API, parse
//! dependencies and match them against OSV.
pub mod lockfiles;
pub mod osv_match;

use crate::github::GitHub;
use crate::model::{Dep, Finding};
use crate::repos::Repo;
use anyhow::Result;
use futures::{stream, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet};

const MAX_LOCKFILES_PER_REPO: usize = 60;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanResult {
    pub repos_scanned: usize,
    pub repos_with_lockfiles: usize,
    pub dependencies: usize,
    pub errors: Vec<String>,
    /// (repository, file, why)
    pub unread: Vec<(String, String, String)>,
    /// (repository, file) of every dependency file that was read.
    pub read: HashSet<(String, String)>,
    /// Repositories with a line that was left out of a file that was read.
    pub partial: HashSet<String>,
    /// By repository, the Python packages named without an exact version.
    pub unpinned: HashMap<String, BTreeSet<String>>,
    pub findings: Vec<Finding>,
}

/// Dependencies of one repository, and what could not be read. Nothing of an
/// `incomplete` repository may be marked resolved. While a file is `unread`, it
/// may be another one under a new name, so only findings of `read` files may be.
#[derive(Debug, Default)]
pub struct RepoDeps {
    pub deps: Vec<Dep>,
    pub incomplete: Vec<String>,
    /// (file, why)
    pub unread: Vec<(String, String)>,
    pub read: Vec<String>,
    /// A line was left out of a file that was read: what it names is not known.
    pub partial: bool,
    /// Python packages named without an exact version.
    pub unpinned: BTreeSet<String>,
}

/// List dependency files on the default branch and parse them.
pub async fn repo_deps(gh: &GitHub, repo: &Repo) -> Result<RepoDeps> {
    let mut out = RepoDeps::default();
    let listing = gh
        .get::<Value>(&format!("/repos/{}/git/trees/{}?recursive=1", repo.full_name, crate::github::encode_ref(&repo.default_branch)))
        .await;
    let tree = match listing {
        Ok(tree) => tree,
        // 409 is GitHub's answer for a repository without commits. A 404 is not: the
        // branch may be renamed or access lost.
        Err(e) if e.to_string().contains("HTTP 409") => return Ok(out),
        Err(e) => return Err(e),
    };
    if tree["truncated"] == true {
        out.incomplete.push("GitHub truncated the file tree".into());
    }
    let mut paths: Vec<String> = tree["tree"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["type"] == "blob")
        .filter_map(|e| e["path"].as_str())
        .filter(|p| lockfiles::kind(p).is_some())
        .map(str::to_string)
        .collect();
    for p in paths.split_off(paths.len().min(MAX_LOCKFILES_PER_REPO)) {
        out.unread.push((p, format!("over the limit of {MAX_LOCKFILES_PER_REPO} dependency files")));
    }
    // What each file that was read includes.
    let mut includes = Vec::new();
    for p in paths {
        match gh.raw_file(&repo.full_name, &p, &repo.default_branch).await? {
            Some(content) => match lockfiles::parse(&p, &content) {
                Ok(deps) => {
                    for why in lockfiles::skipped(&p, &content) {
                        tracing::warn!("scan: {}: {p} {why}", repo.full_name);
                        out.partial = true;
                    }
                    out.partial |= lockfiles::direct_references(&p, &content);
                    out.unpinned.extend(lockfiles::unpinned_names(&p, &content));
                    includes.push((p.clone(), lockfiles::includes(&p, &content)));
                    out.deps.extend(deps);
                    out.read.push(p);
                }
                Err(e) => {
                    let why = e.to_string().lines().next().unwrap_or_default().to_string();
                    out.unread.push((p, format!("cannot be parsed: {why}")));
                }
            },
            None => out.unread.push((p, "cannot be read".into())),
        }
    }
    // A pin may have moved into an included file, so a file is read in full only
    // with everything it includes. Repeat: an include may include in turn.
    while let Some((file, line)) = includes.iter().find_map(|(file, included)| {
        let read = |target: &Option<String>| target.as_ref().is_some_and(|t| out.read.contains(t));
        let missing = included.iter().find(|(_, target)| !read(target))?;
        out.read.contains(file).then(|| (file.clone(), missing.0))
    }) {
        out.read.retain(|f| f != &file);
        out.unread.push((file, format!("includes a file that is not read (line {line})")));
    }
    Ok(out)
}

/// Scan repositories concurrently. `today_ids` marks findings whose vuln (or
/// alias) was among today's collected advisories.
pub async fn scan(gh: &GitHub, http: &reqwest::Client, repos: &[Repo], today_ids: &HashSet<String>, concurrency: usize) -> ScanResult {
    let per_repo: Vec<(String, Result<RepoDeps>)> = stream::iter(repos.iter())
        .map(|r| async move { (r.full_name.clone(), repo_deps(gh, r).await) })
        .buffer_unordered(concurrency)
        .collect()
        .await;
    let mut res = ScanResult { repos_scanned: repos.len(), ..Default::default() };
    let mut all: Vec<(String, Dep)> = Vec::new();
    for (name, r) in per_repo {
        match r {
            Ok(RepoDeps { deps, incomplete, unread, read, partial, unpinned }) => {
                if !unpinned.is_empty() {
                    res.unpinned.insert(name.clone(), unpinned);
                }
                if partial {
                    res.partial.insert(name.clone());
                }
                res.read.extend(read.into_iter().map(|file| (name.clone(), file)));
                res.unread.extend(unread.into_iter().map(|(file, why)| (name.clone(), file, why)));
                // "name: reason" keeps the repository out of the resolved set.
                res.errors.extend(incomplete.into_iter().map(|why| format!("{name}: {why}")));
                if !deps.is_empty() {
                    res.repos_with_lockfiles += 1;
                }
                all.extend(deps.into_iter().map(|d| (name.clone(), d)));
            }
            Err(e) => res.errors.push(format!("{name}: {e:#}")),
        }
    }
    res.dependencies = all.len();
    match osv_match::match_deps(http, gh.osv_api(), &all, today_ids).await {
        Ok(f) => res.findings = f,
        Err(e) => res.errors.push(format!("osv match: {e:#}")),
    }
    res.findings.sort_by_key(|f| f.key());
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::github::tests::{json_response, mock};

    fn repo() -> Repo {
        Repo {
            full_name: "o/r".into(),
            default_branch: "main".into(),
            archived: false,
            fork: false,
            private: false,
            has_issues: true,
            can_push: None,
        }
    }

    #[tokio::test]
    async fn truncated_unparseable_and_capped_repositories_are_incomplete() {
        let blobs = |paths: &[String], truncated: bool| {
            let tree: Vec<Value> = paths.iter().map(|p| serde_json::json!({"type": "blob", "path": p})).collect();
            json_response(&serde_json::json!({"tree": tree, "truncated": truncated}).to_string(), "")
        };
        let good = json_response(r#"{"packages":{"node_modules/a":{"version":"1.0.0"}}}"#, "");
        let (gh, finish) = mock(vec![blobs(&["package-lock.json".into()], true), good.clone()]);
        let r = repo_deps(&gh, &repo()).await.unwrap();
        assert_eq!((r.deps.len(), r.incomplete.len()), (1, 1));
        finish();

        let paths = ["a/package-lock.json".to_string(), "b/package-lock.json".to_string()];
        let (gh, finish) = mock(vec![blobs(&paths, false), good.clone(), json_response("{not json", "")]);
        let r = repo_deps(&gh, &repo()).await.unwrap();
        assert_eq!(r.deps.len(), 1);
        assert_eq!(r.unread.len(), 1);
        assert!(r.unread[0].0 == "b/package-lock.json" && r.unread[0].1.starts_with("cannot be parsed"), "{:?}", r.unread);
        finish();

        let missing = "HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string();
        let (gh, finish) = mock(vec![blobs(&paths, false), good.clone(), missing.clone()]);
        assert_eq!(repo_deps(&gh, &repo()).await.unwrap().unread, [("b/package-lock.json".to_string(), "cannot be read".to_string())]);
        finish();

        // A missing tree is not an empty repository; a repository without commits is.
        let (gh, finish) = mock(vec![missing.clone(), missing.replace("404 Not Found", "409 Conflict")]);
        assert!(repo_deps(&gh, &repo()).await.is_err());
        assert!(repo_deps(&gh, &repo()).await.unwrap().incomplete.is_empty());
        finish();

        let many: Vec<String> = (0..=MAX_LOCKFILES_PER_REPO).map(|i| format!("{i}/package-lock.json")).collect();
        let mut responses = vec![blobs(&many, false)];
        responses.extend(std::iter::repeat_n(good, MAX_LOCKFILES_PER_REPO));
        let (gh, finish) = mock(responses);
        assert_eq!(repo_deps(&gh, &repo()).await.unwrap().unread.len(), 1);
        finish();
    }
}
