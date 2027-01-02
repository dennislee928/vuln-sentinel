//! Issue management: one issue per (repo, ecosystem, package) in the affected
//! repository, plus one rolling tracker issue in the ops repository.
use crate::github::GitHub;
use crate::model::{cmp_versions, code, known_severity, safe_id};
use crate::scan::lockfiles::pypi_name;
use crate::state::{distinct_vulns, IssueRef, State, Status, Tracked};
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write;
use std::hash::{Hash, Hasher};

pub const LABEL: &str = "vuln-sentinel";
/// Marker of the rolling tracker issue.
const TRACKER: &str = "tracker";

pub struct TicketCfg {
    pub dry_run: bool,
    /// Cap on newly created issues per run (GitHub content-creation limits).
    pub max_new: usize,
    /// `owner/name` of the ops repository hosting reports and trackers.
    pub tracker_repo: Option<String>,
    /// Branch of the ops repo, for report links.
    pub tracker_branch: String,
    pub report_dir: String,
    /// Whose issues may be closed without any record of them in the state.
    pub authors: Vec<String>,
}

#[derive(Debug, Default)]
pub struct TicketStats {
    pub created: usize,
    pub updated: usize,
    pub closed: usize,
    pub reopened: usize,
    pub deferred: usize,
}

/// The group is hidden in an HTML comment, which a package name must not end.
fn marker(group: &str) -> String {
    let group = group.replace('&', "&amp;").replace('>', "&gt;").replace('\n', "&#10;").replace('\r', "&#13;");
    format!("<!-- vuln-sentinel:{group} -->")
}

fn unmarked(group: &str) -> String {
    group.replace("&gt;", ">").replace("&#10;", "\n").replace("&#13;", "\r").replace("&amp;", "&")
}

fn hash(s: &str) -> u64 {
    let mut h = DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

/// Highest fixed version needed to clear every open vuln in the group.
pub fn target_version(items: &[&Tracked]) -> Option<String> {
    items.iter().filter(|t| t.status != Status::Resolved).filter_map(|t| t.finding.fixed.clone()).max_by(|a, b| cmp_versions(a, b))
}

fn severity_rank(s: Option<&str>) -> u8 {
    match s {
        Some("CRITICAL") => 4,
        Some("HIGH") => 3,
        Some("MEDIUM") => 2,
        Some("LOW") => 1,
        _ => 0,
    }
}

pub fn top_severity(items: &[&Tracked]) -> &'static str {
    match items.iter().map(|t| severity_rank(t.finding.severity.as_deref())).max().unwrap_or(0) {
        4 => "CRITICAL",
        3 => "HIGH",
        2 => "MEDIUM",
        1 => "LOW",
        _ => "UNKNOWN",
    }
}

fn issue_title(items: &[&Tracked]) -> String {
    let f = &items[0].finding;
    let open = distinct_vulns(items.iter().copied().filter(|t| t.status != Status::Resolved));
    format!(
        "[vuln-sentinel] {} {} {}: {open} known vulnerabilit{}",
        top_severity(items),
        f.ecosystem,
        code(&f.package),
        if open == 1 { "y" } else { "ies" }
    )
}

fn issue_body(group: &str, items: &[&Tracked], cfg: &TicketCfg) -> String {
    let f = &items[0].finding;
    let mut b = String::new();
    let _ = writeln!(b, "{}\n", marker(group));
    let _ = writeln!(b, "**Package:** {} ({})  ", code(&f.package), f.ecosystem);
    match target_version(items) {
        Some(v) => {
            let _ = writeln!(b, "**Upgrade to:** {} or later  ", code(&v));
        }
        None => {
            let _ = writeln!(b, "**Upgrade to:** no fixed release published yet — consider replacing or mitigating  ");
        }
    }
    let mut files: Vec<&str> = items.iter().map(|t| t.finding.file.as_str()).collect();
    files.sort();
    files.dedup();
    let _ = writeln!(b, "**Found in:** {}\n", files.iter().map(|f| code(f)).collect::<Vec<_>>().join(", "));
    let _ = writeln!(b, "| | Vulnerability | Severity | Installed | Fixed in | Summary |\n|---|---|---|---|---|---|");
    let mut rows: Vec<&&Tracked> = items.iter().collect();
    rows.sort_by_key(|t| (t.status == Status::Resolved, std::cmp::Reverse(severity_rank(t.finding.severity.as_deref()))));
    for t in rows {
        let x = &t.finding;
        let _ = writeln!(
            b,
            "| {} | [{}](https://osv.dev/vulnerability/{}){} | {} | {} | {} | {} |",
            if t.status == Status::Resolved { "✅" } else { "⚠️" },
            safe_id(&x.vuln_id),
            safe_id(&x.vuln_id),
            if x.new_today { " ⭐ new" } else { "" },
            known_severity(x.severity.as_deref()),
            code(&x.version.replace('|', " ")),
            x.fixed.as_deref().map_or("—".into(), |v| code(&v.replace('|', " "))),
            code(&x.summary.replace('|', " ").chars().take(120).collect::<String>())
        );
    }
    if let Some(pr) = items.iter().find_map(|t| t.pr.as_ref()) {
        let _ = writeln!(b, "\nFix PR: {}{}", pr.url, if pr.auto_merge { " (auto-merge enabled)" } else { "" });
    }
    let notes: BTreeSet<&String> = items.iter().filter_map(|t| t.note.as_ref()).collect();
    for n in notes {
        let _ = writeln!(b, "\n> {n}");
    }
    if let Some(r) = &cfg.tracker_repo {
        let days: BTreeSet<&str> = items.iter().map(|t| t.day.as_str()).collect();
        for d in days {
            let _ = writeln!(b, "\nDaily report: https://github.com/{r}/blob/{}/{}/{d}.md", cfg.tracker_branch, cfg.report_dir);
        }
    }
    let _ = writeln!(b, "\n<sub>Managed by vuln-sentinel. This issue closes automatically once the vulnerable versions are gone from the default branch.</sub>");
    b
}

/// Find existing vuln-sentinel issues in a repo, keyed by group marker.
/// The issue no longer exists: deleted, or issues were switched off.
fn gone(e: &anyhow::Error) -> bool {
    let e = e.to_string();
    e.contains("HTTP 404") || e.contains("HTTP 410")
}

/// A finished issue in a repository that is archived or has issues switched off
/// cannot be closed any more. Stop waiting for it, so its day can be archived.
async fn give_up_on_unclosable(gh: &GitHub, state: &mut State, repos_with_issues: &HashSet<String>) {
    let unresolved: BTreeSet<String> = state.unresolved().map(|t| t.group()).collect();
    let pending = |t: &Tracked| t.issue.as_ref().is_some_and(IssueRef::awaited) && !unresolved.contains(&t.group());
    let stuck: BTreeSet<String> = state
        .findings
        .values()
        .filter(|t| pending(t) && !repos_with_issues.contains(&t.finding.repo))
        .map(|t| t.finding.repo.clone())
        .collect();
    for repo in stuck {
        // Merely left out of this run (--repos) is not a reason to give up.
        let Ok(r) = gh.get::<Value>(&format!("/repos/{repo}")).await else { continue };
        if r["archived"] != true && r["has_issues"] != false {
            continue;
        }
        for t in state.findings.values_mut().filter(|t| t.finding.repo == repo && !unresolved.contains(&t.group())) {
            if let Some(i) = t.issue.as_mut() {
                tracing::warn!("{repo}#{} cannot be closed: the repository is archived or has no issues", i.number);
                (i.unclosable, i.comment_due) = (i.open, false);
            }
        }
    }
}

async fn existing_issues(gh: &GitHub, repo: &str) -> Result<HashMap<String, Vec<Value>>> {
    let items = gh.paginate_all(&format!("/repos/{repo}/issues?labels={LABEL}&state=all&per_page=100"), None, 20).await?;
    let mut m: HashMap<String, Vec<Value>> = HashMap::new();
    for i in items {
        if i.get("pull_request").is_some() {
            continue;
        }
        let body = i["body"].as_str().unwrap_or_default();
        if let Some(rest) = body.split("<!-- vuln-sentinel:").nth(1) {
            if let Some(g) = rest.split(" -->").next() {
                m.entry(unmarked(g)).or_default().push(i.clone());
            }
        }
    }
    Ok(m)
}

/// Closed by a person who decided to live with what it lists.
fn not_planned(issue: &Value) -> bool {
    issue["state"] == "closed" && issue["state_reason"] == "not_planned"
}

/// The vulnerabilities an issue's table showed as still present. One that turned
/// up after the issue was closed is not in it, so it is not accepted with them.
fn listed(issue: &Value) -> impl Iterator<Item = &str> {
    issue["body"].as_str().unwrap_or_default().lines().filter_map(|l| l.strip_prefix("| ⚠️ | [")?.split(']').next())
}

/// Post `body` on an issue unless it is there already: a comment GitHub took,
/// and then failed to confirm, is not posted twice.
pub(crate) async fn comment_once(gh: &GitHub, issue: &str, body: &str) -> Result<()> {
    let path = format!("{issue}/comments");
    let there = gh.paginate(&format!("{path}?per_page=100"), None, 10).await?;
    if !there.iter().any(|c| c["body"] == body) {
        gh.post(&path, &json!({"body": body})).await?;
    }
    Ok(())
}

/// Close a second issue of a group, saying where it is tracked. Whatever fails
/// is tried again next run, as the issue stays open.
async fn close_extra(gh: &GitHub, repo: &str, extra: u64, kept: u64) -> bool {
    let path = format!("/repos/{repo}/issues/{extra}");
    let pointer = format!("Tracked in #{kept}; closing this one so the package has one open issue. (vuln-sentinel)");
    // "not planned" would accept what it lists.
    let closed = match comment_once(gh, &path, &pointer).await {
        Ok(_) => gh.patch(&path, &json!({"state": "closed", "state_reason": "completed"})).await.map(|_| ()),
        Err(e) => Err(e),
    };
    closed.inspect_err(|e| tracing::warn!("cannot close {path}: {e:#}")).is_ok()
}

/// How long a scan speaks for the default branch.
const CLEAN_FOR_HOURS: i64 = 6;

const FOOTER: &str = "Managed by vuln-sentinel.";

/// Close the open issues whose package a clean scan no longer finds and the
/// state knows nothing of: fixed before there was a state, or since it was lost.
async fn close_gone(
    gh: &GitHub,
    state: &State,
    repos_with_issues: &HashSet<String>,
    mut cache: HashMap<String, HashMap<String, Vec<Value>>>,
    cfg: &TicketCfg,
    stats: &mut TicketStats,
) {
    let fresh = chrono::Utc::now() - chrono::Duration::hours(CLEAN_FOR_HOURS);
    for (repo, _) in state.clean_scans.iter().filter(|(repo, at)| **at > fresh && repos_with_issues.contains(*repo)) {
        let issues = match cache.remove(repo) {
            Some(issues) => issues,
            None => match existing_issues(gh, repo).await {
                Ok(issues) => issues,
                Err(e) => {
                    tracing::warn!("cannot list issues of {repo}: {e:#}");
                    continue;
                }
            },
        };
        let prefix = format!("{repo}|");
        for (group, found) in issues.iter().filter(|(group, _)| group.starts_with(&prefix)) {
            // A finding still there, or an issue the state follows itself.
            if state.findings.values().any(|t| &t.group() == group && (t.status != Status::Resolved || t.issue.is_some())) {
                continue;
            }
            // A package named without an exact version may still be the one.
            if let Some(("PyPI", package)) = group[prefix.len()..].split_once('|') {
                if state.unpinned.get(repo).is_some_and(|names| names.contains(&pypi_name(package))) {
                    continue;
                }
            }
            for issue in found {
                let body = issue["body"].as_str().unwrap_or_default();
                let author = issue["user"]["login"].as_str().unwrap_or_default();
                let ours =
                    body.starts_with(&marker(group)) && body.contains(FOOTER) && cfg.authors.iter().any(|a| a.eq_ignore_ascii_case(author));
                let Some(number) = issue["number"].as_u64().filter(|_| ours && issue["state"] == "open") else { continue };
                if cfg.dry_run {
                    tracing::info!("[dry-run] would close {repo}#{number}: no longer detected");
                    stats.closed += 1;
                    continue;
                }
                let path = format!("/repos/{repo}/issues/{number}");
                let comment = "✅ No longer detected on the default branch — closing. (vuln-sentinel)\n<!-- vuln-sentinel-closed:gone -->";
                let closed = match comment_once(gh, &path, comment).await {
                    Ok(()) => gh.patch(&path, &json!({"state": "closed", "state_reason": "completed"})).await.map(|_| ()),
                    Err(e) => Err(e),
                };
                match closed {
                    Ok(()) => stats.closed += 1,
                    Err(e) => tracing::warn!("cannot close {path}: {e:#}"),
                }
            }
        }
    }
}

/// Create/update/close per-package issues so they mirror state.
pub async fn sync(gh: &GitHub, state: &mut State, repos_with_issues: &HashSet<String>, cfg: &TicketCfg) -> Result<TicketStats> {
    let mut stats = TicketStats::default();
    if !cfg.dry_run {
        give_up_on_unclosable(gh, state, repos_with_issues).await;
    }
    let groups: Vec<(String, Vec<Tracked>)> = state.groups().into_iter().map(|(g, v)| (g, v.into_iter().cloned().collect())).collect();
    let mut cache: HashMap<String, HashMap<String, Vec<Value>>> = HashMap::new();
    let mut labelled: HashSet<String> = HashSet::new();

    for (group, mut items) in groups {
        let repo = items[0].finding.repo.clone();
        if !repos_with_issues.contains(&repo) {
            continue; // issues disabled or repo out of scope; tracked in the daily tracker only
        }
        // What a person did with the issues is only known to GitHub.
        // An accepted issue stays watched: its owner may open it again.
        let live = items.iter().any(|t| t.status != Status::Resolved || t.accepted);
        if live && !cfg.dry_run && !cache.contains_key(&repo) {
            match existing_issues(gh, &repo).await {
                Ok(found) => {
                    cache.insert(repo.clone(), found);
                }
                // What was accepted before stays accepted.
                Err(e) => tracing::warn!("cannot list issues of {repo}, so not checking for closed ones: {e:#}"),
            }
        }
        let found: &[Value] = cache.get(&repo).and_then(|issues| issues.get(&group)).map_or(&[], Vec::as_slice);
        if live && cache.contains_key(&repo) {
            let accepted: HashSet<&str> = found.iter().filter(|i| not_planned(i)).flat_map(listed).collect();
            for item in &mut items {
                item.accepted = accepted.contains(safe_id(&item.finding.vuln_id).as_str());
            }
            for item in state.group_mut(&group) {
                item.accepted = accepted.contains(safe_id(&item.finding.vuln_id).as_str());
                if item.accepted && item.status == Status::FixProposed {
                    (item.status, item.pr) = (Status::Open, None);
                }
            }
        }
        // An issue closed as "not planned" is never touched again, and neither
        // is the issue of an accepted finding. The group's own issue is chosen
        // without them, so anything new for the package gets one of its own.
        let left: HashSet<u64> = found
            .iter()
            .filter(|i| not_planned(i))
            .filter_map(|i| i["number"].as_u64())
            .chain(items.iter().filter(|t| t.accepted).filter_map(|t| Some(t.issue.as_ref()?.number)))
            .collect();
        for item in state.group_mut(&group) {
            if let Some(issue) = item.issue.as_mut().filter(|i| left.contains(&i.number)) {
                (issue.open, issue.comment_due) = (false, false);
            }
        }
        items.retain(|t| !t.accepted);
        if items.is_empty() {
            continue;
        }
        let existing =
            items.iter().filter_map(|t| t.issue.clone()).filter(|i| !left.contains(&i.number)).max_by_key(|i| (i.open, i.number));
        let refs: Vec<&Tracked> = items.iter().collect();
        let open = items.iter().any(|t| t.status != Status::Resolved);
        let title = issue_title(&refs);
        let body = issue_body(&group, &refs, cfg);
        let h = hash(&format!("{title}\n{body}"));

        let issue = match existing {
            Some(i) => Some(i),
            None if !open => None,
            None => {
                if cfg.dry_run {
                    tracing::info!("[dry-run] would open issue in {repo}: {title}");
                    continue;
                }
                // Unknown is not "none": creating now could duplicate.
                if !cache.contains_key(&repo) {
                    stats.deferred += 1;
                    continue;
                }
                let adoptable = found.iter().filter(|i| !not_planned(i));
                if let Some(i) = adoptable.max_by_key(|i| (i["state"] == "open", i["number"].as_u64())) {
                    Some(IssueRef {
                        repo: repo.clone(),
                        number: i["number"].as_u64().unwrap_or(0),
                        url: i["html_url"].as_str().unwrap_or_default().to_string(),
                        body_hash: 0,
                        open: i["state"] == "open",
                        comment_due: false,
                        unclosable: false,
                        // It may carry closing comments from an earlier life, so
                        // count from a number that repeats none of their markers.
                        closes: chrono::Utc::now().timestamp() as u32,
                    })
                } else if stats.created >= cfg.max_new {
                    stats.deferred += 1;
                    continue;
                } else {
                    if labelled.insert(repo.clone()) {
                        let _ = gh
                            .post_idempotent(
                                &format!("/repos/{repo}/labels"),
                                &json!({"name": LABEL, "color": "b60205", "description": "Vulnerable dependency tracked by vuln-sentinel"}),
                            )
                            .await;
                    }
                    let v = gh
                        .post(&format!("/repos/{repo}/issues"), &json!({"title": title, "body": body, "labels": [LABEL, "security"]}))
                        .await;
                    match v {
                        Ok(v) => {
                            stats.created += 1;
                            let i = IssueRef {
                                repo: repo.clone(),
                                number: v["number"].as_u64().unwrap_or(0),
                                url: v["html_url"].as_str().unwrap_or_default().to_string(),
                                body_hash: h,
                                open: true,
                                comment_due: false,
                                unclosable: false,
                                closes: 0,
                            };
                            for t in state.group_mut(&group).filter(|t| !t.accepted) {
                                t.issue = Some(i.clone());
                            }
                            continue;
                        }
                        Err(e) => {
                            tracing::warn!("cannot open issue in {repo}: {e:#}");
                            continue;
                        }
                    }
                }
            }
        };
        let Some(mut issue) = issue else { continue };
        if cfg.dry_run {
            continue;
        }
        // Its repository has issues again.
        issue.unclosable = false;
        // A person may have closed it as done. Only a scan that no longer finds
        // the flaw closes an issue, so it is opened again.
        if open && found.iter().any(|i| i["number"] == issue.number && i["state"] == "closed") {
            issue.open = false;
        }
        // Or opened again what this had closed.
        if !open && found.iter().any(|i| i["number"] == issue.number && i["state"] == "open") {
            issue.open = true;
        }
        let path = format!("/repos/{repo}/issues/{}", issue.number);
        let desired_state = if open { "open" } else { "closed" };
        let state_changed = issue.open != open;
        let mut deleted = false;
        if issue.body_hash != h || state_changed {
            let mut patch = json!({"title": title, "body": body});
            if state_changed {
                patch["state"] = json!(desired_state);
                if !open {
                    patch["state_reason"] = json!("completed");
                }
            }
            match gh.patch(&path, &patch).await {
                Ok(_) => {
                    if state_changed && !open {
                        stats.closed += 1;
                    } else if state_changed {
                        stats.reopened += 1;
                    } else {
                        stats.updated += 1;
                    }
                    issue.comment_due = !open && (state_changed || issue.comment_due);
                    issue.closes += u32::from(state_changed && !open);
                    issue.body_hash = h;
                    issue.open = open;
                }
                Err(e) if gone(&e) => {
                    tracing::warn!("{path} no longer exists: {e:#}");
                    // An open finding gets a new issue on the next run.
                    deleted = open;
                    (issue.open, issue.comment_due) = (false, false);
                }
                Err(e) => tracing::warn!("cannot update {path}: {e:#}"),
            }
        }
        if issue.comment_due {
            let comment = format!(
                "✅ No longer detected on the default branch — closing. (vuln-sentinel)\n<!-- vuln-sentinel-closed:{} -->",
                issue.closes
            );
            match comment_once(gh, &path, &comment).await {
                Ok(_) => issue.comment_due = false,
                Err(e) if gone(&e) => issue.comment_due = false,
                Err(e) => tracing::warn!("cannot comment on {path}: {e:#}"),
            }
        }
        // One open issue per group. Another one is open when an accepted issue
        // was opened again after a newer one had taken its place.
        if !deleted && issue.open == open {
            let others = found.iter().filter(|i| i["state"] == "open").filter_map(|i| i["number"].as_u64());
            for other in others.filter(|n| *n != issue.number) {
                stats.closed += usize::from(close_extra(gh, &repo, other, issue.number).await);
            }
        }
        for t in state.group_mut(&group).filter(|t| !t.accepted) {
            t.issue = (!deleted).then(|| issue.clone());
        }
    }
    close_gone(gh, state, repos_with_issues, cache, cfg, &mut stats).await;
    Ok(stats)
}

/// Create or refresh the one tracker issue in the ops repository. It lists what
/// is unresolved, changes only when that does, and is never closed here.
pub async fn sync_tracker(gh: &GitHub, state: &mut State, cfg: &TicketCfg) -> Result<()> {
    let Some(repo) = &cfg.tracker_repo else { return Ok(()) };
    let mut groups: Vec<(String, Vec<&Tracked>)> = state
        .groups()
        .into_iter()
        .map(|(g, v)| (g, v.into_iter().filter(|t| t.status != Status::Resolved && !t.accepted).collect::<Vec<_>>()))
        .filter(|(_, v)| !v.is_empty())
        .collect();
    groups.sort_by_key(|(g, v)| (std::cmp::Reverse(severity_rank(Some(top_severity(v)))), g.clone()));
    let open: usize = groups.iter().map(|(_, v)| v.len()).sum();
    let mut body = format!(
        "{}\n\nDaily reports: https://github.com/{repo}/tree/{}/{}\n\n**{open}** unresolved findings across **{}** package groups.\n\n",
        marker(TRACKER),
        cfg.tracker_branch,
        cfg.report_dir,
        groups.len()
    );
    for (_, v) in &groups {
        let f = &v[0].finding;
        let link = v.iter().find_map(|t| t.issue.as_ref()).map(|i| format!(" — {}", i.url)).unwrap_or_default();
        let pr = v.iter().find_map(|t| t.pr.as_ref()).map(|p| format!(" · PR {}", p.url)).unwrap_or_default();
        let line = format!(
            "- `{}` {} {} ({} vulns, {}){link}{pr}\n",
            f.repo,
            f.ecosystem,
            code(&f.package),
            distinct_vulns(v.iter().copied()),
            top_severity(v)
        );
        if body.len() + line.len() > 60_000 {
            body.push_str("- … (truncated; see the daily report)\n");
            break;
        }
        body.push_str(&line);
    }
    let mut accepted: BTreeMap<String, Vec<&Tracked>> = BTreeMap::new();
    for t in state.unresolved().filter(|t| t.accepted) {
        accepted.entry(t.group()).or_default().push(t);
    }
    if !accepted.is_empty() {
        body.push_str("\n**Accepted, not fixed** (issue closed as \"not planned\"):\n\n");
    }
    for v in accepted.values() {
        let f = &v[0].finding;
        let ids: BTreeSet<String> = v.iter().map(|t| code(&safe_id(&t.finding.vuln_id))).collect();
        let link = v.iter().find_map(|t| t.issue.as_ref()).map(|i| format!(" — {}", i.url)).unwrap_or_default();
        let line =
            format!("- `{}` {} {}: {}{link}\n", f.repo, f.ecosystem, code(&f.package), ids.into_iter().collect::<Vec<_>>().join(", "));
        if body.len() + line.len() > 64_000 {
            body.push_str("- … (truncated; see the daily report)\n");
            break;
        }
        body.push_str(&line);
    }
    let stuck: BTreeSet<&str> =
        state.findings.values().filter_map(|t| t.issue.as_ref().filter(|i| i.unclosable)).map(|i| i.url.as_str()).collect();
    if !stuck.is_empty() {
        body.push_str("\n**Could not be closed** (no longer detected, but the repository is archived or has no issues):\n\n");
    }
    let nothing_stuck = stuck.is_empty();
    for url in stuck.iter().take(50) {
        let _ = writeln!(body, "- {url}");
    }
    let title = "🛡️ vuln-sentinel tracker";
    if cfg.dry_run {
        tracing::info!("[dry-run] tracker {repo}: {open} unresolved");
        return Ok(());
    }
    let h = hash(&body);
    let mut number = state.tracker_issue;
    if number.is_none() {
        // A failed lookup is an error, not "no tracker yet".
        number = existing_issues(gh, repo).await?.get(TRACKER).and_then(|all| all.first()?["number"].as_u64());
    } else if state.tracker_hash == h {
        return Ok(());
    }
    match number {
        Some(n) => {
            if let Err(e) = gh.patch(&format!("/repos/{repo}/issues/{n}"), &json!({"title": title, "body": body})).await {
                if !gone(&e) {
                    return Err(e);
                }
                // Deleted: forget it, and the next run opens a new one.
                (state.tracker_issue, state.tracker_hash) = (None, 0);
                return Ok(());
            }
        }
        None if open == 0 && accepted.is_empty() && nothing_stuck => return Ok(()),
        None => {
            let _ = gh.post_idempotent(&format!("/repos/{repo}/labels"), &json!({"name": LABEL, "color": "b60205"})).await;
            let v = gh.post(&format!("/repos/{repo}/issues"), &json!({"title": title, "body": body, "labels": [LABEL]})).await?;
            number = v["number"].as_u64();
        }
    }
    state.tracker_issue = number;
    state.tracker_hash = h;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Finding;
    use chrono::Utc;

    fn t(vuln: &str, sev: &str, fixed: Option<&str>, status: Status) -> Tracked {
        Tracked {
            finding: Finding {
                repo: "me/a".into(),
                file: "package-lock.json".into(),
                ecosystem: "npm".into(),
                package: "undici".into(),
                version: "5.22.1".into(),
                vuln_id: vuln.into(),
                aliases: vec![],
                summary: "x | y".into(),
                severity: Some(sev.into()),
                fixed: fixed.map(str::to_string),
                new_today: false,
            },
            day: "2026-10-28".into(),
            status,
            first_seen: Utc::now(),
            last_seen: Utc::now(),
            resolved_at: None,
            issue: None,
            pr: None,
            fix_attempts: 0,
            note: None,
            accepted: false,
        }
    }

    #[tokio::test]
    async fn a_repositorys_text_is_quoted_in_issues() {
        use crate::github::tests::{json_response, mock};
        use crate::model::{outside_code, HOSTILE};
        let clean = |text: &str| {
            let shown = outside_code(text);
            for bad in ["<img", "](http://e", "www.", "@someone", "::error"] {
                assert!(!shown.contains(bad), "{bad} in {shown}");
            }
        };
        let package = format!("{HOSTILE} --> &gt;");
        let mut item = t("GHSA-1", "HIGH", Some("6.0.0"), Status::Open);
        (item.finding.package, item.finding.version, item.finding.file) = (package.clone(), HOSTILE.into(), HOSTILE.into());
        item.finding.fixed = Some(format!("6.0.0 {HOSTILE}"));
        (item.finding.summary, item.finding.severity) = (HOSTILE.into(), Some(HOSTILE.into()));
        item.finding.vuln_id = "GHSA-1](http://e) <img> @someone".into();
        clean(&issue_title(&[&item]));
        let group = item.group();
        let body = issue_body(&group, &[&item], &plain_cfg(None));
        let (hidden, shown) = body.split_once('\n').unwrap();
        assert!(hidden.ends_with(" -->") && hidden.matches('>').count() == 1, "{hidden}");
        clean(shown);
        let row = body.lines().find(|l| l.starts_with("| ⚠️")).unwrap();
        assert!(row.contains("| `<img src=x>  a  [l](http://e)"), "{row}");
        assert_eq!(row.matches('|').count() - row.matches("\\|").count(), 7, "{row}");

        // The group is still found by its marker.
        let there = json_response(&json!([{"number": 7, "body": body}]).to_string(), "");
        let (gh, finish) = mock(vec![there]);
        assert!(existing_issues(&gh, "me/a").await.unwrap().contains_key(&group));
        finish();

        let mut accepted = item.clone();
        (accepted.accepted, accepted.finding.vuln_id) = (true, "www.internal.example".into());
        let mut state = State::default();
        state.findings.insert("a".into(), item);
        state.findings.insert("b".into(), accepted);
        let (gh, finish) = mock(vec![json_response("[]", ""), json_response("{}", ""), json_response(r#"{"number":1}"#, "")]);
        sync_tracker(&gh, &mut state, &plain_cfg(Some("o/ops"))).await.unwrap();
        let sent: Value = serde_json::from_str(finish()[2].split_once("\r\n\r\n").unwrap().1).unwrap();
        clean(sent["body"].as_str().unwrap());
    }

    /// Issues written before outside text was quoted are edited where they are.
    #[tokio::test]
    async fn an_issue_written_the_old_way_is_rewritten_without_a_comment() {
        use crate::github::tests::{json_response, mock};
        let mut state = State::default();
        let mut open = t("GHSA-1", "HIGH", Some("6.0.0"), Status::Open);
        open.finding.summary = "@someone <img src=x>".into();
        let old_body = format!("{}\n| ⚠️ | [GHSA-1](u) | HIGH | 5.22.1 | 6.0.0 | @someone <img src=x> |", marker(&open.group()));
        open.issue = Some(IssueRef {
            repo: "me/a".into(),
            number: 7,
            url: String::new(),
            body_hash: 1,
            open: true,
            comment_due: false,
            unclosable: false,
            closes: 0,
        });
        state.findings.insert("k".into(), open);
        let there = json_response(&json!([{"number": 7, "state": "open", "body": old_body}]).to_string(), "");
        let (gh, finish) = mock(vec![there.clone(), json_response("{}", "")]);
        let repos = HashSet::from(["me/a".to_string()]);
        let stats = sync(&gh, &mut state, &repos, &plain_cfg(None)).await.unwrap();
        assert_eq!((stats.created, stats.updated), (0, 1));
        let requests = finish();
        assert!(requests.len() == 2 && requests[1].starts_with("PATCH /repos/me/a/issues/7 "), "{requests:?}");
        assert!(requests[1].contains("`@someone <img src=x>`"), "{}", requests[1]);
        // Once: the next run finds nothing to change.
        let (gh, finish) = mock(vec![there]);
        assert_eq!(sync(&gh, &mut state, &repos, &plain_cfg(None)).await.unwrap().updated, 0);
        assert_eq!(finish().len(), 1);
    }

    /// The table shows an id cut down to what ids are made of.
    #[tokio::test]
    async fn an_id_cut_down_in_the_table_is_still_accepted() {
        use crate::github::tests::{json_response, mock};
        let mut state = State::default();
        state.findings.insert("k".into(), t("GHSA<1>", "HIGH", Some("6.0.0"), Status::Open));
        let body = issue_body("me/a|npm|undici", &[&state.findings["k"]], &plain_cfg(None));
        let there = json!([{"number": 7, "state": "closed", "state_reason": "not_planned", "body": body}]);
        let (gh, finish) = mock(vec![json_response(&there.to_string(), "")]);
        let stats = sync(&gh, &mut state, &["me/a".to_string()].into(), &plain_cfg(None)).await.unwrap();
        assert!(state.findings["k"].accepted);
        assert_eq!((stats.created, finish().len()), (0, 1));
    }

    /// An issue as an earlier run left it, for a package the state knows nothing of.
    fn left_over(number: u64, package: &str, state: &str, author: &str) -> Value {
        let group = format!("me/a|npm|{package}");
        json!({"number": number, "state": state, "user": {"login": author},
            "body": format!("{}\n| ⚠️ | [GHSA-1](u) |\n<sub>{FOOTER}</sub>", marker(&group))})
    }

    fn owners_cfg() -> TicketCfg {
        TicketCfg { authors: vec![crate::identity::BOT_LOGIN.into(), "Owner".into()], ..plain_cfg(None) }
    }

    fn scanned_clean(hours_ago: i64) -> State {
        let mut state = State::default();
        state.clean_scans.insert("me/a".into(), Utc::now() - chrono::Duration::hours(hours_ago));
        state
    }

    #[tokio::test]
    async fn an_issue_fixed_before_there_was_a_state_is_closed() {
        use crate::github::tests::{json_response, mock};
        let mut by_hand = left_over(8, "by-hand", "open", "owner");
        by_hand["body"] = json!(marker("me/a|npm|by-hand"));
        let mut quoted = left_over(9, "quoted", "open", "owner");
        quoted["body"] = json!(format!("see\n{}", quoted["body"].as_str().unwrap()));
        let listed = json!([
            left_over(1, "gone", "open", "owner"),
            left_over(2, "closed-by-a-person", "closed", "owner"),
            left_over(3, "strangers", "open", "someone"),
            by_hand,
            quoted,
        ]);
        let (gh, finish) =
            mock(vec![json_response(&listed.to_string(), ""), json_response("[]", ""), json_response("{}", ""), json_response("{}", "")]);
        let repos = HashSet::from(["me/a".to_string()]);
        let stats = sync(&gh, &mut scanned_clean(0), &repos, &owners_cfg()).await.unwrap();
        assert_eq!(stats.closed, 1);
        let requests = finish();
        let [_, _, said, closed] = requests.as_slice() else { panic!("{requests:?}") };
        assert!(said.starts_with("POST /repos/me/a/issues/1/comments ") && said.contains("No longer detected"), "{said}");
        assert!(closed.starts_with("PATCH /repos/me/a/issues/1 ") && closed.contains("completed"), "{closed}");
    }

    #[tokio::test]
    async fn nothing_is_closed_without_a_fresh_clean_scan() {
        use crate::github::tests::mock;
        let (gh, finish) = mock(vec![]);
        let repos = HashSet::from(["me/a".to_string()]);
        // Never read cleanly, read too long ago, or not in this run.
        for (mut state, repos) in
            [(State::default(), &repos), (scanned_clean(CLEAN_FOR_HOURS + 1), &repos), (scanned_clean(0), &HashSet::new())]
        {
            assert_eq!(sync(&gh, &mut state, repos, &owners_cfg()).await.unwrap().closed, 0);
        }
        assert!(finish().is_empty());
    }

    #[tokio::test]
    async fn an_issue_of_a_package_named_without_an_exact_version_stays_open() {
        use crate::github::tests::mock;
        let mut state: State = serde_json::from_value(json!({"findings": {}, "days": {}, "unpinned": {"me/a": ["ranged-one"]}})).unwrap();
        state.clean_scans = scanned_clean(0).clean_scans;
        let group = "me/a|PyPI|Ranged_One".to_string();
        let mut issue = left_over(1, "x", "open", crate::identity::BOT_LOGIN);
        issue["body"] = json!(format!("{}\n<sub>{FOOTER}</sub>", marker(&group)));
        let cache = HashMap::from([("me/a".to_string(), HashMap::from([(group, vec![issue])]))]);
        let (gh, finish) = mock(vec![]);
        let mut stats = TicketStats::default();
        close_gone(&gh, &state, &["me/a".to_string()].into(), cache, &owners_cfg(), &mut stats).await;
        assert_eq!((stats.closed, finish().len()), (0, 0));
    }

    #[tokio::test]
    async fn only_what_the_state_does_not_follow_is_closed_from_the_listing() {
        use crate::github::tests::{json_response, mock};
        let mut state = scanned_clean(0);
        let finding = |package: &str, status| {
            let mut t = t("GHSA-1", "HIGH", Some("6.0.0"), status);
            t.finding.package = package.into();
            t
        };
        let mut followed = finding("followed", Status::Resolved);
        followed.issue =
            Some(serde_json::from_value(json!({"repo": "me/a", "number": 2, "url": "", "body_hash": 0, "open": true})).unwrap());
        state.findings.insert("open".into(), finding("open", Status::Open));
        state.findings.insert("followed".into(), followed);
        state.findings.insert("resolved".into(), finding("resolved", Status::Resolved));
        let listed = [(4, "open"), (6, "followed"), (8, "resolved")]
            .map(|(number, p)| (format!("me/a|npm|{p}"), vec![left_over(number, p, "open", crate::identity::BOT_LOGIN)]));
        let cache = HashMap::from([("me/a".to_string(), HashMap::from(listed))]);
        let (gh, finish) = mock(vec![json_response("[]", ""), json_response("{}", ""), json_response("{}", "")]);
        let mut stats = TicketStats::default();
        close_gone(&gh, &state, &["me/a".to_string()].into(), cache.clone(), &owners_cfg(), &mut stats).await;
        let requests = finish();
        assert!(stats.closed == 1 && requests.len() == 3, "{requests:?}");
        assert!(requests[2].starts_with("PATCH /repos/me/a/issues/8 "), "{requests:?}");

        let (gh, finish) = mock(vec![]);
        let dry = TicketCfg { dry_run: true, ..owners_cfg() };
        close_gone(&gh, &state, &["me/a".to_string()].into(), cache, &dry, &mut stats).await;
        assert!(finish().is_empty(), "a dry run writes nothing");
    }

    #[tokio::test]
    async fn the_tracker_counts_one_advisory_on_two_versions_once() {
        use crate::github::tests::{json_response, mock};
        let mut state = State::default();
        for (key, version) in [("a", "5.22.1"), ("b", "5.23.0")] {
            let mut item = t("GHSA-1", "HIGH", Some("6.0.0"), Status::Open);
            item.finding.version = version.into();
            state.findings.insert(key.into(), item);
        }
        let (gh, finish) = mock(vec![json_response("[]", ""), json_response("{}", ""), json_response(r#"{"number":1}"#, "")]);
        let cfg = TicketCfg {
            dry_run: false,
            max_new: 5,
            tracker_repo: Some("o/ops".into()),
            tracker_branch: "main".into(),
            report_dir: "r".into(),
            authors: vec![],
        };
        sync_tracker(&gh, &mut state, &cfg).await.unwrap();
        let requests = finish();
        assert!(requests[2].contains("(1 vulns, HIGH)"), "{}", requests[2]);
    }

    #[tokio::test]
    async fn a_failed_issue_lookup_creates_nothing() {
        use crate::github::tests::mock;
        let forbidden = "HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string();
        let mut state = State::default();
        state.findings.insert("k".into(), t("GHSA-1", "HIGH", Some("2.0.0"), Status::Open));
        let (gh, finish) = mock(vec![forbidden]);
        let cfg = TicketCfg {
            dry_run: false,
            max_new: 5,
            tracker_repo: None,
            tracker_branch: "main".into(),
            report_dir: "r".into(),
            authors: vec![],
        };
        let stats = sync(&gh, &mut state, &["me/a".to_string()].into(), &cfg).await.unwrap();
        assert_eq!((stats.created, stats.deferred), (0, 1));
        assert_eq!(finish().len(), 1);
    }

    #[tokio::test]
    async fn a_failed_close_is_tried_again_and_not_archived() {
        let mut gone = t("a", "HIGH", Some("1.0.1"), Status::Resolved);
        gone.issue = Some(IssueRef {
            repo: "me/a".into(),
            number: 7,
            url: String::new(),
            body_hash: 0,
            open: true,
            comment_due: false,
            unclosable: false,
            closes: 0,
        });
        gone.day = "2026-10-01".into();
        let repo = gone.finding.repo.clone();
        let mut state = State::default();
        state.findings.insert(gone.finding.key(), gone);
        state.days.entry("2026-10-01".into()).or_default().repos_scanned = 1;
        let cfg = TicketCfg {
            dry_run: false,
            max_new: 5,
            tracker_repo: None,
            tracker_branch: "main".into(),
            report_dir: "reports".into(),
            authors: vec![],
        };
        use crate::github::tests::{json_response, mock};
        let refused = "HTTP/1.1 422 Unprocessable Entity\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string();
        let (gh, finish) = mock(vec![refused, json_response("{}", ""), json_response("[]", ""), json_response("{}", "")]);
        let repos = HashSet::from([repo]);
        assert_eq!(sync(&gh, &mut state, &repos, &cfg).await.unwrap().closed, 0);
        assert!(crate::archive::archivable(&state).is_empty(), "the issue is still open");
        assert_eq!(sync(&gh, &mut state, &repos, &cfg).await.unwrap().closed, 1);
        assert_eq!(crate::archive::archivable(&state), ["2026-10-01"]);
        assert_eq!(finish().iter().filter(|r| r.starts_with("PATCH ")).count(), 2);
    }

    const GONE: &str = "HTTP/1.1 410 Gone\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";

    fn finished(day: &str) -> State {
        let mut done = t("a", "HIGH", Some("1.0.1"), Status::Resolved);
        done.issue = Some(IssueRef {
            repo: "me/a".into(),
            number: 7,
            url: String::new(),
            body_hash: 0,
            open: true,
            comment_due: false,
            unclosable: false,
            closes: 0,
        });
        done.day = day.into();
        let mut state = State::default();
        state.findings.insert(done.finding.key(), done);
        state.days.entry(day.into()).or_default().repos_scanned = 1;
        state
    }

    fn plain_cfg(tracker: Option<&str>) -> TicketCfg {
        TicketCfg {
            dry_run: false,
            max_new: 5,
            tracker_repo: tracker.map(Into::into),
            tracker_branch: "main".into(),
            report_dir: "reports".into(),
            authors: vec![],
        }
    }

    #[tokio::test]
    async fn a_failed_closing_comment_is_posted_later() {
        use crate::github::tests::{json_response, mock};
        let refused = "HTTP/1.1 422 Unprocessable Entity\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string();
        let mut state = finished("2026-10-01");
        let repos = HashSet::from(["me/a".to_string()]);
        let none = || json_response("[]", "");
        let (gh, finish) = mock(vec![json_response("{}", ""), none(), refused, none(), json_response("{}", "")]);
        sync(&gh, &mut state, &repos, &plain_cfg(None)).await.unwrap();
        assert!(crate::archive::archivable(&state).is_empty(), "the comment is still due");
        sync(&gh, &mut state, &repos, &plain_cfg(None)).await.unwrap();
        assert_eq!(crate::archive::archivable(&state), ["2026-10-01"]);
        let requests = finish();
        assert_eq!(requests.iter().filter(|r| r.starts_with("POST /repos/me/a/issues/7/comments ")).count(), 2);
    }

    #[tokio::test]
    async fn an_issue_that_cannot_be_closed_does_not_hold_its_day() {
        use crate::github::tests::{json_response, mock};
        // Deleted.
        let mut state = finished("2026-10-01");
        let (gh, finish) = mock(vec![GONE.to_string()]);
        sync(&gh, &mut state, &HashSet::from(["me/a".to_string()]), &plain_cfg(None)).await.unwrap();
        assert_eq!(crate::archive::archivable(&state), ["2026-10-01"]);
        finish();
        // Left out of this run: wait. Archived or without issues: give up.
        for (repo, days) in [(r#"{"archived":false,"has_issues":true}"#, 0), (r#"{"archived":true}"#, 1), (r#"{"has_issues":false}"#, 1)] {
            let mut state = finished("2026-10-01");
            let (gh, finish) = mock(vec![json_response(repo, "")]);
            sync(&gh, &mut state, &HashSet::new(), &plain_cfg(None)).await.unwrap();
            assert_eq!(crate::archive::archivable(&state).len(), days, "{repo}");
            finish();
        }
    }

    #[tokio::test]
    async fn a_deleted_tracker_issue_is_replaced_and_stops_nothing() {
        use crate::github::tests::{json_response, mock};
        let mut state = State::default();
        state.findings.insert("k".into(), t("GHSA-1", "HIGH", Some("2.0.0"), Status::Open));
        (state.tracker_issue, state.tracker_hash) = (Some(7), 1);
        let cfg = plain_cfg(Some("me/ops"));
        let created = json_response(r#"{"number":8}"#, "");
        let replies = vec![GONE.to_string(), GONE.to_string(), json_response("[]", ""), json_response("{}", ""), created];
        let (gh, finish) = mock(replies);
        // The privacy check reads the old tracker before every command.
        assert!(crate::privacy::tracker_names(&gh, &state, "me/ops").await.unwrap().is_empty());
        sync_tracker(&gh, &mut state, &cfg).await.unwrap();
        sync_tracker(&gh, &mut state, &cfg).await.unwrap();
        assert_eq!(state.tracker_issue, Some(8));
        finish();
    }

    #[tokio::test]
    async fn an_issue_closed_by_hand_is_opened_again() {
        use crate::github::tests::{json_response, mock};
        let mut state = State::default();
        let open = t("a", "HIGH", Some("1.0.1"), Status::Open);
        let (repo, group) = (open.finding.repo.clone(), open.group());
        state.findings.insert("k".into(), open);
        let listed = |state: &str| json_response(&json!([{"number": 7, "state": state, "body": marker(&group)}]).to_string(), "");
        let repos = HashSet::from([repo]);
        // First run records the issue and writes its text once.
        let (gh, finish) = mock(vec![listed("open"), json_response("{}", "")]);
        sync(&gh, &mut state, &repos, &plain_cfg(None)).await.unwrap();
        finish();
        let (gh, finish) = mock(vec![listed("closed"), json_response("{}", "")]);
        assert_eq!(sync(&gh, &mut state, &repos, &plain_cfg(None)).await.unwrap().reopened, 1);
        let requests = finish();
        assert!(requests[1].starts_with("PATCH ") && requests[1].contains(r#""state":"open""#), "{requests:?}");
    }

    /// Issue 7 as it was written for `items`, and closed with `reason`.
    fn closed_issue(items: &[&Tracked], reason: &str) -> Value {
        let body = issue_body(&items[0].group(), items, &plain_cfg(None));
        json!({"number": 7, "state": "closed", "state_reason": reason, "body": body})
    }

    /// A finding recorded on issue 7, which the state still believes open.
    fn on_issue_7(vuln: &str) -> Tracked {
        let mut item = t(vuln, "HIGH", Some("6.0.0"), Status::Open);
        item.issue = Some(IssueRef {
            repo: "me/a".into(),
            number: 7,
            url: "u7".into(),
            body_hash: 0,
            open: true,
            comment_due: false,
            unclosable: false,
            closes: 0,
        });
        item
    }

    fn state_of(items: &[&Tracked]) -> State {
        let mut state = State::default();
        for item in items {
            state.findings.insert(item.finding.vuln_id.clone(), (*item).clone());
        }
        state
    }

    #[tokio::test]
    async fn an_issue_closed_as_not_planned_stays_closed() {
        use crate::github::tests::{json_response, mock};
        let item = on_issue_7("GHSA-1");
        let listing = || json_response(&json!([closed_issue(&[&item], "not_planned")]).to_string(), "");
        let repos = HashSet::from(["me/a".to_string()]);
        // Also with a state that has lost the issue, as after a rebuild.
        let mut lost = item.clone();
        lost.issue = None;
        for start in [&item, &lost] {
            let mut state = state_of(&[start]);
            let (gh, finish) = mock(vec![listing(), listing()]);
            for _ in 0..2 {
                let stats = sync(&gh, &mut state, &repos, &plain_cfg(None)).await.unwrap();
                assert_eq!((stats.created, stats.reopened, stats.updated, stats.closed), (0, 0, 0, 0));
            }
            let requests = finish();
            assert!(requests.len() == 2 && requests.iter().all(|r| r.starts_with("GET ")), "{requests:?}");
            let kept = &state.findings["GHSA-1"];
            assert!(kept.accepted && kept.status == Status::Open && !kept.issue.as_ref().is_some_and(|i| i.open), "{kept:?}");
        }
    }

    #[tokio::test]
    async fn an_issue_closed_as_completed_is_still_reopened() {
        use crate::github::tests::{json_response, mock};
        let item = on_issue_7("GHSA-1");
        let mut state = state_of(&[&item]);
        let (gh, finish) =
            mock(vec![json_response(&json!([closed_issue(&[&item], "completed")]).to_string(), ""), json_response("{}", "")]);
        let stats = sync(&gh, &mut state, &["me/a".to_string()].into(), &plain_cfg(None)).await.unwrap();
        assert_eq!(stats.reopened, 1);
        assert!(finish()[1].contains(r#""state":"open""#));
        assert!(!state.findings["GHSA-1"].accepted);
    }

    #[tokio::test]
    async fn a_later_advisory_for_an_accepted_package_is_a_new_finding() {
        use crate::github::tests::{json_response, mock};
        let old = on_issue_7("GHSA-1");
        let new = t("GHSA-2", "HIGH", Some("6.0.0"), Status::Open);
        // The state may already have put the new one on the old issue.
        let mut moved = new.clone();
        moved.issue = old.issue.clone();
        for new in [&new, &moved] {
            let mut state = state_of(&[&old, new]);
            let (gh, finish) = mock(vec![
                json_response(&json!([closed_issue(&[&old], "not_planned")]).to_string(), ""),
                json_response("{}", ""),
                json_response(r#"{"number":8,"html_url":"u8"}"#, ""),
            ]);
            let stats = sync(&gh, &mut state, &["me/a".to_string()].into(), &plain_cfg(None)).await.unwrap();
            assert_eq!((stats.created, stats.reopened), (1, 0));
            let requests = finish();
            assert!(requests.iter().all(|r| !r.contains("/issues/7")), "{requests:?}");
            assert!(requests[2].contains("GHSA-2") && !requests[2].contains("GHSA-1"), "{}", requests[2]);
            assert!(state.findings["GHSA-1"].accepted && !state.findings["GHSA-2"].accepted);
            assert_eq!(state.findings["GHSA-1"].issue.as_ref().unwrap().number, 7);
            assert_eq!(state.findings["GHSA-2"].issue.as_ref().unwrap().number, 8);
        }
    }

    #[tokio::test]
    async fn the_new_issue_stays_the_groups_issue_until_it_is_closed() {
        use crate::github::tests::{json_response, mock};
        let old = on_issue_7("GHSA-1");
        let seven = closed_issue(&[&old], "not_planned");
        let listing = |eight: &[&Tracked]| {
            let mut all = vec![seven.clone()];
            if !eight.is_empty() {
                let body = issue_body(&eight[0].group(), eight, &plain_cfg(None));
                all.push(json!({"number": 8, "state": "open", "body": body}));
            }
            json_response(&json!(all).to_string(), "")
        };
        let repos = HashSet::from(["me/a".to_string()]);
        // Resolved alone, or together with the accepted one. A finding fixed
        // before issue 7 was closed still points at it.
        for all_gone in [false, true] {
            let new = t("GHSA-2", "HIGH", Some("6.0.0"), Status::Open);
            let mut earlier = on_issue_7("GHSA-0");
            earlier.status = Status::Resolved;
            let mut state = state_of(&[&old, &earlier, &new]);
            let created = json_response(r#"{"number":8,"html_url":"u8"}"#, "");
            let (gh, finish) = mock(vec![listing(&[]), json_response("{}", ""), created]);
            sync(&gh, &mut state, &repos, &plain_cfg(None)).await.unwrap();
            finish();

            let (gh, finish) = mock(vec![listing(&[&new])]);
            let stats = sync(&gh, &mut state, &repos, &plain_cfg(None)).await.unwrap();
            assert_eq!((stats.created, stats.reopened, stats.closed), (0, 0, 0));
            let requests = finish();
            assert!(requests.len() == 1 && requests[0].starts_with("GET "), "{requests:?}");

            for (id, item) in state.findings.iter_mut() {
                if id == "GHSA-2" || all_gone {
                    item.status = Status::Resolved;
                }
            }
            let replies = vec![listing(&[&new]), json_response("{}", ""), json_response("{}", "")];
            let (gh, finish) = mock(replies);
            assert_eq!(sync(&gh, &mut state, &repos, &plain_cfg(None)).await.unwrap().closed, 1);
            let requests = finish();
            assert!(requests.iter().all(|r| !r.contains("/issues/7")), "{requests:?}");
            assert!(
                requests.iter().any(|r| r.starts_with("PATCH /repos/me/a/issues/8 ") && r.contains(r#""state":"closed""#)),
                "{requests:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_comment_github_took_without_confirming_it_is_not_posted_twice() {
        use crate::github::tests::{json_response, mock};
        let unreadable = "HTTP/1.1 201 Created\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx".to_string();
        let mut state = finished("2026-10-01");
        let repos = HashSet::from(["me/a".to_string()]);
        let said = "✅ No longer detected on the default branch — closing. (vuln-sentinel)\n<!-- vuln-sentinel-closed:1 -->";
        let there = json_response(&json!([{ "body": said }]).to_string(), "");
        let (gh, finish) = mock(vec![json_response("{}", ""), json_response("[]", ""), unreadable, there]);
        sync(&gh, &mut state, &repos, &plain_cfg(None)).await.unwrap();
        assert!(crate::archive::archivable(&state).is_empty(), "not confirmed yet");
        sync(&gh, &mut state, &repos, &plain_cfg(None)).await.unwrap();
        assert_eq!(crate::archive::archivable(&state), ["2026-10-01"]);
        assert_eq!(finish().iter().filter(|r| r.starts_with("POST ")).count(), 1);
    }

    #[tokio::test]
    async fn an_issue_that_cannot_be_closed_is_kept_as_such_and_reported() {
        use crate::github::tests::{json_response, mock};
        let mut state = finished("2026-10-01");
        state.findings.values_mut().for_each(|t| t.issue.as_mut().unwrap().url = "https://example.org/7".into());
        let (gh, finish) = mock(vec![json_response(r#"{"archived":true}"#, ""), json_response("{}", "")]);
        let cfg = plain_cfg(Some("me/ops"));
        sync(&gh, &mut state, &HashSet::new(), &cfg).await.unwrap();
        let issue = |s: &State| s.findings.values().next().unwrap().issue.clone().unwrap();
        assert!(issue(&state).open && issue(&state).unclosable, "{:?}", issue(&state));
        // Archiving the day keeps the issue to close.
        crate::archive::archive_day(
            &mut state,
            "2026-10-01",
            tempfile::tempdir().unwrap().path(),
            tempfile::tempdir().unwrap().path(),
            Utc::now(),
        )
        .unwrap();
        state.tracker_issue = Some(1);
        sync_tracker(&gh, &mut state, &cfg).await.unwrap();
        let requests = finish();
        assert!(requests[1].contains("Could not be closed") && requests[1].contains("https://example.org/7"), "{requests:?}");

        let none = || json_response("[]", "");
        let (gh, finish) = mock(vec![none(), json_response("{}", ""), json_response(r#"{"number":2}"#, "")]);
        let mut fresh = state.clone();
        fresh.tracker_issue = None;
        sync_tracker(&gh, &mut fresh, &cfg).await.unwrap();
        assert_eq!(fresh.tracker_issue, Some(2));
        finish();

        // Unarchived: it is closed after all.
        let (gh, finish) = mock(vec![json_response("{}", ""), json_response("[]", ""), json_response("{}", "")]);
        let stats = sync(&gh, &mut state, &HashSet::from(["me/a".to_string()]), &cfg).await.unwrap();
        assert!(stats.closed == 1 && !issue(&state).open && !issue(&state).unclosable);
        finish();
    }

    /// GitHub says open, the state says closed: only closing it again will do.
    #[tokio::test]
    async fn a_finished_issue_that_was_opened_again_is_closed_again() {
        use crate::github::tests::{json_response, mock};
        let mut old = on_issue_7("GHSA-1");
        (old.status, old.accepted) = (Status::Resolved, true);
        old.issue.as_mut().unwrap().open = false;
        let mut listed = closed_issue(&[&old], "not_planned");
        (listed["state"], listed["state_reason"]) = (json!("open"), Value::Null);
        let mut state = state_of(&[&old]);
        let done = || json_response("{}", "");
        let (gh, finish) = mock(vec![json_response(&json!([listed]).to_string(), ""), done(), json_response("[]", ""), done()]);
        let stats = sync(&gh, &mut state, &["me/a".to_string()].into(), &plain_cfg(None)).await.unwrap();
        assert_eq!(stats.closed, 1);
        let requests = finish();
        assert!(requests[1].starts_with("PATCH /repos/me/a/issues/7 ") && requests[1].contains(r#""state":"closed""#), "{requests:?}");
    }

    #[tokio::test]
    async fn an_accepted_issue_opened_again_leaves_one_open_issue() {
        use crate::github::tests::{json_response, mock};
        let mut old = on_issue_7("GHSA-1");
        old.accepted = true;
        old.issue.as_mut().unwrap().open = false;
        let mut new = on_issue_7("GHSA-2");
        new.issue.as_mut().unwrap().number = 8;
        let repos = HashSet::from(["me/a".to_string()]);
        // While the findings are there, and after a scan no longer sees them.
        for gone in [false, true] {
            let (mut old, mut new) = (old.clone(), new.clone());
            if gone {
                (old.status, new.status) = (Status::Resolved, Status::Resolved);
            }
            let listing = |seven: &str| {
                let mut reopened = closed_issue(&[&old], "not_planned");
                (reopened["state"], reopened["state_reason"]) = (json!(seven), Value::Null);
                let eight = json!({"number": 8, "state": "open", "body": issue_body(&new.group(), &[&new], &plain_cfg(None))});
                json_response(&json!([reopened, eight]).to_string(), "")
            };
            let mut state = state_of(&[&old, &new]);
            // Update or close 8, then point at it from 7 and close 7.
            let (done, none) = (|| json_response("{}", ""), || json_response("[]", ""));
            let mut replies = vec![listing("open"), done(), none(), done(), done()];
            if gone {
                replies.splice(3..3, [done(), none()]);
            }
            let (gh, finish) = mock(replies);
            let stats = sync(&gh, &mut state, &repos, &plain_cfg(None)).await.unwrap();
            assert_eq!(stats.closed, if gone { 2 } else { 1 });
            let requests = finish();
            let [.., comment, close] = requests.as_slice() else { panic!("{requests:?}") };
            assert!(comment.starts_with("POST /repos/me/a/issues/7/comments ") && comment.contains("Tracked in #8"), "{comment}");
            assert!(close.starts_with("PATCH /repos/me/a/issues/7 ") && close.contains(r#""state_reason":"completed""#), "{close}");
            assert!(state.findings.values().all(|t| !t.accepted && t.issue.as_ref().is_some_and(|i| i.number == 8)), "{state:?}");
        }
    }

    #[tokio::test]
    async fn an_accepted_issue_is_left_alone_when_the_issues_cannot_be_listed() {
        use crate::github::tests::mock;
        let forbidden = || "HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string();
        let mut old = on_issue_7("GHSA-1");
        old.accepted = true;
        let mut earlier = on_issue_7("GHSA-0");
        earlier.status = Status::Resolved;
        let mut state = state_of(&[&old, &earlier, &t("GHSA-2", "HIGH", Some("6.0.0"), Status::Open)]);
        let (gh, finish) = mock(vec![forbidden()]);
        let stats = sync(&gh, &mut state, &["me/a".to_string()].into(), &plain_cfg(None)).await.unwrap();
        assert_eq!((stats.created, stats.deferred), (0, 1));
        assert_eq!(finish().len(), 1);
    }

    #[tokio::test]
    async fn the_tracker_lists_an_accepted_finding_as_accepted() {
        use crate::github::tests::{json_response, mock};
        let mut item = on_issue_7("GHSA-1");
        item.accepted = true;
        let mut state = state_of(&[&item]);
        let (gh, finish) = mock(vec![json_response("[]", ""), json_response("{}", ""), json_response(r#"{"number":1}"#, "")]);
        sync_tracker(&gh, &mut state, &plain_cfg(Some("o/ops"))).await.unwrap();
        let body = finish().remove(2);
        assert!(body.contains("**0** unresolved findings") && body.contains("Accepted, not fixed"), "{body}");
        assert!(body.contains("`undici`: `GHSA-1`"), "{body}");
    }

    #[test]
    fn one_advisory_on_two_versions_counts_once() {
        let one = t("GHSA-1", "HIGH", Some("2.0.0"), Status::Open);
        let mut two = one.clone();
        two.finding.version = "1.5.0".into();
        assert!(issue_title(&[&one, &two]).ends_with("1 known vulnerability"), "{}", issue_title(&[&one, &two]));
    }

    #[tokio::test]
    async fn one_tracker_issue_and_only_on_change() {
        use crate::github::tests::{json_response, mock};
        let mut state = State::default();
        state.findings.insert("k".into(), t("GHSA-1", "HIGH", Some("2.0.0"), Status::Open));
        let mut other = t("GHSA-2", "LOW", None, Status::Open);
        other.day = "2026-10-29".into();
        state.findings.insert("l".into(), other);
        let cfg = TicketCfg {
            dry_run: false,
            max_new: 1,
            tracker_repo: Some("me/ops".into()),
            tracker_branch: "main".into(),
            report_dir: "reports".into(),
            authors: vec![],
        };
        let (gh, finish) = mock(vec![json_response("[]", ""), json_response("{}", ""), json_response(r#"{"number":7}"#, "")]);
        sync_tracker(&gh, &mut state, &cfg).await.unwrap();
        sync_tracker(&gh, &mut state, &cfg).await.unwrap();
        assert_eq!(state.tracker_issue, Some(7));
        assert_eq!(finish().len(), 3);

        // Day order in an issue body is fixed, so an unchanged issue is not rewritten.
        let items: Vec<&Tracked> = state.findings.values().collect();
        let body = issue_body("g", &items, &cfg);
        assert!(body.find("2026-10-28.md").unwrap() < body.find("2026-10-29.md").unwrap());
    }

    #[test]
    fn grouping_helpers() {
        let a = t("GHSA-1", "MEDIUM", Some("5.28.5"), Status::Open);
        let b = t("GHSA-2", "HIGH", Some("6.29.1"), Status::Open);
        let c = t("GHSA-3", "CRITICAL", Some("7.0.0"), Status::Resolved);
        let items = vec![&a, &b, &c];
        assert_eq!(target_version(&items).as_deref(), Some("6.29.1"));
        assert_eq!(top_severity(&items), "CRITICAL");
        assert!(issue_title(&items).contains("2 known vulnerabilities"));
        let cfg = TicketCfg {
            dry_run: true,
            max_new: 1,
            tracker_repo: Some("me/ops".into()),
            tracker_branch: "main".into(),
            report_dir: "reports".into(),
            authors: vec![],
        };
        let body = issue_body("me/a|npm|undici", &items, &cfg);
        assert!(body.starts_with("<!-- vuln-sentinel:me/a|npm|undici -->"));
        assert!(body.contains("| `x   y` |") && body.contains("me/ops/blob/main/reports/2026-10-28.md"));
    }

    #[tokio::test]
    async fn an_adopted_issue_gets_its_closing_comment_again() {
        use crate::github::tests::{json_response, mock_with};
        let mut state = State::default();
        let open = t("a", "HIGH", Some("1.0.1"), Status::Open);
        let group = open.group();
        state.findings.insert("k".into(), open);
        // Closed and commented on in an earlier life of the package.
        let old = "✅ No longer detected on the default branch — closing. (vuln-sentinel)\n<!-- vuln-sentinel-closed:1 -->";
        let listed = json!([{"number": 4, "state": "closed", "state_reason": "completed", "body": marker(&group)}]).to_string();
        let (gh, finish) = mock_with(move |request| {
            if request.starts_with("GET /repos/me/a/issues?") {
                json_response(&listed, "")
            } else if request.starts_with("GET /repos/me/a/issues/4/comments?") {
                json_response(&json!([{"body": old}]).to_string(), "")
            } else {
                json_response("{}", "")
            }
        });
        let repos = HashSet::from(["me/a".to_string()]);
        sync(&gh, &mut state, &repos, &plain_cfg(None)).await.unwrap();
        state.findings.get_mut("k").unwrap().status = Status::Resolved;
        sync(&gh, &mut state, &repos, &plain_cfg(None)).await.unwrap();
        let requests = finish();
        assert_eq!(requests.iter().filter(|r| r.starts_with("POST /repos/me/a/issues/4/comments ")).count(), 1, "{requests:?}");
    }
}
