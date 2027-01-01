//! Issue management: one issue per (repo, ecosystem, package) in the affected
//! repository, plus one rolling tracker issue in the ops repository.
use crate::github::GitHub;
use crate::model::cmp_versions;
use crate::state::{distinct_vulns, IssueRef, State, Status, Tracked};
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeSet, HashMap, HashSet};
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
}

#[derive(Debug, Default)]
pub struct TicketStats {
    pub created: usize,
    pub updated: usize,
    pub closed: usize,
    pub reopened: usize,
    pub deferred: usize,
}

fn marker(group: &str) -> String {
    format!("<!-- vuln-sentinel:{group} -->")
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
        "[vuln-sentinel] {} {} `{}`: {open} known vulnerabilit{}",
        top_severity(items),
        f.ecosystem,
        f.package,
        if open == 1 { "y" } else { "ies" }
    )
}

fn issue_body(group: &str, items: &[&Tracked], cfg: &TicketCfg) -> String {
    let f = &items[0].finding;
    let mut b = String::new();
    let _ = writeln!(b, "{}\n", marker(group));
    let _ = writeln!(b, "**Package:** `{}` ({})  ", f.package, f.ecosystem);
    match target_version(items) {
        Some(v) => {
            let _ = writeln!(b, "**Upgrade to:** `{v}` or later  ");
        }
        None => {
            let _ = writeln!(b, "**Upgrade to:** no fixed release published yet — consider replacing or mitigating  ");
        }
    }
    let mut files: Vec<&str> = items.iter().map(|t| t.finding.file.as_str()).collect();
    files.sort();
    files.dedup();
    let _ = writeln!(b, "**Found in:** {}\n", files.iter().map(|f| format!("`{f}`")).collect::<Vec<_>>().join(", "));
    let _ = writeln!(b, "| | Vulnerability | Severity | Installed | Fixed in | Summary |\n|---|---|---|---|---|---|");
    let mut rows: Vec<&&Tracked> = items.iter().collect();
    rows.sort_by_key(|t| (t.status == Status::Resolved, std::cmp::Reverse(severity_rank(t.finding.severity.as_deref()))));
    for t in rows {
        let x = &t.finding;
        let _ = writeln!(
            b,
            "| {} | [{}](https://osv.dev/vulnerability/{}){} | {} | {} | {} | {} |",
            if t.status == Status::Resolved { "✅" } else { "⚠️" },
            x.vuln_id,
            x.vuln_id,
            if x.new_today { " ⭐ new" } else { "" },
            x.severity.as_deref().unwrap_or("?"),
            x.version,
            x.fixed.as_deref().unwrap_or("—"),
            x.summary.replace('|', "\\|").chars().take(120).collect::<String>()
        );
    }
    if let Some(pr) = items.iter().find_map(|t| t.pr.as_ref()) {
        let _ = writeln!(b, "\nFix PR: {}{}", pr.url, if pr.auto_merge { " (auto-merge enabled)" } else { "" });
    }
    if let Some(n) = items.iter().find_map(|t| t.note.as_ref()) {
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
    let pending = |t: &Tracked| t.issue.as_ref().is_some_and(|i| i.open || i.comment_due) && !unresolved.contains(&t.group());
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
                (i.open, i.comment_due) = (false, false);
            }
        }
    }
}

async fn existing_issues(gh: &GitHub, repo: &str) -> Result<HashMap<String, Value>> {
    let items = gh.paginate_all(&format!("/repos/{repo}/issues?labels={LABEL}&state=all&per_page=100"), None, 20).await?;
    let mut m = HashMap::new();
    for i in items {
        if i.get("pull_request").is_some() {
            continue;
        }
        let body = i["body"].as_str().unwrap_or_default();
        if let Some(rest) = body.split("<!-- vuln-sentinel:").nth(1) {
            if let Some(g) = rest.split(" -->").next() {
                m.insert(g.to_string(), i.clone());
            }
        }
    }
    Ok(m)
}

/// Create/update/close per-package issues so they mirror state.
pub async fn sync(gh: &GitHub, state: &mut State, repos_with_issues: &HashSet<String>, cfg: &TicketCfg) -> Result<TicketStats> {
    let mut stats = TicketStats::default();
    if !cfg.dry_run {
        give_up_on_unclosable(gh, state, repos_with_issues).await;
    }
    let groups: Vec<(String, Vec<Tracked>)> = state.groups().into_iter().map(|(g, v)| (g, v.into_iter().cloned().collect())).collect();
    let mut cache: HashMap<String, HashMap<String, Value>> = HashMap::new();
    let mut labelled: HashSet<String> = HashSet::new();

    for (group, items) in groups {
        let refs: Vec<&Tracked> = items.iter().collect();
        let repo = items[0].finding.repo.clone();
        let open = items.iter().any(|t| t.status != Status::Resolved);
        let existing = items.iter().find_map(|t| t.issue.clone());
        if !repos_with_issues.contains(&repo) {
            continue; // issues disabled or repo out of scope; tracked in the daily tracker only
        }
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
                if !cache.contains_key(&repo) {
                    match existing_issues(gh, &repo).await {
                        Ok(found) => {
                            cache.insert(repo.clone(), found);
                        }
                        // Unknown is not "none": creating now could duplicate.
                        Err(e) => {
                            tracing::warn!("cannot list issues; not creating any for this group: {e:#}");
                            stats.deferred += 1;
                            continue;
                        }
                    }
                }
                if let Some(i) = cache[&repo].get(&group) {
                    Some(IssueRef {
                        repo: repo.clone(),
                        number: i["number"].as_u64().unwrap_or(0),
                        url: i["html_url"].as_str().unwrap_or_default().to_string(),
                        body_hash: 0,
                        open: i["state"] == "open",
                        comment_due: false,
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
                            };
                            for t in state.group_mut(&group) {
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
        // A person may have closed it. Only a scan that no longer finds the flaw
        // closes an issue, so one closed by hand is opened again.
        if open && issue.open {
            if !cache.contains_key(&repo) {
                match existing_issues(gh, &repo).await {
                    Ok(found) => {
                        cache.insert(repo.clone(), found);
                    }
                    Err(e) => tracing::warn!("cannot list issues, so not checking for closed ones: {e:#}"),
                }
            }
            let found = cache.get(&repo).and_then(|issues| issues.get(&group));
            if found.is_some_and(|i| i["number"] == issue.number && i["state"] == "closed") {
                issue.open = false;
            }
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
            let comment = json!({"body": "✅ No longer detected on the default branch — closing. (vuln-sentinel)"});
            match gh.post(&format!("{path}/comments"), &comment).await {
                Ok(_) => issue.comment_due = false,
                Err(e) if gone(&e) => issue.comment_due = false,
                Err(e) => tracing::warn!("cannot comment on {path}: {e:#}"),
            }
        }
        for t in state.group_mut(&group) {
            t.issue = (!deleted).then(|| issue.clone());
        }
    }
    Ok(stats)
}

/// Create or refresh the one tracker issue in the ops repository. It lists what
/// is unresolved, changes only when that does, and is never closed here.
pub async fn sync_tracker(gh: &GitHub, state: &mut State, cfg: &TicketCfg) -> Result<()> {
    let Some(repo) = &cfg.tracker_repo else { return Ok(()) };
    let mut groups: Vec<(String, Vec<&Tracked>)> = state
        .groups()
        .into_iter()
        .map(|(g, v)| (g, v.into_iter().filter(|t| t.status != Status::Resolved).collect::<Vec<_>>()))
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
            "- `{}` {} `{}` ({} vulns, {}){link}{pr}\n",
            f.repo,
            f.ecosystem,
            f.package,
            distinct_vulns(v.iter().copied()),
            top_severity(v)
        );
        if body.len() + line.len() > 60_000 {
            body.push_str("- … (truncated; see the daily report)\n");
            break;
        }
        body.push_str(&line);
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
        number = existing_issues(gh, repo).await?.get(TRACKER).and_then(|i| i["number"].as_u64());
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
        None if open == 0 => return Ok(()),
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
        }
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
        let cfg = TicketCfg { dry_run: false, max_new: 5, tracker_repo: None, tracker_branch: "main".into(), report_dir: "r".into() };
        let stats = sync(&gh, &mut state, &["me/a".to_string()].into(), &cfg).await.unwrap();
        assert_eq!((stats.created, stats.deferred), (0, 1));
        assert_eq!(finish().len(), 1);
    }

    #[tokio::test]
    async fn a_failed_close_is_tried_again_and_not_archived() {
        let mut gone = t("a", "HIGH", Some("1.0.1"), Status::Resolved);
        gone.issue = Some(IssueRef { repo: "me/a".into(), number: 7, url: String::new(), body_hash: 0, open: true, comment_due: false });
        gone.day = "2026-10-01".into();
        let repo = gone.finding.repo.clone();
        let mut state = State::default();
        state.findings.insert(gone.finding.key(), gone);
        state.days.entry("2026-10-01".into()).or_default().repos_scanned = 1;
        let cfg = TicketCfg { dry_run: false, max_new: 5, tracker_repo: None, tracker_branch: "main".into(), report_dir: "reports".into() };
        use crate::github::tests::{json_response, mock};
        let refused = "HTTP/1.1 422 Unprocessable Entity\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string();
        let (gh, finish) = mock(vec![refused, json_response("{}", ""), json_response("{}", "")]);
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
        done.issue = Some(IssueRef { repo: "me/a".into(), number: 7, url: String::new(), body_hash: 0, open: true, comment_due: false });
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
        }
    }

    #[tokio::test]
    async fn a_failed_closing_comment_is_posted_later() {
        use crate::github::tests::{json_response, mock};
        let refused = "HTTP/1.1 422 Unprocessable Entity\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string();
        let mut state = finished("2026-10-01");
        let repos = HashSet::from(["me/a".to_string()]);
        let (gh, finish) = mock(vec![json_response("{}", ""), refused, json_response("{}", "")]);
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
        };
        let body = issue_body("me/a|npm|undici", &items, &cfg);
        assert!(body.starts_with("<!-- vuln-sentinel:me/a|npm|undici -->"));
        assert!(body.contains("x \\| y") && body.contains("me/ops/blob/main/reports/2026-10-28.md"));
    }
}
