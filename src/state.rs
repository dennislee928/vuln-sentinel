//! Durable tracking of findings across days, stored as JSON in the ops repo.
use crate::feeds::FeedResult;
use crate::model::{compat_line, Finding};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Open,
    FixProposed,
    Resolved,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueRef {
    pub repo: String,
    pub number: u64,
    pub url: String,
    /// Hash of the last body written, to skip no-op updates.
    #[serde(default)]
    pub body_hash: u64,
    #[serde(default = "yes")]
    pub open: bool,
    /// The closing comment has not been posted yet.
    #[serde(default)]
    pub comment_due: bool,
    /// Still open on GitHub, but the repository no longer lets it be closed.
    #[serde(default)]
    pub unclosable: bool,
    /// How often it has been closed here; tells one closing comment from the next.
    #[serde(default)]
    pub closes: u32,
}

impl IssueRef {
    /// Whether something is still to be done with it on GitHub.
    pub fn awaited(&self) -> bool {
        (self.open && !self.unclosable) || self.comment_due
    }
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrRef {
    pub number: u64,
    pub url: String,
    pub auto_merge: bool,
    /// Head commit a review was last requested for. A request the owner
    /// removed is not repeated until the head changes.
    #[serde(default)]
    pub review_asked: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tracked {
    pub finding: Finding,
    /// Report date on which this finding was first discovered.
    pub day: String,
    pub status: Status,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub issue: Option<IssueRef>,
    pub pr: Option<PrRef>,
    pub fix_attempts: u32,
    pub note: Option<String>,
    /// The owner closed its issue as "not planned": it is left as it is, on
    /// purpose. Read from the issues on every ticket run, not decided here.
    #[serde(default)]
    pub accepted: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Day {
    pub advisories: usize,
    pub feeds: Vec<FeedResult>,
    pub repos_scanned: usize,
    pub dependencies: usize,
    pub scan_errors: usize,
    pub tracker_issue: Option<u64>,
    pub archived: bool,
    pub archived_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    pub findings: BTreeMap<String, Tracked>,
    pub days: BTreeMap<String, Day>,
    /// The one tracker issue in the ops repository.
    #[serde(default)]
    pub tracker_issue: Option<u64>,
    #[serde(default)]
    pub tracker_hash: u64,
    /// Repositories whose latest scan read every dependency file, and when.
    #[serde(default)]
    pub clean_scans: BTreeMap<String, DateTime<Utc>>,
    /// In those repositories, the Python packages named without an exact version.
    #[serde(default)]
    pub unpinned: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Debug, Default, PartialEq)]
pub struct Reconciled {
    pub new: usize,
    pub resolved: usize,
    pub reopened: usize,
}

/// Vulnerabilities among `items`: one advisory on two versions is one.
pub fn distinct_vulns<'a>(items: impl IntoIterator<Item = &'a Tracked>) -> usize {
    items.into_iter().map(|t| t.finding.vuln_id.as_str()).collect::<HashSet<_>>().len()
}

impl Tracked {
    /// Tickets and fixes are per (repo, ecosystem, package).
    pub fn group(&self) -> String {
        let f = &self.finding;
        format!("{}|{}|{}", f.repo, f.ecosystem, f.package)
    }
}

impl State {
    /// Unresolved and resolved findings grouped by [`Tracked::group`].
    pub fn groups(&self) -> BTreeMap<String, Vec<&Tracked>> {
        let mut m: BTreeMap<String, Vec<&Tracked>> = BTreeMap::new();
        for t in self.findings.values() {
            m.entry(t.group()).or_default().push(t);
        }
        m
    }

    pub fn group_mut(&mut self, group: &str) -> impl Iterator<Item = &mut Tracked> + '_ {
        let g = group.to_string();
        self.findings.values_mut().filter(move |t| t.group() == g)
    }

    pub fn load(path: &Path) -> Result<State> {
        if !path.exists() {
            return Ok(State::default());
        }
        let s = std::fs::read_to_string(path)?;
        let mut state: State = serde_json::from_str(&s).with_context(|| format!("parsing {}", path.display()))?;
        // Keys are rebuilt, which carries entries saved without a version over.
        state.findings = std::mem::take(&mut state.findings)
            .into_values()
            .map(|mut t| {
                // pnpm snapshot keys once leaked into versions: `1.0.0': {}`.
                if let Some((version, _)) = t.finding.version.split_once('\'') {
                    t.finding.version = version.to_string();
                }
                (t.finding.key(), t)
            })
            .collect();
        Ok(state)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(path, serde_json::to_string_pretty(self)? + "\n")?;
        Ok(())
    }

    pub fn for_day<'a>(&'a self, day: &'a str) -> impl Iterator<Item = &'a Tracked> + 'a {
        self.findings.values().filter(move |t| t.day == day)
    }

    pub fn unresolved(&self) -> impl Iterator<Item = &Tracked> {
        self.findings.values().filter(|t| t.status != Status::Resolved)
    }

    /// Merge a fresh scan. Only repos in `scanned` (scanned without error) can
    /// have findings marked resolved.
    pub fn reconcile(&mut self, findings: &[Finding], scanned: &HashSet<String>, today: &str, now: DateTime<Utc>) -> Reconciled {
        let mut r = Reconciled::default();
        let seen: HashSet<String> = findings.iter().map(Finding::key).collect();
        for f in findings {
            // A version that moved within its line is the same finding: keep
            // its dates, issue and PR under the new key. One that had been
            // resolved and returns this way is a regression.
            if !self.findings.contains_key(&f.key()) {
                let same = |t: &Tracked| {
                    let o = &t.finding;
                    (&o.repo, &o.file, &o.ecosystem, &o.package, &o.vuln_id) == (&f.repo, &f.file, &f.ecosystem, &f.package, &f.vuln_id)
                        && compat_line(&o.ecosystem, &o.version) == compat_line(&f.ecosystem, &f.version)
                };
                // An unresolved entry first, otherwise the one resolved last.
                let candidates = self.findings.iter().filter(|(k, t)| !seen.contains(*k) && same(t));
                let moved = candidates.max_by_key(|(_, t)| (t.status != Status::Resolved, t.resolved_at)).map(|(k, _)| k.clone());
                if let Some(t) = moved.and_then(|k| self.findings.remove(&k)) {
                    self.findings.insert(f.key(), t);
                }
            }
            match self.findings.get_mut(&f.key()) {
                Some(t) => {
                    if t.status == Status::Resolved {
                        t.status = Status::Open;
                        t.resolved_at = None;
                        // The earlier PR and attempts belong to the last occurrence.
                        t.pr = None;
                        t.fix_attempts = 0;
                        t.note = Some(format!("regressed on {today}"));
                        r.reopened += 1;
                    }
                    t.last_seen = now;
                    let new_today = t.finding.new_today;
                    t.finding = f.clone();
                    t.finding.new_today = new_today;
                }
                None => {
                    // A day with a new finding is open again, so it gets a report and is archived again.
                    if let Some(day) = self.days.get_mut(today) {
                        day.archived = false;
                    }
                    self.findings.insert(
                        f.key(),
                        Tracked {
                            finding: f.clone(),
                            day: today.to_string(),
                            status: Status::Open,
                            first_seen: now,
                            last_seen: now,
                            resolved_at: None,
                            issue: None,
                            pr: None,
                            fix_attempts: 0,
                            note: None,
                            accepted: false,
                        },
                    );
                    r.new += 1;
                }
            }
        }
        for (k, t) in self.findings.iter_mut() {
            if t.status != Status::Resolved && scanned.contains(&t.finding.repo) && !seen.contains(k) {
                t.status = Status::Resolved;
                t.resolved_at = Some(now);
                r.resolved += 1;
            }
        }
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(repo: &str, pkg: &str) -> Finding {
        Finding {
            repo: repo.into(),
            file: "Cargo.lock".into(),
            ecosystem: "crates.io".into(),
            package: pkg.into(),
            version: "1.0.0".into(),
            vuln_id: "RUSTSEC-1".into(),
            aliases: vec![],
            summary: String::new(),
            severity: None,
            fixed: Some("1.0.1".into()),
            new_today: false,
        }
    }

    #[test]
    fn a_returning_finding_starts_over_and_reopens_its_day() {
        let mut s = State::default();
        let now = Utc::now();
        let scanned: HashSet<String> = ["me/a".to_string()].into();
        s.reconcile(&[f("me/a", "x")], &scanned, "2026-10-28", now);
        let t = s.findings.values_mut().next().unwrap();
        (t.fix_attempts, t.pr) = (3, Some(PrRef { number: 1, url: String::new(), auto_merge: false, review_asked: None }));
        s.reconcile(&[], &scanned, "2026-10-28", now);
        s.reconcile(&[f("me/a", "x")], &scanned, "2026-10-29", now);
        let t = s.findings.values().next().unwrap();
        assert!(t.fix_attempts == 0 && t.pr.is_none());

        s.days.entry("2026-10-30".into()).or_default().archived = true;
        s.reconcile(&[f("me/a", "x"), f("me/a", "y")], &scanned, "2026-10-30", now);
        assert!(!s.days["2026-10-30"].archived);
    }

    #[test]
    fn one_advisory_on_two_versions_is_two_findings() {
        let mut s = State::default();
        let now = Utc::now();
        let scanned: HashSet<String> = ["me/a".to_string()].into();
        let at = |version: &str| Finding { version: version.into(), ..f("me/a", "x") };
        s.reconcile(&[at("1.0.0"), at("2.0.0")], &scanned, "2026-10-28", now);
        assert_eq!(s.findings.len(), 2);
    }

    #[test]
    fn saved_state_keeps_dates_and_issues() {
        let mut s = State::default();
        let first = Utc::now() - chrono::Duration::days(9);
        let scanned: HashSet<String> = ["me/a".to_string()].into();
        s.reconcile(&[f("me/a", "x")], &scanned, "2026-10-01", first);
        let mut t = s.findings.pop_first().unwrap().1;
        t.issue = Some(IssueRef {
            repo: "me/a".into(),
            number: 7,
            url: String::new(),
            body_hash: 0,
            open: true,
            comment_due: false,
            unclosable: false,
            closes: 0,
        });
        t.finding.version = "1.0.0': {}".into();
        // As saved before keys held a version.
        s.findings.insert("me/a:Cargo.lock:crates.io:x:RUSTSEC-1".into(), t);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.json");
        s.save(&path).unwrap();
        let mut s = State::load(&path).unwrap();
        let (key, t) = s.findings.first_key_value().unwrap();
        assert!(*key == t.finding.key() && t.finding.version == "1.0.0", "{key}");
        // The same finding, then a partial upgrade: one entry throughout.
        for version in ["1.0.0", "1.0.1"] {
            let r = s.reconcile(&[Finding { version: version.into(), ..f("me/a", "x") }], &scanned, "2026-10-28", Utc::now());
            assert_eq!(r, Reconciled::default(), "{version}");
            let t = s.findings.values().next().unwrap();
            assert_eq!((s.findings.len(), t.first_seen, t.issue.as_ref().map(|i| i.number)), (1, first, Some(7)));
        }
    }

    #[test]
    fn a_saved_pnpm_finding_with_braces_becomes_the_clean_one() {
        let mut s = State::default();
        let now = Utc::now();
        let scanned: HashSet<String> = ["me/a".to_string()].into();
        let mangled = Finding { version: "1.0.0': {}".into(), ..f("me/a", "x") };
        s.reconcile(&[mangled], &scanned, "2026-10-01", now);
        let r = s.reconcile(&[f("me/a", "x")], &scanned, "2026-10-28", now);
        assert_eq!(r, Reconciled::default());
        assert_eq!(s.findings.values().map(|t| t.finding.version.as_str()).collect::<Vec<_>>(), ["1.0.0"]);
    }

    #[test]
    fn a_finding_that_returns_at_another_patch_is_a_regression() {
        let mut s = State::default();
        let now = Utc::now();
        let scanned: HashSet<String> = ["me/a".to_string()].into();
        let at = |version: &str| Finding { version: version.into(), ..f("me/a", "x") };
        s.reconcile(&[at("1.0.0")], &scanned, "2026-10-01", now);
        s.reconcile(&[], &scanned, "2026-10-02", now);
        let r = s.reconcile(&[at("1.0.1")], &scanned, "2026-10-03", now);
        assert_eq!((r.new, r.reopened, s.findings.len()), (0, 1, 1));
        assert_eq!(s.findings.values().next().unwrap().note.as_deref(), Some("regressed on 2026-10-03"));
    }

    #[test]
    fn a_new_minor_before_1_0_is_another_finding_where_fixes_treat_it_so() {
        for (ecosystem, findings) in [("npm", 2), ("crates.io", 2), ("PyPI", 1)] {
            let mut s = State::default();
            let now = Utc::now();
            let scanned: HashSet<String> = ["me/a".to_string()].into();
            let at = |version: &str| Finding { version: version.into(), ecosystem: ecosystem.into(), ..f("me/a", "x") };
            s.reconcile(&[at("0.1.0")], &scanned, "2026-10-01", now);
            s.reconcile(&[at("0.2.0")], &scanned, "2026-10-02", now);
            assert_eq!(s.findings.len(), findings, "{ecosystem}");
        }
    }

    #[test]
    fn lifecycle() {
        let mut s = State::default();
        let now = Utc::now();
        let scanned: HashSet<String> = ["me/a".to_string(), "me/b".to_string()].into();
        let r = s.reconcile(&[f("me/a", "x"), f("me/b", "y")], &scanned, "2026-10-28", now);
        assert_eq!(r, Reconciled { new: 2, resolved: 0, reopened: 0 });
        // me/b failed to scan the next day: its finding must stay open.
        let only_a: HashSet<String> = ["me/a".to_string()].into();
        let r = s.reconcile(&[], &only_a, "2026-10-29", now);
        assert_eq!(r.resolved, 1);
        assert_eq!(s.unresolved().count(), 1);
        let r = s.reconcile(&[f("me/a", "x")], &scanned, "2026-10-30", now);
        assert_eq!((r.reopened, r.resolved), (1, 1));
        assert_eq!(s.for_day("2026-10-28").count(), 2);
    }
}
