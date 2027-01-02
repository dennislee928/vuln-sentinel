//! Markdown rendering of the daily report.
use crate::feeds::{Collection, FeedStatus};
use crate::model::{code, known_severity, safe_id, Advisory};
use crate::state::{State, Status, Tracked};
use crate::ticket::{target_version, top_severity};
use std::collections::BTreeMap;
use std::fmt::Write;

/// Outside text in a table cell: one piece of code, without the pipe that would
/// add a column.
fn cell(s: &str, max: usize) -> String {
    if s.is_empty() {
        return String::new();
    }
    let s = s.replace('|', " ");
    if s.chars().count() > max {
        code(&format!("{}…", s.chars().take(max).collect::<String>()))
    } else {
        code(&s)
    }
}

fn adv_link(a: &Advisory) -> String {
    // Nothing that would end the address and go on as Markdown.
    let plain = |u: &&String| {
        (u.starts_with("https://") || u.starts_with("http://")) && u.chars().all(|c| c.is_ascii_graphic() && !"()<>[]|`\\\"".contains(c))
    };
    match a.url.as_ref().filter(plain) {
        Some(u) => format!("[{}]({u})", safe_id(&a.id)),
        None => code(&safe_id(&a.id)),
    }
}

pub fn render(date: &str, c: &Collection, state: &State) -> String {
    let mut md = String::new();
    let day = state.days.get(date).cloned().unwrap_or_default();
    let tracked: Vec<_> = state.for_day(date).collect();
    let open = tracked.iter().filter(|t| t.status != Status::Resolved).count();
    let _ = writeln!(md, "# Vulnerability intel — {date}\n");
    if let (Some(s), Some(u)) = (c.since, c.until) {
        let _ = writeln!(md, "Window: `{}` → `{}` (UTC)\n", s.format("%Y-%m-%d %H:%M"), u.format("%Y-%m-%d %H:%M"));
    }
    let exploited = c.advisories.iter().filter(|a| !a.exploits.is_empty()).count();
    let crit = c.advisories.iter().filter(|a| a.severity.as_deref() == Some("CRITICAL")).count();
    let _ = writeln!(md, "## Summary\n");
    let _ = writeln!(md, "| Metric | Value |\n|---|---|");
    let _ = writeln!(md, "| Advisories collected (deduplicated) | {} |", c.advisories.len());
    let _ = writeln!(md, "| Critical | {crit} |");
    let _ = writeln!(md, "| With public exploit / PoC | {exploited} |");
    let _ = writeln!(md, "| Repositories scanned | {} |", day.repos_scanned);
    let _ = writeln!(md, "| Dependencies checked | {} |", day.dependencies);
    let _ = writeln!(md, "| Findings discovered today | {} |", tracked.len());
    let _ = writeln!(md, "| …of which from today's advisories | {} |", tracked.iter().filter(|t| t.finding.new_today).count());
    let _ = writeln!(md, "| Still unresolved | {open} |\n");

    let _ = writeln!(md, "## Sources\n\n| Source | Status | Records |\n|---|---|---|");
    for f in &c.feeds {
        let (status, n) = match &f.status {
            FeedStatus::Ok { count } => ("ok".to_string(), count.to_string()),
            FeedStatus::Skipped { reason } => (format!("skipped: {}", cell(reason, 80)), "–".into()),
            FeedStatus::Error { message } => (format!("error: {}", cell(message, 80)), "–".into()),
        };
        let _ = writeln!(md, "| {} | {status} | {n} |", f.source);
    }

    let _ = writeln!(md, "\n## Exposure in my repositories\n");
    if tracked.is_empty() {
        let _ = writeln!(md, "No vulnerable dependencies newly discovered today.\n");
    } else {
        let mut groups: BTreeMap<String, Vec<&Tracked>> = BTreeMap::new();
        for t in &tracked {
            groups.entry(t.group()).or_default().push(t);
        }
        let mut rows: Vec<Vec<&Tracked>> = groups.into_values().collect();
        rows.sort_by_key(|v| {
            let done = v.iter().all(|t| t.status == Status::Resolved);
            let today = v.iter().any(|t| t.finding.new_today);
            (done, !today, v[0].finding.repo.clone(), v[0].finding.package.clone())
        });
        let _ = writeln!(
            md,
            "Grouped per repository and package ({} groups, {} findings). ⭐ = matches an advisory collected today.\n",
            rows.len(),
            tracked.len()
        );
        let _ = writeln!(
            md,
            "| Status | Repo | Package | Installed | Upgrade to | Vulns | Severity | Ticket | PR |\n|---|---|---|---|---|---|---|---|---|"
        );
        for v in rows {
            let f = &v[0].finding;
            let status = if v.iter().all(|t| t.status == Status::Resolved) {
                "🟢 resolved"
            } else if v.iter().all(|t| t.status == Status::Resolved || t.accepted) {
                "⚪ accepted, not fixed"
            } else if v.iter().any(|t| t.status == Status::FixProposed) {
                "🟡 fix proposed"
            } else {
                "🔴 open"
            };
            let mut versions: Vec<&str> = v.iter().map(|t| t.finding.version.as_str()).collect();
            versions.sort();
            versions.dedup();
            let mut ids: Vec<String> = v
                .iter()
                .map(|t| {
                    format!(
                        "[{}](https://osv.dev/vulnerability/{}){}",
                        safe_id(&t.finding.vuln_id),
                        safe_id(&t.finding.vuln_id),
                        if t.finding.new_today { "⭐" } else { "" }
                    )
                })
                .collect();
            ids.sort();
            ids.dedup();
            let shown = if ids.len() > 4 { format!("{} +{}", ids[..4].join(" "), ids.len() - 4) } else { ids.join(" ") };
            let _ = writeln!(
                md,
                "| {status} | `{}` | {} ({}) | {} | {} | {} | {} | {} | {} |",
                f.repo,
                cell(&f.package, 214),
                f.ecosystem,
                cell(&versions.join(", "), 40),
                target_version(&v).map_or("—".into(), |t| cell(&t, 40)),
                shown,
                top_severity(&v),
                v.iter().find_map(|t| t.issue.as_ref()).map(|i| format!("[#{}]({})", i.number, i.url)).unwrap_or_default(),
                v.iter().find_map(|t| t.pr.as_ref()).map(|p| format!("[#{}]({})", p.number, p.url)).unwrap_or_default(),
            );
        }
        md.push('\n');
    }

    let exploits: Vec<&Advisory> = c.advisories.iter().filter(|a| !a.exploits.is_empty()).collect();
    if !exploits.is_empty() {
        let _ = writeln!(md, "## Exploits / PoCs published\n\n| Advisory | Aliases | Exploit refs |\n|---|---|---|");
        for a in exploits {
            let refs: Vec<String> = a.exploits.iter().take(3).map(|e| cell(e, 90)).collect();
            let _ = writeln!(
                md,
                "| {} | {} | {} |",
                adv_link(a),
                cell(&a.aliases.iter().cloned().collect::<Vec<_>>().join(", "), 60),
                refs.join("<br>")
            );
        }
        md.push('\n');
    }

    let mut owasp: BTreeMap<&str, usize> = BTreeMap::new();
    for a in &c.advisories {
        for o in &a.owasp {
            *owasp.entry(o.as_str()).or_default() += 1;
        }
    }
    if !owasp.is_empty() {
        let _ = writeln!(md, "## OWASP Top 10 breakdown\n\n| Category | Advisories |\n|---|---|");
        for (k, v) in owasp {
            let _ = writeln!(md, "| {k} | {v} |");
        }
        md.push('\n');
    }

    let _ = writeln!(md, "## All advisories\n\n| ID | Severity | Sources | Packages | Title |\n|---|---|---|---|---|");
    for a in &c.advisories {
        let pkgs: Vec<String> = a.packages.iter().take(3).map(|p| format!("{}:{}", p.ecosystem, p.name)).collect();
        let _ = writeln!(
            md,
            "| {} | {} | {} | {} | {} |",
            adv_link(a),
            known_severity(a.severity.as_deref()),
            a.sources.iter().cloned().collect::<Vec<_>>().join(", "),
            cell(&pkgs.join(", "), 80),
            cell(&a.title, 140)
        );
    }
    md
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feeds::FeedResult;
    use crate::model::{outside_code, Finding, PkgRef, HOSTILE};

    #[test]
    fn outside_text_is_quoted_in_the_daily_report() {
        let mut a = Advisory::new("NVD", HOSTILE);
        a.title = HOSTILE.into();
        a.severity = Some(HOSTILE.into());
        a.url = Some("https://e.example/x) ![i](http://10.0.0.1/y".into());
        a.aliases.insert(HOSTILE.into());
        a.exploits.insert(HOSTILE.into());
        a.packages.insert(PkgRef { ecosystem: HOSTILE.into(), name: HOSTILE.into() });
        let mut linked = Advisory::new("NVD", "CVE-2026-1");
        linked.url = Some("https://nvd.nist.gov/vuln/detail/CVE-2026-1".into());
        let mut hostile_link = Advisory::new("NVD", "x](http://e) <img>");
        hostile_link.url = Some("https://osv.dev/vulnerability/x".into());
        let feed = FeedResult { source: "NVD".into(), status: FeedStatus::Error { message: HOSTILE.into() } };
        let c = Collection { since: None, until: None, feeds: vec![feed], advisories: vec![a, linked, hostile_link] };
        let finding = Finding {
            repo: "o/r".into(),
            file: "go.mod".into(),
            ecosystem: "Go".into(),
            package: HOSTILE.into(),
            version: HOSTILE.into(),
            vuln_id: HOSTILE.into(),
            aliases: vec![],
            summary: String::new(),
            severity: None,
            fixed: Some(HOSTILE.into()),
            new_today: false,
        };
        let mut state = State::default();
        state.reconcile(&[finding], &Default::default(), "2026-10-28", chrono::Utc::now());
        let md = render("2026-10-28", &c, &state);
        assert!(md.contains("[CVE-2026-1](https://nvd.nist.gov/vuln/detail/CVE-2026-1)"), "{md}");
        assert!(md.contains("| [xhttp:eimg](https://osv.dev/vulnerability/x) |"), "{md}");
        let shown = outside_code(&md);
        for bad in ["<img", "](http://e", "![", "10.0.0.1", "www.", "@someone", "::error"] {
            // An id that is link text keeps its letters, which render as text there.
            let shown: String = shown
                .split('[')
                .map(|p| p.split_once("](https://osv.dev/").and_then(|link| link.1.split_once(')')).map_or(p, |rest| rest.1))
                .collect();
            assert!(!shown.contains(bad), "{bad} in {shown}");
        }
        // No cell has added a column.
        for (heading, columns) in [("| Status | Repo", 9), ("| Advisory | Aliases", 3), ("| ID | Severity", 5)] {
            let from = md.find(heading).unwrap();
            for row in md[from..].lines().take_while(|l| l.starts_with('|') || l.contains(heading)) {
                assert_eq!(row.matches('|').count(), columns + 1, "{row}");
            }
        }
    }
}
