//! OSV.dev — aggregated open source advisories (GHSA, RustSec, PyPA, Go, ...).
//! Uses the per-ecosystem `modified_id.csv` index in the public GCS bucket,
//! then fetches each changed record and keeps the newly *published* ones.
use super::{FeedCtx, FeedOutput};
use crate::model::{severity_from_score, Advisory, PkgRef};
use chrono::{DateTime, Utc};
use futures::{stream, StreamExt};
use serde_json::Value;

pub const SOURCE: &str = "OSV";

/// Application ecosystems we can also scan in repositories.
pub const ECOSYSTEMS: &[&str] =
    &["crates.io", "npm", "PyPI", "Go", "Maven", "NuGet", "Packagist", "RubyGems", "Pub", "Hex", "GitHub Actions"];

const MAX_RECORDS: usize = 1500;

pub async fn fetch(ctx: &FeedCtx) -> FeedOutput {
    let mut ids = Vec::new();
    for eco in ECOSYSTEMS {
        let url = format!("https://osv-vulnerabilities.storage.googleapis.com/{}/modified_id.csv", eco.replace(' ', "%20"));
        let body = match ctx.http.get(&url).send().await.and_then(|r| r.error_for_status()) {
            Ok(r) => r.text().await?,
            Err(e) => {
                tracing::warn!("osv index {eco}: {e}");
                continue;
            }
        };
        ids.extend(recent_ids(&body, ctx.since));
    }
    let ids = newest(ids, MAX_RECORDS);
    let records: Vec<Option<Value>> = stream::iter(ids)
        .map(|id| async move {
            let r = ctx.http.get(format!("https://api.osv.dev/v1/vulns/{id}")).send().await.ok()?;
            r.error_for_status().ok()?.json::<Value>().await.ok()
        })
        .buffer_unordered(24)
        .collect()
        .await;
    let out = records
        .into_iter()
        .flatten()
        .filter_map(|v| parse(&v))
        .filter(|a| a.published.map(|p| p >= ctx.since && p <= ctx.until).unwrap_or(false))
        .collect();
    Ok(Ok(out))
}

/// At most `max` distinct ids, the most recently modified first.
fn newest(mut ids: Vec<(DateTime<Utc>, String)>, max: usize) -> Vec<String> {
    ids.sort_by(|a, b| b.cmp(a));
    let mut seen = std::collections::HashSet::new();
    ids.into_iter().map(|(_, id)| id).filter(|id| seen.insert(id.clone())).take(max).collect()
}

/// Lines are `timestamp,id`, newest first; stop at the first older entry.
pub fn recent_ids(csv: &str, since: DateTime<Utc>) -> Vec<(DateTime<Utc>, String)> {
    let mut out = Vec::new();
    for line in csv.lines() {
        let Some((ts, id)) = line.split_once(',') else { continue };
        match super::parse_rfc3339(ts) {
            Some(t) if t >= since => out.push((t, id.rsplit('/').next().unwrap_or(id).to_string())),
            Some(_) => break,
            None => continue,
        }
    }
    out
}

/// Convert an OSV record (also used by the scanner's vuln cache).
pub fn parse(v: &Value) -> Option<Advisory> {
    let id = v["id"].as_str()?;
    let source = if id.starts_with("MAL-") { super::openssf::SOURCE } else { SOURCE };
    let mut a = Advisory::new(source, id);
    for al in v["aliases"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        a.aliases.insert(al.to_string());
    }
    a.title = v["summary"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or(v["details"].as_str())
        .unwrap_or_default()
        .lines()
        .next()
        .unwrap_or_default()
        .to_string();
    a.published = v["published"].as_str().and_then(super::parse_rfc3339);
    a.url = Some(format!("https://osv.dev/vulnerability/{id}"));
    a.severity = osv_severity(v);
    for aff in v["affected"].as_array().into_iter().flatten() {
        if let (Some(e), Some(n)) = (aff["package"]["ecosystem"].as_str(), aff["package"]["name"].as_str()) {
            a.packages.insert(PkgRef { ecosystem: e.split(':').next().unwrap_or(e).to_string(), name: n.to_string() });
        }
    }
    for c in v["database_specific"]["cwe_ids"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        a.cwes.insert(c.to_string());
    }
    Some(a)
}

pub fn osv_severity(v: &Value) -> Option<String> {
    if let Some(s) = v["database_specific"]["severity"].as_str() {
        return Some(match s.to_uppercase().as_str() {
            "MODERATE" => "MEDIUM".into(),
            o => o.to_string(),
        });
    }
    if v["id"].as_str().map(|i| i.starts_with("MAL-")).unwrap_or(false) {
        return Some("CRITICAL".into());
    }
    // Otherwise a numeric score, or a CVSS 3 vector (RustSec, PyPA, Go).
    let scores = || v["severity"].as_array().into_iter().flatten().filter_map(|s| s["score"].as_str());
    scores().find_map(|s| s.parse::<f64>().ok()).or_else(|| scores().find_map(cvss3_score)).map(|s| severity_from_score(s).to_string())
}

/// CVSS 3.0/3.1 base score of a vector string. CVSS 4 is not scored.
fn cvss3_score(vector: &str) -> Option<f64> {
    let rest = vector.strip_prefix("CVSS:3.")?;
    let m: std::collections::HashMap<&str, &str> = rest.split('/').skip(1).filter_map(|p| p.split_once(':')).collect();
    let pick = |k: &str, table: &[(&str, f64)]| table.iter().find(|(v, _)| m.get(k) == Some(v)).map(|(_, n)| *n);
    let changed = match *m.get("S")? {
        "C" => true,
        "U" => false,
        _ => return None,
    };
    let av = pick("AV", &[("N", 0.85), ("A", 0.62), ("L", 0.55), ("P", 0.2)])?;
    let ac = pick("AC", &[("L", 0.77), ("H", 0.44)])?;
    let pr = pick("PR", &[("N", 0.85), ("L", if changed { 0.68 } else { 0.62 }), ("H", if changed { 0.5 } else { 0.27 })])?;
    let ui = pick("UI", &[("N", 0.85), ("R", 0.62)])?;
    let cia = [("H", 0.56), ("L", 0.22), ("N", 0.0)];
    let iss = 1.0 - (1.0 - pick("C", &cia)?) * (1.0 - pick("I", &cia)?) * (1.0 - pick("A", &cia)?);
    let impact = if changed { 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15) } else { 6.42 * iss };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let sum = impact + 8.22 * av * ac * pr * ui;
    let raw = (if changed { 1.08 * sum } else { sum }).min(10.0);
    // The specification's round-up to one decimal.
    let scaled = (raw * 100_000.0).round() as i64;
    Some(if scaled % 10_000 == 0 { scaled as f64 / 100_000.0 } else { (scaled / 10_000 + 1) as f64 / 10.0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recent_ids_stops_at_cutoff() {
        let csv = "2026-10-28T09:00:00Z,RUSTSEC-2026-0414\n2026-10-27T16:30:00Z,GHSA-aaaa\n2026-10-20T00:00:00Z,GHSA-old\n";
        let since = parse_rfc3339("2026-10-27T00:00:00Z").unwrap();
        let ids: Vec<String> = recent_ids(csv, since).into_iter().map(|(_, id)| id).collect();
        assert_eq!(ids, vec!["RUSTSEC-2026-0414", "GHSA-aaaa"]);
    }

    fn parse_rfc3339(s: &str) -> Option<chrono::DateTime<chrono::Utc>> {
        super::super::parse_rfc3339(s)
    }

    #[test]
    fn parses_record() {
        let v: Value = serde_json::from_str(include_str!("../../tests/fixtures/feeds/osv_vuln.json")).unwrap();
        let a = parse(&v).unwrap();
        assert_eq!(a.id, "GHSA-test-0001");
        assert!(a.aliases.contains("CVE-2026-0002"));
        assert_eq!(a.severity.as_deref(), Some("MEDIUM"));
        assert!(a.packages.iter().any(|p| p.ecosystem == "npm" && p.name == "lodash"));
    }
}

#[cfg(test)]
mod severity_tests {
    use super::*;

    #[test]
    fn a_full_feed_keeps_the_newest_records() {
        let at = |s: i64| DateTime::<Utc>::from_timestamp(s, 0).unwrap();
        let ids = vec![(at(1), "AAA".to_string()), (at(3), "ZZZ".to_string()), (at(2), "MMM".to_string()), (at(1), "ZZZ".to_string())];
        assert_eq!(newest(ids, 2), ["ZZZ", "MMM"]);
    }

    #[test]
    fn cvss3_vectors_give_a_severity() {
        for (vector, score, severity) in [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "CRITICAL"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "CRITICAL"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5, "HIGH"),
            ("CVSS:3.0/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4, "MEDIUM"),
        ] {
            assert_eq!(cvss3_score(vector), Some(score), "{vector}");
            let record = serde_json::json!({"id": "RUSTSEC-1", "severity": [{"type": "CVSS_V3", "score": vector}]});
            assert_eq!(osv_severity(&record).as_deref(), Some(severity), "{vector}");
        }
        assert_eq!(cvss3_score("CVSS:4.0/AV:N"), None);
    }
}
