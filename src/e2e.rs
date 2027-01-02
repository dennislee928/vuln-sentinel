//! The whole Fix Bot flow against a mock GitHub and OSV server and a local git
//! remote: find, open issue and PR, request review, merge after approval, rescan,
//! close, reopen.
use super::*;
use crate::github::tests::{json_response, mock_with};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::{Arc, Mutex};

const BOT: &str = "vuln-sentinel-fix-bot[bot]";

/// What the fake GitHub knows.
#[derive(Default)]
struct Fake {
    /// requirements.txt on the default branch.
    requirements: String,
    issues: Vec<Value>,
    pr: Option<Value>,
    reviews: Vec<Value>,
    /// Bare repository holding the branches.
    remote: std::path::PathBuf,
    /// Issue updates received.
    patches: usize,
}

impl Fake {
    fn answer(&mut self, request: &str) -> String {
        let (head, body) = request.split_once("\r\n\r\n").unwrap();
        let mut line = head.split(' ');
        let (method, path) = (line.next().unwrap(), line.next().unwrap());
        let path = path.split('?').next().unwrap();
        let body: Value = serde_json::from_str(body).unwrap_or_default();
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let reply = match (method, parts.as_slice()) {
            ("GET", ["repos", _, _, "issues", _, "comments"]) => json!([]),
            ("POST", ["v1", "querybatch"]) => {
                let hit = |q: &Value| if q["version"] == "1.0.0" { json!({"vulns": [{"id": "GHSA-test"}]}) } else { json!({}) };
                json!({"results": body["queries"].as_array().unwrap().iter().map(hit).collect::<Vec<_>>()})
            }
            ("GET", ["v1", "vulns", _]) => json!({"id": "GHSA-test", "summary": "test flaw", "affected": [
                {"package": {"ecosystem": "PyPI", "name": "p"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]}]}),
            ("GET", ["repos", _, _]) => json!({"private": false, "visibility": "public"}),
            ("GET", ["repos", "o", "r", "git", "trees", _]) => json!({"tree": [{"type": "blob", "path": "requirements.txt"}]}),
            ("GET", ["repos", "o", "r", "contents", _]) => {
                return format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    self.requirements.len(),
                    self.requirements
                )
            }
            ("GET", ["repos", "o", "r", "rules", "branches", _]) => {
                json!([{"type": "pull_request", "parameters": {"required_approving_review_count": 1}}])
            }
            ("POST", ["repos", _, _, "labels"]) => json!({}),
            ("GET", ["repos", owner, name, "issues"]) => {
                let repo = format!("{owner}/{name}");
                json!(self.issues.iter().filter(|i| i["repo"] == repo.as_str()).collect::<Vec<_>>())
            }
            ("POST", ["repos", owner, name, "issues"]) => {
                let n = self.issues.len() + 1;
                let mut issue = body.clone();
                issue["repo"] = json!(format!("{owner}/{name}"));
                issue["number"] = json!(n);
                issue["state"] = json!("open");
                issue["html_url"] = json!(format!("https://github.com/{owner}/{name}/issues/{n}"));
                self.issues.push(issue.clone());
                issue
            }
            ("PATCH", ["repos", _, _, "issues", n]) => {
                self.patches += 1;
                let issue = &mut self.issues[n.parse::<usize>().unwrap() - 1];
                for (k, v) in body.as_object().unwrap() {
                    issue[k] = v.clone();
                }
                issue.clone()
            }
            ("POST", ["repos", "o", "r", "issues", _, _]) => json!({}),
            ("GET", ["repos", "o", "r", "pulls"]) => json!(self.pr.iter().filter(|p| p["state"] == "open").collect::<Vec<_>>()),
            ("POST", ["repos", "o", "r", "pulls"]) => {
                let mut pr = body.clone();
                pr["number"] = json!(100);
                pr["state"] = json!("open");
                pr["merged"] = json!(false);
                pr["user"] = json!({"login": BOT, "type": "Bot"});
                pr["requested_reviewers"] = json!([]);
                let branch = body["head"].as_str().unwrap();
                pr["head"] = json!({"sha": git(&self.remote, &["rev-parse", branch]).trim()});
                pr["html_url"] = json!("https://github.com/o/r/pull/100");
                self.pr = Some(pr.clone());
                pr
            }
            ("GET", ["repos", "o", "r", "pulls", "100"]) => self.pr.clone().unwrap(),
            ("PATCH", ["repos", "o", "r", "pulls", "100"]) => {
                let pr = self.pr.as_mut().unwrap();
                pr["body"] = body["body"].clone();
                pr["title"] = body["title"].clone();
                pr.clone()
            }
            ("GET", ["repos", "o", "r", "pulls", "100", "reviews"]) => json!(self.reviews),
            ("GET", ["repos", "o", "r", "commits", _, "check-runs"]) => {
                json!({"check_runs": [{"status": "completed", "conclusion": "success"}]})
            }
            ("GET", ["repos", "o", "r", "commits", _, "status"]) => json!({"statuses": []}),
            ("PUT", ["repos", "o", "r", "pulls", "100", "merge"]) => {
                let pr = self.pr.as_mut().unwrap();
                (pr["state"], pr["merged"]) = (json!("closed"), json!(true));
                let sha = body["sha"].as_str().unwrap().to_string();
                git(&self.remote, &["update-ref", "refs/heads/main", &sha]);
                json!({"merged": true})
            }
            ("DELETE", ["repos", "o", "r", "git", "refs", ..]) => json!({}),
            ("POST", ["repos", "o", "r", "pulls", "100", "requested_reviewers"]) => {
                let pr = self.pr.as_mut().unwrap();
                pr["requested_reviewers"] =
                    json!(body["reviewers"].as_array().unwrap().iter().map(|l| json!({"login": l})).collect::<Vec<_>>());
                pr.clone()
            }
            _ => panic!("unexpected request: {method} {path}"),
        };
        json_response(&reply.to_string(), "")
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .args(["-c", "credential.helper="])
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("HOME", dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// GitHub closes an issue when one of these words precedes its reference.
fn closes_an_issue(text: &str) -> bool {
    regex::Regex::new(r"(?i)\b(close[sd]?|fix(es|ed)?|resolve[sd]?):?\s+([\w.-]+/[\w.-]+)?#\d+").unwrap().is_match(text)
}

#[tokio::test]
async fn find_propose_review_merge_rescan_close_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let (remote, seed) = (dir.path().join("o/r.git"), dir.path().join("seed"));
    std::fs::create_dir_all(&remote).unwrap();
    std::fs::create_dir_all(&seed).unwrap();
    git(&remote, &["init", "-q", "--bare", "-b", "main"]);
    git(&seed, &["init", "-q", "-b", "main"]);
    std::fs::write(seed.join("requirements.txt"), "p==1.0.0\n").unwrap();
    git(&seed, &["add", "-A"]);
    git(&seed, &["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "seed"]);
    git(&seed, &["push", "-q", remote.to_str().unwrap(), "main"]);

    let fake = Arc::new(Mutex::new(Fake { requirements: "p==1.0.0\n".into(), remote: remote.clone(), ..Default::default() }));
    let server = fake.clone();
    let (mut gh, finish) = mock_with(move |request| server.lock().unwrap().answer(request));
    gh.git = Some(format!("file://{}", dir.path().display()));
    gh.osv = Some(gh.api_base());

    let path = |n: &str| dir.path().join(n).display().to_string();
    let (reports, archive, state_file, work) = (path("reports"), path("archive"), path("state.json"), path("work"));
    let opts = Cli::try_parse_from([
        "vuln-sentinel",
        "run",
        "--auth-mode",
        "app",
        "--auto-merge",
        "true",
        "--fix-reviewers",
        "dennislee928",
        "--tracker-repo",
        "o/ops",
        "--report-dir",
        &reports,
        "--archive-dir",
        &archive,
        "--state-file",
        &state_file,
        "--workdir",
        &work,
    ])
    .unwrap()
    .opts;
    let repo = repos::Repo {
        full_name: "o/r".into(),
        default_branch: "main".into(),
        archived: false,
        fork: false,
        private: false,
        has_issues: true,
        can_push: None,
    };
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut app = App { gh, http, date: "2026-01-02".into(), now: Utc::now(), state: State::default(), opts, repos: Some(vec![repo]) };
    let issue = |fake: &Arc<Mutex<Fake>>| {
        let found: Vec<Value> = fake.lock().unwrap().issues.iter().filter(|i| i["repo"] == "o/r").cloned().collect();
        assert_eq!(found.len(), 1, "one package issue");
        found[0].clone()
    };

    // 1-3: find the flaw, open the issue and the fix PR, request the review.
    app.scan(None).await.unwrap();
    app.tickets().await.unwrap();
    assert_eq!(issue(&fake)["state"], "open");
    app.fix().await.unwrap();
    app.tickets().await.unwrap();
    let pr = fake.lock().unwrap().pr.clone().expect("fix PR");
    assert_eq!(pr["requested_reviewers"][0]["login"], "dennislee928");
    let branch = "vuln-sentinel/security-fixes";
    let commit = git(&remote, &["log", "-1", "--format=%an|%cn|%ae%n%B", branch]);
    assert!(commit.starts_with(&format!("{BOT}|{BOT}|358770742+{BOT}@")), "{commit}");
    assert_eq!(git(&remote, &["show", &format!("{branch}:requirements.txt")]), "p==1.0.1\n");
    for text in [pr["title"].as_str().unwrap(), pr["body"].as_str().unwrap(), &commit] {
        assert!(!closes_an_issue(text), "{text}");
    }

    // Nothing changed since, so the issue is not written again.
    let writes = |fake: &Arc<Mutex<Fake>>| fake.lock().unwrap().patches;
    let before = writes(&fake);
    app.tickets().await.unwrap();
    assert_eq!(writes(&fake), before, "an unchanged issue was rewritten");

    // 4: no merge without a review, or with one of an older head.
    let head = pr["head"]["sha"].as_str().unwrap().to_string();
    let review = |sha: &str| json!({"user": {"login": "dennislee928"}, "state": "APPROVED", "commit_id": sha});
    let merged = |fake: &Arc<Mutex<Fake>>| fake.lock().unwrap().pr.as_ref().unwrap()["merged"] == true;
    for reviews in [vec![], vec![review("0000000")]] {
        fake.lock().unwrap().reviews = reviews;
        app.verify().await.unwrap();
        assert!(!merged(&fake), "merged without an approval of the head");
        assert_eq!(issue(&fake)["state"], "open");
    }
    fake.lock().unwrap().reviews = vec![review(&head)];
    app.verify().await.unwrap();
    assert!(merged(&fake));

    // Only a new scan of the default branch closes the issue: not the merge,
    // and not a verify run that still finds the old pin.
    assert_eq!(issue(&fake)["state"], "open", "a merge alone must not close the issue");
    app.verify().await.unwrap();
    assert_eq!(issue(&fake)["state"], "open", "closed although the old pin is still there");
    fake.lock().unwrap().requirements = "p==1.0.1\n".into();
    app.verify().await.unwrap();
    assert_eq!(issue(&fake)["state"], "closed");

    // 5: the finding returns and the same issue is opened again.
    fake.lock().unwrap().requirements = "p==1.0.0\n".into();
    app.scan(None).await.unwrap();
    app.tickets().await.unwrap();
    assert_eq!(issue(&fake)["state"], "open");

    let requests = finish();
    assert_eq!(requests.iter().filter(|r| r.starts_with("PUT /repos/o/r/pulls/100/merge ")).count(), 1);
    assert!(requests.iter().any(|r| r.starts_with("GET /repos/o/r/pulls?head=o:vuln-sentinel%2Fsecurity-fixes&state=open ")));
    assert!(!requests.iter().any(|r| r.contains("/graphql ")));
    assert!(!requests.iter().any(|r| r.starts_with("POST /repos/o/r/pulls/100/reviews")));
    assert_eq!(fake.lock().unwrap().issues.iter().filter(|i| i["repo"] == "o/ops").count(), 1, "one rolling tracker");
}
