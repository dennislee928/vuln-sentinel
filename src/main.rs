mod app_auth;
mod archive;
mod bundle;
mod coverage;
mod feeds;
mod fix;
mod github;
mod identity;
mod model;
mod privacy;
mod registry;
mod report;
mod repos;
mod scan;
mod signed_state;
mod state;
mod ticket;
mod verify;

use anyhow::{Context, Result};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use clap::{Parser, Subcommand};
use feeds::{Collection, FeedCtx};
use github::GitHub;
use state::State;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(version, about = "Daily vulnerability intel → exposure scan → tickets → auto-fix → archive")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
    #[command(flatten)]
    opts: Opts,
}

#[derive(Subcommand, Clone, Copy, PartialEq)]
enum Cmd {
    /// Collect advisories from all intel sources into the daily report.
    Collect,
    /// Scan repositories and record findings.
    Scan,
    /// Open, update and close issues to mirror the findings.
    Ticket,
    /// Open fix PRs for open findings.
    Fix,
    /// First half of `fix`: run the fixers and write their file changes to
    /// --bundle-dir. Needs only read access and writes nothing to GitHub.
    FixBuild,
    /// Second half of `fix`: check what --bundle-dir holds, push it and open or
    /// update the PRs. Runs no repository code.
    FixPush,
    /// Re-check unresolved findings, advance fix PRs and sync tickets.
    Verify,
    /// Archive every day whose findings are all resolved.
    Archive,
    /// Run the whole pipeline.
    Run,
    /// Check that the token belongs to the App. Writes nothing.
    CheckIdentity,
    /// Report which scan targets the GitHub App can see and remediate.
    /// Needs a PAT in --token plus the App id and private key.
    Coverage,
    /// Sign --state-file for the one repository in --repos, as written by run
    /// --run-id. Needs the App private key and no token.
    StateSign {
        #[arg(long)]
        run_id: u64,
    },
    /// Fail unless --state-file was signed for --repos by run --run-id.
    StateVerify {
        #[arg(long)]
        run_id: u64,
    },
}

impl Cmd {
    /// Commands that create or change issues, branches, PRs, reviews or merges.
    fn writes_to_github(self) -> bool {
        matches!(self, Cmd::Ticket | Cmd::Fix | Cmd::FixPush | Cmd::Verify | Cmd::Archive | Cmd::Run)
    }
}

#[derive(clap::Args, Clone)]
pub struct Opts {
    /// GitHub token with repo, workflow and read:org scopes (falls back to GITHUB_TOKEN).
    #[arg(long, env = "VS_TOKEN", hide_env_values = true, global = true)]
    token: Option<String>,
    /// Comma-separated owners (user/org logins) to scan; default: you + all your orgs.
    #[arg(long, value_delimiter = ',', global = true)]
    owners: Vec<String>,
    /// Comma-separated `owner/name` repos to restrict to.
    #[arg(long, value_delimiter = ',', global = true)]
    repos: Vec<String>,
    /// Comma-separated `owner/name` repos to skip.
    #[arg(long, value_delimiter = ',', global = true)]
    exclude: Vec<String>,
    #[arg(long, global = true)]
    include_forks: bool,
    #[arg(long, global = true)]
    include_archived: bool,
    /// Scan at most N repositories (for testing).
    #[arg(long, global = true)]
    limit: Option<usize>,
    #[arg(long, default_value = "reports", global = true)]
    report_dir: PathBuf,
    #[arg(long, default_value = "archive", global = true)]
    archive_dir: PathBuf,
    #[arg(long, default_value = "state/findings.json", global = true)]
    state_file: PathBuf,
    /// Report date (UTC, YYYY-MM-DD); default today.
    #[arg(long, global = true)]
    date: Option<NaiveDate>,
    /// Collection window ending now.
    #[arg(long, default_value_t = 24, global = true)]
    window_hours: i64,
    /// Do not create issues, branches or PRs.
    #[arg(long, global = true)]
    dry_run: bool,
    /// Allow GitHub writes with a user token (PAT). Off by default: writes must be
    /// made as the vuln-sentinel-fix-bot[bot] App installation. Never set this for the daily bot.
    #[arg(long, env = "VS_ALLOW_USER_WRITES", global = true)]
    allow_user_writes: bool,
    /// `app` when the token is a GitHub App installation token.
    #[arg(long, env = "VS_AUTH_MODE", global = true)]
    auth_mode: Option<String>,
    #[arg(long, default_value_t = 8, global = true)]
    concurrency: usize,
    /// Ops repository (`owner/name`) for tracker issues and report links.
    #[arg(long, env = "GITHUB_REPOSITORY", global = true)]
    tracker_repo: Option<String>,
    #[arg(long, default_value = "main", global = true)]
    tracker_branch: String,
    /// Maximum issues to create per run.
    #[arg(long, default_value_t = 150, global = true)]
    max_new_issues: usize,
    /// Merge fix PRs automatically once CI passes.
    #[arg(long, default_value_t = false, action = clap::ArgAction::Set, global = true)]
    auto_merge: bool,
    /// Also merge fix PRs in repositories that have no CI at all.
    #[arg(long, global = true)]
    merge_without_checks: bool,
    /// Comma-separated GitHub logins to request as fix PR reviewers.
    #[arg(long, value_delimiter = ',', global = true)]
    fix_reviewers: Vec<String>,
    /// Comma-separated GitHub logins to assign to fix PRs.
    #[arg(long, value_delimiter = ',', global = true)]
    fix_assignees: Vec<String>,
    /// Restrict fixes to these package names; scanning still reports all findings.
    #[arg(long, value_delimiter = ',', global = true)]
    fix_packages: Vec<String>,
    /// Let a Go upgrade raise the `go` directive up to this version (`1.26` takes
    /// every 1.26.x): what the target's CI uses. Unset, the directive may not rise.
    #[arg(long, value_parser = go_version, global = true)]
    max_go_version: Option<String>,
    /// `fix-build` writes here and `fix-push` reads from here.
    #[arg(long, default_value = "fix-bundle", global = true)]
    bundle_dir: PathBuf,
    /// Close a fix PR that a person opened on the fix branch and replace it. Off by default.
    #[arg(long, global = true)]
    close_legacy_prs: bool,
    /// Maximum repositories to open fix PRs in per run.
    #[arg(long, default_value_t = 40, global = true)]
    max_fix_repos: usize,
    /// Give up automatic fixing of a package after this many attempts.
    #[arg(long, default_value_t = 3, global = true)]
    max_fix_attempts: u32,
    /// Package groups to attempt per repository per run.
    #[arg(long, default_value_t = 25, global = true)]
    max_fix_groups: usize,
    /// `run`: verify→fix rounds to wait for PRs to merge within one run.
    #[arg(long, default_value_t = 3, global = true)]
    max_iterations: u32,
    /// `run`: minutes to wait between verify rounds.
    #[arg(long, default_value_t = 10, global = true)]
    poll_minutes: u64,
    #[arg(long, default_value = "vuln-sentinel/security-fixes", global = true)]
    fix_branch: String,
    /// Scratch directory for clones (default: $RUNNER_TEMP or ./.vs-work).
    #[arg(long, global = true)]
    workdir: Option<PathBuf>,
    /// `coverage`: GitHub App id.
    #[arg(long, env = "VS_APP_ID", global = true)]
    app_id: Option<String>,
    /// `coverage`: path to the GitHub App private key (PEM).
    #[arg(long, env = "VS_APP_PRIVATE_KEY_FILE", global = true)]
    app_private_key_file: Option<PathBuf>,
    /// `coverage`: the GitHub App private key itself (PEM), e.g. from a secret.
    #[arg(long, env = "VS_APP_PRIVATE_KEY", hide_env_values = true, global = true, conflicts_with = "app_private_key_file")]
    app_private_key: Option<String>,
    #[arg(long, env = "NVD_API_KEY", hide_env_values = true, global = true)]
    nvd_api_key: Option<String>,
    #[arg(long, env = "VULNERS_API_KEY", hide_env_values = true, global = true)]
    vulners_api_key: Option<String>,
    #[arg(long, env = "ATTACKERKB_API_KEY", hide_env_values = true, global = true)]
    attackerkb_api_key: Option<String>,
}

impl Opts {
    fn private_key(&self) -> Result<String> {
        match (&self.app_private_key, &self.app_private_key_file) {
            (Some(k), _) => Ok(k.clone()),
            (None, Some(f)) => std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display())),
            (None, None) => anyhow::bail!("the App private key is needed: --app-private-key-file or VS_APP_PRIVATE_KEY"),
        }
    }
}

pub struct App {
    pub opts: Opts,
    pub http: reqwest::Client,
    pub gh: GitHub,
    pub date: String,
    pub now: DateTime<Utc>,
    pub state: State,
    repos: Option<Vec<repos::Repo>>,
}

impl App {
    fn report_md(&self, date: &str) -> PathBuf {
        self.opts.report_dir.join(format!("{date}.md"))
    }

    fn collection_json(&self, date: &str) -> PathBuf {
        self.opts.report_dir.join(format!("{date}.json"))
    }

    fn load_collection(&self, date: &str) -> Collection {
        std::fs::read_to_string(self.collection_json(date)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
    }

    /// Drop repositories that are not public from state and from earlier
    /// outputs. A dry run only drops them from memory.
    async fn purge_private(&mut self, cmd: Cmd) -> Result<()> {
        // Only a command that passed the identity check may write to GitHub.
        let tracker = self.opts.tracker_repo.clone().filter(|_| cmd.writes_to_github() && !self.opts.dry_run);
        let dirs = [self.opts.report_dir.as_path(), self.opts.archive_dir.as_path()];
        let mut names = privacy::referenced(&self.state, &dirs)?;
        if let Some(tracker) = &tracker {
            names.extend(privacy::tracker_names(&self.gh, &self.state, tracker).await?);
        }
        let hidden = privacy::hidden(&self.gh, names, self.opts.concurrency).await?;
        if hidden.is_empty() {
            return Ok(());
        }
        tracing::info!("removing {} repositories that are not public from all outputs", hidden.len());
        if let Some(tracker) = &tracker {
            privacy::scrub_trackers(&self.gh, &self.state, tracker, &hidden).await?;
        }
        if !self.opts.dry_run {
            privacy::scrub_files(&dirs, &hidden)?;
        }
        privacy::purge_state(&mut self.state, &hidden);
        self.save_state()
    }

    fn save_state(&self) -> Result<()> {
        if self.opts.dry_run {
            return Ok(());
        }
        self.state.save(&self.opts.state_file)
    }

    /// Re-render the markdown report for `date` unless it was already archived.
    fn write_report(&self, date: &str) -> Result<()> {
        if self.opts.dry_run || self.state.days.get(date).map(|d| d.archived).unwrap_or(false) {
            return Ok(());
        }
        let c = self.load_collection(date);
        std::fs::create_dir_all(&self.opts.report_dir)?;
        std::fs::write(self.report_md(date), report::render(date, &c, &self.state))?;
        Ok(())
    }

    async fn collect(&mut self) -> Result<()> {
        let ctx = FeedCtx {
            http: self.http.clone(),
            gh: self.gh.clone(),
            since: self.now - Duration::hours(self.opts.window_hours),
            until: self.now,
            nvd_key: self.opts.nvd_api_key.clone(),
            vulners_key: self.opts.vulners_api_key.clone(),
            attackerkb_key: self.opts.attackerkb_api_key.clone(),
        };
        let c = feeds::collect(&ctx).await;
        for f in &c.feeds {
            tracing::info!("feed {}: {:?}", f.source, f.status);
        }
        self.save_collection(&c)
    }

    fn save_collection(&mut self, c: &Collection) -> Result<()> {
        if self.opts.dry_run {
            tracing::info!("[dry-run] collected {} advisories; nothing written", c.advisories.len());
            return Ok(());
        }
        std::fs::create_dir_all(&self.opts.report_dir)?;
        std::fs::write(self.collection_json(&self.date), serde_json::to_string_pretty(&c)?)?;
        let day = self.state.days.entry(self.date.clone()).or_default();
        day.advisories = c.advisories.len();
        day.feeds = c.feeds.clone();
        self.save_state()?;
        self.write_report(&self.date.clone())?;
        output("report-path", &self.report_md(&self.date).display().to_string());
        Ok(())
    }

    fn filter(&self) -> repos::RepoFilter {
        repos::RepoFilter {
            owners: self.opts.owners.clone(),
            only: self.opts.repos.clone(),
            include_forks: self.opts.include_forks,
            include_archived: self.opts.include_archived,
            exclude: self.opts.exclude.clone(),
            limit: self.opts.limit,
        }
    }

    async fn repos(&mut self) -> Result<Vec<repos::Repo>> {
        if self.repos.is_none() {
            self.repos = Some(repos::list(&self.gh, &self.filter()).await?);
        }
        Ok(self.repos.clone().unwrap_or_default())
    }

    /// Scan `targets` (or every matching repo) and reconcile into state.
    async fn scan(&mut self, targets: Option<HashSet<String>>) -> Result<()> {
        let mut list = self.repos().await?;
        if let Some(t) = &targets {
            list.retain(|r| t.contains(&r.full_name));
        }
        tracing::info!("scanning {} repositories", list.len());
        let c = self.load_collection(&self.date);
        let today_ids: HashSet<String> = c.advisories.iter().flat_map(|a| a.all_ids().cloned()).collect();
        let res = scan::scan(&self.gh, &self.http, &list, &today_ids, self.opts.concurrency).await;
        for e in &res.errors {
            tracing::warn!("scan error: {e}");
        }
        for (repo, file, why) in &res.unread {
            tracing::warn!("scan: {repo}: {file} {why}; findings of files not read are kept open");
        }
        // With a file unread, a finding whose path was not read may only have
        // moved there, so it counts as still present.
        let mut findings = res.findings.clone();
        let kept = self.state.unresolved().map(|t| &t.finding);
        let partly: HashSet<&str> = res.unread.iter().map(|(repo, _, _)| repo.as_str()).collect();
        findings
            .extend(kept.filter(|f| partly.contains(f.repo.as_str()) && !res.read.contains(&(f.repo.clone(), f.file.clone()))).cloned());
        let failed: HashSet<&str> = res.errors.iter().filter_map(|e| e.split(':').next()).collect();
        let scanned: HashSet<String> =
            list.iter().map(|r| r.full_name.clone()).filter(|n| !failed.contains(n.as_str()) && !failed.contains("osv match")).collect();
        let r = self.state.reconcile(&findings, &scanned, &self.date, Utc::now());
        for repo in &list {
            let name = &repo.full_name;
            self.state.unpinned.remove(name);
            if scanned.contains(name) && !partly.contains(name.as_str()) && !res.partial.contains(name) {
                self.state.clean_scans.insert(name.clone(), Utc::now());
                self.state.unpinned.extend(res.unpinned.get(name).map(|packages| (name.clone(), packages.clone())));
            } else {
                self.state.clean_scans.remove(name);
            }
        }
        tracing::info!(
            "scan: {} repos, {} deps, {} findings ({} new, {} resolved, {} reopened)",
            res.repos_scanned,
            res.dependencies,
            res.findings.len(),
            r.new,
            r.resolved,
            r.reopened
        );
        if targets.is_none() {
            let day = self.state.days.entry(self.date.clone()).or_default();
            day.repos_scanned = res.repos_scanned;
            day.dependencies = res.dependencies;
            day.scan_errors = res.errors.len() + res.unread.len();
        }
        self.save_state()?;
        self.refresh_reports()?;
        output("findings", &self.state.findings.len().to_string());
        output("unresolved", &self.state.unresolved().count().to_string());
        Ok(())
    }

    fn ticket_cfg(&self) -> ticket::TicketCfg {
        ticket::TicketCfg {
            dry_run: self.opts.dry_run,
            max_new: self.opts.max_new_issues,
            tracker_repo: self.opts.tracker_repo.clone(),
            tracker_branch: self.opts.tracker_branch.clone(),
            report_dir: self.opts.report_dir.display().to_string(),
            // Who has written this tool's issues: the App, and before it the
            // owner's own token. The owner is who reviews its pull requests.
            authors: std::iter::once(identity::BOT_LOGIN.to_string())
                .chain(self.opts.fix_reviewers.iter().cloned())
                .chain(self.opts.fix_assignees.iter().cloned())
                .collect(),
        }
    }

    fn fix_cfg(&self) -> fix::FixCfg {
        fix::FixCfg {
            dry_run: self.opts.dry_run,
            auto_merge: self.opts.auto_merge,
            merge_without_checks: self.opts.merge_without_checks,
            reviewers: self.opts.fix_reviewers.clone(),
            assignees: self.opts.fix_assignees.clone(),
            packages: self.opts.fix_packages.clone(),
            max_repos: self.opts.max_fix_repos,
            max_attempts: self.opts.max_fix_attempts,
            max_groups_per_repo: self.opts.max_fix_groups,
            workdir: self.opts.workdir.clone().unwrap_or_else(|| {
                std::env::var("RUNNER_TEMP").map(|t| PathBuf::from(t).join("vuln-sentinel")).unwrap_or_else(|_| PathBuf::from(".vs-work"))
            }),
            branch: self.opts.fix_branch.clone(),
            close_legacy_prs: self.opts.close_legacy_prs,
            build_budget: fix::BUILD_BUDGET,
            max_go: self.opts.max_go_version.clone(),
            bot_authored_only: self.opts.auth_mode.as_deref() == Some("app"),
        }
    }

    async fn tickets(&mut self) -> Result<()> {
        let with_issues: HashSet<String> =
            self.repos().await?.into_iter().filter(|r| r.has_issues && !r.archived).map(|r| r.full_name).collect();
        let cfg = self.ticket_cfg();
        let st = ticket::sync(&self.gh, &mut self.state, &with_issues, &cfg).await?;
        tracing::info!("tickets: {st:?}");
        self.save_state()?;
        if let Err(e) = ticket::sync_tracker(&self.gh, &mut self.state, &cfg).await {
            tracing::warn!("tracker: {e:#}");
        }
        self.save_state()?;
        self.refresh_reports()
    }

    async fn fix(&mut self) -> Result<()> {
        self.fix_stage(fix::Stage::Both).await
    }

    async fn fix_stage(&mut self, stage: fix::Stage<'_>) -> Result<()> {
        let list = match stage {
            fix::Stage::Build(_) => {
                let names: BTreeSet<String> = self.state.unresolved().map(|t| t.finding.repo.clone()).collect();
                let names: Vec<String> = names.into_iter().collect();
                repos::named(&self.gh, &names, &self.filter()).await?
            }
            _ => self.repos().await?,
        };
        let repos: HashMap<String, repos::Repo> = list.into_iter().map(|r| (r.full_name.clone(), r)).collect();
        let cfg = self.fix_cfg();
        let st = fix::run_stage(&self.gh, &mut self.state, &repos, &cfg, stage).await?;
        tracing::info!("fix: {st:?}");
        if !self.opts.dry_run && !matches!(stage, fix::Stage::Build(_)) {
            summary("Fix results", &st.report);
        }
        // The push job keeps the state; what a fix job changed is thrown away.
        if !matches!(stage, fix::Stage::Build(_)) {
            self.save_state()?;
        }
        if st.errors > 0 {
            anyhow::bail!("{} repositories could not be fixed, proposed or sent for review; see the errors above", st.errors);
        }
        Ok(())
    }

    async fn verify(&mut self) -> Result<()> {
        let cfg = self.fix_cfg();
        let st = fix::advance_prs(&self.gh, &mut self.state, &cfg).await?;
        tracing::info!("advance PRs: {st:?}");
        // The App's own pull requests, also those no state remembers.
        if cfg.bot_authored_only {
            let repos = self.repos().await?;
            fix::tidy_prs(&self.gh, &repos, &cfg).await;
        }
        let targets: HashSet<String> = self.state.unresolved().map(|t| t.finding.repo.clone()).collect();
        if !targets.is_empty() {
            self.scan(Some(targets)).await?;
        }
        self.tickets().await
    }

    async fn archive(&mut self) -> Result<()> {
        let days = archive::archivable(&self.state);
        if self.opts.dry_run {
            tracing::info!("[dry-run] would archive {} days", days.len());
            return Ok(());
        }
        for d in &days {
            self.write_report(d)?;
            archive::archive_day(&mut self.state, d, &self.opts.report_dir, &self.opts.archive_dir, Utc::now())?;
            tracing::info!("archived {d}");
        }
        self.save_state()?;
        output("archived-dates", &days.join(","));
        Ok(())
    }

    async fn coverage(&mut self) -> Result<()> {
        if std::env::var("VS_AUTH_MODE").as_deref() == Ok("app") {
            anyhow::bail!("coverage compares the App against what a PAT sees; pass a PAT in --token and unset VS_AUTH_MODE=app");
        }
        let app_id = self.opts.app_id.clone().context("coverage needs --app-id (VS_APP_ID)")?;
        let key = self.opts.private_key()?;
        let jwt = app_auth::app_jwt(&app_id, &key, Utc::now().timestamp())?;
        let c = coverage::collect(&self.gh, &self.gh.with_token(jwt), &self.filter(), self.opts.concurrency).await?;
        let base = self.opts.report_dir.join(format!("coverage-{}", self.date));
        self.save_coverage(&c)?;
        println!(
            "App sees {} of {} scan targets; fixable {}, scan-only {}, not selected {}, not installed {} ({})",
            c.visible(),
            c.targets,
            c.count("fixable"),
            c.count("scan-only"),
            c.count("not selected"),
            c.count("not installed"),
            base.with_extension("md").display()
        );
        Ok(())
    }

    fn save_coverage(&self, c: &coverage::Coverage) -> Result<()> {
        if self.opts.dry_run {
            return Ok(());
        }
        let base = self.opts.report_dir.join(format!("coverage-{}", self.date));
        std::fs::create_dir_all(&self.opts.report_dir)?;
        std::fs::write(base.with_extension("md"), coverage::render(&self.date, c))?;
        std::fs::write(base.with_extension("json"), serde_json::to_string_pretty(c)?)?;
        Ok(())
    }

    /// Full pipeline, waiting a bounded time for fix PRs to merge.
    async fn run(&mut self) -> Result<()> {
        self.collect().await?;
        self.scan(None).await?;
        self.tickets().await?;
        let mut fixing = self.fix().await;
        self.tickets().await?;
        for round in 1..=self.opts.max_iterations {
            let pending = self.state.unresolved().filter(|t| t.status == state::Status::FixProposed).count();
            if self.state.unresolved().next().is_none() || pending == 0 || self.opts.dry_run {
                break;
            }
            tracing::info!("round {round}: waiting {} min for {pending} findings with fix PRs", self.opts.poll_minutes);
            tokio::time::sleep(std::time::Duration::from_secs(self.opts.poll_minutes * 60)).await;
            self.verify().await?;
            fixing = fixing.and(self.fix().await);
        }
        self.archive().await?;
        fixing
    }

    /// Re-render every non-archived day that has a report.
    fn refresh_reports(&self) -> Result<()> {
        let days: Vec<String> = self.state.days.iter().filter(|(_, d)| !d.archived).map(|(k, _)| k.clone()).collect();
        for d in days {
            self.write_report(&d)?;
        }
        Ok(())
    }
}

/// Add a section to the job summary when running inside GitHub Actions.
fn summary(title: &str, lines: &[String]) {
    if let Ok(p) = std::env::var("GITHUB_STEP_SUMMARY") {
        append_summary(Path::new(&p), title, lines);
    }
}

fn append_summary(path: &Path, title: &str, lines: &[String]) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().append(true).create(true).open(path) {
        let body = if lines.is_empty() { "- no upgrade results to report".to_string() } else { lines.join("\n") };
        let _ = writeln!(f, "### {title}\n\n{body}\n");
    }
}

/// Write a step output when running inside GitHub Actions.
pub fn output(key: &str, value: &str) {
    if let Ok(p) = std::env::var("GITHUB_OUTPUT") {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().append(true).create(true).open(p) {
            let _ = writeln!(f, "{key}={value}");
        }
    }
}

/// Run `state-sign` or `state-verify`, if that is the command.
fn signed_state_command(cli: &Cli) -> Result<bool> {
    let (Cmd::StateSign { run_id } | Cmd::StateVerify { run_id }) = cli.cmd else { return Ok(false) };
    let [repo] = cli.opts.repos.as_slice() else { anyhow::bail!("--repos must name exactly one repository") };
    let key = cli.opts.private_key()?;
    if matches!(cli.cmd, Cmd::StateSign { .. }) {
        signed_state::sign(&cli.opts.state_file, &key, repo, run_id, Utc::now().timestamp())?;
    } else {
        signed_state::verify(&cli.opts.state_file, &key, repo, run_id)?;
    }
    Ok(true)
}

fn go_version(s: &str) -> Result<String, String> {
    verify::go_numbers(s).map(|_| s.to_string()).ok_or_else(|| "not a Go version like 1.26 or 1.26.3".into())
}

/// One log entry on stderr. The Actions runner reads a line that starts with
/// `::`, or holds `##[`, as a command, and entries quote lock files and tools.
fn log_text(text: &str) -> String {
    let text = text.trim_end_matches('\n').replace('\r', "\n").replace("##[", "## [").replace('\n', "\n| ");
    format!("{text}\n")
}

struct Log;

impl std::io::Write for Log {
    // The log layer writes each entry in one call.
    fn write(&mut self, entry: &[u8]) -> std::io::Result<usize> {
        std::io::stderr().write_all(log_text(&String::from_utf8_lossy(entry)).as_bytes())?;
        Ok(entry.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::stderr().flush()
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match start().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprint!("{}", log_text(&format!("Error: {e:?}")));
            ExitCode::FAILURE
        }
    }
}

async fn start() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_writer(|| Log)
        .init();
    let cli = Cli::parse();
    if signed_state_command(&cli)? {
        return Ok(());
    }
    let token = cli
        .opts
        .token
        .clone()
        .or_else(|| std::env::var("GITHUB_TOKEN").ok())
        .filter(|t| !t.is_empty())
        .context("a GitHub token is required (--token, VS_TOKEN or GITHUB_TOKEN)")?;
    let http = reqwest::Client::builder()
        .user_agent(concat!("vuln-sentinel/", env!("CARGO_PKG_VERSION"), " (+https://github.com/dennislee928/vuln-sentinel)"))
        .timeout(std::time::Duration::from_secs(120))
        .build()?;
    let now = Utc::now();
    let date = cli.opts.date.unwrap_or_else(|| now.date_naive()).format("%Y-%m-%d").to_string();
    let state = State::load(&cli.opts.state_file)?;
    let mut app = App { gh: GitHub::new(http.clone(), token), http, date, now, state, opts: cli.opts, repos: None };

    if cli.cmd.writes_to_github() && !app.opts.dry_run {
        identity::require_bot_writer(&app.gh, app.opts.allow_user_writes).await?;
    }
    if matches!(cli.cmd, Cmd::CheckIdentity) {
        identity::require_bot_writer(&app.gh, false).await?;
        println!("the token belongs to {}; fix commits are authored and committed by it", identity::BOT_LOGIN);
        return Ok(());
    }
    app.purge_private(cli.cmd).await?;
    match cli.cmd {
        Cmd::Collect => app.collect().await?,
        Cmd::Scan => app.scan(None).await?,
        Cmd::Ticket => app.tickets().await?,
        Cmd::Fix => app.fix().await?,
        Cmd::FixBuild => {
            let dir = app.opts.bundle_dir.clone();
            app.fix_stage(fix::Stage::Build(&dir)).await?
        }
        Cmd::FixPush => {
            let dir = app.opts.bundle_dir.clone();
            app.fix_stage(fix::Stage::Push(&dir)).await?
        }
        Cmd::Verify => app.verify().await?,
        Cmd::Archive => app.archive().await?,
        Cmd::Run => app.run().await?,
        Cmd::Coverage => app.coverage().await?,
        Cmd::CheckIdentity => unreachable!("handled above"),
        Cmd::StateSign { .. } | Cmd::StateVerify { .. } => unreachable!("handled before a token is needed"),
    }
    Ok(())
}

#[cfg(test)]
mod e2e;

#[cfg(test)]
mod cli_tests {
    use super::*;

    #[tokio::test]
    async fn verify_looks_at_the_apps_pull_requests_without_any_state() {
        use crate::github::tests::{json_response, mock};
        let dir = tempfile::tempdir().unwrap();
        let (gh, finish) = mock(vec![json_response("[]", "")]);
        let mut app = app(dir.path(), &["verify", "--fix-reviewers", "owner"], gh);
        app.opts.auth_mode = Some("app".into());
        assert_eq!(app.ticket_cfg().authors, [identity::BOT_LOGIN, "owner"]);
        app.repos = Some(vec![repos::Repo {
            full_name: "o/r".into(),
            default_branch: "main".into(),
            archived: false,
            fork: false,
            private: false,
            has_issues: true,
            can_push: None,
        }]);
        app.verify().await.unwrap();
        assert!(finish()[0].starts_with("GET /repos/o/r/pulls?state=open"));
    }

    #[test]
    fn the_go_version_set_reaches_the_fixer() {
        let dir = tempfile::tempdir().unwrap();
        let gh = GitHub::new(reqwest::Client::new(), "t".into());
        assert_eq!(app(dir.path(), &["fix-push"], gh.clone()).fix_cfg().max_go, None);
        let set = app(dir.path(), &["fix-push", "--max-go-version", "1.26"], gh);
        assert_eq!(set.fix_cfg().max_go.as_deref(), Some("1.26"));
        assert!(Cli::try_parse_from(["vuln-sentinel", "fix-push", "--max-go-version", "stable"]).is_err());
    }

    #[test]
    fn a_log_entry_holds_no_workflow_command() {
        let entry = log_text("INFO a ##[error]x\n::error::y\r  ::add-mask::z\n");
        assert_eq!(entry, "INFO a ## [error]x\n| ::error::y\n|   ::add-mask::z\n");
    }

    #[test]
    fn user_writes_are_off_by_default_and_write_commands_are_guarded() {
        for mode in ["run", "fix", "fix-push", "verify", "ticket", "archive"] {
            let cli = Cli::try_parse_from(["vuln-sentinel", mode]).unwrap();
            assert!(!cli.opts.allow_user_writes);
            assert!(cli.cmd.writes_to_github(), "{mode}");
        }
        for mode in ["collect", "scan", "coverage", "fix-build", "check-identity"] {
            assert!(!Cli::try_parse_from(["vuln-sentinel", mode]).unwrap().cmd.writes_to_github(), "{mode}");
        }
        assert!(Cli::try_parse_from(["vuln-sentinel", "fix", "--allow-user-writes"]).unwrap().opts.allow_user_writes);
    }

    fn app(dir: &std::path::Path, args: &[&str], gh: GitHub) -> App {
        let path = |n: &str| dir.join(n).display().to_string();
        let mut argv = vec!["vuln-sentinel".to_string()];
        argv.extend(args.iter().map(|s| s.to_string()));
        for (flag, value) in [("--report-dir", "reports"), ("--archive-dir", "archive"), ("--state-file", "state/findings.json")] {
            argv.extend([flag.to_string(), path(value)]);
        }
        let opts = Cli::try_parse_from(argv).unwrap().opts;
        App { gh, http: reqwest::Client::new(), date: "2026-01-02".into(), now: Utc::now(), state: State::default(), opts, repos: None }
    }

    fn tracked(repo: &str) -> state::Tracked {
        serde_json::from_value(serde_json::json!({
            "finding": {"repo": repo, "file": "go.mod", "ecosystem": "Go", "package": "p", "version": "1.0.0",
                "vuln_id": "X", "aliases": [], "summary": "", "severity": null, "fixed": null, "new_today": false},
            "day": "2026-01-01", "status": "resolved", "first_seen": "2026-01-01T00:00:00Z", "last_seen": "2026-01-01T00:00:00Z",
            "resolved_at": null, "issue": null, "pr": null, "fix_attempts": 0, "note": null
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn what_could_not_be_read_stays_open() {
        use crate::github::tests::{json_response, mock};
        let dir = tempfile::tempdir().unwrap();
        let tree = |truncated: bool| {
            let blobs = r#"[{"type":"blob","path":"yarn.lock"}]"#;
            json_response(&format!(r#"{{"tree":{blobs},"truncated":{truncated}}}"#), "")
        };
        let file = |text: &str| format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len());
        // Unreadable file, truncated tree, then a readable file without the package.
        let pointer = "version https://git-lfs.github.com/spec/v1\noid sha256:4d\nsize 1\n";
        let (gh, finish) = mock(vec![tree(false), file(pointer), tree(true), file("# yarn lockfile v1\n"), tree(false), file("")]);
        let mut app = app(dir.path(), &["scan"], gh);
        app.repos = Some(vec![repos::Repo {
            full_name: "o/r".into(),
            default_branch: "main".into(),
            archived: false,
            fork: false,
            private: false,
            has_issues: true,
            can_push: None,
        }]);
        let mut open = tracked("o/r");
        open.status = state::Status::Open;
        open.finding.file = "yarn.lock".into();
        app.state.findings.insert(open.finding.key(), open);
        app.state.clean_scans.insert("o/r".into(), Utc::now());
        for unresolved in [1, 1, 0] {
            app.scan(None).await.unwrap();
            // Only a scan that read everything lets anything be closed.
            assert_eq!(app.state.clean_scans.contains_key("o/r"), unresolved == 0);
            assert_eq!(app.state.unresolved().count(), unresolved);
        }
        finish();
    }

    #[tokio::test]
    async fn requirements_left_unread_keep_a_scan_from_counting_as_clean() {
        use crate::github::tests::{json_response, mock_with};
        // (files, findings still unresolved, whether the scan is clean)
        type Case = (&'static [(&'static str, &'static str)], usize, bool);
        let cases: [Case; 15] = [
            (&[("requirements.txt", "-r base.txt\n")], 1, false),
            (&[("requirements.txt", "--constraint=pins.txt\n")], 1, false),
            (&[("requirements.txt", "-chttps://example.com/c.txt\n")], 1, false),
            (&[("requirements.txt", "--requirement \\\n base.txt\n")], 1, false),
            // Included by a file that is itself included.
            (&[("requirements.txt", "-r requirements-dev.txt\n"), ("requirements-dev.txt", "-r base.txt\n")], 1, false),
            // Every included file is read for itself.
            (&[("requirements.txt", "-r ./requirements-dev.txt # tools\n"), ("requirements-dev.txt", "-c requirements.txt\n")], 0, true),
            (&[("sub/requirements.txt", "-r ../requirements.txt\n"), ("requirements.txt", "")], 0, true),
            // A line left out may be the package; what the file does name is read.
            (&[("requirements.txt", "vendor/p-1.0.tar.gz\n")], 0, false),
            (&[("requirements.txt", "./vendor/p-1.0.tar.gz\n")], 0, false),
            (&[("requirements.txt", "p @ https://example.com/p-1.0.tar.gz\n")], 0, false),
            (&[("requirements.txt", "-e git+https://example.com/p.git#egg=p\n")], 0, false),
            (&[("requirements.txt", "-e vendor/p\n")], 0, false),
            (&[("requirements.txt", "p @ file:./vendor/p\n")], 0, false),
            (&[("requirements.txt", "-e .[dev]\n")], 0, true),
            (&[("requirements.txt", "-e .\n--index-url https://example.com/simple\n")], 0, true),
        ];
        for (files, unresolved, clean) in cases {
            let dir = tempfile::tempdir().unwrap();
            let (gh, _finish) = mock_with(move |request| {
                if request.starts_with("GET /repos/o/r/git/trees/") {
                    let blobs: Vec<_> = files.iter().map(|(p, _)| serde_json::json!({"type": "blob", "path": p})).collect();
                    return json_response(&serde_json::json!({"tree": blobs}).to_string(), "");
                }
                let found = files.iter().find(|(p, _)| request.starts_with(&format!("GET /repos/o/r/contents/{p}?")));
                let text = found.unwrap_or_else(|| panic!("{request}")).1;
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len())
            });
            let mut app = app(dir.path(), &["scan"], gh);
            app.repos = Some(vec![repos::Repo {
                full_name: "o/r".into(),
                default_branch: "main".into(),
                archived: false,
                fork: false,
                private: false,
                has_issues: true,
                can_push: None,
            }]);
            let mut open = tracked("o/r");
            open.status = state::Status::Open;
            open.finding.file = files[0].0.into();
            app.state.findings.insert(open.finding.key(), open);
            app.state.clean_scans.insert("o/r".into(), Utc::now());
            app.scan(None).await.unwrap();
            let got = (app.state.unresolved().count(), app.state.clean_scans.contains_key("o/r"));
            assert_eq!(got, (unresolved, clean), "{files:?}");
        }
    }

    #[tokio::test]
    async fn packages_named_without_an_exact_version_are_recorded() {
        use crate::github::tests::{json_response, mock};
        let dir = tempfile::tempdir().unwrap();
        let text = "Ranged_One>=1.0,<=1.0\nwild==1.*\ncapped<=1.0 # why\nbare\nsplit\\\n==1.0\nexact==1.0\n-r requirements.txt\n";
        let tree = json_response(r#"{"tree":[{"type":"blob","path":"requirements.txt"}]}"#, "");
        let file = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len());
        // The last answer is OSV's: nothing is known about the exact pin.
        let (mut gh, finish) = mock(vec![tree, file, json_response(r#"{"results":[{},{}]}"#, "")]);
        gh.osv = Some(gh.api_base());
        let mut app = app(dir.path(), &["scan"], gh);
        app.repos = Some(vec![repos::Repo {
            full_name: "o/r".into(),
            default_branch: "main".into(),
            archived: false,
            fork: false,
            private: false,
            has_issues: true,
            can_push: None,
        }]);
        app.scan(None).await.unwrap();
        assert_eq!(finish().len(), 3);
        let saved = serde_json::to_value(&app.state).unwrap();
        assert!(app.state.clean_scans.contains_key("o/r"), "{saved}");
        assert_eq!(saved["unpinned"]["o/r"], serde_json::json!(["bare", "capped", "ranged-one", "split", "wild"]), "{saved}");
    }

    #[tokio::test]
    async fn a_renamed_file_that_cannot_be_read_stays_open() {
        use crate::github::tests::{json_response, mock};
        let tree = |paths: &[String]| {
            let blobs: Vec<_> = paths.iter().map(|p| serde_json::json!({"type": "blob", "path": p})).collect();
            json_response(&serde_json::json!({"tree": blobs}).to_string(), "")
        };
        let file = |text: &str| format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len());
        let pointer = "version https://git-lfs.github.com/spec/v1\noid sha256:4d\nsize 1\n";
        // Moved and unreadable; then moved past the file limit; then truly gone.
        let moved = vec![tree(&["sub/yarn.lock".into()]), file(pointer)];
        let mut many: Vec<String> = (0..60).map(|i| format!("{i}/package-lock.json")).collect();
        many.push("z/yarn.lock".into());
        let mut capped = vec![tree(&many)];
        capped.extend(std::iter::repeat_n(file("{}"), 60));
        let gone = vec![tree(&[])];
        for (responses, unresolved) in [(moved, 1), (capped, 1), (gone, 0)] {
            let dir = tempfile::tempdir().unwrap();
            let (gh, finish) = mock(responses);
            let mut app = app(dir.path(), &["scan"], gh);
            app.repos = Some(vec![repos::Repo {
                full_name: "o/r".into(),
                default_branch: "main".into(),
                archived: false,
                fork: false,
                private: false,
                has_issues: true,
                can_push: None,
            }]);
            let mut open = tracked("o/r");
            open.status = state::Status::Open;
            open.finding.file = "yarn.lock".into();
            app.state.findings.insert(open.finding.key(), open);
            app.scan(None).await.unwrap();
            assert_eq!(app.state.unresolved().count(), unresolved);
            finish();
        }
    }

    #[tokio::test]
    async fn the_fix_job_looks_repositories_up_one_by_one() {
        use crate::github::tests::{json_response, mock};
        let dir = tempfile::tempdir().unwrap();
        let (gh, finish) = mock(vec![json_response(r#"{"full_name":"o/r","private":false,"visibility":"public"}"#, "")]);
        let mut app = app(dir.path(), &["fix-build", "--dry-run"], gh);
        let mut open = tracked("o/r");
        open.status = state::Status::Open;
        open.finding.fixed = Some("1.0.1".into());
        app.state.findings.insert(open.finding.key(), open);
        app.fix_stage(fix::Stage::Build(dir.path())).await.unwrap();
        // A read-only token cannot list what an installation reaches.
        let requests = finish();
        assert!(requests.len() == 1 && requests[0].starts_with("GET /repos/o/r "), "{requests:?}");
        assert!(!app.opts.state_file.exists());
    }

    #[tokio::test]
    async fn a_dry_run_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("reports")).unwrap();
        std::fs::write(dir.path().join("reports/2026-01-01.md"), "kept").unwrap();
        let (gh, finish) = crate::github::tests::mock(vec![]);
        let mut app = app(dir.path(), &["archive", "--dry-run"], gh);
        app.state.days.entry("2026-01-01".into()).or_default().repos_scanned = 1;
        app.archive().await.unwrap();
        app.save_state().unwrap();
        app.write_report("2026-01-01").unwrap();
        assert!(!dir.path().join("archive").exists() && !dir.path().join("state").exists());
        assert_eq!(std::fs::read_to_string(dir.path().join("reports/2026-01-01.md")).unwrap(), "kept");
        assert!(finish().is_empty());
    }

    #[tokio::test]
    async fn a_repository_that_turned_private_disappears_everywhere() {
        use crate::github::tests::{json_response, mock};
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("reports")).unwrap();
        std::fs::write(dir.path().join("reports/2026-01-01.md"), "| `me/secret` |\n| other |\n").unwrap();
        let tracker = json_response(r#"{"body":"- [ ] `me/secret` pkg\n- total\n"}"#, "");
        let (gh, finish) = mock(vec![
            tracker,
            json_response(r#"{"body":"- `me/secret` pkg\n"}"#, ""),
            json_response(r#"{"private":true}"#, ""),
            json_response(r#"{"body":"- `me/secret` pkg\n- total\n"}"#, ""),
            json_response("{}", ""),
            json_response(r#"{"body":"- `me/secret` pkg\n"}"#, ""),
            json_response("{}", ""),
        ]);
        let mut app = app(dir.path(), &["ticket", "--tracker-repo", "me/ops"], gh);
        app.state.tracker_issue = Some(8);
        app.state.findings.insert("me/secret:x".into(), tracked("me/secret"));
        app.state.days.entry("2026-01-01".into()).or_default().tracker_issue = Some(7);
        app.purge_private(Cmd::Ticket).await.unwrap();
        assert!(app.state.findings.is_empty());
        for f in ["reports/2026-01-01.md", "state/findings.json"] {
            assert!(!std::fs::read_to_string(dir.path().join(f)).unwrap().contains("secret"), "{f}");
        }
        let requests = finish();
        assert!(requests[4].starts_with("PATCH /repos/me/ops/issues/7 "), "{}", requests[4]);
        assert!(!requests[4].contains("secret"));
        assert!(requests[6].starts_with("PATCH /repos/me/ops/issues/8 "), "{}", requests[6]);
    }

    #[tokio::test]
    async fn read_only_and_dry_runs_never_write_to_a_tracker() {
        use crate::github::tests::{json_response, mock};
        for (args, cmd) in [
            (vec!["scan"], Cmd::Scan),
            (vec!["collect"], Cmd::Collect),
            (vec!["coverage"], Cmd::Coverage),
            (vec!["ticket", "--dry-run"], Cmd::Ticket),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (gh, finish) = mock(vec![json_response(r#"{"private":true}"#, "")]);
            let mut args = args;
            args.extend(["--tracker-repo", "me/ops"]);
            let mut app = app(dir.path(), &args, gh);
            app.state.findings.insert("me/secret:x".into(), tracked("me/secret"));
            app.state.days.entry("2026-01-01".into()).or_default().tracker_issue = Some(7);
            app.purge_private(cmd).await.unwrap();
            assert_eq!(finish().len(), 1, "{args:?}");
        }
    }

    #[test]
    fn dry_runs_save_no_collection_or_coverage() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = app(dir.path(), &["collect", "--dry-run"], GitHub::new(reqwest::Client::new(), String::new()));
        app.save_collection(&Collection::default()).unwrap();
        app.save_coverage(&coverage::Coverage { targets: 0, installations: vec![], rows: vec![] }).unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn dry_runs_in_workflows_get_no_write_token_and_publish_nothing() {
        let action = include_str!("../action.yml");
        assert!(action.contains("inputs.commit-results == 'true' && inputs.dry-run != 'true'"));
        for (workflow, dry) in [
            (include_str!("../.github/workflows/fix-bot.yml"), "env.DRY_RUN != 'true'"),
            (include_str!("../.github/workflows/rollout-stage.yml"), "inputs.phase != 'scan'"),
        ] {
            assert!(!workflow.lines().any(|l| l.trim_start().starts_with("permission-") && l.trim_end().ends_with(": write")));
            for step in workflow.split("\n      - ").filter(|s| s.contains("actions/upload-artifact")) {
                assert!(step.contains(dry), "{step}");
            }
        }
    }

    #[test]
    fn the_action_verifies_the_downloaded_binary() {
        let action = include_str!("../action.yml");
        let check = action.find("\"${sha[@]}\" -c -").expect("checksum verification");
        assert!(check < action.find("tar -xzf").unwrap());
    }

    #[test]
    fn auto_merge_is_off_in_the_action() {
        let action = include_str!("../action.yml");
        let input = action.split("\n  auto-merge:").nth(1).unwrap();
        assert!(input.split("default:").nth(1).unwrap().trim_start().starts_with("\"false\""));
    }

    #[test]
    fn auto_merge_requires_explicit_opt_in() {
        for mode in ["run", "fix", "verify"] {
            assert!(!Cli::try_parse_from(["vuln-sentinel", mode]).unwrap().opts.auto_merge);
            assert!(!Cli::try_parse_from(["vuln-sentinel", mode, "--merge-without-checks"]).unwrap().opts.auto_merge);
            assert!(Cli::try_parse_from(["vuln-sentinel", mode, "--auto-merge", "true"]).unwrap().opts.auto_merge);
        }
    }

    #[test]
    fn the_job_summary_gets_the_results() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("summary");
        append_summary(&path, "Fix results", &["- a".into(), "- b".into()]);
        append_summary(&path, "Fix results", &[]);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text, "### Fix results\n\n- a\n- b\n\n### Fix results\n\n- no upgrade results to report\n\n");
    }
}
