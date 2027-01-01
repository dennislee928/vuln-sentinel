//! Write identity: GitHub writes (issues, branches, PRs, reviews, merges) must be
//! made as the vuln-sentinel-fix-bot[bot] App installation, never as a person.
//!
//! Only an App installation token can list `/installation/repositories`; user
//! tokens (PATs, OAuth, `gh auth token`) get 401/403. That makes the check
//! independent of `VS_AUTH_MODE`, which is just an environment variable.
use crate::github::GitHub;
use anyhow::Result;

pub const BOT_LOGIN: &str = "vuln-sentinel-fix-bot[bot]";

/// Fail unless `gh` holds an App installation token. `allow_user_writes` is an
/// explicit opt-out for PAT users of the published action; the daily bot never sets it.
pub async fn require_bot_writer(gh: &GitHub, allow_user_writes: bool) -> Result<()> {
    match gh.get::<serde_json::Value>("/installation/repositories?per_page=1").await {
        // Other apps have installation tokens too, the Actions GITHUB_TOKEN among them.
        Ok(_) => {
            let login = gh.graphql("query { viewer { login } }", serde_json::json!({})).await.map(|v| v["viewer"]["login"].clone());
            let slug = BOT_LOGIN.trim_end_matches("[bot]");
            match login {
                Ok(l) if l == BOT_LOGIN || l == slug => Ok(()),
                _ if allow_user_writes => {
                    tracing::warn!("writing to GitHub as another identity than {BOT_LOGIN} (--allow-user-writes)");
                    Ok(())
                }
                Ok(l) => anyhow::bail!("refusing to write to GitHub: the token belongs to {l}, not to {BOT_LOGIN}"),
                Err(e) => Err(e.context("refusing to write to GitHub: cannot tell whose token this is")),
            }
        }
        Err(e) if allow_user_writes => {
            tracing::warn!("writing to GitHub with a user token (--allow-user-writes); writes will not be attributed to {BOT_LOGIN}: {e:#}");
            Ok(())
        }
        Err(e) => anyhow::bail!(
            "refusing to write to GitHub: the token is not a GitHub App installation token, so writes would be made as a person instead of {BOT_LOGIN}. \
             Mint an installation token (actions/create-github-app-token) or use --dry-run. ({e:#})"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::github::tests::{json_response, mock};

    fn status(code: &str) -> String {
        format!("HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}")
    }

    #[tokio::test]
    async fn only_this_app_may_write() {
        let listing = || json_response(r#"{"total_count":1,"repositories":[]}"#, "");
        let viewer = |login: &str| json_response(&format!(r#"{{"data":{{"viewer":{{"login":"{login}"}}}}}}"#), "");
        let (gh, finish) = mock(vec![
            listing(),
            viewer(BOT_LOGIN),
            listing(),
            viewer("github-actions[bot]"),
            status("401 Unauthorized"),
            status("403 Forbidden"),
            status("403 Forbidden"),
        ]);
        require_bot_writer(&gh, false).await.unwrap();
        let e = require_bot_writer(&gh, false).await.unwrap_err().to_string();
        assert!(e.contains("belongs to") && e.contains("github-actions"), "{e}");
        let e = require_bot_writer(&gh, false).await.unwrap_err().to_string();
        assert!(e.contains("not a GitHub App installation token") && e.contains(BOT_LOGIN), "{e}");
        assert!(require_bot_writer(&gh, false).await.is_err());
        require_bot_writer(&gh, true).await.unwrap();
        assert_eq!(finish().len(), 7);
    }
}
