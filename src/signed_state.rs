//! The state one run hands to the next travels as a run artifact, which any job
//! of a run can write, the job that runs repository code included. The push job
//! signs it and the next run refuses what does not verify.
//!
//! The key is derived from the App private key, so there is no new secret to
//! set, and only jobs that already hold that key can sign.
use anyhow::{bail, ensure, Context, Result};
use ring::{digest, hmac};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Keeps this key apart from every other use of the App key.
const CONTEXT: &[u8] = b"vuln-sentinel state signing v1";

#[derive(Serialize, Deserialize)]
struct Signature {
    repo: String,
    /// Run that wrote the state; GitHub's run ids only grow.
    run_id: u64,
    signed_at: i64,
    mac: String,
}

fn key(pem: &str) -> Result<hmac::Key> {
    let der = crate::app_auth::private_key_der(pem)?;
    let derived = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &der), CONTEXT);
    Ok(hmac::Key::new(hmac::HMAC_SHA256, derived.as_ref()))
}

/// Everything the signature binds. A repository name holds no line break.
fn message(repo: &str, run_id: u64, signed_at: i64, state: &[u8]) -> Vec<u8> {
    let mut m = format!("{}\n{run_id}\n{signed_at}\n", repo.to_ascii_lowercase()).into_bytes();
    m.extend_from_slice(digest::digest(&digest::SHA256, state).as_ref());
    m
}

fn signature_file(state_file: &Path) -> std::path::PathBuf {
    state_file.with_extension("sig")
}

pub fn sign(state_file: &Path, pem: &str, repo: &str, run_id: u64, now: i64) -> Result<()> {
    let state = std::fs::read(state_file).with_context(|| format!("reading {}", state_file.display()))?;
    let mac = hmac::sign(&key(pem)?, &message(repo, run_id, now, &state));
    let mac = mac.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    let signature = Signature { repo: repo.into(), run_id, signed_at: now, mac };
    Ok(std::fs::write(signature_file(state_file), serde_json::to_vec(&signature)?)?)
}

/// Accept the state only if it was signed for `repo` by run `run_id`, the run
/// the caller took it from: a copy from another run is an older or a foreign one.
pub fn verify(state_file: &Path, pem: &str, repo: &str, run_id: u64) -> Result<()> {
    let state = std::fs::read(state_file).context("no state file")?;
    let signature: Signature =
        serde_json::from_slice(&std::fs::read(signature_file(state_file)).context("no signature")?).context("unreadable signature")?;
    ensure!(signature.repo.eq_ignore_ascii_case(repo), "signed for another repository");
    ensure!(signature.run_id == run_id, "signed by run {}, found in run {run_id}", signature.run_id);
    let hex = &signature.mac;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("the signature is not a SHA-256 MAC");
    }
    let mac = (0..32).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)).collect::<Result<Vec<_>, _>>()?;
    hmac::verify(&key(pem)?, &message(repo, run_id, signature.signed_at, &state), &mac)
        .map_err(|_| anyhow::anyhow!("the signature does not match"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Not a usable key: only its bytes matter here.
    fn pem(fill: &str) -> String {
        format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", fill.repeat(16))
    }

    #[test]
    fn only_this_repository_and_run_verify_an_unchanged_state() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("findings.json");
        let (ours, theirs) = (pem("QUFB"), pem("QkJC"));
        std::fs::write(&state, "{}").unwrap();
        assert!(verify(&state, &ours, "o/r", 7).is_err(), "unsigned state");

        sign(&state, &ours, "o/r", 7, 1000).unwrap();
        verify(&state, &ours, "O/R", 7).unwrap();
        let refusal = |repo, run| verify(&state, &ours, repo, run).unwrap_err().to_string();
        assert_eq!(refusal("o/other", 7), "signed for another repository");
        assert_eq!(refusal("other/r", 7), "signed for another repository");
        assert_eq!(refusal("o/r", 8), "signed by run 7, found in run 8", "an older copy in a newer run");
        assert!(verify(&state, &theirs, "o/r", 7).is_err(), "another key");

        // Rewriting what the signature file says does not help.
        let signature = signature_file(&state);
        let text = std::fs::read_to_string(&signature).unwrap();
        for (from, to, repo, run) in
            [("\"run_id\":7", "\"run_id\":8", "o/r", 8), ("o/r", "o/x", "o/x", 7), ("\"signed_at\":1000", "\"signed_at\":2000", "o/r", 7)]
        {
            std::fs::write(&signature, text.replace(from, to)).unwrap();
            assert!(verify(&state, &ours, repo, run).is_err(), "{to}");
        }
        std::fs::write(&signature, &text).unwrap();
        std::fs::write(&state, "{ }").unwrap();
        assert!(verify(&state, &ours, "o/r", 7).is_err(), "changed state");
    }
}
