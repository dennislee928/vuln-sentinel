//! What the fix job hands to the push job. The push job treats it as untrusted:
//! the fix job runs repository code, which can write anything here.
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const MAX_INDEX: u64 = 1 << 20;
const MAX_FILE: u64 = 20 << 20;
pub(crate) const MAX_TOTAL: u64 = 60 << 20;
pub(crate) const MAX_FILES: usize = 500;

/// The manifest and lock file changes of one package upgrade (`None` = deleted).
#[derive(Debug, Default)]
pub struct Step {
    pub key: String,
    pub line: String,
    pub file: String,
    pub files: Vec<(String, Option<Vec<u8>>)>,
}

#[derive(Debug, Default)]
pub struct Bundle {
    /// Commit of the default branch the upgrades were made on.
    pub base_sha: String,
    pub steps: Vec<Step>,
    /// Why upgrades failed, by (group, line, file). It is output of repository
    /// tools, so it is never written to disk for the push job to publish.
    pub why: BTreeMap<(String, String, String), String>,
    /// Upgrades, by (group, line, file), that the fix job stopped before it was
    /// done with them.
    pub unfinished: Vec<(String, String, String)>,
}

#[derive(Serialize, Deserialize)]
struct Index {
    repo: String,
    base_sha: String,
    steps: Vec<IndexStep>,
    #[serde(default)]
    unfinished: Vec<(String, String, String)>,
}

#[derive(Serialize, Deserialize)]
struct IndexStep {
    key: String,
    line: String,
    file: String,
    /// (path in the repository, number of the file holding the content)
    files: Vec<(String, Option<usize>)>,
}

fn repo_dir(dir: &Path, repo: &str) -> PathBuf {
    dir.join(repo.replace('/', "__"))
}

/// Contents of a regular file of at most `max` bytes; links are refused.
fn read_plain(path: &Path, max: u64) -> Result<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path).with_context(|| format!("{}", path.display()))?;
    if !meta.is_file() || meta.len() > max {
        bail!("{}: not a regular file of at most {max} bytes", path.display());
    }
    Ok(std::fs::read(path)?)
}

impl Bundle {
    /// Whether `files` more would still be read back.
    pub fn has_room(&self, files: &[(String, Option<Vec<u8>>)]) -> bool {
        let all = || self.steps.iter().flat_map(|s| &s.files).chain(files);
        let bytes: usize = all().filter_map(|(_, c)| c.as_ref()).map(Vec::len).sum();
        all().count() <= MAX_FILES && bytes as u64 <= MAX_TOTAL
    }

    pub fn write(&self, dir: &Path, repo: &str) -> Result<()> {
        let dir = repo_dir(dir, repo);
        std::fs::create_dir_all(&dir)?;
        let mut next = 0;
        let mut steps = Vec::new();
        for s in &self.steps {
            let mut files = Vec::new();
            for (path, content) in &s.files {
                let blob = match content {
                    Some(bytes) => {
                        next += 1;
                        std::fs::write(dir.join(format!("{next}.blob")), bytes)?;
                        Some(next)
                    }
                    None => None,
                };
                files.push((path.clone(), blob));
            }
            steps.push(IndexStep { key: s.key.clone(), line: s.line.clone(), file: s.file.clone(), files });
        }
        let index = Index { repo: repo.to_string(), base_sha: self.base_sha.clone(), steps, unfinished: self.unfinished.clone() };
        std::fs::write(dir.join("bundle.json"), serde_json::to_vec(&index)?)?;
        Ok(())
    }

    /// Read the bundle for `repo`. Blob names come from numbers, never from text
    /// in the bundle, and sizes and counts are bounded.
    pub fn read(dir: &Path, repo: &str) -> Result<Bundle> {
        let dir = repo_dir(dir, repo);
        let index = read_plain(&dir.join("bundle.json"), MAX_INDEX).context("no usable bundle from the fix job")?;
        let index: Index = serde_json::from_slice(&index)?;
        if index.repo != repo {
            bail!("the bundle is for another repository");
        }
        let (mut total, mut count) = (0u64, 0usize);
        let mut steps = Vec::new();
        for s in index.steps {
            let mut files = Vec::new();
            for (path, blob) in s.files {
                count += 1;
                let content = match blob {
                    Some(n) => {
                        let bytes = read_plain(&dir.join(format!("{n}.blob")), MAX_FILE)?;
                        total += bytes.len() as u64;
                        Some(bytes)
                    }
                    None => None,
                };
                if count > MAX_FILES || total > MAX_TOTAL {
                    bail!("the bundle is too large");
                }
                files.push((path, content));
            }
            steps.push(Step { key: s.key, line: s.line, file: s.file, files });
        }
        Ok(Bundle { base_sha: index.base_sha, steps, why: BTreeMap::new(), unfinished: index.unfinished })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle(bytes: usize) -> Bundle {
        let files = vec![("requirements.txt".to_string(), Some(vec![b'a'; bytes])), ("go.sum".to_string(), None)];
        let step = Step { key: "k".into(), line: "1".into(), file: "requirements.txt".into(), files };
        Bundle { base_sha: "abc".into(), steps: vec![step], why: BTreeMap::new(), unfinished: Vec::new() }
    }

    #[test]
    fn round_trip_and_refusals() {
        let dir = tempfile::tempdir().unwrap();
        bundle(3).write(dir.path(), "o/r").unwrap();
        let back = Bundle::read(dir.path(), "o/r").unwrap();
        assert_eq!((back.base_sha.as_str(), &back.steps[0].files), ("abc", &bundle(3).steps[0].files));
        assert!(Bundle::read(dir.path(), "o/other").is_err(), "no bundle for this repository");
        std::fs::rename(dir.path().join("o__r"), dir.path().join("o__other")).unwrap();
        assert!(Bundle::read(dir.path(), "o/other").is_err(), "a bundle made for another repository");
        std::fs::rename(dir.path().join("o__other"), dir.path().join("o__r")).unwrap();

        // A link in place of a file is not followed.
        let blob = dir.path().join("o__r/1.blob");
        std::fs::remove_file(&blob).unwrap();
        std::fs::write(dir.path().join("secret"), "s").unwrap();
        std::os::unix::fs::symlink(dir.path().join("secret"), &blob).unwrap();
        assert!(Bundle::read(dir.path(), "o/r").is_err());

        bundle(MAX_FILE as usize + 1).write(dir.path(), "o/big").unwrap();
        assert!(Bundle::read(dir.path(), "o/big").is_err());
    }

    #[test]
    fn the_number_of_files_is_limited() {
        let dir = tempfile::tempdir().unwrap();
        let mut many = bundle(1);
        many.steps[0].files = (0..=MAX_FILES).map(|i| (format!("{i}/requirements.txt"), None)).collect();
        many.write(dir.path(), "o/r").unwrap();
        assert!(Bundle::read(dir.path(), "o/r").is_err());
        many.steps[0].files.pop();
        many.write(dir.path(), "o/r").unwrap();
        assert!(Bundle::read(dir.path(), "o/r").is_ok());
    }

    #[test]
    fn the_total_size_is_limited() {
        let dir = tempfile::tempdir().unwrap();
        bundle(MAX_FILE as usize).write(dir.path(), "o/r").unwrap();
        // One file named again and again: each read counts.
        let index = dir.path().join("o__r/bundle.json");
        let named = |times: usize| {
            let files = vec![r#"["requirements.txt",1]"#; times].join(",");
            format!(r#"{{"repo":"o/r","base_sha":"abc","steps":[{{"key":"k","line":"1","file":"requirements.txt","files":[{files}]}}]}}"#)
        };
        let fits = (MAX_TOTAL / MAX_FILE) as usize;
        std::fs::write(&index, named(fits)).unwrap();
        assert!(Bundle::read(dir.path(), "o/r").is_ok());
        std::fs::write(&index, named(fits + 1)).unwrap();
        assert!(Bundle::read(dir.path(), "o/r").is_err());
    }
}
