use anyhow::{bail, Context, Result};
use reqwest::{header, Method, RequestBuilder, Response, StatusCode};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::time::Duration;

const API: &str = "https://api.github.com";

/// Thin GitHub REST/GraphQL client with pagination and rate-limit backoff.
#[derive(Clone)]
pub struct GitHub {
    http: reqwest::Client,
    token: String,
    #[cfg(test)]
    api: Option<String>,
    /// Test double for github.com git and for OSV.
    #[cfg(test)]
    pub(crate) git: Option<String>,
    #[cfg(test)]
    pub(crate) osv: Option<String>,
    /// Test double for the npm registry and the crates.io index.
    #[cfg(test)]
    pub(crate) registry: Option<String>,
}

impl GitHub {
    pub fn new(http: reqwest::Client, token: String) -> Self {
        GitHub {
            http,
            token,
            #[cfg(test)]
            api: None,
            #[cfg(test)]
            git: None,
            #[cfg(test)]
            osv: None,
            #[cfg(test)]
            registry: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn api_base(&self) -> String {
        self.api.clone().unwrap_or_default()
    }

    /// Where a repository is cloned from and pushed to. Never carries the token.
    pub fn git_url(&self, repo: &str) -> String {
        #[cfg(test)]
        if let Some(base) = &self.git {
            return format!("{base}/{repo}.git");
        }
        format!("https://github.com/{repo}.git")
    }

    pub fn osv_api(&self) -> &str {
        #[cfg(test)]
        if let Some(base) = &self.osv {
            return base;
        }
        "https://api.osv.dev"
    }

    pub fn npm_registry(&self) -> String {
        self.registry_or(crate::verify::NPM_REGISTRY)
    }

    pub fn crates_index(&self) -> String {
        self.registry_or("https://index.crates.io")
    }

    fn registry_or(&self, real: &str) -> String {
        // A test that names no registry reaches none.
        #[cfg(test)]
        let real = {
            let _ = real;
            self.registry.as_deref().unwrap_or("http://127.0.0.1:9")
        };
        real.to_string()
    }

    /// GET from a public registry, which is never shown the token. `None` if it
    /// has no such thing; an error if it could not be asked.
    pub async fn public_get(&self, url: &str) -> Result<Option<String>> {
        let mut tries = 0;
        loop {
            tries += 1;
            let sent = async {
                let r = self.http.get(url).timeout(Duration::from_secs(30)).send().await?;
                match r.status() {
                    StatusCode::NOT_FOUND => Ok(None),
                    s if s.is_success() => Ok(Some(r.text().await?)),
                    s => bail!("HTTP {s}"),
                }
            };
            match sent.await {
                Ok(found) => return Ok(found),
                Err(e) if tries == 3 => return Err(e),
                Err(_) => tokio::time::sleep(Duration::from_millis(if cfg!(test) { 1 } else { 2000 })).await,
            }
        }
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    fn req(&self, method: Method, path: &str) -> RequestBuilder {
        let api = API;
        #[cfg(test)]
        let api = self.api.as_deref().unwrap_or(api);
        let url = if path.starts_with("http") { path.to_string() } else { format!("{api}{path}") };
        self.http
            .request(method, url)
            .bearer_auth(&self.token)
            .header(header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
    }

    /// Send with retries on secondary rate limits / transient errors.
    async fn send(&self, method: Method, path: &str, body: Option<&Value>, accept: Option<&str>) -> Result<Response> {
        let mut delay = Duration::from_secs(5);
        for attempt in 0..6 {
            let mut rb = self.req(method.clone(), path);
            if let Some(a) = accept {
                rb = rb.header(header::ACCEPT, a);
            }
            if let Some(b) = body {
                rb = rb.json(b);
            }
            let resp = match rb.send().await {
                Ok(r) => r,
                Err(e) if attempt < 5 => {
                    tracing::warn!("github request failed ({}); retrying", if e.is_timeout() { "timeout" } else { "connection" });
                    tokio::time::sleep(delay).await;
                    delay *= 2;
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let s = resp.status();
            let limited = s == StatusCode::TOO_MANY_REQUESTS
                || (s == StatusCode::FORBIDDEN && resp.headers().get("x-ratelimit-remaining").map(|v| v == "0").unwrap_or(false))
                || (s == StatusCode::FORBIDDEN && resp.headers().contains_key(header::RETRY_AFTER));
            if (limited || s.is_server_error()) && attempt < 5 {
                let wait = resp
                    .headers()
                    .get(header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok())
                    .map(Duration::from_secs)
                    .or_else(|| {
                        let reset = resp.headers().get("x-ratelimit-reset")?.to_str().ok()?.parse::<i64>().ok()?;
                        let secs = (reset - chrono::Utc::now().timestamp()).clamp(1, 900);
                        Some(Duration::from_secs(secs as u64))
                    })
                    .unwrap_or(delay);
                tracing::warn!("github: {s}; backing off {wait:?}");
                tokio::time::sleep(wait).await;
                delay *= 2;
                continue;
            }
            return Ok(resp);
        }
        unreachable!()
    }

    async fn check(resp: Response, what: &str) -> Result<Response> {
        if resp.status().is_success() {
            return Ok(resp);
        }
        let s = resp.status();
        let t = resp.text().await.unwrap_or_default();
        bail!("{what}: HTTP {s}: {}", t.chars().take(300).collect::<String>())
    }

    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let r = self.send(Method::GET, path, None, None).await?;
        Ok(Self::check(r, path).await?.json().await?)
    }

    /// GET returning `None` for what does not exist: 404, a deleted issue (410),
    /// or an empty repository (409).
    pub async fn get_opt<T: DeserializeOwned>(&self, path: &str) -> Result<Option<T>> {
        let r = self.send(Method::GET, path, None, None).await?;
        if [StatusCode::NOT_FOUND, StatusCode::GONE, StatusCode::CONFLICT].contains(&r.status()) {
            return Ok(None);
        }
        Ok(Some(Self::check(r, path).await?.json().await?))
    }

    /// Raw file contents at `ref`, or `None` if missing.
    pub async fn raw_file(&self, repo: &str, path: &str, git_ref: &str) -> Result<Option<String>> {
        let p = format!("/repos/{repo}/contents/{}?ref={}", encode_path(path), encode_ref(git_ref));
        let r = self.send(Method::GET, &p, None, Some("application/vnd.github.raw+json")).await?;
        if r.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        Ok(Some(Self::check(r, &p).await?.text().await?))
    }

    /// GET all pages following `Link: rel="next"`. `pick` extracts the array
    /// from envelope responses (e.g. search results); default is the body itself.
    /// Stops quietly after `max_pages`; use [`GitHub::paginate_all`] when a
    /// partial list would be wrong.
    pub async fn paginate(&self, path: &str, pick: Option<&str>, max_pages: usize) -> Result<Vec<Value>> {
        Ok(self.paginate_inner(path, pick, max_pages).await?.items)
    }

    /// Like [`GitHub::paginate`], but fails instead of returning a partial list:
    /// when `max_pages` is reached while a next page exists, or when an envelope's
    /// `total_count` disagrees with the number of items received.
    pub async fn paginate_all(&self, path: &str, pick: Option<&str>, max_pages: usize) -> Result<Vec<Value>> {
        let p = self.paginate_inner(path, pick, max_pages).await?;
        if p.truncated {
            bail!("{path}: more than {max_pages} pages; refusing to use a truncated list");
        }
        if let Some(total) = p.total_count {
            if total != p.items.len() as u64 {
                bail!("{path}: total_count is {total} but {} items were listed", p.items.len());
            }
        }
        Ok(p.items)
    }

    async fn paginate_inner(&self, path: &str, pick: Option<&str>, max_pages: usize) -> Result<Pages> {
        let mut total_count = None;
        let mut out = Vec::new();
        let mut next = Some(path.to_string());
        let mut pages = 0;
        while let Some(p) = next.take() {
            let r = Self::check(self.send(Method::GET, &p, None, None).await?, &p).await?;
            next = r.headers().get(header::LINK).and_then(|v| v.to_str().ok()).and_then(parse_next_link);
            let v: Value = r.json().await?;
            if pick.is_some() && total_count.is_none() {
                total_count = v.get("total_count").and_then(Value::as_u64);
            }
            let arr = match pick {
                Some(k) => v.get(k).cloned().unwrap_or(Value::Null),
                None => v,
            };
            match arr {
                Value::Array(a) => out.extend(a),
                other => bail!("{p}: expected array, got {other}"),
            }
            pages += 1;
            if pages >= max_pages {
                break;
            }
        }
        Ok(Pages { truncated: next.is_some(), total_count, items: out })
    }

    /// The same client authenticated with a different token.
    pub fn with_token(&self, token: String) -> GitHub {
        GitHub { token, ..self.clone() }
    }

    pub async fn post(&self, path: &str, body: &Value) -> Result<Value> {
        let r = self.send(Method::POST, path, Some(body), None).await?;
        let r = Self::check(r, path).await?;
        r.json().await.with_context(|| format!("{path}: unreadable response"))
    }

    pub async fn patch(&self, path: &str, body: &Value) -> Result<Value> {
        let r = self.send(Method::PATCH, path, Some(body), None).await?;
        let r = Self::check(r, path).await?;
        r.json().await.with_context(|| format!("{path}: unreadable response"))
    }

    /// PUT with an empty body; returns the status code (callers decide what is fatal).
    pub async fn put_status(&self, path: &str) -> Result<StatusCode> {
        Ok(self.send(Method::PUT, path, None, None).await?.status())
    }

    /// PUT with a JSON body; returns the status code.
    pub async fn put_json(&self, path: &str, body: &Value) -> Result<StatusCode> {
        Ok(self.send(Method::PUT, path, Some(body), None).await?.status())
    }

    pub async fn delete(&self, path: &str) -> Result<StatusCode> {
        Ok(self.send(Method::DELETE, path, None, None).await?.status())
    }

    /// POST that tolerates "already exists" (422).
    pub async fn post_idempotent(&self, path: &str, body: &Value) -> Result<()> {
        let r = self.send(Method::POST, path, Some(body), None).await?;
        if r.status() == StatusCode::UNPROCESSABLE_ENTITY || r.status().is_success() {
            return Ok(());
        }
        Self::check(r, path).await.map(|_| ())
    }

    pub async fn graphql(&self, query: &str, variables: Value) -> Result<Value> {
        let body = serde_json::json!({ "query": query, "variables": variables });
        let v = self.post("/graphql", &body).await.context("graphql")?;
        if let Some(errs) = v.get("errors") {
            bail!("graphql errors: {errs}");
        }
        Ok(v["data"].clone())
    }
}

struct Pages {
    items: Vec<Value>,
    /// A next page existed when `max_pages` was reached.
    truncated: bool,
    /// `total_count` from the first envelope page, if any.
    total_count: Option<u64>,
}

fn parse_next_link(link: &str) -> Option<String> {
    link.split(',').find_map(|part| {
        let (url, rel) = part.split_once(';')?;
        rel.contains("rel=\"next\"").then(|| url.trim().trim_matches(['<', '>']).to_string())
    })
}

/// A branch name as one URL component.
pub fn encode_ref(r: &str) -> String {
    r.split('/').map(encode_path).collect::<Vec<_>>().join("%2F")
}

fn encode_path(p: &str) -> String {
    p.split('/')
        .map(|seg| {
            seg.bytes()
                .map(|b| match b {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
                    _ => format!("%{b:02X}"),
                })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Return a local client and a server that records every request, including
    /// unexpected merge calls. Responses are consumed in order.
    pub fn mock(responses: Vec<String>) -> (GitHub, impl FnOnce() -> Vec<String>) {
        let total = responses.len();
        let mut responses = responses.into_iter();
        let (gh, finish) = mock_with(move |_| {
            responses.next().unwrap_or_else(|| "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into())
        });
        (gh, move || {
            let requests = finish();
            assert!(requests.len() >= total, "unused mock responses");
            requests
        })
    }

    /// Like [`mock`], but `answer` builds each response from the request.
    pub fn mock_with(mut answer: impl FnMut(&str) -> String + Send + 'static) -> (GitHub, impl FnOnce() -> Vec<String>) {
        use std::io::{Read, Write};
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let mut gh = GitHub::new(reqwest::Client::builder().no_proxy().build().unwrap(), "test-token".into());
        gh.api = Some(base.clone());
        let done = Arc::new(AtomicBool::new(false));
        let stop = done.clone();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            while !stop.load(Ordering::SeqCst) {
                let (mut stream, _) = match listener.accept() {
                    Ok(s) => s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => panic!("{e}"),
                };
                // macOS hands down the listener's non-blocking mode.
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut bytes = Vec::new();
                let mut buf = [0; 4096];
                loop {
                    let n = stream.read(&mut buf).unwrap();
                    assert!(n > 0);
                    bytes.extend_from_slice(&buf[..n]);
                    if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&bytes[..end]);
                        let len = headers
                            .lines()
                            .find_map(|l| l.to_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                            .unwrap_or(0);
                        if bytes.len() >= end + 4 + len {
                            break;
                        }
                    }
                }
                requests.push(String::from_utf8(bytes).unwrap());
                let response = answer(requests.last().expect("just pushed"));
                stream.write_all(response.replace("{base}", &base).as_bytes()).unwrap();
            }
            requests
        });
        (gh, move || {
            done.store(true, Ordering::SeqCst);
            server.join().unwrap()
        })
    }

    pub fn json_response(body: &str, headers: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n{body}",
            body.len()
        )
    }

    #[tokio::test]
    async fn paginate_all_rejects_truncation_and_count_mismatch() {
        let (gh, finish) = mock(vec![
            json_response(r#"[{"n":1}]"#, "Link: <{base}/x?page=2>; rel=\"next\"\r\n"),
            json_response(r#"{"total_count":2,"repositories":[{"n":1}]}"#, ""),
            json_response(r#"{"total_count":1,"repositories":[{"n":1}]}"#, ""),
        ]);
        let e = gh.paginate_all("/x", None, 1).await.unwrap_err().to_string();
        assert!(e.contains("more than 1 pages"), "{e}");
        let e = gh.paginate_all("/y", Some("repositories"), 10).await.unwrap_err().to_string();
        assert!(e.contains("total_count is 2 but 1 items"), "{e}");
        assert_eq!(gh.paginate_all("/z", Some("repositories"), 10).await.unwrap().len(), 1);
        assert_eq!(finish().len(), 3);
    }

    #[tokio::test]
    async fn paginate_keeps_quiet_truncation() {
        let (gh, finish) = mock(vec![json_response(r#"[{"n":1}]"#, "Link: <{base}/x?page=2>; rel=\"next\"\r\n")]);
        assert_eq!(gh.paginate("/x", None, 1).await.unwrap().len(), 1);
        finish();
    }

    #[tokio::test]
    async fn an_unreadable_write_response_is_an_error() {
        let (gh, finish) = mock(vec![json_response("<html>", ""), json_response("<html>", "")]);
        assert!(gh.post("/x", &Value::Null).await.is_err());
        assert!(gh.patch("/x", &Value::Null).await.is_err());
        finish();
    }

    #[test]
    fn the_clone_url_holds_no_token() {
        let gh = GitHub::new(reqwest::Client::new(), "ghs_secret".into());
        assert_eq!(gh.git_url("o/r"), "https://github.com/o/r.git");
    }

    #[test]
    fn next_link() {
        let l = r#"<https://api.github.com/x?page=2>; rel="next", <https://api.github.com/x?page=5>; rel="last""#;
        assert_eq!(parse_next_link(l).as_deref(), Some("https://api.github.com/x?page=2"));
        assert_eq!(parse_next_link(r#"<https://a>; rel="prev""#), None);
    }

    #[test]
    fn path_encoding() {
        assert_eq!(encode_path("a b/c+d.txt"), "a%20b/c%2Bd.txt");
        assert_eq!(encode_ref("release/#1&x"), "release%2F%231%26x");
    }
}
