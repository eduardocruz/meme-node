//! HTTPS client for update traffic: GitHub only (api.github.com, github.com and its asset hosts), generic user agent,
//! redirects followed by hand with a host check, optional loopback proxy (for example the follower's own Tor).
//! Plain HTTP is accepted only to a loopback address, and only when the API base itself is loopback (tests).
use anyhow::{anyhow, bail, ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

pub const DEFAULT_API: &str = "https://api.github.com";

pub struct Http {
    agent: ureq::Agent,
    pub loopback: bool,
}

fn split_url(url: &str) -> Result<(&str, &str, &str)> {
    let (scheme, rest) = url.split_once("://").ok_or_else(|| anyhow!("not a URL: {url}"))?;
    let (auth, path) = rest.split_once('/').map(|(a, p)| (a, p)).unwrap_or((rest, ""));
    ensure!(!auth.contains('@'), "URL with credentials refused");
    Ok((scheme, auth, path))
}

fn host_of(auth: &str) -> &str {
    if let Some(r) = auth.strip_prefix('[') {
        return r.split(']').next().unwrap_or("");
    }
    auth.split(':').next().unwrap_or("")
}

fn is_loopback_host(h: &str) -> bool {
    matches!(h, "127.0.0.1" | "localhost" | "::1")
}

/// Allowed update hosts. `loopback` additionally allows http to 127.0.0.1 (test servers).
pub fn check_url(url: &str, loopback: bool) -> Result<()> {
    let (scheme, auth, _) = split_url(url)?;
    let host = host_of(auth);
    if scheme == "https" {
        let ok = host == "api.github.com" || host == "github.com" || host.ends_with(".githubusercontent.com") || (loopback && is_loopback_host(host));
        ensure!(ok, "refusing {host}: update traffic goes to GitHub only");
        return Ok(());
    }
    if scheme == "http" && loopback && is_loopback_host(host) {
        return Ok(());
    }
    bail!("refusing URL scheme/host {scheme}://{host}: https to GitHub only")
}

/// A proxy must be on the loopback interface (the watcher's own Tor SOCKS port, for example).
pub fn check_proxy(p: &str) -> Result<()> {
    let (scheme, auth, _) = split_url(p)?;
    ensure!(matches!(scheme, "socks5" | "socks5h" | "http"), "proxy scheme must be socks5, socks5h or http");
    ensure!(is_loopback_host(host_of(auth)), "the update proxy must be on loopback (127.0.0.1)");
    Ok(())
}

impl Http {
    pub fn new(api_base: &str, proxy: Option<&str>, user_agent: &str, timeout: Duration) -> Result<Self> {
        let loopback = {
            let (s, a, _) = split_url(api_base)?;
            s == "http" && is_loopback_host(host_of(a))
        };
        check_url(api_base, loopback)?;
        let mut b = ureq::Agent::config_builder().max_redirects(0).http_status_as_error(false).user_agent(user_agent).timeout_global(Some(timeout));
        if let Some(p) = proxy {
            check_proxy(p)?;
            b = b.proxy(Some(ureq::Proxy::new(p).map_err(|e| anyhow!("bad proxy: {e}"))?));
        }
        Ok(Self { agent: b.build().into(), loopback })
    }

    /// GET with manual redirects (host-checked). Returns the final successful response.
    fn get(&self, url: &str, accept: &str) -> Result<ureq::http::Response<ureq::Body>> {
        let mut url = url.to_string();
        for _ in 0..5 {
            check_url(&url, self.loopback)?;
            let resp = self.agent.get(&url).header("Accept", accept).call().map_err(|e| anyhow!("request failed: {e}"))?;
            let st = resp.status().as_u16();
            if (301..=308).contains(&st) {
                let loc = resp.headers().get("location").and_then(|v| v.to_str().ok()).ok_or_else(|| anyhow!("redirect without location"))?;
                url = loc.to_string();
                continue;
            }
            ensure!(st == 200, "HTTP {st} from {}", split_url(&url).map(|u| u.1).unwrap_or("?"));
            return Ok(resp);
        }
        bail!("too many redirects")
    }

    pub fn get_bytes(&self, url: &str, accept: &str, max: u64) -> Result<Vec<u8>> {
        let mut r = self.get(url, accept)?;
        let v = r.body_mut().with_config().limit(max).read_to_vec().map_err(|e| anyhow!("download failed: {e}"))?;
        Ok(v)
    }

    /// Stream to `dest` (truncating), hashing as it goes. Fails if the body is not exactly `expect_size` bytes.
    /// On any failure the partial file is removed. Returns the sha256 hex of what was written.
    pub fn download(&self, url: &str, dest: &Path, expect_size: u64) -> Result<String> {
        let res = self.download_inner(url, dest, expect_size);
        if res.is_err() {
            let _ = std::fs::remove_file(dest);
        }
        res
    }

    fn download_inner(&self, url: &str, dest: &Path, expect_size: u64) -> Result<String> {
        let mut r = self.get(url, "application/octet-stream")?;
        if let Some(cl) = r.body().content_length() {
            ensure!(cl == expect_size, "server announces {cl} bytes, the signed manifest says {expect_size}");
        }
        let mut f = std::fs::File::create(dest).with_context(|| format!("create {}", dest.display()))?;
        let mut rd = r.body_mut().with_config().limit(expect_size + 1).reader();
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = rd.read(&mut buf).map_err(|e| anyhow!("download interrupted after {total} bytes: {e}"))?;
            if n == 0 {
                break;
            }
            total += n as u64;
            ensure!(total <= expect_size, "download longer than the signed size {expect_size}");
            h.update(&buf[..n]);
            f.write_all(&buf[..n])?;
        }
        ensure!(total == expect_size, "download interrupted: got {total} of {expect_size} bytes");
        f.sync_all()?;
        Ok(hex::encode(h.finalize()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn url_rules() {
        assert!(check_url("https://api.github.com/repos/x/y/releases", false).is_ok());
        assert!(check_url("https://github.com/x/y/releases/download/v1/a", false).is_ok());
        assert!(check_url("https://objects.githubusercontent.com/a", false).is_ok());
        assert!(check_url("https://evil.example/a", false).is_err());
        assert!(check_url("https://github.com.evil.example/a", false).is_err());
        assert!(check_url("http://api.github.com/a", false).is_err());
        assert!(check_url("http://127.0.0.1:9/a", false).is_err());
        assert!(check_url("http://127.0.0.1:9/a", true).is_ok());
        assert!(check_url("https://user@github.com/a", false).is_err());
        assert!(check_proxy("socks5h://127.0.0.1:9050").is_ok());
        assert!(check_proxy("socks5://10.0.0.1:9050").is_err());
    }
}
