//! Web scanner: fetch pages and fingerprint technologies.

use crate::fingerprint::{fingerprint, Fingerprint};
use reqwest::Client;
use std::collections::HashMap;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub url: String,
    pub status: u16,
    pub title: String,
    pub server: String,
    pub technologies: Vec<Fingerprint>,
    pub content_length: usize,
}

#[derive(Clone)]
pub struct Scanner {
    client: Client,
    follow: bool,
}

impl Scanner {
    pub fn new(timeout: u64, user_agent: Option<&str>, follow: bool) -> Self {
        let mut builder = Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(Duration::from_secs(timeout));
        
        if let Some(ua) = user_agent {
            builder = builder.user_agent(ua);
        } else {
            builder = builder.user_agent("Mozilla/5.0 (compatible; whatweb-rust/0.1)");
        }
        
        if follow {
            builder = builder.redirect(reqwest::redirect::Policy::limited(10));
        }
        
        Self {
            client: builder.build().unwrap(),
            follow,
        }
    }
    
    pub async fn scan(&self, url: &str) -> anyhow::Result<ScanResult> {
        let url = if url.starts_with("http") {
            url.to_string()
        } else {
            format!("http://{}", url)
        };
        
        let response = self.client.get(&url).send().await?;
        let status = response.status().as_u16();
        
        let headers_map: HashMap<String, String> = response
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                v.to_str().ok().map(|s| (k.to_string(), s.to_string()))
            })
            .collect();
        
        let server = headers_map.get("Server").cloned().unwrap_or_default();
        let content_length = headers_map
            .get("Content-Length")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        
        let body = response.text().await.unwrap_or_default();
        
        // Extract title
        let title = extract_title(&body);
        
        let technologies = fingerprint(&body, &headers_map, &url);
        
        Ok(ScanResult {
            url,
            status,
            title,
            server,
            technologies,
            content_length,
        })
    }
}

fn extract_title(body: &str) -> String {
    // Simple title extraction
    if let Some(start) = body.find("<title>") {
        let rest = &body[start + 7..];
        if let Some(end) = rest.find("</title>") {
            return rest[..end].trim().to_string();
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_scanner_creation() {
        let scanner = Scanner::new(10, None, false);
        assert!(!scanner.follow);
    }
    
    #[test]
    fn test_extract_title() {
        let body = "<html><head><title>Test Page</title></head></html>";
        assert_eq!(extract_title(body), "Test Page");
    }
    
    #[test]
    fn test_extract_title_none() {
        let body = "<html><head></head></html>";
        assert_eq!(extract_title(body), "");
    }
}
