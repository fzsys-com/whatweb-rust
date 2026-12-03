//! Output formatting for scan results.

use crate::scanner::ScanResult;
use serde::Serialize;

#[derive(Serialize)]
pub struct OutputResult {
    pub url: String,
    pub status: u16,
    pub title: String,
    pub server: String,
    pub technologies: Vec<crate::fingerprint::Fingerprint>,
    pub content_length: usize,
}

pub fn format_plain(r: &ScanResult) -> String {
    let techs: Vec<String> = r.technologies.iter().map(|t| format!("{} ({}%)", t.name, t.confidence)).collect();
    format!(
        "{} | {} | {} | {} | {}",
        r.url,
        r.status,
        if r.title.is_empty() { "?" } else { r.title.as_str() },
        if r.server.is_empty() { "?" } else { r.server.as_str() },
        if techs.is_empty() { "Unknown".to_string() } else { techs.join(", ") }
    )
}

pub fn format_json(r: &ScanResult) -> String {
    let out = OutputResult {
        url: r.url.clone(),
        status: r.status,
        title: r.title.clone(),
        server: r.server.clone(),
        technologies: r.technologies.clone(),
        content_length: r.content_length,
    };
    serde_json::to_string(&out).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprint::Fingerprint;
    
    fn test_result() -> ScanResult {
        ScanResult {
            url: "http://example.com".to_string(),
            status: 200,
            title: "Test".to_string(),
            server: "nginx".to_string(),
            technologies: vec![Fingerprint {
                name: "WordPress".to_string(),
                category: "CMS".to_string(),
                confidence: 90,
            }],
            content_length: 1234,
        }
    }
    
    #[test]
    fn test_format_plain() {
        let s = format_plain(&test_result());
        assert!(s.contains("http://example.com"));
        assert!(s.contains("200"));
        assert!(s.contains("WordPress"));
    }
    
    #[test]
    fn test_format_json() {
        let s = format_json(&test_result());
        assert!(s.contains("\"url\""));
        assert!(s.contains("example.com"));
    }
}
