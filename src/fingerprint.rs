
//! Built-in fingerprint rules for web technologies.

use regex::Regex;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct Fingerprint {
    pub name: String,
    pub category: String,
    pub confidence: u8,
}

pub struct FingerprintRule {
    pub name: String,
    pub category: String,
    pub regex: String,
    pub confidence: u8,
}

pub fn load_builtin_rules() -> Vec<FingerprintRule> {
    vec![
        FingerprintRule { name: "WordPress".into(), category: "CMS".into(), regex: r"(wp-content|wp-includes|WordPress)".into(), confidence: 90 },
        FingerprintRule { name: "Drupal".into(), category: "CMS".into(), regex: r"(drupal|Drupal|sites/default/files)".into(), confidence: 90 },
        FingerprintRule { name: "Joomla".into(), category: "CMS".into(), regex: r"(joomla|Joomla|media/jui)".into(), confidence: 90 },
        FingerprintRule { name: "React".into(), category: "Framework".into(), regex: r"(react|React|_next|__NEXT_DATA__|react-dom)".into(), confidence: 85 },
        FingerprintRule { name: "Vue".into(), category: "Framework".into(), regex: r"(vue|Vue|__vue__|data-v-[a-z0-9]+)".into(), confidence: 85 },
        FingerprintRule { name: "Angular".into(), category: "Framework".into(), regex: r"(ng-app|ng-version|ng-|angular|Angular)".into(), confidence: 85 },
        FingerprintRule { name: "jQuery".into(), category: "Library".into(), regex: r"(jquery|jQuery)".into(), confidence: 80 },
        FingerprintRule { name: "Bootstrap".into(), category: "CSS".into(), regex: r"(bootstrap|Bootstrap|bootstrap\.(css|js))".into(), confidence: 80 },
        FingerprintRule { name: "Apache".into(), category: "Server".into(), regex: r"Apache/[\d.]+".into(), confidence: 95 },
        FingerprintRule { name: "nginx".into(), category: "Server".into(), regex: r"nginx/[\d.]+".into(), confidence: 95 },
        FingerprintRule { name: "IIS".into(), category: "Server".into(), regex: r"(Microsoft-IIS/[\d.]+|ASP\.NET)".into(), confidence: 90 },
        FingerprintRule { name: "Tomcat".into(), category: "Server".into(), regex: r"(Apache Tomcat|JSP)".into(), confidence: 85 },
        FingerprintRule { name: "PHP".into(), category: "Language".into(), regex: r"(php|PHP|\.php\?|X-Powered-By: PHP)".into(), confidence: 85 },
        FingerprintRule { name: "Ruby".into(), category: "Language".into(), regex: r"(ruby|Ruby|Rails|Phusion)".into(), confidence: 80 },
        FingerprintRule { name: "Python".into(), category: "Language".into(), regex: r"(python|Python|Django|Flask|Werkzeug)".into(), confidence: 80 },
        FingerprintRule { name: "Java".into(), category: "Language".into(), regex: r"(java|Java|JSP|Servlet|Jetty)".into(), confidence: 75 },
        FingerprintRule { name: "MySQL".into(), category: "Database".into(), regex: r"(mysql|MySQL)".into(), confidence: 70 },
        FingerprintRule { name: "PostgreSQL".into(), category: "Database".into(), regex: r"(postgresql|PostgreSQL)".into(), confidence: 70 },
        FingerprintRule { name: "AWS S3".into(), category: "Cloud".into(), regex: r"(S3|s3\.|amazonaws\.com)".into(), confidence: 85 },
        FingerprintRule { name: "CloudFront".into(), category: "Cloud".into(), regex: r"(cloudfront|CloudFront|\.cloudfront\.net)".into(), confidence: 85 },
        FingerprintRule { name: "Azure".into(), category: "Cloud".into(), regex: r"(azure|Azure|windowsazure\.net)".into(), confidence: 80 },
        FingerprintRule { name: "GCP".into(), category: "Cloud".into(), regex: r"(googleapis\.com|gstatic\.com|googletagmanager)".into(), confidence: 80 },
        FingerprintRule { name: "Cloudflare".into(), category: "CDN".into(), regex: r"(cloudflare|Cloudflare|cdn\.)".into(), confidence: 80 },
        FingerprintRule { name: "Google Analytics".into(), category: "Analytics".into(), regex: r"(google-analytics|ga\.js|googletagmanager|gtag)".into(), confidence: 90 },
        FingerprintRule { name: "Matomo".into(), category: "Analytics".into(), regex: r"(matomo|Matomo|piwik|Piwik)".into(), confidence: 85 },
        FingerprintRule { name: "Shopify".into(), category: "E-Commerce".into(), regex: r"(shopify|Shopify|cdn\.shopify\.com)".into(), confidence: 90 },
        FingerprintRule { name: "WooCommerce".into(), category: "E-Commerce".into(), regex: r"(woocommerce|WooCommerce|wp-content/plugins/woocommerce)".into(), confidence: 90 },
        FingerprintRule { name: "Git Exposed".into(), category: "Security".into(), regex: r"(\.git/config|git\.git|\.git/)".into(), confidence: 95 },
        FingerprintRule { name: "Admin Panel".into(), category: "Security".into(), regex: r"(admin|Admin|wp-admin|phpmyadmin|admin/login)".into(), confidence: 70 },
        FingerprintRule { name: "API".into(), category: "API".into(), regex: r"(api/|/api|X-Api-Version|application/json)".into(), confidence: 60 },
    ]
}

pub fn fingerprint(
    body: &str,
    headers: &std::collections::HashMap<String, String>,
    url: &str,
) -> Vec<Fingerprint> {
    let rules = load_builtin_rules();
    let mut results = Vec::new();
    
    let header_str: Vec<String> = headers.iter().map(|(k, v)| format!("{}: {}", k, v)).collect();
    let combined = format!("{}\n{}\n{}", url, header_str.join("\n"), body);
    
    for rule in &rules {
        if let Ok(re) = Regex::new(&rule.regex) {
            if re.is_match(&combined) {
                results.push(Fingerprint {
                    name: rule.name.clone(),
                    category: rule.category.clone(),
                    confidence: rule.confidence,
                });
            }
        }
    }
    
    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    
    #[test]
    fn test_wordpress_detection() {
        let body = "<html><head><link href=\"/wp-content/css/style.css\"></head><body>WordPress</body></html>";
        let headers = HashMap::new();
        let results = fingerprint(body, &headers, "http://example.com");
        assert!(results.iter().any(|f| f.name == "WordPress"));
    }
    
    #[test]
    fn test_react_detection() {
        let body = "<div id=\"root\"></div><script src=\"/js/react.js\"></script>";
        let headers = HashMap::new();
        let results = fingerprint(body, &headers, "http://example.com");
        assert!(results.iter().any(|f| f.name == "React"));
    }
    
    #[test]
    fn test_nginx_server() {
        let body = "Hello";
        let mut headers = HashMap::new();
        headers.insert("Server".to_string(), "nginx/1.18.0".to_string());
        let results = fingerprint(body, &headers, "http://example.com");
        assert!(results.iter().any(|f| f.name == "nginx"));
    }
    
    #[test]
    fn test_no_detection() {
        let body = "Hello World";
        let headers = HashMap::new();
        let results = fingerprint(body, &headers, "http://example.com");
        assert!(results.iter().all(|f| f.name != "WordPress"));
    }
}
