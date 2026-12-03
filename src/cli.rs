use clap::Parser;
use std::fs;

#[derive(Debug, Clone, Parser)]
#[command(
    name = "whatweb-rust",
    version,
    about = "Web technology fingerprinting scanner in Rust"
)]
pub struct CliArgs {
    /// Target URL(s)
    #[arg(value_delimiter = ',')]
    pub targets: Vec<String>,

    /// Input file with URLs (one per line)
    #[arg(long, short = 'i')]
    pub input: Option<String>,

    /// Concurrency
    #[arg(long, short = 'c', default_value_t = 10)]
    pub concurrency: usize,

    /// Timeout in seconds
    #[arg(long, default_value_t = 10)]
    pub timeout: u64,

    /// Custom User-Agent
    #[arg(long, short = 'a')]
    pub user_agent: Option<String>,

    /// Follow redirects
    #[arg(long)]
    pub follow: bool,

    /// JSON output
    #[arg(long)]
    pub json: bool,

    /// Output file
    #[arg(long, short = 'o')]
    pub output: Option<String>,

    /// Verbose
    #[arg(long, short = 'v')]
    pub verbose: bool,

    /// List built-in fingerprints
    #[arg(long)]
    pub list: bool,
}

impl CliArgs {
    pub fn resolve_targets(&self) -> anyhow::Result<Vec<String>> {
        let mut targets = self.targets.clone();
        
        if let Some(ref input) = self.input {
            let content = fs::read_to_string(input)?;
            for line in content.lines() {
                let line = line.trim();
                if !line.is_empty() && !line.starts_with('#') {
                    targets.push(line.to_string());
                }
            }
        }
        
        Ok(targets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_cli_parse() {
        let args = CliArgs::parse_from([
            "whatweb-rust",
            "http://example.com",
            "-c", "5",
        ]);
        assert_eq!(args.targets, vec!["http://example.com"]);
        assert_eq!(args.concurrency, 5);
    }
}
