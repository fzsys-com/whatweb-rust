use clap::Parser;
use whatweb_rust::cli::CliArgs;
use whatweb_rust::scanner::Scanner;
use whatweb_rust::output::{format_json, format_plain};
use whatweb_rust::fingerprint::load_builtin_rules;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = CliArgs::parse();
    
    // List fingerprints
    if args.list {
        let rules = load_builtin_rules();
        for rule in &rules {
            println!("{} | {} | {}%", rule.name, rule.category, rule.confidence);
        }
        return Ok(());
    }
    
    let targets = args.resolve_targets()?;
    if targets.is_empty() {
        println!("whatweb-rust: web technology fingerprinting scanner");
        println!("Usage: whatweb-rust <url> [options]");
        println!("Run with --help for full options.");
        return Ok(());
    }
    
    let scanner = Scanner::new(args.timeout, args.user_agent.as_deref(), args.follow);
    
    for chunk in targets.chunks(args.concurrency) {
        let mut handles = Vec::new();
        for target in chunk {
            let s = scanner.clone();
            let t = target.clone();
            handles.push(tokio::spawn(async move {
                s.scan(&t).await
            }));
        }
        
        for handle in handles {
            match handle.await {
                Ok(Ok(result)) => {
                    if args.json {
                        println!("{}", format_json(&result));
                    } else {
                        println!("{}", format_plain(&result));
                    }
                    
                    if let Some(ref file) = args.output {
                        use std::io::Write;
                        let line = if args.json {
                            format_json(&result)
                        } else {
                            format_plain(&result)
                        };
                        let mut f = std::fs::OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(file)?;
                        writeln!(f, "{}", line).ok();
                    }
                }
                Ok(Err(e)) => {
                    if args.verbose {
                        eprintln!("[!] Error: {}", e);
                    }
                }
                Err(e) => {
                    if args.verbose {
                        eprintln!("[!] Task error: {}", e);
                    }
                }
            }
        }
    }
    
    Ok(())
}
