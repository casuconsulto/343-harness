use chrono::Utc;
use colored::*;
use router::config::RouterConfig;
use router::health::RouterState;

pub fn print_banner() {
    println!(
        "{}",
        "=========================================================".bright_cyan()
    );
    println!(
        "{}",
        "  HARNESS: Local Multi-Provider Rust Coding Agent (Windows) "
            .bold()
            .bright_white()
    );
    println!(
        "{}",
        "=========================================================".bright_cyan()
    );
}

pub fn print_pool_status(config: &RouterConfig, state: &RouterState, pinned: Option<&str>) {
    let now = Utc::now().timestamp() as u64;

    println!("\n{}", "--- Provider Pool Status ---".bold());
    println!(
        "{:<22} {:<10} {:<8} {:<12} {:<10}",
        "NAME", "PROTOCOL", "PRIORITY", "COOLDOWN", "STATUS"
    );
    println!("{}", "-".repeat(66));

    for entry in &config.pool {
        let is_pinned = pinned == Some(&entry.name);
        let name_display = if is_pinned {
            format!("* {}", entry.name).bright_yellow().bold()
        } else {
            entry.name.clone().normal()
        };

        let health = state.entries.get(&entry.name);
        let remaining = state.remaining_cooldown_secs(&entry.name, now);

        let cooldown_str = if remaining > 0 {
            format!("{}s remaining", remaining).bright_red()
        } else {
            "Ready".bright_green()
        };

        let status_str = match health {
            Some(h) if remaining > 0 => {
                format!("Cooldown (fails: {})", h.consecutive_failures).red()
            }
            Some(h) if h.consecutive_failures == 0 => "Healthy (200 OK)".green(),
            _ => "Idle".normal(),
        };

        println!(
            "{:<22} {:<10} {:<8} {:<12} {:<10}",
            name_display, entry.protocol, entry.priority, cooldown_str, status_str
        );
    }

    if let Some(ref classifier) = config.local_classifier {
        let status = if classifier.enabled {
            "Enabled".green()
        } else {
            "Disabled".yellow()
        };
        println!(
            "\nLocal Ollama Router: {} ({}, model: {})",
            status, classifier.base_url, classifier.model
        );
    }
    println!();
}

pub fn print_ledger_summary(ledger: &router::ledger::Ledger) {
    let stats = ledger.compute_stats();

    println!(
        "{}",
        "=========================================================".cyan()
    );
    println!(
        "{}",
        "               API USAGE & COST LEDGER                   "
            .bold()
            .white()
    );
    println!(
        "{}",
        "=========================================================".cyan()
    );
    println!();

    println!("  {:<20} {}", "Total Requests:".bold(), stats.total_calls);
    println!("  {:<20} {}", "Requests Today:".bold(), stats.calls_today);
    println!(
        "  {:<20} {} (in: {}, out: {})",
        "Total Tokens:".bold(),
        stats.total_tokens,
        stats.total_prompt_tokens,
        stats.total_completion_tokens
    );
    println!("  {:<20} {}", "Tokens Today:".bold(), stats.tokens_today);
    println!(
        "  {:<20} ${:.5} USD",
        "Total Cost Est:".bold(),
        stats.total_estimated_cost_usd
    );
    println!(
        "  {:<20} ${:.5} USD",
        "Cost Today Est:".bold(),
        stats.cost_today
    );
    println!();

    if stats.by_provider.is_empty() {
        println!("{}", "No API calls recorded in ledger yet.".dimmed());
        println!();
        return;
    }

    println!(
        "{:<24} {:<10} {:<12} {:<14} {:<10} {:<12}",
        "PROVIDER", "CALLS", "429 RATE-LMT", "TOKENS", "COST", "STATUS"
    );
    println!("{}", "-".repeat(84));

    for (name, p) in &stats.by_provider {
        let status_str = if p.rate_limit_429_calls > 0 {
            format!("{} 429s", p.rate_limit_429_calls)
                .yellow()
                .to_string()
        } else {
            "Healthy".green().to_string()
        };

        println!(
            "{:<24} {:<10} {:<12} {:<14} ${:<9.4} {}",
            name.bright_white(),
            p.total_calls,
            p.rate_limit_429_calls,
            p.total_tokens,
            p.estimated_cost_usd,
            status_str
        );

        // Key breakdown
        for (key_alias, k) in &p.key_breakdown {
            let last_used = k.last_used.as_deref().unwrap_or("never");
            let key_status = if k.rate_limit_429_calls > 0 {
                format!("{} 429s", k.rate_limit_429_calls).yellow()
            } else {
                "Active".dimmed()
            };

            println!(
                "   -> {:<20} calls: {:<4} tokens: {:<8} cost: ${:<6.4} ({})",
                key_alias.cyan(),
                k.total_calls,
                k.total_tokens,
                k.estimated_cost_usd,
                key_status
            );
        }
    }

    println!();
    println!("{}", "Quota Threshold Monitoring:".bold());
    for (name, p) in &stats.by_provider {
        if p.rate_limit_429_calls > 0 {
            println!(
                "  {} Provider '{}' has triggered {} rate-limit (429) events. Secondary keys/providers actively routing.",
                "[ALERT]".bright_yellow().bold(),
                name,
                p.rate_limit_429_calls
            );
        } else {
            println!(
                "  {} Provider '{}' usage normal (0 rate limits encountered today).",
                "[OK]".bright_green(),
                name
            );
        }
    }
    println!();
}
