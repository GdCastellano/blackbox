//! Crypto-mining (cryptojacking) signal matching.
//!
//! Shared by the per-tick sampler (automatic `crypto_mining` anomaly rule) and
//! the read-only process inspector (`inspect_process`). It matches known miner
//! binaries, Stratum mining URLs, known mining-pool hosts and miner-only CLI
//! flags in process names, executable paths and command lines. Pure heuristics:
//! no file scanning, no traffic inspection, not a malware verdict.

/// A live process that matched at least one mining signal.
#[derive(Debug, Clone, PartialEq)]
pub struct MiningHit {
    pub pid: u32,
    pub name: String,
    pub cpu_pct: f64,
    pub indicators: Vec<&'static str>,
    pub evidence: Vec<String>,
}

/// Indicator code for a process/executable matching a known miner binary.
pub const INDICATOR_BINARY: &str = "miner_binary";
/// Indicator code for a Stratum URL (`stratum+tcp://`, `stratum+ssl://`, ...).
pub const INDICATOR_STRATUM: &str = "stratum_url";
/// Indicator code for a known mining-pool host in the command line.
pub const INDICATOR_POOL_HOST: &str = "pool_host";
/// Indicator code for miner-only CLI flags (or `--algo`/`--coin` + pool arg).
pub const INDICATOR_FLAGS: &str = "miner_flags";

const MINER_BINARIES: &[&str] = &[
    "xmrig",
    "xmrig-notls",
    "xmrig-amd",
    "xmrig-nvidia",
    "xmrig-cuda",
    "xmrig-proxy",
    "xmr-stak",
    "xmr-stak-cpu",
    "xmr-stak-nvidia",
    "xmr-stak-amd",
    "minerd",
    "cpuminer",
    "cpuminer-multi",
    "cpuminer-opt",
    "cgminer",
    "bfgminer",
    "ethminer",
    "nanominer",
    "phoenixminer",
    "nbminer",
    "t-rex",
    "lolminer",
    "gminer",
    "teamredminer",
    "srbminer",
    "srbminer-multi",
    "bminer",
    "claymore",
    "kawpowminer",
    "rigel",
    "wildrig",
    "onezero",
    "minergate",
    "nicehashminer",
    "nicehashquickminer",
    "excavator",
];

const STRATUM_SCHEMES: &[&str] = &[
    "stratum+tcp://",
    "stratum+ssl://",
    "stratum+tls://",
    "stratum://",
];

const POOL_HOSTS: &[&str] = &[
    "minexmr.com",
    "supportxmr.com",
    "moneroocean.stream",
    "nanopool.org",
    "2miners.com",
    "f2pool.com",
    "antpool.com",
    "viabtc.com",
    "ethermine.org",
    "flexpool.io",
    "hiveon.net",
    "poolin.com",
    "nicehash.com",
    "minergate.com",
];

fn normalize_stem(value: &str) -> String {
    let trimmed = value.trim().trim_matches('"');
    let leaf = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    leaf.strip_suffix(".exe").unwrap_or(&leaf).to_string()
}

fn matches_known_binary(stem: &str) -> bool {
    MINER_BINARIES.iter().any(|known| {
        stem == *known
            || stem.strip_prefix(known).is_some_and(|rest| {
                rest.strip_prefix('-')
                    .and_then(|tail| tail.chars().next())
                    .is_some_and(|ch| ch.is_ascii_digit())
            })
    })
}

/// Matches a known pool host on domain-label boundaries: `pool.minexmr.com`
/// matches, while `notminexmr.com` or `minexmr.com.evil.example` do not.
fn contains_host(lower: &str, host: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut from = 0;
    while let Some(found) = lower[from..].find(host) {
        let start = from + found;
        let end = start + host.len();
        let before_ok = start == 0 || {
            let byte = bytes[start - 1];
            !(byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        };
        let after_ok = end == bytes.len() || {
            let byte = bytes[end];
            !(byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.' || byte == b'_')
        };
        if before_ok && after_ok {
            return true;
        }
        from = start + host.len();
    }
    false
}

/// Matches a CLI flag with token boundaries so `--url` does not match
/// `--url-something`, and supports `--flag=value`.
fn has_flag(lower: &str, flag: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut from = 0;
    while let Some(found) = lower[from..].find(flag) {
        let index = from + found;
        let before_ok = index == 0
            || bytes[index - 1].is_ascii_whitespace()
            || matches!(bytes[index - 1], b'"' | b'\'');
        let end = index + flag.len();
        let after_ok = end == bytes.len()
            || matches!(bytes[end], b' ' | b'\t' | b'=' | b'"' | b'\'');
        if before_ok && after_ok {
            return true;
        }
        from = index + flag.len();
    }
    false
}

/// Returns the indicator codes (stable order: binary, stratum, pool, flags)
/// and concrete evidence snippets found in a process name, executable path
/// and command line.
pub fn match_process(
    name: &str,
    exe_path: Option<&str>,
    cmd_line: &str,
) -> (Vec<&'static str>, Vec<String>) {
    let mut indicators = Vec::new();
    let mut evidence = Vec::new();

    let name_stem = normalize_stem(name);
    let exe_stem = exe_path.map(normalize_stem).unwrap_or_default();
    if matches_known_binary(&name_stem) {
        indicators.push(INDICATOR_BINARY);
        evidence.push(format!("binary: {name}"));
    } else if !exe_stem.is_empty() && matches_known_binary(&exe_stem) {
        indicators.push(INDICATOR_BINARY);
        evidence.push(format!("binary: {}", exe_path.unwrap_or(&exe_stem)));
    }

    let lower = cmd_line.to_ascii_lowercase();

    if let Some(scheme) =
        STRATUM_SCHEMES.iter().copied().find(|scheme| lower.contains(*scheme))
    {
        indicators.push(INDICATOR_STRATUM);
        evidence.push(format!("scheme: {scheme}"));
    }

    let hosts: Vec<&str> = POOL_HOSTS
        .iter()
        .copied()
        .filter(|host| contains_host(lower.as_str(), host))
        .collect();
    if !hosts.is_empty() {
        indicators.push(INDICATOR_POOL_HOST);
        for host in hosts {
            evidence.push(format!("pool: {host}"));
        }
    }

    let mut flags: Vec<&str> = Vec::new();
    for flag in ["--donate-level", "--rig-id", "--nicehash"] {
        if has_flag(&lower, flag) {
            flags.push(flag);
        }
    }

    let algo_flag = has_flag(&lower, "--algo") || has_flag(&lower, "--coin");
    let pool_arg = has_flag(&lower, "--pool") || has_flag(&lower, "--url") || has_flag(&lower, "-o");
    if algo_flag && pool_arg {
        flags.push("--algo/--coin + --pool/--url/-o");
    }
    if !flags.is_empty() {
        indicators.push(INDICATOR_FLAGS);
        evidence.push(format!("flags: {}", flags.join(", ")));
    }

    (indicators, evidence)
}

/// Builds a `MiningHit` for a live process when at least one signal matches.
pub fn build_hit(
    pid: u32,
    name: &str,
    cpu_pct: f64,
    exe_path: Option<&str>,
    cmd_line: &str,
) -> Option<MiningHit> {
    let (indicators, evidence) = match_process(name, exe_path, cmd_line);
    if indicators.is_empty() {
        return None;
    }
    let cpu = if cpu_pct.is_finite() {
        ((cpu_pct.max(0.0)) * 100.0).round() / 100.0
    } else {
        0.0
    };
    Some(MiningHit {
        pid,
        name: name.to_string(),
        cpu_pct: cpu,
        indicators,
        evidence,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_miner_binary_names_are_detected_case_insensitively() {
        for name in ["xmrig.exe", "XMRig-6.21.0.exe", "xmrig-notls.exe", "cpuminer-opt.exe"] {
            let (indicators, evidence) = match_process(name, None, "");
            assert_eq!(indicators, vec![INDICATOR_BINARY], "name: {name}");
            assert!(evidence.iter().any(|line| line.starts_with("binary: ")));
        }
        // Renamed process whose executable path still carries a miner name.
        let (indicators, evidence) = match_process(
            "svchost.exe",
            Some(r"C:\Users\demo\AppData\Local\Temp\xmrig.exe"),
            r"C:\Users\demo\AppData\Local\Temp\xmrig.exe",
        );
        assert_eq!(indicators, vec![INDICATOR_BINARY]);
        assert!(evidence[0].contains("xmrig.exe"));
    }

    #[test]
    fn stratum_url_pool_hosts_and_flags_are_detected_in_command_lines() {
        let (indicators, evidence) = match_process(
            "node.exe",
            None,
            "node worker.js -o stratum+tcp://pool.example:3333 --donate-level 1",
        );
        assert!(indicators.contains(&INDICATOR_STRATUM), "{indicators:?}");
        assert!(indicators.contains(&INDICATOR_FLAGS), "{indicators:?}");
        assert!(evidence.iter().any(|line| line == "scheme: stratum+tcp://"));
        assert!(evidence.iter().any(|line| line.contains("--donate-level")));

        let (indicators, evidence) = match_process(
            "miner.exe",
            None,
            "miner.exe --url pool.minexmr.com:4444 --user wallet",
        );
        assert!(indicators.contains(&INDICATOR_POOL_HOST), "{indicators:?}");
        assert!(evidence.iter().any(|line| line.contains("minexmr.com")));

        // Pool hosts require domain-label boundaries (no suffix/prefix spoofing).
        for spoofed in [
            "node w.js --url notminexmr.com:4444",
            "node w.js --url minexmr.com.evil.example:4444",
            "node w.js --url evil-minexmr.com:4444",
        ] {
            let (indicators, _) = match_process("node.exe", None, spoofed);
            assert!(indicators.is_empty(), "{spoofed} -> {indicators:?}");
        }

        let (indicators, _) = match_process(
            "helper.exe",
            None,
            "helper.exe --algo rx --pool 127.0.0.1:3333",
        );
        assert_eq!(indicators, vec![INDICATOR_FLAGS]);

        let (indicators, _) = match_process(
            "helper.exe",
            None,
            "helper.exe --coin monero --url=stratum+ssl://pool.example:443",
        );
        assert!(indicators.contains(&INDICATOR_STRATUM));
        assert!(indicators.contains(&INDICATOR_FLAGS));
    }

    #[test]
    fn benign_lookalikes_do_not_match() {
        let benign = [
            ("cargo.exe", Some(r"C:\Users\demo\.cargo\bin\cargo.exe"), "cargo build --release"),
            ("node.exe", None, "node server.js --url http://localhost:3000"),
            ("node.exe", None, "node train.js --algo sgd --epochs 10"),
            ("powershell.exe", None, "powershell.exe -Command Get-NetTCPConnection -LocalPort 3333"),
            ("svchost.exe", None, r"C:\Windows\System32\svchost.exe -k netsvcs"),
            ("msedge.exe", None, "msedge.exe --type=renderer --url https://example.com"),
            ("not-xmrig.exe", None, "not-xmrig.exe --pool test"),
            ("xmrig-helper.exe", None, "xmrig-helper.exe"),
        ];
        for (name, exe, cmd) in benign {
            let (indicators, evidence) = match_process(name, exe, cmd);
            assert!(
                indicators.is_empty(),
                "unexpected mining indicators for {name} / {cmd}: {indicators:?} ({evidence:?})"
            );
            assert!(build_hit(1, name, 50.0, exe, cmd).is_none());
        }
    }

    #[test]
    fn build_hit_rounds_cpu_and_requires_an_indicator() {
        let hit = build_hit(
            42,
            "xmrig.exe",
            37.4567,
            None,
            "xmrig.exe --donate-level 1",
        )
        .expect("miner hit");
        assert_eq!(hit.pid, 42);
        assert_eq!(hit.name, "xmrig.exe");
        assert_eq!(hit.cpu_pct, 37.46);
        assert_eq!(hit.indicators, vec![INDICATOR_BINARY, INDICATOR_FLAGS]);

        assert!(build_hit(7, "explorer.exe", 0.0, None, "").is_none());
        let nan = build_hit(7, "xmrig.exe", f64::NAN, None, "").expect("binary hit");
        assert_eq!(nan.cpu_pct, 0.0);
    }
}
