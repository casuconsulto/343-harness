//! Secret redaction for everything the kernel persists or returns
//! (spec invariant 6, §9; slice-0 re-review medium 13). Two layers:
//! known secret values registered by the host (provider keys, harness
//! token) are replaced verbatim, and secret-like assignments /
//! well-known key shapes are pattern-redacted. Best-effort by design;
//! metadata records that redaction ran.

use serde_json::Value;
use std::sync::OnceLock;

static PATTERNS: OnceLock<Vec<(regex::Regex, &'static str)>> = OnceLock::new();

fn patterns() -> &'static Vec<(regex::Regex, &'static str)> {
    PATTERNS.get_or_init(|| {
        let specs: &[(&str, &str)] = &[
            // key=value / key: value assignments with secret-like names
            (
                r#"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|bearer|client[_-]?secret|password|passwd|private[_-]?key|secret|token)\b(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s"',;]+)"#,
                "$1$2[redacted]",
            ),
            // Authorization: Bearer xxx
            (r"(?i)\b(bearer\s+)[A-Za-z0-9._\-+/=]{8,}", "$1[redacted]"),
            // OpenAI-style sk-..., Anthropic sk-ant-...
            (r"\bsk-(ant-)?[A-Za-z0-9_\-]{16,}", "sk-[redacted]"),
            // GitHub tokens
            (r"\bgh[pousr]_[A-Za-z0-9]{20,}", "gh_[redacted]"),
            (r"\bgithub_pat_[A-Za-z0-9_]{20,}", "github_pat_[redacted]"),
            // Google API keys
            (r"\bAIza[A-Za-z0-9_\-]{20,}", "AIza[redacted]"),
            // AWS access key ids
            (r"\b(AKIA|ASIA)[A-Z0-9]{16}\b", "$1[redacted]"),
            // Slack tokens
            (r"\bxox[baprs]-[A-Za-z0-9\-]{10,}", "xox-[redacted]"),
            // PEM private key blocks
            (
                r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
                "[redacted private key]",
            ),
            // URL query key params
            (r"([?&](?:key|api_key|access_token|token)=)[^&\s]+", "$1[redacted]"),
        ];
        specs
            .iter()
            .filter_map(|(pat, rep)| regex::Regex::new(pat).ok().map(|re| (re, *rep)))
            .collect()
    })
}

#[derive(Debug, Clone, Default)]
pub struct Redactor {
    known_secrets: Vec<String>,
}

impl Redactor {
    pub fn new(known_secrets: Vec<String>) -> Self {
        let mut secrets: Vec<String> = known_secrets.into_iter().filter(|s| s.len() >= 6).collect();
        // Longest first so overlapping values redact fully.
        secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        secrets.dedup();
        Self {
            known_secrets: secrets,
        }
    }

    pub fn redact(&self, text: &str) -> String {
        let mut out = text.to_string();
        for secret in &self.known_secrets {
            if out.contains(secret.as_str()) {
                out = out.replace(secret.as_str(), "[redacted]");
            }
        }
        for (re, replacement) in patterns() {
            out = re.replace_all(&out, *replacement).into_owned();
        }
        out
    }

    pub fn redact_value(&self, value: &Value) -> Value {
        match value {
            Value::String(s) => Value::String(self.redact(s)),
            Value::Array(items) => {
                Value::Array(items.iter().map(|v| self.redact_value(v)).collect())
            }
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(k, v)| {
                        if is_secret_key_name(k) {
                            (k.clone(), Value::String("[redacted]".to_string()))
                        } else {
                            (k.clone(), self.redact_value(v))
                        }
                    })
                    .collect(),
            ),
            other => other.clone(),
        }
    }

    pub fn redact_bytes(&self, bytes: &[u8]) -> Vec<u8> {
        // Known secrets are replaced at the byte level first, so a
        // non-UTF8 artifact cannot smuggle one past redaction with
        // a single invalid byte (slice-1 review M2).
        let mut out = bytes.to_vec();
        for secret in &self.known_secrets {
            out = replace_bytes(&out, secret.as_bytes(), b"[redacted]");
        }
        match std::str::from_utf8(&out) {
            Ok(text) => self.redact(text).into_bytes(),
            Err(_) => {
                // Pattern-redact ASCII runs in place, preserving
                // the non-UTF8 bytes around them.
                let mut result = Vec::with_capacity(out.len());
                let mut run: Vec<u8> = Vec::new();
                let flush = |run: &mut Vec<u8>, result: &mut Vec<u8>| {
                    if !run.is_empty() {
                        let text = String::from_utf8_lossy(run);
                        result.extend_from_slice(self.redact(&text).as_bytes());
                        run.clear();
                    }
                };
                for byte in out {
                    if byte == b'\n'
                        || byte == b'\r'
                        || byte == b'\t'
                        || (0x20..0x7f).contains(&byte)
                    {
                        run.push(byte);
                    } else {
                        flush(&mut run, &mut result);
                        result.push(byte);
                    }
                }
                flush(&mut run, &mut result);
                result
            }
        }
    }
}

fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut idx = 0;
    while idx < haystack.len() {
        if haystack[idx..].starts_with(needle) {
            out.extend_from_slice(replacement);
            idx += needle.len();
        } else {
            out.push(haystack[idx]);
            idx += 1;
        }
    }
    out
}

pub fn is_secret_key_name(key: &str) -> bool {
    let lower = key.to_lowercase();
    [
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "client_secret",
        "password",
        "passwd",
        "private_key",
        "secret",
        "token",
        "authorization",
    ]
    .iter()
    .any(|needle| lower == *needle || lower.ends_with(&format!("_{}", needle)))
}

/// Paths whose contents must not be read into model context or
/// included in diff artifacts by default (spec §7.6/§7.8).
/// Delegates to the shared expanded list in tools::path_safety so
/// kernel, gate, and search traversal agree (review H3).
pub fn is_secret_like_path(path: &str) -> bool {
    tools::path_safety::is_secret_like_path(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_and_pattern_secrets_redacted() {
        let r = Redactor::new(vec!["hunter2hunter2".to_string()]);
        let out = r.redact(
            "key hunter2hunter2 api_key=abc123456789 Authorization: Bearer xyz987654321 \
             url https://x.test/models?key=googlesecret&alt=json sk-ant-abcdefghijklmnop",
        );
        assert!(!out.contains("hunter2hunter2"), "{out}");
        assert!(!out.contains("abc123456789"), "{out}");
        assert!(!out.contains("xyz987654321"), "{out}");
        assert!(!out.contains("googlesecret"), "{out}");
        assert!(!out.contains("abcdefghijklmnop"), "{out}");
        assert!(out.contains("[redacted]"));
    }

    #[test]
    fn value_redaction_and_secret_paths() {
        let r = Redactor::default();
        let v = serde_json::json!({"api_key": "abc", "nested": {"note": "token: abcdefgh"}});
        let out = r.redact_value(&v);
        assert_eq!(out["api_key"], "[redacted]");
        assert!(!out["nested"]["note"].as_str().unwrap().contains("abcdefgh"));
        assert!(is_secret_like_path(".env"));
        assert!(is_secret_like_path("config/.env.local"));
        assert!(is_secret_like_path("keys/prod.pem"));
        assert!(!is_secret_like_path("src/main.rs"));
        assert!(!is_secret_like_path("docs/secretary.md"));
    }

    #[test]
    fn non_utf8_bytes_cannot_smuggle_known_secret() {
        let r = Redactor::new(vec!["hunter2hunter2".to_string()]);
        let mut bytes = b"prefix hunter2hunter2 suffix".to_vec();
        bytes.push(0xff);
        bytes.extend_from_slice(b"tail");
        let out = r.redact_bytes(&bytes);
        assert!(!out.windows(14).any(|w| w == b"hunter2hunter2"), "{out:?}");
        assert!(out.contains(&0xff), "non-UTF8 byte preserved: {out:?}");
        assert!(out.windows(10).any(|w| w == b"[redacted]"));
    }

    #[test]
    fn non_utf8_bytes_pattern_redacted_in_ascii_runs() {
        let r = Redactor::default();
        let mut bytes = b"api_key=abcdefgh12345678 ".to_vec();
        bytes.push(0xfe);
        let out = r.redact_bytes(&bytes);
        let text = String::from_utf8_lossy(&out);
        assert!(!text.contains("abcdefgh12345678"), "{text}");
        assert!(out.contains(&0xfe));
    }

    #[test]
    fn expanded_secret_like_paths() {
        for path in [
            ".envrc",
            "credentials.json",
            "service-account.json",
            ".git-credentials",
            "auth.json",
            "token.txt",
            ".docker/config.json",
            ".kube/config",
            "release.keystore",
        ] {
            assert!(is_secret_like_path(path), "{path}");
        }
        assert!(!is_secret_like_path("src/main.rs"));
    }
}
