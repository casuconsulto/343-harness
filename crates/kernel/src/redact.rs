//! Secret redaction for everything the kernel persists or returns
//! (spec invariant 6, §9; slice-0 re-review medium 13). Two layers:
//! known secret values registered by the host (provider keys, harness
//! token) are replaced verbatim, and secret-like assignments /
//! well-known key shapes are pattern-redacted. Best-effort by design;
//! metadata records that redaction ran.

use serde_json::Value;

/// Pattern layer: delegate to the router's implementation so the
/// kernel (prompts/checkpoints/events/artifacts) and the router
/// (ledger/errors/session files) can never drift apart again
/// (rereview2 verdict 2: the router patterns were fixed for
/// quoted JSON keys, `Authorization: Basic`, URL userinfo, and
/// `?auth=`/`?key=` params while this layer kept leaking them).
/// The kernel adds two shapes the router layer does not cover:
/// PEM private-key blocks and AWS access key ids.
fn redact_patterns(text: &str) -> String {
    let out = redact_pem_blocks(text);
    let out = redact_aws_key_ids(&out);
    router::ledger::redact_secret_patterns(&out)
}

fn redact_pem_blocks(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(begin) = rest.find("-----BEGIN ") {
        let header_end = match rest[begin..].find("PRIVATE KEY-----") {
            Some(idx) => begin + idx + "PRIVATE KEY-----".len(),
            None => break,
        };
        match rest[header_end..].find("-----END ") {
            Some(end_idx) => {
                let end_marker = header_end + end_idx;
                match rest[end_marker..].find("PRIVATE KEY-----") {
                    Some(close_idx) => {
                        out.push_str(&rest[..begin]);
                        out.push_str("[redacted private key]");
                        rest = &rest[end_marker + close_idx + "PRIVATE KEY-----".len()..];
                    }
                    None => break,
                }
            }
            None => {
                // Unterminated block: redact from BEGIN to the
                // end rather than persist a truncated key.
                out.push_str(&rest[..begin]);
                out.push_str("[redacted private key]");
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

fn redact_aws_key_ids(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let next = ["AKIA", "ASIA"]
            .iter()
            .filter_map(|prefix| rest.find(prefix).map(|idx| (idx, *prefix)))
            .min_by_key(|(idx, _)| *idx);
        let Some((idx, prefix)) = next else {
            out.push_str(rest);
            return out;
        };
        let tail_start = idx + prefix.len();
        let tail_len = rest[tail_start..]
            .chars()
            .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            .map(|c| c.len_utf8())
            .sum::<usize>();
        if tail_len >= 16 {
            out.push_str(&rest[..tail_start]);
            out.push_str("[redacted]");
            rest = &rest[tail_start + tail_len..];
        } else {
            out.push_str(&rest[..tail_start]);
            rest = &rest[tail_start..];
        }
    }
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
        redact_patterns(&out)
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
    // Normalize camelCase / snake_case / kebab-case spellings to
    // one form (`apiKey`, `api_key`, `x-api-key` all become
    // `apikey`/`xapikey`) so a JSON key cannot dodge the check
    // by respelling (rereview2 verdict 2).
    let normalized: String = key
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect();
    [
        "apikey",
        "accesstoken",
        "authtoken",
        "refreshtoken",
        "clientsecret",
        "password",
        "passwd",
        "privatekey",
        "secret",
        "token",
        "authorization",
        "cookie",
    ]
    .iter()
    .any(|needle| normalized == *needle || normalized.ends_with(needle))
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
    fn router_parity_leak_shapes_redacted() {
        // Rereview2 verdict 2 probes: every shape the router
        // layer redacts must redact here too, since this layer
        // persists prompts/checkpoints/events/artifacts.
        let r = Redactor::default();
        let dummy = "dummy-secret-value-123456";
        for raw in [
            format!(r#"{{"api_key":"{dummy}"}}"#),
            format!(r#"{{"apiKey": "{dummy}"}}"#),
            format!(r#"{{"api-key":"{dummy}"}}"#),
            format!(r#"{{"accessToken":"{dummy}","other":"visible"}}"#),
            format!(r#"{{"refresh_token":"{dummy}"}}"#),
            format!(r#"{{"clientSecret":"{dummy}"}}"#),
            format!(r#"{{"token":"{dummy}"}}"#),
            format!(r#"{{"password":"{dummy}"}}"#),
            format!("Authorization: Basic {dummy}"),
            format!("authorization:basic {dummy}"),
            format!("Authorization: Bearer {dummy}"),
            format!(r#"{{"Authorization":"Basic {dummy}"}}"#),
            format!(r#"{{"Authorization":"Bearer {dummy}"}}"#),
            format!("GET https://user:{dummy}@example.test/path failed"),
            format!("https://{dummy}@example.test/repo.git"),
            format!("https://example.test/v1?key={dummy}&page=2"),
            format!("https://example.test/v1?page=2&key={dummy}"),
            format!("https://example.test/v1?auth={dummy}"),
            format!("https://example.test/v1?page=2&auth={dummy}"),
            format!("https://example.test/v1?token={dummy}"),
            format!("https://example.test/v1?api_key={dummy}"),
            format!("https://example.test/v1?access_token={dummy}"),
        ] {
            let out = r.redact(&raw);
            assert!(!out.contains(dummy), "{raw} -> {out}");
            assert!(out.contains("[redacted]"), "{raw} -> {out}");
        }
        // Structure survives: keys, scheme, host, other params.
        let out = r.redact(&format!(
            r#"{{"api_key":"{dummy}","model":"visible-model"}} Authorization: Basic {dummy} https://user:{dummy}@example.test/p?key={dummy}&page=2"#
        ));
        assert!(out.contains(r#""api_key":"[redacted]""#), "{out}");
        assert!(out.contains("visible-model"), "{out}");
        assert!(out.contains("Authorization: Basic [redacted]"), "{out}");
        assert!(
            out.contains("https://user:[redacted]@example.test/p"),
            "{out}"
        );
        assert!(out.contains("page=2"), "{out}");
        // Benign controls stay untouched.
        for raw in [
            r#"{"name":"visible-value","model":"some-model"}"#,
            "basic authentication is enabled for this endpoint",
            "https://example.test/path?query=visible&page=2",
            "monkey=banana tokenizer: enabled secretary: visible",
            "the token count is 12345 tokens",
        ] {
            assert_eq!(r.redact(raw), raw, "benign text changed");
        }
    }

    #[test]
    fn pem_and_aws_shapes_redacted() {
        let r = Redactor::default();
        let dummy = "dummy-secret-value-123456";
        let pem = format!(
            "before -----BEGIN RSA PRIVATE KEY-----\n{dummy}\n-----END RSA PRIVATE KEY----- after"
        );
        let out = r.redact(&pem);
        assert!(!out.contains(dummy), "{out}");
        assert!(out.contains("[redacted private key]"), "{out}");
        assert!(out.contains("before") && out.contains("after"), "{out}");
        // Unterminated block still redacts to the end.
        let out = r.redact(&format!("x -----BEGIN PRIVATE KEY-----\n{dummy}"));
        assert!(!out.contains(dummy), "{out}");
        let out = r.redact("aws AKIAIOSFODNN7EXAMPLE end");
        assert!(!out.contains("IOSFODNN7EXAMPLE"), "{out}");
        assert!(out.contains("AKIA[redacted]"), "{out}");
    }

    #[test]
    fn value_redaction_camel_case_keys() {
        let r = Redactor::default();
        let v = serde_json::json!({
            "apiKey": "dummy1",
            "x-api-key": "dummy2",
            "accessToken": "dummy3",
            "Authorization": "Basic dummy4",
            "model": "visible",
            "nested": {"clientSecret": "dummy5"}
        });
        let out = r.redact_value(&v);
        for key in ["apiKey", "x-api-key", "accessToken", "Authorization"] {
            assert_eq!(out[key], "[redacted]", "{key}: {out}");
        }
        assert_eq!(out["nested"]["clientSecret"], "[redacted]");
        assert_eq!(out["model"], "visible");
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
