//! Best-effort masking of secrets in terminal output.
//!
//! Three layers each report byte ranges, and the union of them is masked:
//! 1. known formats: provider token prefixes, JWTs, private keys, credentials in URLs and headers
//! 2. names: the value in `DB_PASSWORD=...`, `"apiKey": "..."`, `--token ...`
//! 3. randomness: long strings that look generated
//!
//! Hex looks the same in a key and in a checksum. Above the length of a git commit it is masked,
//! unless the line says that it is a checksum. Shorter hex and UUIDs only count when a name gives
//! them away.

use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

/// Fixed length, so that the length of the secret is not revealed.
pub const MASK: &str = "********";

const MIN_RANDOM_LEN: usize = 20;
const MIN_RANDOM_SINGLE_CASE_LEN: usize = 24;
const MAX_KEY_BLOCK_LINES: usize = 200;

macro_rules! regex {
    ($re:expr) => {{
        static RE: LazyLock<Regex> = LazyLock::new(|| Regex::new($re).unwrap());
        &*RE
    }};
}

/// Mask the secrets in `text`. The number of lines stays the same.
pub fn redact(text: &str) -> String {
    redact_from(text, 0)
}

/// Mask the secrets in `text` and return the part from byte `from` on. What comes before `from`
/// only helps to recognize secrets that begin there.
pub fn redact_from(text: &str, from: usize) -> String {
    let mut ranges = Vec::new();
    find_known_formats(text, &mut ranges);
    find_private_keys(text, &mut ranges);
    find_named_values(text, &mut ranges);
    find_random_strings(text, &mut ranges);
    find_long_hex(text, &mut ranges);
    mask(text, ranges, from)
}

fn mask(text: &str, mut ranges: Vec<Range<usize>>, from: usize) -> String {
    ranges.sort_by_key(|r| r.start);
    let mut merged: Vec<Range<usize>> = Vec::new();
    for r in ranges {
        match merged.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => merged.push(r),
        }
    }

    let mut out = String::with_capacity(text.len() - from);
    let mut pos = from;
    for r in merged {
        if r.end <= pos {
            continue;
        }
        let start = r.start.max(pos);
        out.push_str(&text[pos..start]);
        for (i, line) in text[start..r.end].split('\n').enumerate() {
            if i > 0 {
                out.push('\n');
            }
            if !line.trim().is_empty() {
                out.push_str(MASK);
            }
        }
        pos = r.end;
    }
    out.push_str(&text[pos..]);
    out
}

// -- Known formats --

/// Tokens that are recognizable by themselves. The minimum lengths are below the real ones, so
/// that a token cut off by a narrow pane still matches.
static KNOWN_TOKENS: LazyLock<Regex> = LazyLock::new(|| {
    let patterns = [
        // AWS, Google
        r"(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{12,}",
        r"AIza[\w-]{20,}",
        r"ya29\.[\w-]{10,}",
        r"GOCSPX-[\w-]{12,}",
        // GitHub, GitLab
        r"gh[pousr]_[A-Za-z0-9]{12,}",
        r"github_pat_\w{12,}",
        r"gl(?:pat|ptt|dt|rt|cbt|agent|ft|soat|imt|oas)-[\w.-]{12,}",
        // LLM providers: OpenAI, Anthropic, OpenRouter, Groq, xAI, Hugging Face, Replicate
        r"sk-[\w-]{16,}",
        r"gsk_[A-Za-z0-9]{16,}",
        r"xai-[A-Za-z0-9]{16,}",
        r"hf_[A-Za-z0-9]{16,}",
        r"r8_[A-Za-z0-9]{16,}",
        // Chat
        r"xox[a-z]-[\w-]{10,}",
        r"xapp-\d-[\w-]{10,}",
        r"\d{8,10}:AA[\w-]{30,}",
        // Payment and shops
        r"[spr]k_(?:live|test)_\w{10,}",
        r"whsec_[\w+/=]{12,}",
        r"shp(?:at|ca|pa|ss)_[0-9a-fA-F]{12,}",
        // Package registries
        r"npm_[A-Za-z0-9]{16,}",
        r"pypi-[\w-]{16,}",
        r"rubygems_[0-9a-f]{16,}",
        r"dckr_pat_[\w-]{12,}",
        // Infrastructure and other services
        r"do[opr]_v1_[0-9a-f]{16,}",
        r"hv[sbr]\.[\w-]{16,}",
        r"tskey-[\w-]{12,}",
        r"SG\.[\w-]{12,}\.[\w-]{12,}",
        r"SK[0-9a-f]{32}",
        r"dapi[0-9a-f]{32}",
        r"glsa_\w{16,}",
        r"sntry[su]_[\w+/=-]{16,}",
        r"lin_(?:api|oauth)_\w{16,}",
        r"ntn_\w{16,}",
        r"fig[dou]_[\w-]{16,}",
        r"sb(?:p|_secret)_\w{16,}",
        r"nfp_\w{16,}",
        r"dp\.(?:pt|st|ct|sa|scim|audit)\.[\w.-]{16,}",
        r"ATATT3[\w=-]{16,}",
        r"PMAK-[0-9a-f-]{16,}",
        r"NRAK-[A-Z0-9]{16,}",
        r"AGE-SECRET-KEY-1[A-Z0-9]{10,}",
        // JWT and JWE
        r"eyJ[\w-]{10,}(?:\.[\w-]*){0,4}",
    ];
    Regex::new(&format!(r"(?-u:\b(?:{}))", patterns.join("|"))).unwrap()
});

fn find_known_formats(text: &str, out: &mut Vec<Range<usize>>) {
    out.extend(KNOWN_TOKENS.find_iter(text).map(|m| m.range()));

    // In each of these, group 1 is the secret.
    let in_context = [
        // scheme://user:password@host
        regex!(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s/:@]*:([^\s/]+)@"),
        regex!(r"hooks\.slack\.com/(?:services|workflows|triggers)/([\w/-]+)"),
        regex!(r"discord(?:app)?\.com/api/webhooks/\d+/([\w-]+)"),
        // Signed URLs
        regex!(r"(?i)[?&](?:sig|signature|x-amz-signature|x-goog-signature)=([^&\s\x22']+)"),
        // HTTP headers
        regex!(
            r#"(?i)\bauthorization\\?["']?[ \t]*[:=][ \t]*\\?["']?(?:(?:bearer|basic|token|digest|negotiate|apikey)[ \t]+)?([^\s"'\\]+)"#
        ),
        regex!(r"(?i)\bbearer[ \t]+([\w.~+/=-]{20,})"),
        regex!(r#"(?i)\bcookie\\?["']?[ \t]*:[ \t]*\\?["']?([^\s"'=;]+=[^\n"']*)"#),
        // Password hashes, as in /etc/shadow
        regex!(r"(\$(?:2[abxy]|5|6|y|7|argon2\w*|scrypt)\$[\w./$,=+-]{20,})"),
        // Command lines
        regex!(r#"\bcurl\b[^\n]*?[ \t](?:-u|--user)[ =]?["']?[^\s"':]+:([^\s"']+)"#),
        regex!(r#"\bsshpass[ \t]+-p[ \t]*["']?([^\s"']+)"#),
        regex!(r#"\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b[^\n]*?[ \t]-p["']?([^\s"']+)"#),
        // .netrc and SQL
        regex!(r"\blogin[ \t]+\S+[ \t]+password[ \t]+(\S+)"),
        regex!(r"(?i)\b(?:password|identified by)[ \t]+'([^'\n]+)'"),
    ];
    for re in in_context {
        for caps in re.captures_iter(text) {
            let value = caps.get(1).unwrap();
            if !is_placeholder(value.as_str()) {
                out.push(value.range());
            }
        }
    }
}

/// Bodies of PEM and PGP private keys, also when one end of the block is not in `text`.
fn find_private_keys(text: &str, out: &mut Vec<Range<usize>>) {
    let begin = regex!(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----");
    let end = regex!(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----");
    let is_body = |line: &str| {
        let line = line.trim();
        line.starts_with("Proc-Type:")
            || line.starts_with("DEK-Info:")
            || (!line.is_empty()
                && line
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+/=\\\"',".contains(&b)))
    };

    let mut covered = 0;
    for b in begin.find_iter(text) {
        let body = b.end();
        let limit = text[body..]
            .match_indices('\n')
            .nth(MAX_KEY_BLOCK_LINES)
            .map_or(text.len(), |(i, _)| body + i);
        let next_begin = begin.find_at(text, body).map_or(limit, |m| m.start().min(limit));
        if let Some(e) = end.find(&text[body..next_begin]) {
            out.push(body..body + e.start());
            covered = body + e.end();
            continue;
        }
        // Cut off: take the lines that can belong to a key.
        let mut stop = body;
        for (i, line) in text[body..next_begin].split_inclusive('\n').enumerate() {
            if !is_body(line) && !(i == 0 || line.trim().is_empty()) {
                break;
            }
            stop += line.len();
        }
        out.push(body..stop);
        covered = stop;
    }

    // An end without a beginning.
    for e in end.find_iter(text) {
        let previous = begin
            .find_iter(&text[..e.start()])
            .last()
            .map_or(0, |b| b.end());
        if e.end() <= covered || previous > 0 && text[previous..e.start()].lines().count() < MAX_KEY_BLOCK_LINES {
            continue;
        }
        let mut start = e.start();
        for (i, line) in text[previous..e.start()].split_inclusive('\n').rev().enumerate() {
            if !is_body(line) && !(i == 0 && line.trim().is_empty()) {
                break;
            }
            start -= line.len();
        }
        out.push(start..e.start());
    }
}

// -- Names --

fn find_named_values(text: &str, out: &mut Vec<Range<usize>>) {
    // `name=`, `name: `, `"name": `, `name := `, `["name"] = `, and `--name ` for a flag.
    let assignment = regex!(
        r#"([A-Za-z0-9_][A-Za-z0-9_.-]*)(?:(?:\\?["'])?\]?[ \t]*([:=!]{1,3}>?)[ \t]*| )"#
    );
    let mut pos = 0;
    while let Some(caps) = assignment.captures_at(text, pos) {
        let whole = caps.get(0).unwrap();
        let name = caps.get(1).unwrap();
        // Go on right after the separator, the value can be an assignment itself.
        pos = whole.end();

        let separator = caps.get(2).map(|m| m.as_str());
        match separator {
            None if !text[..name.start()].ends_with("--") => continue,
            Some(s) if s.contains("==") || s.contains('!') || s.contains("::") => continue,
            _ => {}
        }
        let words = split_words(name.as_str());
        if !is_secret_name(&words) {
            continue;
        }

        let env_style = whole.as_str().ends_with('=')
            && name.end() + 1 == whole.end()
            && !name.as_str().bytes().any(|b| b.is_ascii_lowercase());
        let to_line_end = matches!(words.last().unwrap().as_str(), "passphrase" | "mnemonic");
        let Some(mut value) = parse_value(text, whole.end(), env_style, to_line_end) else {
            continue;
        };
        if separator == Some(":") && !value.quoted && is_type(&text[value.range.clone()]) {
            // `password: &str = "..."`
            let rest = &text[value.range.end..];
            let Some(assign) = regex!(r"^[^=\n\x22']{0,20}=[ \t]*").find(rest) else {
                continue;
            };
            match parse_value(text, value.range.end + assign.end(), false, false) {
                Some(v) => value = v,
                None => continue,
            }
        }

        let content = &text[value.range.clone()];
        if is_placeholder(content) {
            continue;
        }
        if !env_style && !value.quoted {
            let last_part = name.as_str().rsplit('.').next().unwrap();
            let last_part_of_value = content.rsplit('.').next().unwrap();
            if is_type(content)
                || is_code(content)
                || split_words(last_part_of_value) == split_words(last_part)
            {
                continue;
            }
            // "Unexpected token: foo"
            let bare_token = words.len() == 1 && words[0] == "token";
            if bare_token && content.len() < 20 && !content.bytes().any(|b| b.is_ascii_digit()) {
                continue;
            }
        }
        out.push(value.range);
    }
}

struct Value {
    range: Range<usize>,
    quoted: bool,
}

fn parse_value(text: &str, start: usize, env_style: bool, to_line_end: bool) -> Option<Value> {
    let rest = &text[start..];
    let quoted = regex!(
        r#"^(?:\\"((?:[^"\\\n]|\\[^"\n])*)\\"|[a-zA-Z]{0,2}"((?:[^"\\\n]|\\.)*)"|[a-zA-Z]{0,2}'((?:[^'\\\n]|\\.)*)'|`([^`\n]*)`)"#
    );
    if let Some(caps) = quoted.captures(rest) {
        let m = caps.iter().skip(1).flatten().next()?;
        return Some(Value { range: start + m.start()..start + m.end(), quoted: true });
    }
    // `prompt('Password: ', x)`: the quote ends the string that the name is in.
    if regex!(r#"^["'`](?:[\s,;)\]}]|$)"#).is_match(rest) {
        return None;
    }
    // A quote that is not closed on this line is skipped, and the rest counts as unquoted.
    let open_quote = regex!(r#"^\\?["'`]"#).find(rest).map_or(0, |m| m.end());
    let body = &rest[open_quote..];
    let unquoted = if to_line_end || open_quote > 0 {
        regex!(r"^[^\n]+")
    } else if env_style {
        regex!(r"^\S+")
    } else {
        regex!(r#"^[^\s"'`]+(?:\([^\s]*)?"#)
    };
    let found = unquoted.find(body)?.as_str();
    let trimmed = found.trim_end_matches([',', ';', ')', ']', '}', ' ', '\t']);
    let len = if trimmed.is_empty() { found.len() } else { trimmed.len() };
    let begin = start + open_quote;
    Some(Value { range: begin..begin + len, quoted: false })
}

/// Split `fooBar_BAZ-2` into `foo`, `bar`, `baz`, `2`.
fn split_words(name: &str) -> Vec<String> {
    let mut words = Vec::new();
    for part in name.split(|c: char| !c.is_ascii_alphanumeric()) {
        let bytes = part.as_bytes();
        let mut start = 0;
        for i in 1..bytes.len() {
            let after_lower = !bytes[i - 1].is_ascii_uppercase() && bytes[i].is_ascii_uppercase();
            let last_of_caps = bytes[i - 1].is_ascii_uppercase()
                && bytes[i].is_ascii_uppercase()
                && bytes.get(i + 1).is_some_and(|b| b.is_ascii_lowercase());
            if after_lower || last_of_caps {
                words.push(part[start..i].to_ascii_lowercase());
                start = i;
            }
        }
        if start < part.len() {
            words.push(part[start..].to_ascii_lowercase());
        }
    }
    words
}

fn is_secret_name(words: &[String]) -> bool {
    let is_suffix = |w: &str| {
        w.bytes().all(|b| b.is_ascii_digit())
            || matches!(
                w,
                "prod" | "production" | "staging" | "dev" | "development" | "test" | "live"
                    | "old" | "new" | "base" | "value" | "hash" | "b64" | "base64"
            )
    };
    let mut words = words;
    while let [init @ .., last] = words
        && !init.is_empty()
        && is_suffix(last)
    {
        words = init;
    }

    let Some((last, init)) = words.split_last() else {
        return false;
    };
    const ENDINGS: [&str; 11] = [
        "password", "passwd", "passphrase", "passcode", "mnemonic", "secret", "token", "apikey",
        "secretkey", "accesskey", "privatekey",
    ];
    if ENDINGS.iter().any(|e| last.ends_with(e)) {
        return true;
    }
    match last.as_str() {
        "sshpass" => true,
        // Alone these are the working directory and a test result.
        "pwd" | "pass" => !init.is_empty(),
        "key" => init.last().is_some_and(|w| {
            matches!(
                w.as_str(),
                "api" | "access" | "secret" | "private" | "auth" | "signing" | "encryption"
                    | "master" | "account" | "shared" | "session" | "deploy" | "license"
                    | "service" | "role" | "admin" | "subscription" | "webhook" | "jwt" | "hmac"
            )
        }),
        _ => false,
    }
}

/// Values that stand for a secret but are none: `$TOKEN`, `<your-token>`, `null`.
fn is_placeholder(value: &str) -> bool {
    let value = value.trim();
    regex!(r"^(?:\$(?:[A-Z_][A-Z0-9_]*|[a-z_]+|\{[^}]*\}?|\(.*)|<[^>]*>?|\{\{.*|[{}\[\]|>()-]*)$")
        .is_match(value)
        || matches!(
            value.to_ascii_lowercase().as_str(),
            "null" | "none" | "nil" | "undefined" | "true" | "false" | "read" | "write"
        )
}

fn is_type(value: &str) -> bool {
    regex!(
        r"^(?:&(?:'\w+)?|&?(?:str|String|string|bytes|Bytes|bool|boolean|int|number|any|unknown|SecretStr|SecretString)|(?:Option|Optional|Vec|Arc|Box|Secret|Cow|list|List)[<\[].*)\??$"
    )
    .is_match(value)
}

/// An unquoted value that is an expression, so source code stays readable.
fn is_code(value: &str) -> bool {
    regex!(
        r#"^[&*!]?(?:<?[A-Za-z_]\w*!\[|[A-Za-z_]\w*\[\w+\]$|[A-Za-z_][\w.:!]*\((?:$|["'&)]|[\w.]+[,)]|[\w.]+$)|(?:self|this|req|request|res|response|config|cfg|settings|options|opts|args|props|secrets|var|local|process\.env|os\.environ|import\.meta\.env)[.\[])"#
    )
    .is_match(value)
}

// -- Randomness --

fn find_random_strings(text: &str, out: &mut Vec<Range<usize>>) {
    let run = regex!(r"[A-Za-z0-9+/_-]{20,}={0,2}");
    let checksum_before = regex!(r"(?i)(?:\bsha\d+:|\bmd5:|\bh1:|/nix/store/)$");
    for m in run.find_iter(text) {
        let s = m.as_str();
        // Checksums in lock files, SSH public keys, mangled symbols.
        if regex!(r"^(?:_ZN|_R[A-Z]|sha(?:1|256|384|512)-|/nix/store/|AAAA[BCE][23][NV])").is_match(s) {
            continue;
        }
        let mut before = m.start().saturating_sub(16);
        while !text.is_char_boundary(before) {
            before += 1;
        }
        if checksum_before.is_match(&text[before..m.start()]) {
            continue;
        }

        if is_random_mixed(s) {
            out.push(m.range());
            continue;
        }
        // Parts of a path, or of a name with separators.
        for separators in [&['/'][..], &['/', '+', '_', '-', '=']] {
            let mut start = m.start();
            for part in s.split(separators) {
                if is_random_mixed(part) || is_random_single_case(part) {
                    out.push(start..start + part.len());
                }
                start += part.len() + 1;
            }
        }
    }
}

/// Hex that is longer than a git commit, such as a key from `openssl rand -hex 32`.
fn find_long_hex(text: &str, out: &mut Vec<Range<usize>>) {
    let checksum_before =
        regex!(r"(?i)(?:sha-?\d|md5|blake|digest|checksum|integrity|hash|commit|\bzh:)[^\n]*$");
    // As printed by sha256sum.
    let file_after = regex!(r"^(?:  | \*)\S");
    for caps in regex!(r"\b(?:0x)?([0-9a-fA-F]{41,})\b").captures_iter(text) {
        let m = caps.get(1).unwrap();
        let line_start = text[..m.start()].rfind('\n').map_or(0, |i| i + 1);
        let before = &text[line_start..m.start()];
        let after = &text[m.end()..];
        let in_path = before.ends_with('/') || after.starts_with('/');
        if !in_path
            && !checksum_before.is_match(before)
            && !file_after.is_match(after)
            && m.as_str().bytes().any(|b| b.is_ascii_alphabetic())
            && entropy(m.as_str()) >= 3.0
        {
            out.push(m.range());
        }
    }
}

/// Generated strings of upper case, lower case and digits change between these at more than half
/// of the steps. Identifiers and paths do so much less, also when their entropy is as high.
fn is_random_mixed(s: &str) -> bool {
    s.len() >= MIN_RANDOM_LEN
        && s.bytes().any(|b| b.is_ascii_uppercase())
        && s.bytes().any(|b| b.is_ascii_lowercase())
        && s.bytes().any(|b| b.is_ascii_digit())
        && class_changes(s) >= 0.33
        && entropy(s) >= 3.7
}

/// The same for letters of one case with digits, such as base32 and base36.
fn is_random_single_case(s: &str) -> bool {
    let upper = s.bytes().any(|b| b.is_ascii_uppercase());
    let lower = s.bytes().any(|b| b.is_ascii_lowercase());
    let is_ulid = s.len() == 26 && s.starts_with("01");
    s.len() >= MIN_RANDOM_SINGLE_CASE_LEN
        && upper != lower
        && s.bytes().all(|b| b.is_ascii_alphanumeric())
        && !s.bytes().all(|b| b.is_ascii_hexdigit())
        && !is_ulid
        && class_changes(s) >= 0.17
        && entropy(s) >= 3.5
}

/// Share of neighboring alphanumeric characters that differ in class. The step from the capital
/// to the rest of a word, as in `getUserName`, does not count.
fn class_changes(s: &str) -> f64 {
    let class = |b: u8| match b {
        b'a'..=b'z' => Some(0),
        b'A'..=b'Z' => Some(1),
        b'0'..=b'9' => Some(2),
        _ => None,
    };
    let bytes = s.as_bytes();
    let (mut pairs, mut changes) = (0, 0);
    for (i, w) in bytes.windows(2).enumerate() {
        if let (Some(a), Some(b)) = (class(w[0]), class(w[1])) {
            pairs += 1;
            let word_start = w[0].is_ascii_uppercase()
                && w[1].is_ascii_lowercase()
                && bytes.get(i + 2).is_some_and(|c| c.is_ascii_lowercase());
            changes += usize::from(a != b && !word_start);
        }
    }
    if pairs == 0 { 0.0 } else { changes as f64 / pairs as f64 }
}

/// Shannon entropy in bits per character.
fn entropy(s: &str) -> f64 {
    let mut counts = [0usize; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let len = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Tokens are put together with concat! so that secret scanners do not report this file.

    fn assert_masked(text: &str, secret: &str) {
        assert!(text.contains(secret), "bad test: {secret:?} is not in {text:?}");
        let out = redact(text);
        assert!(!out.contains(secret), "{secret:?} still in {out:?}");
        assert!(out.contains(MASK), "nothing masked in {out:?}");
    }

    fn assert_kept(text: &str) {
        assert_eq!(redact(text), text);
    }

    #[test]
    fn known_tokens() {
        for token in [
            concat!("AKI", "AIOSFODNN7EXAMPLE"),
            concat!("gh", "p_abcdefghijklmnopqrstuvwxyzabcdefghij"),
            concat!("github", "_pat_11AAAAAAA0abcdefghijkl_mnopqrstuvwxyz"),
            concat!("gl", "pat-abcdefghijklmnopqrst"),
            concat!("sk", "-ant-api03-abcdefghijklmnopqrstuvwxyz"),
            concat!("sk", "-proj-abcdefghijklmnopqrstuvwxyz"),
            concat!("xo", "xb-123456789012-abcdefghijkl"),
            concat!("sk", "_live_abcdefghijklmnopqrstuvwx"),
            concat!("np", "m_abcdefghijklmnopqrstuvwxyzabcdefghij"),
            concat!("ey", "JhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.abcdefghijkl"),
        ] {
            assert_eq!(redact(&format!("got {token} here")), format!("got {MASK} here"));
        }
    }

    #[test]
    fn secrets_in_context() {
        assert_eq!(
            redact("postgres://app:hunter2@db:5432/x"),
            format!("postgres://app:{MASK}@db:5432/x")
        );
        assert_masked("postgres://app:p@ss@db/x", "p@ss");
        assert_eq!(
            redact("curl -H 'Authorization: Bearer abc123' https://x.dev"),
            format!("curl -H 'Authorization: Bearer {MASK}' https://x.dev")
        );
        assert_masked("< set-cookie: session=abc; Path=/", "abc");
        assert_masked("curl -u admin:hunter2 https://x.dev", "hunter2");
        assert_masked("mysql -u root -phunter2 shop", "hunter2");
        assert_masked("ALTER USER app WITH PASSWORD 'hunter2';", "hunter2");
        assert_masked("root:$6$saltsalt$abcdefghijklmnopqrstuv:19000:", "abcdefghijklmnopqrstuv");
    }

    #[test]
    fn named_values() {
        for text in [
            "DB_PASSWORD=hunter2",
            "export PGPASSWORD='hunter2'",
            "API_KEY_PROD=hunter2",
            "SECRET_KEY_BASE=hunter2",
            r#"{"user": "a", "clientSecret": "hunter2", "b": 1}"#,
            r#"{\"password\":\"hunter2\"}"#,
            "  password: hunter2",
            "aws_secret_access_key = hunter2",
            "error: password=hunter2",
            "deploy --api-key hunter2 --force",
            "deploy --token=hunter2 --force",
            r#"let password: &str = "hunter2";"#,
            r#"password := "hunter2""#,
            r#"config["password"] = "hunter2""#,
            "curl -H \"X-Api-Key: hunter2\" https://x.dev",
            "key passphrase: correct horse hunter2",
            "token: hunter2",
        ] {
            assert_masked(text, "hunter2");
        }
        assert_eq!(redact("A_TOKEN=x1 run --fast"), format!("A_TOKEN={MASK} run --fast"));
        // No part of the value is left over.
        assert_eq!(redact("DB_PASSWORD=a\"b'c(d&e,f"), format!("DB_PASSWORD={MASK}"));
        assert_eq!(redact(r#""password": "a\"b c""#), format!(r#""password": "{MASK}""#));
    }

    #[test]
    fn names_without_a_secret() {
        for text in [
            "Password:",
            "Password: \nnext line",
            "max_tokens: 4096",
            "total tokens=1234",
            "PWD=/home/dev/work",
            "TOKEN_URL=https://x.dev/token",
            "SECRET_NAME=db-main",
            "primary_key: user_id",
            "token: String,",
            "password: Option<String>,",
            "token=token",
            "password = os.environ[\"DB_PASSWORD\"]",
            "let token = parse_token(&input);",
            "API_KEY=$API_KEY",
            "api_key: ${{ secrets.API_KEY }}",
            "--token <TOKEN>  Token to use",
            "--password string   Password to use",
            "if token == other {",
            "Unexpected token: foo",
            "\"password\": null",
            "input('Password: ', stream=None)",
            "auth.token = creds.token",
            "fn_token: Token![fn],",
            "id-token: write",
            "# pass: 12",
        ] {
            assert_kept(text);
        }
    }

    #[test]
    fn random_strings() {
        for secret in [
            "tR8x/Kq2ZvW9+bN4mLs7/Yd3HcJf6PgT1aXe5UoQ",
            "Zk3vQ9xT7mLp2Rw8Yb4N",
            "q7Xv-2LmP_9sKdR4tYw8ZbN3cVfG6hJ1",
            "k3j9x7q2m5v8z1n4b6t0w3r5y7p9s2d4",
            "JBSW2Y3DPEHPK3PX7M2QK5ZT",
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        ] {
            assert_eq!(redact(&format!("value {secret} end")), format!("value {MASK} end"));
        }
    }

    #[test]
    fn ordinary_output_is_kept() {
        for text in [
            "commit 85aa441c18244943c759a19cf1b7c054692cad9e",
            "id 018f3c2a-7b1e-7c3d-9a4f-2b6c8d0e1f3a",
            "image@sha256:9b7c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c",
            "\"integrity\": \"sha512-Zk3vQ9xT7mLp2Rw8Yb4NZk3vQ9xT7mLp2Rw8Yb4N/A==\"",
            "256 SHA256:Zk3vQ9xT7mLp2Rw8Yb4NZk3vQ9xT7mLp2Rw8Yb4N dev@host (ED25519)",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJb4NZk3vQ9xT7mLp2Rw8Yb4N dev@host",
            "9b7c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c  app.tar.gz",
            "checksum = \"9b7c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c\"",
            "containers/9b7c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c/log",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "avx512vp2intersectvlintrin.h",
            "target/debug/build/tmux-mcp/e5f4c3b7fb4f7c5f/out/tmux_mcp-e5f4c3b7fb4f7c5f",
            "getUserByIdFromHTTP2ServerWithRetry3Times",
            "_ZN4core3fmt9Formatter9write_str17h9a8b7c6d5e4f3a2bE",
            "/home/dev/Projects/MyApp2/src/components/Button3D/index.test.tsx",
            "2026-12-26T10:11:12.345678Z INFO server listening on 0.0.0.0:3000",
            "pod/api-7d4b9c6f5d-x2k8p   1/1   Running   0   5d",
            "────────────────────────────────",
        ] {
            assert_kept(text);
        }
    }

    const BEGIN: &str = concat!("-----BEGIN OPENSSH PRI", "VATE KEY-----");
    const END: &str = concat!("-----END OPENSSH PRI", "VATE KEY-----");

    #[test]
    fn private_key_keeps_the_line_count() {
        assert_eq!(
            redact(&format!("$ cat id\n{BEGIN}\nabcd\nefgh==\n{END}\n$ ls\n")),
            format!("$ cat id\n{BEGIN}\n{MASK}\n{MASK}\n{END}\n$ ls\n")
        );
    }

    #[test]
    fn private_key_with_one_end_missing() {
        assert_eq!(
            redact(&format!("abcd\nefgh==\n{END}\n$ ls")),
            format!("{MASK}\n{MASK}\n{END}\n$ ls")
        );
        assert_eq!(
            redact(&format!("{BEGIN}\nabcd\n$ ls -l\nfile")),
            format!("{BEGIN}\n{MASK}\n$ ls -l\nfile")
        );
    }

    #[test]
    fn secret_that_begins_before_the_returned_part() {
        let text = "DB_PASSWORD=correct-horse\nnext";
        let from = text.find("horse").unwrap();
        assert_eq!(redact_from(text, from), format!("{MASK}\nnext"));
        assert_eq!(redact_from(text, text.find("next").unwrap()), "next");
    }
}
