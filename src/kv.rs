//! `key=value` files (report.conf, the state file, `splash-update status`)
//! and os-release fields.

/// The `key=value` lines of `text` (comments and blank lines skipped).
pub fn parse_kv(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

/// The value of `key` ("" when missing).
pub fn kv<'a>(pairs: &'a [(String, String)], key: &str) -> &'a str {
    pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str()).unwrap_or("")
}

/// `KEY=value` / `KEY="value"` from os-release
pub fn os_release(text: &str, key: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
        .map(|v| v.trim().trim_matches('"').to_string())
        .filter(|v| !v.is_empty())
}

/// The last system update's result from `splash-update status` (SplashSettings'
/// root helper): (ok, version, message).
pub fn update_result(status: &str) -> Option<(bool, String, String)> {
    let p = parse_kv(status);
    let r = kv(&p, "result");
    (!r.is_empty()).then(|| (r == "ok", kv(&p, "result_version").to_string(), kv(&p, "result_message").to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing() {
        let p = parse_kv("# c\n\n a = 1 \nb=x=y\nnoeq\n");
        assert_eq!((kv(&p, "a"), kv(&p, "b"), kv(&p, "c")), ("1", "x=y", ""));
        assert_eq!(os_release("ID=splashos\nNAME=\"Splash OS\"\nE=\"\"\n", "NAME").as_deref(), Some("Splash OS"));
        assert_eq!(os_release("E=\"\"\n", "E"), None);
        assert_eq!(update_result("current=1\n"), None);
        assert_eq!(update_result("result=failed\nresult_version=2\nresult_message=damaged\n"), Some((false, "2".into(), "damaged".into())));
        assert_eq!(update_result("result=ok\n").map(|r| r.0), Some(true));
    }
}
