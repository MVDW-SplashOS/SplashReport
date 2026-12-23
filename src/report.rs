//! Problem reporting: `splash-report` (run as root by splash-report.timer)
//! collects what went wrong since its last run and sends it to the
//! SplashOS developers, if the user allows it.
//!
//! What counts as a problem:
//! - a program crash (systemd-coredump: program, signal, the stack trace
//!   coredumpctl shows; never the core file itself),
//! - a system service that failed (its last journal lines),
//! - kernel errors in this boot (journal priority err and worse),
//! - a system update the Splash Boot Manager could not install.
//!
//! Each is sent once. Before anything leaves the computer, [`redact`]
//! removes the computer's name, user names and real names, network names
//! (Wi-Fi), IP and MAC addresses, and e-mail addresses. The computer is
//! identified only by an app-specific hash of its machine id
//! (`systemd-id128 machine-id --app-specific`), which cannot be turned
//! back into the machine id.
//!
//! /etc/splashos/report.conf (or /usr/share/splashos/report.conf, which
//! the build ships: on for development builds, off for releases):
//!
//! ```text
//! enabled=yes
//! url=https://diagnostics.splashos.com/report      (the default)
//! ```

use crate::sys::Sys;
use crate::kv::{kv, os_release, parse_kv};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub const CONFIGS: [&str; 2] = ["/etc/splashos/report.conf", "/usr/share/splashos/report.conf"];
pub const STATE_DIR: &str = "/var/lib/splashos/report";
pub const URL: &str = "https://diagnostics.splashos.com/report";
/// systemd-id128 --app-specific key: the hash is ours alone
pub const APP_ID: &str = "8d2b6f0e4c3a4f1d9a7e5b2c1f0e6d3a";
/// limits: a problem's detail, a report, reports waiting to be sent
pub const DETAIL_MAX: usize = 48 * 1024;
pub const REPORT_MAX: usize = 512 * 1024;
pub const OUTBOX_MAX: usize = 20;
pub const USAGE: &str = "usage: splash-report run | preview | status | enable | disable | app …";

/// One thing that went wrong.
#[derive(Debug, Clone, PartialEq)]
pub struct Problem {
    /// crash, service, kernel, update
    pub kind: &'static str,
    pub title: String,
    pub detail: String,
}

/// The settings: is reporting allowed, and where to.
#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    pub enabled: bool,
    pub url: String,
}

pub fn settings(sys: &dyn Sys) -> Settings {
    let get = |key: &str| {
        CONFIGS.iter().find_map(|c| {
            let v = kv(&parse_kv(&sys.read(c)?), key).to_string();
            (!v.is_empty()).then_some(v)
        })
    };
    Settings {
        enabled: matches!(get("enabled").as_deref(), Some("yes" | "true" | "1")),
        url: get("url").unwrap_or_else(|| URL.into()),
    }
}

/// What was already sent (state file `key=value`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct State {
    /// crashes up to this time (µs since the epoch) are sent
    pub since: u64,
    /// the boot the per-boot problems below belong to
    pub boot: String,
    /// failed services sent in this boot
    pub units: Vec<String>,
    pub kernel: bool,
    /// the update failure sent (its message)
    pub update: String,
    pub sent: u64,
    pub last_sent: String,
}

impl State {
    pub fn parse(text: &str) -> State {
        let p = parse_kv(text);
        State {
            since: kv(&p, "since").parse().unwrap_or(0),
            boot: kv(&p, "boot").into(),
            units: kv(&p, "units").split(',').filter(|u| !u.is_empty()).map(String::from).collect(),
            kernel: kv(&p, "kernel") == "yes",
            update: kv(&p, "update").into(),
            sent: kv(&p, "sent").parse().unwrap_or(0),
            last_sent: kv(&p, "last_sent").into(),
        }
    }

    pub fn to_text(&self) -> String {
        format!(
            "since={}\nboot={}\nunits={}\nkernel={}\nupdate={}\nsent={}\nlast_sent={}\n",
            self.since,
            self.boot,
            self.units.join(","),
            if self.kernel { "yes" } else { "no" },
            self.update.replace('\n', " "),
            self.sent,
            self.last_sent
        )
    }
}

// ---- redaction ---------------------------------------------------------

/// Words that identify this computer or its people.
pub fn private_words(sys: &dyn Sys) -> Vec<String> {
    let mut w = Vec::new();
    if let Some(h) = sys.read("/etc/hostname") {
        w.push(h.trim().to_string());
    }
    let h = sys.run("hostname", &[]);
    if h.ok {
        w.push(h.stdout.trim().to_string());
    }
    // coredumpctl prints these: they are why the report has a hash instead
    for id in ["/etc/machine-id", "/proc/sys/kernel/random/boot_id"] {
        let id = sys.read(id).unwrap_or_default().trim().to_string();
        w.push(id.replace('-', ""));
        w.push(id);
    }
    // whose program it is (accounts that are not in /etc/passwd too)
    for name in ["USER", "LOGNAME"] {
        w.extend(sys.env(name));
    }
    if let Some(home) = sys.env("HOME") {
        w.extend(home.trim_end_matches('/').rsplit('/').next().map(String::from));
    }
    // people: accounts from 1000 up, their names and real names
    for line in sys.read("/etc/passwd").unwrap_or_default().lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() >= 5 && f[2].parse::<u32>().is_ok_and(|u| (1000..60000).contains(&u)) {
            w.push(f[0].to_string());
            let real = f[4].split(',').next().unwrap_or("");
            w.push(real.to_string());
            w.extend(real.split_whitespace().map(String::from));
        }
    }
    // network names (Wi-Fi SSIDs, VPNs)
    let nm = sys.run("nmcli", &["-t", "-f", "NAME", "connection", "show"]);
    if nm.ok {
        w.extend(nm.stdout.lines().map(|l| l.replace("\\:", ":")));
    }
    w.retain(|x| x.chars().count() >= 3 && x != "root" && x != "localhost");
    w.sort_by_key(|x| std::cmp::Reverse(x.len()));
    w.dedup();
    w
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `text` with every whole-word `word` replaced (case-insensitive).
fn replace_word(text: &str, word: &str, with: &str) -> String {
    let lower = text.to_lowercase();
    let w = word.to_lowercase();
    if w.is_empty() || lower.len() != text.len() {
        // lowercasing changed byte offsets (rare scripts): plain replace
        return text.replace(word, with);
    }
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while let Some(off) = lower[i..].find(&w) {
        let (s, e) = (i + off, i + off + w.len());
        let before = text[..s].chars().next_back().is_some_and(is_word_char);
        let after = text[e..].chars().next().is_some_and(is_word_char);
        out.push_str(&text[i..s]);
        out.push_str(if before || after { &text[s..e] } else { with });
        i = e;
    }
    out.push_str(&text[i..]);
    out
}

fn hex_groups(t: &str, sep: char) -> Vec<&str> {
    t.split(sep).collect()
}

/// A network address or e-mail address token, replaced.
fn redact_token(t: &str) -> Option<&'static str> {
    let core = t.trim_matches(|c: char| ".,;()[]<>'\"".contains(c));
    if core.contains('@') && !core.contains('/') {
        let (user, domain) = core.split_once('@')?;
        // a real top-level domain: letters only, not a systemd unit
        // (user@1000.service) or a symbol version (memcpy@GLIBC_2.14)
        let tld = domain.rsplit_once('.').map(|(_, t)| t).unwrap_or("");
        let unit = ["service", "slice", "scope", "socket", "target", "mount", "timer", "path", "device", "swap", "so"].contains(&tld);
        if !user.is_empty() && !domain.starts_with('.') && (2..=24).contains(&tld.len()) && tld.chars().all(|c| c.is_ascii_alphabetic()) && !unit {
            return Some("<email>");
        }
    }
    let ip4 = core.split('/').next().unwrap_or("");
    let ip4 = ip4.rsplit_once(':').map_or(ip4, |(a, p)| if p.chars().all(|c| c.is_ascii_digit()) { a } else { ip4 });
    let parts: Vec<&str> = ip4.split('.').collect();
    if parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u8>().is_ok()) {
        // versions like 1.2.3.4 look the same; only real-looking addresses
        // (not 0.x / x.0.0.0) are taken out
        if parts[0] != "0" {
            return Some("<ip>");
        }
    }
    let mac = hex_groups(core, ':');
    if mac.len() == 6 && mac.iter().all(|g| g.len() == 2 && g.chars().all(|c| c.is_ascii_hexdigit())) {
        return Some("<mac>");
    }
    let six = core.split('/').next().unwrap_or("").split('%').next().unwrap_or("");
    let groups = hex_groups(six, ':');
    if (groups.len() >= 4 || (six.contains("::") && groups.len() >= 3))
        && groups.iter().all(|g| g.len() <= 4 && g.chars().all(|c| c.is_ascii_hexdigit()))
        && groups.iter().any(|g| !g.is_empty())
    {
        return Some("<ip>");
    }
    None
}

/// `text` with web and file addresses replaced: they say what someone was
/// looking at.
fn without_addresses(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("://") {
        let scheme = rest[..at].bytes().rev().take_while(|b| b.is_ascii_alphanumeric() || b"+-.".contains(b)).count();
        let after = &rest[at + 3..];
        let end = after.find(|c: char| c.is_whitespace() || "\"<>`".contains(c)).unwrap_or(after.len());
        if scheme == 0 || end == 0 {
            out.push_str(&rest[..at + 3]);
            rest = after;
            continue;
        }
        out.push_str(&rest[..at - scheme]);
        out.push_str("<url>");
        // (what ends the sentence or closes the quote is not the address's)
        let address = &after[..end];
        out.push_str(&address[address.trim_end_matches(['.', ',', ';', ')', ']', '\'']).len()..]);
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

/// `text` without anything that identifies the computer or its users.
pub fn redact(text: &str, words: &[String]) -> String {
    let text = without_addresses(text);
    let mut out = String::with_capacity(text.len());
    let mut token = String::new();
    let flush = |token: &mut String, out: &mut String| {
        match redact_token(token) {
            Some(r) => {
                // keep surrounding punctuation
                let lead: String = token.chars().take_while(|c| "([<'\"".contains(*c)).collect();
                let trail: String = token.chars().rev().take_while(|c| ".,;)]>'\"".contains(*c)).collect::<Vec<_>>().into_iter().rev().collect();
                out.push_str(&lead);
                out.push_str(r);
                out.push_str(&trail);
            }
            None => out.push_str(token),
        }
        token.clear();
    };
    for c in text.chars() {
        if c.is_whitespace() || c == '=' {
            flush(&mut token, &mut out);
            out.push(c);
        } else {
            token.push(c);
        }
    }
    flush(&mut token, &mut out);
    for w in words {
        out = replace_word(&out, w, "<private>");
    }
    out
}

fn cap(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut cut = s.len() - max;
        while !s.is_char_boundary(cut) {
            cut += 1;
        }
        // the end of a log is what matters most
        s = format!("[… {cut} bytes left out]\n{}", &s[cut..]);
    }
    s
}

// ---- collection --------------------------------------------------------

pub fn signal_name(sig: i64) -> String {
    match sig {
        4 => "SIGILL".into(),
        6 => "SIGABRT".into(),
        7 => "SIGBUS".into(),
        8 => "SIGFPE".into(),
        11 => "SIGSEGV".into(),
        5 => "SIGTRAP".into(),
        31 => "SIGSYS".into(),
        n => format!("signal {n}"),
    }
}

pub struct Reporter<'a> {
    pub sys: &'a dyn Sys,
    pub dir: PathBuf,
}

impl<'a> Reporter<'a> {
    pub fn new(sys: &'a dyn Sys, dir: &Path) -> Reporter<'a> {
        Reporter { sys, dir: dir.to_path_buf() }
    }

    fn state_path(&self) -> PathBuf {
        self.dir.join("state")
    }

    fn outbox(&self) -> PathBuf {
        self.dir.join("outbox")
    }

    pub fn state(&self) -> State {
        std::fs::read_to_string(self.state_path()).map(|t| State::parse(&t)).unwrap_or_default()
    }

    fn save(&self, s: &State) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        let tmp = self.dir.join("state.tmp");
        std::fs::write(&tmp, s.to_text())?;
        std::fs::rename(tmp, self.state_path())
    }

    fn now_us(&self) -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_micros() as u64).unwrap_or(0)
    }

    /// What went wrong since `state`, and the state after sending it.
    pub fn collect(&self, state: &State, update: Option<(bool, String, String)>) -> (Vec<Problem>, State) {
        let sys = self.sys;
        let mut next = state.clone();
        let boot = sys.read("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim().to_string();
        if boot != state.boot {
            next.boot = boot;
            next.units.clear();
            next.kernel = false;
        }
        let mut problems = Vec::new();

        // crashes
        let since = if state.since == 0 { "-1d".to_string() } else { format!("@{}", state.since / 1_000_000) };
        let list = sys.run("coredumpctl", &["--no-pager", "-q", "--json=short", "list", "--since", &since]);
        let crashes: Vec<Value> = if list.ok { serde_json::from_str(&list.stdout).unwrap_or_default() } else { Vec::new() };
        for c in crashes {
            let time = c.get("time").and_then(Value::as_u64).unwrap_or(0);
            if time <= state.since {
                continue;
            }
            next.since = next.since.max(time);
            let exe = c.get("exe").and_then(Value::as_str).unwrap_or("?");
            let pid = c.get("pid").and_then(Value::as_i64).unwrap_or(0).to_string();
            let sig = signal_name(c.get("sig").and_then(Value::as_i64).unwrap_or(0));
            let program = exe.rsplit('/').next().unwrap_or(exe);
            let info = sys.run("coredumpctl", &["--no-pager", "-q", "info", &pid]);
            problems.push(Problem { kind: "crash", title: format!("{program} crashed ({sig})"), detail: format!("{exe}\n\n{}", info.stdout) });
        }
        if next.since == 0 {
            next.since = self.now_us();
        }

        // failed services, once per boot
        let failed = sys.run("systemctl", &["--no-pager", "--failed", "--plain", "--no-legend", "list-units"]);
        for line in failed.stdout.lines() {
            let unit = line.split_whitespace().next().unwrap_or("").to_string();
            if unit.is_empty() || next.units.contains(&unit) {
                continue;
            }
            let log = sys.run("journalctl", &["--no-pager", "-q", "-b", "-u", &unit, "-n", "80", "-o", "short-monotonic"]);
            problems.push(Problem { kind: "service", title: format!("{unit} failed"), detail: log.stdout });
            next.units.push(unit);
        }

        // kernel errors, once per boot
        if !next.kernel {
            let k = sys.run("journalctl", &["--no-pager", "-q", "-k", "-b", "-p", "err", "-o", "short-monotonic"]);
            if k.ok && !k.stdout.trim().is_empty() {
                problems.push(Problem { kind: "kernel", title: "Kernel errors".into(), detail: k.stdout });
                next.kernel = true;
            }
        }

        // a failed system update, once per failure
        if let Some((false, version, message)) = update {
            let key = format!("{version}: {message}");
            if key != state.update {
                problems.push(Problem { kind: "update", title: format!("Update to {version} failed"), detail: message });
                next.update = key;
            }
        }
        (problems, next)
    }

    /// The report sent for `problems`: JSON, redacted, within the limits.
    pub fn report(&self, problems: &[Problem]) -> Value {
        let machine = self.sys.run("systemd-id128", &["machine-id", &format!("--app-specific={APP_ID}")]);
        self.report_of(problems, machine.stdout.trim())
    }

    /// The same, about one program (`app.rs`) on the computer `machine`.
    pub fn app_report(&self, problems: &[Problem], machine: &str, name: &str, version: &str) -> Value {
        let mut report = self.report_of(problems, machine);
        report["app"] = json!({"name": name, "version": version});
        report
    }

    fn report_of(&self, problems: &[Problem], machine: &str) -> Value {
        let sys = self.sys;
        let words = private_words(sys);
        let osr = sys.read("/etc/os-release").or_else(|| sys.read("/usr/lib/os-release")).unwrap_or_default();
        let field = |k: &str| os_release(&osr, k).unwrap_or_default();
        let cpu = sys
            .read("/proc/cpuinfo")
            .unwrap_or_default()
            .lines()
            .find_map(|l| l.strip_prefix("model name")?.split_once(':').map(|(_, v)| v.trim().to_string()))
            .unwrap_or_default();
        let mem_kb: u64 = sys
            .read("/proc/meminfo")
            .unwrap_or_default()
            .lines()
            .find_map(|l| l.strip_prefix("MemTotal:")?.split_whitespace().next()?.parse().ok())
            .unwrap_or(0);
        let dmi = |f: &str| sys.read(&format!("/sys/class/dmi/id/{f}")).unwrap_or_default().trim().to_string();
        let mut budget = REPORT_MAX.saturating_sub(4096);
        let list: Vec<Value> = problems
            .iter()
            .map(|p| {
                let detail = cap(redact(&p.detail, &words), DETAIL_MAX.min(budget));
                budget = budget.saturating_sub(detail.len());
                json!({"kind": p.kind, "title": redact(&p.title, &words), "detail": detail})
            })
            .collect();
        json!({
            "schema": 1,
            "machine": machine,
            "os": {
                "name": field("PRETTY_NAME"),
                "version_id": field("VERSION_ID"),
                "image_version": field("IMAGE_VERSION"),
                "variant": field("VARIANT_ID"),
            },
            "kernel": sys.run("uname", &["-r"]).stdout.trim(),
            "hardware": {
                "cpu": cpu,
                "memory_mib": mem_kb / 1024,
                "vendor": dmi("sys_vendor"),
                "product": dmi("product_name"),
            },
            "problems": list,
        })
    }

    /// Queue a report and send everything waiting; returns how many were sent.
    pub fn run(&self, update: Option<(bool, String, String)>) -> Result<usize, String> {
        let settings = settings(self.sys);
        if !settings.enabled {
            return Ok(0);
        }
        let state = self.state();
        let (problems, mut next) = self.collect(&state, update);
        if !problems.is_empty() {
            self.queue(&self.report(&problems))?;
        }
        // the state moves on even when sending fails: the reports wait in the outbox
        self.save(&next).map_err(|e| format!("could not save the report state: {e}"))?;
        let sent = self.send(&settings.url)?;
        if sent > 0 {
            next.sent += sent as u64;
            next.last_sent = self.sys.run("date", &["-u", "+%Y-%m-%d %H:%M UTC"]).stdout.trim().to_string();
            self.save(&next).map_err(|e| format!("could not save the report state: {e}"))?;
        }
        Ok(sent)
    }

    /// Puts a report with those waiting to be sent.
    pub fn queue(&self, report: &Value) -> Result<(), String> {
        let outbox = self.outbox();
        std::fs::create_dir_all(&outbox).map_err(|e| format!("{}: {e}", outbox.display()))?;
        let name = format!("{}-{}.json", self.now_us(), std::process::id());
        let body = serde_json::to_string(report).unwrap_or_default();
        std::fs::write(outbox.join(name), body).map_err(|e| format!("could not queue the report: {e}"))
    }

    /// The HTTP status of the answer to `file`, sent with curl or else wget
    /// (not every distribution has both); 0: there was none.
    fn post(&self, file: &Path, url: &str) -> u16 {
        let sys = self.sys;
        if !sys.which("curl") && sys.which("wget") {
            let out = sys.run(
                "wget",
                &[
                    "-q", "-S", "-O", "/dev/null", "--timeout=60", "--tries=1", "--user-agent=splash-report/1",
                    "--header=Content-Type: application/json", &format!("--post-file={}", file.display()), url,
                ],
            );
            // the last answer's status line, among its headers on stderr
            let status = out.stderr.lines().rev().find_map(|l| l.trim().strip_prefix("HTTP/")?.split(' ').nth(1));
            return status.and_then(|s| s.parse().ok()).unwrap_or(0);
        }
        let data = format!("@{}", file.display());
        let out = sys.run(
            "curl",
            &[
                "-sS", "--max-time", "60", "-o", "/dev/null", "-w", "%{http_code}",
                "-H", "Content-Type: application/json", "-H", "User-Agent: splash-report/1",
                "--data-binary", &data, url,
            ],
        );
        out.stdout.trim().parse().unwrap_or(0)
    }

    /// Sends everything waiting; returns how many were sent.
    pub fn send(&self, url: &str) -> Result<usize, String> {
        let Ok(files) = std::fs::read_dir(self.outbox()) else { return Ok(0) };
        let mut waiting: Vec<PathBuf> = files.filter_map(|e| e.ok().map(|e| e.path())).collect();
        waiting.sort();
        // too many waiting (offline for long): the oldest go
        while waiting.len() > OUTBOX_MAX {
            let _ = std::fs::remove_file(waiting.remove(0));
        }
        let mut sent = 0;
        for f in &waiting {
            match self.post(f, url) {
                200..=299 => {
                    let _ = std::fs::remove_file(f);
                    sent += 1;
                }
                // refused for good (not a valid report): sending it again won't help
                code @ 400..=499 if code != 408 && code != 429 => {
                    let _ = std::fs::remove_file(f);
                }
                // offline, server down or busy: try again next time
                _ => break,
            }
        }
        Ok(sent)
    }

    /// What would be sent now (nothing is recorded or sent).
    pub fn preview(&self, update: Option<(bool, String, String)>) -> String {
        let (problems, _) = self.collect(&self.state(), update);
        if problems.is_empty() {
            return "No problems to report.\n".into();
        }
        serde_json::to_string_pretty(&self.report(&problems)).unwrap_or_default() + "\n"
    }

    /// Switch reporting on or off (/etc/splashos/report.conf; root).
    pub fn set_enabled(&self, conf: &Path, on: bool) -> Result<(), String> {
        let old = std::fs::read_to_string(conf).unwrap_or_default();
        let mut lines: Vec<String> = old.lines().filter(|l| !l.trim_start().starts_with("enabled")).map(String::from).collect();
        lines.push(format!("enabled={}", if on { "yes" } else { "no" }));
        if let Some(d) = conf.parent() {
            std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
        }
        std::fs::write(conf, lines.join("\n") + "\n").map_err(|e| format!("could not write {}: {e}", conf.display()))
    }
}

/// `splash-report ARGS`: exit 0 ok, 1 failed, 2 usage.
pub fn main(r: &Reporter, conf: &Path, update: Option<(bool, String, String)>, args: &[String], out: &mut dyn std::io::Write) -> i32 {
    let res = match args.first().map(String::as_str) {
        Some("run") => r.run(update).map(|n| format!("sent {n}\n")),
        Some("preview") => Ok(r.preview(update)),
        Some("status") => {
            let (s, st) = (settings(r.sys), r.state());
            Ok(format!("enabled={}\nsent={}\nlast_sent={}\n", if s.enabled { "yes" } else { "no" }, st.sent, st.last_sent))
        }
        Some(a @ ("enable" | "disable")) => r.set_enabled(conf, a == "enable").map(|_| "OK\n".to_string()),
        _ => {
            let _ = writeln!(out, "{USAGE}");
            return 2;
        }
    };
    match res {
        Ok(text) => {
            let _ = write!(out, "{text}");
            0
        }
        Err(e) => {
            let _ = writeln!(out, "ERROR {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests;
