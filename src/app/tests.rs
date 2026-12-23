use super::*;
use crate::sys::{FakeSys, Out, RealSys};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|a| a.to_string()).collect()
}

#[test]
fn arguments() {
    let all = ["--name", "Surf", "--version", "1.2", "--ask", "/a", "--url", "http://x", "--", "/b", "--name", "c"];
    let app = App::parse(&args(&all)).unwrap();
    assert_eq!((app.name.as_str(), app.version.as_str()), ("Surf", "1.2"));
    assert_eq!((app.ask.as_deref(), app.url.as_deref()), (Some("/a"), Some("http://x")));
    assert_eq!(app.command, ["/b", "--name", "c"]);
    for wrong in [&["--name", "Surf"][..], &["--", "x"], &["--name", "Surf", "--"], &["--name"], &["x"]] {
        assert_eq!(App::parse(&args(wrong)), None, "{wrong:?}");
    }
}

fn surf() -> App {
    App { name: "Surf".into(), version: "1.2".into(), command: vec!["surf".into()], ..App::default() }
}

#[test]
fn the_problem() {
    let f = FakeSys::new();
    let title = |left: &str, signal| problem(&f, &surf(), signal, 7, left).title;
    let trace = "signal\n/opt/surf/libcef.so(+0x12ab) [0x7f00]\n/lib/libc.so.6(+0x1) [0x7f01]\n";
    assert_eq!(title(trace, 11), "Surf crashed (SIGSEGV) in libcef.so");
    assert_eq!(title(&format!("reason: panicked at a.rs:1:2\n{trace}"), 6), "Surf crashed (SIGABRT): panicked at a.rs:1:2");
    let deep = "/lib/libc.so.6(abort+0x1) [0x1]\n/usr/lib/libgtk-4.so.1(+0x2) [0x2]\n";
    assert_eq!(title(deep, 6), "Surf crashed (SIGABRT) in libgtk-4.so.1");
    assert_eq!(title("/lib/libc.so.6(abort+0x1) [0x1]\n", 6), "Surf crashed (SIGABRT) in libc.so.6");
    assert_eq!(title("words (nothing)", 5), "Surf crashed (SIGTRAP)");
    assert!(!f.ran("coredumpctl"));
    f.command("coredumpctl").on("coredumpctl", Out::ok("from systemd"));
    assert_eq!(problem(&f, &surf(), 11, 7, "").detail, "from systemd");
    assert!(f.ran("coredumpctl --no-pager -q info 7"));
    assert_eq!(problem(&f, &surf(), 11, 7, trace).detail, trace);
}

#[test]
fn folders() {
    let f = FakeSys::new();
    assert_eq!(state_dir(&f), None);
    f.set_env("HOME", "/home/x");
    assert_eq!(state_dir(&f), Some("/home/x/.local/state/splash-report".into()));
    f.set_env("XDG_STATE_HOME", "relative");
    assert_eq!(state_dir(&f), Some("/home/x/.local/state/splash-report".into()));
    f.set_env("XDG_STATE_HOME", "/s");
    assert_eq!(state_dir(&f), Some("/s/splash-report".into()));
}

/// The real system, with its own HOME and PATH, and curl's or wget's answer.
struct Home {
    real: RealSys,
    dir: PathBuf,
    off: bool,
    hidden: &'static str,
}

impl Home {
    fn new(name: &str) -> Home {
        let dir = std::env::temp_dir().join(format!("splash-report-app-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Home { real: RealSys::default(), dir, off: false, hidden: "" }
    }

    fn script(&self, name: &str, text: &str) -> String {
        let path = self.dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{text}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path.display().to_string()
    }

    fn left(&self) -> Vec<String> {
        let dir = self.dir.join("splash-report");
        let mut all: Vec<_> = walk(&dir).iter().map(|p| p.strip_prefix(&dir).unwrap().display().to_string()).collect();
        all.sort();
        all
    }
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path());
    entries.flat_map(|p| if p.is_dir() { walk(&p) } else { vec![p] }).collect()
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Sys for Home {
    fn run(&self, cmd: &str, args: &[&str]) -> Out {
        self.real.run(cmd, args)
    }
    fn run_input(&self, cmd: &str, args: &[&str], input: &str) -> Out {
        self.real.run_input(cmd, args, input)
    }
    fn run_stream(&self, cmd: &str, args: &[&str], line: &mut dyn FnMut(&str)) -> Out {
        self.real.run_stream(cmd, args, line)
    }
    fn read(&self, path: &str) -> Option<String> {
        // (a SplashOS machine's own settings are not this test's)
        (!path.ends_with("report.conf")).then(|| self.real.read(path)).flatten()
    }
    fn exists(&self, path: &str) -> bool {
        self.real.exists(path)
    }
    fn is_block(&self, path: &str) -> bool {
        self.real.is_block(path)
    }
    fn which(&self, name: &str) -> bool {
        name != self.hidden && self.real.which(name)
    }
    fn env(&self, key: &str) -> Option<String> {
        match key {
            "XDG_STATE_HOME" => Some(self.dir.display().to_string()),
            "SPLASH_REPORT" => self.off.then(|| "off".into()),
            _ => self.real.env(key),
        }
    }
    fn euid(&self) -> u32 {
        self.real.euid()
    }
    fn canonicalize(&self, path: &str) -> String {
        self.real.canonicalize(path)
    }
    fn free_bytes(&self, path: &str) -> Option<u64> {
        self.real.free_bytes(path)
    }
}

/// A server that takes `n` reports; what it got.
fn server(n: usize) -> (String, std::thread::JoinHandle<Vec<Value>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/report", listener.local_addr().unwrap());
    let thread = std::thread::spawn(move || {
        let mut got = Vec::new();
        for stream in listener.incoming().take(n) {
            let mut stream = stream.unwrap();
            let (mut data, mut part) = (Vec::new(), [0; 4096]);
            loop {
                let n = stream.read(&mut part).unwrap();
                data.extend_from_slice(&part[..n]);
                let text = String::from_utf8_lossy(&data);
                let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
                let length = head.lines().find_map(|l| l.to_lowercase().strip_prefix("content-length: ")?.parse().ok());
                if body.len() >= length.unwrap_or(0) {
                    assert!(head.to_lowercase().contains("content-type: application/json"), "{head}");
                    got.push(serde_json::from_str(body).unwrap());
                    break;
                }
            }
            stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").unwrap();
        }
        got
    });
    (url, thread)
}

const CRASH: &str =
    "echo 'reason: panicked at a.rs:1' > $SPLASH_REPORT_FILE; echo 'on https://a.example/?q=1' >> $SPLASH_REPORT_FILE; kill -SEGV $$";

fn app(home: &Home, program: &str, ask: &str, url: &str) -> App {
    App {
        ask: Some(home.script("ask", ask)),
        url: Some(url.into()),
        command: vec![home.script("program", program), "an arg".into()],
        ..surf()
    }
}

/// (One test: signal handlers and the child are the process's.)
#[test]
fn programs() {
    // ends by itself: its exit code, and nothing is asked
    let mut home = Home::new("ends");
    let asked = home.dir.join("asked");
    let ask = format!("touch {}", asked.display());
    let none = "http://127.0.0.1:9/";
    assert_eq!(run(&home, &app(&home, "[ \"$1\" = 'an arg' ] && exit 7", &ask, none)), 7);
    // ended by someone: no crash
    assert_eq!(run(&home, &app(&home, "kill -KILL $$", &ask, none)), 137);
    assert_eq!(run(&home, &app(&home, "kill -TERM $$", &ask, none)), 143);
    assert!(!asked.exists());
    assert_eq!(home.left(), [""; 0]);
    // asked to end: the program is what ends
    let stopped = app(&home, "trap 'exit 3' TERM; kill -TERM $PPID; sleep 5 & wait", &ask, none);
    assert_eq!(run(&home, &stopped), 3);
    // no such program
    assert_eq!(run(&home, &App { command: vec!["/nonexistent/x".into()], ..surf() }), 127);

    // it crashes: shown, and not allowed
    let seen = home.dir.join("seen");
    let show = format!("cp \"${{1#--crash-report=}}\" {}; [ -z \"$SPLASH_REPORT_FILE\" ]", seen.display());
    assert_eq!(run(&home, &app(&home, CRASH, &format!("{show}; exit 1"), none)), 139);
    let text = std::fs::read_to_string(&seen).unwrap();
    assert!(text.starts_with("Surf crashed (SIGSEGV): panicked at a.rs:1\n\nSurf 1.2\n"), "{text}");
    assert!(text.contains("on <url>"), "{text}");
    assert_eq!(home.left(), ["id"], "nothing waits");

    // allowed, but no network: it waits, and goes at the next start
    assert_eq!(run(&home, &app(&home, CRASH, &show, none)), 139);
    assert_eq!(home.left().len(), 2, "{:?}", home.left());
    let (url, got) = server(2);
    assert_eq!(run(&home, &app(&home, "sleep 1", &show, &url)), 0);
    assert_eq!(home.left(), ["id"]);
    // and with wget where there is no curl
    home.hidden = "curl";
    assert_eq!(run(&home, &app(&home, CRASH, &show, &url)), 139);
    assert_eq!(home.left(), ["id"]);
    let got = got.join().unwrap();
    let id = std::fs::read_to_string(home.dir.join("splash-report/id")).unwrap();
    for report in &got {
        assert_eq!(report["app"], serde_json::json!({"name": "Surf", "version": "1.2"}));
        assert_eq!(report["machine"].as_str(), Some(id.as_str()));
        assert_eq!(report["schema"], 1);
    }
}

#[test]
fn nobody_to_ask() {
    let mut home = Home::new("nobody");
    home.hidden = "zenity";
    assert!(!allowed(&home, &surf(), Path::new("/x")));
}
