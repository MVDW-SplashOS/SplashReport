//! `splash-report app`: crash reports for a program that comes as a package
//! of its own (an AppImage, a tarball), on any Linux distribution.
//!
//! It starts the program and stays its parent. When the program crashes, the
//! user sees the whole report and decides: nothing is sent without that. No
//! root, no systemd and no other SplashOS part is needed.
//!
//! ```text
//! splash-report app --name Surf --version 1.2 --ask ./surf -- ./surf ARGS
//! ```
//!
//! What the program can do for a better report: write to the file named by
//! `SPLASH_REPORT_FILE` when it crashes. All of it goes into the report; a
//! line `reason: …` goes into the title, and so does the first module of a
//! stack trace in the form of glibc's backtrace_symbols_fd.
//!
//! `--ask PROGRAM` is run as `PROGRAM --crash-report=FILE` and shows FILE to
//! the user; exit 0 sends it. Without it zenity asks, if there is one; else
//! nothing is sent.
//!
//! The computer is only known by a random number made for this
//! (`$XDG_STATE_HOME/splash-report/id`); deleting it makes a new one.
//! `SPLASH_REPORT=off` in the environment: the program just runs.

use crate::report::{settings, signal_name, Problem, Reporter};
use crate::sys::Sys;
use serde_json::Value;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicI32, Ordering};

pub const USAGE: &str =
    "usage: splash-report app --name NAME [--version V] [--ask PROGRAM] [--url URL] -- PROGRAM [ARGS]";
/// Where the program may write what it knows about its crash.
pub const FILE: &str = "SPLASH_REPORT_FILE";

/// Signals that mean the program itself went wrong (not that something
/// ended it).
const CRASHES: [i32; 7] =
    [libc::SIGILL, libc::SIGTRAP, libc::SIGABRT, libc::SIGBUS, libc::SIGFPE, libc::SIGSEGV, libc::SIGSYS];

#[derive(Debug, Clone, Default, PartialEq)]
pub struct App {
    pub name: String,
    pub version: String,
    pub ask: Option<String>,
    pub url: Option<String>,
    pub command: Vec<String>,
}

impl App {
    /// The arguments after `app`.
    pub fn parse(args: &[String]) -> Option<App> {
        let mut app = App::default();
        let mut args = args.iter();
        while let Some(a) = args.next() {
            match a.as_str() {
                "--name" => app.name = args.next()?.clone(),
                "--version" => app.version = args.next()?.clone(),
                "--ask" => app.ask = Some(args.next()?.clone()),
                "--url" => app.url = Some(args.next()?.clone()),
                "--" => {
                    app.command = args.cloned().collect();
                    break;
                }
                _ => return None,
            }
        }
        (!app.name.is_empty() && !app.command.is_empty()).then_some(app)
    }
}

/// The user's folder for this: the outbox, the state and the random id.
pub fn state_dir(sys: &dyn Sys) -> Option<PathBuf> {
    let state = sys.env("XDG_STATE_HOME").filter(|d| d.starts_with('/'));
    let base = state.map(PathBuf::from).or_else(|| Some(Path::new(&sys.env("HOME")?).join(".local/state")))?;
    Some(base.join("splash-report"))
}

/// This computer's random id, made the first time it is needed.
fn id(sys: &dyn Sys, dir: &Path) -> Option<String> {
    let file = dir.join("id");
    let fits = |s: &str| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit());
    if let Some(old) = std::fs::read_to_string(&file).ok().map(|s| s.trim().to_string()).filter(|s| fits(s)) {
        return Some(old);
    }
    let new = sys.read("/proc/sys/kernel/random/uuid")?.trim().replace('-', "");
    std::fs::create_dir_all(dir).ok()?;
    std::fs::write(file, &new).ok()?;
    fits(&new).then_some(new)
}

/// The module of a stack trace's line, `/usr/lib/libx.so(+0x12) [0x7f…]`.
fn module(line: &str) -> Option<&str> {
    let (path, rest) = line.trim().split_once('(')?;
    (path.starts_with('/') && rest.contains("+0x")).then(|| path.rsplit('/').next().unwrap_or(path))
}

/// The first module of a stack trace that is not the C library: most crashes
/// end there, and that says nothing about them.
fn culprit(trace: &str) -> Option<&str> {
    let modules: Vec<&str> = trace.lines().filter_map(module).collect();
    let system = |m: &str| ["libc.", "libgcc_s.", "libstdc++.", "ld-linux"].iter().any(|s| m.starts_with(s));
    modules.iter().find(|m| !system(m)).or(modules.first()).copied()
}

/// The crash: what the program left in its file, else what systemd-coredump
/// knows, where there is one.
pub fn problem(sys: &dyn Sys, app: &App, signal: i32, pid: u32, left: &str) -> Problem {
    let mut title = format!("{} crashed ({})", app.name, signal_name(signal.into()));
    if let Some(reason) = left.lines().find_map(|l| l.strip_prefix("reason: ")) {
        title = format!("{title}: {reason}");
    } else if let Some(module) = culprit(left) {
        title = format!("{title} in {module}");
    }
    let detail = if left.trim().is_empty() && sys.which("coredumpctl") {
        sys.run("coredumpctl", &["--no-pager", "-q", "info", &pid.to_string()]).stdout
    } else {
        left.to_string()
    };
    Problem { kind: "crash", title, detail }
}

/// The report as the user gets to see it: all of it.
pub fn shown(report: &Value) -> String {
    let text = |pointer: &str| match report.pointer(pointer) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    };
    format!(
        "{}\n\n{} {}\nSystem: {}, kernel {}\nComputer: {} {}, {}, {} MiB\nRandom number of this computer: {}\n\n{}\n",
        text("/problems/0/title"),
        text("/app/name"),
        text("/app/version"),
        text("/os/name"),
        text("/kernel"),
        text("/hardware/vendor"),
        text("/hardware/product"),
        text("/hardware/cpu"),
        text("/hardware/memory_mib"),
        text("/machine"),
        text("/problems/0/detail").trim(),
    )
}

/// Asks whether `file`, the report, may be sent. (It may take as long as it
/// takes: not through [`Sys`], which has a time limit.)
fn allowed(sys: &dyn Sys, app: &App, file: &Path) -> bool {
    let mut command = match &app.ask {
        Some(program) => {
            let mut c = Command::new(program);
            c.arg(format!("--crash-report={}", file.display()));
            c
        }
        None if sys.which("zenity") => {
            let mut c = Command::new("zenity");
            c.args(["--text-info", "--width=640", "--height=480", "--ok-label=Send Report", "--cancel-label=Don't Send"])
                .arg(format!("--title={} stopped unexpectedly. Send this report?", app.name))
                .arg(format!("--filename={}", file.display()));
            c
        }
        None => return false,
    };
    command.env_remove(FILE).status().is_ok_and(|s| s.success())
}

static CHILD: AtomicI32 = AtomicI32::new(0);

extern "C" fn pass_on(signal: libc::c_int) {
    let child = CHILD.load(Ordering::Relaxed);
    if child > 0 {
        // SAFETY: kill is async-signal-safe
        unsafe { libc::kill(child, signal) };
    }
}

/// Being asked to end is for the program; it ends, and then we do. (Keys in
/// a terminal go to both of us.)
fn follow(child: u32) {
    CHILD.store(child as i32, Ordering::Relaxed);
    let handler = pass_on as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: the handler only calls kill
    unsafe {
        libc::signal(libc::SIGTERM, handler);
        libc::signal(libc::SIGHUP, handler);
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        libc::signal(libc::SIGQUIT, libc::SIG_IGN);
    }
}

/// Runs the program; its exit code (128 + the signal that ended it, as a
/// shell has it).
pub fn run(sys: &(dyn Sys + Sync), app: &App) -> i32 {
    let mut command = Command::new(&app.command[0]);
    command.args(&app.command[1..]);
    let dir = state_dir(sys).filter(|_| sys.env("SPLASH_REPORT").as_deref() != Some("off"));
    // (where SplashOS reports crashes by itself, once is enough)
    let Some(dir) = dir.filter(|_| !settings(sys).enabled) else {
        let e = command.exec();
        eprintln!("splash-report: {}: {e}", app.command[0]);
        return 127;
    };
    let left = dir.join(format!("crash-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let mut child = match command.env(FILE, &left).spawn() {
        Ok(child) => child,
        Err(e) => {
            eprintln!("splash-report: {}: {e}", app.command[0]);
            return 127;
        }
    };
    follow(child.id());
    let reporter = Reporter::new(sys, &dir);
    let url = app.url.clone().unwrap_or_else(|| settings(sys).url);
    let status = std::thread::scope(|s| {
        // what was allowed before, when there was no network
        s.spawn(|| {
            let _ = reporter_send(sys, &dir, &url);
        });
        child.wait()
    });
    CHILD.store(0, Ordering::Relaxed);
    let text = std::fs::read(&left).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    let _ = std::fs::remove_file(&left);
    let Ok(status) = status else { return 1 };
    let Some(signal) = status.signal() else { return status.code().unwrap_or(1) };
    if CRASHES.contains(&signal)
        && let Some(id) = id(sys, &dir)
    {
        let report = reporter.app_report(&[problem(sys, app, signal, child.id(), &text)], &id, &app.name, &app.version);
        let file = dir.join(format!("report-{}.txt", std::process::id()));
        if std::fs::write(&file, shown(&report)).is_ok() && allowed(sys, app, &file) {
            let sent = reporter.queue(&report).and_then(|()| reporter.send(&url));
            match sent {
                Ok(0) => eprintln!("splash-report: the report is sent the next time {} starts", app.name),
                Ok(_) => eprintln!("splash-report: report sent"),
                Err(e) => eprintln!("splash-report: {e}"),
            }
        }
        let _ = std::fs::remove_file(file);
    }
    128 + signal
}

fn reporter_send(sys: &dyn Sys, dir: &Path, url: &str) -> Result<usize, String> {
    Reporter::new(sys, dir).send(url)
}

#[cfg(test)]
mod tests;
