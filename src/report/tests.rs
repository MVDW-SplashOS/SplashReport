use super::*;
use crate::sys::{FakeSys, Out};

struct Tmp(PathBuf);

impl Tmp {
    fn new(name: &str) -> Tmp {
        let p = std::env::temp_dir().join(format!("splash-report-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Tmp(p)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn words() -> Vec<String> {
    let f = FakeSys::new();
    f.file("/etc/hostname", "alexbox\n");
    f.file("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalex:x:1000:1000:Alex de Vries,,,:/home/alex:/bin/bash\nnobody:x:65534:65534::/:/bin/false\njo:x:1001:1001::/home/jo:/bin/sh\n");
    f.on("hostname", Out::ok("alexbox\n"));
    f.on("nmcli", Out::ok("HomeNet-5G\\:Home\nlo\n"));
    private_words(&f)
}

#[test]
fn private_words_of_this_computer() {
    let w = words();
    for x in ["alexbox", "alex", "Alex de Vries", "Vries", "HomeNet-5G:Home"] {
        assert!(w.contains(&x.to_string()), "{x} in {w:?}");
    }
    // too short to replace safely, or not personal
    for x in ["jo", "de", "lo", "root", "nobody"] {
        assert!(!w.contains(&x.to_string()), "{x} in {w:?}");
    }
    assert!(!w.iter().any(|x| x == "jo" || x == "lo" || x == "root" || x == "nobody"));
    assert!(w.windows(2).all(|p| p[0].len() >= p[1].len()), "longest first");
}

#[test]
fn redaction() {
    let w = words();
    let r = |t: &str| redact(t, &w);
    assert_eq!(r("/home/alex/.config/x crashed on alexbox"), "/home/<private>/.config/x crashed on <private>");
    assert_eq!(r("user Alex de Vries logged in"), "user <private> logged in");
    assert_eq!(r("alexander load"), "alexander load", "whole words only");
    assert_eq!(r("connected to HomeNet-5G:Home"), "connected to <private>");
    assert_eq!(r("from 192.168.1.20 port 22"), "from <ip> port 22");
    assert_eq!(r("dst=10.0.0.1:443,"), "dst=<ip>,");
    assert_eq!(r("addr (fe80::1c2b:3cff:fe4d:5e6f%wlan0)"), "addr (<ip>)");
    assert_eq!(r("2a02:a46a:1234:0:1:2:3:4/64"), "<ip>");
    assert_eq!(r("wlan0: aa:bb:cc:dd:ee:ff associated"), "wlan0: <mac> associated");
    assert_eq!(r("mail alex.d@example.org failed"), "mail <email> failed");
    assert_eq!(r("Control Group: /user.slice/user-1000.slice/user@1000.service/app.slice"), "Control Group: /user.slice/user-1000.slice/user@1000.service/app.slice");
    assert_eq!(r("unit user@1000.service and getty@tty1.service"), "unit user@1000.service and getty@tty1.service");
    assert_eq!(r("memcpy@GLIBC_2.14 and x@@GLIBC_2.2.5"), "memcpy@GLIBC_2.14 and x@@GLIBC_2.2.5");
    assert_eq!(r("<dev@splashos.com>"), "<<email>>");
    assert_eq!(r("[12:34:56] at 0x7f00 in libc.so.6 v1.2.3"), "[12:34:56] at 0x7f00 in libc.so.6 v1.2.3", "times and versions stay");
    assert_eq!(r("0.0.0.0 and ::"), "0.0.0.0 and ::");
    assert_eq!(r("std::vec::Vec"), "std::vec::Vec");
    assert_eq!(r("ünïcode ÄÖ alexbox"), "ünïcode ÄÖ <private>");
    assert_eq!(r("Command Line: surf https://a.example/x?q=secret&b=1 --new"), "Command Line: surf <url> --new");
    assert_eq!(r("(http://localhost:80/a), 'file:///home/alex/é.pdf'."), "(<url>), '<url>'.");
    assert_eq!(r("dst=https://a.example/?b=c"), "dst=<url>");
    assert_eq!(r("no address: :// or x://"), "no address: :// or x://");
}

#[test]
fn ids_and_names_of_the_session() {
    let f = FakeSys::new();
    f.file("/etc/machine-id", "0123456789abcdef0123456789abcdef\n");
    f.file("/proc/sys/kernel/random/boot_id", "11112222-3333-4444-5555-666677778888\n");
    f.set_env("USER", "robin").set_env("HOME", "/srv/people/rjansen/");
    let text = "Boot ID: 11112222333344445555666677778888\nMachine ID: 0123456789abcdef0123456789abcdef\n/srv/people/rjansen by robin";
    assert_eq!(redact(text, &private_words(&f)), "Boot ID: <private>\nMachine ID: <private>\n/srv/people/<private> by <private>");
}

#[test]
fn caps_keep_the_end() {
    assert_eq!(cap("short".into(), 10), "short");
    let c = cap("aaaaabbbbb".into(), 5);
    assert!(c.ends_with("\nbbbbb") && c.contains("5 bytes left out"), "{c}");
    let c = cap("éééé".into(), 3);
    assert!(c.ends_with('é'));
}

#[test]
fn settings_and_state() {
    let f = FakeSys::new();
    assert_eq!(settings(&f), Settings { enabled: false, url: URL.into() }, "off unless the build or the user says so");
    f.file(CONFIGS[1], "enabled=yes\n");
    assert!(settings(&f).enabled);
    f.file(CONFIGS[0], "enabled=no\nurl=https://example.org/r\n");
    assert_eq!(settings(&f), Settings { enabled: false, url: "https://example.org/r".into() });

    let s = State { since: 5, boot: "b".into(), units: vec!["a.service".into(), "b.service".into()], kernel: true, update: "1: x\ny".into(), sent: 3, last_sent: "now".into() };
    let back = State::parse(&s.to_text());
    assert_eq!(back, State { update: "1: x y".into(), ..s });
    assert_eq!(State::parse(""), State::default());
    assert_eq!(signal_name(11), "SIGSEGV");
    assert_eq!(signal_name(99), "signal 99");
}

fn machine(f: &FakeSys) {
    f.file("/proc/sys/kernel/random/boot_id", "boot-1\n");
    f.file("/etc/os-release", "PRETTY_NAME=\"SplashOS DEV\"\nVERSION_ID=dev-0.0.1\nIMAGE_VERSION=20261209.1\nVARIANT_ID=desktop\n");
    f.file("/etc/hostname", "alexbox\n");
    f.file("/etc/passwd", "alex:x:1000:1000:Alex:/home/alex:/bin/bash\n");
    f.file("/proc/cpuinfo", "processor : 0\nmodel name\t: AMD Ryzen 7\n");
    f.file("/proc/meminfo", "MemTotal:       16384000 kB\n");
    f.file("/sys/class/dmi/id/sys_vendor", "LENOVO\n");
    f.on("systemd-id128", Out::ok("abcdef\n"));
    f.on("uname -r", Out::ok("7.1.8\n"));
    f.on("hostname", Out::ok("alexbox\n"));
    f.on(
        "coredumpctl --no-pager -q --json=short list",
        Out::ok(r#"[{"time":100,"pid":7,"sig":11,"exe":"/usr/bin/nautilus"},{"time":200,"pid":8,"sig":6,"exe":"/home/alex/bin/tool"}]"#),
    );
    f.on("coredumpctl --no-pager -q info 7", Out::ok("Stack trace of thread 7:\n#0 0x1 g_free (libglib-2.0.so.0)\n"));
    f.on("coredumpctl --no-pager -q info 8", Out::ok("Hostname: alexbox\n"));
    f.on("systemctl --no-pager --failed", Out::ok("bluetooth.service loaded failed failed Bluetooth\n"));
    f.on("journalctl --no-pager -q -b -u bluetooth.service", Out::ok("bluetoothd: no adapter at 00:11:22:33:44:55\n"));
    f.on("journalctl --no-pager -q -k", Out::ok("[2.0] amdgpu: ring timeout\n"));
    f.on("date", Out::ok("2026-12-09 17:00 UTC\n"));
}

#[test]
fn collects_each_problem_once() {
    let t = Tmp::new("collect");
    let f = FakeSys::new();
    machine(&f);
    let r = Reporter::new(&f, &t.0);
    let failed = Some((false, "20261209.1".to_string(), "the update is damaged".to_string()));
    let (p, next) = r.collect(&State::default(), failed.clone());
    let kinds: Vec<&str> = p.iter().map(|p| p.kind).collect();
    assert_eq!(kinds, ["crash", "crash", "service", "kernel", "update"]);
    assert_eq!(p[0].title, "nautilus crashed (SIGSEGV)");
    assert_eq!(p[1].title, "tool crashed (SIGABRT)");
    assert_eq!(p[2].title, "bluetooth.service failed");
    assert_eq!(p[4].title, "Update to 20261209.1 failed");
    assert!(f.ran("coredumpctl --no-pager -q --json=short list --since -1d"), "first run: the last day");
    assert_eq!((next.since, next.boot.as_str(), next.units.clone(), next.kernel), (200, "boot-1", vec!["bluetooth.service".to_string()], true));

    // again: nothing new
    let (p, again) = r.collect(&next, failed.clone());
    assert!(p.is_empty(), "{p:?}");
    assert!(f.ran("coredumpctl --no-pager -q --json=short list --since @0"));
    assert_eq!(again, next);

    // a new boot: services and kernel errors count again, crashes do not
    f.file("/proc/sys/kernel/random/boot_id", "boot-2\n");
    let (p, _) = r.collect(&next, None);
    assert_eq!(p.iter().map(|p| p.kind).collect::<Vec<_>>(), ["service", "kernel"]);
    // a successful update is no problem
    let (p, _) = r.collect(&next, Some((true, "1".into(), "ok".into())));
    assert!(!p.iter().any(|p| p.kind == "update"));

    // nothing at all: since starts now
    let quiet = FakeSys::new();
    let (p, s) = Reporter::new(&quiet, &t.0).collect(&State::default(), None);
    assert!(p.is_empty() && s.since > 1_700_000_000_000_000);
}

#[test]
fn the_report_is_redacted() {
    let t = Tmp::new("report");
    let f = FakeSys::new();
    machine(&f);
    let r = Reporter::new(&f, &t.0);
    let (p, _) = r.collect(&State::default(), None);
    let v = r.report(&p);
    let text = v.to_string();
    for private in ["alexbox", "/home/alex", "00:11:22:33:44:55"] {
        assert!(!text.contains(private), "{private} in {text}");
    }
    assert_eq!(v["machine"], "abcdef");
    assert!(f.ran(&format!("systemd-id128 machine-id --app-specific={APP_ID}")));
    assert_eq!(v["os"]["image_version"], "20261209.1");
    assert_eq!(v["hardware"]["cpu"], "AMD Ryzen 7");
    assert_eq!(v["hardware"]["memory_mib"], 16000);
    assert_eq!(v["hardware"]["vendor"], "LENOVO");
    assert_eq!(v["kernel"], "7.1.8");
    assert!(v["problems"][0]["detail"].as_str().unwrap().contains("g_free"));

    // a huge log is cut to the limit, its end kept
    let big = vec![Problem { kind: "kernel", title: "x".into(), detail: "a".repeat(DETAIL_MAX * 3) + "END" }; 20];
    let v = r.report(&big);
    assert!(v.to_string().len() <= REPORT_MAX, "{}", v.to_string().len());
    assert!(v["problems"][0]["detail"].as_str().unwrap().ends_with("END"));
}

#[test]
fn run_queues_sends_and_retries() {
    let t = Tmp::new("run");
    let f = FakeSys::new();
    machine(&f);
    let r = Reporter::new(&f, &t.0);

    // off: nothing collected
    assert_eq!(r.run(None), Ok(0));
    assert!(!f.ran("coredumpctl"));

    f.file(CONFIGS[1], "enabled=yes\nurl=https://r.example/report/\n");
    // offline: queued, state moved on
    f.first("curl", Out { ok: false, stdout: "000".into(), stderr: "Could not resolve host".into() });
    assert_eq!(r.run(None), Ok(0));
    let outbox: Vec<_> = std::fs::read_dir(t.0.join("outbox")).unwrap().collect();
    assert_eq!(outbox.len(), 1);
    assert_eq!(r.state().since, 200);
    assert!(f.ran("curl -sS --max-time 60 -o /dev/null -w %{http_code} -H Content-Type: application/json -H User-Agent: splash-report/1 --data-binary @"));
    assert!(f.calls.borrow().iter().any(|c| c.ends_with(" https://r.example/report/")));

    // online again: the waiting report goes (nothing new this time)
    f.first("curl", Out::ok("204"));
    assert_eq!(r.run(None), Ok(1));
    assert_eq!(std::fs::read_dir(t.0.join("outbox")).unwrap().count(), 0);
    let s = r.state();
    assert_eq!((s.sent, s.last_sent.as_str()), (1, "2026-12-09 17:00 UTC"));

    // a long time offline: only the newest OUTBOX_MAX wait
    for i in 0..OUTBOX_MAX + 5 {
        std::fs::write(t.0.join(format!("outbox/{i:04}.json")), "{}").unwrap();
    }
    f.first("curl", Out::ok("503"));
    assert_eq!(r.run(None), Ok(0));
    let mut left: Vec<String> = std::fs::read_dir(t.0.join("outbox")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    left.sort();
    assert_eq!(left.len(), OUTBOX_MAX);
    assert_eq!(left[0], "0005.json");

    // rate limited: kept; refused as invalid: dropped, the rest still goes
    f.first("curl", Out::ok("429"));
    assert_eq!(r.run(None), Ok(0));
    assert_eq!(std::fs::read_dir(t.0.join("outbox")).unwrap().count(), OUTBOX_MAX);
    f.first("curl", Out::ok("400"));
    assert_eq!(r.run(None), Ok(0));
    assert_eq!(std::fs::read_dir(t.0.join("outbox")).unwrap().count(), 0);

    // a state dir that cannot be written
    let bad = Reporter::new(&f, Path::new("/proc/no-such-dir"));
    assert!(bad.run(None).is_err());
}

#[test]
fn command_line() {
    let t = Tmp::new("cli");
    let f = FakeSys::new();
    machine(&f);
    let r = Reporter::new(&f, &t.0);
    let conf = t.0.join("etc/report.conf");
    let cli = |args: &[&str]| {
        let mut out = Vec::new();
        let code = main(&r, &conf, None, &args.iter().map(|s| s.to_string()).collect::<Vec<_>>(), &mut out);
        (code, String::from_utf8(out).unwrap())
    };
    assert_eq!(cli(&[]), (2, format!("{USAGE}\n")));
    assert_eq!(cli(&["status"]), (0, "enabled=no\nsent=0\nlast_sent=\n".into()));
    let (code, preview) = cli(&["preview"]);
    assert_eq!(code, 0);
    assert!(preview.contains("nautilus crashed") && !preview.contains("alexbox"));
    assert_eq!(r.state(), State::default(), "a preview records nothing");
    assert_eq!(cli(&["run"]), (0, "sent 0\n".into()));

    std::fs::create_dir_all(conf.parent().unwrap()).unwrap();
    std::fs::write(&conf, "# mine\nurl=https://x/\nenabled=no\n").unwrap();
    assert_eq!(cli(&["enable"]), (0, "OK\n".into()));
    assert_eq!(std::fs::read_to_string(&conf).unwrap(), "# mine\nurl=https://x/\nenabled=yes\n");
    assert_eq!(cli(&["disable"]).0, 0);
    assert!(std::fs::read_to_string(&conf).unwrap().ends_with("enabled=no\n"));
    let blocked = main(&r, Path::new("/proc/x/report.conf"), None, &["enable".to_string()], &mut Vec::new());
    assert_eq!(blocked, 1);

    let quiet = FakeSys::new();
    let (code, text) = {
        let mut out = Vec::new();
        let r = Reporter::new(&quiet, &t.0);
        std::fs::write(t.0.join("state"), format!("since=1\nboot=\n")).unwrap();
        (main(&r, &conf, None, &["preview".to_string()], &mut out), String::from_utf8(out).unwrap())
    };
    assert_eq!((code, text.as_str()), (0, "No problems to report.\n"));
}
