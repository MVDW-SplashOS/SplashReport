//! splash-report: send problem reports to the SplashOS developers (if
//! allowed). splash-report.timer runs `splash-report run` as root;
//! Settings runs `preview` and `status`, and `enable`/`disable` via pkexec.
//! See src/report.rs.
use splash_report::kv::update_result;
use splash_report::report::{main as report_main, Reporter, CONFIGS, STATE_DIR};
use splash_report::sys::{RealSys, Sys};
use std::path::Path;

fn main() {
    let mut sys = RealSys::default();
    // journal and coredump tools can be slow on a busy system
    sys.limit = std::time::Duration::from_secs(120);
    let args: Vec<String> = std::env::args().skip(1).collect();
    // the boot manager's last update result: SplashSettings' root helper
    // knows it (it mounts the boot manager partition)
    let collecting = args.first().is_some_and(|a| a == "run" || a == "preview");
    let update = (collecting && sys.euid() == 0 && sys.which("splash-update"))
        .then(|| update_result(&sys.run("splash-update", &["status"]).stdout))
        .flatten();
    let r = Reporter::new(&sys, Path::new(STATE_DIR));
    std::process::exit(report_main(&r, Path::new(CONFIGS[0]), update, &args, &mut std::io::stdout()));
}
