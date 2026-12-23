# SplashReport

Problem reporting for SplashOS. When the user allows it, `splash-report`
sends crash reports and error logs to the developers at
https://diagnostics.splashos.com. The switch is in Settings > Privacy.

## What is sent

`splash-report.timer` runs `splash-report run` as root, 5 minutes after boot
and then every hour. It collects what is new since its last run:

| kind    | source | detail |
|---------|--------|--------|
| crash   | systemd-coredump | program, signal, `coredumpctl info` (stack trace; never the core file) |
| service | `systemctl --failed` | the unit's last 80 journal lines (once per boot) |
| kernel  | `journalctl -k -p err` | this boot's kernel errors (once per boot) |
| update  | `splash-update status` (SplashSettings) | why the Splash Boot Manager could not install an update |

It also sends the OS version, IMAGE_VERSION, kernel, CPU, memory and the
computer's vendor and model.

**Redaction:** before anything leaves the computer, these are replaced with
`<private>`, `<url>`, `<ip>`, `<mac>` or `<email>`: the computer name,
account names and real names, network (Wi-Fi/VPN) names, the machine and
boot ids, web and file addresses, IPv4/IPv6 and MAC addresses, and e-mail
addresses. The computer is identified only by
`systemd-id128 machine-id --app-specific=…`, which cannot be turned back
into the machine id.

**Limits:** 48 KiB per problem and 512 KiB per report, keeping the end of
long logs. Reports wait in `/var/lib/splashos/report/outbox` while the
computer is offline (at most 20).

`splash-report preview` prints what would be sent now; `status`,
`enable` and `disable` are what Settings uses.

## Configuration

`/etc/splashos/report.conf` takes precedence over
`/usr/share/splashos/report.conf` (shipped). Development builds ship
`enabled=yes`; releases ship `enabled=no`.

```text
enabled=yes
url=https://diagnostics.splashos.com/report
```

## Programs outside SplashOS

`splash-report app` reports the crashes of one program that is packaged by
itself, as Surf's AppImage is, on any Linux distribution. It needs no root,
no systemd and nothing else of SplashOS (curl or wget sends the report).

```sh
splash-report app --name Surf --version 1.2 --ask ./surf -- ./surf "$@"
```

It starts the program, passes SIGTERM and SIGHUP on to it and ends with its
exit code. When a crash (not a kill) ends the program, the user is shown the
whole report and asked. **Nothing is sent without that**; there is no setting
that sends by itself.

- `--ask PROGRAM` is run as `PROGRAM --crash-report=FILE`: it shows FILE, a
  text, and exits with 0 to send it. Without `--ask`, zenity asks; without
  zenity nothing is sent.
- `SPLASH_REPORT_FILE` tells the program where to write what it knows when
  it crashes (a stack trace, in a signal handler). A line `reason: …` goes
  into the title. If it writes nothing, `coredumpctl info` is used where
  there is one.
- The same redaction applies. The computer is only known by a random number
  in `~/.local/state/splash-report/id`.
- A report that cannot be sent waits there and goes when the program next
  starts.
- `SPLASH_REPORT=off` in the environment switches it off. On SplashOS with
  reporting on it does nothing either: the system reports crashes there.

## Installing (packaging)

```sh
cargo build --release --offline
install -Dm755 target/release/splash-report         /usr/bin/splash-report
install -Dm644 data/splash-report.service           /usr/lib/systemd/system/splash-report.service
install -Dm644 data/splash-report.timer             /usr/lib/systemd/system/splash-report.timer
install -Dm644 data/report.conf                     /usr/share/splashos/report.conf
install -Dm644 data/com.splashos.report.policy      /usr/share/polkit-1/actions/com.splashos.report.policy
systemctl enable splash-report.timer
```

## The diagnostics service (Docker)

`server/` runs the receiving end at diagnostics.splashos.com:
- `diagnostics/app.py`: standard-library Python and SQLite.
- `compose.yaml`: Caddy in front for automatic HTTPS.

```sh
cd server
cp .env.example .env        # set DIAG_PASSWORD (dashboard user: splash)
docker compose up -d
```

Point `diagnostics.splashos.com` at the host (ports 80/443). The dashboard
at `/` groups problems; numbers in titles (pids, hashes) don't split
groups. It sorts them by how many computers have them and shows each one's
latest details and occurrences.
- **Rate limit:** 60 reports per address per hour. Addresses only exist as
  a daily-salted hash in memory and are never stored.
- **Retention:** reports are kept for 180 days.

## Tests

```sh
cargo test --offline                       # client: collection, redaction, sending, CLI
python3 server/diagnostics/test_app.py     # service: storage, dashboard, limits, validation
```
