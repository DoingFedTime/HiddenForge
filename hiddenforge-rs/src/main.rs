//! HiddenForge 3.0 in-image runtime: one multi-call binary.
//!
//! What it does depends on the name it is started as:
//!
//!   hiddenforge          the in-image operator CLI; `hiddenforge run` is the
//!                        image ENTRYPOINT: an operator subcommand
//!                        (`docker run <image> show ...`), else PID 1 (boot Tor)
//!   hiddenforge-guards   bandguards + rendguard (started by the supervisor)
//!   su-exec              only the healthcheck command earlier compose files
//!                        carry; nothing else (compat.rs)
mod cli;
mod clientauth;
mod compat;
mod fsops;
mod guards;
mod health;
mod keycrypt;
mod landlock;
mod privs;
mod py;
mod sealed;
mod sha3;
mod supervisor;
mod torrc;
mod torstate;
mod vanguards;

use py::Json;
use std::time::Duration;

/// `docker run <image> <cmd>` names that run an operator command instead of booting.
const SUBCOMMANDS: &[&str] = &[
    "setup",
    "show",
    "doctor",
    "version",
    "info",
    "vanity",
    "encrypt-key",
    "decrypt-key",
    "backup",
    "restore",
    "rotate",
    "unseal-keys",
    "client-auth",
];
/// What `hiddenforge --help`, `docker run <image> --help` and an unknown command print.
const HELP: &str = "usage: hiddenforge <command> [options]

With no command, the container runs Tor and the onion services (what it is for).
Commands that run inside the container, also as `docker run <image> <command>`:

  setup        write a compose fragment, deploy.sh, README.txt and hiddenforge.json
  show         print the .onion address(es)
  doctor       check the key directory (the container's own checks run from the host)
  version      print name, version, contract version
  info         print the machine contract
  vanity       search for a vanity .onion prefix
  backup       encrypted offline backup of the key volume
  restore      restore a backup
  rotate       DESTRUCTIVE: archive the identity and start over
  encrypt-key  encrypt a service key directory at rest (offline)
  decrypt-key  restore a key directory from its archive
  unseal-keys  turn key encryption at rest off (stop the service first)
  client-auth  authorize only the clients you give a key to

`hiddenforge <command> --help` lists a command's options. status, verify-image and
sbom run on the host, not here (see docs/INTEGRATION.md).
";

/// Subcommands that read the tor-owned key directories, so they run as tor.
const AS_TOR: &[&str] = &["show", "doctor"];

fn torrc_preview() -> i32 {
    let env = torrc::python_environ();
    let t = torrc::build(&env, &torrc::libc_resolve);
    let strs = |v: &[String]| Json::Arr(v.iter().map(|s| Json::Str(s.clone())).collect());
    let doc = Json::obj()
        .with("content", t.content.clone().into())
        .with("hs_dirs", strs(&t.hs_dirs))
        .with("dropped", strs(&t.dropped))
        .with(
            "resolved",
            Json::Obj(
                t.resolved
                    .iter()
                    .map(|(k, v)| (k.clone(), Json::Str(v.clone())))
                    .collect(),
            ),
        )
        .with("unresolved", strs(&t.unresolved))
        .with("log", strs(&t.log));
    println!("{}", py::dumps(&doc, false, None));
    0
}

fn healthcheck(args: &[String]) -> i32 {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        [] => health::main_check(false),
        ["--json"] => health::main_check(true),
        ["--watch-uploads"] => health::watch_uploads(
            health::UPLOADS_FILE,
            health::CONTROL_SOCKET,
            Duration::from_secs(60),
        ),
        _ => {
            eprintln!("usage: hiddenforge healthcheck [--json] [--watch-uploads]");
            2
        }
    }
}

/// The in-image `hiddenforge` CLI, plus the supervisor's internal probes.
fn hiddenforge(args: &[String]) -> i32 {
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("usage: hiddenforge <command> [options]   (see `hiddenforge info`)");
        return 2;
    };
    match (
        cmd.as_str(),
        rest.iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice(),
    ) {
        ("__true", []) => 0,
        ("__is-socket", [p]) => compat::is_socket(p),
        // Run as the tor user by the supervisor: the public hostname file only.
        ("__keys", [op, name]) => sealed::helper(op, name),
        // Run as the tor user by the supervisor: Tor's state file to and from the key volume.
        ("__tor-state", [op, name]) => torstate::helper(op, name),
        ("__read-hostname", [p]) if hostname_path_ok(p) => {
            match fsops::read_small_regular_file(p, fsops::ADDRESS_FILE_MAX) {
                Ok(d) => {
                    use std::io::Write;
                    i32::from(std::io::stdout().write_all(&d).is_err())
                }
                Err(_) => 1,
            }
        }
        // Run as the tor user by the supervisor, which holds no CAP_KILL.
        ("__kill", [pid, sig]) => match kill_request(pid, sig) {
            // SAFETY: kill(2); the kernel enforces that we only reach our own processes.
            Some((p, s)) => i32::from(unsafe { libc::kill(p, s) } != 0),
            None => 2,
        },
        ("torrc-preview", []) => torrc_preview(),
        ("run", _) => entrypoint(rest),
        // The healthcheck reads the tor-owned control socket and DataDirectory,
        // which root cannot enter without DAC_OVERRIDE (rootless Podman), so it
        // always runs as tor, the way the engine's healthcheck always ran it.
        ("healthcheck", _) => match compat::become_tor_if_root() {
            Ok(()) => healthcheck(rest),
            Err(e) => {
                eprintln!("error: cannot switch to the tor user: {e}");
                2
            }
        },
        ("inspect", ["--json"]) => match compat::become_tor_if_root() {
            Ok(()) => inspect(),
            Err(e) => {
                eprintln!("error: cannot switch to the tor user: {e}");
                2
            }
        },
        ("-h" | "--help" | "help", _) => help_or_unknown(cmd),
        _ => {
            if AS_TOR.contains(&cmd.as_str()) && privs::is_root() && root_cannot_reach_keys() {
                // Rootless Podman without DAC_OVERRIDE: root cannot traverse the
                // tor-owned /var/lib/tor, but the tor user can. Read as tor.
                if let Err(e) = compat::become_tor() {
                    eprintln!("error: cannot switch to the tor user: {e}");
                    return 2;
                }
            }
            cli::run(cmd, rest).unwrap_or_else(|| {
                eprintln!("hiddenforge: unknown command {}", py::safe_str(cmd));
                2
            })
        }
    }
}

/// The only files `__read-hostname` serves: a hostname file inside the tor
/// volumes, with no way out of them.
fn hostname_path_ok(p: &str) -> bool {
    (p.starts_with("/var/lib/tor/hidden_service/") || p.starts_with("/var/lib/tor/hs-ram/"))
        && p.ends_with("/hostname")
        && !p.contains("/../")
}

/// `__kill <pid> <signal>`: only a real process (never 0, 1 or a group) and only
/// TERM, INT or KILL. Nothing here signals anything; the caller does.
fn kill_request(pid: &str, sig: &str) -> Option<(i32, i32)> {
    let (p, s) = (pid.parse::<i32>().ok()?, sig.parse::<i32>().ok()?);
    (p > 1 && (s == libc::SIGTERM || s == libc::SIGINT || s == libc::SIGKILL)).then_some((p, s))
}

/// The key directory the CLI will use: the variable when set and not empty.
fn keys_dir_from(var: Option<String>) -> String {
    var.filter(|v| !v.is_empty())
        .unwrap_or_else(|| "/var/lib/tor/hidden_service".into())
}

/// True when root is refused entry to the key directory (EACCES), which is
/// what a container without DAC_OVERRIDE sees.
fn root_cannot_reach_keys() -> bool {
    keys_unreachable(&keys_dir_from(std::env::var("HIDDENFORGE_KEYS_DIR").ok()))
}

fn keys_unreachable(keys: &str) -> bool {
    matches!(fsops::lstat(keys), Err(e) if e.errno == Some(libc::EACCES))
}

/// `hiddenforge inspect --json`: what the host CLI's `status` and `doctor`
/// read from inside a running container, as one document. Run as tor.
fn inspect() -> i32 {
    let read = |p: &str, cap: usize| {
        fsops::read_small_regular_file(p, cap)
            .ok()
            .map(|d| String::from_utf8_lossy(&d).into_owned())
    };
    let torrc = read("/etc/tor/torrc", 1 << 20);
    let mut hostnames = Vec::new();
    for line in torrc.as_deref().unwrap_or("").lines() {
        let mut f = line.split_whitespace();
        if f.next() != Some("HiddenServiceDir") {
            continue;
        }
        let Some(dir) = f.next() else { continue };
        let name = dir.trim_end_matches('/').rsplit('/').next().unwrap_or("");
        let path = format!("{}/hostname", dir.trim_end_matches('/'));
        let onion = if hostname_path_ok(&path) {
            read(&path, fsops::ADDRESS_FILE_MAX).map(|s| s.trim().to_string())
        } else {
            None
        };
        hostnames.push((name.to_string(), onion.map_or(Json::Null, Json::Str)));
    }
    let trimmed = |p: &str| read(p, 4096).map(|s| s.trim().to_string());
    let capbnd = read("/proc/1/status", 1 << 16).and_then(|s| {
        s.lines()
            .find_map(|l| l.strip_prefix("CapBnd:").map(|v| v.trim().to_string()))
    });
    let host_swaps = read("/proc/swaps", 1 << 16).map(|s| s.lines().skip(1).count());
    let opt = |v: Option<String>| v.map_or(Json::Null, Json::Str);
    let doc = Json::obj()
        .with("ok", true.into())
        .with("torrc", opt(torrc))
        .with(
            "dropped_mappings",
            opt(read("/var/lib/tor/dropped-mappings", 1 << 20)),
        )
        .with("hostnames", Json::Obj(hostnames))
        .with("swap_max", opt(trimmed("/sys/fs/cgroup/memory.swap.max")))
        .with("pids_max", opt(trimmed("/sys/fs/cgroup/pids.max")))
        .with("capbnd", opt(capbnd))
        .with(
            "host_swaps",
            host_swaps.map_or(Json::Null, |n| Json::Int(n as i64)),
        );
    println!("{}", py::dumps(&doc, false, None));
    0
}

/// Dispatch by program name.
fn by_name(name: &str, args: &[String]) -> i32 {
    match name {
        "hiddenforge" | "hiddenforge-upload-watch" => hiddenforge(args),
        "su-exec" => match compat::legacy_healthcheck(args) {
            Some(json) => match compat::become_tor_if_root() {
                Ok(()) => health::main_check(json),
                Err(e) => {
                    eprintln!("error: cannot switch to the tor user: {e}");
                    2
                }
            },
            None => compat::refuse("su-exec", args),
        },
        other => {
            // Never boot a second supervisor under an unexpected name.
            eprintln!(
                "hiddenforge: started under an unknown name {}; nothing to do",
                py::safe_str(other)
            );
            2
        }
    }
}

/// The image ENTRYPOINT: an operator subcommand, help, or (with no argument) boot.
fn entrypoint(args: &[String]) -> i32 {
    if let Some((cmd, rest)) = args.split_first() {
        if SUBCOMMANDS.contains(&cmd.as_str()) {
            if AS_TOR.contains(&cmd.as_str()) && privs::is_root() {
                if let Err(e) = compat::become_tor() {
                    eprintln!("error: cannot switch to the tor user: {e}");
                    return 2;
                }
            }
            // In the container doctor is always keys-only; cmd_doctor checks nothing else.
            return cli::run(cmd, rest).unwrap_or(2);
        }
        // Anything else is not a request to run Tor: `docker run <image> --help`, or a
        // command that does not exist (`status` runs on the host), used to boot a whole
        // Tor daemon and say nothing.
        return help_or_unknown(cmd);
    }
    supervisor::run()
}

/// `--help` prints the help and succeeds; a command that does not exist is refused.
fn help_or_unknown(cmd: &str) -> i32 {
    if matches!(cmd, "-h" | "--help" | "help") {
        print!("{HELP}");
        return 0;
    }
    if matches!(cmd, "status" | "verify-image" | "sbom") {
        eprintln!("hiddenforge: `{cmd}` runs on the host (it needs the container engine or the registry), not in the image\n");
    } else {
        eprintln!("hiddenforge: unknown command {}\n", py::safe_str(cmd));
    }
    eprint!("{HELP}");
    2
}

/// No process of ours ever writes a core file or can be ptrace-attached by a
/// same-uid process: a crash must not put key material on disk.
fn no_dumps() {
    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: plain setrlimit/prctl with valid arguments; failures are harmless.
    unsafe {
        libc::setrlimit(libc::RLIMIT_CORE, &zero);
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

fn main() {
    no_dumps();
    let args: Vec<String> = std::env::args().collect();
    let argv0 = args
        .first()
        .map(|a| a.rsplit('/').next().unwrap_or("").to_string())
        .unwrap_or_default();
    let rest = &args[args.len().min(1)..];
    let code = if argv0 == health::GUARDS_ARGV0 {
        guards::main(rest)
    } else {
        by_name(&argv0, rest)
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scratch directory that is made traversable again and removed even when a test panics.
    struct Scratch(std::path::PathBuf);
    impl Scratch {
        fn new(tag: &str) -> Self {
            let d = std::env::temp_dir().join(format!("hf-main-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Scratch(d)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(rd) = std::fs::read_dir(&self.0) {
                for e in rd.flatten() {
                    let _ =
                        std::fs::set_permissions(e.path(), std::fs::Permissions::from_mode(0o700));
                }
            }
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn hostname_files_are_served_only_from_the_tor_volumes() {
        for ok in [
            "/var/lib/tor/hidden_service/a/hostname",
            "/var/lib/tor/hs-ram/a/hostname",
            "/var/lib/tor/hidden_service/a/b/hostname",
            "/var/lib/tor/hs-ram/hostname",
        ] {
            assert!(hostname_path_ok(ok), "{ok}");
        }
        for bad in [
            "/etc/hostname",
            "/var/lib/tor/hidden_service/a/hostnam",
            "/var/lib/tor/hidden_service/a/hostname2",
            "/var/lib/tor/hidden_service/a/xhostname",
            "/var/lib/tor/other/a/hostname",
            "/var/lib/tor/hidden_servic/a/hostname",
            "/var/lib/tor/hidden_service",
            "/var/lib/tor/hidden_service/hostname.d/x",
            "/var/lib/tor/hs-ram",
            "var/lib/tor/hidden_service/a/hostname",
            "hostname",
            "",
            "/var/lib/tor/hidden_service/../../../etc/hostname",
            "/var/lib/tor/hidden_service/a/../../../../etc/hostname",
            "/var/lib/tor/hs-ram/a/../b/hostname",
        ] {
            assert!(!hostname_path_ok(bad), "{bad}");
        }
    }

    #[test]
    fn kill_requests_name_a_real_process_and_one_of_three_signals() {
        let (term, int, kill) = (libc::SIGTERM, libc::SIGINT, libc::SIGKILL);
        for s in [term, int, kill] {
            assert_eq!(kill_request("2", &s.to_string()), Some((2, s)));
            assert_eq!(kill_request("4194304", &s.to_string()), Some((4194304, s)));
        }
        // pid 0 is the caller's process group, -1 is everything, 1 is init, below that are groups.
        for pid in [
            "0",
            "1",
            "-1",
            "-2",
            "-15",
            "",
            "x",
            "1.5",
            "2 ",
            " 2",
            "99999999999999",
        ] {
            assert_eq!(kill_request(pid, "15"), None, "pid {pid:?}");
        }
        for sig in [
            "0", "1", "3", "9 ", "10", "12", "17", "18", "19", "-9", "", "TERM", "15.0",
        ] {
            assert_eq!(kill_request("2", sig), None, "signal {sig:?}");
        }
    }

    #[test]
    fn the_key_directory_default_and_override() {
        assert_eq!(keys_dir_from(None), "/var/lib/tor/hidden_service");
        assert_eq!(
            keys_dir_from(Some(String::new())),
            "/var/lib/tor/hidden_service"
        );
        assert_eq!(keys_dir_from(Some("/srv/k".into())), "/srv/k");
    }

    #[test]
    #[cfg_attr(miri, ignore = "needs a syscall or libc function miri cannot emulate")]
    fn only_a_refused_entry_counts_as_unreachable() {
        use std::os::unix::fs::PermissionsExt;
        let s = Scratch::new("reach");
        let root = s.0.to_string_lossy().into_owned();
        assert!(!keys_unreachable(&root), "an ordinary directory");
        assert!(
            !keys_unreachable(&format!("{root}/missing")),
            "ENOENT is not EACCES"
        );
        let closed = s.0.join("closed");
        std::fs::create_dir_all(closed.join("keys")).unwrap();
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
        let denied = keys_unreachable(&format!("{}/keys", closed.display()));
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).unwrap();
        if privs::is_root() {
            assert!(!denied, "root passes through a 0000 directory");
        } else {
            assert!(denied, "EACCES on the way in");
        }
    }
}
