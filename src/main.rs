mod pam;
mod session;
mod ui;

use std::process::{Command, ExitCode};
use std::time::Duration;
use ui::{Action, Power, Ui};

const HELP: &str = "\
vilklen-login - minimal text-mode login manager (PAM)

USAGE: vilklen-login [OPTIONS]

Run it on a console (from vinit, systemd, runit, sysvinit...; use --tty when the
init does not hand us a terminal).
After the user logs out it exits, so the service manager starts a fresh one.

OPTIONS:
  --title TEXT     Title shown on the login box   (default: OpenVilklen)
  --service NAME   PAM service name               (default: vilklen-login)
  --no-root        Refuse logins for uid 0
  --tty NAME       Take over this terminal (tty2 or /dev/tty2) instead of
                   using the one we were started on. Lets any init system
                   (vinit, sysvinit, runit, s6...) simply run and respawn us.
  -h, --help       Show this help
";

struct Config {
    title: String,
    service: String,
    allow_root: bool,
    tty: Option<String>,
}

fn parse_args() -> Result<Config, String> {
    let mut cfg = Config {
        title: "OpenVilklen".into(),
        service: "vilklen-login".into(),
        allow_root: true,
        tty: None,
    };
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--title" => cfg.title = args.next().ok_or("--title needs a value")?,
            "--service" => cfg.service = args.next().ok_or("--service needs a value")?,
            "--no-root" => cfg.allow_root = false,
            "--tty" => cfg.tty = Some(args.next().ok_or("--tty needs a value")?),
            "-h" | "--help" => {
                print!("{HELP}");
                std::process::exit(0);
            }
            other => return Err(format!("unknown option: {other}")),
        }
    }
    Ok(cfg)
}

fn power(p: Power) {
    let verb = if p == Power::Off { "poweroff" } else { "reboot" };
    // Ask whichever init is running: vinit (vctl), systemd, or a plain binary.
    let run = |prog: &str| Command::new(prog).arg(verb).status().is_ok_and(|s| s.success());
    let vinit = std::path::Path::new("/run/vinit.sock").exists();
    if !(vinit && run("vctl")) && !run("systemctl") {
        let _ = Command::new(verb).status();
    }
}

fn main() -> ExitCode {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("vilklen-login: {e}\n\n{HELP}");
            return ExitCode::from(2);
        }
    };
    // Everything below (setuid, chown of the tty, PAM sessions) needs root.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("vilklen-login: must be run as root");
        return ExitCode::from(1);
    }

    if let Some(t) = &cfg.tty {
        if let Err(e) = session::attach_tty(t) {
            eprintln!("vilklen-login: cannot open {t}: {e}");
            return ExitCode::from(1);
        }
    }

    let mut ui = match Ui::new(&cfg.title) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("vilklen-login: cannot initialise terminal: {e}");
            return ExitCode::from(1);
        }
    };

    let authed = loop {
        let action = match ui.prompt() {
            Ok(a) => a,
            Err(e) => {
                drop(ui);
                eprintln!("vilklen-login: terminal error: {e}");
                return ExitCode::from(1);
            }
        };
        match action {
            Action::Power(p) => {
                drop(ui);
                power(p);
                return ExitCode::SUCCESS;
            }
            Action::Login { user, pass } => {
                let _ = ui.show_info("Authenticating...");
                match session::login(&cfg.service, &user, pass, cfg.allow_root) {
                    Ok(a) => break a,
                    Err(msg) => {
                        std::thread::sleep(Duration::from_secs(2)); // slow down guessing
                        let _ = ui.fail(&msg);
                    }
                }
            }
        }
    };

    drop(ui); // restore the console before handing it to the shell
    match session::run(authed) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("vilklen-login: could not start session: {e}");
            ExitCode::from(1)
        }
    }
}
