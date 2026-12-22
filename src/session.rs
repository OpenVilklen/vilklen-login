//! Authentication + starting the user's login shell.

use crate::pam::{self, Pam};
use std::ffi::{CStr, CString, c_char};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::{io, mem, ptr};

unsafe extern "C" {
    fn updwtmpx(file: *const c_char, ut: *const libc::utmpx);
}

pub struct UserInfo {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
}

pub struct Authed {
    pam: Pam,
    user: UserInfo,
}

pub fn lookup(name: &str) -> Option<UserInfo> {
    let c = CString::new(name).ok()?;
    // SAFETY: standard reentrant getpwnam_r usage; strings copied before `buf` dies.
    unsafe {
        let mut pwd: libc::passwd = mem::zeroed();
        let mut buf = vec![0u8; 16 * 1024];
        let mut res: *mut libc::passwd = ptr::null_mut();
        let rc = libc::getpwnam_r(
            c.as_ptr(),
            &mut pwd,
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            &mut res,
        );
        if rc != 0 || res.is_null() {
            return None;
        }
        let s = |p: *const c_char| CStr::from_ptr(p).to_string_lossy().into_owned();
        Some(UserInfo {
            name: s(pwd.pw_name),
            uid: pwd.pw_uid,
            gid: pwd.pw_gid,
            home: s(pwd.pw_dir),
            shell: s(pwd.pw_shell),
        })
    }
}

fn tty_name() -> Option<String> {
    // SAFETY: ttyname returns a static buffer or NULL.
    unsafe {
        let p = libc::ttyname(0);
        if p.is_null() {
            None
        } else {
            Some(CStr::from_ptr(p).to_string_lossy().into_owned())
        }
    }
}

/// Check credentials with PAM and open a session. Errors are already
/// user-presentable strings.
pub fn login(service: &str, name: &str, mut pass: Vec<u8>, allow_root: bool) -> Result<Authed, String> {
    let info = lookup(name);
    if !allow_root && info.as_ref().is_some_and(|u| u.uid == 0) {
        pam::wipe(&mut pass);
        return Err(pam::describe(pam::PAM_AUTH_ERR).into());
    }

    let mut p = Pam::start(service, name, pass).map_err(|c| pam::describe(c).to_string())?;
    if let Some(t) = tty_name() {
        p.set_tty(&t);
    }
    p.authenticate().map_err(|c| pam::describe(c).to_string())?;

    // PAM said yes, so the account must exist in the passwd database.
    let user = info.or_else(|| lookup(name)).ok_or("Login failed")?;
    p.open_session().map_err(|c| pam::describe(c).to_string())?;
    Ok(Authed { pam: p, user })
}

fn tty_group() -> u32 {
    // SAFETY: getgrnam returns a static struct or NULL.
    unsafe {
        let g = libc::getgrnam(c"tty".as_ptr());
        if g.is_null() { 0 } else { (*g).gr_gid }
    }
}

fn set_tty_owner(tty: &str, uid: u32, gid: u32) {
    if let Ok(c) = CString::new(tty) {
        // SAFETY: valid C string.
        unsafe {
            libc::chown(c.as_ptr(), uid, gid);
            libc::chmod(c.as_ptr(), 0o620);
        }
    }
}

fn is_executable(path: &str) -> bool {
    CString::new(path)
        .map(|c| unsafe { libc::access(c.as_ptr(), libc::X_OK) == 0 })
        .unwrap_or(false)
}

/// Run the user's login shell on this terminal and wait for it to exit.
/// Returns when the user logs out; dropping `Authed` then closes the PAM session.
pub fn run(a: Authed) -> io::Result<()> {
    let u = &a.user;
    let tty = tty_name();
    if let Some(t) = &tty {
        set_tty_owner(t, u.uid, tty_group()); // user owns their terminal while logged in
    }

    let shell = if !u.shell.is_empty() && is_executable(&u.shell) {
        u.shell.clone()
    } else {
        "/bin/sh".to_string()
    };
    let base = shell.rsplit('/').next().unwrap_or("sh");
    let argv0 = format!("-{base}"); // leading '-' = login shell

    let path = if u.uid == 0 {
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    } else {
        "/usr/local/bin:/usr/bin:/bin"
    };

    let mut cmd = Command::new(&shell);
    cmd.arg0(&argv0).env_clear();
    for key in ["LANG", "LC_ALL"] {
        if let Ok(v) = std::env::var(key) {
            cmd.env(key, v);
        }
    }
    // Some inits (vinit) don't set TERM. On a real VT the right value is "linux".
    let term = std::env::var("TERM").ok().filter(|t| !t.is_empty());
    let on_vt = tty.as_deref().is_some_and(|t| t.starts_with("/dev/tty"));
    cmd.env("TERM", term.unwrap_or_else(|| if on_vt { "linux".into() } else { "dumb".into() }));
    cmd.env("HOME", &u.home)
        .env("SHELL", &shell)
        .env("USER", &u.name)
        .env("LOGNAME", &u.name)
        .env("PATH", path)
        .env("MAIL", format!("/var/mail/{}", u.name));
    let mut have_runtime = false;
    for (k, v) in a.pam.env() {
        have_runtime |= k == "XDG_RUNTIME_DIR";
        cmd.env(k, v); // PAM wins (XDG_RUNTIME_DIR, XDG_SESSION_ID, ...)
    }
    if !have_runtime {
        if let Some(dir) = ensure_runtime_dir(u.uid, u.gid) {
            cmd.env("XDG_RUNTIME_DIR", dir); // no logind: make it ourselves
        }
    }

    let name_c = CString::new(u.name.as_str()).map_err(io::Error::other)?;
    let home_c = CString::new(u.home.as_str()).map_err(io::Error::other)?;
    let (uid, gid) = (u.uid, u.gid);

    // SAFETY: runs in the forked child just before exec; only async-signal-safe
    // libc calls, on data prepared beforehand.
    unsafe {
        cmd.pre_exec(move || {
            libc::setsid(); // new session: the shell becomes its leader
            if libc::isatty(0) == 1 {
                libc::ioctl(0, libc::TIOCSCTTY as _, 1); // make our tty its controlling terminal
            }
            for sig in [libc::SIGINT, libc::SIGQUIT, libc::SIGTSTP, libc::SIGTTIN, libc::SIGTTOU, libc::SIGHUP] {
                libc::signal(sig, libc::SIG_DFL);
            }
            // Order matters: supplementary groups, then gid, then uid (dropping root last).
            if libc::initgroups(name_c.as_ptr(), gid as _) != 0 || libc::setgid(gid) != 0 || libc::setuid(uid) != 0 {
                return Err(io::Error::last_os_error());
            }
            libc::umask(0o022);
            if libc::chdir(home_c.as_ptr()) != 0 {
                libc::chdir(c"/".as_ptr());
            }
            Ok(())
        });
    }

    // Clear the screen and reset attributes for the shell.
    print!("\x1b[0m\x1b[H\x1b[2J");
    // SAFETY: ignoring signals in the parent while the child runs.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        libc::signal(libc::SIGQUIT, libc::SIG_IGN);
    }
    let status = cmd.spawn().and_then(|mut child| {
        let tty_label = tty.clone().unwrap_or_else(|| "?".into());
        record(libc::USER_PROCESS, child.id(), &a.user.name, &tty_label);
        let st = child.wait();
        record(libc::DEAD_PROCESS, child.id(), "", &tty_label);
        st
    });

    if let Some(t) = &tty {
        set_tty_owner(t, 0, tty_group()); // give the terminal back
    }
    drop(a); // closes PAM session + deletes credentials
    status.map(|_| ())
}

/// Become the session leader of `tty` and make it stdin/stdout/stderr, like
/// agetty does. After this the init system does not need to set up the
/// terminal for us: it only has to start (and restart) this program.
pub fn attach_tty(name: &str) -> io::Result<()> {
    let path = if name.starts_with('/') { name.to_string() } else { format!("/dev/{name}") };
    let open = || {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY)
            .open(&path)
    };
    use std::os::unix::fs::OpenOptionsExt;

    // SAFETY: plain libc terminal setup on fds we own.
    unsafe {
        libc::setsid(); // fails harmlessly if we already lead a session
        let first = open()?;
        libc::ioctl(first.as_raw_fd(), libc::TIOCSCTTY as _, 1);
        // vhangup kicks out anything still attached to the old terminal
        // (a previous user's leftover processes), so they cannot read the next login.
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        libc::vhangup();
        libc::signal(libc::SIGHUP, libc::SIG_DFL);
        drop(first);

        let tty = open()?;
        let fd = tty.as_raw_fd();
        if libc::ioctl(fd, libc::TIOCSCTTY as _, 1) != 0 {
            return Err(io::Error::last_os_error());
        }
        // stdin/stdout -> the terminal. stderr stays where the init put it
        // (vinit: /var/log/vinit/NAME.log) so diagnostics don't corrupt the screen.
        libc::dup2(fd, 0);
        libc::dup2(fd, 1);
        // Start from a sane line discipline.
        let mut t: libc::termios = mem::zeroed();
        if libc::tcgetattr(0, &mut t) == 0 {
            t.c_iflag |= libc::ICRNL | libc::IXON;
            t.c_oflag |= libc::OPOST | libc::ONLCR;
            t.c_lflag |= libc::ISIG | libc::ICANON | libc::ECHO | libc::ECHOE | libc::ECHOK | libc::IEXTEN;
            libc::tcsetattr(0, libc::TCSANOW, &t);
        }
        if fd > 2 {
            drop(tty);
        } else {
            mem::forget(tty);
        }
    }
    Ok(())
}

/// Without systemd-logind nobody makes /run/user/UID, so do it when PAM did not.
fn ensure_runtime_dir(uid: u32, gid: u32) -> Option<String> {
    let dir = format!("/run/user/{uid}");
    let c = CString::new(dir.as_str()).ok()?;
    // SAFETY: valid C string; mkdir/chown on a path we compose from a numeric uid.
    unsafe {
        libc::mkdir(c"/run/user".as_ptr(), 0o755);
        if libc::mkdir(c.as_ptr(), 0o700) == 0 {
            libc::chown(c.as_ptr(), uid, gid);
        }
        let mut st: libc::stat = mem::zeroed();
        if libc::stat(c.as_ptr(), &mut st) == 0 && st.st_uid == uid {
            Some(dir)
        } else {
            None
        }
    }
}

/// Record the login in utmp/wtmp (what `who`, `last` and `w` read).
fn record(kind: libc::c_short, pid: u32, user: &str, tty: &str) {
    // SAFETY: zeroed utmpx is valid; strings are copied with a length bound.
    unsafe {
        let mut u: libc::utmpx = mem::zeroed();
        u.ut_type = kind;
        u.ut_pid = pid as _;
        let line = tty.strip_prefix("/dev/").unwrap_or(tty);
        let copy = |dst: &mut [c_char], src: &str| {
            let max = dst.len() - 1;
            for (d, s) in dst.iter_mut().zip(src.bytes().take(max)) {
                *d = s as c_char;
            }
        };
        copy(&mut u.ut_line, line);
        copy(&mut u.ut_user, if kind == libc::USER_PROCESS { user } else { "" });
        let id = line.strip_prefix("tty").unwrap_or(line);
        for (d, s) in u.ut_id.iter_mut().zip(id.bytes().rev().take(4).collect::<Vec<_>>().into_iter().rev()) {
            *d = s as c_char;
        }
        let mut tv: libc::timeval = mem::zeroed();
        libc::gettimeofday(&mut tv, ptr::null_mut());
        u.ut_tv.tv_sec = tv.tv_sec as _;
        u.ut_tv.tv_usec = tv.tv_usec as _;
        for f in ["/run/utmp", "/var/log/wtmp"] {
            let _ = std::fs::OpenOptions::new().create(true).append(true).open(f);
        }
        libc::setutxent();
        libc::pututxline(&u);
        libc::endutxent();
        updwtmpx(c"/var/log/wtmp".as_ptr(), &u);
    }
}
