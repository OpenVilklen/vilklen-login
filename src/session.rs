//! Authentication + starting the user's login shell.

use crate::pam::{self, Pam};
use std::ffi::{CStr, CString, c_char};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::{io, mem, ptr};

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
    for key in ["TERM", "LANG", "LC_ALL"] {
        if let Ok(v) = std::env::var(key) {
            cmd.env(key, v);
        }
    }
    cmd.env("HOME", &u.home)
        .env("SHELL", &shell)
        .env("USER", &u.name)
        .env("LOGNAME", &u.name)
        .env("PATH", path)
        .env("MAIL", format!("/var/mail/{}", u.name));
    for (k, v) in a.pam.env() {
        cmd.env(k, v); // PAM wins (XDG_RUNTIME_DIR, XDG_SESSION_ID, ...)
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
    let status = cmd.status();

    if let Some(t) = &tty {
        set_tty_owner(t, 0, tty_group()); // give the terminal back
    }
    drop(a); // closes PAM session + deletes credentials
    status.map(|_| ())
}
