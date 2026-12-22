# vilklen-login

Minimal text-mode login manager for Linux, written in Rust (~600 lines).
TUI greeter (crossterm) + PAM authentication + login-shell launch.

## Files
- `src/pam.rs`     hand-written PAM FFI (no libpam-dev needed, links libpam.so.0)
- `src/session.rs` PAM login, tty ownership, setsid/TIOCSCTTY, initgroups/setgid/setuid, exec login shell
- `src/ui.rs`      the login box: fields, masked password, clock, F1/F2 power keys
- `src/main.rs`    options and main flow
- `dist/`          PAM service file + systemd unit

## Security properties
- Password is only held in memory until PAM is done and is wiped afterwards.
- Wrong password and unknown user show the same message; 2 s delay after a failure.
- Root login can be disabled with `--no-root`.
- Terminal is chowned to the user for the session and returned to root:tty on logout.

## Not done yet
utmp/wtmp/lastlog records (logind covers this when pam_systemd is used), a
graphical greeter (needs the GUI stack first), session choice (Wayland/X11),
password-change flow when the password has expired.
## Play it on vinit (our distribution) vinit runs services without a terminal (stdin=/dev/null and login in a file), In 'vilklen-login --tty tty1' opens the tty itself like agetty: setsid + vhangup (removes any old operations on tty) + TIOCSCTTY. After loggingout, it outputs With 0 and vinit it will turn it on again ('restart = always')../install-vinit.sh# inside the distribution system, as root - 'dist/vinit/login.service' service file (replaces getty.service) - 'dist/pam.d/vilklen-login.minimal' is a simple PAM setup with just pam_unix - Works automatically: '/run/user/UID' (XDG_RUNTIME_DIR), and utmp/wtmp records ('who', 'last') - F1/F2 button uses 'vctl poweroff|reboot' if vinit is running - Errors go to /var/log/vinit/login.log not to the screen - If login fails to start 5 times in 30 seconds, vinit stops the attempt (This is loop protection). You need to manually 'VCTL start login' afterwards.vctl start login` After Manual.

## Install (systemd + PAM, as root)
    ./install.sh
Test on tty2 first; keep tty1 on getty as a fallback.
