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
## Running on `vinit` (Distro Integration)

`vinit` starts services without a controlling terminal (`stdin=/dev/null`, logging to a file), so `vilklen-login --tty tty1` acquires and configures the TTY itself like `agetty` (`setsid` + `vhangup` to evict stale processes on the TTY + `TIOCSCTTY`). On logout it exits with `0`, allowing `vinit` to respawn it (`restart = always`).

```sh
./install-vinit.sh      # inside the distro, as root

## Install (systemd + PAM, as root)
    ./install.sh
Test on tty2 first; keep tty1 on getty as a fallback.
