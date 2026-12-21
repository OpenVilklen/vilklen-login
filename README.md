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

## تشغيله على vinit (توزيعتنا)
vinit بيشغّل الـ services من غير terminal (stdin=/dev/null واللوج في ملف)،
فـ `vilklen-login --tty tty1` بيفتح الـ tty بنفسه زي agetty: setsid +
vhangup (بيطرد أي عمليات قديمة على الـ tty) + TIOCSCTTY. بعد logout بيخرج
بـ 0 وvinit بيشغّله تاني (`restart = always`).

    ./install-vinit.sh      # جوه نظام التوزيعة، كـ root

- `dist/vinit/login.service`        ملف الخدمة (بيحل محل getty.service)
- `dist/pam.d/vilklen-login.minimal` إعداد PAM بسيط بـ pam_unix بس
- بيعمل بنفسه: `/run/user/UID` (XDG_RUNTIME_DIR)، وسجلات utmp/wtmp (`who`, `last`)
- زرار F1/F2 بيستخدم `vctl poweroff|reboot` لو vinit شغال
- الأخطاء بتروح لـ /var/log/vinit/login.log مش للشاشة
- لو الـ login فشل في البدء 5 مرات في 30 ثانية vinit بيوقف المحاولة
  (وده حماية من loop). تحتاج `vctl start login` يدوي بعدها.

## Install (systemd + PAM, as root)
    ./install.sh
Test on tty2 first; keep tty1 on getty as a fallback.
