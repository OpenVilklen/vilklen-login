#!/bin/sh

set -e
cargo build --release
install -m 755 target/release/vilklen-login /usr/bin/vilklen-login
install -m 644 dist/pam.d/vilklen-login.minimal /etc/pam.d/vilklen-login
install -m 644 dist/vinit/login.service /etc/vinit/services/login.service
rm -f /etc/vinit/services/getty.service   # login بيحل محل agetty
echo "Okay. After rebooting (VCTL Reboot), the login screen will appear on TTY1." 
echo "To try without reboot: vctl stop getty ; vctl start login (keep tty open again)"
