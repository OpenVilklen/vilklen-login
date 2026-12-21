#!/bin/sh
# Install vilklen-login on a systemd + PAM system. Run as root.
set -e
cargo build --release
install -m 755 target/release/vilklen-login /usr/local/bin/vilklen-login
install -m 644 dist/pam.d/vilklen-login /etc/pam.d/vilklen-login
install -m 644 dist/systemd/vilklen-login@.service /etc/systemd/system/vilklen-login@.service
echo "Installed. To try it on tty2 (keeps tty1 as a safety net):"
echo "  systemctl stop getty@tty2 && systemctl start vilklen-login@tty2"
echo "To make it permanent on tty2:  systemctl enable vilklen-login@tty2"
