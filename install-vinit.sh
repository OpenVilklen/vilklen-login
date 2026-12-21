#!/bin/sh
# تركيب vilklen-login على نظام شغال بـ vinit. شغّله كـ root جوه التوزيعة.
set -e
cargo build --release
install -m 755 target/release/vilklen-login /usr/bin/vilklen-login
install -m 644 dist/pam.d/vilklen-login.minimal /etc/pam.d/vilklen-login
install -m 644 dist/vinit/login.service /etc/vinit/services/login.service
rm -f /etc/vinit/services/getty.service   # login بيحل محل agetty
echo "تمام. بعد إعادة التشغيل (vctl reboot) هتظهر شاشة الدخول على tty1."
echo "للتجربة من غير reboot: vctl stop getty ; vctl start login  (احتفظ بـ tty تانية مفتوحة)"
