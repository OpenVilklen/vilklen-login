// We declare the few PAM functions we need by hand (see src/pam.rs), so the
// libpam *development* package is not required: we link straight to the
// runtime library libpam.so.0, which every Linux system with PAM already has.
fn main() {
    println!("cargo:rustc-link-arg-bins=-l:libpam.so.0");
}
