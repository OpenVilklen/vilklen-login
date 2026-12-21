//! Minimal hand-written FFI wrapper around Linux-PAM.
//!
//! PAM does the real work of checking the password, account rules
//! (expiry, lockout...) and setting up the session (limits, logind, ...).
//! We only need a handful of its functions.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::{mem, ptr};

// ---- constants from <security/_pam_types.h> --------------------------------
pub const PAM_SUCCESS: c_int = 0;
pub const PAM_PERM_DENIED: c_int = 6;
pub const PAM_AUTH_ERR: c_int = 7;
pub const PAM_USER_UNKNOWN: c_int = 10;
pub const PAM_NEW_AUTHTOK_REQD: c_int = 12;
pub const PAM_ACCT_EXPIRED: c_int = 13;
const PAM_BUF_ERR: c_int = 5;
const PAM_CONV_ERR: c_int = 19;

const PAM_PROMPT_ECHO_OFF: c_int = 1;
const PAM_PROMPT_ECHO_ON: c_int = 2;

const PAM_TTY: c_int = 3;
const PAM_ESTABLISH_CRED: c_int = 0x0002;
const PAM_DELETE_CRED: c_int = 0x0004;

#[repr(C)]
struct PamHandle {
    _opaque: [u8; 0],
}

#[repr(C)]
struct PamMessage {
    msg_style: c_int,
    msg: *const c_char,
}

#[repr(C)]
struct PamResponse {
    resp: *mut c_char,
    resp_retcode: c_int,
}

type ConvFn =
    extern "C" fn(c_int, *mut *const PamMessage, *mut *mut PamResponse, *mut c_void) -> c_int;

#[repr(C)]
struct PamConv {
    conv: ConvFn,
    appdata_ptr: *mut c_void,
}

unsafe extern "C" {
    fn pam_start(
        service: *const c_char,
        user: *const c_char,
        conv: *const PamConv,
        handle: *mut *mut PamHandle,
    ) -> c_int;
    fn pam_end(handle: *mut PamHandle, status: c_int) -> c_int;
    fn pam_authenticate(handle: *mut PamHandle, flags: c_int) -> c_int;
    fn pam_acct_mgmt(handle: *mut PamHandle, flags: c_int) -> c_int;
    fn pam_setcred(handle: *mut PamHandle, flags: c_int) -> c_int;
    fn pam_open_session(handle: *mut PamHandle, flags: c_int) -> c_int;
    fn pam_close_session(handle: *mut PamHandle, flags: c_int) -> c_int;
    fn pam_set_item(handle: *mut PamHandle, item_type: c_int, item: *const c_void) -> c_int;
    fn pam_getenvlist(handle: *mut PamHandle) -> *mut *mut c_char;
}

/// What the PAM conversation answers when a module asks a question.
struct ConvData {
    user: Vec<u8>,
    pass: Vec<u8>,
}

/// Overwrite secret bytes so they do not linger in memory.
pub fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: valid, aligned pointer into the slice.
        unsafe { ptr::write_volatile(b, 0) };
    }
}

fn dup_cstr(bytes: &[u8]) -> *mut c_char {
    // Bytes never contain NUL (the UI rejects it); be defensive anyway.
    let clean: Vec<u8> = bytes.iter().copied().filter(|b| *b != 0).collect();
    let mut c = CString::new(clean).unwrap_or_default().into_bytes_with_nul();
    // SAFETY: c is a valid NUL-terminated buffer; strdup copies it with malloc,
    // which is what PAM expects (it will free() the response).
    let out = unsafe { libc::strdup(c.as_ptr() as *const c_char) };
    wipe(&mut c);
    out
}

extern "C" fn conversation(
    n: c_int,
    msgs: *mut *const PamMessage,
    resp: *mut *mut PamResponse,
    data: *mut c_void,
) -> c_int {
    if n <= 0 || n > 32 || msgs.is_null() || resp.is_null() || data.is_null() {
        return PAM_CONV_ERR;
    }
    // SAFETY: `data` is the ConvData pointer we gave pam_start; it outlives the handle.
    let data = unsafe { &*(data as *const ConvData) };
    // SAFETY: calloc'd array of n responses; PAM frees it (and each .resp).
    let out = unsafe { libc::calloc(n as usize, mem::size_of::<PamResponse>()) } as *mut PamResponse;
    if out.is_null() {
        return PAM_BUF_ERR;
    }
    for i in 0..n as isize {
        // SAFETY: PAM guarantees `n` valid message pointers.
        let style = unsafe { (**msgs.offset(i)).msg_style };
        let answer = match style {
            PAM_PROMPT_ECHO_OFF => dup_cstr(&data.pass),
            PAM_PROMPT_ECHO_ON => dup_cstr(&data.user),
            _ => ptr::null_mut(), // informational / error text: nothing to answer
        };
        // SAFETY: index within the allocation above.
        unsafe { (*out.offset(i)).resp = answer };
    }
    // SAFETY: resp is a valid out-pointer supplied by PAM.
    unsafe { *resp = out };
    PAM_SUCCESS
}

pub struct Pam {
    handle: *mut PamHandle,
    // Boxed so their addresses stay stable for the C side.
    _conv: Box<PamConv>,
    data: Box<ConvData>,
    status: c_int,
    cred: bool,
    session: bool,
}

impl Pam {
    pub fn start(service: &str, user: &str, pass: Vec<u8>) -> Result<Pam, c_int> {
        let service = CString::new(service).map_err(|_| PAM_BUF_ERR)?;
        let user_c = CString::new(user).map_err(|_| PAM_USER_UNKNOWN)?;
        let mut data = Box::new(ConvData {
            user: user.as_bytes().to_vec(),
            pass,
        });
        let conv = Box::new(PamConv {
            conv: conversation,
            appdata_ptr: &mut *data as *mut ConvData as *mut c_void,
        });
        let mut handle: *mut PamHandle = ptr::null_mut();
        // SAFETY: all pointers valid for the call; handle is an out-parameter.
        let rc = unsafe { pam_start(service.as_ptr(), user_c.as_ptr(), &*conv, &mut handle) };
        if rc != PAM_SUCCESS {
            wipe(&mut data.pass);
            return Err(rc);
        }
        Ok(Pam {
            handle,
            _conv: conv,
            data,
            status: PAM_SUCCESS,
            cred: false,
            session: false,
        })
    }

    pub fn set_tty(&mut self, tty: &str) {
        if let Ok(c) = CString::new(tty) {
            // SAFETY: PAM copies the string.
            unsafe { pam_set_item(self.handle, PAM_TTY, c.as_ptr() as *const c_void) };
        }
    }

    /// Check the password, then the account (expiry, time limits, ...).
    pub fn authenticate(&mut self) -> Result<(), c_int> {
        // SAFETY: valid handle for all calls below.
        let mut rc = unsafe { pam_authenticate(self.handle, 0) };
        if rc == PAM_SUCCESS {
            rc = unsafe { pam_acct_mgmt(self.handle, 0) };
        }
        self.status = rc;
        if rc == PAM_SUCCESS { Ok(()) } else { Err(rc) }
    }

    /// Establish credentials and open the session. The password is wiped
    /// from memory as soon as PAM no longer needs it.
    pub fn open_session(&mut self) -> Result<(), c_int> {
        let rc = unsafe { pam_setcred(self.handle, PAM_ESTABLISH_CRED) };
        if rc != PAM_SUCCESS {
            self.status = rc;
            wipe(&mut self.data.pass);
            return Err(rc);
        }
        self.cred = true;
        let rc = unsafe { pam_open_session(self.handle, 0) };
        wipe(&mut self.data.pass);
        if rc != PAM_SUCCESS {
            self.status = rc;
            return Err(rc);
        }
        self.session = true;
        Ok(())
    }

    /// Environment variables the PAM modules want in the session
    /// (e.g. XDG_RUNTIME_DIR from pam_systemd).
    pub fn env(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        // SAFETY: pam_getenvlist returns a NULL-terminated malloc'd array of
        // malloc'd "KEY=value" strings which we must free.
        unsafe {
            let list = pam_getenvlist(self.handle);
            if list.is_null() {
                return out;
            }
            let mut i = 0;
            while !(*list.add(i)).is_null() {
                let item = *list.add(i);
                let s = CStr::from_ptr(item).to_string_lossy().into_owned();
                if let Some((k, v)) = s.split_once('=') {
                    out.push((k.to_string(), v.to_string()));
                }
                libc::free(item as *mut c_void);
                i += 1;
            }
            libc::free(list as *mut c_void);
        }
        out
    }
}

impl Drop for Pam {
    fn drop(&mut self) {
        wipe(&mut self.data.pass);
        // SAFETY: handle is valid until pam_end.
        unsafe {
            if self.session {
                pam_close_session(self.handle, 0);
            }
            if self.cred {
                pam_setcred(self.handle, PAM_DELETE_CRED);
            }
            pam_end(self.handle, self.status);
        }
    }
}

/// Turn a PAM error code into text that is safe to show on screen.
/// Wrong password and unknown user deliberately look identical, so the
/// login screen cannot be used to discover which usernames exist.
pub fn describe(code: c_int) -> &'static str {
    match code {
        PAM_AUTH_ERR | PAM_USER_UNKNOWN => "Login incorrect",
        PAM_NEW_AUTHTOK_REQD => "Password expired - change it from another console",
        PAM_ACCT_EXPIRED => "This account has expired",
        PAM_PERM_DENIED => "Access denied",
        _ => "Login failed",
    }
}
