//! Linux PAM account-management module (`pam_bastion.so`) enforcing Bastion Frozen Turkey login checks.

pub mod client;

use std::path::PathBuf;

pub use ffi::{
    PamHandle, pam_sm_acct_mgmt, pam_sm_authenticate, pam_sm_close_session, pam_sm_open_session, pam_sm_setcred,
};

/// PAM status code indicating success (`PAM_SUCCESS`).
pub const PAM_SUCCESS: libc::c_int = 0;

/// PAM status code indicating permission denied (`PAM_PERM_DENIED`).
pub const PAM_PERM_DENIED: libc::c_int = 6;

/// PAM status code indicating authentication/account information unavailable (`PAM_AUTHINFO_UNAVAIL`).
pub const PAM_AUTHINFO_UNAVAIL: libc::c_int = 9;

/// PAM status code instructing `libpam` to ignore this module (`PAM_IGNORE`).
pub const PAM_IGNORE: libc::c_int = 25;

/// Parsed configuration options passed to `pam_bastion.so` in the PAM stack.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModuleOptions {
    pub socket: Option<PathBuf>,
    pub fail_closed: bool,
}

impl ModuleOptions {
    /// Parses module arguments (`socket=/path/to/bastiond.sock`, `fail_closed`).
    pub fn parse<'a>(args: impl IntoIterator<Item = &'a str>) -> Self {
        let mut opts = Self::default();
        for arg in args {
            let trimmed = arg.trim();
            if trimmed == "fail_closed" {
                opts.fail_closed = true;
            } else if let Some(path) = trimmed.strip_prefix("socket=")
                && !path.is_empty()
            {
                opts.socket = Some(PathBuf::from(path));
            }
        }
        opts
    }
}

/// Outcome of evaluating a login attempt against `bastiond`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountDecision {
    pub code: libc::c_int,
    pub error_message: Option<String>,
}

/// Evaluates whether `(username, uid, service)` should be permitted to log in.
///
/// Always permits `root` (`username == "root"` or `uid == Some(0)`) before contacting `bastiond`
/// so administrative recovery remains possible even if the daemon is misbehaving.
pub fn evaluate_account_check(
    username: &str,
    uid: Option<u32>,
    service: Option<&str>,
    options: &ModuleOptions,
) -> AccountDecision {
    if username == "root" || uid == Some(0) {
        return AccountDecision { code: PAM_SUCCESS, error_message: None };
    }

    let socket_path = client::resolve_socket_path(options.socket.as_deref());
    match client::check_login(&socket_path, username, uid, service) {
        Ok(res) if res.allowed => AccountDecision { code: PAM_SUCCESS, error_message: None },
        Ok(res) => AccountDecision {
            code: PAM_PERM_DENIED,
            error_message: Some(format_denial_message(res.reason.as_deref(), res.frozen_until.as_deref())),
        },
        Err(_) => {
            let code = if options.fail_closed { PAM_AUTHINFO_UNAVAIL } else { PAM_IGNORE };
            AccountDecision { code, error_message: None }
        }
    }
}

fn format_denial_message(reason: Option<&str>, frozen_until: Option<&str>) -> String {
    match (reason.map(str::trim).filter(|s| !s.is_empty()), frozen_until.map(str::trim).filter(|s| !s.is_empty())) {
        (Some(r), Some(until)) if !r.contains(until) => format!("{r} (until {until})"),
        (Some(r), _) => r.to_owned(),
        (None, Some(until)) => format!("Login denied by Bastion Frozen mode until {until}."),
        (None, None) => "Login denied by Bastion Frozen mode.".to_owned(),
    }
}

#[expect(unsafe_code, reason = "PAM C ABI entry points, dynamic libpam symbol lookup, and getpwnam_r")]
mod ffi {
    use std::ffi::{CStr, CString};
    use std::mem::MaybeUninit;
    use std::ptr;

    use super::{ModuleOptions, PAM_AUTHINFO_UNAVAIL, PAM_IGNORE, PAM_SUCCESS, evaluate_account_check};

    const PAM_SERVICE: libc::c_int = 1;
    const PAM_CONV: libc::c_int = 5;
    const PAM_ERROR_MSG: libc::c_int = 3;

    /// Opaque `pam_handle_t` handle passed by `libpam` to PAM service modules.
    #[repr(C)]
    #[derive(Debug)]
    pub struct PamHandle {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct PamMessage {
        msg_style: libc::c_int,
        msg: *const libc::c_char,
    }

    #[repr(C)]
    struct PamResponse {
        resp: *mut libc::c_char,
        resp_retcode: libc::c_int,
    }

    type PamConvFn = unsafe extern "C" fn(
        libc::c_int,
        *const *const PamMessage,
        *mut *mut PamResponse,
        *mut libc::c_void,
    ) -> libc::c_int;

    #[repr(C)]
    struct PamConv {
        conv: Option<PamConvFn>,
        appdata_ptr: *mut libc::c_void,
    }

    type PamGetUserFn =
        unsafe extern "C" fn(*mut PamHandle, *mut *const libc::c_char, *const libc::c_char) -> libc::c_int;
    type PamGetItemFn = unsafe extern "C" fn(*const PamHandle, libc::c_int, *mut *const libc::c_void) -> libc::c_int;

    unsafe fn resolve_pam_get_user() -> Option<PamGetUserFn> {
        // SAFETY: `RTLD_DEFAULT` and `c"pam_get_user"` are valid arguments to `dlsym`.
        let ptr = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"pam_get_user".as_ptr()) };
        if ptr.is_null() {
            return None;
        }
        // SAFETY: `pam_get_user` in `libpam` matches `PamGetUserFn`.
        Some(unsafe { std::mem::transmute::<*mut libc::c_void, PamGetUserFn>(ptr) })
    }

    unsafe fn resolve_pam_get_item() -> Option<PamGetItemFn> {
        // SAFETY: `RTLD_DEFAULT` and `c"pam_get_item"` are valid arguments to `dlsym`.
        let ptr = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"pam_get_item".as_ptr()) };
        if ptr.is_null() {
            return None;
        }
        // SAFETY: `pam_get_item` in `libpam` matches `PamGetItemFn`.
        Some(unsafe { std::mem::transmute::<*mut libc::c_void, PamGetItemFn>(ptr) })
    }

    unsafe fn parse_argv(arg_count: libc::c_int, arg_values: *const *const libc::c_char) -> ModuleOptions {
        if arg_count <= 0 || arg_values.is_null() {
            return ModuleOptions::default();
        }
        let count = usize::try_from(arg_count).unwrap_or(0);
        let mut parsed_args = Vec::with_capacity(count);
        for i in 0..count {
            // SAFETY: Caller (`libpam`) passes `arg_count` valid pointers in `arg_values`.
            let arg_ptr = unsafe { *arg_values.add(i) };
            if arg_ptr.is_null() {
                continue;
            }
            // SAFETY: Each non-null `arg_values[i]` is a valid NUL-terminated C string.
            if let Ok(arg) = unsafe { CStr::from_ptr(arg_ptr) }.to_str() {
                parsed_args.push(arg);
            }
        }
        ModuleOptions::parse(parsed_args)
    }

    unsafe fn get_username(pamh: *mut PamHandle) -> Option<CString> {
        let pam_get_user = unsafe { resolve_pam_get_user() }?;
        let mut user_ptr: *const libc::c_char = ptr::null();
        // SAFETY: `pamh` is a valid PAM handle and `user_ptr` is a valid out-pointer.
        let rc = unsafe { pam_get_user(pamh, &raw mut user_ptr, ptr::null()) };
        if rc != PAM_SUCCESS || user_ptr.is_null() {
            return None;
        }
        // SAFETY: On `PAM_SUCCESS`, `pam_get_user` populates `user_ptr` with a NUL-terminated string.
        let c_user = unsafe { CStr::from_ptr(user_ptr) };
        if c_user.to_bytes().is_empty() { None } else { Some(c_user.to_owned()) }
    }

    unsafe fn get_service(pamh: *const PamHandle) -> Option<String> {
        let pam_get_item = unsafe { resolve_pam_get_item() }?;
        let mut item_ptr: *const libc::c_void = ptr::null();
        // SAFETY: `pamh` is valid and `PAM_SERVICE` yields a `const char *` when `PAM_SUCCESS` is returned.
        let rc = unsafe { pam_get_item(pamh, PAM_SERVICE, &raw mut item_ptr) };
        if rc != PAM_SUCCESS || item_ptr.is_null() {
            return None;
        }
        // SAFETY: `PAM_SERVICE` item is a NUL-terminated C string.
        let service = unsafe { CStr::from_ptr(item_ptr.cast::<libc::c_char>()) }.to_str().ok()?.trim();
        if service.is_empty() { None } else { Some(service.to_owned()) }
    }

    unsafe fn send_error_message(pamh: *const PamHandle, message: &str) {
        let Some(pam_get_item) = (unsafe { resolve_pam_get_item() }) else {
            return;
        };
        let mut item_ptr: *const libc::c_void = ptr::null();
        // SAFETY: `pamh` is valid and `PAM_CONV` returns a `const struct pam_conv *`.
        let rc = unsafe { pam_get_item(pamh, PAM_CONV, &raw mut item_ptr) };
        if rc != PAM_SUCCESS || item_ptr.is_null() {
            return;
        }
        // SAFETY: `PAM_CONV` points to an initialized `PamConv` struct owned by the application.
        let conv = unsafe { &*item_ptr.cast::<PamConv>() };
        let Some(conv_fn) = conv.conv else {
            return;
        };
        let Ok(c_msg) = CString::new(message.replace('\0', "")) else {
            return;
        };
        let msg = PamMessage { msg_style: PAM_ERROR_MSG, msg: c_msg.as_ptr() };
        let msg_ptr: *const PamMessage = &raw const msg;
        let mut resp_ptr: *mut PamResponse = ptr::null_mut();

        // SAFETY: `msg_ptr` points to 1 initialized `PamMessage`, and `resp_ptr` receives the optional response array.
        let conv_rc = unsafe { conv_fn(1, &raw const msg_ptr, &raw mut resp_ptr, conv.appdata_ptr) };
        if !resp_ptr.is_null() {
            if conv_rc == PAM_SUCCESS {
                // SAFETY: Per PAM ABI, `resp_ptr` is a `malloc`-allocated array of `num_msg` (1) `PamResponse`s.
                let resp = unsafe { &*resp_ptr };
                if !resp.resp.is_null() {
                    // SAFETY: `resp.resp` was `malloc`-allocated by the PAM conversation function.
                    unsafe { libc::free(resp.resp.cast()) };
                }
            }
            // SAFETY: `resp_ptr` was `malloc`-allocated by the PAM conversation function.
            unsafe { libc::free(resp_ptr.cast()) };
        }
    }

    fn lookup_uid(username: &CStr) -> Option<u32> {
        const MAX_PW_BUF: usize = 1024 * 1024;
        // SAFETY: `_SC_GETPW_R_SIZE_MAX` is a valid `sysconf` name.
        let initial_len = match unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) } {
            n if n > 0 => usize::try_from(n).unwrap_or(16_384).min(MAX_PW_BUF),
            _ => 16_384,
        };
        let mut buf = vec![0u8; initial_len];

        loop {
            let mut pwd = MaybeUninit::<libc::passwd>::uninit();
            let mut result: *mut libc::passwd = ptr::null_mut();
            // SAFETY: `username` is a valid CStr, `pwd` and `result` are valid out-pointers, and `buf` has `buf.len()` writable bytes.
            let rc = unsafe {
                libc::getpwnam_r(
                    username.as_ptr(),
                    pwd.as_mut_ptr(),
                    buf.as_mut_ptr().cast::<libc::c_char>(),
                    buf.len(),
                    &raw mut result,
                )
            };
            if rc == 0 {
                if result.is_null() {
                    return None;
                }
                // SAFETY: `getpwnam_r` returned 0 with non-null `result`, meaning `pwd` is initialized.
                let pwd = unsafe { pwd.assume_init() };
                return Some(pwd.pw_uid);
            }
            if rc == libc::ERANGE && buf.len() < MAX_PW_BUF {
                let next_len = buf.len().saturating_mul(2).min(MAX_PW_BUF);
                buf.resize(next_len, 0);
                continue;
            }
            return None;
        }
    }

    /// PAM account management entry point checking whether login is permitted under Frozen Turkey rules.
    ///
    /// # Safety
    ///
    /// Must only be invoked by `libpam` with a valid `pamh` handle and `arg_values` containing `arg_count`
    /// NUL-terminated C strings (or `arg_count == 0`).
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn pam_sm_acct_mgmt(
        pamh: *mut PamHandle,
        _flags: libc::c_int,
        arg_count: libc::c_int,
        arg_values: *const *const libc::c_char,
    ) -> libc::c_int {
        let options = unsafe { parse_argv(arg_count, arg_values) };
        if pamh.is_null() {
            return if options.fail_closed { PAM_AUTHINFO_UNAVAIL } else { PAM_IGNORE };
        }

        let Some(c_username) = (unsafe { get_username(pamh) }) else {
            return if options.fail_closed { PAM_AUTHINFO_UNAVAIL } else { PAM_IGNORE };
        };
        let Ok(username) = c_username.to_str() else {
            return if options.fail_closed { PAM_AUTHINFO_UNAVAIL } else { PAM_IGNORE };
        };

        if username == "root" {
            return PAM_SUCCESS;
        }

        let uid = lookup_uid(&c_username);
        if uid == Some(0) {
            return PAM_SUCCESS;
        }

        let service = unsafe { get_service(pamh) };
        let decision = evaluate_account_check(username, uid, service.as_deref(), &options);
        if let Some(msg) = decision.error_message.as_deref() {
            unsafe { send_error_message(pamh, msg) };
        }
        decision.code
    }

    /// PAM authentication entry point (no-op; returns `PAM_IGNORE`).
    ///
    /// # Safety
    ///
    /// Matches the standard Linux-PAM `pam_sm_authenticate` C ABI signature.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn pam_sm_authenticate(
        _pamh: *mut PamHandle,
        _flags: libc::c_int,
        _argc: libc::c_int,
        _argv: *const *const libc::c_char,
    ) -> libc::c_int {
        PAM_IGNORE
    }

    /// PAM credential management entry point (no-op; returns `PAM_IGNORE`).
    ///
    /// # Safety
    ///
    /// Matches the standard Linux-PAM `pam_sm_setcred` C ABI signature.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn pam_sm_setcred(
        _pamh: *mut PamHandle,
        _flags: libc::c_int,
        _argc: libc::c_int,
        _argv: *const *const libc::c_char,
    ) -> libc::c_int {
        PAM_IGNORE
    }

    /// PAM session open entry point (no-op; returns `PAM_IGNORE`).
    ///
    /// # Safety
    ///
    /// Matches the standard Linux-PAM `pam_sm_open_session` C ABI signature.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn pam_sm_open_session(
        _pamh: *mut PamHandle,
        _flags: libc::c_int,
        _argc: libc::c_int,
        _argv: *const *const libc::c_char,
    ) -> libc::c_int {
        PAM_IGNORE
    }

    /// PAM session close entry point (no-op; returns `PAM_IGNORE`).
    ///
    /// # Safety
    ///
    /// Matches the standard Linux-PAM `pam_sm_close_session` C ABI signature.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn pam_sm_close_session(
        _pamh: *mut PamHandle,
        _flags: libc::c_int,
        _argc: libc::c_int,
        _argv: *const *const libc::c_char,
    ) -> libc::c_int {
        PAM_IGNORE
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::thread;

    use serde_json::Value;
    use tempfile::TempDir;

    use super::*;

    fn spawn_mock_daemon(
        socket_path: &Path,
        handler: impl FnOnce(Value) -> Value + Send + 'static,
    ) -> thread::JoinHandle<()> {
        let listener = UnixListener::bind(socket_path).expect("bind mock daemon socket");
        thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept client");
            let mut reader = BufReader::new(stream);

            let mut hello_line = String::new();
            reader.read_line(&mut hello_line).expect("read client hello");
            let hello: Value = serde_json::from_str(&hello_line).expect("parse client hello");
            assert_eq!(hello["version"], 1);

            let server_hello = serde_json::json!({
                "version": 1,
                "daemon_version": "0.1.0-test",
                "compatible": true
            });
            writeln!(reader.get_mut(), "{server_hello}").expect("write server hello");
            reader.get_mut().flush().expect("flush server hello");

            let mut req_line = String::new();
            reader.read_line(&mut req_line).expect("read request");
            let req: Value = serde_json::from_str(&req_line).expect("parse request");

            let resp = handler(req);
            writeln!(reader.get_mut(), "{resp}").expect("write response");
            reader.get_mut().flush().expect("flush response");
        })
    }

    #[test]
    fn module_options_parse_socket_and_fail_closed() {
        assert_eq!(ModuleOptions::parse([]), ModuleOptions::default());

        let parsed = ModuleOptions::parse(["unknown_opt", "socket=/tmp/custom.sock", "fail_closed", "socket="]);
        assert_eq!(parsed, ModuleOptions { socket: Some(PathBuf::from("/tmp/custom.sock")), fail_closed: true });
    }

    #[test]
    fn root_bypass_allows_without_contacting_daemon() {
        let dir = TempDir::new().expect("tempdir");
        let missing_sock = dir.path().join("missing.sock");
        let fail_closed_opts = ModuleOptions { socket: Some(missing_sock), fail_closed: true };

        let by_name = evaluate_account_check("root", Some(1000), Some("sshd"), &fail_closed_opts);
        assert_eq!(by_name, AccountDecision { code: PAM_SUCCESS, error_message: None });

        let by_uid = evaluate_account_check("toor", Some(0), Some("login"), &fail_closed_opts);
        assert_eq!(by_uid, AccountDecision { code: PAM_SUCCESS, error_message: None });
    }

    #[test]
    fn mock_daemon_allows_login() {
        let dir = TempDir::new().expect("tempdir");
        let sock = dir.path().join("bastiond.sock");
        let handle = spawn_mock_daemon(&sock, |req| {
            assert_eq!(req["op"], "check_login");
            assert_eq!(req["username"], "alice");
            assert_eq!(req["uid"], 1000);
            assert_eq!(req["service"], "gdm-password");
            serde_json::json!({
                "kind": "login_check",
                "allowed": true
            })
        });

        let opts = ModuleOptions { socket: Some(sock), fail_closed: true };
        let decision = evaluate_account_check("alice", Some(1000), Some("gdm-password"), &opts);
        assert_eq!(decision, AccountDecision { code: PAM_SUCCESS, error_message: None });
        handle.join().expect("join mock daemon");
    }

    #[test]
    fn mock_daemon_denies_login_with_reason() {
        let dir = TempDir::new().expect("tempdir");
        let sock = dir.path().join("bastiond.sock");
        let handle = spawn_mock_daemon(&sock, |req| {
            assert_eq!(req["op"], "check_login");
            assert_eq!(req["username"], "bob");
            serde_json::json!({
                "kind": "login_check",
                "allowed": false,
                "reason": "Frozen lock session active",
                "frozen_until": "2026-12-18T18:00:00Z"
            })
        });

        let opts = ModuleOptions { socket: Some(sock), fail_closed: false };
        let decision = evaluate_account_check("bob", Some(1001), Some("login"), &opts);
        assert_eq!(decision.code, PAM_PERM_DENIED);
        assert_eq!(decision.error_message.as_deref(), Some("Frozen lock session active (until 2026-12-18T18:00:00Z)"));
        handle.join().expect("join mock daemon");
    }

    #[test]
    fn unreachable_daemon_respects_fail_open_and_fail_closed() {
        let dir = TempDir::new().expect("tempdir");
        let missing_sock = dir.path().join("nonexistent.sock");

        let fail_open = ModuleOptions { socket: Some(missing_sock.clone()), fail_closed: false };
        assert_eq!(
            evaluate_account_check("alice", Some(1000), Some("login"), &fail_open),
            AccountDecision { code: PAM_IGNORE, error_message: None }
        );

        let fail_closed = ModuleOptions { socket: Some(missing_sock), fail_closed: true };
        assert_eq!(
            evaluate_account_check("alice", Some(1000), Some("login"), &fail_closed),
            AccountDecision { code: PAM_AUTHINFO_UNAVAIL, error_message: None }
        );
    }
}
