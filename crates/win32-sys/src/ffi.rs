//! The only unsafe module in this crate.
//!
//! Layouts for `wireguard.h` are copied from the pinned header. Win32 calls
//! use `windows-sys`. Nothing here starts a process.

#![allow(unsafe_code)]
#![allow(clippy::undocumented_unsafe_blocks)]

use super::{DeviceConfig, HostAddress, HostRoute, NatObject, PeerConfig, ServiceSpec};
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    SetupDiCallClassInstaller, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo,
    SetupDiGetClassDevsW, SetupDiGetDevicePropertyW, SetupDiSetClassInstallParamsW, DIF_REMOVE,
    DIGCF_PRESENT, DI_REMOVEDEVICE_GLOBAL, GUID_DEVCLASS_NET, SP_CLASSINSTALL_HEADER,
    SP_DEVINFO_DATA, SP_REMOVEDEVICE_PARAMS,
};
use windows_sys::Win32::Devices::Properties::{DEVPROPKEY, DEVPROP_TYPE_STRING};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_BROKEN_PIPE,
    ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER,
    ERROR_MORE_DATA, ERROR_NOT_ALL_ASSIGNED, ERROR_NOT_FOUND, ERROR_NO_MORE_ITEMS,
    ERROR_OBJECT_ALREADY_EXISTS, ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED,
    ERROR_SEM_TIMEOUT, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_NOT_ACTIVE,
    ERROR_SERVICE_SPECIFIC_ERROR, FALSE, HANDLE, INVALID_HANDLE_VALUE, LUID, TRUE, WAIT_FAILED,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToIndex, CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
    DeleteIpForwardEntry2, DeleteUnicastIpAddressEntry, FreeMibTable, GetIpForwardTable2,
    GetUnicastIpAddressTable, InitializeIpForwardEntry, InitializeUnicastIpAddressEntry,
    MIB_IPFORWARD_ROW2, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetUserAdd, NetUserDel, NetUserGetInfo, NetUserGetLocalGroups,
    NetUserSetInfo, LG_INCLUDE_INDIRECT, LOCALGROUP_USERS_INFO_0, USER_INFO_1, USER_INFO_1003,
    USER_INFO_1008, USER_PRIV_USER,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
    SetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetSecurityDescriptorControl, GetTokenInformation, LookupAccountNameW,
    LookupPrivilegeValueW, TokenIntegrityLevel, TokenUser, DACL_SECURITY_INFORMATION,
    INHERIT_ONLY_ACE, LUID_AND_ATTRIBUTES, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_ATTRIBUTES, SE_DACL_PROTECTED,
    SE_PRIVILEGE_ENABLED, SE_RESTORE_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileAttributesW, LockFileEx, MoveFileExW, ReadFile, WriteFile, CREATE_NEW,
    FILE_ALL_ACCESS, FILE_ATTRIBUTE_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, INVALID_FILE_ATTRIBUTES,
    LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, MOVEFILE_REPLACE_EXISTING,
    MOVEFILE_WRITE_THROUGH, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PeekNamedPipe, WaitNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_WAIT,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegGetValueW, RegOpenKeyExW, RegSetKeyValueW, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE,
    KEY_SET_VALUE, REG_DWORD, RRF_RT_REG_DWORD,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QueryServiceStatus,
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW, StartServiceW,
    QUERY_SERVICE_CONFIGW, SC_ACTION, SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_CREATE_SERVICE, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS,
    SERVICE_AUTO_START, SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW,
    SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows_sys::Win32::System::SystemInformation::{GetVersionExW, OSVERSIONINFOEXW};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcess, OpenProcessToken, WaitForSingleObject,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

/// How long an SCM state transition is waited for.
const SERVICE_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
/// How often an SCM state poll is repeated while waiting.
const SERVICE_WAIT_INTERVAL: Duration = Duration::from_millis(100);
/// How long a client waits for a busy pipe instance to become available.
const PIPE_CONNECT_TIMEOUT: Duration = Duration::from_secs(120);
/// How long one wait for a busy pipe instance lasts before the connect is
/// retried; the total is still bounded by PIPE_CONNECT_TIMEOUT.
const PIPE_CONNECT_SLICE: Duration = Duration::from_millis(250);

const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x00080000;
const FILE_FLAG_OVERLAPPED: u32 = 0x40000000;
const NERR_USER_EXISTS: u32 = 2224;
const NERR_USER_NOT_FOUND: u32 = 2221;
/// Well-known SID of the built-in Administrators group. It is compared by SID
/// because the group's name is localized on non-English hosts.
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
/// Well-known SID of LocalSystem, which retains access to private state.
const LOCAL_SYSTEM_SID: &str = "S-1-5-18";
const UF_SCRIPT: u32 = 0x0001;
const UF_NORMAL_ACCOUNT: u32 = 0x0200;
const UF_DONT_EXPIRE_PASSWD: u32 = 0x10000;

/// `DEVPKEY_WireGuard_Name` from wireguard-nt's adapter device interface.
const DEVPKEY_WIREGUARD_NAME: DEVPROPKEY = DEVPROPKEY {
    fmtid: windows_sys::core::GUID::from_u128(0x65726957_7547_7261_644e_616d654b6579),
    pid: 3,
};

#[derive(Clone, Debug)]
pub struct SysError {
    operation: &'static str,
    code: Option<u32>,
    detail: Option<String>,
}

impl SysError {
    pub fn invalid(operation: &'static str) -> Self {
        Self {
            operation,
            code: None,
            detail: None,
        }
    }

    fn os(operation: &'static str, code: u32) -> Self {
        Self {
            operation,
            code: Some(code),
            detail: None,
        }
    }

    fn detailed(operation: &'static str, code: Option<u32>, detail: String) -> Self {
        Self {
            operation,
            code,
            detail: Some(detail),
        }
    }

    fn last(operation: &'static str) -> Self {
        Self::os(operation, unsafe { GetLastError() })
    }

    pub fn is_timeout(&self) -> bool {
        self.code == Some(258)
    }
}

impl std::fmt::Display for SysError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.code, &self.detail) {
            (Some(code), Some(detail)) => {
                write!(
                    formatter,
                    "{} failed: os error {code}: {detail}",
                    self.operation
                )
            }
            (Some(code), None) => {
                write!(formatter, "{} failed: os error {code}", self.operation)
            }
            (None, Some(detail)) => write!(formatter, "{} refused: {detail}", self.operation),
            (None, None) => write!(formatter, "{} refused", self.operation),
        }
    }
}

impl std::error::Error for SysError {}

#[derive(Clone, Debug)]
pub struct OsFacts {
    pub caption: String,
    pub build: u32,
    pub architecture: String,
    pub installation_type: String,
}

pub struct PipeHandle {
    handle: HANDLE,
}

pub struct AcceptedRaw {
    pub io: File,
    pub peer_sid: String,
    pub high_integrity: bool,
}

pub type AdapterHandle = *mut std::ffi::c_void;

fn wide(value: &str) -> Vec<u16> {
    OsStr::new(value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub fn current_user_sid() -> Result<String, SysError> {
    unsafe {
        let mut token = INVALID_HANDLE_VALUE;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == FALSE {
            return Err(SysError::last("OpenProcessToken"));
        }
        let sid = token_user_sid(token);
        CloseHandle(token);
        sid
    }
}

pub fn lookup_account_sid(account: &str) -> Result<String, SysError> {
    let name = wide(account);
    unsafe {
        let mut sid = vec![0u8; 68];
        let mut sid_len = sid.len() as u32;
        let mut referenced = vec![0u16; 256];
        let mut referenced_len = referenced.len() as u32;
        let mut use_name = 0i32;
        if LookupAccountNameW(
            ptr::null(),
            name.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut sid_len,
            referenced.as_mut_ptr(),
            &mut referenced_len,
            &mut use_name,
        ) == FALSE
        {
            return Err(SysError::last("LookupAccountNameW"));
        }
        sid_string(sid.as_mut_ptr().cast())
    }
}

unsafe fn token_user_sid(token: HANDLE) -> Result<String, SysError> {
    let mut needed = 0u32;
    GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed);
    if needed == 0 {
        return Err(SysError::last("GetTokenInformation"));
    }
    // GetTokenInformation writes a TOKEN_USER containing a pointer, so the
    // backing allocation must be pointer-aligned rather than a byte buffer.
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    if GetTokenInformation(
        token,
        TokenUser,
        buffer.as_mut_ptr().cast(),
        needed,
        &mut needed,
    ) == FALSE
    {
        return Err(SysError::last("GetTokenInformation"));
    }
    // TokenUser's SID pointer addresses this buffer. Convert it before the
    // allocation is freed.
    let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
    sid_string(user.User.Sid)
}

unsafe fn sid_string(sid: *mut std::ffi::c_void) -> Result<String, SysError> {
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    let mut raw = ptr::null_mut();
    if ConvertSidToStringSidW(sid, &mut raw) == FALSE || raw.is_null() {
        return Err(SysError::last("ConvertSidToStringSidW"));
    }
    let mut len = 0usize;
    while *raw.add(len) != 0 {
        len += 1;
    }
    let text = String::from_utf16_lossy(std::slice::from_raw_parts(raw, len));
    windows_sys::Win32::Foundation::LocalFree(raw.cast());
    Ok(text)
}

pub fn create_pipe(name: &str, serve_sid: &str, own_sid: &str) -> Result<PipeHandle, SysError> {
    let sddl = format!("D:P(A;;GA;;;{serve_sid})(A;;GA;;;{own_sid})S:(ML;;NW;;;HI)");
    let sddl_w = wide(&sddl);
    let name_w = wide(name);
    unsafe {
        let mut sd = ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            1,
            &mut sd,
            ptr::null_mut(),
        ) == FALSE
        {
            return Err(SysError::last("ConvertStringSecurityDescriptor"));
        }
        let security = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: FALSE,
        };
        let handle = CreateNamedPipeW(
            name_w.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            64 * 1024,
            64 * 1024,
            0,
            &security,
        );
        windows_sys::Win32::Foundation::LocalFree(sd.cast());
        if handle == INVALID_HANDLE_VALUE {
            let code = GetLastError();
            if code == ERROR_ACCESS_DENIED
                || code == ERROR_PIPE_BUSY
                || code == ERROR_ALREADY_EXISTS
            {
                return Err(SysError::os("pipe already exists", code));
            }
            return Err(SysError::os("CreateNamedPipeW", code));
        }
        Ok(PipeHandle { handle })
    }
}

pub fn disconnect_pipe(pipe: &PipeHandle) {
    unsafe {
        if pipe.handle != INVALID_HANDLE_VALUE {
            DisconnectNamedPipe(pipe.handle);
        }
    }
}

pub fn close_pipe(pipe: &mut PipeHandle) {
    unsafe {
        if pipe.handle != INVALID_HANDLE_VALUE {
            DisconnectNamedPipe(pipe.handle);
            CloseHandle(pipe.handle);
            pipe.handle = INVALID_HANDLE_VALUE;
        }
    }
}

pub fn peek_pipe(pipe: &File) -> Result<Option<u32>, SysError> {
    unsafe {
        let mut available = 0u32;
        if PeekNamedPipe(
            pipe.as_raw_handle() as HANDLE,
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            &mut available,
            ptr::null_mut(),
        ) == FALSE
        {
            let code = GetLastError();
            if code == ERROR_BROKEN_PIPE {
                return Ok(None);
            }
            return Err(SysError::os("PeekNamedPipe", code));
        }
        Ok(Some(available))
    }
}

pub fn accept_pipe(pipe: &PipeHandle) -> Result<Option<AcceptedRaw>, SysError> {
    unsafe {
        let mut overlapped = std::mem::zeroed::<OVERLAPPED>();
        let event = windows_sys::Win32::System::Threading::CreateEventW(
            ptr::null(),
            TRUE,
            FALSE,
            ptr::null(),
        );
        if event.is_null() {
            return Err(SysError::last("CreateEventW"));
        }
        overlapped.hEvent = event;
        let connected = ConnectNamedPipe(pipe.handle, &mut overlapped);
        if connected == FALSE {
            let code = GetLastError();
            if code == ERROR_PIPE_CONNECTED {
                // A client raced the connect. Fall through.
            } else if code == error_io_pending() {
                let wait = windows_sys::Win32::System::Threading::WaitForSingleObject(event, 200);
                if wait != WAIT_OBJECT_0 {
                    // The stack OVERLAPPED outlives this call: cancel the
                    // pending connect and wait for its completion before the
                    // event and overlapped value go out of scope. This applies
                    // to every non-signaled wait result, not only a timeout.
                    let _ = windows_sys::Win32::System::IO::CancelIoEx(pipe.handle, &overlapped);
                    let mut transferred = 0u32;
                    let _ = windows_sys::Win32::System::IO::GetOverlappedResult(
                        pipe.handle,
                        &overlapped,
                        &mut transferred,
                        TRUE,
                    );
                    CloseHandle(event);
                    if wait == WAIT_TIMEOUT {
                        return Err(SysError::os("accept timeout", WAIT_TIMEOUT));
                    }
                    return Err(SysError::os("WaitForSingleObject", wait));
                }
            } else {
                CloseHandle(event);
                return Err(SysError::os("ConnectNamedPipe", code));
            }
        }
        CloseHandle(event);
        // Once a peer is connected, an identity failure belongs to this
        // connection, not the listener. Disconnect so the pipe instance stays
        // reusable and let the caller reject and continue.
        let identity = (|| -> Result<(String, bool, File), SysError> {
            let mut pid = 0u32;
            if GetNamedPipeClientProcessId(pipe.handle, &mut pid) == FALSE {
                return Err(SysError::last("GetNamedPipeClientProcessId"));
            }
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if process.is_null() {
                return Err(SysError::last("OpenProcess"));
            }
            let mut token = INVALID_HANDLE_VALUE;
            if OpenProcessToken(process, TOKEN_QUERY, &mut token) == FALSE {
                CloseHandle(process);
                return Err(SysError::last("OpenProcessToken"));
            }
            let sid = token_user_sid(token);
            let high = token_is_high(token);
            CloseHandle(token);
            CloseHandle(process);
            let sid = sid?;
            let high = high?;
            // Duplicate before any File owns a handle. `File::from_raw_handle`
            // closes its handle on drop, and the listener must keep `pipe.handle`.
            let duplicated = duplicate(pipe.handle)?;
            Ok((sid, high, File::from_raw_handle(duplicated as RawHandle)))
        })();
        match identity {
            Ok((peer_sid, high_integrity, io)) => Ok(Some(AcceptedRaw {
                io,
                peer_sid,
                high_integrity,
            })),
            Err(_) => {
                disconnect_pipe(pipe);
                Ok(None)
            }
        }
    }
}

fn error_io_pending() -> u32 {
    997
}

unsafe fn duplicate(handle: HANDLE) -> Result<HANDLE, SysError> {
    let mut out = INVALID_HANDLE_VALUE;
    if windows_sys::Win32::Foundation::DuplicateHandle(
        GetCurrentProcess(),
        handle,
        GetCurrentProcess(),
        &mut out,
        0,
        FALSE,
        0x00000002, // DUPLICATE_SAME_ACCESS
    ) == FALSE
    {
        return Err(SysError::last("DuplicateHandle"));
    }
    Ok(out)
}

unsafe fn token_is_high(token: HANDLE) -> Result<bool, SysError> {
    let mut needed = 0u32;
    GetTokenInformation(token, TokenIntegrityLevel, ptr::null_mut(), 0, &mut needed);
    if needed == 0 {
        return Err(SysError::last("TokenIntegrityLevel"));
    }
    // TOKEN_MANDATORY_LABEL begins with a SID pointer, so use an aligned
    // allocation rather than a byte buffer.
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    if GetTokenInformation(
        token,
        TokenIntegrityLevel,
        buffer.as_mut_ptr().cast(),
        needed,
        &mut needed,
    ) == FALSE
    {
        return Err(SysError::last("TokenIntegrityLevel"));
    }
    // TOKEN_MANDATORY_LABEL { SidAndAttributes Label; } and the RID is the last sub-authority.
    let label_sid = *buffer.as_ptr().cast::<*mut std::ffi::c_void>();
    let sid_text = sid_string(label_sid)?;
    // High is S-1-16-12288. System is S-1-16-16384.
    Ok(sid_text == "S-1-16-12288" || sid_text == "S-1-16-16384")
}

pub fn connect_pipe(name: &str) -> io::Result<File> {
    connect_pipe_within(name, PIPE_CONNECT_TIMEOUT)
}

pub fn connect_pipe_within(name: &str, timeout: Duration) -> io::Result<File> {
    let name_w = wide(name);
    let start = Instant::now();
    unsafe {
        loop {
            let handle = CreateFileW(
                name_w.as_ptr(),
                FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                0,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            );
            if handle != INVALID_HANDLE_VALUE {
                return Ok(File::from_raw_handle(handle as RawHandle));
            }
            let code = GetLastError();
            if code != ERROR_PIPE_BUSY {
                return Err(io::Error::from_raw_os_error(code as i32));
            }
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Err(io::Error::from_raw_os_error(code as i32));
            }
            let slice = remaining.min(PIPE_CONNECT_SLICE);
            // Zero would select the pipe's default timeout instead of this
            // bounded slice, so a sub-millisecond remainder still asks for 1 ms.
            let wait_ms = slice.as_millis().max(1) as u32;
            if WaitNamedPipeW(name_w.as_ptr(), wait_ms) == FALSE {
                let wait_code = GetLastError();
                if wait_code != ERROR_SEM_TIMEOUT && wait_code != ERROR_FILE_NOT_FOUND {
                    return Err(io::Error::from_raw_os_error(wait_code as i32));
                }
            }
        }
    }
}

/// Runs one pipe operation under an inactivity bound.
///
/// The handle must have been opened for overlapped I/O, and the event and the
/// stack `OVERLAPPED` must outlive any pending operation, so a timeout cancels
/// the operation and reaps it before returning.
fn overlapped_pipe_io(
    file: &File,
    timeout: Duration,
    start: impl FnOnce(&mut OVERLAPPED) -> Result<(), u32>,
) -> io::Result<usize> {
    let handle = file.as_raw_handle() as HANDLE;
    let timeout_ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
    unsafe {
        let event = CreateEventW(ptr::null(), TRUE, FALSE, ptr::null());
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut overlapped = std::mem::zeroed::<OVERLAPPED>();
        overlapped.hEvent = event;
        let result = match start(&mut overlapped) {
            Ok(()) => completed_result(handle, &overlapped),
            Err(code) if code == error_io_pending() => {
                let wait = WaitForSingleObject(event, timeout_ms);
                if wait == WAIT_OBJECT_0 {
                    completed_result(handle, &overlapped)
                } else {
                    let wait_error = if wait == WAIT_FAILED {
                        Some(GetLastError())
                    } else {
                        None
                    };
                    // CancelIoEx can fail because the operation completed
                    // first; GetOverlappedResult then returns that real
                    // completion, which must not be reported as a timeout.
                    let _ = CancelIoEx(handle, &overlapped);
                    let mut transferred = 0u32;
                    let reaped = GetOverlappedResult(handle, &overlapped, &mut transferred, TRUE);
                    let reap_error = if reaped == FALSE {
                        Some(GetLastError())
                    } else {
                        None
                    };
                    if reaped != FALSE {
                        Ok(transferred as usize)
                    } else if let Some(code) = wait_error {
                        Err(io::Error::from_raw_os_error(code as i32))
                    } else if wait == WAIT_TIMEOUT {
                        match reap_error {
                            Some(code) if code != ERROR_OPERATION_ABORTED => {
                                Err(io::Error::from_raw_os_error(code as i32))
                            }
                            _ => Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "pipe operation timed out",
                            )),
                        }
                    } else {
                        match reap_error {
                            Some(code) => Err(io::Error::from_raw_os_error(code as i32)),
                            None => Err(io::Error::other("pipe wait did not complete")),
                        }
                    }
                }
            }
            Err(code) => Err(io::Error::from_raw_os_error(code as i32)),
        };
        CloseHandle(event);
        result
    }
}

unsafe fn completed_result(handle: HANDLE, overlapped: &OVERLAPPED) -> io::Result<usize> {
    let mut transferred = 0u32;
    if GetOverlappedResult(handle, overlapped, &mut transferred, FALSE) == FALSE {
        return Err(io::Error::last_os_error());
    }
    Ok(transferred as usize)
}

/// Reads from a pipe handle opened for overlapped I/O, waiting at most
/// `timeout` for the read to complete.
pub fn read_pipe(file: &File, buffer: &mut [u8], timeout: Duration) -> io::Result<usize> {
    if buffer.is_empty() {
        return Ok(0);
    }
    let len = u32::try_from(buffer.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "pipe buffer is too large"))?;
    let pointer = buffer.as_mut_ptr();
    let result = overlapped_pipe_io(file, timeout, |overlapped| unsafe {
        let read = ReadFile(
            file.as_raw_handle() as HANDLE,
            pointer,
            len,
            ptr::null_mut(),
            overlapped,
        );
        if read == FALSE {
            Err(GetLastError())
        } else {
            Ok(())
        }
    });
    match result {
        Err(error) if error.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) => Ok(0),
        other => other,
    }
}

/// Writes to a pipe handle opened for overlapped I/O, waiting at most
/// `timeout` for the write to complete.
pub fn write_pipe(file: &File, buffer: &[u8], timeout: Duration) -> io::Result<usize> {
    if buffer.is_empty() {
        return Ok(0);
    }
    let len = u32::try_from(buffer.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "pipe buffer is too large"))?;
    let pointer = buffer.as_ptr();
    overlapped_pipe_io(file, timeout, |overlapped| unsafe {
        let written = WriteFile(
            file.as_raw_handle() as HANDLE,
            pointer,
            len,
            ptr::null_mut(),
            overlapped,
        );
        if written == FALSE {
            Err(GetLastError())
        } else {
            Ok(())
        }
    })
}

/// Whether a pipe instance exists, without opening a client handle.
///
/// Opening a client would consume the listener's only instance, and a probe
/// must not take the listener away from a real client.
pub fn pipe_exists(name: &str) -> Result<bool, SysError> {
    let name_w = wide(name);
    unsafe {
        if WaitNamedPipeW(name_w.as_ptr(), 0) == TRUE {
            return Ok(true);
        }
        let code = GetLastError();
        if code == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        if code == ERROR_SEM_TIMEOUT || code == ERROR_PIPE_BUSY {
            // The pipe exists but no instance is free right now.
            return Ok(true);
        }
        Err(SysError::os("WaitNamedPipeW", code))
    }
}

/// Atomically replaces one path with another on the same volume.
///
/// `MOVEFILE_WRITE_THROUGH` makes the rename durable before returning, so a
/// crash during a receipt write cannot leave a half-written replacement.
pub fn replace_file(source: &str, destination: &str) -> Result<(), SysError> {
    let source_w = wide(source);
    let destination_w = wide(destination);
    unsafe {
        if MoveFileExW(
            source_w.as_ptr(),
            destination_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        ) == FALSE
        {
            return Err(SysError::last("MoveFileExW"));
        }
        Ok(())
    }
}

pub fn restrict_to_current_user(path: &str) -> Result<(), SysError> {
    let sid = current_user_sid()?;
    restrict_to_sid(path, &sid)
}

/// Enable `SeRestorePrivilege` in the current process token so
/// `SetNamedSecurityInfoW` may assign an owner SID other than the caller's.
///
/// `AdjustTokenPrivileges` returns success even when the token lacks the
/// privilege; in that case `GetLastError()` is `ERROR_NOT_ALL_ASSIGNED`.
fn enable_restore_privilege() -> Result<(), SysError> {
    unsafe {
        let mut token = INVALID_HANDLE_VALUE;
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,
            &mut token,
        ) == FALSE
        {
            return Err(SysError::last("OpenProcessToken"));
        }
        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        let mut error = None;
        if LookupPrivilegeValueW(ptr::null(), SE_RESTORE_NAME, &mut luid) == FALSE {
            error = Some(SysError::last("LookupPrivilegeValueW"));
        } else {
            let privileges = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            if AdjustTokenPrivileges(
                token,
                FALSE,
                &privileges,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
            ) == FALSE
            {
                error = Some(SysError::last("AdjustTokenPrivileges"));
            } else {
                let last = GetLastError();
                if last == ERROR_NOT_ALL_ASSIGNED {
                    error = Some(SysError::os("AdjustTokenPrivileges", last));
                }
            }
        }
        CloseHandle(token);
        match error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

/// A protected DACL granting full control to the owner, LocalSystem, and
/// Administrators.
///
/// The installer runs elevated and may set the owner to the service identity;
/// Administrators and LocalSystem retain access to the managed directory
/// without granting any other trustee a right.
fn private_sddl(owner_sid: &str) -> String {
    let mut sddl = format!("D:P(A;;FA;;;{owner_sid})");
    for trustee in [LOCAL_SYSTEM_SID, ADMINISTRATORS_SID] {
        if trustee != owner_sid {
            sddl.push_str(&format!("(A;;FA;;;{trustee})"));
        }
    }
    sddl
}

pub fn restrict_to_sid(path: &str, sid: &str) -> Result<(), SysError> {
    if !sid.starts_with("S-1-") || sid.contains(|ch: char| ch.is_whitespace() || ch == '"') {
        return Err(SysError::invalid("sid"));
    }
    if current_user_sid()? != sid {
        enable_restore_privilege()?;
    }
    let path = win32_path(path);
    let sddl = private_sddl(sid);
    apply_sddl(&path, &sddl, sid)
}

pub fn is_private(path: &str) -> Result<bool, SysError> {
    let path = win32_path(path);
    if is_reparse(&path)? {
        return Ok(false);
    }
    let sid = current_user_sid()?;
    // Re-apply is not a proof. Read the DACL and require a protected DACL
    // whose allow ACEs admit only the current user, LocalSystem, and
    // Administrators, with full control for the owner.
    let path_w = wide(&path);
    unsafe {
        let mut sd = ptr::null_mut();
        let mut dacl: *mut windows_sys::Win32::Security::ACL = ptr::null_mut();
        let mut owner: *mut std::ffi::c_void = ptr::null_mut();
        let code = GetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd,
        );
        if code != 0 {
            return Err(SysError::os("GetNamedSecurityInfoW", code));
        }
        let mut control: windows_sys::Win32::Security::SECURITY_DESCRIPTOR_CONTROL = 0;
        let mut revision = 0u32;
        if GetSecurityDescriptorControl(sd, &mut control, &mut revision) == FALSE {
            let error = SysError::last("GetSecurityDescriptorControl");
            windows_sys::Win32::Foundation::LocalFree(sd.cast());
            return Err(error);
        }
        let owner_text = sid_string(owner);
        let private = owner_text.as_ref().is_ok_and(|text| {
            text == &sid && dacl_is_protected(control) && dacl_is_private(dacl, text)
        });
        windows_sys::Win32::Foundation::LocalFree(sd.cast());
        owner_text?;
        Ok(private)
    }
}

/// Whether every ACE is an allow ACE for the owner, LocalSystem, or
/// Administrators, and an effective owner ACE grants full control.
unsafe fn dacl_is_private(dacl: *mut windows_sys::Win32::Security::ACL, owner_sid: &str) -> bool {
    use windows_sys::Win32::Security::{
        AclSizeInformation, GetAce, GetAclInformation, ACCESS_ALLOWED_ACE, ACL_SIZE_INFORMATION,
    };
    if dacl.is_null() {
        return false;
    }
    let mut info = std::mem::zeroed::<ACL_SIZE_INFORMATION>();
    if GetAclInformation(
        dacl,
        &mut info as *mut _ as *mut _,
        std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
        AclSizeInformation,
    ) == FALSE
    {
        return false;
    }
    let mut owner_granted = false;
    for index in 0..info.AceCount {
        let mut ace = ptr::null_mut();
        if GetAce(dacl, index, &mut ace) == FALSE {
            return false;
        }
        let header = &*(ace as *const windows_sys::Win32::Security::ACE_HEADER);
        // ACCESS_ALLOWED_ACE_TYPE = 0
        if header.AceType != 0 {
            return false;
        }
        let allowed = &*(ace as *const ACCESS_ALLOWED_ACE);
        let Ok(sid) = sid_string(std::ptr::addr_of!(allowed.SidStart).cast_mut().cast()) else {
            return false;
        };
        if sid == owner_sid {
            owner_granted |= owner_ace_grants_full_control(header.AceFlags, allowed.Mask);
        } else if sid != LOCAL_SYSTEM_SID && sid != ADMINISTRATORS_SID {
            return false;
        }
    }
    owner_granted
}

/// Whether the security descriptor's DACL is protected from inheritance.
fn dacl_is_protected(control: windows_sys::Win32::Security::SECURITY_DESCRIPTOR_CONTROL) -> bool {
    control & SE_DACL_PROTECTED != 0
}

/// Whether an ACE is effective on the object itself and grants full control.
fn owner_ace_grants_full_control(ace_flags: u8, mask: u32) -> bool {
    u32::from(ace_flags) & INHERIT_ONLY_ACE == 0 && (mask & FILE_ALL_ACCESS) == FILE_ALL_ACCESS
}

fn is_reparse(path: &str) -> Result<bool, SysError> {
    let path_w = wide(path);
    unsafe {
        let attributes = GetFileAttributesW(path_w.as_ptr());
        if attributes == INVALID_FILE_ATTRIBUTES {
            return Err(SysError::last("GetFileAttributesW"));
        }
        Ok(attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
}

/// `fs::canonicalize` yields a `\\?\` path. The security APIs accept that
/// prefix, and they also accept the ordinary path when it is under MAX_PATH.
/// The ordinary form is what the tests restrict before open.
fn win32_path(path: &str) -> String {
    const VERBATIM_UNC: &str = "\\\\?\\UNC\\";
    const VERBATIM: &str = "\\\\?\\";
    if let Some(rest) = path.strip_prefix(VERBATIM_UNC) {
        let unc = format!("\\\\{rest}");
        if unc.len() < 260 {
            return unc;
        }
    } else if let Some(rest) = path.strip_prefix(VERBATIM) {
        if rest.len() < 260 {
            return rest.to_owned();
        }
    }
    path.to_owned()
}

fn apply_sddl(path: &str, sddl: &str, owner_sid: &str) -> Result<(), SysError> {
    let path_w = wide(path);
    let sddl_w = wide(sddl);
    let owner_w = wide(owner_sid);
    unsafe {
        let mut owner: windows_sys::Win32::Security::PSID = ptr::null_mut();
        if windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW(
            owner_w.as_ptr(),
            &mut owner,
        ) == FALSE
        {
            return Err(SysError::last("ConvertStringSidToSidW"));
        }
        let mut sd = ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            1,
            &mut sd,
            ptr::null_mut(),
        ) == FALSE
        {
            windows_sys::Win32::Foundation::LocalFree(owner.cast());
            return Err(SysError::last("ConvertStringSecurityDescriptor"));
        }
        let mut dacl = ptr::null_mut();
        let mut present = 0i32;
        let mut defaulted = 0i32;
        if windows_sys::Win32::Security::GetSecurityDescriptorDacl(
            sd,
            &mut present,
            &mut dacl,
            &mut defaulted,
        ) == FALSE
            || present == 0
            || dacl.is_null()
        {
            windows_sys::Win32::Foundation::LocalFree(sd.cast());
            windows_sys::Win32::Foundation::LocalFree(owner.cast());
            return Err(SysError::invalid("security descriptor has no dacl"));
        }
        // An elevated token's default owner is Administrators. The privacy
        // check requires the current user, so the owner is assigned with the DACL.
        let code = SetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            owner,
            ptr::null_mut(),
            dacl,
            ptr::null_mut(),
        );
        windows_sys::Win32::Foundation::LocalFree(sd.cast());
        windows_sys::Win32::Foundation::LocalFree(owner.cast());
        if code != 0 {
            return Err(SysError::os("SetNamedSecurityInfoW", code));
        }
        Ok(())
    }
}

pub fn create_private_file(path: &str) -> io::Result<File> {
    create_private_file_with_share(path, 0)
}

/// Creates a new private file whose handle permits other opens to share it.
///
/// Lease lock files are opened by multiple processes (holder, probe, nested
/// maintenance lease), so the creating handle must not deny sharing.
pub fn create_private_file_shared(path: &str) -> io::Result<File> {
    create_private_file_with_share(path, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
}

fn create_private_file_with_share(path: &str, share_mode: u32) -> io::Result<File> {
    let path = win32_path(path);
    let path_w = wide(&path);
    unsafe {
        let handle = windows_sys::Win32::Storage::FileSystem::CreateFileW(
            path_w.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            share_mode,
            ptr::null(),
            CREATE_NEW,
            0x80, // FILE_ATTRIBUTE_NORMAL
            std::ptr::null_mut(),
        );
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::from_raw_os_error(GetLastError() as i32));
        }
        let file = File::from_raw_handle(handle as RawHandle);
        if let Err(error) = restrict_to_current_user(&path) {
            // The handle created the file before the DACL was applied. A file
            // that could not be restricted is not a private secret and must
            // not outlive this call: leaving it behind would make every later
            // creation fail as AlreadyExists against a non-private path.
            drop(file);
            let _ = std::fs::remove_file(&path);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                error.to_string(),
            ));
        }
        Ok(file)
    }
}

pub fn lock_exclusive(file: &File) -> Result<(), bool> {
    lock(file, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY)
}

pub fn lock_shared(file: &File) -> Result<(), bool> {
    lock(file, LOCKFILE_FAIL_IMMEDIATELY)
}

fn lock(file: &File, flags: u32) -> Result<(), bool> {
    unsafe {
        let mut overlapped = std::mem::zeroed::<OVERLAPPED>();
        if LockFileEx(
            file.as_raw_handle() as HANDLE,
            flags,
            0,
            1,
            0,
            &mut overlapped,
        ) == FALSE
        {
            let code = GetLastError();
            if code == 33 {
                // ERROR_LOCK_VIOLATION
                return Err(true);
            }
            return Err(false);
        }
        Ok(())
    }
}

pub fn os_facts() -> Result<OsFacts, SysError> {
    let installation_type = registry_string(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "InstallationType",
    )
    .unwrap_or_else(|_| "unknown".into());
    let caption = registry_string(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "ProductName",
    )
    .unwrap_or_else(|_| "Windows".into());
    // `GetVersionExW` is shimmed by the application manifest and does not
    // report the installation build. `CurrentBuildNumber` does.
    let build = match registry_string(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "CurrentBuildNumber",
    ) {
        Ok(text) => text
            .trim()
            .parse::<u32>()
            .map_err(|_| SysError::invalid("CurrentBuildNumber"))?,
        Err(_) => unsafe {
            let mut info = std::mem::zeroed::<OSVERSIONINFOEXW>();
            info.dwOSVersionInfoSize = std::mem::size_of::<OSVERSIONINFOEXW>() as u32;
            if GetVersionExW(&mut info as *mut _ as *mut _) == FALSE {
                return Err(SysError::last("GetVersionExW"));
            }
            info.dwBuildNumber
        },
    };
    Ok(OsFacts {
        caption,
        build,
        architecture: std::env::consts::ARCH.to_owned(),
        installation_type,
    })
}

fn registry_string(key: &str, value: &str) -> Result<String, SysError> {
    let key_w = wide(key);
    let value_w = wide(value);
    unsafe {
        let mut opened = std::ptr::null_mut();
        let code = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            key_w.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut opened,
        );
        if code != 0 {
            return Err(SysError::os("RegOpenKeyExW", code));
        }
        let mut size = 0u32;
        let probe = windows_sys::Win32::System::Registry::RegGetValueW(
            opened,
            ptr::null(),
            value_w.as_ptr(),
            0x00000002, // RRF_RT_REG_SZ
            ptr::null_mut(),
            ptr::null_mut(),
            &mut size,
        );
        if probe != 0 {
            RegCloseKey(opened);
            return Err(SysError::os("RegGetValueW", probe));
        }
        let mut buffer = vec![0u16; (size as usize / 2) + 1];
        let mut size = (buffer.len() * 2) as u32;
        let code = windows_sys::Win32::System::Registry::RegGetValueW(
            opened,
            ptr::null(),
            value_w.as_ptr(),
            0x00000002,
            ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut size,
        );
        RegCloseKey(opened);
        if code != 0 {
            return Err(SysError::os("RegGetValueW", code));
        }
        let end = buffer
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(buffer.len());
        Ok(String::from_utf16_lossy(&buffer[..end]))
    }
}

pub fn load_wireguard(path: &str) -> Result<(), SysError> {
    let path_w = wide(path);
    unsafe {
        let module = LoadLibraryExW(
            path_w.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if module.is_null() {
            return Err(SysError::last("LoadLibraryExW"));
        }
        let api = Api {
            create: proc(module, b"WireGuardCreateAdapter\0")?,
            open: proc(module, b"WireGuardOpenAdapter\0")?,
            close: proc(module, b"WireGuardCloseAdapter\0")?,
            luid: proc(module, b"WireGuardGetAdapterLUID\0")?,
            set_config: proc(module, b"WireGuardSetConfiguration\0")?,
            get_config: proc(module, b"WireGuardGetConfiguration\0")?,
            set_state: proc(module, b"WireGuardSetAdapterState\0")?,
            get_state: proc(module, b"WireGuardGetAdapterState\0")?,
        };
        API.set(api)
            .map_err(|_| SysError::invalid("wireguard.dll already loaded"))?;
        Ok(())
    }
}

struct Api {
    create: CreateAdapter,
    open: OpenAdapter,
    close: CloseAdapter,
    luid: GetLuid,
    set_config: SetConfig,
    get_config: GetConfig,
    set_state: SetState,
    get_state: GetState,
}

type CreateAdapter = unsafe extern "system" fn(*const u16, *const u16, *const u8) -> AdapterHandle;
type OpenAdapter = unsafe extern "system" fn(*const u16) -> AdapterHandle;
type CloseAdapter = unsafe extern "system" fn(AdapterHandle);
type GetLuid = unsafe extern "system" fn(AdapterHandle, *mut u64);
type SetConfig = unsafe extern "system" fn(AdapterHandle, *const u8, u32) -> i32;
type GetConfig = unsafe extern "system" fn(AdapterHandle, *mut u8, *mut u32) -> i32;
type SetState = unsafe extern "system" fn(AdapterHandle, u32) -> i32;
type GetState = unsafe extern "system" fn(AdapterHandle, *mut u32) -> i32;

// Process-wide. The DLL is intentionally never unloaded.
static API: std::sync::OnceLock<Api> = std::sync::OnceLock::new();

unsafe fn proc<T>(
    module: windows_sys::Win32::Foundation::HMODULE,
    name: &[u8],
) -> Result<T, SysError> {
    let address = GetProcAddress(module, name.as_ptr());
    if address.is_none() {
        return Err(SysError::invalid("GetProcAddress"));
    }
    Ok(std::mem::transmute_copy(&address))
}

fn api() -> Result<&'static Api, SysError> {
    API.get()
        .ok_or_else(|| SysError::invalid("wireguard.dll is not loaded"))
}

pub fn create_adapter(name: &str, guid: &[u8; 16]) -> Result<(AdapterHandle, u64), SysError> {
    let api = api()?;
    let name_w = wide(name);
    let tunnel = wide("WireGuard");
    unsafe {
        let handle = (api.create)(name_w.as_ptr(), tunnel.as_ptr(), guid.as_ptr());
        if handle.is_null() {
            return Err(SysError::last("WireGuardCreateAdapter"));
        }
        let mut luid = 0u64;
        (api.luid)(handle, &mut luid);
        if luid == 0 {
            (api.close)(handle);
            return Err(SysError::invalid("adapter LUID"));
        }
        Ok((handle, luid))
    }
}

pub fn open_adapter(name: &str) -> Result<(AdapterHandle, u64, [u8; 16]), SysError> {
    let api = api()?;
    let name_w = wide(name);
    unsafe {
        let handle = (api.open)(name_w.as_ptr());
        if handle.is_null() {
            return Err(SysError::last("WireGuardOpenAdapter"));
        }
        let mut luid = 0u64;
        (api.luid)(handle, &mut luid);
        if luid == 0 {
            (api.close)(handle);
            return Err(SysError::invalid("adapter LUID"));
        }
        let guid = interface_guid(luid).unwrap_or([0u8; 16]);
        Ok((handle, luid, guid))
    }
}

pub fn close_adapter(handle: AdapterHandle) {
    if let Ok(api) = api() {
        unsafe { (api.close)(handle) }
    }
}

/// Removes one adapter instance through SetupAPI.
///
/// This replicates wireguard-nt's `AdapterRemoveInstance`: closing a handle
/// from `WireGuardOpenAdapter` does not remove an adopted adapter, so the
/// device instance is enumerated under the WireGuard device enumerator and
/// removed with `DIF_REMOVE`. An absent adapter is success.
pub fn remove_adapter(name: &str) -> Result<(), SysError> {
    let enumerator = wide("SWD\\WireGuard");
    unsafe {
        let devices = SetupDiGetClassDevsW(
            &GUID_DEVCLASS_NET,
            enumerator.as_ptr(),
            ptr::null_mut(),
            DIGCF_PRESENT,
        );
        // `HDEVINFO` is an `isize` in windows-sys, and SetupDiGetClassDevsW
        // reports failure with INVALID_HANDLE_VALUE, which is `-1`.
        if devices == 0 || devices == -1 {
            return Err(SysError::last("SetupDiGetClassDevsW"));
        }
        let outcome = (|| -> Result<(), SysError> {
            let mut index = 0u32;
            loop {
                let mut info = std::mem::zeroed::<SP_DEVINFO_DATA>();
                info.cbSize = std::mem::size_of::<SP_DEVINFO_DATA>() as u32;
                if SetupDiEnumDeviceInfo(devices, index, &mut info) == FALSE {
                    let code = GetLastError();
                    if code == ERROR_NO_MORE_ITEMS {
                        return Err(SysError::os("adapter not found", ERROR_NOT_FOUND));
                    }
                    return Err(SysError::os("SetupDiEnumDeviceInfo", code));
                }
                index += 1;

                let mut property_type = 0u32;
                let mut buffer = [0u16; 128];
                let mut required = 0u32;
                let read = SetupDiGetDevicePropertyW(
                    devices,
                    &info,
                    &DEVPKEY_WIREGUARD_NAME,
                    &mut property_type,
                    buffer.as_mut_ptr().cast::<u8>(),
                    std::mem::size_of_val(&buffer) as u32,
                    &mut required,
                    0,
                );
                if read == FALSE {
                    let code = GetLastError();
                    if code == ERROR_NOT_FOUND || code == ERROR_INSUFFICIENT_BUFFER {
                        // No name property, or a name too long to be ours
                        // (adapter names are bounded to 40 ASCII characters).
                        continue;
                    }
                    return Err(SysError::os("SetupDiGetDevicePropertyW", code));
                }
                if property_type != DEVPROP_TYPE_STRING {
                    continue;
                }
                let length = buffer
                    .iter()
                    .position(|unit| *unit == 0)
                    .unwrap_or(buffer.len());
                let observed = String::from_utf16_lossy(&buffer[..length]);
                if !observed.eq_ignore_ascii_case(name) {
                    continue;
                }

                let params = SP_REMOVEDEVICE_PARAMS {
                    ClassInstallHeader: SP_CLASSINSTALL_HEADER {
                        cbSize: std::mem::size_of::<SP_CLASSINSTALL_HEADER>() as u32,
                        InstallFunction: DIF_REMOVE,
                    },
                    Scope: DI_REMOVEDEVICE_GLOBAL,
                    HwProfile: 0,
                };
                if SetupDiSetClassInstallParamsW(
                    devices,
                    &info,
                    &params.ClassInstallHeader,
                    std::mem::size_of::<SP_REMOVEDEVICE_PARAMS>() as u32,
                ) == FALSE
                {
                    return Err(SysError::last("SetupDiSetClassInstallParamsW"));
                }
                if SetupDiCallClassInstaller(DIF_REMOVE, devices, &info) == FALSE {
                    let code = GetLastError();
                    if code == ERROR_NOT_FOUND {
                        return Err(SysError::os("adapter not found", ERROR_NOT_FOUND));
                    }
                    return Err(SysError::os("SetupDiCallClassInstaller", code));
                }
                return Ok(());
            }
        })();
        SetupDiDestroyDeviceInfoList(devices);
        match outcome {
            Err(error) if error.code == Some(ERROR_NOT_FOUND) => Ok(()),
            other => other,
        }
    }
}

pub fn set_adapter_state(handle: AdapterHandle, up: bool) -> Result<(), SysError> {
    let api = api()?;
    unsafe {
        let ok = (api.set_state)(handle, u32::from(up));
        if ok == 0 {
            return Err(SysError::last("WireGuardSetAdapterState"));
        }
        Ok(())
    }
}

pub fn get_adapter_state(handle: AdapterHandle) -> Result<bool, SysError> {
    let api = api()?;
    unsafe {
        let mut state = 0u32;
        let ok = (api.get_state)(handle, &mut state);
        if ok == 0 {
            return Err(SysError::last("WireGuardGetAdapterState"));
        }
        Ok(state == 1)
    }
}

fn interface_guid(luid: u64) -> Result<[u8; 16], SysError> {
    unsafe {
        let mut guid = [0u8; 16];
        let code = windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToGuid(
            &luid as *const u64 as *const _,
            guid.as_mut_ptr().cast(),
        );
        if code != 0 {
            return Err(SysError::os("ConvertInterfaceLuidToGuid", code));
        }
        Ok(guid)
    }
}

pub fn interface_index(luid: u64) -> Result<u32, SysError> {
    unsafe {
        let mut index = 0u32;
        let code = ConvertInterfaceLuidToIndex(&luid as *const u64 as *const _, &mut index);
        if code != 0 {
            return Err(SysError::os("ConvertInterfaceLuidToIndex", code));
        }
        if index == 0 {
            return Err(SysError::invalid("interface index"));
        }
        Ok(index)
    }
}

pub fn set_config(handle: AdapterHandle, config: &DeviceConfig) -> Result<(), SysError> {
    let api = api()?;
    let bytes = encode_config(config);
    unsafe {
        let ok = (api.set_config)(handle, bytes.as_ptr(), bytes.len() as u32);
        if ok == 0 {
            return Err(SysError::last("WireGuardSetConfiguration"));
        }
        Ok(())
    }
}

pub fn get_config(handle: AdapterHandle) -> Result<DeviceConfig, SysError> {
    const MAX_CONFIG_BYTES: usize = 16 * 1024 * 1024;
    const ATTEMPTS: usize = 4;
    let api = api()?;
    unsafe {
        let mut buffer = vec![0u8; 4096];
        for attempt in 0..ATTEMPTS {
            let mut size = buffer.len() as u32;
            let ok = (api.get_config)(handle, buffer.as_mut_ptr(), &mut size);
            if ok != 0 {
                let written = (size as usize).min(buffer.len());
                buffer.truncate(written);
                return decode_config(&buffer);
            }
            let code = GetLastError();
            if code != ERROR_MORE_DATA {
                return Err(SysError::os("WireGuardGetConfiguration", code));
            }
            let required = size as usize;
            if required == 0 || required > MAX_CONFIG_BYTES {
                return Err(SysError::os("WireGuardGetConfiguration", code));
            }
            if attempt + 1 == ATTEMPTS {
                break;
            }
            buffer.resize(required, 0);
        }
        Err(SysError::os("WireGuardGetConfiguration", ERROR_MORE_DATA))
    }
}

fn encode_config(config: &DeviceConfig) -> Vec<u8> {
    let mut bytes = vec![0u8; 80];
    let mut flags = 0u32;
    if let Some(key) = config.private_key {
        flags |= 1 << 1;
        // Flags (4) + ListenPort (2); the key arrays are not aligned past that.
        bytes[6..38].copy_from_slice(&key);
    }
    if let Some(key) = config.public_key {
        flags |= 1 << 0;
        bytes[38..70].copy_from_slice(&key);
    }
    // Always send the listen port: zero explicitly clears it.
    flags |= 1 << 2;
    flags |= 1 << 3; // replace peers
    bytes[0..4].copy_from_slice(&flags.to_le_bytes());
    bytes[4..6].copy_from_slice(&config.listen_port.to_le_bytes());
    bytes[72..76].copy_from_slice(&(config.peers.len() as u32).to_le_bytes());
    for peer in &config.peers {
        let start = bytes.len();
        bytes.resize(start + 136, 0);
        let slot = &mut bytes[start..];
        let mut peer_flags = 1u32; // public key
        slot[8..40].copy_from_slice(&peer.public_key);
        // Presence flags are emitted for every field so a zero value clears
        // the existing kernel field instead of leaving it untouched.
        peer_flags |= 1 << 1; // preshared key; all-zero clears
        if let Some(key) = peer.preshared_key {
            slot[40..72].copy_from_slice(&key);
        }
        peer_flags |= 1 << 2; // persistent keepalive; zero clears
        slot[72..74].copy_from_slice(&peer.persistent_keepalive.to_le_bytes());
        peer_flags |= 1 << 3; // endpoint; 0.0.0.0:0 clears
        write_endpoint(&mut slot[76..104], peer.endpoint);
        peer_flags |= 1 << 5; // replace allowed IPs
        slot[0..4].copy_from_slice(&peer_flags.to_le_bytes());
        slot[128..132].copy_from_slice(&(peer.allowed_ips.len() as u32).to_le_bytes());
        for (addr, cidr) in &peer.allowed_ips {
            let at = bytes.len();
            bytes.resize(at + 24, 0);
            write_allowed(&mut bytes[at..], *addr, *cidr);
        }
    }
    bytes
}

fn write_endpoint(slot: &mut [u8], endpoint: Option<SocketAddr>) {
    let Some(endpoint) = endpoint else {
        // AF_INET with port zero and 0.0.0.0 is the driver's explicit clear.
        slot[0..2].copy_from_slice(&2u16.to_le_bytes());
        return;
    };
    match endpoint {
        SocketAddr::V4(addr) => {
            slot[0..2].copy_from_slice(&2u16.to_le_bytes());
            slot[2..4].copy_from_slice(&addr.port().to_be_bytes());
            slot[4..8].copy_from_slice(&addr.ip().octets());
        }
        SocketAddr::V6(addr) => {
            slot[0..2].copy_from_slice(&23u16.to_le_bytes());
            slot[2..4].copy_from_slice(&addr.port().to_be_bytes());
            slot[8..24].copy_from_slice(&addr.ip().octets());
        }
    }
}

fn write_allowed(slot: &mut [u8], addr: IpAddr, cidr: u8) {
    match addr {
        IpAddr::V4(addr) => {
            slot[0..4].copy_from_slice(&addr.octets());
            slot[16..18].copy_from_slice(&2u16.to_le_bytes());
        }
        IpAddr::V6(addr) => {
            slot[0..16].copy_from_slice(&addr.octets());
            slot[16..18].copy_from_slice(&23u16.to_le_bytes());
        }
    }
    slot[18] = cidr;
}

fn decode_config(bytes: &[u8]) -> Result<DeviceConfig, SysError> {
    if bytes.len() < 80 {
        return Err(SysError::invalid("short wireguard configuration"));
    }
    let flags = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let listen_port = u16::from_le_bytes(bytes[4..6].try_into().unwrap());
    let private_key = ((flags & (1 << 1)) != 0).then(|| {
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes[6..38]);
        key
    });
    let public_key = ((flags & 1) != 0).then(|| {
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes[38..70]);
        key
    });
    let peers_count = u32::from_le_bytes(bytes[72..76].try_into().unwrap()) as usize;
    let mut cursor = 80usize;
    if peers_count > (bytes.len() - cursor) / 136 {
        return Err(SysError::invalid(
            "wireguard peer count exceeds remaining bytes",
        ));
    }
    let mut peers = Vec::with_capacity(peers_count);
    for _ in 0..peers_count {
        let peer_end = cursor
            .checked_add(136)
            .ok_or_else(|| SysError::invalid("wireguard peer offset overflow"))?;
        if bytes.len() < peer_end {
            return Err(SysError::invalid("short wireguard peer"));
        }
        let slot = &bytes[cursor..peer_end];
        let peer_flags = u32::from_le_bytes(slot[0..4].try_into().unwrap());
        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(&slot[8..40]);
        let preshared = if peer_flags & (1 << 1) != 0 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&slot[40..72]);
            (key != [0u8; 32]).then_some(key)
        } else {
            None
        };
        let keepalive = u16::from_le_bytes(slot[72..74].try_into().unwrap());
        let endpoint = (peer_flags & (1 << 3) != 0)
            .then(|| read_endpoint(&slot[76..104]))
            .flatten();
        let tx = u64::from_le_bytes(slot[104..112].try_into().unwrap());
        let rx = u64::from_le_bytes(slot[112..120].try_into().unwrap());
        let handshake = u64::from_le_bytes(slot[120..128].try_into().unwrap());
        let allowed_count = u32::from_le_bytes(slot[128..132].try_into().unwrap()) as usize;
        cursor = peer_end;
        if allowed_count > (bytes.len() - cursor) / 24 {
            return Err(SysError::invalid(
                "wireguard allowed ip count exceeds remaining bytes",
            ));
        }
        let mut allowed_ips = Vec::with_capacity(allowed_count);
        for _ in 0..allowed_count {
            let next = cursor
                .checked_add(24)
                .ok_or_else(|| SysError::invalid("wireguard allowed ip offset overflow"))?;
            if bytes.len() < next {
                return Err(SysError::invalid("short allowed ip"));
            }
            allowed_ips.push(read_allowed(&bytes[cursor..next]));
            cursor = next;
        }
        peers.push(PeerConfig {
            public_key,
            preshared_key: preshared,
            persistent_keepalive: keepalive,
            endpoint,
            allowed_ips,
            tx_bytes: tx,
            rx_bytes: rx,
            last_handshake: handshake,
        });
    }
    Ok(DeviceConfig {
        private_key,
        public_key,
        listen_port,
        peers,
    })
}

fn read_endpoint(slot: &[u8]) -> Option<SocketAddr> {
    let family = u16::from_le_bytes(slot[0..2].try_into().ok()?);
    let port = u16::from_be_bytes(slot[2..4].try_into().ok()?);
    if port == 0 {
        return None;
    }
    match family {
        2 => {
            let octets: [u8; 4] = slot[4..8].try_into().ok()?;
            Some(SocketAddr::from((octets, port)))
        }
        23 => {
            let octets: [u8; 16] = slot[8..24].try_into().ok()?;
            Some(SocketAddr::from((octets, port)))
        }
        _ => None,
    }
}

fn read_allowed(slot: &[u8]) -> (IpAddr, u8) {
    let family = u16::from_le_bytes(slot[16..18].try_into().unwrap_or([0, 0]));
    let cidr = slot[18];
    let addr = if family == 23 {
        let octets: [u8; 16] = slot[0..16].try_into().unwrap_or([0; 16]);
        IpAddr::V6(Ipv6Addr::from(octets))
    } else {
        let octets: [u8; 4] = slot[0..4].try_into().unwrap_or([0; 4]);
        IpAddr::V4(Ipv4Addr::from(octets))
    };
    (addr, cidr)
}

pub fn addresses_on(luid: u64) -> Result<Vec<HostAddress>, SysError> {
    unsafe {
        let mut table = ptr::null_mut();
        let code = GetUnicastIpAddressTable(0, &mut table);
        if code != 0 {
            return Err(SysError::os("GetUnicastIpAddressTable", code));
        }
        let mut found = Vec::new();
        let count = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
        for row in rows {
            if std::mem::transmute_copy::<_, u64>(&row.InterfaceLuid) != luid {
                continue;
            }
            if let Some(addr) = read_sockaddr(&row.Address) {
                found.push(HostAddress {
                    addr,
                    prefix_len: row.OnLinkPrefixLength,
                });
            }
        }
        FreeMibTable(table.cast());
        Ok(found)
    }
}

pub fn add_address(luid: u64, address: &HostAddress) -> Result<(), SysError> {
    unsafe {
        let mut row = std::mem::zeroed::<MIB_UNICASTIPADDRESS_ROW>();
        InitializeUnicastIpAddressEntry(&mut row);
        write_luid(&mut row.InterfaceLuid, luid);
        write_sockaddr(&mut row.Address, address.addr);
        row.OnLinkPrefixLength = address.prefix_len;
        let code = CreateUnicastIpAddressEntry(&row);
        if code == ERROR_OBJECT_ALREADY_EXISTS {
            return Ok(());
        }
        if code != 0 {
            return Err(SysError::os("CreateUnicastIpAddressEntry", code));
        }
        Ok(())
    }
}

pub fn delete_address(luid: u64, address: &HostAddress) -> Result<(), SysError> {
    unsafe {
        let mut row = std::mem::zeroed::<MIB_UNICASTIPADDRESS_ROW>();
        InitializeUnicastIpAddressEntry(&mut row);
        write_luid(&mut row.InterfaceLuid, luid);
        write_sockaddr(&mut row.Address, address.addr);
        row.OnLinkPrefixLength = address.prefix_len;
        let code = DeleteUnicastIpAddressEntry(&row);
        if code == ERROR_NOT_FOUND {
            return Ok(());
        }
        if code != 0 {
            return Err(SysError::os("DeleteUnicastIpAddressEntry", code));
        }
        Ok(())
    }
}

/// Every IPv4/IPv6 forwarding entry, regardless of interface.
///
/// Route observation needs foreign entries too: a same-destination route on
/// another interface is a conflict, even though only routes on the managed
/// interface can ever be removed by reconciliation.
pub fn routes() -> Result<Vec<HostRoute>, SysError> {
    forward_table_routes(None)
}

pub fn routes_on(luid: u64) -> Result<Vec<HostRoute>, SysError> {
    forward_table_routes(Some(luid))
}

fn forward_table_routes(luid_filter: Option<u64>) -> Result<Vec<HostRoute>, SysError> {
    unsafe {
        let mut table = ptr::null_mut();
        let code = GetIpForwardTable2(0, &mut table);
        if code != 0 {
            return Err(SysError::os("GetIpForwardTable2", code));
        }
        let count = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
        let mut found = Vec::new();
        for row in rows {
            let row_luid = std::mem::transmute_copy::<_, u64>(&row.InterfaceLuid);
            if luid_filter.is_some_and(|luid| row_luid != luid) {
                continue;
            }
            let Some(destination) = read_sockaddr(&row.DestinationPrefix.Prefix) else {
                continue;
            };
            found.push(HostRoute {
                destination,
                prefix_len: row.DestinationPrefix.PrefixLength,
                gateway: observed_gateway(&row.NextHop),
                luid: row_luid,
                metric: row.Metric,
            });
        }
        FreeMibTable(table.cast());
        Ok(found)
    }
}

pub fn add_route(route: &HostRoute) -> Result<(), SysError> {
    mutate_route(route, true)
}

pub fn delete_route(route: &HostRoute) -> Result<(), SysError> {
    mutate_route(route, false)
}

fn mutate_route(route: &HostRoute, create: bool) -> Result<(), SysError> {
    unsafe {
        let mut row = std::mem::zeroed::<MIB_IPFORWARD_ROW2>();
        InitializeIpForwardEntry(&mut row);
        write_luid(&mut row.InterfaceLuid, route.luid);
        write_sockaddr(&mut row.DestinationPrefix.Prefix, route.destination);
        row.DestinationPrefix.PrefixLength = route.prefix_len;
        // Create/DeleteIpForwardEntry2 reject AF_UNSPEC. An on-link route uses
        // the unspecified address of the destination family as its next hop.
        write_sockaddr(&mut row.NextHop, route_next_hop(route));
        row.Metric = route.metric;
        let code = if create {
            CreateIpForwardEntry2(&row)
        } else {
            DeleteIpForwardEntry2(&row)
        };
        let tolerated = if create {
            ERROR_OBJECT_ALREADY_EXISTS
        } else {
            ERROR_NOT_FOUND
        };
        if code == tolerated {
            return Ok(());
        }
        if code != 0 {
            return Err(SysError::os(
                if create {
                    "CreateIpForwardEntry2"
                } else {
                    "DeleteIpForwardEntry2"
                },
                code,
            ));
        }
        Ok(())
    }
}

pub fn default_route_luids() -> Result<Vec<u64>, SysError> {
    unsafe {
        let mut table = ptr::null_mut();
        let code = GetIpForwardTable2(AF_INET, &mut table);
        if code != 0 {
            return Err(SysError::os("GetIpForwardTable2", code));
        }
        let count = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
        let mut found = Vec::new();
        for row in rows {
            if row.DestinationPrefix.PrefixLength != 0 {
                continue;
            }
            let Some(destination) = read_sockaddr(&row.DestinationPrefix.Prefix) else {
                continue;
            };
            if destination != IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
                continue;
            }
            found.push(std::mem::transmute_copy::<_, u64>(&row.InterfaceLuid));
        }
        FreeMibTable(table.cast());
        Ok(found)
    }
}

fn write_luid(luid: &mut windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH, value: u64) {
    unsafe {
        *luid = std::mem::transmute::<u64, windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH>(
            value,
        );
    }
}

fn route_next_hop(route: &HostRoute) -> IpAddr {
    route.gateway.unwrap_or(match route.destination {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    })
}

fn observed_gateway(next_hop: &SOCKADDR_INET) -> Option<IpAddr> {
    read_sockaddr(next_hop).filter(|gateway| !gateway.is_unspecified())
}

fn write_sockaddr(slot: &mut SOCKADDR_INET, addr: IpAddr) {
    match addr {
        IpAddr::V4(addr) => {
            slot.Ipv4.sin_family = AF_INET;
            slot.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(addr.octets());
        }
        IpAddr::V6(addr) => {
            slot.Ipv6.sin6_family = AF_INET6;
            slot.Ipv6.sin6_addr.u.Byte = addr.octets();
        }
    }
}

fn read_sockaddr(slot: &SOCKADDR_INET) -> Option<IpAddr> {
    unsafe {
        match slot.si_family {
            family if family == AF_INET => Some(IpAddr::V4(Ipv4Addr::from(
                slot.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
            ))),
            family if family == AF_INET6 => {
                Some(IpAddr::V6(Ipv6Addr::from(slot.Ipv6.sin6_addr.u.Byte)))
            }
            _ => None,
        }
    }
}

const TCPIP_PARAMETERS: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";

pub fn ipv4_forwarding_enabled() -> Result<bool, SysError> {
    let key_w = wide(TCPIP_PARAMETERS);
    let value_w = wide("IPEnableRouter");
    unsafe {
        let mut opened = ptr::null_mut();
        let code = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            key_w.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut opened,
        );
        if code != 0 {
            return Err(SysError::os("RegOpenKeyExW", code));
        }
        let mut data = 0u32;
        let mut size = 4u32;
        let code = RegGetValueW(
            opened,
            ptr::null(),
            value_w.as_ptr(),
            RRF_RT_REG_DWORD,
            ptr::null_mut(),
            &mut data as *mut u32 as *mut _,
            &mut size,
        );
        RegCloseKey(opened);
        if code == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        if code != 0 {
            return Err(SysError::os("RegGetValueW", code));
        }
        Ok(data != 0)
    }
}

pub fn set_ipv4_forwarding(enabled: bool) -> Result<(), SysError> {
    let key_w = wide(TCPIP_PARAMETERS);
    let value_w = wide("IPEnableRouter");
    unsafe {
        let mut opened = ptr::null_mut();
        let code = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            key_w.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut opened,
        );
        if code != 0 {
            return Err(SysError::os("RegOpenKeyExW", code));
        }
        let data = u32::from(enabled);
        let code = RegSetKeyValueW(
            opened,
            ptr::null(),
            value_w.as_ptr(),
            REG_DWORD,
            &data as *const u32 as *const _,
            4,
        );
        RegCloseKey(opened);
        if code != 0 {
            return Err(SysError::os("RegSetKeyValueW", code));
        }
        Ok(())
    }
}

pub fn ipv6_forwarding_enabled() -> Result<Option<bool>, SysError> {
    // Gateway apply does not change IPv6 forwarding. Observation is best-effort
    // and `None` means this call did not prove a value.
    Ok(None)
}

pub fn list_nats() -> Result<Vec<NatObject>, SysError> {
    nat::list()
}

pub fn create_nat(name: &str, prefix: &str) -> Result<(), SysError> {
    nat::create(name, prefix)
}

pub fn delete_nat(name: &str) -> Result<(), SysError> {
    nat::delete(name)
}

pub fn install_filter(name: &str, listen_port: u16) -> Result<(), SysError> {
    nat::install_filter(name, listen_port)
}

pub fn filter_installed(name: &str, listen_port: u16) -> Result<bool, SysError> {
    nat::filter_installed(name, listen_port)
}

pub fn delete_filter(name: &str) -> Result<(), SysError> {
    nat::delete_filter(name)
}

pub fn install_service(spec: &ServiceSpec) -> Result<(), SysError> {
    let name = wide(spec.name);
    let display = wide(spec.display);
    let command = wide(&spec.command);
    let account = spec
        .account
        .as_ref()
        .map(|(name, password)| (wide(&format!(r".\{name}")), wide(password)));
    unsafe {
        let manager = OpenSCManagerW(
            ptr::null(),
            ptr::null(),
            SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE,
        );
        if manager.is_null() {
            return Err(SysError::last("OpenSCManagerW"));
        }
        let (account_ptr, password_ptr) = match &account {
            Some((account, password)) => (account.as_ptr(), password.as_ptr()),
            None => (ptr::null(), ptr::null()),
        };
        let service = CreateServiceW(
            manager,
            name.as_ptr(),
            display.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            command.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            account_ptr,
            password_ptr,
        );
        if service.is_null() {
            let code = GetLastError();
            CloseServiceHandle(manager);
            return Err(SysError::os("CreateServiceW", code));
        }
        let mut actions = [
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 1_000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 1_000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 1_000,
            },
        ];
        let failure = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: 86_400,
            lpRebootMsg: ptr::null_mut(),
            lpCommand: ptr::null_mut(),
            cActions: actions.len() as u32,
            lpsaActions: actions.as_mut_ptr(),
        };
        let configured = ChangeServiceConfig2W(
            service,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            &failure as *const _ as *const _,
        );
        if configured == FALSE {
            let code = GetLastError();
            DeleteService(service);
            CloseServiceHandle(service);
            CloseServiceHandle(manager);
            return Err(SysError::os("ChangeServiceConfig2W", code));
        }
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        Ok(())
    }
}

pub fn service_exists(name: &str) -> Result<bool, SysError> {
    with_service_access(name, SERVICE_QUERY_STATUS, |_| Ok(()))
        .map(|()| true)
        .or_else(|error| {
            if error.code == Some(ERROR_FILE_NOT_FOUND) || error.code == Some(1060) {
                Ok(false)
            } else {
                Err(error)
            }
        })
}

/// The binary command line registered for a service.
///
/// The SCM writes the fixed configuration structure and its strings into
/// one caller-supplied buffer; a query with no buffer reports the required
/// size. The configuration can change between the two calls, so a size
/// shortfall is retried a bounded number of times, and the returned pointer
/// is bounded to the buffer that owns it before decoding.
pub fn service_command(name: &str) -> Result<String, SysError> {
    const MAX_BUFFER_BYTES: u32 = 256 * 1024;
    const ATTEMPTS: usize = 4;
    with_service_access(name, SERVICE_QUERY_CONFIG, |service| unsafe {
        let mut size = 0u32;
        for attempt in 0..ATTEMPTS {
            let mut buffer: Vec<u64> = if size == 0 {
                Vec::new()
            } else {
                vec![0u64; (size as usize).div_ceil(8)]
            };
            let capacity = (buffer.len() * 8) as u32;
            let mut needed = 0u32;
            let queried = QueryServiceConfigW(
                service,
                if buffer.is_empty() {
                    ptr::null_mut()
                } else {
                    buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>()
                },
                capacity,
                &mut needed,
            );
            if queried == FALSE {
                let code = GetLastError();
                if code != ERROR_INSUFFICIENT_BUFFER || attempt + 1 == ATTEMPTS {
                    return Err(SysError::os("QueryServiceConfigW", code));
                }
                if needed == 0 || needed > MAX_BUFFER_BYTES {
                    return Err(SysError::os("QueryServiceConfigW", code));
                }
                size = needed;
                continue;
            }
            if buffer.len() * 8 < std::mem::size_of::<QUERY_SERVICE_CONFIGW>() {
                return Err(SysError::invalid("service command"));
            }
            let config = &*buffer.as_ptr().cast::<QUERY_SERVICE_CONFIGW>();
            if config.lpBinaryPathName.is_null() {
                return Err(SysError::invalid("service command"));
            }
            let base = buffer.as_ptr() as usize;
            let end = base + buffer.len() * 8;
            let pointer = config.lpBinaryPathName as usize;
            if pointer < base || pointer >= end {
                return Err(SysError::invalid("service command"));
            }
            let max_units = (end - pointer) / 2;
            let mut length = 0usize;
            while length < max_units && *config.lpBinaryPathName.add(length) != 0 {
                length += 1;
            }
            if length == max_units {
                return Err(SysError::invalid("service command"));
            }
            return Ok(String::from_utf16_lossy(std::slice::from_raw_parts(
                config.lpBinaryPathName,
                length,
            )));
        }
        Err(SysError::os(
            "QueryServiceConfigW",
            ERROR_INSUFFICIENT_BUFFER,
        ))
    })
}

pub fn delete_service(name: &str) -> Result<(), SysError> {
    stop_service(name)?;
    let result = with_service(name, |service| unsafe {
        if DeleteService(service) == FALSE {
            return Err(SysError::last("DeleteService"));
        }
        Ok(())
    });
    match result {
        Err(error) if service_missing(&error) => Ok(()),
        other => other,
    }
}

/// Whether an SCM error means the service does not exist.
fn service_missing(error: &SysError) -> bool {
    error.code == Some(1060) || error.code == Some(ERROR_FILE_NOT_FOUND)
}

pub fn start_service(name: &str) -> Result<(), SysError> {
    with_service(name, |service| start_and_wait(service, "service start"))
}

/// Starts one SCM service and waits for it to report running.
///
/// The WinNAT driver is started without the product's service-name
/// validation, so its caller goes through this same helper rather than a
/// second wait implementation.
fn ensure_running(name: &str) -> Result<(), SysError> {
    with_service(name, |service| start_and_wait(service, "service start"))
}

fn start_and_wait(service: SC_HANDLE, operation: &'static str) -> Result<(), SysError> {
    let started = unsafe { StartServiceW(service, 0, ptr::null()) };
    if started == FALSE {
        let code = unsafe { GetLastError() };
        if code != ERROR_SERVICE_ALREADY_RUNNING {
            return Err(SysError::os("StartServiceW", code));
        }
    }
    wait_for_state(service, SERVICE_RUNNING, operation)
}

/// Whether the named service exists in any state other than stopped.
///
/// A service that is stopping still holds its executable open, so only
/// `SERVICE_STOPPED` counts as not running.
pub fn service_running(name: &str) -> Result<bool, SysError> {
    with_service_access(name, SERVICE_QUERY_STATUS, |service| unsafe {
        let mut status = std::mem::zeroed::<SERVICE_STATUS>();
        if QueryServiceStatus(service, &mut status) == FALSE {
            return Err(SysError::last("QueryServiceStatus"));
        }
        Ok(status.dwCurrentState != SERVICE_STOPPED)
    })
}

pub fn stop_service(name: &str) -> Result<(), SysError> {
    let result = with_service(name, |service| unsafe {
        let mut status = std::mem::zeroed::<SERVICE_STATUS>();
        if ControlService(service, SERVICE_CONTROL_STOP, &mut status) == FALSE {
            let code = GetLastError();
            if code == ERROR_SERVICE_NOT_ACTIVE {
                return Ok(());
            }
            return Err(SysError::os("ControlService", code));
        }
        wait_for_state(service, SERVICE_STOPPED, "service stop")
    });
    match result {
        Err(error) if service_missing(&error) => Ok(()),
        other => other,
    }
}

/// Waits for one service to reach `desired` within the shared start/stop bound.
///
/// A service that reaches `SERVICE_STOPPED` while a start is awaited has
/// failed to start; the exit code is reported instead of timing out.
fn wait_for_state(
    service: SC_HANDLE,
    desired: u32,
    operation: &'static str,
) -> Result<(), SysError> {
    let deadline = Instant::now() + SERVICE_WAIT_TIMEOUT;
    loop {
        // SAFETY: every field of the SCM status structure is an integer, so an
        // all-zero bit pattern is a valid, fully initialised value.
        let mut status = unsafe { std::mem::zeroed::<SERVICE_STATUS>() };
        if unsafe { QueryServiceStatus(service, &mut status) } == FALSE {
            return Err(SysError::last("QueryServiceStatus"));
        }
        if status.dwCurrentState == desired {
            return Ok(());
        }
        if desired == SERVICE_RUNNING && status.dwCurrentState == SERVICE_STOPPED {
            return Err(SysError::os(operation, status.dwWin32ExitCode));
        }
        if Instant::now() >= deadline {
            return Err(SysError::os(operation, WAIT_TIMEOUT));
        }
        std::thread::sleep(SERVICE_WAIT_INTERVAL);
    }
}

fn with_service<T>(
    name: &str,
    body: impl FnOnce(SC_HANDLE) -> Result<T, SysError>,
) -> Result<T, SysError> {
    with_service_access(name, SERVICE_ALL_ACCESS, body)
}

fn with_service_access<T>(
    name: &str,
    access: u32,
    body: impl FnOnce(SC_HANDLE) -> Result<T, SysError>,
) -> Result<T, SysError> {
    let name_w = wide(name);
    unsafe {
        let manager = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return Err(SysError::last("OpenSCManagerW"));
        }
        let service = OpenServiceW(manager, name_w.as_ptr(), access);
        if service.is_null() {
            let code = GetLastError();
            CloseServiceHandle(manager);
            return Err(SysError::os("OpenServiceW", code));
        }
        let result = body(service);
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        result
    }
}
/// Staged role for the SCM service-main callback.
///
/// `LPSERVICE_MAIN_FUNCTIONW` carries no user context, so the role closure
/// lives in a process-global slot that the callback takes exactly once. A
/// process hosts one service role.
type ServiceWork = Box<dyn FnOnce(ServiceControl) -> Result<(), String> + Send>;

struct StagedService {
    work: ServiceWork,
}

static SERVICE_STAGED: std::sync::Mutex<Option<StagedService>> = std::sync::Mutex::new(None);
static SERVICE_RESULT: std::sync::Mutex<Option<Result<(), String>>> = std::sync::Mutex::new(None);
static SERVICE_NAME_WIDE: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
static SERVICE_HANDLE: AtomicUsize = AtomicUsize::new(0);
// SCM marks a service START_PENDING as soon as its process starts; mirroring
// that lets a failed first status write still allow a later RUNNING report.
static SERVICE_CURRENT_STATE: AtomicU32 = AtomicU32::new(SERVICE_START_PENDING);
static SERVICE_STOP: OnceLock<Arc<AtomicBool>> = OnceLock::new();
/// Serializes SCM state transitions with the control handler and any late
/// `mark_running` call so a stale RUNNING cannot overwrite STOP_PENDING or
/// STOPPED.
static SERVICE_STATUS_LOCK: Mutex<()> = Mutex::new(());

fn service_status_guard() -> std::sync::MutexGuard<'static, ()> {
    SERVICE_STATUS_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn service_stop_flag() -> Arc<AtomicBool> {
    Arc::clone(SERVICE_STOP.get_or_init(|| Arc::new(AtomicBool::new(false))))
}

/// Control surface for a role hosted by the Windows Service Control Manager.
///
/// The SCM control handler (or the console handler in interactive mode) sets
/// the stop flag; the role polls it. `is_service` distinguishes a process
/// started by the SCM from the console fallback.
#[derive(Clone)]
pub struct ServiceControl {
    service: bool,
    stop: Arc<AtomicBool>,
}

impl ServiceControl {
    /// The flag this role polls to learn that shutdown was requested.
    pub fn stop_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop)
    }

    /// True when the process was started by the SCM.
    pub fn is_service(&self) -> bool {
        self.service
    }

    /// Reports the role as running with stop and shutdown accepted.
    ///
    /// Must be called only after the role is ready to serve. Reporting is best
    /// effort: the listener is already bound, and tearing it down because the
    /// status write failed would turn a healthy start into a crash loop.
    pub fn mark_running(&self) {
        if self.service {
            let _guard = service_status_guard();
            if self.stop.load(Ordering::Acquire)
                || matches!(
                    SERVICE_CURRENT_STATE.load(Ordering::Acquire),
                    SERVICE_STOP_PENDING | SERVICE_STOPPED
                )
            {
                return;
            }
            let _ = report_service_status_locked(
                SERVICE_RUNNING,
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
                0,
                0,
                0,
            );
        }
    }
}

fn report_service_status(
    state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    checkpoint: u32,
    wait_hint: u32,
) -> Result<(), SysError> {
    let _guard = service_status_guard();
    report_service_status_locked(
        state,
        controls_accepted,
        win32_exit_code,
        checkpoint,
        wait_hint,
    )
}

fn report_service_status_locked(
    state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    checkpoint: u32,
    wait_hint: u32,
) -> Result<(), SysError> {
    let raw = SERVICE_HANDLE.load(Ordering::Acquire);
    if raw == 0 {
        return Err(SysError::invalid("service status handle"));
    }
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls_accepted,
        dwWin32ExitCode: win32_exit_code,
        dwServiceSpecificExitCode: if win32_exit_code == ERROR_SERVICE_SPECIFIC_ERROR {
            1
        } else {
            0
        },
        dwCheckPoint: checkpoint,
        dwWaitHint: wait_hint,
    };
    if unsafe { SetServiceStatus(raw as SERVICE_STATUS_HANDLE, &status) } == FALSE {
        return Err(SysError::last("SetServiceStatus"));
    }
    // Record only what the SCM accepted, so the stop guard and interrogate
    // never report a transition that failed.
    SERVICE_CURRENT_STATE.store(state, Ordering::Release);
    Ok(())
}

/// Reports startup without regressing a stop that already won the lock.
fn report_start_pending() {
    let _guard = service_status_guard();
    if service_stop_flag().load(Ordering::Acquire)
        || matches!(
            SERVICE_CURRENT_STATE.load(Ordering::Acquire),
            SERVICE_STOP_PENDING | SERVICE_STOPPED
        )
    {
        return;
    }
    let _ = report_service_status_locked(SERVICE_START_PENDING, 0, 0, 1, 3000);
}

unsafe extern "system" fn service_control_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut std::ffi::c_void,
    _context: *mut std::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            let _guard = service_status_guard();
            service_stop_flag().store(true, Ordering::Release);
            if SERVICE_CURRENT_STATE.load(Ordering::Acquire) != SERVICE_STOPPED {
                let _ = report_service_status_locked(SERVICE_STOP_PENDING, 0, 0, 1, 5000);
            }
            0
        }
        SERVICE_CONTROL_INTERROGATE => {
            let _guard = service_status_guard();
            let state = SERVICE_CURRENT_STATE.load(Ordering::Acquire);
            let controls = if state == SERVICE_RUNNING {
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
            } else {
                0
            };
            let _ = report_service_status_locked(state, controls, 0, 0, 0);
            0
        }
        _ => 0,
    }
}

fn service_main_work() -> Result<(), String> {
    let handle = {
        let name = SERVICE_NAME_WIDE
            .lock()
            .map_err(|_| "service name lock poisoned".to_owned())?;
        let handle = unsafe {
            RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(service_control_handler), ptr::null())
        };
        if handle.is_null() {
            return Err(SysError::last("RegisterServiceCtrlHandlerExW").to_string());
        }
        handle
    };
    SERVICE_HANDLE.store(handle as usize, Ordering::Release);
    report_start_pending();
    let work = match SERVICE_STAGED.lock() {
        Ok(mut slot) => slot.take(),
        Err(poisoned) => poisoned.into_inner().take(),
    };
    let outcome = match work {
        Some(staged) => (staged.work)(ServiceControl {
            service: true,
            stop: service_stop_flag(),
        }),
        None => Err("service work was not staged".to_owned()),
    };
    match &outcome {
        Ok(()) => {
            let _ = report_service_status(SERVICE_STOPPED, 0, 0, 0, 0);
        }
        Err(_) => {
            let _ = report_service_status(SERVICE_STOPPED, 0, ERROR_SERVICE_SPECIFIC_ERROR, 0, 0);
        }
    }
    SERVICE_HANDLE.store(0, Ordering::Release);
    outcome
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
    let outcome = service_main_work();
    match SERVICE_RESULT.lock() {
        Ok(mut slot) => *slot = Some(outcome),
        Err(poisoned) => *poisoned.into_inner() = Some(outcome),
    }
}

/// Runs one role under the SCM, or in the console when no controller attaches.
///
/// The role closure is staged before dispatch because the service-main
/// callback receives no user context. When the process was not started by the
/// SCM, `StartServiceCtrlDispatcherW` fails with
/// `ERROR_FAILED_SERVICE_CONTROLLER_CONNECT`; the closure is taken back and
/// run interactively with a non-service control whose stop flag only the
/// role's own console handler sets.
pub fn run_service_or_interactive(
    name: &str,
    work: impl FnOnce(ServiceControl) -> Result<(), String> + Send + 'static,
) -> Result<(), String> {
    match SERVICE_STAGED.lock() {
        Ok(mut slot) => {
            *slot = Some(StagedService {
                work: Box::new(work),
            })
        }
        Err(poisoned) => {
            *poisoned.into_inner() = Some(StagedService {
                work: Box::new(work),
            })
        }
    }
    match SERVICE_NAME_WIDE.lock() {
        Ok(mut buffer) => *buffer = wide(name),
        Err(poisoned) => *poisoned.into_inner() = wide(name),
    }
    let mut table_name = wide(name);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: table_name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    let dispatched = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if dispatched == FALSE {
        let code = unsafe { GetLastError() };
        let staged = match SERVICE_STAGED.lock() {
            Ok(mut slot) => slot.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if code == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
            let Some(staged) = staged else {
                return Err("the service dispatcher took the role without running it".to_owned());
            };
            return (staged.work)(ServiceControl {
                service: false,
                stop: Arc::new(AtomicBool::new(false)),
            });
        }
        return Err(SysError::os("StartServiceCtrlDispatcherW", code).to_string());
    }
    let result = match SERVICE_RESULT.lock() {
        Ok(mut slot) => slot.take(),
        Err(poisoned) => poisoned.into_inner().take(),
    };
    result
        .unwrap_or_else(|| Err("the service dispatcher returned without a role result".to_owned()))
}

/// Creates the local account, or converges an existing account with the
/// password and flags this product installs.
///
/// Returns `true` only when this call created the account, so a failed install
/// can remove only an account it owns.
pub fn create_local_user(name: &str, password: &str) -> Result<bool, SysError> {
    let mut name_w = wide(name);
    let mut password_w = wide(password);
    let comment = wide("wg-basic serve account");
    let empty = wide("");
    unsafe {
        let mut info = std::mem::zeroed::<USER_INFO_1>();
        info.usri1_name = name_w.as_mut_ptr();
        info.usri1_password = password_w.as_mut_ptr();
        info.usri1_priv = USER_PRIV_USER;
        info.usri1_comment = comment.as_ptr() as *mut _;
        info.usri1_home_dir = empty.as_ptr() as *mut _;
        info.usri1_script_path = empty.as_ptr() as *mut _;
        info.usri1_flags = UF_SCRIPT | UF_NORMAL_ACCOUNT | UF_DONT_EXPIRE_PASSWD;
        let mut parm = 0u32;
        let code = NetUserAdd(ptr::null(), 1, &info as *const _ as *const u8, &mut parm);
        if code == NERR_USER_EXISTS {
            let password_info = USER_INFO_1003 {
                usri1003_password: password_w.as_mut_ptr(),
            };
            let code = NetUserSetInfo(
                ptr::null(),
                name_w.as_ptr(),
                1003,
                &password_info as *const _ as *const u8,
                &mut parm,
            );
            if code != 0 {
                return Err(SysError::os("NetUserSetInfo", code));
            }
            let flags_info = USER_INFO_1008 {
                usri1008_flags: UF_SCRIPT | UF_NORMAL_ACCOUNT | UF_DONT_EXPIRE_PASSWD,
            };
            let code = NetUserSetInfo(
                ptr::null(),
                name_w.as_ptr(),
                1008,
                &flags_info as *const _ as *const u8,
                &mut parm,
            );
            if code != 0 {
                return Err(SysError::os("NetUserSetInfo", code));
            }
            return Ok(false);
        }
        if code != 0 {
            return Err(SysError::os("NetUserAdd", code));
        }
        Ok(true)
    }
}

pub fn delete_local_user(name: &str) -> Result<(), SysError> {
    let name_w = wide(name);
    unsafe {
        let code = NetUserDel(ptr::null(), name_w.as_ptr());
        if code == NERR_USER_NOT_FOUND {
            return Ok(());
        }
        if code != 0 {
            return Err(SysError::os("NetUserDel", code));
        }
        Ok(())
    }
}

/// Whether the local account exists, without reading or changing its
/// properties. NetUserGetInfo level 0 returns only the account name.
pub fn local_user_exists(name: &str) -> Result<bool, SysError> {
    let name_w = wide(name);
    unsafe {
        let mut buffer: *mut u8 = ptr::null_mut();
        let code = NetUserGetInfo(ptr::null(), name_w.as_ptr(), 0, &mut buffer);
        if code == NERR_USER_NOT_FOUND {
            return Ok(false);
        }
        if code != 0 {
            return Err(SysError::os("NetUserGetInfo", code));
        }
        if !buffer.is_null() {
            NetApiBufferFree(buffer.cast());
        }
        Ok(true)
    }
}

/// Whether the account belongs to the built-in Administrators group,
/// identified by its well-known SID so localized group names are recognized.
pub fn account_in_administrators(account: &str) -> Result<bool, SysError> {
    let name_w = wide(account);
    let mut memberships: Vec<String> = Vec::new();
    unsafe {
        let mut buffer: *mut u8 = ptr::null_mut();
        let mut entries = 0u32;
        let mut total = 0u32;
        let code = NetUserGetLocalGroups(
            ptr::null(),
            name_w.as_ptr(),
            0,
            LG_INCLUDE_INDIRECT,
            &mut buffer,
            65_536,
            &mut entries,
            &mut total,
        );
        if code != 0 {
            return Err(SysError::os("NetUserGetLocalGroups", code));
        }
        if !buffer.is_null() && entries > 0 {
            let groups = std::slice::from_raw_parts(
                buffer as *const LOCALGROUP_USERS_INFO_0,
                entries as usize,
            );
            for group in groups {
                if group.lgrui0_name.is_null() {
                    continue;
                }
                let mut len = 0usize;
                while *group.lgrui0_name.add(len) != 0 {
                    len += 1;
                }
                memberships.push(String::from_utf16_lossy(std::slice::from_raw_parts(
                    group.lgrui0_name,
                    len,
                )));
            }
        }
        if !buffer.is_null() {
            NetApiBufferFree(buffer.cast());
        }
    }
    for group in memberships {
        if lookup_account_sid(&group)? == ADMINISTRATORS_SID {
            return Ok(true);
        }
    }
    Ok(false)
}

#[allow(non_snake_case, dead_code)]
mod nat {
    use super::{NatObject, SysError};
    use serde::{Deserialize, Serialize};
    use wmi::{COMLibrary, WMIConnection};

    pub fn list() -> Result<Vec<NatObject>, SysError> {
        let connection = connect()?;
        let rows: Vec<NatRow> = connection
            .raw_query("SELECT Name, InternalIPInterfaceAddressPrefix FROM MSFT_NetNat")
            .map_err(|error| explain("MSFT_NetNat query", error))?;
        Ok(rows
            .into_iter()
            .map(|row| NatObject {
                name: row.name,
                internal_prefix: row.prefix.unwrap_or_default(),
            })
            .collect())
    }

    pub fn create(name: &str, prefix: &str) -> Result<(), SysError> {
        // New-NetNat starts the Windows NAT Driver, then creates the instance
        // through the MI client. MSFT_NetNat has no extrinsic WMI method.
        super::ensure_running("WinNat")?;
        mi_create(name, prefix)
    }

    pub fn delete(name: &str) -> Result<(), SysError> {
        let connection = connect()?;
        let query = format!("SELECT __PATH FROM MSFT_NetNat WHERE Name = '{name}'");
        let rows: Vec<NatPath> = connection
            .raw_query(&query)
            .map_err(|error| explain("MSFT_NetNat query", error))?;
        let Some(row) = rows.into_iter().next() else {
            return Ok(());
        };
        let path = windows::core::BSTR::from(row.path.as_str());
        unsafe {
            connection
                .svc
                .DeleteInstance(
                    &path,
                    windows::Win32::System::Wmi::WBEM_FLAG_RETURN_WBEM_COMPLETE,
                    None,
                    None,
                )
                .map_err(|error| hresult("MSFT_NetNat.DeleteInstance", error))?;
        }
        Ok(())
    }

    fn mi_create(name: &str, prefix: &str) -> Result<(), SysError> {
        use std::mem::zeroed;
        use windows_sys::Win32::System::LibraryLoader::{
            LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
        };

        #[repr(C)]
        struct MiApplication {
            reserved1: u64,
            reserved2: isize,
            ft: *const MiApplicationFt,
        }
        #[repr(C)]
        struct MiApplicationFt {
            close: unsafe extern "system" fn(*mut MiApplication) -> u32,
            new_session: unsafe extern "system" fn(
                *mut MiApplication,
                *const u16,
                *const u16,
                *mut std::ffi::c_void,
                *mut std::ffi::c_void,
                *mut *mut MiInstance,
                *mut MiSession,
            ) -> u32,
            _hosted: *const (),
            _new_instance: *const (),
            _destination_options: *const (),
            _operation_options: *const (),
            _subscription_options: *const (),
            _serializer: *const (),
            _deserializer: *const (),
            new_instance_from_class: unsafe extern "system" fn(
                *mut MiApplication,
                *const u16,
                *const std::ffi::c_void,
                *mut *mut MiInstance,
            ) -> u32,
        }
        #[repr(C)]
        struct MiSession {
            reserved1: u64,
            reserved2: isize,
            ft: *const MiSessionFt,
        }
        #[repr(C)]
        struct MiSessionFt {
            close: unsafe extern "system" fn(
                *mut MiSession,
                *mut std::ffi::c_void,
                *mut std::ffi::c_void,
            ) -> u32,
            _get_application: *const (),
            _get_instance: *const (),
            _modify_instance: *const (),
            create_instance: unsafe extern "system" fn(
                *mut MiSession,
                u32,
                *mut std::ffi::c_void,
                *const u16,
                *const MiInstance,
                *mut std::ffi::c_void,
                *mut MiOperation,
            ),
            _delete_instance: *const (),
            _invoke: *const (),
            _enumerate: *const (),
            _query: *const (),
            _associator: *const (),
            _reference: *const (),
            _subscribe: *const (),
            get_class: unsafe extern "system" fn(
                *mut MiSession,
                u32,
                *mut std::ffi::c_void,
                *const u16,
                *const u16,
                *mut std::ffi::c_void,
                *mut MiOperation,
            ),
        }
        #[repr(C)]
        struct MiInstance {
            ft: *const MiInstanceFt,
            class_decl: *const std::ffi::c_void,
            server_name: *const u16,
            namespace_name: *const u16,
            reserved: [isize; 4],
        }
        #[repr(C)]
        struct MiInstanceFt {
            _clone: *const (),
            _destruct: *const (),
            delete: unsafe extern "system" fn(*mut MiInstance) -> u32,
            _is_a: *const (),
            get_class_name: unsafe extern "system" fn(*const MiInstance, *mut *const u16) -> u32,
            set_namespace: unsafe extern "system" fn(*mut MiInstance, *const u16) -> u32,
            _get_namespace: *const (),
            _get_element_count: *const (),
            _add_element: *const (),
            set_element: unsafe extern "system" fn(
                *mut MiInstance,
                *const u16,
                *const MiValue,
                u32,
                u32,
            ) -> u32,
        }
        /// `MI_Value` is a union whose largest member is `MI_Datetime` (40 bytes
        /// after alignment). The library copies the whole union.
        #[repr(C)]
        union MiValue {
            string: *const u16,
            _bytes: [u64; 5],
        }
        #[repr(C)]
        struct MiOperation {
            reserved1: u64,
            reserved2: isize,
            ft: *const MiOperationFt,
        }
        #[repr(C)]
        struct MiOperationFt {
            close: unsafe extern "system" fn(*mut MiOperation) -> u32,
            _cancel: *const (),
            _get_session: *const (),
            get_instance: unsafe extern "system" fn(
                *mut MiOperation,
                *mut *const MiInstance,
                *mut u8,
                *mut u32,
                *mut *const u16,
                *mut *const MiInstance,
            ) -> u32,
            // GetIndication sits between GetInstance and GetClass.
            _get_indication: *const (),
            get_class: unsafe extern "system" fn(
                *mut MiOperation,
                *mut *const std::ffi::c_void,
                *mut u8,
                *mut u32,
                *mut *const u16,
                *mut *const MiInstance,
            ) -> u32,
        }

        let dll = super::wide("mi.dll");
        let module = unsafe {
            LoadLibraryExW(
                dll.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(SysError::last("LoadLibraryExW mi.dll"));
        }
        let init = unsafe {
            super::proc::<
                unsafe extern "system" fn(
                    u32,
                    *const u16,
                    *mut *mut MiInstance,
                    *mut MiApplication,
                ) -> u32,
            >(module, b"MI_Application_InitializeV1\0")?
        };
        let mut application = unsafe { zeroed::<MiApplication>() };
        let code = unsafe { init(0, std::ptr::null(), std::ptr::null_mut(), &mut application) };
        if code != 0 || application.ft.is_null() {
            return Err(SysError::os("MI_Application_Initialize", code));
        }
        let mut session = unsafe { zeroed::<MiSession>() };
        // Null protocol defaults to WinRM, which does not answer on this host.
        // Local CIM uses DCOM.
        let protocol = super::wide("WMIDCOM");
        let destination = super::wide(".");
        let code = unsafe {
            ((*application.ft).new_session)(
                &mut application,
                protocol.as_ptr(),
                destination.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut session,
            )
        };
        if code != 0 || session.ft.is_null() {
            unsafe {
                ((*application.ft).close)(&mut application);
            }
            return Err(SysError::os("MI_Application_NewSession", code));
        }
        let class_name = super::wide("MSFT_NetNat");
        let namespace_name = super::wide("root/StandardCimv2");
        let text = |wide: *const u16| -> String {
            if wide.is_null() {
                return String::new();
            }
            unsafe {
                let mut len = 0usize;
                while *wide.add(len) != 0 {
                    len += 1;
                }
                String::from_utf16_lossy(std::slice::from_raw_parts(wide, len))
            }
        };
        let release = |instance: *mut MiInstance,
                       class_operation: *mut MiOperation,
                       session: *mut MiSession,
                       application: *mut MiApplication| unsafe {
            if !instance.is_null() {
                ((*(*instance).ft).delete)(instance);
            }
            if !(*class_operation).ft.is_null() {
                ((*(*class_operation).ft).close)(class_operation);
            }
            ((*(*session).ft).close)(session, std::ptr::null_mut(), std::ptr::null_mut());
            ((*(*application).ft).close)(application);
        };
        let mut class_operation = unsafe { zeroed::<MiOperation>() };
        unsafe {
            ((*session.ft).get_class)(
                &mut session,
                0,
                std::ptr::null_mut(),
                namespace_name.as_ptr(),
                class_name.as_ptr(),
                std::ptr::null_mut(),
                &mut class_operation,
            );
        }
        if class_operation.ft.is_null() {
            release(
                std::ptr::null_mut(),
                &mut class_operation,
                &mut session,
                &mut application,
            );
            return Err(SysError::invalid("MI_Session_GetClass"));
        }
        let mut class_object: *const std::ffi::c_void = std::ptr::null();
        let mut more = 0u8;
        let mut result = 0u32;
        let mut error_text: *const u16 = std::ptr::null();
        let code = unsafe {
            ((*class_operation.ft).get_class)(
                &mut class_operation,
                &mut class_object,
                &mut more,
                &mut result,
                &mut error_text,
                std::ptr::null_mut(),
            )
        };
        let detail = text(error_text);
        if code != 0 || result != 0 || class_object.is_null() {
            release(
                std::ptr::null_mut(),
                &mut class_operation,
                &mut session,
                &mut application,
            );
            let failed = if code != 0 { code } else { result };
            return Err(SysError::detailed(
                "MI_Session_GetClass",
                Some(failed),
                detail,
            ));
        }
        let mut instance: *mut MiInstance = std::ptr::null_mut();
        let code = unsafe {
            ((*application.ft).new_instance_from_class)(
                &mut application,
                class_name.as_ptr(),
                class_object,
                &mut instance,
            )
        };
        if code != 0 || instance.is_null() {
            release(
                instance,
                &mut class_operation,
                &mut session,
                &mut application,
            );
            return Err(SysError::os("MI_Application_NewInstanceFromClass", code));
        }
        let code = unsafe { ((*(*instance).ft).set_namespace)(instance, namespace_name.as_ptr()) };
        if code != 0 {
            release(
                instance,
                &mut class_operation,
                &mut session,
                &mut application,
            );
            return Err(SysError::os("MI_Instance_SetNameSpace", code));
        }
        let name_key = super::wide("Name");
        let prefix_key = super::wide("InternalIPInterfaceAddressPrefix");
        let name_value = super::wide(name);
        let prefix_value = super::wide(prefix);
        let set = |property: &[u16], value: &[u16]| -> Result<(), SysError> {
            let mut stored = unsafe { zeroed::<MiValue>() };
            stored.string = value.as_ptr();
            let code = unsafe {
                ((*(*instance).ft).set_element)(instance, property.as_ptr(), &stored, 13, 0)
            };
            if code == 0 {
                Ok(())
            } else {
                Err(SysError::os("MI_Instance_SetElement", code))
            }
        };
        if let Err(error) =
            set(&name_key, &name_value).and_then(|()| set(&prefix_key, &prefix_value))
        {
            release(
                instance,
                &mut class_operation,
                &mut session,
                &mut application,
            );
            return Err(error);
        }
        let mut operation = unsafe { zeroed::<MiOperation>() };
        unsafe {
            ((*session.ft).create_instance)(
                &mut session,
                0,
                std::ptr::null_mut(),
                namespace_name.as_ptr(),
                instance,
                std::ptr::null_mut(),
                &mut operation,
            );
        }
        if operation.ft.is_null() {
            release(
                instance,
                &mut class_operation,
                &mut session,
                &mut application,
            );
            return Err(SysError::invalid("MI_Session_CreateInstance"));
        }
        let mut created: *const MiInstance = std::ptr::null();
        let mut more = 0u8;
        let mut result = 0u32;
        error_text = std::ptr::null();
        let code = unsafe {
            ((*operation.ft).get_instance)(
                &mut operation,
                &mut created,
                &mut more,
                &mut result,
                &mut error_text,
                std::ptr::null_mut(),
            )
        };
        let detail = text(error_text);
        unsafe {
            ((*operation.ft).close)(&mut operation);
        }
        release(
            instance,
            &mut class_operation,
            &mut session,
            &mut application,
        );
        if code != 0 {
            return Err(SysError::detailed(
                "MI_Operation_GetInstance",
                Some(code),
                detail,
            ));
        }
        if result != 0 {
            return Err(SysError::detailed(
                "MI_Session_CreateInstance",
                Some(result),
                detail,
            ));
        }
        Ok(())
    }

    fn hresult(operation: &'static str, error: windows::core::Error) -> SysError {
        SysError::detailed(operation, Some(error.code().0 as u32), error.to_string())
    }

    pub fn install_filter(name: &str, listen_port: u16) -> Result<(), SysError> {
        let connection = connect()?;
        delete_filter_on(&connection, name)?;
        let output: MethodOutput = connection
            .exec_class_method::<MSFT_NetFirewallRule, _, _>(
                "Create",
                FilterCreate {
                    DisplayName: name.to_owned(),
                    Direction: "Inbound".into(),
                    Action: "Allow".into(),
                    Protocol: "UDP".into(),
                    LocalPort: listen_port.to_string(),
                },
            )
            .map_err(|error| explain("MSFT_NetFirewallRule.Create", error))?;
        // A WMI method reports failure in its output object as a non-zero
        // ReturnValue; exec_class_method itself succeeds whenever the call
        // completed. An ignored ReturnValue means a filter that was never
        // created is recorded as installed.
        if output.ReturnValue != 0 {
            return Err(SysError::os(
                "MSFT_NetFirewallRule.Create",
                output.ReturnValue,
            ));
        }
        Ok(())
    }

    pub fn delete_filter(name: &str) -> Result<(), SysError> {
        let connection = connect()?;
        delete_filter_on(&connection, name)
    }

    /// Whether an enabled inbound allow rule with this display name exists for
    /// UDP on the given listen port. The rule's protocol and port live on the
    /// associated MSFT_NetProtocolPortFilter, matched by InstanceID.
    pub fn filter_installed(name: &str, listen_port: u16) -> Result<bool, SysError> {
        let connection = connect()?;
        let query = format!(
            "SELECT InstanceID FROM MSFT_NetFirewallRule WHERE DisplayName = '{name}' AND Direction = 1 AND Action = 2 AND Enabled = 1"
        );
        let rules: Vec<FilterRuleRow> = connection
            .raw_query(&query)
            .map_err(|error| explain("MSFT_NetFirewallRule query", error))?;
        let port = listen_port.to_string();
        for rule in rules {
            let filter_query = format!(
                "SELECT Protocol, LocalPort FROM MSFT_NetProtocolPortFilter WHERE InstanceID = \"{}\"",
                wql_string(&rule.instance_id)
            );
            let filters: Vec<PortFilterRow> = connection
                .raw_query(&filter_query)
                .map_err(|error| explain("MSFT_NetProtocolPortFilter query", error))?;
            for filter in filters {
                let protocol_matches = filter
                    .protocol
                    .as_deref()
                    .is_some_and(|value| value.eq_ignore_ascii_case("UDP"));
                let port_matches = filter
                    .local_port
                    .as_deref()
                    .is_some_and(|ports| ports.iter().any(|value| value == &port));
                if protocol_matches && port_matches {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Whether any rule with this display name exists, regardless of its
    /// direction, action, enabled state, protocol, or port.
    ///
    /// Teardown and replacement remove by name, so a drifted or disabled
    /// product-named rule must still count as present; `filter_installed`
    /// remains the exact convergence check.
    pub fn filter_present(name: &str) -> Result<bool, SysError> {
        let connection = connect()?;
        let query =
            format!("SELECT InstanceID FROM MSFT_NetFirewallRule WHERE DisplayName = '{name}'");
        let rules: Vec<FilterRuleRow> = connection
            .raw_query(&query)
            .map_err(|error| explain("MSFT_NetFirewallRule query", error))?;
        Ok(!rules.is_empty())
    }

    /// Escapes a value inside a WQL double-quoted string literal.
    fn wql_string(value: &str) -> String {
        value.replace('\\', "\\\\").replace('"', "\\\"")
    }

    /// Deletes every rule with this display name. Absent rules are success so
    /// teardown and replacement are idempotent.
    fn delete_filter_on(connection: &WMIConnection, name: &str) -> Result<(), SysError> {
        let query = format!("SELECT __PATH FROM MSFT_NetFirewallRule WHERE DisplayName = '{name}'");
        let rows: Vec<FilterPath> = connection
            .raw_query(&query)
            .map_err(|error| explain("MSFT_NetFirewallRule query", error))?;
        for row in rows {
            let path = windows::core::BSTR::from(row.path.as_str());
            unsafe {
                connection
                    .svc
                    .DeleteInstance(
                        &path,
                        windows::Win32::System::Wmi::WBEM_FLAG_RETURN_WBEM_COMPLETE,
                        None,
                        None,
                    )
                    .map_err(|error| hresult("MSFT_NetFirewallRule.DeleteInstance", error))?;
            }
        }
        Ok(())
    }

    fn connect() -> Result<WMIConnection, SysError> {
        let com = COMLibrary::new().map_err(|error| explain("COM", error))?;
        WMIConnection::with_namespace_path("root\\StandardCimv2", com)
            .map_err(|error| explain("root\\StandardCimv2", error))
    }

    fn explain(operation: &'static str, error: wmi::WMIError) -> SysError {
        let code = match &error {
            wmi::WMIError::HResultError { hres } => Some(*hres as u32),
            _ => None,
        };
        SysError::detailed(operation, code, error.to_string())
    }

    #[derive(Deserialize)]
    struct NatRow {
        #[serde(rename = "Name")]
        name: String,
        #[serde(rename = "InternalIPInterfaceAddressPrefix", default)]
        prefix: Option<String>,
    }

    #[derive(Deserialize)]
    struct NatPath {
        #[serde(rename = "__PATH")]
        path: String,
    }

    #[derive(Deserialize)]
    struct FilterPath {
        #[serde(rename = "__PATH")]
        path: String,
    }

    #[derive(Deserialize)]
    struct FilterRuleRow {
        #[serde(rename = "InstanceID")]
        instance_id: String,
    }

    #[derive(Deserialize)]
    #[allow(non_snake_case)]
    struct PortFilterRow {
        #[serde(default)]
        Protocol: Option<String>,
        #[serde(default)]
        LocalPort: Option<Vec<String>>,
    }

    #[derive(Deserialize)]
    #[allow(non_camel_case_types)]
    struct MSFT_NetFirewallRule {
        #[serde(default)]
        DisplayName: String,
    }

    #[derive(Serialize)]
    struct FilterCreate {
        DisplayName: String,
        Direction: String,
        Action: String,
        Protocol: String,
        LocalPort: String,
    }

    #[derive(Deserialize)]
    #[allow(non_snake_case)]
    struct MethodOutput {
        #[serde(default)]
        ReturnValue: u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_sddl_grants_only_owner_system_and_administrators() {
        let user = "S-1-5-21-1-2-3-1000";
        assert_eq!(
            private_sddl(user),
            "D:P(A;;FA;;;S-1-5-21-1-2-3-1000)(A;;FA;;;S-1-5-18)(A;;FA;;;S-1-5-32-544)"
        );
        assert_eq!(
            private_sddl(ADMINISTRATORS_SID),
            "D:P(A;;FA;;;S-1-5-32-544)(A;;FA;;;S-1-5-18)"
        );
    }

    #[test]
    fn private_acl_requires_dacl_protection_and_effective_full_control() {
        assert!(dacl_is_protected(SE_DACL_PROTECTED));
        assert!(!dacl_is_protected(0));
        assert!(owner_ace_grants_full_control(0, FILE_ALL_ACCESS));
        assert!(owner_ace_grants_full_control(1, FILE_ALL_ACCESS));
        // An inherit-only ACE does not grant access to the object itself.
        assert!(!owner_ace_grants_full_control(
            u8::try_from(INHERIT_ONLY_ACE | 1).unwrap(),
            FILE_ALL_ACCESS
        ));
        assert!(!owner_ace_grants_full_control(
            u8::try_from(INHERIT_ONLY_ACE).unwrap(),
            FILE_ALL_ACCESS
        ));
        assert!(!owner_ace_grants_full_control(0, FILE_ALL_ACCESS & !1));
    }

    #[test]
    fn decode_rejects_unbounded_peer_and_allowed_ip_counts() {
        let mut empty = vec![0u8; 80];
        assert!(decode_config(&empty).is_ok());
        empty[72..76].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_config(&empty).is_err());

        let mut many_allowed = vec![0u8; 80 + 136];
        many_allowed[72..76].copy_from_slice(&1u32.to_le_bytes());
        many_allowed[80 + 128..80 + 132].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_config(&many_allowed).is_err());
    }

    #[test]
    fn encode_config_emits_explicit_clears() {
        let config = DeviceConfig {
            private_key: Some([0u8; 32]),
            public_key: None,
            listen_port: 0,
            peers: vec![PeerConfig {
                public_key: [7u8; 32],
                preshared_key: None,
                persistent_keepalive: 0,
                endpoint: None,
                allowed_ips: Vec::new(),
                tx_bytes: 0,
                rx_bytes: 0,
                last_handshake: 0,
            }],
        };
        let bytes = encode_config(&config);
        let flags = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        assert_eq!(flags & 0b1111, (1 << 1) | (1 << 2) | (1 << 3));
        assert!(bytes[6..38].iter().all(|byte| *byte == 0));
        let peer_flags = u32::from_le_bytes(bytes[80..84].try_into().unwrap());
        assert_eq!(
            peer_flags & ((1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5)),
            (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5)
        );
        let keepalive = u16::from_le_bytes(bytes[80 + 72..80 + 74].try_into().unwrap());
        assert_eq!(keepalive, 0);
        let endpoint_family = u16::from_le_bytes(bytes[80 + 76..80 + 78].try_into().unwrap());
        assert_eq!(endpoint_family, 2);
        let allowed_count = u32::from_le_bytes(bytes[80 + 128..80 + 132].try_into().unwrap());
        assert_eq!(allowed_count, 0);
        let decoded = decode_config(&bytes).unwrap();
        assert_eq!(decoded.listen_port, 0);
        assert_eq!(decoded.private_key, Some([0u8; 32]));
        assert_eq!(decoded.public_key, None);
        assert_eq!(decoded.peers.len(), 1);
        assert_eq!(decoded.peers[0].endpoint, None);
        assert_eq!(decoded.peers[0].preshared_key, None);
    }

    #[test]
    fn encode_decode_round_trips_nonzero_keys_and_peer_fields() {
        let config = DeviceConfig {
            private_key: Some([9u8; 32]),
            public_key: Some([4u8; 32]),
            listen_port: 51820,
            peers: vec![PeerConfig {
                public_key: [7u8; 32],
                preshared_key: Some([3u8; 32]),
                persistent_keepalive: 25,
                endpoint: Some("198.51.100.8:51820".parse().unwrap()),
                allowed_ips: vec![("10.9.0.2".parse().unwrap(), 32)],
                tx_bytes: 0,
                rx_bytes: 0,
                last_handshake: 0,
            }],
        };
        let decoded = decode_config(&encode_config(&config)).unwrap();
        assert_eq!(decoded.private_key, config.private_key);
        assert_eq!(decoded.public_key, config.public_key);
        assert_eq!(decoded.listen_port, config.listen_port);
        assert_eq!(decoded.peers.len(), 1);
        assert_eq!(decoded.peers[0].public_key, config.peers[0].public_key);
        assert_eq!(
            decoded.peers[0].preshared_key,
            config.peers[0].preshared_key
        );
        assert_eq!(
            decoded.peers[0].persistent_keepalive,
            config.peers[0].persistent_keepalive
        );
        assert_eq!(decoded.peers[0].endpoint, config.peers[0].endpoint);
        assert_eq!(decoded.peers[0].allowed_ips, config.peers[0].allowed_ips);
    }

    #[test]
    fn on_link_routes_use_the_destination_family_unspecified_next_hop() {
        let base = HostRoute {
            destination: "10.1.0.0".parse().unwrap(),
            prefix_len: 16,
            gateway: None,
            luid: 1,
            metric: 1,
        };
        assert_eq!(route_next_hop(&base), IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let v6 = HostRoute {
            destination: "fd00::".parse().unwrap(),
            prefix_len: 64,
            gateway: None,
            luid: 1,
            metric: 1,
        };
        assert_eq!(route_next_hop(&v6), IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        let routed = HostRoute {
            gateway: Some("192.0.2.1".parse().unwrap()),
            ..base
        };
        assert_eq!(
            route_next_hop(&routed),
            "192.0.2.1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn observed_unspecified_next_hop_means_an_on_link_route() {
        unsafe {
            let mut slot: SOCKADDR_INET = std::mem::zeroed();
            write_sockaddr(&mut slot, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            assert_eq!(observed_gateway(&slot), None);
            write_sockaddr(&mut slot, "192.0.2.1".parse().unwrap());
            assert_eq!(observed_gateway(&slot), Some("192.0.2.1".parse().unwrap()));
            write_sockaddr(&mut slot, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
            assert_eq!(observed_gateway(&slot), None);
            write_sockaddr(&mut slot, "2001:db8::1".parse().unwrap());
            assert_eq!(
                observed_gateway(&slot),
                Some("2001:db8::1".parse().unwrap())
            );
        }
    }
}
