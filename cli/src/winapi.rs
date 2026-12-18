//! Minimal hand-written Win32 FFI (no external crates).
#![allow(non_snake_case, non_camel_case_types, dead_code)]

use std::ffi::c_void;
use std::io;
use std::mem::size_of;

use crate::abi::*;

pub type HANDLE = *mut c_void;
pub type BOOL = i32;
pub type DWORD = u32;
pub type SC_HANDLE = *mut c_void;

pub const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;

pub const GENERIC_READ: DWORD = 0x8000_0000;
pub const GENERIC_WRITE: DWORD = 0x4000_0000;
pub const FILE_SHARE_READ: DWORD = 0x0000_0001;
pub const FILE_SHARE_WRITE: DWORD = 0x0000_0002;
pub const OPEN_EXISTING: DWORD = 3;

pub const SC_MANAGER_CONNECT: DWORD = 0x0001;
pub const SC_MANAGER_CREATE_SERVICE: DWORD = 0x0002;
pub const SERVICE_QUERY_STATUS: DWORD = 0x0004;
pub const SERVICE_START: DWORD = 0x0010;
pub const SERVICE_STOP: DWORD = 0x0020;
pub const SERVICE_KERNEL_DRIVER: DWORD = 0x0000_0001;
pub const SERVICE_DEMAND_START: DWORD = 0x0000_0003;
pub const SERVICE_ERROR_NORMAL: DWORD = 0x0000_0001;
pub const SERVICE_CONTROL_STOP: DWORD = 0x0000_0001;
pub const SERVICE_ALL_ACCESS: DWORD = 0x000F_01FF;
pub const DELETE: DWORD = 0x0001_0000;

pub const ERROR_FILE_NOT_FOUND: u32 = 2;
pub const ERROR_ACCESS_DENIED: u32 = 5;
pub const ERROR_INVALID_HANDLE: u32 = 6;
pub const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
pub const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
pub const ERROR_SERVICE_EXISTS: u32 = 1073;
pub const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SERVICE_STATUS {
    pub dwServiceType: DWORD,
    pub dwCurrentState: DWORD,
    pub dwControlsAccepted: DWORD,
    pub dwWin32ExitCode: DWORD,
    pub dwServiceSpecificExitCode: DWORD,
    pub dwCheckPoint: DWORD,
    pub dwWaitHint: DWORD,
}

#[link(name = "kernel32")]
extern "system" {
    pub fn CreateFileW(
        lpFileName: *const u16,
        dwDesiredAccess: DWORD,
        dwShareMode: DWORD,
        lpSecurityAttributes: *const c_void,
        dwCreationDisposition: DWORD,
        dwFlagsAndAttributes: DWORD,
        hTemplateFile: HANDLE,
    ) -> HANDLE;
    pub fn DeviceIoControl(
        hDevice: HANDLE,
        dwIoControlCode: DWORD,
        lpInBuffer: *const c_void,
        nInBufferSize: DWORD,
        lpOutBuffer: *mut c_void,
        nOutBufferSize: DWORD,
        lpBytesReturned: *mut DWORD,
        lpOverlapped: *mut c_void,
    ) -> BOOL;
    pub fn CloseHandle(hObject: HANDLE) -> BOOL;
    pub fn GetLastError() -> DWORD;
    pub fn K32EnumDeviceDrivers(lpImageBase: *mut *mut c_void, cbSize: DWORD, lpcbNeeded: *mut DWORD) -> BOOL;
    pub fn K32GetDeviceDriverBaseNameW(lpImageBase: *mut c_void, lpBaseName: *mut u16, nSize: DWORD) -> DWORD;
}

#[link(name = "advapi32")]
extern "system" {
    pub fn OpenSCManagerW(lpMachineName: *const u16, lpDatabaseName: *const u16, dwDesiredAccess: DWORD) -> SC_HANDLE;
    pub fn OpenServiceW(hSCManager: SC_HANDLE, lpServiceName: *const u16, dwDesiredAccess: DWORD) -> SC_HANDLE;
    pub fn CreateServiceW(
        hSCManager: SC_HANDLE,
        lpServiceName: *const u16,
        lpDisplayName: *const u16,
        dwDesiredAccess: DWORD,
        dwServiceType: DWORD,
        dwStartType: DWORD,
        dwErrorControl: DWORD,
        lpBinaryPathName: *const u16,
        lpLoadOrderGroup: *const u16,
        lpdwTagId: *mut DWORD,
        lpDependencies: *const u16,
        lpServiceStartName: *const u16,
        lpPassword: *const u16,
    ) -> SC_HANDLE;
    pub fn StartServiceW(hService: SC_HANDLE, dwNumServiceArgs: DWORD, lpServiceArgVectors: *const *const u16) -> BOOL;
    pub fn ControlService(hService: SC_HANDLE, dwControl: DWORD, lpServiceStatus: *mut SERVICE_STATUS) -> BOOL;
    pub fn DeleteService(hService: SC_HANDLE) -> BOOL;
    pub fn QueryServiceStatus(hService: SC_HANDLE, lpServiceStatus: *mut SERVICE_STATUS) -> BOOL;
    pub fn CloseServiceHandle(hSCObject: SC_HANDLE) -> BOOL;
}

pub fn to_wide_nul(s: &str) -> Vec<u16> {
    let mut out: Vec<u16> = s.encode_utf16().collect();
    out.push(0);
    out
}

pub fn last_error() -> u32 {
    unsafe { GetLastError() }
}

pub fn last_error_text() -> String {
    let code = last_error();
    io::Error::from_raw_os_error(code as i32).to_string()
}

/// Opens the control device with read/write access (required for the
/// FILE_READ_ACCESS CTL_CODEs to pass the I/O manager's access check).
pub fn open_device() -> Result<HANDLE, String> {
    let path = to_wide_nul(KPP_DEVICE_PATH);
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        let code = last_error();
        let msg = io::Error::from_raw_os_error(code as i32);
        let hint = if code == ERROR_FILE_NOT_FOUND || code == ERROR_INVALID_HANDLE {
            "the KppPhantom kernel service is not running (install/start it first)"
        } else if code == ERROR_ACCESS_DENIED {
            "access denied - run this command from an elevated prompt"
        } else {
            "is the KppPhantom kernel service loaded?"
        };
        return Err(format!("cannot open {}: {}; {}", KPP_DEVICE_PATH, msg, hint));
    }
    Ok(handle)
}

pub fn close_device(handle: HANDLE) {
    unsafe {
        CloseHandle(handle);
    }
}

/// Issues a METHOD_BUFFERED IOCTL with no input and copies the fixed-size
/// response out of a u64-aligned buffer (so the struct casts are aligned).
fn ioctl_fixed<T: Copy>(handle: HANDLE, code: u32) -> Result<T, String> {
    let size = size_of::<T>();
    let words = (size + 7) / 8;
    let mut buffer: Vec<u64> = vec![0u64; words];
    let mut returned: DWORD = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            code,
            std::ptr::null(),
            0,
            buffer.as_mut_ptr() as *mut c_void,
            size as DWORD,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(format!("DeviceIoControl(0x{:08X}) failed: {}", code, last_error_text()));
    }
    if (returned as usize) < size {
        return Err(format!(
            "DeviceIoControl(0x{:08X}) returned {} bytes, expected {}",
            code, returned, size
        ));
    }
    let value = unsafe { std::ptr::read(buffer.as_ptr() as *const T) };
    Ok(value)
}

pub fn get_info(handle: HANDLE) -> Result<KppInfoResponse, String> {
    ioctl_fixed::<KppInfoResponse>(handle, KPP_IOCTL_GET_INFO)
}

pub fn enum_notify(handle: HANDLE) -> Result<KppNotifyResponse, String> {
    ioctl_fixed::<KppNotifyResponse>(handle, KPP_IOCTL_ENUM_NOTIFY)
}

pub fn enum_ob(handle: HANDLE) -> Result<KppObResponse, String> {
    ioctl_fixed::<KppObResponse>(handle, KPP_IOCTL_ENUM_OB)
}

pub fn enum_fs(handle: HANDLE) -> Result<KppFsResponse, String> {
    ioctl_fixed::<KppFsResponse>(handle, KPP_IOCTL_ENUM_FS)
}

/// METHOD_BUFFERED IOCTL with an optional 8-byte `KPP_HIDE_REQUEST` input.
fn ioctl_hide(handle: HANDLE, code: u32, mode: u32) -> Result<KppHideResponse, String> {
    let request = KppHideRequest { mode, reserved: 0 };
    let mut response = KppHideResponse::default();
    let mut returned: DWORD = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            code,
            &request as *const KppHideRequest as *const c_void,
            size_of::<KppHideRequest>() as DWORD,
            &mut response as *mut KppHideResponse as *mut c_void,
            size_of::<KppHideResponse>() as DWORD,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(format!(
            "DeviceIoControl(0x{:08X}) failed: {}",
            code,
            last_error_text()
        ));
    }
    if (returned as usize) < size_of::<KppHideResponse>() {
        return Err(format!(
            "DeviceIoControl(0x{:08X}) returned {} bytes, expected {}",
            code,
            returned,
            size_of::<KppHideResponse>()
        ));
    }
    Ok(response)
}

pub fn hide_notify(handle: HANDLE, mode: u32) -> Result<KppHideResponse, String> {
    ioctl_hide(handle, KPP_IOCTL_HIDE_NOTIFY, mode)
}

pub fn hide_ob(handle: HANDLE, mode: u32) -> Result<KppHideResponse, String> {
    ioctl_hide(handle, KPP_IOCTL_HIDE_OB, mode)
}

pub fn patch_status(handle: HANDLE) -> Result<KppPatchResponse, String> {
    ioctl_fixed::<KppPatchResponse>(handle, KPP_IOCTL_PATCH_STATUS)
}

pub fn restore_all(handle: HANDLE) -> Result<KppHideResponse, String> {
    ioctl_fixed::<KppHideResponse>(handle, KPP_IOCTL_RESTORE_ALL)
}

pub fn runtime_status(handle: HANDLE) -> Result<KppRuntimeResponse, String> {
    ioctl_fixed::<KppRuntimeResponse>(handle, KPP_IOCTL_RUNTIME_STATUS)
}

pub fn guard_status(handle: HANDLE) -> Result<KppGuardResponse, String> {
    ioctl_fixed::<KppGuardResponse>(handle, KPP_IOCTL_GUARD_STATUS)
}

pub fn guard_verify(handle: HANDLE) -> Result<KppGuardResponse, String> {
    ioctl_fixed::<KppGuardResponse>(handle, KPP_IOCTL_GUARD_VERIFY)
}

/// METHOD_BUFFERED IOCTL with an 8-byte input and a fixed 16-byte response.
pub fn restore_one(handle: HANDLE, index: u32) -> Result<KppHideResponse, String> {
    let request = KppRestoreOneRequest { index, reserved: 0 };
    let mut response = KppHideResponse::default();
    let mut returned: DWORD = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            KPP_IOCTL_RESTORE_ONE,
            &request as *const KppRestoreOneRequest as *const c_void,
            size_of::<KppRestoreOneRequest>() as DWORD,
            &mut response as *mut KppHideResponse as *mut c_void,
            size_of::<KppHideResponse>() as DWORD,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(format!(
            "DeviceIoControl(0x{:08X}) failed: {}",
            KPP_IOCTL_RESTORE_ONE,
            last_error_text()
        ));
    }
    if (returned as usize) < size_of::<KppHideResponse>() {
        return Err(format!(
            "DeviceIoControl(0x{:08X}) returned {} bytes, expected {}",
            KPP_IOCTL_RESTORE_ONE,
            returned,
            size_of::<KppHideResponse>()
        ));
    }
    Ok(response)
}

// ---------------------------------------------------------------------------
// Service control
// ---------------------------------------------------------------------------

pub const SERVICE_NAME: &str = "KppPhantom";

pub fn open_scm(access: DWORD) -> Result<SC_HANDLE, String> {
    let handle = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), access) };
    if handle.is_null() {
        return Err(format!("OpenSCManagerW failed: {}", last_error_text()));
    }
    Ok(handle)
}

pub fn close_scm(handle: SC_HANDLE) {
    unsafe {
        CloseServiceHandle(handle);
    }
}

pub fn install_service(sys_path: &str) -> Result<(), String> {
    let absolute = std::fs::canonicalize(sys_path)
        .map_err(|e| format!("cannot resolve '{}': {}", sys_path, e))?;
    if !absolute.is_file() {
        return Err(format!("'{}' is not a file", absolute.display()));
    }
    let path_str = absolute.to_string_lossy();
    let path_str = path_str.strip_prefix(r"\\?\").unwrap_or(&path_str);
    let image_path = format!(r"\??\{}", path_str);
    let image_wide = to_wide_nul(&image_path);
    let service_wide = to_wide_nul(SERVICE_NAME);
    let display_wide = to_wide_nul("KPP-Phantom Kernel Callback Auditor");

    let scm = open_scm(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;

    let service = unsafe {
        CreateServiceW(
            scm,
            service_wide.as_ptr(),
            display_wide.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_KERNEL_DRIVER,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            image_wide.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if service.is_null() {
        let code = last_error();
        if code == ERROR_SERVICE_EXISTS {
            let existing = unsafe {
                OpenServiceW(scm, service_wide.as_ptr(), SERVICE_ALL_ACCESS)
            };
            if existing.is_null() {
                let msg = last_error_text();
                close_scm(scm);
                return Err(format!("service '{}' exists but cannot be opened: {}", SERVICE_NAME, msg));
            }
            println!("service '{}' is already installed; starting it", SERVICE_NAME);
            let start = unsafe { StartServiceW(existing, 0, std::ptr::null()) };
            if start == 0 {
                let start_code = last_error();
                if start_code == ERROR_SERVICE_ALREADY_RUNNING {
                    println!("service '{}' is already running", SERVICE_NAME);
                } else {
                    let msg = io::Error::from_raw_os_error(start_code as i32);
                    println!("service start failed: {} ({} / 0x{:08X})", msg, start_code, start_code);
                    close_scm(existing);
                    close_scm(scm);
                    return Err("installed service could not be started".to_string());
                }
            } else {
                println!("service '{}' started", SERVICE_NAME);
            }
            close_scm(existing);
            close_scm(scm);
            return Ok(());
        }
        let msg = last_error_text();
        close_scm(scm);
        return Err(format!("CreateServiceW failed: {}", msg));
    }

    let start = unsafe { StartServiceW(service, 0, std::ptr::null()) };
    if start == 0 {
        let code = last_error();
        if code != ERROR_SERVICE_ALREADY_RUNNING {
            let msg = io::Error::from_raw_os_error(code as i32);
            close_scm(service);
            close_scm(scm);
            return Err(format!(
                "installed '{}' ({}) but StartServiceW failed: {} ({} / 0x{:08X})",
                SERVICE_NAME, image_path, msg, code, code
            ));
        }
    }
    close_scm(service);
    close_scm(scm);
    println!("service '{}' installed and started ({})", SERVICE_NAME, image_path);
    Ok(())
}

pub fn start_service() -> Result<(), String> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let service_wide = to_wide_nul(SERVICE_NAME);
    let service = unsafe { OpenServiceW(scm, service_wide.as_ptr(), SERVICE_START | SERVICE_QUERY_STATUS) };
    if service.is_null() {
        let msg = last_error_text();
        close_scm(scm);
        return Err(format!("OpenServiceW('{}') failed: {}", SERVICE_NAME, msg));
    }
    let ok = unsafe { StartServiceW(service, 0, std::ptr::null()) };
    if ok == 0 {
        let code = last_error();
        let msg = io::Error::from_raw_os_error(code as i32);
        close_scm(service);
        close_scm(scm);
        if code == ERROR_SERVICE_ALREADY_RUNNING {
            println!("service '{}' is already running", SERVICE_NAME);
            return Ok(());
        }
        return Err(format!("StartServiceW failed: {} ({} / 0x{:08X})", msg, code, code));
    }
    close_scm(service);
    close_scm(scm);
    println!("service '{}' started", SERVICE_NAME);
    Ok(())
}

pub fn stop_service() -> Result<(), String> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let service_wide = to_wide_nul(SERVICE_NAME);
    let service = unsafe { OpenServiceW(scm, service_wide.as_ptr(), SERVICE_STOP | SERVICE_QUERY_STATUS) };
    if service.is_null() {
        let msg = last_error_text();
        close_scm(scm);
        return Err(format!("OpenServiceW('{}') failed: {}", SERVICE_NAME, msg));
    }
    let mut status = SERVICE_STATUS::default();
    let ok = unsafe { ControlService(service, SERVICE_CONTROL_STOP, &mut status) };
    if ok == 0 {
        let code = last_error();
        let msg = io::Error::from_raw_os_error(code as i32);
        close_scm(service);
        close_scm(scm);
        if code == ERROR_SERVICE_NOT_ACTIVE {
            println!("service '{}' is not running", SERVICE_NAME);
            return Ok(());
        }
        return Err(format!("ControlService(STOP) failed: {} ({} / 0x{:08X})", msg, code, code));
    }
    close_scm(service);
    close_scm(scm);
    println!("service '{}' stopped", SERVICE_NAME);
    Ok(())
}

pub fn uninstall_service() -> Result<(), String> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let service_wide = to_wide_nul(SERVICE_NAME);
    let service = unsafe {
        OpenServiceW(
            scm,
            service_wide.as_ptr(),
            SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE,
        )
    };
    if service.is_null() {
        let code = last_error();
        close_scm(scm);
        if code == ERROR_SERVICE_DOES_NOT_EXIST {
            return Err(format!("service '{}' is not installed", SERVICE_NAME));
        }
        return Err(format!("OpenServiceW('{}') failed: {}", SERVICE_NAME, last_error_text()));
    }

    let mut status = SERVICE_STATUS::default();
    let stop_ok = unsafe { ControlService(service, SERVICE_CONTROL_STOP, &mut status) };
    if stop_ok == 0 {
        let code = last_error();
        if code != ERROR_SERVICE_NOT_ACTIVE {
            println!("warning: stop request returned {} (0x{:08X}); deleting service anyway", code, code);
        }
    }

    let deleted = unsafe { DeleteService(service) };
    let delete_code = if deleted == 0 { Some(last_error()) } else { None };
    close_scm(service);
    close_scm(scm);

    match delete_code {
        None => {
            println!("service '{}' stopped and removed", SERVICE_NAME);
            Ok(())
        }
        Some(code) => Err(format!(
            "DeleteService('{}') failed: {} (0x{:08X})",
            SERVICE_NAME,
            io::Error::from_raw_os_error(code as i32),
            code
        )),
    }
}

pub fn service_state() -> Result<String, String> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let service_wide = to_wide_nul(SERVICE_NAME);
    let service = unsafe { OpenServiceW(scm, service_wide.as_ptr(), SERVICE_QUERY_STATUS) };
    if service.is_null() {
        let msg = last_error_text();
        close_scm(scm);
        return Err(format!("OpenServiceW('{}') failed: {}", SERVICE_NAME, msg));
    }
    let mut status = SERVICE_STATUS::default();
    let ok = unsafe { QueryServiceStatus(service, &mut status) };
    let result = if ok == 0 {
        Err(format!("QueryServiceStatus failed: {}", last_error_text()))
    } else {
        let state = match status.dwCurrentState {
            1 => "STOPPED",
            2 => "START_PENDING",
            3 => "STOP_PENDING",
            4 => "RUNNING",
            5 => "CONTINUE_PENDING",
            6 => "PAUSE_PENDING",
            7 => "PAUSED",
            _ => "UNKNOWN",
        };
        Ok(format!("service '{}' state: {} (0x{:X})", SERVICE_NAME, state, status.dwCurrentState))
    };
    close_scm(service);
    close_scm(scm);
    result
}
