//! Kernel/user ABI mirror of `driver/kpp_ioctl.h`.
//!
//! Sizes are asserted at compile time against the C `C_ASSERT`s. Keep both
//! sides in sync whenever a structure or constant changes.

#![allow(dead_code)]

use std::mem::size_of;

pub const KPP_DRIVER_VERSION: u32 = 0x0201;
pub const KPP_DEVICE_PATH: &str = "\\\\.\\CtxSvc";

const FILE_DEVICE_UNKNOWN: u32 = 0x0000_0022;
const METHOD_BUFFERED: u32 = 0;
const FILE_READ_ACCESS: u32 = 0x0001;

const fn ctl_code(device_type: u32, function: u32, method: u32, access: u32) -> u32 {
    (device_type << 16) | (access << 14) | (function << 2) | method
}

pub const KPP_IOCTL_GET_INFO: u32 = ctl_code(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const KPP_IOCTL_ENUM_NOTIFY: u32 = ctl_code(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const KPP_IOCTL_ENUM_OB: u32 = ctl_code(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const KPP_IOCTL_ENUM_FS: u32 = ctl_code(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const KPP_IOCTL_HIDE_NOTIFY: u32 = ctl_code(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const KPP_IOCTL_HIDE_OB: u32 = ctl_code(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const KPP_IOCTL_PATCH_STATUS: u32 = ctl_code(FILE_DEVICE_UNKNOWN, 0x806, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const KPP_IOCTL_RESTORE_ALL: u32 = ctl_code(FILE_DEVICE_UNKNOWN, 0x807, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const KPP_IOCTL_RESTORE_ONE: u32 = ctl_code(FILE_DEVICE_UNKNOWN, 0x808, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const KPP_IOCTL_RUNTIME_STATUS: u32 = ctl_code(FILE_DEVICE_UNKNOWN, 0x809, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const KPP_IOCTL_GUARD_STATUS: u32 = ctl_code(FILE_DEVICE_UNKNOWN, 0x80A, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const KPP_IOCTL_GUARD_VERIFY: u32 = ctl_code(FILE_DEVICE_UNKNOWN, 0x80B, METHOD_BUFFERED, FILE_READ_ACCESS);

pub const KPP_HIDE_MODE_OWN: u32 = 0;
pub const KPP_HIDE_MODE_NT: u32 = 1;
pub const KPP_HIDE_MODE_GHOST: u32 = 2;
pub const KPP_HIDE_MODE_PHANTOM: u32 = 3;

pub const KPP_PATCH_MAX: usize = 384;
pub const KPP_PATCH_KIND_NOTIFY: u32 = 0;
pub const KPP_PATCH_KIND_OB_PRE: u32 = 1;
pub const KPP_PATCH_KIND_OB_POST: u32 = 2;
pub const KPP_PATCH_KIND_ENTRY_VOID: u32 = 3;
pub const KPP_PATCH_KIND_ENTRY_ZERO: u32 = 4;
pub const KPP_PATCH_KIND_MASK_NOTIFY: u32 = 5;
pub const KPP_PATCH_KIND_OB_RUNDOWN: u32 = 6;

pub const KPP_PATCH_TABLE_PROCESS: u32 = 0;
pub const KPP_PATCH_TABLE_THREAD: u32 = 1;
pub const KPP_PATCH_TABLE_IMAGE: u32 = 2;
pub const KPP_PATCH_TABLE_OB: u32 = 3;
pub const KPP_PATCH_TABLE_NOTIFY_MASK: u32 = 4;

pub const KPP_NOTIFY_PROCESS: u32 = 0;
pub const KPP_NOTIFY_THREAD: u32 = 1;
pub const KPP_NOTIFY_IMAGE: u32 = 2;

pub const KPP_INFO_FLAG_PROCESS: u32 = 1 << 0;
pub const KPP_INFO_FLAG_THREAD: u32 = 1 << 1;
pub const KPP_INFO_FLAG_IMAGE: u32 = 1 << 2;
pub const KPP_INFO_FLAG_FS_LIST: u32 = 1 << 3;

pub const KPP_OB_FLAG_ALTITUDE_TRUNC: u32 = 1 << 0;
pub const KPP_OB_FLAG_ACTIVE: u32 = 1 << 1;
pub const KPP_OB_FLAG_TYPENAME_TRUNC: u32 = 1 << 2;

pub const KPP_FS_FLAG_DRIVER_NAMED: u32 = 1 << 0;

pub const KPP_NOTIFY_SLOTS: usize = 64;
pub const KPP_NOTIFY_MAX_ENTRIES: usize = 3 * KPP_NOTIFY_SLOTS;
pub const KPP_OB_MAX_ENTRIES: usize = 64;
pub const KPP_FS_MAX_ENTRIES: usize = 64;
pub const KPP_OB_ALTITUDE_CHARS: usize = 64;
pub const KPP_OB_TYPENAME_CHARS: usize = 32;
pub const KPP_FS_DRIVERNAME_CHARS: usize = 64;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KppInfoResponse {
    pub version: u32,
    pub nt_build_number: u32,
    pub nt_base: u64,
    pub nt_size: u64,
    pub process_array: u64,
    pub thread_array: u64,
    pub image_array: u64,
    pub fs_list_head: u64,
    pub flags: u32,
    pub ob_type_count: u32,
    pub reserved: [u32; 2],
    pub driver_base: u64,
    pub driver_size: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct KppNotifyEntry {
    pub function: u64,
    pub context: u64,
    pub block: u64,
    pub raw_entry: u64,
    pub slot: u32,
    pub kind: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KppNotifyResponse {
    pub count: u32,
    pub reserved: u32,
    pub entries: [KppNotifyEntry; KPP_NOTIFY_MAX_ENTRIES],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KppObEntry {
    pub list_entry: u64,
    pub pre_operation: u64,
    pub post_operation: u64,
    pub registration_context: u64,
    pub object_type: u64,
    pub object_type_name_chars: u32,
    pub operations: u32,
    pub altitude_chars: u32,
    pub flags: u32,
    pub altitude: [u16; KPP_OB_ALTITUDE_CHARS],
    pub object_type_name: [u16; KPP_OB_TYPENAME_CHARS],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KppObResponse {
    pub count: u32,
    pub type_count: u32,
    pub entries: [KppObEntry; KPP_OB_MAX_ENTRIES],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KppFsEntry {
    pub entry_address: u64,
    pub driver_object: u64,
    pub callback: u64,
    pub driver_name_chars: u32,
    pub flags: u32,
    pub driver_name: [u16; KPP_FS_DRIVERNAME_CHARS],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KppFsResponse {
    pub count: u32,
    pub reserved: u32,
    pub entries: [KppFsEntry; KPP_FS_MAX_ENTRIES],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct KppPatchRecord {
    pub field: u64,
    pub original: u64,
    pub replacement: u64,
    pub kind: u32,
    pub table: u32,
    pub slot: u32,
    pub active: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KppPatchResponse {
    pub count: u32,
    pub reserved: u32,
    pub records: [KppPatchRecord; KPP_PATCH_MAX],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct KppHideResponse {
    pub patched: u32,
    pub skipped: u32,
    pub failed: u32,
    pub total_active: u32,
    pub mode: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct KppHideRequest {
    pub mode: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct KppRestoreOneRequest {
    pub index: u32,
    pub reserved: u32,
}

pub const KPP_RUNTIME_FLAG_MASK_RESOLVED: u32 = 1 << 0;
pub const KPP_RUNTIME_FLAG_WATCHDOG: u32 = 1 << 1;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct KppRuntimeResponse {
    pub notify_mask_patched: u32,
    pub watchdog_runs: u32,
    pub notify_mask: u64,
    pub notify_mask_value: u32,
    pub flags: u32,
}

pub const KPP_GUARD_FLAG_INSTALLED: u32 = 1 << 0;
pub const KPP_GUARD_FLAG_THREAD: u32 = 1 << 1;
pub const KPP_GUARD_FLAG_CODE_GUARDED: u32 = 1 << 3;
pub const KPP_GUARD_FLAG_DISPATCH_GUARDED: u32 = 1 << 4;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct KppGuardResponse {
    pub driver_object: u64,
    pub device_object: u64,
    pub driver_start: u64,
    pub driver_size: u32,
    pub flags: u32,
    pub own_callback_entries: u32,
    pub dispatch_slots: u32,
    pub code_sections: u32,
    pub code_bytes: u32,
    pub ticks: u32,
    pub dispatch_restores: u32,
    pub device_restores: u32,
    pub symlink_restores: u32,
    pub code_pages_restored: u32,
    pub code_bytes_restored: u32,
    pub last_mismatch_pages: u32,
    pub reserved: u32,
    pub reserved2: u32,
    pub reserved3: u32,
}

// Compile-time ABI size checks (mirror the C_ASSERTs in callbacks.c).
const _: () = assert!(size_of::<KppInfoResponse>() == 88);
const _: () = assert!(size_of::<KppNotifyEntry>() == 40);
const _: () = assert!(size_of::<KppNotifyResponse>() == 8 + 192 * 40);
const _: () = assert!(size_of::<KppObEntry>() == 248);
const _: () = assert!(size_of::<KppObResponse>() == 8 + 64 * 248);
const _: () = assert!(size_of::<KppFsEntry>() == 160);
const _: () = assert!(size_of::<KppFsResponse>() == 8 + 64 * 160);
const _: () = assert!(size_of::<KppPatchRecord>() == 40);
const _: () = assert!(size_of::<KppPatchResponse>() == 8 + 384 * 40);
const _: () = assert!(size_of::<KppHideResponse>() == 20);
const _: () = assert!(size_of::<KppHideRequest>() == 8);
const _: () = assert!(size_of::<KppRestoreOneRequest>() == 8);
const _: () = assert!(size_of::<KppRuntimeResponse>() == 24);
const _: () = assert!(size_of::<KppGuardResponse>() == 88);

pub fn wide_to_string(chars: &[u16], max_chars: usize) -> String {
    let limit = max_chars.min(chars.len());
    let mut end = 0;
    while end < limit && chars[end] != 0 {
        end += 1;
    }
    String::from_utf16_lossy(&chars[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_codes_match_ctl_code_macro() {
        // CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS)
        assert_eq!(KPP_IOCTL_GET_INFO, 0x0022_6000);
        assert_eq!(KPP_IOCTL_ENUM_NOTIFY, 0x0022_6004);
        assert_eq!(KPP_IOCTL_ENUM_OB, 0x0022_6008);
        assert_eq!(KPP_IOCTL_ENUM_FS, 0x0022_600C);
        assert_eq!(KPP_IOCTL_HIDE_NOTIFY, 0x0022_6010);
        assert_eq!(KPP_IOCTL_HIDE_OB, 0x0022_6014);
        assert_eq!(KPP_IOCTL_PATCH_STATUS, 0x0022_6018);
        assert_eq!(KPP_IOCTL_RESTORE_ALL, 0x0022_601C);
        assert_eq!(KPP_IOCTL_RESTORE_ONE, 0x0022_6020);
        assert_eq!(KPP_IOCTL_RUNTIME_STATUS, 0x0022_6024);
        assert_eq!(KPP_IOCTL_GUARD_STATUS, 0x0022_6028);
        assert_eq!(KPP_IOCTL_GUARD_VERIFY, 0x0022_602C);
    }

    #[test]
    fn wide_slices_decode_and_stop_at_nul() {
        let mut buf = [0u16; 8];
        buf[0] = b'O' as u16;
        buf[1] = b'b' as u16;
        buf[2] = 0;
        buf[3] = b'X' as u16;
        assert_eq!(wide_to_string(&buf, 8), "Ob");
        assert_eq!(wide_to_string(&buf, 1), "O");
        assert_eq!(wide_to_string(&buf, 0), "");
    }
}
