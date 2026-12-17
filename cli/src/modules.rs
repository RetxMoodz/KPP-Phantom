//! Kernel module map built from the documented EnumDeviceDrivers family
//! (K32EnumDeviceDrivers / K32GetDeviceDriverBaseNameW in kernel32).

use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;

use crate::winapi::{K32EnumDeviceDrivers, K32GetDeviceDriverBaseNameW};

/// Kernel images are far smaller than this; addresses further than 128 MiB
/// above the nearest loaded module base are reported raw instead of being
/// misattributed to that module.
const MAX_PLAUSIBLE_MODULE_SPAN: u64 = 0x0800_0000;

pub struct ModuleMap {
    entries: Vec<(u64, String)>,
}

impl ModuleMap {
    pub fn load() -> Self {
        let mut needed: u32 = 0;
        unsafe {
            K32EnumDeviceDrivers(ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            return Self { entries: Vec::new() };
        }

        let wanted = (needed as usize / size_of::<usize>()) + 64;
        let mut bases: Vec<usize> = vec![0; wanted];
        let cb = (bases.len() * size_of::<usize>()) as u32;
        let ok = unsafe {
            K32EnumDeviceDrivers(
                bases.as_mut_ptr() as *mut *mut c_void,
                cb,
                &mut needed,
            )
        };
        if ok == 0 {
            return Self { entries: Vec::new() };
        }

        let count = (needed as usize / size_of::<usize>()).min(bases.len());
        let mut entries: Vec<(u64, String)> = Vec::with_capacity(count);
        for &base in &bases[..count] {
            if base == 0 {
                continue;
            }
            let mut name_buf = [0u16; 260];
            let len = unsafe {
                K32GetDeviceDriverBaseNameW(
                    base as *mut c_void,
                    name_buf.as_mut_ptr(),
                    260,
                )
            };
            let len = (len as usize).min(name_buf.len().saturating_sub(1));
            let name = if len > 0 {
                let mut end = len;
                while end > 0 && name_buf[end - 1] == 0 {
                    end -= 1;
                }
                String::from_utf16_lossy(&name_buf[..end])
            } else {
                "<unknown>".to_string()
            };
            entries.push((base as u64, name));
        }

        entries.sort_by_key(|entry| entry.0);
        entries.dedup_by_key(|entry| entry.0);
        Self { entries }
    }

    pub fn module_count(&self) -> usize {
        self.entries.len()
    }

    /// Returns `module+0xoffset` when the address falls near a loaded module
    /// base, otherwise the raw address.
    pub fn resolve(&self, address: u64) -> String {
        if address == 0 {
            return "-".to_string();
        }
        let idx = self.entries.partition_point(|(base, _)| *base <= address);
        if idx == 0 {
            return format!("0x{:016X}", address);
        }
        let (base, name) = &self.entries[idx - 1];
        let offset = address.saturating_sub(*base);
        if offset == 0 {
            format!("{}", name)
        } else if offset < MAX_PLAUSIBLE_MODULE_SPAN {
            format!("{}+0x{:X}", name, offset)
        } else {
            format!("0x{:016X}", address)
        }
    }
}
