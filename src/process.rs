//! Process and module discovery — parity with `core/process.hpp`.

use std::thread;
use std::time::Duration;

use crate::console;
use crate::sys::{
    self, INVALID_HANDLE_VALUE, ModuleEntry32W, OwnedHandle, ProcessEntry32W, TH32CS_SNAPMODULE,
    TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
};

/// Finds the first process whose executable name matches, case-insensitively.
pub fn find_by_name(name: &str) -> Option<u32> {
    // SAFETY: snapshot handle is checked and released by OwnedHandle.
    unsafe {
        let snapshot = sys::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        let snapshot = OwnedHandle::new(snapshot)?;
        if snapshot.raw() == INVALID_HANDLE_VALUE {
            return None;
        }

        let mut entry = ProcessEntry32W::new();
        if sys::Process32FirstW(snapshot.raw(), &mut entry) == 0 {
            return None;
        }

        loop {
            if sys::from_wide(&entry.sz_exe_file).eq_ignore_ascii_case(name) {
                return Some(entry.th32_process_id);
            }
            if sys::Process32NextW(snapshot.raw(), &mut entry) == 0 {
                return None;
            }
        }
    }
}

/// True when a module is already listed in the target's module list.
#[allow(dead_code)] // readiness check; the shipped flow injects without it
pub fn is_module_loaded(pid: u32, module_name: &str) -> bool {
    // SAFETY: snapshot handle is checked and released by OwnedHandle.
    unsafe {
        let snapshot = sys::CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        let Some(snapshot) = OwnedHandle::new(snapshot) else {
            return false;
        };

        let mut entry = ModuleEntry32W::new();
        if sys::Module32FirstW(snapshot.raw(), &mut entry) == 0 {
            return false;
        }

        loop {
            let current = sys::from_wide(&entry.mod_name);
            if current.eq_ignore_ascii_case(module_name) {
                console::success(&format!(
                    "Found Module at base address: 0x{:X}",
                    entry.mod_base_addr as usize
                ));
                return true;
            }
            if sys::Module32NextW(snapshot.raw(), &mut entry) == 0 {
                return false;
            }
        }
    }
}

/// Polls for a module for up to `timeout_seconds`. Unused by the default flow
/// (the game unpacks its own modules), kept for the readiness check.
#[allow(dead_code)]
pub fn wait_for_module(pid: u32, module_name: &str, timeout_seconds: u32) -> bool {
    console::info("Waiting for Module to Load");

    for _ in 0..timeout_seconds * 2 {
        if is_module_loaded(pid, module_name) {
            console::success(&format!("{module_name} is now loaded!"));
            return true;
        }
        thread::sleep(Duration::from_millis(500));
    }

    false
}
