//! Raw Win32 declarations. No external crates, no bindings generator —
//! only the symbols this loader actually calls.

#![allow(non_snake_case, dead_code)]

use std::ffi::c_void;

pub type Handle = isize;

pub const MAX_PATH: usize = 260;

// Process access rights.
pub const PROCESS_CREATE_THREAD: u32 = 0x0002;
pub const PROCESS_VM_OPERATION: u32 = 0x0008;
pub const PROCESS_VM_READ: u32 = 0x0010;
pub const PROCESS_VM_WRITE: u32 = 0x0020;

// Memory allocation.
pub const MEM_COMMIT: u32 = 0x0000_1000;
pub const MEM_RESERVE: u32 = 0x0000_2000;
pub const MEM_RELEASE: u32 = 0x0000_8000;
pub const PAGE_READWRITE: u32 = 0x04;
pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;

// Threads.
pub const THREAD_ALL_ACCESS: u32 = 0x001F_FFFF;
pub const WAIT_TIMEOUT: u32 = 0x0000_0102;

// Toolhelp snapshots.
pub const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
pub const TH32CS_SNAPMODULE: u32 = 0x0000_0008;
pub const TH32CS_SNAPMODULE32: u32 = 0x0000_0010;

// CreateFileW.
pub const GENERIC_READ: u32 = 0x8000_0000;
pub const GENERIC_WRITE: u32 = 0x4000_0000;
pub const FILE_SHARE_READ: u32 = 0x0000_0001;
pub const OPEN_EXISTING: u32 = 3;
pub const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;

pub const INVALID_HANDLE_VALUE: isize = -1;

#[repr(C)]
pub struct ProcessEntry32W {
    pub dw_size: u32,
    pub cnt_usage: u32,
    pub th32_process_id: u32,
    pub th32_default_heap_id: usize,
    pub th32_module_id: u32,
    pub cnt_threads: u32,
    pub th32_parent_process_id: u32,
    pub pc_pri_class_base: i32,
    pub dw_flags: u32,
    pub sz_exe_file: [u16; MAX_PATH],
}

impl ProcessEntry32W {
    pub fn new() -> Self {
        // SAFETY: all-zero is a valid initial state for this POD; dw_size is set below.
        let mut entry: Self = unsafe { std::mem::zeroed() };
        entry.dw_size = std::mem::size_of::<Self>() as u32;
        entry
    }
}

#[repr(C)]
pub struct ModuleEntry32W {
    pub dw_size: u32,
    pub th32_module_id: u32,
    pub mod_base_addr: *mut u8,
    pub mod_base_size: u32,
    pub h_module: Handle,
    pub cnt_usage: u32,
    pub th32_process_id: u32,
    pub glblcnt_usage: u32,
    pub proccnt_usage: u32,
    pub mod_name: [u16; 256],
    pub sz_exe_path: [u16; MAX_PATH],
}

impl ModuleEntry32W {
    pub fn new() -> Self {
        // SAFETY: all-zero is a valid initial state for this POD; dw_size is set below.
        let mut entry: Self = unsafe { std::mem::zeroed() };
        entry.dw_size = std::mem::size_of::<Self>() as u32;
        entry
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    pub fn GetModuleHandleA(module_name: *const u8) -> Handle;
    pub fn GetProcAddress(module: Handle, proc_name: *const u8) -> *mut c_void;
    pub fn GetLastError() -> u32;
    pub fn CloseHandle(handle: Handle) -> i32;

    pub fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> Handle;
    pub fn VirtualAllocEx(
        process: Handle,
        address: *mut c_void,
        size: usize,
        allocation_type: u32,
        protect: u32,
    ) -> *mut c_void;
    pub fn CreateRemoteThread(
        process: Handle,
        attributes: *mut c_void,
        stack_size: usize,
        start_address: *mut c_void,
        parameter: *mut c_void,
        creation_flags: u32,
        thread_id: *mut u32,
    ) -> Handle;
    pub fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
    pub fn GetExitCodeThread(thread: Handle, exit_code: *mut u32) -> i32;

    pub fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> Handle;
    pub fn Process32FirstW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
    pub fn Process32NextW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
    pub fn Module32FirstW(snapshot: Handle, entry: *mut ModuleEntry32W) -> i32;
    pub fn Module32NextW(snapshot: Handle, entry: *mut ModuleEntry32W) -> i32;

    pub fn CreateFileW(
        file_name: *const u16,
        desired_access: u32,
        share_mode: u32,
        security: *const c_void,
        creation_disposition: u32,
        flags_and_attributes: u32,
        template_file: Handle,
    ) -> Handle;

    pub fn DeviceIoControl(
        device: Handle,
        control_code: u32,
        in_buffer: *const c_void,
        in_size: u32,
        out_buffer: *mut c_void,
        out_size: u32,
        bytes_returned: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
}

/// Handle that closes itself. `CloseHandle` is the user-mode front end of
/// `NtClose`, so it is correct for both Win32 and NT handles.
pub struct OwnedHandle(Handle);

impl OwnedHandle {
    /// Wraps a handle the caller has already validated (not 0, not -1).
    pub fn new(handle: Handle) -> Option<Self> {
        if handle == 0 || handle == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(handle))
        }
    }

    pub fn raw(&self) -> Handle {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: the handle is owned by this value and closed exactly once.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// Resolves an export by name from an already loaded module.
pub fn resolve_export(module: &[u8], name: &[u8]) -> Option<usize> {
    // SAFETY: both arguments are NUL-terminated byte strings supplied by the caller.
    unsafe {
        let module_handle = GetModuleHandleA(module.as_ptr());
        if module_handle == 0 {
            return None;
        }
        let address = GetProcAddress(module_handle, name.as_ptr());
        if address.is_null() {
            None
        } else {
            Some(address as usize)
        }
    }
}

/// NUL-terminated wide string helper.
pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Decodes a NUL-terminated UTF-16 buffer.
pub fn from_wide(buffer: &[u16]) -> String {
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}
