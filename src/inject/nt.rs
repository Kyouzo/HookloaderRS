//! NT API surface, resolved at run time so nothing shows up in the import table.
//!
//! `NtOpenProcess` and friends are looked up from `ntdll.dll` by name; the
//! Win32 fallbacks used by the original loader stay in `sys`.

use std::ffi::c_void;
use std::sync::OnceLock;

use crate::sys;

pub type Handle = isize;
pub type NtStatus = i32;

#[repr(C)]
pub struct ClientId {
    pub unique_process: usize,
    pub unique_thread: usize,
}

#[repr(C)]
pub struct ObjectAttributes {
    pub length: u32,
    pub root_directory: usize,
    pub object_name: *mut c_void,
    pub attributes: u32,
    pub security_descriptor: *mut c_void,
    pub security_quality_of_service: *mut c_void,
}

impl ObjectAttributes {
    pub fn new() -> Self {
        Self {
            length: std::mem::size_of::<Self>() as u32,
            root_directory: 0,
            object_name: std::ptr::null_mut(),
            attributes: 0,
            security_descriptor: std::ptr::null_mut(),
            security_quality_of_service: std::ptr::null_mut(),
        }
    }
}

impl Default for ObjectAttributes {
    fn default() -> Self {
        Self::new()
    }
}

pub type NtOpenProcess = unsafe extern "system" fn(
    process_handle: *mut Handle,
    desired_access: u32,
    object_attributes: *const ObjectAttributes,
    client_id: *const ClientId,
) -> NtStatus;

pub type NtAllocateVirtualMemory = unsafe extern "system" fn(
    process_handle: Handle,
    base_address: *mut *mut c_void,
    zero_bits: usize,
    region_size: *mut usize,
    allocation_type: u32,
    protect: u32,
) -> NtStatus;

pub type NtWriteVirtualMemory = unsafe extern "system" fn(
    process_handle: Handle,
    base_address: *mut c_void,
    buffer: *const c_void,
    number_of_bytes: usize,
    bytes_written: *mut usize,
) -> NtStatus;

pub type NtReadVirtualMemory = unsafe extern "system" fn(
    process_handle: Handle,
    base_address: *const c_void,
    buffer: *mut c_void,
    number_of_bytes: usize,
    bytes_read: *mut usize,
) -> NtStatus;

pub type NtProtectVirtualMemory = unsafe extern "system" fn(
    process_handle: Handle,
    base_address: *mut *mut c_void,
    number_of_bytes: *mut usize,
    new_protect: u32,
    old_protect: *mut u32,
) -> NtStatus;

pub type NtCreateThreadEx = unsafe extern "system" fn(
    thread_handle: *mut Handle,
    desired_access: u32,
    object_attributes: *const ObjectAttributes,
    process_handle: Handle,
    start_routine: *mut c_void,
    argument: *mut c_void,
    create_flags: u32,
    zero_bits: usize,
    stack_size: usize,
    maximum_stack_size: usize,
    attribute_list: *mut c_void,
) -> NtStatus;

pub type NtFreeVirtualMemory = unsafe extern "system" fn(
    process_handle: Handle,
    base_address: *mut *mut c_void,
    region_size: *mut usize,
    free_type: u32,
) -> NtStatus;

pub type NtFlushInstructionCache = unsafe extern "system" fn(
    process_handle: Handle,
    base_address: *const c_void,
    length: usize,
) -> NtStatus;

pub type NtWaitForSingleObject =
    unsafe extern "system" fn(handle: Handle, alertable: u8, timeout: *const i64) -> NtStatus;

pub type RtlAdjustPrivilege = unsafe extern "system" fn(
    privilege: u32,
    enable: u8,
    current_thread: u8,
    enabled: *mut u8,
) -> NtStatus;

pub struct Nt {
    pub open_process: NtOpenProcess,
    pub allocate_virtual_memory: NtAllocateVirtualMemory,
    pub write_virtual_memory: NtWriteVirtualMemory,
    pub read_virtual_memory: NtReadVirtualMemory,
    pub protect_virtual_memory: NtProtectVirtualMemory,
    pub create_thread_ex: NtCreateThreadEx,
    pub free_virtual_memory: NtFreeVirtualMemory,
    pub flush_instruction_cache: NtFlushInstructionCache,
    pub wait_for_single_object: NtWaitForSingleObject,
}

static NT: OnceLock<Result<Nt, &'static str>> = OnceLock::new();

pub fn init() -> Result<&'static Nt, &'static str> {
    match NT.get_or_init(load) {
        Ok(table) => Ok(table),
        Err(missing) => Err(missing),
    }
}

/// Resolved table. Panics only if called before a successful [`init`], which the
/// entry point guarantees.
pub fn table() -> &'static Nt {
    match NT.get() {
        Some(Ok(table)) => table,
        _ => panic!("NT API table queried before init"),
    }
}

fn load() -> Result<Nt, &'static str> {
    macro_rules! resolve_nt {
        ($name:literal, $ty:ty) => {
            match sys::resolve_export(b"ntdll.dll\0", concat!($name, "\0").as_bytes()) {
                // SAFETY: ntdll exports match the signature declared for this name.
                Some(address) => unsafe { std::mem::transmute::<usize, $ty>(address) },
                None => return Err($name),
            }
        };
    }

    Ok(Nt {
        open_process: resolve_nt!("NtOpenProcess", NtOpenProcess),
        allocate_virtual_memory: resolve_nt!("NtAllocateVirtualMemory", NtAllocateVirtualMemory),
        write_virtual_memory: resolve_nt!("NtWriteVirtualMemory", NtWriteVirtualMemory),
        read_virtual_memory: resolve_nt!("NtReadVirtualMemory", NtReadVirtualMemory),
        protect_virtual_memory: resolve_nt!("NtProtectVirtualMemory", NtProtectVirtualMemory),
        create_thread_ex: resolve_nt!("NtCreateThreadEx", NtCreateThreadEx),
        free_virtual_memory: resolve_nt!("NtFreeVirtualMemory", NtFreeVirtualMemory),
        flush_instruction_cache: resolve_nt!("NtFlushInstructionCache", NtFlushInstructionCache),
        wait_for_single_object: resolve_nt!("NtWaitForSingleObject", NtWaitForSingleObject),
    })
}

/// Enables SeDebugPrivilege (20) for the current process.
pub fn enable_debug_privilege() -> bool {
    let Some(address) = sys::resolve_export(b"ntdll.dll\0", b"RtlAdjustPrivilege\0") else {
        return false;
    };
    // SAFETY: RtlAdjustPrivilege has the documented NTAPI signature.
    let adjust: RtlAdjustPrivilege =
        unsafe { std::mem::transmute::<usize, RtlAdjustPrivilege>(address) };
    let mut enabled: u8 = 0;
    // SAFETY: out-pointer refers to a live local.
    let status = unsafe { adjust(20, 1, 0, &mut enabled) };
    status >= 0
}

/// Opens the target with the access the mapper needs, NT first, Win32 as fallback.
pub fn open_process(pid: u32) -> Option<sys::OwnedHandle> {
    let access = sys::PROCESS_CREATE_THREAD
        | sys::PROCESS_VM_OPERATION
        | sys::PROCESS_VM_READ
        | sys::PROCESS_VM_WRITE;

    let client_id = ClientId {
        unique_process: pid as usize,
        unique_thread: 0,
    };
    let attributes = ObjectAttributes::new();
    let mut handle: Handle = 0;

    // SAFETY: all pointers refer to live locals for the duration of the call.
    let status = unsafe { (table().open_process)(&mut handle, access, &attributes, &client_id) };

    if status >= 0 && handle != 0 {
        console_note("NtOpenProcess succeeded");
        return sys::OwnedHandle::new(handle);
    }

    crate::console::warning(&format!(
        "NtOpenProcess status 0x{status:X} — falling back to OpenProcess"
    ));

    // SAFETY: plain Win32 call with a PID.
    let fallback = unsafe { sys::OpenProcess(access, 0, pid) };
    if fallback == 0 {
        // SAFETY: no preconditions.
        let code = unsafe { sys::GetLastError() };
        crate::console::error(&format!("OpenProcess failed: {code}"));
        return None;
    }
    sys::OwnedHandle::new(fallback)
}

fn console_note(message: &str) {
    crate::console::info(message);
}
