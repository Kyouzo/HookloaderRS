//! Optional kernel-driver path (`slimegetem`). Mirrors `inject/kernel.hpp`:
//! the driver maps the image and runs the same stub, the loader never touches
//! the target directly.

use std::ffi::c_void;
use std::path::Path;

use super::shellcode;
use crate::console;
use crate::pe::Pe;
use crate::sys;

const FILE_DEVICE_UNKNOWN: u32 = 0x0000_0022;
const METHOD_BUFFERED: u32 = 0;
const FILE_SPECIAL_ACCESS: u32 = 0;

const fn ctl_code(device_type: u32, function: u32, method: u32, access: u32) -> u32 {
    (device_type << 16) | (access << 14) | (function << 2) | method
}

const IOCTL_KERNEL_INJECT: u32 = ctl_code(
    FILE_DEVICE_UNKNOWN,
    0x990,
    METHOD_BUFFERED,
    FILE_SPECIAL_ACCESS,
);

/// Must match `_KernelInjectRequest` in the driver's `helpers.h`.
#[repr(C)]
struct KernelInjectRequest {
    process_id: isize,
    dll_size: usize,
    shell_size: usize,
    load_library_a: u64,
    get_proc_address: u64,
    mapped_base: *mut c_void,
}

pub fn inject(pid: u32, dll_path: &Path) -> bool {
    let device = sys::wide(r"\\.\slimegetem");
    // SAFETY: NUL-terminated device path; handle is checked and closed by hand.
    let driver = unsafe {
        sys::CreateFileW(
            device.as_ptr(),
            sys::GENERIC_READ | sys::GENERIC_WRITE,
            0,
            std::ptr::null(),
            sys::OPEN_EXISTING,
            sys::FILE_ATTRIBUTE_NORMAL,
            0,
        )
    };
    let Some(driver) = sys::OwnedHandle::new(driver) else {
        // SAFETY: no preconditions.
        let error = unsafe { sys::GetLastError() };
        console::error(&format!("KernelInject: driver not found ({error})"));
        return false;
    };
    console::info("KernelInject: driver opened");

    let raw = match std::fs::read(dll_path) {
        Ok(bytes) => bytes,
        Err(error) => {
            console::error(&format!("KernelInject: DLL read failed: {error}"));
            return false;
        }
    };

    if let Err(error) = Pe::parse(&raw) {
        console::error(&format!("KernelInject: invalid DLL: {error}"));
        return false;
    }

    let stub = shellcode::blob();
    let payload_len = std::mem::size_of::<KernelInjectRequest>() + raw.len() + stub.len();
    if payload_len > u32::MAX as usize {
        console::error("KernelInject: payload too large");
        return false;
    }

    let load_library = match sys::resolve_export(b"kernel32.dll\0", b"LoadLibraryA\0") {
        Some(address) => address as u64,
        None => {
            console::error("KernelInject: LoadLibraryA not found");
            return false;
        }
    };
    let get_proc = match sys::resolve_export(b"kernel32.dll\0", b"GetProcAddress\0") {
        Some(address) => address as u64,
        None => {
            console::error("KernelInject: GetProcAddress not found");
            return false;
        }
    };

    let mut buffer = vec![0u8; payload_len];
    let header = KernelInjectRequest {
        process_id: pid as isize,
        dll_size: raw.len(),
        shell_size: stub.len(),
        load_library_a: load_library,
        get_proc_address: get_proc,
        mapped_base: std::ptr::null_mut(),
    };

    // SAFETY: the buffer is large enough for header + dll + stub.
    unsafe {
        let header_bytes = std::slice::from_raw_parts(
            &header as *const KernelInjectRequest as *const u8,
            std::mem::size_of::<KernelInjectRequest>(),
        );
        let header_end = header_bytes.len();
        buffer[..header_end].copy_from_slice(header_bytes);
        buffer[header_end..header_end + raw.len()].copy_from_slice(&raw);
        buffer[header_end + raw.len()..].copy_from_slice(stub);
    }

    console::info(&format!(
        "KernelInject: sending {} KB to driver...",
        payload_len / 1024
    ));

    let mut returned = 0u32;
    let mut out = buffer;
    // SAFETY: same buffer for input and output as the driver expects; length matches.
    let ok = unsafe {
        sys::DeviceIoControl(
            driver.raw(),
            IOCTL_KERNEL_INJECT,
            out.as_ptr() as *const c_void,
            out.len() as u32,
            out.as_mut_ptr() as *mut c_void,
            out.len() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    drop(driver);

    if ok == 0 {
        // SAFETY: no preconditions.
        let error = unsafe { sys::GetLastError() };
        console::error(&format!("KernelInject: DeviceIoControl failed: {error}"));
        return false;
    }

    // SAFETY: the driver wrote the mapped base back into the request header.
    let mapped = unsafe {
        (out.as_ptr() as *const KernelInjectRequest)
            .read_unaligned()
            .mapped_base
    };
    if mapped.is_null() {
        console::warning("KernelInject: mapped_base null (shellcode may still have run)");
    } else {
        console::success(&format!(
            "KernelInject: image mapped at 0x{:X}",
            mapped as usize
        ));
    }

    true
}
