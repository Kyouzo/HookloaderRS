//! Manual mapping: allocate the image, copy headers and sections, run the
//! position-independent stub in a remote thread, then release the loader block.

use std::ffi::c_void;
use std::path::Path;

use super::nt::{self, Handle, NtStatus};
use super::shellcode::{self, MmData};
use crate::console;
use crate::pe::{Pe, PeError};
use crate::sys::{
    self, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, OwnedHandle, PAGE_EXECUTE_READWRITE,
    PAGE_READWRITE, THREAD_ALL_ACCESS,
};

#[derive(Debug)]
pub enum MapError {
    Read(std::io::Error),
    Pe(PeError),
    OpenProcess,
    ResolveKernel32(&'static str),
    AllocateImage(NtStatus),
    WriteHeaders,
    WriteSection(usize),
    AllocateLoader(NtStatus),
    WriteLoader,
    CreateThread,
}

impl std::fmt::Display for MapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MapError::Read(error) => write!(f, "cannot read DLL: {error}"),
            MapError::Pe(error) => write!(f, "invalid DLL: {error}"),
            MapError::OpenProcess => f.write_str("could not open the target process"),
            MapError::ResolveKernel32(name) => write!(f, "kernel32!{name} not found"),
            MapError::AllocateImage(status) => {
                write!(f, "image allocation failed (status 0x{status:X})")
            }
            MapError::WriteHeaders => f.write_str("failed to write PE headers"),
            MapError::WriteSection(index) => write!(f, "failed to write section {index}"),
            MapError::AllocateLoader(status) => {
                write!(f, "loader allocation failed (status 0x{status:X})")
            }
            MapError::WriteLoader => f.write_str("failed to write the loader stub"),
            MapError::CreateThread => f.write_str("failed to start the remote thread"),
        }
    }
}

impl std::error::Error for MapError {}

impl From<PeError> for MapError {
    fn from(error: PeError) -> Self {
        MapError::Pe(error)
    }
}

/// Runs the whole mapping sequence, logging like the original did.
pub fn inject(pid: u32, dll_path: &Path) -> bool {
    match manual_map(pid, dll_path) {
        Ok(()) => {
            console::success("Injection Complete");
            true
        }
        Err(error) => {
            console::error(&format!("Manual map failed: {error}"));
            false
        }
    }
}

fn manual_map(pid: u32, dll_path: &Path) -> Result<(), MapError> {
    let raw = std::fs::read(dll_path).map_err(MapError::Read)?;
    let pe = Pe::parse(&raw)?;

    let image_size = pe.size_of_image()?;
    let headers_size = pe.size_of_headers()?;
    let preferred_base = pe.image_base()? as usize as *mut c_void;
    let nt_offset = pe.nt_offset();
    let section_count = pe.section_count()?;

    let process = nt::open_process(pid).ok_or(MapError::OpenProcess)?;
    console::info(&format!(
        "Opened target process (handle 0x{:X})",
        process.raw() as usize
    ));

    // Preferred base first; the stub relocates whatever we actually get.
    let mut image = preferred_base;
    let mut region = image_size;
    let mut status = allocate(
        process.raw(),
        &mut image,
        &mut region,
        PAGE_EXECUTE_READWRITE,
    );
    if status < 0 {
        image = std::ptr::null_mut();
        region = image_size;
        status = allocate(
            process.raw(),
            &mut image,
            &mut region,
            PAGE_EXECUTE_READWRITE,
        );
        if status < 0 {
            return Err(MapError::AllocateImage(status));
        }
    }
    console::info(&format!("Image allocated at 0x{:X}", image as usize));

    let headers = raw.get(..headers_size).ok_or(PeError::Truncated)?;
    if !write(process.raw(), image, headers) {
        return Err(MapError::WriteHeaders);
    }

    for index in 0..section_count {
        let section = pe.section(index)?;
        if section.size_of_raw_data == 0 {
            continue;
        }
        let data = pe.section_data(section)?;
        // SAFETY: `image` covers SizeOfImage, and section RVAs come from the same validated image.
        let destination = unsafe { (image as *mut u8).add(section.virtual_address as usize) };
        if !write(process.raw(), destination as *mut c_void, data) {
            return Err(MapError::WriteSection(index));
        }
    }

    let stub = shellcode::blob();
    let loader_size = std::mem::size_of::<MmData>() + stub.len();

    let mut loader: *mut c_void = std::ptr::null_mut();
    let mut loader_region = loader_size;
    let status = allocate(
        process.raw(),
        &mut loader,
        &mut loader_region,
        PAGE_EXECUTE_READWRITE,
    );
    if status < 0 {
        return Err(MapError::AllocateLoader(status));
    }

    let load_library = sys::resolve_export(b"kernel32.dll\0", b"LoadLibraryA\0")
        .ok_or(MapError::ResolveKernel32("LoadLibraryA"))?;
    let get_proc = sys::resolve_export(b"kernel32.dll\0", b"GetProcAddress\0")
        .ok_or(MapError::ResolveKernel32("GetProcAddress"))?;

    let data = MmData {
        image_base: image as *mut u8,
        nt_headers: (image as *mut u8).wrapping_add(nt_offset),
        load_library_a: load_library,
        get_proc_address: get_proc,
        dll_main: 0,
    };

    // SAFETY: `data` is a live local, read for exactly its own size.
    let data_bytes = unsafe {
        std::slice::from_raw_parts(
            &data as *const MmData as *const u8,
            std::mem::size_of::<MmData>(),
        )
    };

    if !write(process.raw(), loader, data_bytes) {
        return Err(MapError::WriteLoader);
    }

    // SAFETY: stub is a contiguous .text slice; the offset stays inside the allocation.
    let code = unsafe { (loader as *mut u8).add(std::mem::size_of::<MmData>()) };
    if !write(process.raw(), code as *mut c_void, stub) {
        return Err(MapError::WriteLoader);
    }

    // SAFETY: remote code region was written above and is executable.
    unsafe {
        (nt::table().flush_instruction_cache)(process.raw(), code as *const c_void, stub.len());
    }
    console::info(&format!("Shellcode written at 0x{:X}", code as usize));

    let thread =
        create_thread(process.raw(), code as *mut c_void, loader).ok_or(MapError::CreateThread)?;
    console::info("Remote thread created");

    // 8 seconds, relative — LARGE_INTEGER in 100 ns units.
    let timeout: i64 = -80_000_000;
    // SAFETY: thread handle is owned and alive for the call.
    unsafe {
        (nt::table().wait_for_single_object)(thread.raw(), 0, &timeout);
    }

    let mut verified = MmData {
        image_base: std::ptr::null_mut(),
        nt_headers: std::ptr::null_mut(),
        load_library_a: 0,
        get_proc_address: 0,
        dll_main: 0,
    };
    if read(
        process.raw(),
        loader,
        &mut verified,
        std::mem::size_of::<MmData>(),
    ) {
        if verified.dll_main != 0 {
            console::success(&format!("DllMain called at 0x{:X}", verified.dll_main));
        } else {
            console::warning("pDllMain not set — DllMain may not have been called");
        }
    }

    let mut released = loader;
    let mut released_size = 0usize;
    // SAFETY: releasing the loader block we allocated; nothing else references it.
    unsafe {
        (nt::table().free_virtual_memory)(
            process.raw(),
            &mut released,
            &mut released_size,
            MEM_RELEASE,
        );
    }

    Ok(())
}

fn allocate(process: Handle, base: &mut *mut c_void, size: &mut usize, protect: u32) -> NtStatus {
    // SAFETY: pointers refer to live locals owned by the caller.
    unsafe {
        (nt::table().allocate_virtual_memory)(
            process,
            base,
            0,
            size,
            MEM_COMMIT | MEM_RESERVE,
            protect,
        )
    }
}

/// Writes remote memory, flipping protection once if the first attempt is denied.
fn write(process: Handle, destination: *mut c_void, bytes: &[u8]) -> bool {
    let nt = nt::table();
    let mut written = 0usize;

    // SAFETY: source slice is valid, destination was allocated in the target.
    let mut status = unsafe {
        (nt.write_virtual_memory)(
            process,
            destination,
            bytes.as_ptr() as *const c_void,
            bytes.len(),
            &mut written,
        )
    };

    if status >= 0 && written == bytes.len() {
        return true;
    }

    console::warning(&format!(
        "NtWriteVirtualMemory status 0x{status:X}, written {written}/{} — flipping protection",
        bytes.len()
    ));

    let mut address = destination;
    let mut region = bytes.len();
    let mut old_protect = 0u32;
    // SAFETY: same region, now requesting write access.
    status = unsafe {
        (nt.protect_virtual_memory)(
            process,
            &mut address,
            &mut region,
            PAGE_READWRITE,
            &mut old_protect,
        )
    };
    if status < 0 {
        console::error(&format!("NtProtectVirtualMemory failed: 0x{status:X}"));
        return false;
    }

    written = 0;
    // SAFETY: identical call to the one above.
    status = unsafe {
        (nt.write_virtual_memory)(
            process,
            destination,
            bytes.as_ptr() as *const c_void,
            bytes.len(),
            &mut written,
        )
    };

    let mut restore_address = destination;
    let mut restore_region = bytes.len();
    let mut ignored = 0u32;
    // SAFETY: restoring the previous protection on the same range.
    unsafe {
        (nt.protect_virtual_memory)(
            process,
            &mut restore_address,
            &mut restore_region,
            old_protect,
            &mut ignored,
        );
    }

    if status < 0 || written != bytes.len() {
        console::error(&format!(
            "NtWriteVirtualMemory still failed after protect flip: 0x{status:X}, written {written}/{}",
            bytes.len()
        ));
        return false;
    }
    true
}

fn read<T>(process: Handle, source: *const c_void, destination: *mut T, size: usize) -> bool {
    let mut read_bytes = 0usize;
    // SAFETY: destination points to a local of at least `size` bytes.
    let status = unsafe {
        (nt::table().read_virtual_memory)(
            process,
            source,
            destination as *mut c_void,
            size,
            &mut read_bytes,
        )
    };

    if status < 0 {
        console::warning(&format!(
            "NtReadVirtualMemory failed with status: 0x{status:X}"
        ));
    }
    if read_bytes != size {
        console::warning(&format!(
            "NtReadVirtualMemory read {read_bytes}/{size} bytes"
        ));
    }

    status >= 0 && read_bytes == size
}

fn create_thread(
    process: Handle,
    start: *mut c_void,
    argument: *mut c_void,
) -> Option<OwnedHandle> {
    let nt = nt::table();
    let mut handle: Handle = 0;

    // SAFETY: addresses were written into the target before this call.
    let status = unsafe {
        (nt.create_thread_ex)(
            &mut handle,
            THREAD_ALL_ACCESS,
            std::ptr::null(),
            process,
            start,
            argument,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
        )
    };

    if status >= 0 {
        if let Some(thread) = OwnedHandle::new(handle) {
            console::info("Remote thread via NtCreateThreadEx");
            return Some(thread);
        }
    }

    console::warning(&format!("NtCreateThreadEx failed 0x{status:X} — fallback"));

    // SAFETY: plain Win32 fallback with the same start routine and argument.
    let thread = unsafe {
        sys::CreateRemoteThread(
            process,
            std::ptr::null_mut(),
            0,
            start,
            argument,
            0,
            std::ptr::null_mut(),
        )
    };
    if thread == 0 {
        // SAFETY: no preconditions.
        let code = unsafe { sys::GetLastError() };
        console::error(&format!("CreateRemoteThread failed: {code}"));
        return None;
    }

    console::info("Remote thread via CreateRemoteThread");
    OwnedHandle::new(thread)
}
