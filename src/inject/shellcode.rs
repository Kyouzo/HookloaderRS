//! The position-independent mapper stub.
//!
//! The MSVC build emitted this as an `#pragma optimize("", off)` function and
//! measured it between two labels. Rust cannot hand out a reliable code blob
//! from a normal function, so the stub is hand-written x64 assembly compiled
//! straight into `.text` by `global_asm!`.
//!
//! Contract:
//! * entry: `rcx` = pointer to [`MmData`] in the target process
//! * performs base relocations, import resolution, TLS callbacks, DllMain
//! * writes the resolved DllMain address into `MmData::dll_main`
//! * touches no global state and uses only register-relative addressing

use core::arch::global_asm;

/// Layout shared with the assembly stub. Offsets are asserted below; do not
/// reorder fields without editing the `global_asm!` block.
#[repr(C)]
pub struct MmData {
    pub image_base: *mut u8,
    /// Pointer to `IMAGE_NT_HEADERS64` inside the mapped image.
    pub nt_headers: *mut u8,
    pub load_library_a: usize,
    pub get_proc_address: usize,
    /// Filled by the stub.
    pub dll_main: usize,
}

const _: () = {
    assert!(core::mem::size_of::<MmData>() == 40);
    assert!(core::mem::offset_of!(MmData, image_base) == 0);
    assert!(core::mem::offset_of!(MmData, nt_headers) == 8);
    assert!(core::mem::offset_of!(MmData, load_library_a) == 16);
    assert!(core::mem::offset_of!(MmData, get_proc_address) == 24);
    assert!(core::mem::offset_of!(MmData, dll_main) == 32);
};

global_asm!(
    r#"
.text

.globl mm_shellcode
mm_shellcode:
    push rbx
    push rbp
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub  rsp, 0x28                  /* shadow space + 16-byte alignment */

    mov  rbx, rcx                   /* rbx = MmData* */
    test rbx, rbx
    jz   mm_out

    mov  r12, qword ptr [rbx]       /* r12 = image base */
    test r12, r12
    jz   mm_out
    mov  r13, qword ptr [rbx+8]     /* r13 = IMAGE_NT_HEADERS64* */
    add  r13, 24                    /* &OptionalHeader64 */

    /* delta = actual base - preferred base */
    mov  r15, r12
    sub  r15, qword ptr [r13+24]
    jz   mm_imports

    /* ---- base relocations: DataDirectory[5] (offset 152 in PE32+) ---- */
    mov  eax, dword ptr [r13+152]
    test eax, eax
    jz   mm_imports
    lea  r14, [r12+rax]

mm_reloc_block:
    mov  r10d, dword ptr [r14]      /* block RVA, 0 terminates the table */
    test r10d, r10d
    jz   mm_imports
    mov  r8d, dword ptr [r14+4]     /* SizeOfBlock */
    sub  r8d, 8
    shr  r8d, 1                     /* entry count */
    lea  rsi, [r14+8]
    xor  r9d, r9d

mm_reloc_entry:
    cmp  r9d, r8d
    jae  mm_reloc_next
    movzx eax, word ptr [rsi+r9*2]
    mov  ecx, eax
    shr  ecx, 12
    cmp  ecx, 10                    /* IMAGE_REL_BASED_DIR64 */
    jne  mm_reloc_skip
    and  eax, 0x0fff
    add  eax, r10d
    mov  edx, eax
    add  rdx, r12
    add  qword ptr [rdx], r15
mm_reloc_skip:
    inc  r9d
    jmp  mm_reloc_entry

mm_reloc_next:
    mov  eax, dword ptr [r14+4]
    add  r14, rax
    jmp  mm_reloc_block

    /* ---- imports: DataDirectory[1] (offset 120) ---- */
mm_imports:
    mov  eax, dword ptr [r13+120]
    test eax, eax
    jz   mm_tls
    lea  r14, [r12+rax]

mm_import_desc:
    mov  eax, dword ptr [r14+12]    /* Name RVA */
    test eax, eax
    jz   mm_tls
    lea  rcx, [r12+rax]
    call qword ptr [rbx+16]         /* LoadLibraryA */
    mov  rdi, rax                   /* hModule */

    mov  eax, dword ptr [r14]       /* OriginalFirstThunk */
    test eax, eax
    jnz  mm_have_oft
    mov  eax, dword ptr [r14+16]    /* fall back to FirstThunk */
mm_have_oft:
    lea  rsi, [r12+rax]             /* lookup table */
    mov  eax, dword ptr [r14+16]
    lea  rbp, [r12+rax]             /* IAT to patch */

mm_thunk:
    mov  rax, qword ptr [rsi]
    test rax, rax
    jz   mm_import_next
    mov  ecx, dword ptr [rsi]       /* low 32 bits: RVA or ordinal */
    test rax, rax
    js   mm_thunk_ordinal
    lea  rdx, [r12+rcx]
    add  rdx, 2                     /* skip IMAGE_IMPORT_BY_NAME.Hint */
    mov  rcx, rdi
    call qword ptr [rbx+24]         /* GetProcAddress */
    jmp  mm_thunk_store

mm_thunk_ordinal:
    mov  edx, ecx
    and  edx, 0xffff
    mov  rcx, rdi
    call qword ptr [rbx+24]

mm_thunk_store:
    mov  qword ptr [rbp], rax
    add  rsi, 8
    add  rbp, 8
    jmp  mm_thunk

mm_import_next:
    add  r14, 20                    /* sizeof IMAGE_IMPORT_DESCRIPTOR */
    jmp  mm_import_desc

    /* ---- TLS callbacks: DataDirectory[9] (offset 184) ---- */
mm_tls:
    mov  eax, dword ptr [r13+184]
    test eax, eax
    jz   mm_entry
    lea  rax, [r12+rax]
    mov  rsi, qword ptr [rax+24]    /* AddressOfCallBacks (absolute VA) */

mm_tls_loop:
    test rsi, rsi
    jz   mm_entry
    mov  rax, qword ptr [rsi]
    test rax, rax
    jz   mm_entry
    mov  rcx, r12                   /* hModule */
    mov  edx, 1                     /* DLL_PROCESS_ATTACH */
    xor  r8d, r8d
    call rax
    add  rsi, 8
    jmp  mm_tls_loop

    /* ---- DllMain ---- */
mm_entry:
    mov  eax, dword ptr [r13+16]    /* AddressOfEntryPoint */
    test eax, eax
    jz   mm_out
    lea  rax, [r12+rax]
    mov  qword ptr [rbx+32], rax
    mov  rcx, r12
    mov  edx, 1
    xor  r8d, r8d
    call rax

mm_out:
    add  rsp, 0x28
    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rdi
    pop  rsi
    pop  rbp
    pop  rbx
    ret

.globl mm_shellcode_end
mm_shellcode_end:
"#
);

unsafe extern "C" {
    fn mm_shellcode();
    fn mm_shellcode_end();
}

/// Bytes of the stub, `mm_shellcode..mm_shellcode_end`.
pub fn blob() -> &'static [u8] {
    // SAFETY: both symbols are defined by the assembly block above, inside .text,
    // with `_end` placed after `mm_shellcode`.
    let start = mm_shellcode as *const () as usize;
    let end = mm_shellcode_end as *const () as usize;
    debug_assert!(end > start);
    unsafe { core::slice::from_raw_parts(start as *const u8, end - start) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_is_contiguous_and_sane() {
        let bytes = blob();
        assert!(bytes.len() > 64, "stub too short: {}", bytes.len());
        assert!(bytes.len() < 1024, "stub too long: {}", bytes.len());
        // push rbx, rbp, rsi, rdi — the prologue the mapper relies on.
        assert_eq!(&bytes[..4], &[0x53, 0x55, 0x56, 0x57]);
        assert_eq!(bytes[bytes.len() - 1], 0xC3, "stub must end in ret");
    }

    #[test]
    fn mm_data_layout_matches_the_stub() {
        assert_eq!(core::mem::size_of::<MmData>(), 40);
        assert_eq!(core::mem::offset_of!(MmData, dll_main), 32);
    }
}
