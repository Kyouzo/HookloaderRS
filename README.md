# zyxnlcs-loader (Rust rebuild)

Rust rebuild of the C++ loader in `../zyxnlcs`. Same flow, same console output,
same manual-map sequence — no external crates, so it builds offline.

## Build

```powershell
.\build.ps1
```

The script calls `C:\Users\chris\.cargo\bin\cargo.exe build --release` and copies
`target\release\zynxlc.exe` to `..\build\zynxlc.exe` (next to the MSVC binary).
Plain cargo works too:

```powershell
& 'C:\Users\chris\.cargo\bin\cargo.exe' build --release
```

## Usage

```
zynxlc [--dll <path>] [--download] [--kernel]

  --dll <path>  DLL to inject (default: D:\ROS\RosInternalDP\build\Release\RoslegInternal.dll)
  --download    fetch Kxzn.dll from the file shelf into the DLL path
  --kernel      try the slimegetem driver first, then fall back to manual map
  -h, --help    show this help
```

Default behavior matches the shipped C++ build (`debeug` was defined): the DLL is
loaded from the local path, `ros64.exe` is polled once a second, then the image is
manual-mapped. `--download` mirrors the C++ release branch (delete the old file,
fetch it from the file shelf, then map), and `--kernel` opt-ins the driver path
that was commented out in `main.cpp`.

Unlike the original, `--download` writes the payload to the configured DLL path
instead of `Kxzn.dll` in the working directory, so the file that gets mapped is
the file that was downloaded.

## Layout

| File | Mirrors |
| --- | --- |
| `src/main.rs` | `main.cpp` — args, flow, pid poll, injection dispatch |
| `src/console.rs` | `core/console.hpp`, `core/process.hpp` spinners |
| `src/net.rs` | `core/network.hpp` — WinHTTP instead of libcurl |
| `src/process.rs` | `core/process.hpp` — Toolhelp discovery |
| `src/pe.rs` | PE header reader used by the mapper |
| `src/sys.rs` | Raw Win32 declarations, `OwnedHandle`, wide-string helpers |
| `src/inject/nt.rs` | `inject/ntapi.h` + `ResolveNTAPI` — dynamic `ntdll` exports |
| `src/inject/manual_map.rs` | `inject/manual_map.hpp` — allocate, write, thread, verify |
| `src/inject/shellcode.rs` | `inject/mm.h` — the position-independent mapper stub |
| `src/inject/kernel.rs` | `inject/kernel.hpp` — `slimegetem` IOCTL path |

## Mapper stub

The C++ stub was a `#pragma optimize("", off)` function measured between two
labels. Rust cannot produce a stable blob from a normal function, so the stub is
hand-written x64 assembly (`global_asm!`) between `mm_shellcode` and
`mm_shellcode_end`. It is fully position independent: `rcx` is the `MmData`
pointer, every address is register-relative, and the 40-byte `MmData` layout is
pinned with `offset_of!` const assertions. It performs base relocations, imports,
TLS callbacks, then `DllMain`, in the same order as `mm.h`.

`InjectDLLViaNTAPI` (the `LoadLibraryW` remote-thread path) was dead code in the
original and is intentionally not ported.

## Tests and checks

```powershell
& 'C:\Users\chris\.cargo\bin\cargo.exe' test --release --no-default-features
& 'C:\Users\chris\.cargo\bin\cargo.exe' clippy --all-targets
& 'C:\Users\chris\.cargo\bin\cargo.exe' fmt --check
```

The default `embed-manifest` feature embeds `app.manifest` (UAC
`requireAdministrator`). The resulting executable cannot be started by the test
harness (Windows error 740), so tests disable default features; the manifest is
only a link step, nothing in the code depends on it.

## Requirements

- Windows x64, MSVC toolchain (`x86_64-pc-windows-msvc`), Rust 1.85+.
- Administrator: the target is opened with full VM rights and the manifest asks
  for elevation, exactly like the MSVC build.
