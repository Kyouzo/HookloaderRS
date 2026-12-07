//! Rust rebuild of the zyxnlcs loader.
//!
//! Flow parity with `zyxnlcs/main.cpp`: local DLL by default (the C++ build
//! shipped with `debeug` defined), optional download from the file shelf,
//! poll for `ros64.exe`, resolve NT APIs, then manual-map — with the
//! kernel-driver path available behind `--kernel`.

mod console;
mod inject;
mod net;
mod pe;
mod process;
mod sys;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

const TARGET_PROCESS: &str = "ros64.exe";
const DEFAULT_DLL: &str = r"D:\ROS\RosInternalDP\build\Release\RoslegInternal.dll";
const DOWNLOAD_BASE: &str = "https://dllvault.onrender.com";
const DOWNLOAD_NAME: &str = "Kxzn.dll";

static DOWNLOAD_DONE: AtomicBool = AtomicBool::new(false);

struct Options {
    dll: PathBuf,
    download: bool,
    kernel: bool,
    help: bool,
}

fn parse_args() -> Result<Options, String> {
    let mut options = Options {
        dll: PathBuf::from(DEFAULT_DLL),
        download: false,
        kernel: false,
        help: false,
    };

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--dll" => {
                let value = args.next().ok_or("--dll requires a path")?;
                options.dll = PathBuf::from(value);
            }
            "--download" => options.download = true,
            "--kernel" => options.kernel = true,
            "-h" | "--help" => options.help = true,
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    Ok(options)
}

fn print_usage() {
    println!("zyxnlcs loader (Rust rebuild)");
    println!();
    println!("Usage: zynxlc [--dll <path>] [--download] [--kernel]");
    println!();
    println!("  --dll <path>  DLL to inject (default: {DEFAULT_DLL})");
    println!("  --download    fetch {DOWNLOAD_NAME} from the file shelf into the DLL path");
    println!("  --kernel      try the slimegetem driver first, then fall back to manual map");
    println!("  -h, --help    show this help");
}

/// Waits for Enter, the same hold the original used on every failure path.
fn pause() {
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
}

fn main() -> ExitCode {
    console::set_title("zyxnlcs");
    console::reset();

    let options = match parse_args() {
        Ok(options) => options,
        Err(error) => {
            console::error(&error);
            print_usage();
            return ExitCode::FAILURE;
        }
    };

    if options.help {
        print_usage();
        return ExitCode::SUCCESS;
    }

    if !options.download {
        console::info("Debug mode: loading DLL from local path.");
        if !options.dll.exists() {
            console::error("Debug DLL not found at configured path.");
            pause();
            return ExitCode::FAILURE;
        }
        console::success("Debug DLL found.");
    } else {
        console::info("Cleaning up old DLL...");
        match std::fs::remove_file(&options.dll) {
            Ok(()) => console::success("Old DLL deleted successfully!"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                console::warning("Failed to delete old DLL. It may not exist or be in use.");
            }
            Err(error) => console::warning(&format!("Error deleting DLL: {error}")),
        }

        thread::sleep(Duration::from_millis(1000));

        DOWNLOAD_DONE.store(false, Ordering::SeqCst);
        let spinner =
            thread::spawn(|| console::spinner_until("Downloading Modules.. ", &DOWNLOAD_DONE));
        let result = net::download_release(DOWNLOAD_BASE, DOWNLOAD_NAME, &options.dll);
        DOWNLOAD_DONE.store(true, Ordering::SeqCst);
        let _ = spinner.join();

        if let Err(error) = result {
            console::error(&format!("Failed to download DLL! {error}"));
            pause();
            return ExitCode::FAILURE;
        }
        console::success("DLL downloaded successfully!");
    }

    console::info("Please launch ros64.exe manually.");
    console::info("Waiting for ros64.exe to start...");

    let pid = loop {
        if let Some(pid) = process::find_by_name(TARGET_PROCESS) {
            break pid;
        }
        thread::sleep(Duration::from_millis(1000));
    };

    // The release build re-checked the DLL after the wait; so do we, because
    // `--download` may have failed to leave a file behind.
    if !options.dll.exists() {
        console::error("DLL file does not exist.");
        pause();
        return ExitCode::FAILURE;
    }

    console::info("Resolving NTAPI functions...");
    if let Err(missing) = inject::nt::init() {
        console::error(&format!("Failed to resolve {missing}"));
        console::error("Could not resolve required NTAPI functions.");
        pause();
        return ExitCode::FAILURE;
    }
    console::info("NTAPI functions resolved.");

    console::info("Enabling debug privileges...");
    if inject::enable_debug_privilege() {
        console::info("Debug privilege enabled.");
    } else {
        console::warning("Could not enable debug privilege. Continuing...");
    }

    console::info(&format!("Target PID: {pid}"));

    if options.kernel {
        console::info("Trying kernel driver injection...");
        if inject::kernel::inject(pid, &options.dll) {
            console::success("Done.");
            console::spinner_exit("Exiting..\n");
            thread::sleep(Duration::from_millis(1000));
            return ExitCode::SUCCESS;
        }
        console::warning("Kernel injection unavailable, falling back to manual map...");
    }

    if inject::manual_map::inject(pid, &options.dll) {
        console::success("Done.");
        console::spinner_exit("Exiting..\n");
        thread::sleep(Duration::from_millis(1000));
        return ExitCode::SUCCESS;
    }

    console::error("All injection methods failed.");
    pause();
    ExitCode::FAILURE
}
