//! Colored console output and spinners — parity with `core/console.hpp`.

use std::io::Write;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5; // (DWORD)-11

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetStdHandle(std_handle: u32) -> isize;
    fn SetConsoleTextAttribute(console_handle: isize, attributes: u16) -> i32;
    fn SetConsoleTitleA(title: *const u8) -> i32;
}

#[derive(Clone, Copy)]
pub enum Color {
    Default = 7,
    /// The spinner body color: index 8, as `core/process.hpp` used.
    DarkGray = 8,
    Green = 10,
    Red = 12,
    Yellow = 14,
    Cyan = 11,
}

fn stdout_handle() -> isize {
    static HANDLE: OnceLock<isize> = OnceLock::new();
    *HANDLE.get_or_init(|| {
        // SAFETY: no preconditions; returns INVALID_HANDLE_VALUE or 0 when detached.
        unsafe { GetStdHandle(STD_OUTPUT_HANDLE) }
    })
}

pub fn set_color(color: Color) {
    // SAFETY: the handle comes from GetStdHandle and is only used for attribute writes.
    unsafe {
        SetConsoleTextAttribute(stdout_handle(), color as u16);
    }
}

pub fn reset() {
    set_color(Color::Default);
}

pub fn set_title(title: &str) {
    let mut name = title.as_bytes().to_vec();
    name.push(0);
    // SAFETY: NUL-terminated ASCII title buffer.
    unsafe {
        SetConsoleTitleA(name.as_ptr());
    }
}

pub fn info(message: &str) {
    set_color(Color::Cyan);
    println!("[*] {message}");
    reset();
}

pub fn success(message: &str) {
    set_color(Color::Green);
    println!("[+] {message}");
    reset();
}

pub fn warning(message: &str) {
    set_color(Color::Yellow);
    println!("[!] {message}");
    reset();
}

pub fn error(message: &str) {
    set_color(Color::Red);
    println!("[-] {message}");
    reset();
}

const FRAMES: [char; 4] = ['-', '\\', '|', '/'];

fn frame(index: usize) {
    print!("{}\u{8}", FRAMES[index % FRAMES.len()]);
    let _ = std::io::stdout().flush();
}

/// Fixed-length spinner that always reports success, like `LoadingAnimation`.
#[allow(dead_code)] // kept for parity; the shipped flow only uses the other two
pub fn spinner_tick(message: &str) {
    set_color(Color::Yellow);
    print!("[*] {message} ");
    set_color(Color::DarkGray);
    for index in 0..20 {
        frame(index);
        thread::sleep(Duration::from_millis(50));
    }
    set_color(Color::Green);
    println!("Done!   ");
    reset();
}

/// Spinner that runs until the flag is cleared by the caller's worker.
pub fn spinner_until(message: &str, done: &'static AtomicBool) {
    set_color(Color::Yellow);
    print!("[*] {message} ");
    set_color(Color::DarkGray);

    let mut index = 0;
    while !done.load(Ordering::SeqCst) {
        frame(index);
        index += 1;
        thread::sleep(Duration::from_millis(100));
    }

    println!();
    set_color(Color::Green);
    println!("[+] Done!");
    reset();
}

/// `LoadingAnimationExit`: one second of frames, no "Done!" and no newline
/// (the message carries its own, exactly like the original call site).
pub fn spinner_exit(message: &str) {
    set_color(Color::Yellow);
    print!("[*] {message} ");
    set_color(Color::DarkGray);
    for index in 0..20 {
        frame(index);
        thread::sleep(Duration::from_millis(50));
    }
    reset();
}
