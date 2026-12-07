//! Injection strategies share the NT resolver and the assembly stub.

pub mod kernel;
pub mod manual_map;
pub mod nt;
mod shellcode;

pub use nt::enable_debug_privilege;
