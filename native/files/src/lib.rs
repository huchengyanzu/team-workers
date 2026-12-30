//! File roots, checked staging and streaming transfer operations used by the device and CLI.
pub mod files;
pub mod transfer;
#[cfg(windows)]
pub mod windows;
