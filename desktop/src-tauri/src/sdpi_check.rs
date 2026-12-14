use windows_sys::{core::{w, PCWSTR}, Win32::{Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED, FALSE}, System::Threading::OpenMutexW}};

/// True when an SDPI engine holds its single-instance mutex (Global, or the Local fallback).
/// Access denied means the mutex exists, so it also counts as running.
pub fn sdpi_engine_running() -> bool {
    mutex_exists(w!("Global\\SDPI.Engine.SingleInstance")) || mutex_exists(w!("Local\\SDPI.Engine.SingleInstance"))
}

fn mutex_exists(name: PCWSTR) -> bool {
    const SYNCHRONIZE: u32 = 0x0010_0000;
    let handle = unsafe { OpenMutexW(SYNCHRONIZE, FALSE, name) };
    if handle.is_null() { return unsafe { GetLastError() } == ERROR_ACCESS_DENIED; }
    unsafe { CloseHandle(handle); }
    true
}
