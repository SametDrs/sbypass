use windows_sys::{core::w, Win32::{Foundation::{CloseHandle, FALSE}, System::Threading::OpenMutexW}};

pub fn sdpi_engine_running() -> bool {
    const SYNCHRONIZE: u32 = 0x0010_0000;
    let handle = unsafe { OpenMutexW(SYNCHRONIZE, FALSE, w!("Global\\SDPI.Engine.SingleInstance")) };
    if handle.is_null() { return false; }
    unsafe { CloseHandle(handle); }
    true
}
