//! The Windows console decodes what a program writes using its output code
//! page, which is GBK (936) on a Chinese system, so the UTF-8 status lines
//! would show as mojibake there (upstream's do). While the tool runs, the
//! console's page is switched to UTF-8 and put back at the end
//! ([`restore`]). A pipe or a file behind the streams, and other systems, are
//! left alone: they carry the UTF-8 bytes untouched.

/// The code page [`use_utf8`] replaced; 0 while there is none to put back.
#[cfg(windows)]
static PREVIOUS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Have the console read our output as UTF-8 (what `chcp 65001` does, for
/// this run only).
pub fn use_utf8() {
    #[cfg(windows)]
    {
        use std::sync::atomic::Ordering;
        use windows_sys::Win32::System::Console::{GetConsoleOutputCP, SetConsoleOutputCP};
        const CP_UTF8: u32 = 65001;
        // SAFETY: plain Win32 calls without out-pointers. They fail (and we
        // stay with the current page) when the process has no console.
        let previous = unsafe { GetConsoleOutputCP() };
        if previous != 0 && previous != CP_UTF8 && unsafe { SetConsoleOutputCP(CP_UTF8) } != 0 {
            PREVIOUS.store(previous, Ordering::SeqCst);
        }
    }
}

/// Put back the code page [`use_utf8`] replaced, if any. Call it before
/// every exit: `std::process::exit` runs no destructors.
pub fn restore() {
    #[cfg(windows)]
    {
        use std::sync::atomic::Ordering;
        use windows_sys::Win32::System::Console::SetConsoleOutputCP;
        let previous = PREVIOUS.swap(0, Ordering::SeqCst);
        if previous != 0 {
            // SAFETY: as above.
            unsafe { SetConsoleOutputCP(previous) };
        }
    }
}
