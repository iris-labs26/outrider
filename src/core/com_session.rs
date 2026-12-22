//! One COM apartment for a module. Dropped after the COM objects, so
//! `CoUninitialize` runs on the way out, including on an early return.

use super::{OutriderError, Result as OutriderResult};
use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize};

/// COM apartment for one module. Drop runs `CoUninitialize` after the COM objects
/// only when `CoInitializeEx` initialized or incremented the apartment (`S_OK`/`S_FALSE`).
pub struct ComSession {
    needs_uninit: bool,
}

impl ComSession {
    /// Balances one successful `CoInitializeEx`, including `S_FALSE`.
    /// When the thread is already initialized in another apartment mode (`RPC_E_CHANGED_MODE`),
    /// COM is usable without calling `CoUninitialize` on drop.
    pub unsafe fn enter() -> OutriderResult<Self> {
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr.is_ok() {
            Ok(ComSession { needs_uninit: true })
        } else if hr == RPC_E_CHANGED_MODE {
            Ok(ComSession {
                needs_uninit: false,
            })
        } else {
            Err(OutriderError::ComError("Initialization failed".into()))
        }
    }
}

impl Drop for ComSession {
    fn drop(&mut self) {
        if self.needs_uninit {
            unsafe { CoUninitialize() };
        }
    }
}
