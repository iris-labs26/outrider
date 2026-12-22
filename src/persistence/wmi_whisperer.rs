//! WMI event consumers.
//!
//! Reads permanent consumers. Does not create a subscription.

#[cfg(windows)]
use windows::Win32::System::Com::{CLSCTX_ALL, CoCreateInstance};
#[cfg(windows)]
use windows::Win32::System::Variant::{VARIANT, VT_BSTR};
#[cfg(windows)]
use windows::Win32::System::Wmi::{
    IWbemClassObject, IWbemLocator, WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY,
    WBEM_GENERIC_FLAG_TYPE, WbemLocator,
};
#[cfg(windows)]
use windows::core::{BSTR, w};

use crate::core::ModuleStatus;
#[cfg(any(windows, test))]
use crate::core::Whitelist;
#[cfg(windows)]
use crate::core::com_session::ComSession;
#[cfg(windows)]
use crate::core::{OutriderError, Result as OutriderResult};

/// The WMI Whisperer forensic tool.
///
/// It identifies malicious WMI "FilterToConsumerBindings". This is a fileless
/// persistence technique where a WMI event (e.g., system boot) triggers
/// a permanent event consumer (e.g., a script or command line execution).
pub struct WmiWhisperer;

impl WmiWhisperer {
    /// Detects malicious WMI Event Consumers used for fileless persistence.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_scan() {
                Ok((message, score)) => (message, score, ModuleStatus::Ok),
                Err(e) => (
                    format!("WMI Analysis Failed: {}", e),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "WMI analysis is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    /// Reads `ROOT\subscription` through `IWbemLocator`.
    ///
    /// `ComSession` releases COM on drop. Does not create a consumer.
    #[cfg(windows)]
    unsafe fn perform_scan() -> OutriderResult<(String, u8)> {
        let mut suspicious_bindings = Vec::new();

        // COM is released when this guard drops, after the WMI objects.
        let _com = unsafe { ComSession::enter()? };

        // Create instance of the WMI Locator.
        let locator: IWbemLocator = unsafe {
            CoCreateInstance(&WbemLocator, None, CLSCTX_ALL)
                .map_err(|_| OutriderError::ComError("WMI Locator creation failed".into()))?
        };

        // Connect to the WMI ROOT\subscription namespace where event consumers reside.
        let services = unsafe {
            locator
                .ConnectServer(
                    &BSTR::from("ROOT\\subscription"),
                    &BSTR::default(),
                    &BSTR::default(),
                    &BSTR::default(),
                    0,
                    &BSTR::default(),
                    None,
                )
                .map_err(|_| OutriderError::WmiError)?
        };

        // Query for all Filter-to-Consumer bindings.
        let query = BSTR::from("SELECT * FROM __FilterToConsumerBinding");
        let language = BSTR::from("WQL");
        let flags =
            WBEM_GENERIC_FLAG_TYPE(WBEM_FLAG_FORWARD_ONLY.0 | WBEM_FLAG_RETURN_IMMEDIATELY.0);

        let query_result = unsafe { services.ExecQuery(&language, &query, flags, None) };
        if let Ok(enumerator) = query_result {
            let mut objects = [None; 1];
            let mut returned = 0;

            // Iterate through the bindings.
            while unsafe { enumerator.Next(2000, &mut objects, &mut returned).is_ok() }
                && returned > 0
            {
                if let Some(binding) = objects[0].take() {
                    let mut filter_val = VARIANT::default();
                    let mut consumer_val = VARIANT::default();

                    // Extract the Filter and Consumer object paths.
                    unsafe {
                        let _ = binding.Get(w!("Filter"), 0, &mut filter_val, None, None);
                        let _ = binding.Get(w!("Consumer"), 0, &mut consumer_val, None, None);
                    }

                    let consumer_path = unsafe { Self::variant_to_string(&consumer_val) };

                    if !consumer_path.is_empty() {
                        // Deep-dive into the specific consumer object to analyze its action.
                        if let Some(reason) =
                            unsafe { Self::analyze_consumer(&services, &consumer_path) }
                        {
                            suspicious_bindings
                                .push(format!("Consumer[{}] -> Reason: {}", consumer_path, reason));
                        }
                    }
                }
            }
        }

        if suspicious_bindings.is_empty() {
            Ok(("No malicious WMI Event Consumers detected.".to_string(), 0))
        } else {
            // WMI persistence is a high-fidelity indicator for sophisticated fileless malware.
            let score = (suspicious_bindings.len() as u8 * 40).min(100);
            Ok((
                format!(
                    "CRITICAL: WMI Persistence found: {}",
                    suspicious_bindings.join(" | ")
                ),
                score,
            ))
        }
    }

    /// Analyzes the specific WMI Consumer object (e.g., CommandLineEventConsumer).
    #[cfg(windows)]
    unsafe fn analyze_consumer(
        services: &windows::Win32::System::Wmi::IWbemServices,
        path: &str,
    ) -> Option<&'static str> {
        let bstr_path = BSTR::from(path);
        let mut consumer_obj: Option<IWbemClassObject> = None;

        // Retrieve the consumer object by path.
        let get_result = unsafe {
            services.GetObject(
                &bstr_path,
                WBEM_GENERIC_FLAG_TYPE(0),
                None,
                Some(&mut consumer_obj),
                None,
            )
        };
        if get_result.is_ok()
            && let Some(obj) = consumer_obj
        {
            let mut cmd_val = VARIANT::default();
            let mut script_val = VARIANT::default();

            // Extract potential command line or script text payloads.
            unsafe {
                let _ = obj.Get(w!("CommandLineTemplate"), 0, &mut cmd_val, None, None);
                let _ = obj.Get(w!("ScriptText"), 0, &mut script_val, None, None);
            }

            let cmd = unsafe { Self::variant_to_string(&cmd_val) };
            let script = unsafe { Self::variant_to_string(&script_val) };
            return Self::consumer_reason(&cmd, &script);
        }
        None
    }

    /// Safe conversion from VARIANT VT_BSTR to a Rust String.
    #[cfg(windows)]
    unsafe fn variant_to_string(var: &VARIANT) -> String {
        if unsafe { var.Anonymous.Anonymous.vt } == VT_BSTR {
            let bstr = unsafe { &var.Anonymous.Anonymous.Anonymous.bstrVal };
            if !bstr.is_empty() {
                return bstr.to_string();
            }
        }
        String::new()
    }

    /// A consumer is a finding when its command is outside Windows and Program Files,
    /// or when it carries script text. The check does not delete the binding.
    #[cfg(any(windows, test))]
    pub(crate) fn consumer_reason(cmd: &str, script: &str) -> Option<&'static str> {
        if !script.trim().is_empty() {
            return Some("Script consumer");
        }
        let cmd = cmd.trim();
        if cmd.is_empty() {
            return None;
        }
        if !Whitelist::is_trusted_app_path(cmd) {
            return Some("Untrusted consumer command");
        }
        for token in cmd.split_whitespace().skip(1) {
            let token = token.trim_matches('"');
            if token.contains('\\') && !Whitelist::is_trusted_app_path(token) {
                return Some("Untrusted consumer command");
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::WmiWhisperer;

    #[test]
    fn a_windows_binary_is_quiet_and_a_user_path_is_not() {
        assert!(WmiWhisperer::consumer_reason(r"c:\windows\system32\cmd.exe", "").is_none());
        assert_eq!(
            WmiWhisperer::consumer_reason(r"c:\users\public\cmd.exe", ""),
            Some("Untrusted consumer command")
        );
        assert_eq!(
            WmiWhisperer::consumer_reason(r"c:\windows\system32\cmd.exe c:\users\public\a.exe", ""),
            Some("Untrusted consumer command")
        );
        assert_eq!(
            WmiWhisperer::consumer_reason("", "CreateObject(\"WScript.Shell\")"),
            Some("Script consumer")
        );
    }
}
