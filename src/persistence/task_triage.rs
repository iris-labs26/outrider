//! Scheduled task actions.
//!
//! Reads task XML through the Task Scheduler API. Does not register a task.

#[cfg(windows)]
use windows::Win32::System::Com::{CLSCTX_ALL, CoCreateInstance};
#[cfg(windows)]
use windows::Win32::System::TaskScheduler::{ITaskFolder, ITaskService, TaskScheduler};
#[cfg(windows)]
use windows::Win32::System::Variant::{VARIANT, VARIANT_0, VARIANT_0_0, VARIANT_0_0_0, VT_I4};
#[cfg(windows)]
use windows::core::BSTR;

use crate::core::ModuleStatus;
#[cfg(windows)]
use crate::core::com_session::ComSession;
#[cfg(windows)]
use crate::core::{OutriderError, Result as OutriderResult, Whitelist};
#[cfg(windows)]
use crate::integrity::driver_scout::DriverScout;

/// Folder recursion stops at this depth and says so.
#[cfg(any(windows, test))]
const TASK_DEPTH_CAP: u32 = 8;
/// XML kept for one task. The rest is not parsed.
#[cfg(any(windows, test))]
const TASK_XML_CAP: usize = 65_536;

/// The Task Triage forensic tool.
///
/// It recursively audits the Windows Task Scheduler for malicious persistence.
/// It identifies tasks with suspicious execution paths, encoded commands,
/// high-frequency triggers, or COM handler hijacks.
pub struct TaskTriage;

impl TaskTriage {
    /// Recursively audits scheduled tasks across all folders for suspicious triggers or actions.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_scan() {
                Ok((message, score)) => (message, score, ModuleStatus::Ok),
                Err(e) => (
                    format!("Task Analysis Failed: {}", e),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "Task triage is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    /// Reads task folders through `ITaskService`.
    ///
    /// `ComSession` initializes COM and runs `CoUninitialize` on drop.
    /// Does not register or delete a task.
    #[cfg(windows)]
    unsafe fn perform_scan() -> OutriderResult<(String, u8)> {
        let mut suspicious_tasks = Vec::new();
        let mut total_tasks = 0;
        let mut limits = TaskLimits::default();

        // COM is released when this guard drops, after the task objects.
        let _com = unsafe { ComSession::enter()? };

        // Create an instance of the ITaskService.
        let service: ITaskService = unsafe {
            CoCreateInstance(&TaskScheduler, None, CLSCTX_ALL)
                .map_err(|_| OutriderError::ComError("Failed to connect to Task Service".into()))?
        };

        // Connect to the local task scheduler.
        unsafe {
            service
                .Connect(
                    &VARIANT::default(),
                    &VARIANT::default(),
                    &VARIANT::default(),
                    &VARIANT::default(),
                )
                .map_err(|_| OutriderError::ComError("Service connection failed".into()))?;
        }

        // Start recursive scan from the root folder ("\").
        let root_folder = unsafe {
            service
                .GetFolder(&BSTR::from("\\"))
                .map_err(|_| OutriderError::Internal("Could not access root task folder".into()))?
        };

        unsafe {
            Self::scan_folder(
                &root_folder,
                &mut suspicious_tasks,
                &mut total_tasks,
                0,
                &mut limits,
            );
        }

        let mut notes = Vec::new();
        if limits.depth_capped {
            notes.push(format!("Task folder depth capped at {TASK_DEPTH_CAP}."));
        }
        if limits.xml_capped {
            notes.push(format!("Task XML capped at {TASK_XML_CAP} bytes."));
        }
        let note = if notes.is_empty() {
            String::new()
        } else {
            format!(" {}", notes.join(" "))
        };

        if suspicious_tasks.is_empty() {
            Ok((
                format!("Verified {total_tasks} tasks across all directories. No anomalies.{note}"),
                0,
            ))
        } else {
            let score = (suspicious_tasks.len() as u8 * 25).min(100);
            Ok((
                format!(
                    "CRITICAL: Flagged {} persistence tasks: {}.{}",
                    suspicious_tasks.len(),
                    suspicious_tasks.join(" | "),
                    note
                ),
                score,
            ))
        }
    }

    /// Recursively walks the task scheduler folder hierarchy.
    #[cfg(windows)]
    unsafe fn scan_folder(
        folder: &ITaskFolder,
        suspicious_tasks: &mut Vec<String>,
        total_tasks: &mut i32,
        depth: u32,
        limits: &mut TaskLimits,
    ) {
        if !folder_in_range(depth) {
            limits.depth_capped = true;
            return;
        }
        let folder_path = unsafe { folder.Path().unwrap_or_default().to_string() };

        // Enumerate tasks in the current folder.
        let tasks_result = unsafe { folder.GetTasks(0) };
        if let Ok(tasks) = tasks_result {
            let count = unsafe { tasks.Count().unwrap_or(0) };
            *total_tasks += count;

            for i in 1..=count {
                // Use custom VARIANT construction for COM compatibility in v0.52.0.
                let index = unsafe { Self::create_int_variant(i) };
                let item_result = unsafe { tasks.get_Item(&index) };
                if let Ok(task) = item_result {
                    let name = unsafe { task.Name().unwrap_or_default().to_string() };
                    let xml = unsafe { task.Xml().unwrap_or_default().to_string() };
                    let (xml, capped) = capped_xml(&xml);
                    if capped {
                        limits.xml_capped = true;
                    }
                    let full_task_path =
                        format!("{}\\{}", folder_path.trim_end_matches('\\'), name);

                    // Apply forensic heuristics to task name and action XML.
                    if let Some(reason) = Self::analyze_task(&full_task_path, xml)
                        && !Whitelist::is_standard_task(&full_task_path)
                    {
                        suspicious_tasks.push(format!("{} [{}]", name, reason));
                    }
                }
            }
        }

        // Enumerate and recurse into subfolders.
        let folders_result = unsafe { folder.GetFolders(0) };
        if let Ok(subfolders) = folders_result {
            let folder_count = unsafe { subfolders.Count().unwrap_or(0) };
            for i in 1..=folder_count {
                let index = unsafe { Self::create_int_variant(i) };
                let item_result = unsafe { subfolders.get_Item(&index) };
                if let Ok(subfolder) = item_result {
                    unsafe {
                        Self::scan_folder(
                            &subfolder,
                            suspicious_tasks,
                            total_tasks,
                            depth + 1,
                            limits,
                        );
                    }
                }
            }
        }
    }

    /// Heuristic engine for identifying malicious task metadata and XML configurations.
    #[cfg(windows)]
    fn analyze_task(name: &str, xml: &str) -> Option<&'static str> {
        let xml_lower = xml.to_lowercase();
        let name_lower = name.to_lowercase();

        // 1. Masquerading names (e.g., "MsUpdate" but not "Microsoft").
        if name_lower.starts_with("ms")
            && !name_lower.contains("microsoft")
            && name_lower.len() > 15
        {
            return Some("Masquerading Name");
        }

        let raw_cmd = extract_xml_tag(xml, "Command");
        let raw_args = extract_xml_tag(xml, "Arguments");
        let expanded_cmd = raw_cmd
            .as_deref()
            .map(Whitelist::expand_percent_vars)
            .unwrap_or_default();
        let cmd_target = expanded_cmd.trim().trim_matches('"');
        let cmd_lower = cmd_target.to_ascii_lowercase();
        let trusted_cmd = !cmd_lower.is_empty() && Whitelist::is_trusted_app_path(cmd_target);
        let args_lower = raw_args.as_deref().unwrap_or("").to_ascii_lowercase();

        // 2. Encoded PowerShell command usage (checked against Command + Arguments, not Description).
        let exec_line = format!("{cmd_lower} {args_lower}");
        if exec_line.contains("powershell")
            && (exec_line.contains(" -enc ")
                || exec_line.contains(" /enc ")
                || exec_line.contains("-encodedcommand"))
        {
            return Some("Encoded PowerShell");
        }

        // 3. Script engine host execution.
        if cmd_lower.contains("wscript.exe") || cmd_lower.contains("cscript.exe") {
            return Some("Script Engine Host");
        }

        // 4. Execution from untrusted/temp paths.
        let suspicious_paths = [r"\temp\", r"\appdata\", r"\users\public\"];
        let path_to_check = if cmd_lower.is_empty() {
            &xml_lower
        } else {
            &cmd_lower
        };
        if !trusted_cmd && suspicious_paths.iter().any(|p| path_to_check.contains(p)) {
            let temp_or_public =
                path_to_check.contains(r"\temp\") || path_to_check.contains(r"\users\public\");
            let signed_appdata_updater =
                !temp_or_public && !cmd_target.is_empty() && DriverScout::is_signed_pe(cmd_target);
            if !signed_appdata_updater {
                return Some("Untrusted Execution Path");
            }
        }

        // 5. Abnormal repetition interval (PT1M/PT5M) for non-trusted executables only.
        if !trusted_cmd && let Some(rep_block) = extract_xml_tag(&xml_lower, "Repetition") {
            let interval = extract_xml_tag(&rep_block, "Interval").unwrap_or_default();
            if interval == "pt1m" || interval == "pt5m" {
                return Some("High-Frequency Trigger");
            }
        }

        // 6. COM Handler usage (potential for persistence via COM hijacking).
        if xml_lower.contains("<comhandler>") && !Whitelist::is_standard_task(name) {
            return Some("COM Handler Action (Possible Hijack)");
        }

        None
    }

    /// Manually constructs a VT_I4 VARIANT for COM indexing.
    #[cfg(windows)]
    unsafe fn create_int_variant(val: i32) -> VARIANT {
        VARIANT {
            Anonymous: VARIANT_0 {
                Anonymous: std::mem::ManuallyDrop::new(VARIANT_0_0 {
                    vt: VT_I4,
                    wReserved1: 0,
                    wReserved2: 0,
                    wReserved3: 0,
                    Anonymous: VARIANT_0_0_0 { lVal: val },
                }),
            },
        }
    }
}

#[cfg(windows)]
#[derive(Default)]
struct TaskLimits {
    depth_capped: bool,
    xml_capped: bool,
}

/// Case-insensitive inner text extraction for a simple XML element (`<Tag>value</Tag>`).
#[cfg(any(windows, test))]
#[allow(dead_code)]
pub(crate) fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let lower = xml.to_ascii_lowercase();
    let open = format!("<{}>", tag.to_ascii_lowercase());
    let close = format!("</{}>", tag.to_ascii_lowercase());
    let start = lower.find(&open)? + open.len();
    let end_rel = lower[start..].find(&close)?;
    Some(xml[start..start + end_rel].trim().to_string())
}

/// True while `depth` is still inside the cap. The next folder is not entered.
#[cfg(any(windows, test))]
pub(crate) fn folder_in_range(depth: u32) -> bool {
    depth < TASK_DEPTH_CAP
}

/// Returns the XML prefix used for matching, and whether the original was longer.
#[cfg(any(windows, test))]
pub(crate) fn capped_xml(xml: &str) -> (&str, bool) {
    if xml.len() > TASK_XML_CAP {
        (&xml[..TASK_XML_CAP], true)
    } else {
        (xml, false)
    }
}

#[cfg(test)]
mod tests {
    use super::{TASK_DEPTH_CAP, TASK_XML_CAP, capped_xml, extract_xml_tag, folder_in_range};

    #[test]
    fn folder_depth_and_xml_stop_at_the_cap() {
        assert!(folder_in_range(0));
        assert!(folder_in_range(TASK_DEPTH_CAP - 1));
        assert!(!folder_in_range(TASK_DEPTH_CAP));
        let xml = "x".repeat(TASK_XML_CAP + 4);
        let (kept, capped) = capped_xml(&xml);
        assert!(capped);
        assert_eq!(kept.len(), TASK_XML_CAP);
        assert_eq!(capped_xml("<task/>"), ("<task/>", false));
        let sample = "<Task><Actions><Exec><Command>\"C:\\Program Files\\Vendor\\agent.exe\"</Command></Exec></Actions></Task>";
        assert_eq!(
            extract_xml_tag(sample, "Command").as_deref(),
            Some("\"C:\\Program Files\\Vendor\\agent.exe\"")
        );
    }
}
