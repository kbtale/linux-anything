use super::model::Evidence;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::process::Child;

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Sample {
    pub wall_us: u64,
    pub resident_bytes: Option<u64>,
}

#[cfg(windows)]
pub fn memory(child: &Child) -> Option<u64> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    let mut data = PROCESS_MEMORY_COUNTERS::default();
    let size = std::mem::size_of_val(&data) as u32;
    let ok = unsafe { GetProcessMemoryInfo(child.as_raw_handle(), &mut data, size) };
    (ok != 0 && data.PeakWorkingSetSize > 0).then_some(data.PeakWorkingSetSize as u64)
}
#[cfg(target_os = "linux")]
pub fn memory(child: &Child) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{}/status", child.id())).ok()?;
    let line = status.lines().find_map(|l| l.strip_prefix("VmHWM:"))?;
    line.split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?
        .checked_mul(1024)
}
#[cfg(target_os = "macos")]
pub fn memory(child: &Child) -> Option<u64> {
    let mut info = std::mem::MaybeUninit::<libc::proc_taskinfo>::uninit();
    let size = std::mem::size_of::<libc::proc_taskinfo>() as i32;
    let n = unsafe {
        libc::proc_pidinfo(
            child.id() as i32,
            libc::PROC_PIDTASKINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if n != size {
        return None;
    }
    Some(unsafe { info.assume_init() }.pti_resident_size)
}
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub fn memory(_: &Child) -> Option<u64> {
    None
}

fn stats(samples: &[Sample]) -> Value {
    if samples.is_empty() {
        return Value::Null;
    }
    let mut times: Vec<_> = samples.iter().map(|s| s.wall_us).collect();
    times.sort_unstable();
    json!({"median_wall_us":times[times.len()/2],"max_resident_bytes":samples.iter().filter_map(|s|s.resident_bytes).max(),"samples":times.len()})
}
pub fn summary(source: &Evidence, candidate: Option<&Evidence>) -> Vec<Value> {
    let mut rows = vec![];
    for (case, steps) in &candidate.unwrap_or(source).observations {
        for (a, b) in source.observations[case].iter().zip(steps) {
            if !a.samples.is_empty() || !b.samples.is_empty() {
                let mut row = json!({"case":case,"step":a.step,"source":stats(&a.samples)});
                if candidate.is_some() {
                    row["candidate"] = stats(&b.samples);
                }
                rows.push(row);
            }
        }
    }
    rows
}
