//! Native Windows hardware telemetry, SMART disk health, Intel IGCL / AMD ADL GPU,
//! RAPL CPU wattage, ICMP ping, TCP connection killer, Restart Manager file locker,
//! Windows Update / Delivery Optimization / WinSxS temp cleaner, and Scheduled/MSIX startup.
//! Zero external Win32 crates; pure FFI with RAII cleanup.

use std::collections::HashMap;
use std::ffi::c_void;
use std::fs;
use std::mem::{size_of, zeroed};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::core::model::{
    CoreLoadEntry, CpuCoresTelemetry, CpuPowerInfo, FileLockReport, FileLockerEntry,
    LogicalDriveInfo, PingTelemetry, SmartDiskInfo, StartupAppEntry, TcpConnectionEntry,
    VendorGpuTelemetry, WindowsTempCleanResult,
};
use crate::sys::win32::to_wide_null;

type Handle = *mut c_void;
type Hmodule = *mut c_void;
type Bool = i32;
type Dword = u32;
type NtStatus = i32;

const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;

fn from_wide_slice(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end]).trim().to_string()
}

struct OwnedHandle(Handle);
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct LoadedLib(Hmodule);
impl LoadedLib {
    fn load(name: &str) -> Option<Self> {
        let w = to_wide_null(name);
        let h = unsafe { LoadLibraryW(w.as_ptr()) };
        if h.is_null() { None } else { Some(Self(h)) }
    }
    unsafe fn proc(&self, symbol: &[u8]) -> Option<*const c_void> {
        let p = unsafe { GetProcAddress(self.0, symbol.as_ptr() as *const i8) };
        if p.is_null() { None } else { Some(p) }
    }
}
impl Drop for LoadedLib {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                FreeLibrary(self.0);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 1. Per-Core CPU Load (NtQuerySystemInformation(8)) & Clock Speed (PowrProf)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SystemProcessorPerformanceInformation {
    idle_time: i64,
    kernel_time: i64,
    user_time: i64,
    dpc_time: i64,
    interrupt_time: i64,
    interrupt_count: u32,
    _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ProcessorPowerInformation {
    number: u32,
    max_mhz: u32,
    current_mhz: u32,
    mhz_limit: u32,
    max_idle_state: u32,
    current_idle_state: u32,
}

static PREV_CORE_TIMES: Mutex<Vec<(i64, i64, i64)>> = Mutex::new(Vec::new());

pub fn read_per_core_cpu() -> CpuCoresTelemetry {
    const SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION: u32 = 8;
    const PROCESSOR_INFORMATION: u32 = 11;

    let mut sys_info: SystemInfo = unsafe { zeroed() };
    unsafe { GetSystemInfo(&mut sys_info) };
    let n_cores = sys_info.dw_number_of_processors.clamp(1, 256) as usize;

    let mut perf = vec![SystemProcessorPerformanceInformation::default(); n_cores];
    let mut ret_len: u32 = 0;
    let status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION,
            perf.as_mut_ptr() as *mut c_void,
            (perf.len() * size_of::<SystemProcessorPerformanceInformation>()) as u32,
            &mut ret_len,
        )
    };
    let actual_cores = if status == 0 && ret_len > 0 {
        (ret_len as usize / size_of::<SystemProcessorPerformanceInformation>()).min(n_cores)
    } else {
        0
    };

    let mut power = vec![ProcessorPowerInformation::default(); n_cores];
    let pwr_ok = unsafe {
        CallNtPowerInformation(
            PROCESSOR_INFORMATION,
            null(),
            0,
            power.as_mut_ptr() as *mut c_void,
            (power.len() * size_of::<ProcessorPowerInformation>()) as u32,
        ) == 0
    };

    let mut prev = PREV_CORE_TIMES
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if prev.len() != actual_cores {
        *prev = perf[..actual_cores]
            .iter()
            .map(|p| (p.idle_time, p.kernel_time, p.user_time))
            .collect();
    }

    let mut cores = Vec::with_capacity(actual_cores);
    let mut sum_load = 0.0f64;
    let mut sum_mhz = 0u64;

    for i in 0..actual_cores {
        let cur = perf[i];
        let (p_idle, p_kern, p_user) = prev[i];
        let d_idle = (cur.idle_time - p_idle).max(0) as f64;
        let d_kern = (cur.kernel_time - p_kern).max(0) as f64;
        let d_user = (cur.user_time - p_user).max(0) as f64;
        let d_total = d_kern + d_user;
        let load = if d_total > 0.0 {
            (((d_total - d_idle) / d_total) * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        };
        prev[i] = (cur.idle_time, cur.kernel_time, cur.user_time);

        let cur_mhz = if pwr_ok { power[i].current_mhz } else { 0 };
        let max_mhz = if pwr_ok { power[i].max_mhz } else { 0 };
        sum_load += load;
        sum_mhz += u64::from(cur_mhz);

        cores.push(CoreLoadEntry {
            core_id: i as u32,
            load_pct: (load * 10.0).round() / 10.0,
            current_mhz: cur_mhz,
            max_mhz,
        });
    }

    let avg_load = if !cores.is_empty() {
        ((sum_load / cores.len() as f64) * 10.0).round() / 10.0
    } else {
        0.0
    };
    let avg_mhz = if !cores.is_empty() {
        (sum_mhz / cores.len() as u64) as u32
    } else {
        0
    };

    CpuCoresTelemetry {
        logical_cores: actual_cores as u32,
        avg_load_pct: avg_load,
        avg_mhz,
        cores,
    }
}

// ---------------------------------------------------------------------------
// 2. Per-Process GPU Engine % Breakdown (PDH \GPU Engine(*)\Utilization Percentage)
// ---------------------------------------------------------------------------

struct PdhGpuState {
    query: Handle,
    counter: Handle,
    primed: bool,
    last_map: HashMap<u32, f64>,
    last_sample: Option<Instant>,
}
unsafe impl Send for PdhGpuState {}

static PDH_GPU_STATE: Mutex<Option<PdhGpuState>> = Mutex::new(None);

pub fn read_per_process_gpu_pct() -> HashMap<u32, f64> {
    let mut guard = PDH_GPU_STATE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(st) = guard.as_ref()
        && let Some(ts) = st.last_sample
        && ts.elapsed() < Duration::from_millis(1800)
    {
        return st.last_map.clone();
    }

    if guard.is_none() {
        let mut query: Handle = null_mut();
        let mut counter: Handle = null_mut();
        let path = to_wide_null(r"\GPU Engine(*)\Utilization Percentage");
        unsafe {
            if PdhOpenQueryW(null(), 0, &mut query) == 0 {
                if PdhAddEnglishCounterW(query, path.as_ptr(), 0, &mut counter) == 0 {
                    let _ = PdhCollectQueryData(query);
                    *guard = Some(PdhGpuState {
                        query,
                        counter,
                        primed: true,
                        last_map: HashMap::new(),
                        last_sample: Some(Instant::now()),
                    });
                } else {
                    PdhCloseQuery(query);
                }
            }
        }
        return HashMap::new();
    }

    let Some(st) = guard.as_mut() else {
        return HashMap::new();
    };
    if !st.primed {
        return HashMap::new();
    }

    let mut map: HashMap<u32, f64> = HashMap::new();
    unsafe {
        if PdhCollectQueryData(st.query) == 0 {
            let mut buf_size: u32 = 0;
            let mut item_count: u32 = 0;
            let _ = PdhGetFormattedCounterArrayW(
                st.counter,
                PDH_FMT_DOUBLE,
                &mut buf_size,
                &mut item_count,
                null_mut(),
            );
            if buf_size > 0 && buf_size < 4 * 1024 * 1024 && item_count > 0 {
                let mut raw = vec![0u8; buf_size as usize];
                if PdhGetFormattedCounterArrayW(
                    st.counter,
                    PDH_FMT_DOUBLE,
                    &mut buf_size,
                    &mut item_count,
                    raw.as_mut_ptr() as *mut PdhFmtCounterValueItemW,
                ) == 0
                {
                    let items = std::slice::from_raw_parts(
                        raw.as_ptr() as *const PdhFmtCounterValueItemW,
                        item_count as usize,
                    );
                    for item in items {
                        if item.fmt_value.c_status == 0 && !item.sz_name.is_null() {
                            let val = item.fmt_value.double_value;
                            if val.is_finite() && val > 0.05 {
                                let name = wide_ptr_to_string(item.sz_name);
                                if let Some(pid) = parse_pid_from_gpu_instance(&name) {
                                    let entry = map.entry(pid).or_insert(0.0);
                                    *entry = (*entry + val).min(100.0);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    for v in map.values_mut() {
        *v = (*v * 10.0).round() / 10.0;
    }
    st.last_map = map.clone();
    st.last_sample = Some(Instant::now());
    map
}

fn parse_pid_from_gpu_instance(name: &str) -> Option<u32> {
    let rest = name.strip_prefix("pid_")?;
    let end = rest.find('_').unwrap_or(rest.len());
    rest[..end].parse::<u32>().ok()
}

// ---------------------------------------------------------------------------
// 3. Logical Drive Space Rings (C:, D:, E:)
// ---------------------------------------------------------------------------

pub fn read_logical_drives() -> Vec<LogicalDriveInfo> {
    let mut buf = vec![0u16; 512];
    let len = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) } as usize;
    if len == 0 {
        return Vec::new();
    }

    let mut drives = Vec::new();
    let mut start = 0usize;
    while start < len {
        let mut end = start;
        while end < len && buf[end] != 0 {
            end += 1;
        }
        if end == start {
            break;
        }
        let root_w = &buf[start..=end];
        let root_str = from_wide_slice(root_w);
        let dtype = unsafe { GetDriveTypeW(root_w.as_ptr()) };
        // 3 = DRIVE_FIXED, 2 = DRIVE_REMOVABLE
        if dtype == 3 || dtype == 2 {
            let mut free_avail: u64 = 0;
            let mut total: u64 = 0;
            let mut total_free: u64 = 0;
            if unsafe {
                GetDiskFreeSpaceExW(
                    root_w.as_ptr(),
                    &mut free_avail,
                    &mut total,
                    &mut total_free,
                )
            } != 0
                && total > 0
            {
                let mut vol_name = [0u16; 128];
                let _ = unsafe {
                    GetVolumeInformationW(
                        root_w.as_ptr(),
                        vol_name.as_mut_ptr(),
                        vol_name.len() as u32,
                        null_mut(),
                        null_mut(),
                        null_mut(),
                        null_mut(),
                        0,
                    )
                };
                let label = from_wide_slice(&vol_name);
                let used = total.saturating_sub(total_free);
                let used_pct = ((used as f64 / total as f64) * 1000.0).round() / 10.0;
                let free_gb = total_free as f64 / (1024.0 * 1024.0 * 1024.0);
                let letter = root_str.trim_end_matches('\\').to_string();
                drives.push(LogicalDriveInfo {
                    letter,
                    label: if label.is_empty() {
                        "Local Disk".to_string()
                    } else {
                        label
                    },
                    drive_type: if dtype == 3 {
                        "Fixed".to_string()
                    } else {
                        "Removable".to_string()
                    },
                    total_bytes: total,
                    free_bytes: total_free,
                    used_bytes: used,
                    used_pct,
                    low_space: free_gb < 15.0 || used_pct >= 90.0,
                });
            }
        }
        start = end + 1;
    }
    drives
}

// ---------------------------------------------------------------------------
// 4. SSD / NVMe SMART Health & Temperature Reader (IOCTL_STORAGE_QUERY_PROPERTY)
// ---------------------------------------------------------------------------

const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
const IOCTL_STORAGE_PREDICT_FAILURE: u32 = 0x002D_1100;

#[repr(C)]
struct StoragePropertyQuery {
    property_id: u32,
    query_type: u32,
    additional_parameters: [u8; 1],
}

#[repr(C)]
struct StorageDeviceDescriptorHeader {
    version: u32,
    size: u32,
    device_type: u8,
    device_type_modifier: u8,
    removable_media: u8,
    command_queueing: u8,
    vendor_id_offset: u32,
    product_id_offset: u32,
    product_revision_offset: u32,
    serial_number_offset: u32,
    bus_type: u32,
    raw_properties_length: u32,
}

#[repr(C)]
struct DeviceSeekPenaltyDescriptor {
    version: u32,
    size: u32,
    incurs_seek_penalty: u8,
}

#[repr(C)]
struct DeviceTrimDescriptor {
    version: u32,
    size: u32,
    trim_enabled: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct StorageTemperatureInfo {
    index: u16,
    temperature: i16,
    over_threshold: i16,
    under_threshold: i16,
    over_threshold_changeable: u8,
    under_threshold_changeable: u8,
    event_generated: u8,
    _reserved0: u8,
    _reserved1: u32,
}

#[repr(C)]
struct StorageTemperatureDataDescriptor {
    version: u32,
    size: u32,
    critical_temperature: i16,
    warning_temperature: i16,
    info_count: u16,
    _reserved0: [u8; 2],
    _reserved1: [u32; 2],
    temperature_info: [StorageTemperatureInfo; 1],
}

#[repr(C)]
struct StoragePredictFailure {
    predict_failure: u32,
    vendor_specific: [u8; 512],
}

fn cstr_at(buf: &[u8], offset: u32) -> String {
    let off = offset as usize;
    if off == 0 || off >= buf.len() {
        return String::new();
    }
    let slice = &buf[off..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).trim().to_string()
}

fn bus_type_name(code: u32) -> &'static str {
    match code {
        1 => "SCSI",
        3 => "ATA",
        7 => "USB",
        8 => "RAID",
        11 => "SATA",
        14 => "Virtual",
        17 => "NVMe",
        _ => "Storage",
    }
}

pub fn read_smart_disks() -> Vec<SmartDiskInfo> {
    let mut disks = Vec::new();
    for idx in 0..8u32 {
        let path = format!(r"\\.\PhysicalDrive{idx}");
        let w = to_wide_null(&path);
        // Try read-write/read access first, fallback to metadata-only (0) if non-admin
        let mut h = unsafe {
            CreateFileW(
                w.as_ptr(),
                0x8000_0000, // GENERIC_READ
                0x0000_0003, // FILE_SHARE_READ | FILE_SHARE_WRITE
                null(),
                3, // OPEN_EXISTING
                0,
                null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            h = unsafe {
                CreateFileW(
                    w.as_ptr(),
                    0,
                    0x0000_0003,
                    null(),
                    3,
                    0,
                    null_mut(),
                )
            };
        }
        if h == INVALID_HANDLE_VALUE {
            continue;
        }
        let _guard = OwnedHandle(h);

        // 1. StorageDeviceProperty (id = 0)
        let mut model = format!("PhysicalDrive{idx}");
        let mut bus_type = "Storage".to_string();
        let mut dev_buf = vec![0u8; 1024];
        let mut returned: u32 = 0;
        let query_dev = StoragePropertyQuery {
            property_id: 0,
            query_type: 0,
            additional_parameters: [0],
        };
        if unsafe {
            DeviceIoControl(
                h,
                IOCTL_STORAGE_QUERY_PROPERTY,
                &query_dev as *const _ as *const c_void,
                size_of::<StoragePropertyQuery>() as u32,
                dev_buf.as_mut_ptr() as *mut c_void,
                dev_buf.len() as u32,
                &mut returned,
                null_mut(),
            )
        } != 0
            && returned as usize >= size_of::<StorageDeviceDescriptorHeader>()
        {
            let hdr = unsafe { &*(dev_buf.as_ptr() as *const StorageDeviceDescriptorHeader) };
            let vendor = cstr_at(&dev_buf, hdr.vendor_id_offset);
            let product = cstr_at(&dev_buf, hdr.product_id_offset);
            let combined = format!("{vendor} {product}").trim().to_string();
            if !combined.is_empty() {
                model = combined;
            }
            bus_type = bus_type_name(hdr.bus_type).to_string();
        }

        // 2. Seek penalty -> SSD vs HDD (id = 7)
        let mut solid_state = bus_type == "NVMe";
        let query_seek = StoragePropertyQuery {
            property_id: 7,
            query_type: 0,
            additional_parameters: [0],
        };
        let mut seek_desc: DeviceSeekPenaltyDescriptor = unsafe { zeroed() };
        if unsafe {
            DeviceIoControl(
                h,
                IOCTL_STORAGE_QUERY_PROPERTY,
                &query_seek as *const _ as *const c_void,
                size_of::<StoragePropertyQuery>() as u32,
                &mut seek_desc as *mut _ as *mut c_void,
                size_of::<DeviceSeekPenaltyDescriptor>() as u32,
                &mut returned,
                null_mut(),
            )
        } != 0
        {
            solid_state = seek_desc.incurs_seek_penalty == 0;
        }

        // 3. TRIM enabled (id = 8)
        let mut trim_enabled = None;
        let query_trim = StoragePropertyQuery {
            property_id: 8,
            query_type: 0,
            additional_parameters: [0],
        };
        let mut trim_desc: DeviceTrimDescriptor = unsafe { zeroed() };
        if unsafe {
            DeviceIoControl(
                h,
                IOCTL_STORAGE_QUERY_PROPERTY,
                &query_trim as *const _ as *const c_void,
                size_of::<StoragePropertyQuery>() as u32,
                &mut trim_desc as *mut _ as *mut c_void,
                size_of::<DeviceTrimDescriptor>() as u32,
                &mut returned,
                null_mut(),
            )
        } != 0
        {
            trim_enabled = Some(trim_desc.trim_enabled != 0);
        }

        // 4. Native Windows 10/11 StorageDeviceTemperatureProperty (id = 50)
        let mut temp_c = None;
        let mut temp_threshold_c = None;
        let query_temp = StoragePropertyQuery {
            property_id: 50,
            query_type: 0,
            additional_parameters: [0],
        };
        let mut temp_buf = vec![0u8; 512];
        if unsafe {
            DeviceIoControl(
                h,
                IOCTL_STORAGE_QUERY_PROPERTY,
                &query_temp as *const _ as *const c_void,
                size_of::<StoragePropertyQuery>() as u32,
                temp_buf.as_mut_ptr() as *mut c_void,
                temp_buf.len() as u32,
                &mut returned,
                null_mut(),
            )
        } != 0
            && returned as usize >= size_of::<StorageTemperatureDataDescriptor>()
        {
            let desc = unsafe { &*(temp_buf.as_ptr() as *const StorageTemperatureDataDescriptor) };
            if desc.info_count > 0 {
                let t = desc.temperature_info[0].temperature as i32;
                if (1..=120).contains(&t) {
                    temp_c = Some(t);
                }
            }
            if desc.warning_temperature > 0 && desc.warning_temperature < 130 {
                temp_threshold_c = Some(desc.warning_temperature as i32);
            } else if desc.critical_temperature > 0 && desc.critical_temperature < 130 {
                temp_threshold_c = Some(desc.critical_temperature as i32);
            }
        }

        // 5. SMART Predict Failure + Wear / Temp fallback
        let mut health_status = "Healthy".to_string();
        let mut wear_pct: Option<u8> = None;
        let mut pred: StoragePredictFailure = unsafe { zeroed() };
        if unsafe {
            DeviceIoControl(
                h,
                IOCTL_STORAGE_PREDICT_FAILURE,
                null(),
                0,
                &mut pred as *mut _ as *mut c_void,
                size_of::<StoragePredictFailure>() as u32,
                &mut returned,
                null_mut(),
            )
        } != 0
        {
            if pred.predict_failure != 0 {
                health_status = "Warning (SMART)".to_string();
            }
            // Parse standard ATA SMART 12-byte attributes starting at offset 2
            let data = &pred.vendor_specific;
            for slot in 0..30 {
                let off = 2 + slot * 12;
                if off + 12 > data.len() {
                    break;
                }
                let attr_id = data[off];
                let current_val = data[off + 3];
                let raw_lo = data[off + 5] as i32;
                if attr_id == 0 {
                    continue;
                }
                // 194 = Temperature Celsius, 190 = Airflow Temp
                if (attr_id == 194 || attr_id == 190) && temp_c.is_none() && (1..=110).contains(&raw_lo)
                {
                    temp_c = Some(raw_lo);
                }
                // 231 = SSD Life Left, 233 = Media Wearout Indicator, 177 = Wear Leveling Count
                if (attr_id == 231 || attr_id == 233 || attr_id == 177)
                    && wear_pct.is_none()
                    && current_val <= 100
                {
                    wear_pct = Some(100u8.saturating_sub(current_val));
                }
            }
        }

        if let (Some(t), Some(th)) = (temp_c, temp_threshold_c)
            && t >= th
        {
            health_status = "Hot".to_string();
        }

        disks.push(SmartDiskInfo {
            index: idx,
            model,
            bus_type,
            solid_state,
            trim_enabled,
            temp_c,
            temp_threshold_c,
            health_status,
            wear_pct,
        });
    }
    disks
}

// ---------------------------------------------------------------------------
// 5. CPU Package Power (Watt) via Windows RAPL / EMI (\Energy Meter(*)\Power)
// ---------------------------------------------------------------------------

struct PdhPowerState {
    query: Handle,
    counter: Handle,
    primed: bool,
}
unsafe impl Send for PdhPowerState {}

static PDH_POWER_STATE: Mutex<Option<PdhPowerState>> = Mutex::new(None);

pub fn read_cpu_power_rapl() -> CpuPowerInfo {
    let mut guard = PDH_POWER_STATE.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_none() {
        let mut query: Handle = null_mut();
        let mut counter: Handle = null_mut();
        let path = to_wide_null(r"\Energy Meter(*)\Power");
        unsafe {
            if PdhOpenQueryW(null(), 0, &mut query) == 0 {
                if PdhAddEnglishCounterW(query, path.as_ptr(), 0, &mut counter) == 0 {
                    let _ = PdhCollectQueryData(query);
                    *guard = Some(PdhPowerState {
                        query,
                        counter,
                        primed: true,
                    });
                } else {
                    PdhCloseQuery(query);
                }
            }
        }
    }

    let Some(st) = guard.as_ref() else {
        return CpuPowerInfo {
            available: false,
            source: "EMI/RAPL unavailable".to_string(),
            ..Default::default()
        };
    };
    if !st.primed {
        return CpuPowerInfo::default();
    }

    let mut info = CpuPowerInfo {
        source: "Windows EMI / RAPL".to_string(),
        ..Default::default()
    };

    unsafe {
        if PdhCollectQueryData(st.query) == 0 {
            let mut buf_size: u32 = 0;
            let mut item_count: u32 = 0;
            let _ = PdhGetFormattedCounterArrayW(
                st.counter,
                PDH_FMT_DOUBLE,
                &mut buf_size,
                &mut item_count,
                null_mut(),
            );
            if buf_size > 0 && buf_size < 1024 * 1024 && item_count > 0 {
                let mut raw = vec![0u8; buf_size as usize];
                if PdhGetFormattedCounterArrayW(
                    st.counter,
                    PDH_FMT_DOUBLE,
                    &mut buf_size,
                    &mut item_count,
                    raw.as_mut_ptr() as *mut PdhFmtCounterValueItemW,
                ) == 0
                {
                    let items = std::slice::from_raw_parts(
                        raw.as_ptr() as *const PdhFmtCounterValueItemW,
                        item_count as usize,
                    );
                    for item in items {
                        if item.fmt_value.c_status == 0 && !item.sz_name.is_null() {
                            let mw = item.fmt_value.double_value;
                            if mw.is_finite() && mw > 0.0 && mw < 500_000.0 {
                                let watts = ((mw / 1000.0) * 10.0).round() / 10.0;
                                let name = wide_ptr_to_string(item.sz_name).to_ascii_uppercase();
                                if name.contains("_PKG") || name == "CPU" {
                                    info.package_w = Some(watts);
                                    info.available = true;
                                } else if name.contains("_PP0") || name.contains("CORES") {
                                    info.cores_w = Some(watts);
                                    info.available = true;
                                } else if name.contains("_PP1") || name.contains("_GT") || name.contains("GPU") {
                                    info.graphics_w = Some(watts);
                                    info.available = true;
                                } else if name.contains("DRAM") || name.contains("MEM") {
                                    info.dram_w = Some(watts);
                                    info.available = true;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    info
}

// ---------------------------------------------------------------------------
// 6. Intel IGCL (ControlLib.dll) & AMD ADL (atiadlxx.dll) Native GPU Telemetry
// ---------------------------------------------------------------------------

#[repr(C)]
struct IgclInitArgs {
    size: u32,
    version: u8,
    app_version: u32,
    flags: u32,
    supported_version: u32,
    app_uid: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct IgclTelemetryItem {
    supported: u8,
    unit: u32,
    value_type: u32,
    value: f64,
}

#[repr(C)]
struct IgclPowerTelemetry {
    size: u32,
    version: u8,
    time_stamp: IgclTelemetryItem,
    gpu_energy_counter: IgclTelemetryItem,
    gpu_voltage: IgclTelemetryItem,
    gpu_current_clock_frequency: IgclTelemetryItem,
    gpu_current_temperature: IgclTelemetryItem,
    global_activity_counter: IgclTelemetryItem,
    render_compute_activity_counter: IgclTelemetryItem,
    media_activity_counter: IgclTelemetryItem,
    gpu_power_limited: u8,
    gpu_temperature_limited: u8,
    gpu_current_limited: u8,
    gpu_voltage_limited: u8,
    gpu_utilization_limited: u8,
    vram_energy_counter: IgclTelemetryItem,
    vram_voltage: IgclTelemetryItem,
    vram_current_clock_frequency: IgclTelemetryItem,
    vram_current_effective_frequency: IgclTelemetryItem,
    vram_read_bandwidth_counter: IgclTelemetryItem,
    vram_write_bandwidth_counter: IgclTelemetryItem,
    vram_current_temperature: IgclTelemetryItem,
    _pad: [u8; 256],
}

pub fn read_vendor_gpu_telemetry() -> VendorGpuTelemetry {
    if let Some(igcl) = try_read_intel_igcl() {
        return igcl;
    }
    if let Some(adl) = try_read_amd_adl() {
        return adl;
    }
    VendorGpuTelemetry {
        vendor: "Standard DXGI".to_string(),
        available: false,
        temp_c: None,
        clock_mhz: None,
        power_w: None,
        source: "IGCL/ADL not installed".to_string(),
    }
}

fn try_read_intel_igcl() -> Option<VendorGpuTelemetry> {
    let lib = LoadedLib::load("ControlLib.dll")?;
    unsafe {
        let ctl_init: extern "C" fn(*mut IgclInitArgs, *mut Handle) -> i32 =
            std::mem::transmute(lib.proc(b"ctlInit\0")?);
        let ctl_close: extern "C" fn(Handle) -> i32 =
            std::mem::transmute(lib.proc(b"ctlClose\0")?);
        let ctl_enum: extern "C" fn(Handle, *mut u32, *mut Handle) -> i32 =
            std::mem::transmute(lib.proc(b"ctlEnumerateDevices\0")?);
        let ctl_telem: extern "C" fn(Handle, *mut IgclPowerTelemetry) -> i32 =
            std::mem::transmute(lib.proc(b"ctlPowerTelemetryGet\0")?);

        let mut args = IgclInitArgs {
            size: size_of::<IgclInitArgs>() as u32,
            version: 0,
            app_version: 0x0001_0000, // CTL_MAKE_VERSION(1, 0)
            flags: 0,
            supported_version: 0,
            app_uid: [0x52414D46, 0x4F524745, 0x44424152, 0x59413031],
        };
        let mut api_handle: Handle = null_mut();
        if ctl_init(&mut args, &mut api_handle) != 0 || api_handle.is_null() {
            return None;
        }

        let mut count: u32 = 0;
        let mut result = None;
        if ctl_enum(api_handle, &mut count, null_mut()) == 0 && count > 0 {
            let mut devs = vec![null_mut(); count.min(8) as usize];
            let mut n = devs.len() as u32;
            if ctl_enum(api_handle, &mut n, devs.as_mut_ptr()) == 0 && n > 0 {
                let mut tel: IgclPowerTelemetry = zeroed();
                tel.size = size_of::<IgclPowerTelemetry>() as u32;
                tel.version = 0;
                if ctl_telem(devs[0], &mut tel) == 0 {
                    let temp_c = if tel.gpu_current_temperature.supported != 0
                        && tel.gpu_current_temperature.value > 0.0
                        && tel.gpu_current_temperature.value < 130.0
                    {
                        Some((tel.gpu_current_temperature.value * 10.0).round() / 10.0)
                    } else {
                        None
                    };
                    let clock_mhz = if tel.gpu_current_clock_frequency.supported != 0
                        && tel.gpu_current_clock_frequency.value > 0.0
                        && tel.gpu_current_clock_frequency.value < 10_000.0
                    {
                        Some(tel.gpu_current_clock_frequency.value.round() as u32)
                    } else {
                        None
                    };
                    if temp_c.is_some() || clock_mhz.is_some() {
                        result = Some(VendorGpuTelemetry {
                            vendor: "Intel".to_string(),
                            available: true,
                            temp_c,
                            clock_mhz,
                            power_w: None,
                            source: "Intel IGCL (ControlLib.dll)".to_string(),
                        });
                    }
                }
            }
        }
        let _ = ctl_close(api_handle);
        result
    }
}

#[repr(C)]
struct AdlTemperature {
    size: i32,
    temperature: i32, // millidegrees Celsius
}

unsafe extern "C" fn adl_malloc(size: i32) -> *mut c_void {
    if size <= 0 {
        return null_mut();
    }
    let layout = std::alloc::Layout::from_size_align(size as usize, 8).unwrap();
    unsafe { std::alloc::alloc_zeroed(layout) as *mut c_void }
}

fn try_read_amd_adl() -> Option<VendorGpuTelemetry> {
    let lib = LoadedLib::load("atiadlxx.dll")?;
    unsafe {
        let create: extern "C" fn(unsafe extern "C" fn(i32) -> *mut c_void, i32) -> i32 =
            std::mem::transmute(lib.proc(b"ADL_Main_Control_Create\0")?);
        let destroy: extern "C" fn() -> i32 =
            std::mem::transmute(lib.proc(b"ADL_Main_Control_Destroy\0")?);
        let get_temp: extern "C" fn(i32, i32, *mut AdlTemperature) -> i32 =
            std::mem::transmute(lib.proc(b"ADL_Overdrive5_Temperature_Get\0")?);

        if create(adl_malloc, 1) != 0 {
            return None;
        }
        let mut t = AdlTemperature {
            size: size_of::<AdlTemperature>() as i32,
            temperature: 0,
        };
        let mut out = None;
        if get_temp(0, 0, &mut t) == 0 && t.temperature > 0 {
            let deg = (t.temperature as f64 / 1000.0 * 10.0).round() / 10.0;
            if (5.0..=125.0).contains(&deg) {
                out = Some(VendorGpuTelemetry {
                    vendor: "AMD".to_string(),
                    available: true,
                    temp_c: Some(deg),
                    clock_mhz: None,
                    power_w: None,
                    source: "AMD ADL (atiadlxx.dll)".to_string(),
                });
            }
        }
        let _ = destroy();
        out
    }
}

// ---------------------------------------------------------------------------
// 7. Live Internet Latency / Ping Monitor (Native IcmpSendEcho)
// ---------------------------------------------------------------------------

#[repr(C)]
struct IcmpEchoReply {
    address: u32,
    status: u32,
    round_trip_time: u32,
    data_size: u16,
    reserved: u16,
    data: *mut c_void,
    options_ttl: u8,
    options_tos: u8,
    options_flags: u8,
    options_size: u8,
    options_data: *mut u8,
}

static PING_HISTORY: Mutex<Vec<u32>> = Mutex::new(Vec::new());

pub fn measure_ping_icmp(host_str: &str) -> PingTelemetry {
    let ip: Ipv4Addr = host_str.parse().unwrap_or(Ipv4Addr::new(1, 1, 1, 1));
    let dest_addr = u32::from_ne_bytes(ip.octets());

    let h = unsafe { IcmpCreateFile() };
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return PingTelemetry {
            host: ip.to_string(),
            ok: false,
            rtt_ms: None,
            jitter_ms: None,
            status: "offline".to_string(),
        };
    }

    let payload = b"RAMForgePing";
    let mut reply_buf = vec![0u8; size_of::<IcmpEchoReply>() + payload.len() + 32];
    let count = unsafe {
        IcmpSendEcho(
            h,
            dest_addr,
            payload.as_ptr() as *const c_void,
            payload.len() as u16,
            null(),
            reply_buf.as_mut_ptr() as *mut c_void,
            reply_buf.len() as u32,
            650,
        )
    };
    unsafe {
        IcmpCloseHandle(h);
    }

    if count == 0 {
        return PingTelemetry {
            host: ip.to_string(),
            ok: false,
            rtt_ms: None,
            jitter_ms: None,
            status: "offline".to_string(),
        };
    }

    let reply = unsafe { &*(reply_buf.as_ptr() as *const IcmpEchoReply) };
    if reply.status != 0 {
        return PingTelemetry {
            host: ip.to_string(),
            ok: false,
            rtt_ms: None,
            jitter_ms: None,
            status: "offline".to_string(),
        };
    }

    let rtt = reply.round_trip_time;
    let jitter = {
        let mut hist = PING_HISTORY.lock().unwrap_or_else(|e| e.into_inner());
        hist.push(rtt);
        if hist.len() > 6 {
            hist.remove(0);
        }
        if hist.len() >= 2 {
            let min = *hist.iter().min().unwrap_or(&rtt);
            let max = *hist.iter().max().unwrap_or(&rtt);
            Some(max.saturating_sub(min))
        } else {
            Some(0)
        }
    };

    let status = if rtt <= 45 {
        "good"
    } else if rtt <= 110 {
        "warn"
    } else {
        "high"
    };

    PingTelemetry {
        host: ip.to_string(),
        ok: true,
        rtt_ms: Some(rtt),
        jitter_ms: jitter,
        status: status.to_string(),
    }
}

// ---------------------------------------------------------------------------
// 8. TCP Connections Table & One-Click TCP Connection Killer (SetTcpEntry)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy)]
struct MibTcpRowOwnerPid {
    state: u32,
    local_addr: u32,
    local_port: u32,
    remote_addr: u32,
    remote_port: u32,
    owning_pid: u32,
}

#[repr(C)]
struct MibTcpRow {
    state: u32,
    local_addr: u32,
    local_port: u32,
    remote_addr: u32,
    remote_port: u32,
}

fn tcp_state_label(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "OTHER",
    }
}

pub fn list_tcp_connections(proc_names: &HashMap<u32, String>) -> Vec<TcpConnectionEntry> {
    const AF_INET: u32 = 2;
    const TCP_TABLE_OWNER_PID_ALL: u32 = 5;

    let mut size: u32 = 0;
    let _ = unsafe { GetExtendedTcpTable(null_mut(), &mut size, 0, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) };
    if size == 0 || size > 32 * 1024 * 1024 {
        return Vec::new();
    }
    let mut buf = vec![0u8; size as usize + 4096];
    let mut buf_len = buf.len() as u32;
    if unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut buf_len,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    } != 0
    {
        return Vec::new();
    }

    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let max_fit = (buf.len().saturating_sub(4)) / size_of::<MibTcpRowOwnerPid>();
    let n = count.min(max_fit);

    let mut out = Vec::with_capacity(n.min(400));
    let rows = unsafe {
        std::slice::from_raw_parts(buf.as_ptr().add(4) as *const MibTcpRowOwnerPid, n)
    };
    for r in rows {
        // Prioritize ESTABLISHED / LISTEN / CLOSE_WAIT
        let l_ip = Ipv4Addr::from(r.local_addr.to_ne_bytes()).to_string();
        let r_ip = Ipv4Addr::from(r.remote_addr.to_ne_bytes()).to_string();
        let l_port = u16::from_be(r.local_port as u16);
        let r_port = u16::from_be(r.remote_port as u16);
        let pname = proc_names
            .get(&r.owning_pid)
            .cloned()
            .unwrap_or_else(|| format!("PID {}", r.owning_pid));
        out.push(TcpConnectionEntry {
            pid: r.owning_pid,
            process_name: pname,
            local_ip: l_ip,
            local_port: l_port,
            remote_ip: r_ip,
            remote_port: r_port,
            state: tcp_state_label(r.state).to_string(),
        });
    }
    out.sort_by(|a, b| {
        let rank = |s: &str| match s {
            "ESTABLISHED" => 0,
            "LISTEN" => 1,
            _ => 2,
        };
        rank(&a.state)
            .cmp(&rank(&b.state))
            .then_with(|| a.local_port.cmp(&b.local_port))
    });
    out.truncate(300);
    out
}

pub fn kill_tcp_connection(
    local_ip: &str,
    local_port: u16,
    remote_ip: &str,
    remote_port: u16,
) -> Result<String, String> {
    const MIB_TCP_STATE_DELETE_TCB: u32 = 12;
    let l_ip: Ipv4Addr = local_ip
        .parse()
        .map_err(|_| format!("Invalid local IP: {local_ip}"))?;
    let r_ip: Ipv4Addr = remote_ip
        .parse()
        .map_err(|_| format!("Invalid remote IP: {remote_ip}"))?;

    let row = MibTcpRow {
        state: MIB_TCP_STATE_DELETE_TCB,
        local_addr: u32::from_ne_bytes(l_ip.octets()),
        local_port: u32::from(local_port.to_be()),
        remote_addr: u32::from_ne_bytes(r_ip.octets()),
        remote_port: u32::from(remote_port.to_be()),
    };

    let rc = unsafe { SetTcpEntry(&row) };
    if rc == 0 {
        Ok(format!(
            "Disconnected {local_ip}:{local_port} -> {remote_ip}:{remote_port}"
        ))
    } else {
        Err(format!(
            "SetTcpEntry failed (Win32 error {rc}; Admin required & only ESTABLISHED IPv4 sockets can be dropped)"
        ))
    }
}

// ---------------------------------------------------------------------------
// 9. "Who's Locking This File?" (Restart Manager API - rstrtmgr.dll)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy)]
struct RmUniqueProcess {
    dw_process_id: u32,
    process_start_time_low: u32,
    process_start_time_high: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RmProcessInfo {
    process: RmUniqueProcess,
    str_app_name: [u16; 256],
    str_service_short_name: [u16; 64],
    application_type: u32,
    app_status: u32,
    ts_session_id: u32,
    b_restartable: i32,
}

fn rm_app_type(t: u32) -> &'static str {
    match t {
        1 => "Window",
        2 => "App",
        3 => "Service",
        4 => "Explorer",
        5 => "Console",
        1000 => "Critical",
        _ => "Process",
    }
}

pub fn find_file_lockers(target_path: &str) -> FileLockReport {
    let cleaned = target_path.trim().trim_matches('"');
    if cleaned.is_empty() {
        return FileLockReport {
            ok: false,
            target: String::new(),
            detail: "Masukkan path file atau folder terlebih dahulu.".to_string(),
            ..Default::default()
        };
    }

    let path = Path::new(cleaned);
    if !path.exists() {
        return FileLockReport {
            ok: false,
            target: cleaned.to_string(),
            detail: format!("Path tidak ditemukan: {cleaned}"),
            ..Default::default()
        };
    }

    let mut files = Vec::new();
    if path.is_file() {
        files.push(path.to_path_buf());
    } else if path.is_dir() {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut stack = vec![path.to_path_buf()];
        while let Some(dir) = stack.pop() {
            if files.len() >= 400 || Instant::now() > deadline {
                break;
            }
            if let Ok(rd) = fs::read_dir(&dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_file() {
                        files.push(p);
                        if files.len() >= 400 {
                            break;
                        }
                    } else if p.is_dir() && stack.len() < 64 {
                        stack.push(p);
                    }
                }
            }
        }
    }

    if files.is_empty() {
        return FileLockReport {
            ok: true,
            target: cleaned.to_string(),
            files_checked: 0,
            lockers: Vec::new(),
            detail: "Folder kosong / tidak ada file yang terkunci.".to_string(),
        };
    }

    let Some(lib) = LoadedLib::load("rstrtmgr.dll") else {
        return FileLockReport {
            ok: false,
            target: cleaned.to_string(),
            detail: "rstrtmgr.dll tidak tersedia di sistem ini.".to_string(),
            ..Default::default()
        };
    };

    unsafe {
        let Some(p_start) = lib.proc(b"RmStartSession\0") else {
            return FileLockReport::default();
        };
        let Some(p_reg) = lib.proc(b"RmRegisterResources\0") else {
            return FileLockReport::default();
        };
        let Some(p_list) = lib.proc(b"RmGetList\0") else {
            return FileLockReport::default();
        };
        let Some(p_end) = lib.proc(b"RmEndSession\0") else {
            return FileLockReport::default();
        };

        let rm_start: extern "system" fn(*mut u32, u32, *mut u16) -> u32 = std::mem::transmute(p_start);
        let rm_reg: extern "system" fn(u32, u32, *const *const u16, u32, *const c_void, u32, *const *const u16) -> u32 = std::mem::transmute(p_reg);
        let rm_list: extern "system" fn(u32, *mut u32, *mut u32, *mut RmProcessInfo, *mut u32) -> u32 = std::mem::transmute(p_list);
        let rm_end: extern "system" fn(u32) -> u32 = std::mem::transmute(p_end);

        let mut session: u32 = 0;
        let mut key = [0u16; 64];
        if rm_start(&mut session, 0, key.as_mut_ptr()) != 0 {
            return FileLockReport {
                ok: false,
                target: cleaned.to_string(),
                detail: "Gagal memulai Restart Manager session.".to_string(),
                ..Default::default()
            };
        }

        let wide_paths: Vec<Vec<u16>> = files
            .iter()
            .map(|p| to_wide_null(&p.to_string_lossy()))
            .collect();
        let ptrs: Vec<*const u16> = wide_paths.iter().map(|w| w.as_ptr()).collect();

        let _ = rm_reg(session, ptrs.len() as u32, ptrs.as_ptr(), 0, null(), 0, null());

        let mut needed: u32 = 0;
        let mut count: u32 = 0;
        let mut reasons: u32 = 0;
        let _ = rm_list(session, &mut needed, &mut count, null_mut(), &mut reasons);

        let mut lockers = Vec::new();
        if needed > 0 {
            let mut infos = vec![zeroed::<RmProcessInfo>(); needed as usize];
            count = needed;
            if rm_list(session, &mut needed, &mut count, infos.as_mut_ptr(), &mut reasons) == 0 {
                for info in infos.iter().take(count as usize) {
                    let ft = ((info.process.process_start_time_high as u64) << 32)
                        | (info.process.process_start_time_low as u64);
                    let create_time_ms = filetime_to_unix_ms(ft);
                    lockers.push(FileLockerEntry {
                        pid: info.process.dw_process_id,
                        create_time_ms,
                        app_name: from_wide_slice(&info.str_app_name),
                        service_name: from_wide_slice(&info.str_service_short_name),
                        kind: rm_app_type(info.application_type).to_string(),
                    });
                }
            }
        }

        let _ = rm_end(session);

        let detail = if lockers.is_empty() {
            format!("Aman — tidak ada proses yang mengunci ({} file dicek).", files.len())
        } else {
            format!("Ditemukan {} proses yang mengunci target.", lockers.len())
        };

        FileLockReport {
            ok: true,
            target: cleaned.to_string(),
            files_checked: files.len(),
            lockers,
            detail,
        }
    }
}

pub fn filetime_to_unix_ms(ft_100ns: u64) -> u64 {
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    ft_100ns.saturating_sub(EPOCH_DIFF_100NS) / 10_000
}

// ---------------------------------------------------------------------------
// 10. Windows Update, Delivery Optimization & WinSxS Temp Cleaner
// ---------------------------------------------------------------------------

fn purge_dir_contents(dir: &Path) -> (u64, usize) {
    let mut freed = 0u64;
    let mut count = 0usize;
    let Ok(rd) = fs::read_dir(dir) else {
        return (0, 0);
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_file() {
            let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
            if fs::remove_file(&p).is_ok() {
                freed = freed.saturating_add(sz);
                count += 1;
            }
        } else if p.is_dir() {
            let (sub_f, sub_c) = purge_dir_contents(&p);
            freed = freed.saturating_add(sub_f);
            count += sub_c;
            let _ = fs::remove_dir(&p);
        }
    }
    (freed, count)
}

pub fn clean_windows_temp(include_winsxs: bool) -> WindowsTempCleanResult {
    let mut freed_bytes = 0u64;
    let mut files_removed = 0usize;
    let mut categories = Vec::new();

    let mut targets: Vec<(&str, PathBuf)> = vec![
        (
            "Windows Update Download",
            PathBuf::from(r"C:\Windows\SoftwareDistribution\Download"),
        ),
        (
            "Delivery Optimization Cache",
            PathBuf::from(r"C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache"),
        ),
        ("Windows Temp", PathBuf::from(r"C:\Windows\Temp")),
    ];
    if let Ok(temp) = std::env::var("TEMP")
        && !temp.is_empty()
    {
        targets.push(("User Temp", PathBuf::from(temp)));
    }

    for (label, dir) in targets {
        if dir.exists() {
            let (f, c) = purge_dir_contents(&dir);
            if c > 0 {
                freed_bytes = freed_bytes.saturating_add(f);
                files_removed += c;
                categories.push(format!("{label} ({c} files)"));
            }
        }
    }

    if include_winsxs {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if let Ok(mut child) = std::process::Command::new("dism.exe")
            .args(["/Online", "/Cleanup-Image", "/StartComponentCleanup"])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
        {
            // Spawned asynchronously so UI never hangs for 2+ minutes
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            categories.push("WinSxS DISM Cleanup (running in background)".to_string());
        }
    }

    let mb = freed_bytes as f64 / (1024.0 * 1024.0);
    let detail = if files_removed > 0 || include_winsxs {
        format!("Cleaned {files_removed} files ({mb:.1} MB reclaimed).")
    } else {
        "Temp & Update caches sudah bersih (atau sedang dipakai OS).".to_string()
    };

    WindowsTempCleanResult {
        ok: true,
        freed_bytes,
        files_removed,
        categories,
        detail,
    }
}

// ---------------------------------------------------------------------------
// 11. Scheduled Tasks (Logon/Boot XML) & MSIX/UWP Packaged Startup Scanner
// ---------------------------------------------------------------------------

pub fn scan_scheduled_and_packaged_startup() -> Vec<StartupAppEntry> {
    let mut entries = Vec::new();
    scan_scheduled_tasks_dir(&mut entries);
    scan_msix_packaged_startup(&mut entries);
    entries
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    Some(rest[..end].trim().to_string())
}

fn scan_scheduled_tasks_dir(out: &mut Vec<StartupAppEntry>) {
    let root = Path::new(r"C:\Windows\System32\Tasks");
    if !root.exists() {
        return;
    }
    let mut stack = vec![root.to_path_buf()];
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        if visited >= 180 || out.len() >= 80 {
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let fname = entry.file_name().to_string_lossy().to_string();
            if p.is_dir() {
                // Skip built-in Microsoft OS folder to surface user/3rd-party/ghost tasks cleanly
                if fname.eq_ignore_ascii_case("Microsoft") && dir == root {
                    continue;
                }
                stack.push(p);
                continue;
            }
            visited += 1;
            let Ok(bytes) = fs::read(&p) else {
                continue;
            };
            // Scheduled Task XML files are UTF-16LE with BOM or UTF-8
            let xml = if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
                let u16s: Vec<u16> = bytes[2..]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&u16s)
            } else {
                String::from_utf8_lossy(&bytes).into_owned()
            };

            let has_logon_or_boot =
                xml.contains("<LogonTrigger") || xml.contains("<BootTrigger");
            if !has_logon_or_boot {
                continue;
            }
            let Some(cmd) = extract_xml_tag(&xml, "Command") else {
                continue;
            };
            let args = extract_xml_tag(&xml, "Arguments").unwrap_or_default();
            let enabled = extract_xml_tag(&xml, "Enabled")
                .map(|v| !v.eq_ignore_ascii_case("false"))
                .unwrap_or(true);

            let full_cmd = if args.is_empty() {
                cmd.clone()
            } else {
                format!("{cmd} {args}")
            };
            let exe_path = cmd.trim().trim_matches('"').to_string();
            let exe_name = Path::new(&exe_path)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| fname.clone());
            let file_exists = Path::new(&exe_path).exists();
            let file_size_bytes = fs::metadata(&exe_path).map(|m| m.len()).unwrap_or(0);

            let rel_task = p
                .strip_prefix(root)
                .map(|r| format!("\\{}", r.to_string_lossy()))
                .unwrap_or_else(|_| format!("\\{fname}"));
            out.push(StartupAppEntry {
                id: format!("sched:{rel_task}"),
                name: rel_task,
                command: full_cmd,
                exe_path,
                exe_name,
                location: "Task Scheduler (Logon/Boot)".to_string(),
                registry_key: p.to_string_lossy().into_owned(),
                source_kind: "scheduled_task".to_string(),
                enabled,
                file_exists,
                file_size_bytes,
                modified_str: String::new(),
                running: false,
                pids: Vec::new(),
                working_set: 0,
                private_bytes: 0,
                handle_count: 0,
                tcp_count: 0,
                impact: "Medium".to_string(),
                signature_status: "Scheduled Task".to_string(),
                icon_data_uri: String::new(),
            });
        }
    }
}

fn scan_msix_packaged_startup(out: &mut Vec<StartupAppEntry>) {
    const HKEY_CURRENT_USER: Handle = 0x8000_0001usize as Handle;
    const KEY_READ: u32 = 0x20019;
    let base = to_wide_null(
        r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData",
    );
    let mut h_base: Handle = null_mut();
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, base.as_ptr(), 0, KEY_READ, &mut h_base) } != 0 {
        return;
    }

    let mut idx = 0u32;
    let mut name_buf = [0u16; 256];
    loop {
        let mut name_len = name_buf.len() as u32;
        if unsafe {
            RegEnumKeyExW(
                h_base,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        } != 0
        {
            break;
        }
        idx += 1;
        let pkg_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let sub_path = to_wide_null(&format!("{pkg_name}\\StartupTask"));
        let mut h_sub: Handle = null_mut();
        if unsafe { RegOpenKeyExW(h_base, sub_path.as_ptr(), 0, KEY_READ, &mut h_sub) } == 0 {
            let mut state_val: u32 = 0;
            let mut state_sz = size_of::<u32>() as u32;
            let state_name = to_wide_null("State");
            let ok = unsafe {
                RegQueryValueExW(
                    h_sub,
                    state_name.as_ptr(),
                    null_mut(),
                    null_mut(),
                    &mut state_val as *mut u32 as *mut u8,
                    &mut state_sz,
                )
            } == 0;
            unsafe { RegCloseKey(h_sub) };

            if ok {
                // MSIX StartupTask State: 2 = Enabled, 4 = EnabledByPolicy, 0/1/3 = Disabled
                let enabled = state_val == 2 || state_val == 4;
                let short_name = pkg_name.split('_').next().unwrap_or(&pkg_name).to_string();
                out.push(StartupAppEntry {
                    id: format!("msix:{pkg_name}"),
                    name: short_name.clone(),
                    command: format!("MSIX Packaged App ({pkg_name})"),
                    exe_path: String::new(),
                    exe_name: short_name,
                    location: "MSIX / UWP Startup".to_string(),
                    registry_key: format!("HKCU\\...\\SystemAppData\\{pkg_name}\\StartupTask"),
                    source_kind: "msix_packaged".to_string(),
                    enabled,
                    file_exists: true,
                    file_size_bytes: 0,
                    modified_str: String::new(),
                    running: false,
                    pids: Vec::new(),
                    working_set: 0,
                    private_bytes: 0,
                    handle_count: 0,
                    tcp_count: 0,
                    impact: "Low".to_string(),
                    signature_status: "MSIX Store Package".to_string(),
                    icon_data_uri: String::new(),
                });
            }
        }
    }
    unsafe { RegCloseKey(h_base) };
}

pub fn set_msix_startup_enabled(name: &str, enable: bool) -> Result<String, String> {
    const HKEY_CURRENT_USER: Handle = 0x8000_0001usize as Handle;
    const KEY_READ: u32 = 0x20019;
    const KEY_SET_VALUE: u32 = 0x0002;
    const REG_DWORD: u32 = 4;

    let base = to_wide_null(
        r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData",
    );
    let mut h_base: Handle = null_mut();
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, base.as_ptr(), 0, KEY_READ, &mut h_base) } != 0 {
        return Err("Cannot open HKCU SystemAppData registry key.".to_string());
    }

    let mut matched_pkg: Option<String> = None;
    let mut idx = 0u32;
    let mut name_buf = [0u16; 256];
    let target_lower = name.trim().to_ascii_lowercase();
    loop {
        let mut name_len = name_buf.len() as u32;
        if unsafe {
            RegEnumKeyExW(
                h_base,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        } != 0
        {
            break;
        }
        idx += 1;
        let pkg_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let short_lower = pkg_name
            .split('_')
            .next()
            .unwrap_or(&pkg_name)
            .to_ascii_lowercase();
        if pkg_name.eq_ignore_ascii_case(&target_lower) || short_lower == target_lower {
            matched_pkg = Some(pkg_name);
            break;
        }
    }

    let Some(pkg) = matched_pkg else {
        unsafe { RegCloseKey(h_base) };
        return Err(format!("MSIX StartupTask not found for '{name}'."));
    };

    let sub_path = to_wide_null(&format!("{pkg}\\StartupTask"));
    let mut h_sub: Handle = null_mut();
    let open_rc = unsafe { RegOpenKeyExW(h_base, sub_path.as_ptr(), 0, KEY_SET_VALUE, &mut h_sub) };
    unsafe { RegCloseKey(h_base) };
    if open_rc != 0 {
        return Err(format!(
            "Access denied opening MSIX StartupTask for '{name}' (Win32 error {open_rc})."
        ));
    }

    // 2 = Enabled, 1 = Disabled by User
    let new_state: u32 = if enable { 2 } else { 1 };
    let val_name = to_wide_null("State");
    let set_rc = unsafe {
        RegSetValueExW(
            h_sub,
            val_name.as_ptr(),
            0,
            REG_DWORD,
            &new_state as *const u32 as *const u8,
            size_of::<u32>() as u32,
        )
    };
    unsafe { RegCloseKey(h_sub) };

    if set_rc == 0 {
        Ok(format!(
            "MSIX startup '{}' {}.",
            name,
            if enable { "enabled" } else { "disabled" }
        ))
    } else {
        Err(format!("Failed to update MSIX StartupTask (Win32 error {set_rc})."))
    }
}

// ---------------------------------------------------------------------------
// FFI Helpers & Imports
// ---------------------------------------------------------------------------

const PDH_FMT_DOUBLE: u32 = 0x0000_0200;

#[repr(C)]
struct PdhFmtCounterValue {
    c_status: u32,
    _pad: u32,
    double_value: f64,
}

#[repr(C)]
struct PdhFmtCounterValueItemW {
    sz_name: *mut u16,
    fmt_value: PdhFmtCounterValue,
}

#[repr(C)]
struct SystemInfo {
    w_processor_architecture: u16,
    w_reserved: u16,
    dw_page_size: u32,
    lp_minimum_application_address: *mut c_void,
    lp_maximum_application_address: *mut c_void,
    dw_active_processor_mask: usize,
    dw_number_of_processors: u32,
    dw_processor_type: u32,
    dw_allocation_granularity: u32,
    w_processor_level: u16,
    w_processor_revision: u16,
}

unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while *ptr.add(len) != 0 && len < 512 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CloseHandle(h: Handle) -> Bool;
    fn LoadLibraryW(name: *const u16) -> Hmodule;
    fn FreeLibrary(h: Hmodule) -> Bool;
    fn GetProcAddress(h: Hmodule, name: *const i8) -> *const c_void;
    fn GetSystemInfo(info: *mut SystemInfo);
    fn GetLogicalDriveStringsW(len: u32, buf: *mut u16) -> u32;
    fn GetDriveTypeW(root: *const u16) -> u32;
    fn GetDiskFreeSpaceExW(
        dir: *const u16,
        free_avail: *mut u64,
        total: *mut u64,
        total_free: *mut u64,
    ) -> Bool;
    fn GetVolumeInformationW(
        root: *const u16,
        vol_name: *mut u16,
        vol_name_size: u32,
        serial: *mut u32,
        max_comp: *mut u32,
        flags: *mut u32,
        fs_name: *mut u16,
        fs_name_size: u32,
    ) -> Bool;
    fn CreateFileW(
        name: *const u16,
        access: Dword,
        share: Dword,
        sec: *const c_void,
        disp: Dword,
        flags: Dword,
        tmpl: Handle,
    ) -> Handle;
    fn DeviceIoControl(
        h: Handle,
        code: Dword,
        in_buf: *const c_void,
        in_size: Dword,
        out_buf: *mut c_void,
        out_size: Dword,
        returned: *mut Dword,
        overlapped: *mut c_void,
    ) -> Bool;
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQuerySystemInformation(
        class: u32,
        info: *mut c_void,
        len: u32,
        ret_len: *mut u32,
    ) -> NtStatus;
}

#[link(name = "powrprof")]
unsafe extern "system" {
    fn CallNtPowerInformation(
        info_level: u32,
        in_buf: *const c_void,
        in_len: u32,
        out_buf: *mut c_void,
        out_len: u32,
    ) -> NtStatus;
}

#[link(name = "pdh")]
unsafe extern "system" {
    fn PdhOpenQueryW(data_source: *const u16, user_data: usize, query: *mut Handle) -> i32;
    fn PdhAddEnglishCounterW(
        query: Handle,
        full_counter_path: *const u16,
        user_data: usize,
        counter: *mut Handle,
    ) -> i32;
    fn PdhCollectQueryData(query: Handle) -> i32;
    fn PdhGetFormattedCounterArrayW(
        counter: Handle,
        format: u32,
        buf_size: *mut u32,
        item_count: *mut u32,
        item_buf: *mut PdhFmtCounterValueItemW,
    ) -> i32;
    fn PdhCloseQuery(query: Handle) -> i32;
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn IcmpCreateFile() -> Handle;
    fn IcmpCloseHandle(h: Handle) -> Bool;
    fn IcmpSendEcho(
        h: Handle,
        dest: u32,
        req_data: *const c_void,
        req_size: u16,
        req_opts: *const c_void,
        reply_buf: *mut c_void,
        reply_size: u32,
        timeout: u32,
    ) -> u32;
    fn GetExtendedTcpTable(
        table: *mut c_void,
        size: *mut u32,
        order: Bool,
        af: u32,
        class: u32,
        reserved: u32,
    ) -> u32;
    fn SetTcpEntry(row: *const MibTcpRow) -> u32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        hkey: Handle,
        subkey: *const u16,
        opts: u32,
        sam: u32,
        out: *mut Handle,
    ) -> i32;
    fn RegEnumKeyExW(
        hkey: Handle,
        index: u32,
        name: *mut u16,
        name_len: *mut u32,
        reserved: *mut u32,
        class: *mut u16,
        class_len: *mut u32,
        last_write: *mut c_void,
    ) -> i32;
    fn RegQueryValueExW(
        hkey: Handle,
        value_name: *const u16,
        reserved: *mut u32,
        kind: *mut u32,
        data: *mut u8,
        data_len: *mut u32,
    ) -> i32;
    fn RegSetValueExW(
        hkey: Handle,
        value_name: *const u16,
        reserved: u32,
        kind: u32,
        data: *const u8,
        data_len: u32,
    ) -> i32;
    fn RegCloseKey(hkey: Handle) -> i32;
}
