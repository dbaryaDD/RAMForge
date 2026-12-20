//! Native Win32 & NT Kernel Forensics adapters for RAMForge — by dbarya.
//! Zero external crates: PoolMon (`NtQuerySystemInformation(22)`), NUMA Topology,
//! WSL2/Vmmem reclaim, Cached File Hunter, Win11 EcoQoS (`SetProcessInformation`),
//! Hung/Suspended Ghost Detector, Shader Cache Cleaner, and TCP/UDP Socket Peek.

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::ptr::null_mut;
use std::sync::{Mutex, OnceLock};

use crate::core::model::{
    CachedFileEntry, CachedFileSummary, NumaNodeInfo, NumaTopologyInfo, PcSpecsInfo, PoolTagEntry,
    PoolTagReport, ProcessNetInfo, RamError, ShaderCacheCleanResult, StartupActionResult,
    StartupAppEntry, ThermalSensorsInfo, ThermalZoneReading, WindowsServiceEntry,
    WslReclaimResult,
};
use crate::sys::extras;

type Handle = *mut c_void;
type Hwnd = *mut c_void;
type Bool = i32;
type Dword = u32;
type NtStatus = i32;

const CREATE_NO_WINDOW: Dword = 0x0800_0000;
const STATUS_INFO_LENGTH_MISMATCH: NtStatus = 0xC000_0004u32 as NtStatus;
const SYSTEM_POOLTAG_INFORMATION: u32 = 22;
const SYSTEM_PROCESS_INFORMATION: u32 = 5;

const PROCESS_SET_INFORMATION: Dword = 0x0200;
const PROCESS_POWER_THROTTLING: u32 = 4;
const PROCESS_POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
const PROCESS_POWER_THROTTLING_EXECUTION_SPEED: u32 = 0x1;
const IDLE_PRIORITY_CLASS: Dword = 0x0000_0040;
const NORMAL_PRIORITY_CLASS: Dword = 0x0000_0020;

const AF_INET: u32 = 2;
const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
const UDP_TABLE_OWNER_PID: u32 = 1;
const MIB_TCP_STATE_LISTEN: u32 = 2;
const MIB_TCP_STATE_ESTAB: u32 = 5;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

#[repr(C)]
struct SystemPoolTag {
    tag: [u8; 4],
    paged_allocs: u32,
    paged_frees: u32,
    paged_used: usize,
    nonpaged_allocs: u32,
    nonpaged_frees: u32,
    nonpaged_used: usize,
}

#[repr(C)]
struct GroupAffinity {
    mask: usize,
    group: u16,
    reserved: [u16; 3],
}

#[repr(C)]
struct ProcessPowerThrottlingState {
    version: u32,
    control_mask: u32,
    state_mask: u32,
}

#[repr(C)]
struct MibTcpRowOwnerPid {
    state: u32,
    local_addr: u32,
    local_port: u32,
    remote_addr: u32,
    remote_port: u32,
    owning_pid: u32,
}

#[repr(C)]
struct MibUdpRowOwnerPid {
    local_addr: u32,
    local_port: u32,
    owning_pid: u32,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQuerySystemInformation(
        info_class: u32,
        buffer: *mut c_void,
        length: u32,
        return_length: *mut u32,
    ) -> NtStatus;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn OpenProcess(access: Dword, inherit: Bool, pid: Dword) -> Handle;
    fn CloseHandle(handle: Handle) -> Bool;
    fn GetLastError() -> Dword;
    fn SetProcessInformation(
        h_process: Handle,
        info_class: u32,
        info: *const c_void,
        info_size: u32,
    ) -> Bool;
    fn SetPriorityClass(h_process: Handle, priority_class: Dword) -> Bool;
    fn GetProcessHandleCount(h_process: Handle, pdw_handle_count: *mut Dword) -> Bool;
    fn GetNumaHighestNodeNumber(highest_node_number: *mut u32) -> Bool;
    fn GetNumaAvailableMemoryNodeEx(node: u16, available_bytes: *mut u64) -> Bool;
    fn GetNumaNodeProcessorMaskEx(node: u16, processor_mask: *mut GroupAffinity) -> Bool;
    fn GetLargePageMinimum() -> usize;
    fn GetPhysicallyInstalledSystemMemory(total_memory_in_kb: *mut u64) -> Bool;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetForegroundWindow() -> Hwnd;
    fn GetWindowThreadProcessId(hwnd: Hwnd, pid: *mut Dword) -> Dword;
    fn EnumWindows(
        lp_enum_func: unsafe extern "system" fn(Hwnd, isize) -> Bool,
        l_param: isize,
    ) -> Bool;
    fn IsWindowVisible(hwnd: Hwnd) -> Bool;
    fn IsHungAppWindow(hwnd: Hwnd) -> Bool;
    fn GetGuiResources(h_process: Handle, ui_flags: Dword) -> Dword;
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetExtendedTcpTable(
        p_tcp_table: *mut c_void,
        pdw_size: *mut Dword,
        b_order: Bool,
        ul_af: u32,
        table_class: u32,
        reserved: u32,
    ) -> Dword;
    fn GetExtendedUdpTable(
        p_udp_table: *mut c_void,
        pdw_size: *mut Dword,
        b_order: Bool,
        ul_af: u32,
        table_class: u32,
        reserved: u32,
    ) -> Dword;
}

fn pool_tag_subsystem(tag: &str) -> &'static str {
    match tag.trim() {
        "MmSt" | "MmCa" | "MmRe" | "MmCi" | "MmSd" => "Memory Manager / Section",
        "File" | "Fscn" | "FMfn" | "FMic" | "FMsl" => "File System / Filter Mgr",
        "Ntfs" | "Ntf0" | "Ntfx" | "Ntfn" | "Ntff" => "NTFS Driver",
        "CM31" | "CM25" | "CM16" | "CMAl" | "CMNb" => "Windows Registry Hive",
        "dxgk" | "DxgK" | "VidM" | "Nvld" | "AmDk" => "GPU / DirectX Kernel",
        "NDnd" | "Ndis" | "TcpE" | "TcpC" | "Wfpn" | "AFD" => "Network / TCP-IP Stack",
        "Proc" | "Thre" | "Job " | "Toke" | "SeSd" => "Process / Security Kernel",
        "Vad" | "VadS" | "VadF" => "Virtual Address Descriptors",
        "ConT" | "Pool" | "Devi" | "Driv" => "Device / Driver Object",
        "Io" | "Irp" | "Icp" => "I/O Manager",
        "WmiG" | "EtwB" | "EtwD" => "ETW / WMI Telemetry",
        "ViMm" | "VmbS" | "Lxss" => "WSL2 / Hyper-V Virtualization",
        _ => "Kernel Driver Pool",
    }
}

/// 1. Kernel Pool Tag Inspector (PoolMon via NtQuerySystemInformation(22)).
pub fn query_pool_tags() -> PoolTagReport {
    let mut size: u32 = 256 * 1024;
    let mut buf: Vec<u8> = vec![0u8; size as usize];

    for _ in 0..5 {
        let mut ret_len: u32 = 0;
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_POOLTAG_INFORMATION,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut ret_len,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            size = ret_len.max(size.saturating_mul(2)).min(32 * 1024 * 1024);
            buf.resize(size as usize, 0);
            continue;
        }
        if status < 0 {
            return PoolTagReport {
                available: false,
                error: Some(format!("NtQuerySystemInformation(PoolTag) NTSTATUS 0x{:08X}", status as u32)),
                ..Default::default()
            };
        }
        if buf.len() < 8 {
            return PoolTagReport::default();
        }
        let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        // On 64-bit Windows, SYSTEM_POOLTAG_INFORMATION has u32 Count + 4 bytes padding before TagInfo[0].
        let header_size = std::mem::align_of::<SystemPoolTag>().max(4);
        let item_size = size_of::<SystemPoolTag>();
        let max_items = buf.len().saturating_sub(header_size) / item_size;
        let actual = count.min(max_items);

        let mut total_paged = 0u64;
        let mut total_nonpaged = 0u64;
        let mut entries = Vec::with_capacity(actual.min(256));

        for i in 0..actual {
            let offset = header_size + i * item_size;
            let item = unsafe { &*(buf.as_ptr().add(offset) as *const SystemPoolTag) };
            let paged = item.paged_used as u64;
            let nonpaged = item.nonpaged_used as u64;
            let total = paged.saturating_add(nonpaged);
            total_paged = total_paged.saturating_add(paged);
            total_nonpaged = total_nonpaged.saturating_add(nonpaged);
            if total < 64 * 1024 {
                continue;
            }
            let tag_str: String = item
                .tag
                .iter()
                .map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' })
                .collect();
            entries.push(PoolTagEntry {
                subsystem: pool_tag_subsystem(&tag_str).to_string(),
                tag: tag_str.trim().to_string(),
                paged_bytes: paged,
                nonpaged_bytes: nonpaged,
                total_bytes: total,
                paged_allocs: item.paged_allocs.saturating_sub(item.paged_frees),
                nonpaged_allocs: item.nonpaged_allocs.saturating_sub(item.nonpaged_frees),
            });
        }

        entries.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes));
        entries.truncate(35);

        return PoolTagReport {
            available: true,
            total_paged_bytes: total_paged,
            total_nonpaged_bytes: total_nonpaged,
            entries,
            error: None,
        };
    }

    PoolTagReport {
        available: false,
        error: Some("PoolTag buffer grew beyond limit.".to_string()),
        ..Default::default()
    }
}

/// 2. Physical Page Frame & NUMA Topology Viewer.
pub fn query_numa_topology() -> NumaTopologyInfo {
    unsafe {
        let mut highest: u32 = 0;
        let ok_numa = GetNumaHighestNodeNumber(&mut highest) != 0;
        let node_count = if ok_numa { highest + 1 } else { 1 };
        let large_page_min = GetLargePageMinimum() as u64;
        let mut installed_kb: u64 = 0;
        let installed_bytes = if GetPhysicallyInstalledSystemMemory(&mut installed_kb) != 0 {
            installed_kb.saturating_mul(1024)
        } else {
            0
        };

        let mut nodes = Vec::new();
        for id in 0..node_count.min(16) {
            let mut avail: u64 = 0;
            let _ = GetNumaAvailableMemoryNodeEx(id as u16, &mut avail);
            let mut aff: GroupAffinity = zeroed();
            let cpus = if GetNumaNodeProcessorMaskEx(id as u16, &mut aff) != 0 {
                aff.mask.count_ones()
            } else {
                0
            };
            nodes.push(NumaNodeInfo {
                node_id: id,
                available_bytes: avail,
                cpu_count: cpus,
            });
        }

        NumaTopologyInfo {
            node_count,
            large_page_min_bytes: large_page_min,
            installed_ram_bytes: installed_bytes,
            page_size: 4096,
            nodes,
        }
    }
}

/// 3. WSL2 / Vmmem Memory Reclaim Trigger.
pub fn reclaim_wsl_memory(before_bytes: u64) -> Result<WslReclaimResult, RamError> {
    if before_bytes == 0 {
        return Ok(WslReclaimResult {
            ok: true,
            detected: false,
            before_bytes: 0,
            after_bytes: 0,
            reclaimed_bytes: 0,
            detail: "No active WSL2 / Vmmem instance detected.".to_string(),
        });
    }

    // Try gentle Linux page cache drop first, then fall back to `wsl --shutdown`.
    let drop_ok = Command::new("wsl.exe")
        .args(["-u", "root", "--", "sh", "-c", "sync && echo 3 > /proc/sys/vm/drop_caches"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .is_ok_and(|o| o.status.success());

    let shutdown_out = Command::new("wsl.exe")
        .args(["--shutdown"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    match shutdown_out {
        Ok(out) if out.status.success() => Ok(WslReclaimResult {
            ok: true,
            detected: true,
            before_bytes,
            after_bytes: 0,
            reclaimed_bytes: before_bytes,
            detail: if drop_ok {
                "Dropped WSL2 caches & shut down Vmmem cleanly.".to_string()
            } else {
                "Executed `wsl --shutdown` to release Vmmem RAM.".to_string()
            },
        }),
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Ok(WslReclaimResult {
                ok: drop_ok,
                detected: true,
                before_bytes,
                after_bytes: before_bytes,
                reclaimed_bytes: 0,
                detail: if drop_ok {
                    "Dropped Linux page caches inside WSL2.".to_string()
                } else if err.is_empty() {
                    "WSL2 command returned non-zero status.".to_string()
                } else {
                    err
                },
            })
        }
        Err(e) => Err(RamError::StorageFailed {
            op: "wsl reclaim",
            detail: e.to_string(),
        }),
    }
}

/// 4. Windows 11 Efficiency Mode (EcoQoS) Toggle via SetProcessInformation.
pub fn set_process_eco_mode(pid: u32, enable: bool) -> Result<(), RamError> {
    unsafe {
        let h = OpenProcess(PROCESS_SET_INFORMATION, 0, pid);
        if h.is_null() {
            return Err(RamError::AccessDenied {
                target: format!("PID {pid} (EcoQoS)"),
                code: GetLastError(),
            });
        }
        let state = ProcessPowerThrottlingState {
            version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            control_mask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
            state_mask: if enable {
                PROCESS_POWER_THROTTLING_EXECUTION_SPEED
            } else {
                0
            },
        };
        let ok_throttle = SetProcessInformation(
            h,
            PROCESS_POWER_THROTTLING,
            (&raw const state).cast(),
            size_of::<ProcessPowerThrottlingState>() as u32,
        );
        let _ = SetPriorityClass(
            h,
            if enable {
                IDLE_PRIORITY_CLASS
            } else {
                NORMAL_PRIORITY_CLASS
            },
        );
        CloseHandle(h);
        if ok_throttle == 0 {
            return Err(RamError::KernelQueryFailed {
                op: "SetProcessInformation(EcoQoS)",
                code: GetLastError(),
            });
        }
        Ok(())
    }
}

/// 5. Query per-process Kernel Handle count & GDI/USER object counts.
pub fn query_process_handle_stats(h_proc: Handle) -> (u32, u32, u32) {
    if h_proc.is_null() {
        return (0, 0, 0);
    }
    unsafe {
        let mut handles: Dword = 0;
        let _ = GetProcessHandleCount(h_proc, &mut handles);
        let gdi = GetGuiResources(h_proc, 0); // GR_GDIOBJECTS
        let user = GetGuiResources(h_proc, 1); // GR_USEROBJECTS
        (handles, gdi, user)
    }
}

/// 6. Foreground PID for Smart Foreground Booster.
pub fn foreground_pid() -> Option<u32> {
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.is_null() {
            return None;
        }
        let mut pid: Dword = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid > 0 { Some(pid) } else { None }
    }
}

/// 7. Detect Hung / Not Responding windows via EnumWindows + IsHungAppWindow.
pub fn collect_hung_pids() -> HashSet<u32> {
    let mut hung = HashSet::new();
    unsafe extern "system" fn enum_cb(hwnd: Hwnd, l_param: isize) -> Bool {
        unsafe {
            if IsWindowVisible(hwnd) != 0 && IsHungAppWindow(hwnd) != 0 {
                let mut pid: Dword = 0;
                GetWindowThreadProcessId(hwnd, &mut pid);
                if pid > 0 {
                    let set = &mut *(l_param as *mut HashSet<u32>);
                    set.insert(pid);
                }
            }
        }
        1
    }
    unsafe {
        EnumWindows(enum_cb, (&raw mut hung) as isize);
    }
    hung
}

/// 8. Detect externally suspended processes (all threads in WaitReason == Suspended(5))
/// via NtQuerySystemInformation(SystemProcessInformation = 5).
pub fn collect_suspended_pids() -> HashSet<u32> {
    let mut suspended = HashSet::new();
    let mut size: u32 = 512 * 1024;
    let mut buf: Vec<u8> = vec![0u8; size as usize];

    for _ in 0..4 {
        let mut ret_len: u32 = 0;
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut ret_len,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            size = ret_len.max(size.saturating_mul(2)).min(32 * 1024 * 1024);
            buf.resize(size as usize, 0);
            continue;
        }
        if status < 0 {
            return suspended;
        }

        // 64-bit SYSTEM_PROCESS_INFORMATION offsets:
        // 0x00: NextEntryOffset (u32), 0x04: NumberOfThreads (u32), 0x50: UniqueProcessId (usize)
        // struct size on x64 = 256 bytes (0x100); each SYSTEM_THREAD_INFORMATION = 80 bytes (0x50)
        // WaitReason inside SYSTEM_THREAD_INFORMATION is at offset 0x48 (u32); Suspended == 5.
        let mut offset = 0usize;
        while offset + 256 <= buf.len() {
            let next_delta = u32::from_ne_bytes([
                buf[offset],
                buf[offset + 1],
                buf[offset + 2],
                buf[offset + 3],
            ]) as usize;
            let num_threads = u32::from_ne_bytes([
                buf[offset + 4],
                buf[offset + 5],
                buf[offset + 6],
                buf[offset + 7],
            ]) as usize;
            let pid = usize::from_ne_bytes([
                buf[offset + 80],
                buf[offset + 81],
                buf[offset + 82],
                buf[offset + 83],
                buf[offset + 84],
                buf[offset + 85],
                buf[offset + 86],
                buf[offset + 87],
            ]) as u32;

            if pid > 4 && num_threads > 0 {
                let threads_base = offset + 256;
                let threads_end = threads_base.saturating_add(num_threads.saturating_mul(80));
                if threads_end <= buf.len() {
                    let mut all_suspended = true;
                    for t in 0..num_threads {
                        let wr_off = threads_base + t * 80 + 72;
                        let wait_reason = u32::from_ne_bytes([
                            buf[wr_off],
                            buf[wr_off + 1],
                            buf[wr_off + 2],
                            buf[wr_off + 3],
                        ]);
                        if wait_reason != 5 {
                            all_suspended = false;
                            break;
                        }
                    }
                    if all_suspended {
                        suspended.insert(pid);
                    }
                }
            }

            if next_delta == 0 {
                break;
            }
            offset = offset.saturating_add(next_delta);
        }
        break;
    }
    suspended
}

/// 9. Shader & GPU Cache Cleaner (DirectX, NVIDIA DXCache/GLCache, AMD, Intel).
pub fn clean_shader_caches() -> ShaderCacheCleanResult {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let base = PathBuf::from(local);
        for rel in [
            "D3DSCache",
            "NVIDIA\\DXCache",
            "NVIDIA\\GLCache",
            "AMD\\DxCache",
            "AMD\\GLCache",
            "Intel\\ShaderCache",
        ] {
            let p = base.join(rel);
            if p.is_dir() {
                dirs.push(p);
            }
        }
    }

    let mut freed_bytes = 0u64;
    let mut files_removed = 0usize;
    let scanned_dirs = dirs.len();

    for dir in dirs {
        clean_dir_files(&dir, &mut freed_bytes, &mut files_removed, 0);
    }

    let mb = freed_bytes as f64 / (1024.0 * 1024.0);
    let detail = if files_removed > 0 {
        format!("Cleaned {files_removed} shader cache file(s) ({mb:.1} MB) across {scanned_dirs} GPU cache folder(s).")
    } else {
        format!("Checked {scanned_dirs} GPU cache folder(s) — caches already clean or currently in use.")
    };

    ShaderCacheCleanResult {
        ok: true,
        freed_bytes,
        files_removed,
        scanned_dirs,
        detail,
    }
}

fn clean_dir_files(dir: &PathBuf, freed: &mut u64, count: &mut usize, depth: u8) {
    if depth > 3 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            clean_dir_files(&path, freed, count, depth + 1);
        } else if let Ok(meta) = entry.metadata() {
            let len = meta.len();
            if std::fs::remove_file(&path).is_ok() {
                *freed = freed.saturating_add(len);
                *count += 1;
            }
        }
    }
}

fn format_ipv4_endpoint(ip_be: u32, port_be: u32) -> String {
    let b = ip_be.to_ne_bytes();
    let port = u16::from_be((port_be & 0xFFFF) as u16);
    if ip_be == 0 {
        String::new()
    } else {
        format!("{}.{}.{}.{}:{}", b[0], b[1], b[2], b[3], port)
    }
}

/// 10. Network Socket & Bandwidth Peek per Process (IPv4 TCP + UDP via iphlpapi.dll).
pub fn query_network_sockets() -> HashMap<u32, ProcessNetInfo> {
    let mut map: HashMap<u32, ProcessNetInfo> = HashMap::new();

    unsafe {
        // TCP IPv4
        let mut size: Dword = 0;
        let _ = GetExtendedTcpTable(null_mut(), &mut size, 0, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if size >= 4 && size <= 16 * 1024 * 1024 {
            let mut buf = vec![0u8; size as usize];
            let mut res = GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if res == ERROR_INSUFFICIENT_BUFFER && size <= 16 * 1024 * 1024 {
                buf.resize(size as usize, 0);
                res = GetExtendedTcpTable(
                    buf.as_mut_ptr().cast(),
                    &mut size,
                    0,
                    AF_INET,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                );
            }
            if res == 0 && buf.len() >= 4 {
                let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let row_sz = size_of::<MibTcpRowOwnerPid>();
                let max_rows = buf.len().saturating_sub(4) / row_sz;
                for i in 0..count.min(max_rows) {
                    let row = &*(buf.as_ptr().add(4 + i * row_sz) as *const MibTcpRowOwnerPid);
                    let entry = map.entry(row.owning_pid).or_insert_with(|| ProcessNetInfo {
                        pid: row.owning_pid,
                        ..Default::default()
                    });
                    if row.state == MIB_TCP_STATE_ESTAB {
                        entry.tcp_established += 1;
                        if entry.top_remote.is_empty() {
                            entry.top_remote = format_ipv4_endpoint(row.remote_addr, row.remote_port);
                        }
                    } else if row.state == MIB_TCP_STATE_LISTEN {
                        entry.tcp_listen += 1;
                    }
                }
            }
        }

        // UDP IPv4
        let mut udp_size: Dword = 0;
        let _ = GetExtendedUdpTable(null_mut(), &mut udp_size, 0, AF_INET, UDP_TABLE_OWNER_PID, 0);
        if udp_size >= 4 && udp_size <= 8 * 1024 * 1024 {
            let mut buf = vec![0u8; udp_size as usize];
            let res = GetExtendedUdpTable(
                buf.as_mut_ptr().cast(),
                &mut udp_size,
                0,
                AF_INET,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if res == 0 && buf.len() >= 4 {
                let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let row_sz = size_of::<MibUdpRowOwnerPid>();
                let max_rows = buf.len().saturating_sub(4) / row_sz;
                for i in 0..count.min(max_rows) {
                    let row = &*(buf.as_ptr().add(4 + i * row_sz) as *const MibUdpRowOwnerPid);
                    let entry = map.entry(row.owning_pid).or_insert_with(|| ProcessNetInfo {
                        pid: row.owning_pid,
                        ..Default::default()
                    });
                    entry.udp_count += 1;
                }
            }
        }
    }

    map
}

/// 11. Run custom Pre-Game / Post-Game user script hook asynchronously without CMD flash.
pub fn run_user_hook(command: &str) -> Result<(), RamError> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    Command::new("cmd.exe")
        .args(["/C", trimmed])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map(|_| ())
        .map_err(|e| RamError::StorageFailed {
            op: "user hook",
            detail: e.to_string(),
        })
}

#[link(name = "wintrust")]
unsafe extern "system" {
    fn WinVerifyTrust(hwnd: Hwnd, pg_action_id: *const Guid, p_wvt_data: *mut c_void) -> i32;
}

#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
struct WinTrustFileInfo {
    cb_struct: Dword,
    pcwsz_file_path: *const u16,
    h_file: Handle,
    pg_known_subject: *const Guid,
}

#[repr(C)]
struct WinTrustData {
    cb_struct: Dword,
    p_policy_callback_data: *mut c_void,
    p_sip_client_data: *mut c_void,
    dw_ui_choice: Dword,
    fdw_revocation_checks: Dword,
    dw_union_choice: Dword,
    p_file: *mut WinTrustFileInfo,
    dw_state_action: Dword,
    h_wvt_state_data: Handle,
    pwsz_url_reference: *const u16,
    dw_prov_flags: Dword,
    dw_ui_context: Dword,
    p_signature_settings: *mut c_void,
}

const WINTRUST_ACTION_GENERIC_VERIFY_V2: Guid = Guid {
    data1: 0x00AA_C56B,
    data2: 0xCD44,
    data3: 0x11D0,
    data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
};

/// Verifies the Windows Authenticode digital signature of an executable path via `WinVerifyTrust`.
/// Uses `WTD_CACHE_ONLY_URL_RETRIEVAL` so it never blocks on network revocation checks.
pub fn verify_exe_signature(exe_path: &str) -> String {
    if exe_path.trim().is_empty() || !std::path::Path::new(exe_path).is_file() {
        return "Unavailable".to_string();
    }
    let wide: Vec<u16> = exe_path.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let mut file_info = WinTrustFileInfo {
            cb_struct: size_of::<WinTrustFileInfo>() as Dword,
            pcwsz_file_path: wide.as_ptr(),
            h_file: null_mut(),
            pg_known_subject: std::ptr::null(),
        };
        let mut data: WinTrustData = zeroed();
        data.cb_struct = size_of::<WinTrustData>() as Dword;
        data.dw_ui_choice = 2; // WTD_UI_NONE
        data.fdw_revocation_checks = 0; // WTD_REVOKE_NONE
        data.dw_union_choice = 1; // WTD_CHOICE_FILE
        data.p_file = &raw mut file_info;
        data.dw_state_action = 1; // WTD_STATEACTION_VERIFY
        data.dw_prov_flags = 0x0000_1000; // WTD_CACHE_ONLY_URL_RETRIEVAL

        let action_id = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = WinVerifyTrust(
            (-1isize) as Hwnd, // INVALID_HANDLE_VALUE
            &raw const action_id,
            (&raw mut data).cast(),
        );
        data.dw_state_action = 2; // WTD_STATEACTION_CLOSE
        let _ = WinVerifyTrust(
            (-1isize) as Hwnd,
            &raw const action_id,
            (&raw mut data).cast(),
        );

        match status {
            0 => "Signed (Verified)".to_string(),
            x if x == (0x800B_0100u32 as i32) => "Unsigned".to_string(),
            x if x == (0x800B_0109u32 as i32) || x == (0x800B_010Au32 as i32) => {
                "Signed (Untrusted Root)".to_string()
            }
            _ => "Unsigned / Unverified".to_string(),
        }
    }
}

#[repr(C)]
struct FileTime {
    low: u32,
    high: u32,
}

#[repr(C)]
struct IoCounters {
    read_op_count: u64,
    write_op_count: u64,
    other_op_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemTimes(
        lp_idle_time: *mut FileTime,
        lp_kernel_time: *mut FileTime,
        lp_user_time: *mut FileTime,
    ) -> Bool;
    fn GetProcessIoCounters(h_process: Handle, lp_io_counters: *mut IoCounters) -> Bool;
    fn SetProcessWorkingSetSizeEx(
        h_process: Handle,
        dw_minimum_working_set_size: usize,
        dw_maximum_working_set_size: usize,
        flags: Dword,
    ) -> Bool;
}

const PROCESS_SET_QUOTA: Dword = 0x0100;
const QUOTA_LIMITS_HARDWS_MAX_ENABLE: Dword = 0x0000_0004;

fn ft_to_u64(ft: &FileTime) -> u64 {
    (u64::from(ft.high) << 32) | u64::from(ft.low)
}

/// Real live system-wide CPU usage percentage via `GetSystemTimes` delta.
pub fn query_cpu_usage_pct() -> f64 {
    static PREV: OnceLock<Mutex<(u64, u64, u64)>> = OnceLock::new();
    let mut idle = FileTime { low: 0, high: 0 };
    let mut kern = FileTime { low: 0, high: 0 };
    let mut user = FileTime { low: 0, high: 0 };
    if unsafe { GetSystemTimes(&mut idle, &mut kern, &mut user) } == 0 {
        return 0.0;
    }
    let i = ft_to_u64(&idle);
    let k = ft_to_u64(&kern);
    let u = ft_to_u64(&user);

    let lock = PREV.get_or_init(|| Mutex::new((i, k, u)));
    let Ok(mut prev) = lock.lock() else {
        return 0.0;
    };
    let di = i.saturating_sub(prev.0);
    let dk = k.saturating_sub(prev.1);
    let du = u.saturating_sub(prev.2);
    *prev = (i, k, u);

    let total = dk.saturating_add(du);
    if total == 0 {
        return 0.0;
    }
    let busy = total.saturating_sub(di);
    (((busy as f64 / total as f64) * 1000.0).round() / 10.0).clamp(0.0, 100.0)
}

/// Query cumulative Read/Write I/O transfer bytes for a process handle.
pub fn query_process_io_bytes(h_proc: Handle) -> (u64, u64) {
    if h_proc.is_null() {
        return (0, 0);
    }
    unsafe {
        let mut io: IoCounters = zeroed();
        if GetProcessIoCounters(h_proc, &mut io) != 0 {
            (io.read_transfer_count, io.write_transfer_count)
        } else {
            (0, 0)
        }
    }
}

/// Apply Windows Kernel Hard Maximum Working Set Limit (`SetProcessWorkingSetSizeEx`).
pub fn set_process_working_set_hard_limit(pid: u32, max_bytes: u64) -> Result<(), RamError> {
    let max_ws = (max_bytes as usize).max(64 * 1024 * 1024);
    let min_ws = (max_ws / 4).max(16 * 1024 * 1024);
    unsafe {
        let h = OpenProcess(PROCESS_SET_QUOTA, 0, pid);
        if h.is_null() {
            return Err(RamError::AccessDenied {
                target: format!("PID {pid} (HardLimit)"),
                code: GetLastError(),
            });
        }
        let ok = SetProcessWorkingSetSizeEx(h, min_ws, max_ws, QUOTA_LIMITS_HARDWS_MAX_ENABLE);
        let err = GetLastError();
        CloseHandle(h);
        if ok != 0 {
            Ok(())
        } else {
            Err(RamError::KernelQueryFailed {
                op: "SetProcessWorkingSetSizeEx",
                code: err,
            })
        }
    }
}

/// Launch a user game executable detached from RAMForge.
pub fn launch_executable(exe_path: &str) -> Result<(), RamError> {
    let path = std::path::Path::new(exe_path);
    if !path.is_file() {
        return Err(RamError::InvalidInput {
            detail: format!("Executable not found: {exe_path}"),
        });
    }
    let mut cmd = Command::new(path);
    if let Some(dir) = path.parent() {
        cmd.current_dir(dir);
    }
    cmd.spawn().map(|_| ()).map_err(|e| RamError::StorageFailed {
        op: "launch game",
        detail: e.to_string(),
    })
}

// ---------------------------------------------------------------------------
// 13. Native Windows Startup Apps Manager (Registry Run + StartupApproved + Folders)
// ---------------------------------------------------------------------------

type Hkey = isize;
const HKEY_CURRENT_USER: Hkey = -2147483647isize; // 0x80000001
const HKEY_LOCAL_MACHINE: Hkey = -2147483646isize; // 0x80000002
const KEY_READ: Dword = 0x20019;
const KEY_SET_VALUE: Dword = 0x0002;
const KEY_WRITE: Dword = 0x20006;
const REG_SZ: Dword = 1;
const REG_EXPAND_SZ: Dword = 2;
const REG_BINARY: Dword = 3;
const ERROR_SUCCESS: i32 = 0;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        h_key: Hkey,
        lp_sub_key: *const u16,
        ul_options: Dword,
        sam_desired: Dword,
        phk_result: *mut Hkey,
    ) -> i32;
    fn RegCreateKeyExW(
        h_key: Hkey,
        lp_sub_key: *const u16,
        reserved: Dword,
        lp_class: *const u16,
        dw_options: Dword,
        sam_desired: Dword,
        lp_security_attributes: *const c_void,
        phk_result: *mut Hkey,
        lpdw_disposition: *mut Dword,
    ) -> i32;
    fn RegEnumValueW(
        h_key: Hkey,
        dw_index: Dword,
        lp_value_name: *mut u16,
        lpcch_value_name: *mut Dword,
        lp_reserved: *mut Dword,
        lp_type: *mut Dword,
        lp_data: *mut u8,
        lpcb_data: *mut Dword,
    ) -> i32;
    fn RegQueryValueExW(
        h_key: Hkey,
        lp_value_name: *const u16,
        lp_reserved: *mut Dword,
        lp_type: *mut Dword,
        lp_data: *mut u8,
        lpcb_data: *mut Dword,
    ) -> i32;
    fn RegSetValueExW(
        h_key: Hkey,
        lp_value_name: *const u16,
        reserved: Dword,
        dw_type: Dword,
        lp_data: *const u8,
        cb_data: Dword,
    ) -> i32;
    fn RegDeleteValueW(h_key: Hkey, lp_value_name: *const u16) -> i32;
    fn RegCloseKey(h_key: Hkey) -> i32;
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn expand_env_vars(input: &str) -> String {
    let mut out = input.to_string();
    for var in ["LOCALAPPDATA", "APPDATA", "ProgramFiles", "ProgramFiles(x86)", "SystemRoot", "USERPROFILE", "WINDIR"] {
        if let Ok(val) = std::env::var(var) {
            let needle_upper = format!("%{}%", var.to_ascii_uppercase());
            let needle_exact = format!("%{var}%");
            if out.to_ascii_uppercase().contains(&needle_upper) {
                let mut rebuilt = String::with_capacity(out.len());
                let lower = out.to_ascii_lowercase();
                let pat = format!("%{}%", var.to_ascii_lowercase());
                let mut pos = 0;
                while let Some(idx) = lower[pos..].find(&pat) {
                    rebuilt.push_str(&out[pos..pos + idx]);
                    rebuilt.push_str(&val);
                    pos += idx + pat.len();
                }
                rebuilt.push_str(&out[pos..]);
                out = rebuilt;
            } else if out.contains(&needle_exact) {
                out = out.replace(&needle_exact, &val);
            }
        }
    }
    out
}

fn extract_exe_from_command(cmd: &str) -> String {
    let expanded = expand_env_vars(cmd.trim());
    let trimmed = expanded.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(rest) = trimmed.strip_prefix('"')
        && let Some(end) = rest.find('"')
    {
        return rest[..end].to_string();
    }
    let lower = trimmed.to_ascii_lowercase();
    for ext in [".exe", ".bat", ".cmd", ".vbs", ".msc"] {
        if let Some(idx) = lower.find(ext) {
            return trimmed[..idx + ext.len()].trim_matches('"').to_string();
        }
    }
    trimmed
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_matches('"')
        .to_string()
}

fn query_startup_approved_enabled(root: Hkey, approved_subkey: &str, name: &str) -> bool {
    let sub_w = to_wide_nul(approved_subkey);
    let val_w = to_wide_nul(name);
    unsafe {
        let mut hkey: Hkey = 0;
        if RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS {
            return true;
        }
        let mut data = [0u8; 32];
        let mut data_len = data.len() as Dword;
        let mut val_type: Dword = 0;
        let res = RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            null_mut(),
            &mut val_type,
            data.as_mut_ptr(),
            &mut data_len,
        );
        RegCloseKey(hkey);
        if res == ERROR_SUCCESS && data_len >= 1 {
            // In Windows StartupApproved: even first byte (0x02, 0x06) = Enabled; odd (0x03, 0x01) = Disabled.
            (data[0] & 1) == 0
        } else {
            true
        }
    }
}

fn file_disk_meta(path: &str) -> (bool, u64, String) {
    if path.trim().is_empty() {
        return (false, 0, String::new());
    }
    let Ok(meta) = std::fs::metadata(path) else {
        return (false, 0, "Missing on disk".to_string());
    };
    let size = meta.len();
    let mod_str = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| {
            let days = d.as_secs() / 86_400;
            let yr = 1970 + (days / 365);
            let rem = days % 365;
            let mo = (rem / 30).min(11) + 1;
            let dy = (rem % 30) + 1;
            format!("{yr:04}-{mo:02}-{dy:02}")
        })
        .unwrap_or_default();
    (meta.is_file(), size, mod_str)
}

fn read_registry_run_entries(
    root: Hkey,
    run_subkey: &str,
    approved_subkey: &str,
    location_label: &str,
    source_kind: &str,
    out: &mut Vec<StartupAppEntry>,
) {
    let sub_w = to_wide_nul(run_subkey);
    unsafe {
        let mut hkey: Hkey = 0;
        if RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS {
            return;
        }
        let mut idx: Dword = 0;
        let mut name_buf = [0u16; 512];
        let mut data_buf = [0u8; 4096];
        loop {
            let mut name_len = name_buf.len() as Dword;
            let mut data_len = data_buf.len() as Dword;
            let mut val_type: Dword = 0;
            let st = RegEnumValueW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                null_mut(),
                &mut val_type,
                data_buf.as_mut_ptr(),
                &mut data_len,
            );
            if st != ERROR_SUCCESS {
                break;
            }
            idx += 1;
            if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
                continue;
            }
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            if name.trim().is_empty() {
                continue;
            }
            let u16_count = (data_len as usize) / 2;
            let wide_slice = std::slice::from_raw_parts(data_buf.as_ptr().cast::<u16>(), u16_count);
            let nul_pos = wide_slice.iter().position(|&c| c == 0).unwrap_or(wide_slice.len());
            let command = String::from_utf16_lossy(&wide_slice[..nul_pos]);
            let exe_path = extract_exe_from_command(&command);
            let exe_name = exe_path
                .rsplit('\\')
                .next()
                .unwrap_or("")
                .to_string();
            let enabled = query_startup_approved_enabled(root, approved_subkey, &name);
            let signature_status = verify_exe_signature(&exe_path);
            let icon_data_uri = extras::get_cached_exe_icon(&exe_path);
            let (file_exists, file_size_bytes, modified_str) = file_disk_meta(&exe_path);
            let hive_prefix = if root == HKEY_CURRENT_USER { "HKCU" } else { "HKLM" };

            out.push(StartupAppEntry {
                id: format!("{source_kind}:{name}"),
                name,
                command,
                exe_path,
                exe_name,
                location: location_label.to_string(),
                registry_key: format!("{hive_prefix}\\{run_subkey}"),
                source_kind: source_kind.to_string(),
                enabled,
                file_exists,
                file_size_bytes,
                modified_str,
                running: false,
                pids: Vec::new(),
                working_set: 0,
                private_bytes: 0,
                handle_count: 0,
                tcp_count: 0,
                impact: "Low".to_string(),
                signature_status,
                icon_data_uri,
            });
        }
        RegCloseKey(hkey);
    }
}

fn read_startup_folder_entries(
    dir: PathBuf,
    root: Hkey,
    approved_subkey: &str,
    location_label: &str,
    source_kind: &str,
    out: &mut Vec<StartupAppEntry>,
) {
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if file_name.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }
        let full_path = path.to_string_lossy().to_string();
        let enabled = query_startup_approved_enabled(root, approved_subkey, file_name);
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(file_name)
            .to_string();
        let exe_name = if file_name.to_ascii_lowercase().ends_with(".exe") {
            file_name.to_string()
        } else {
            format!("{stem}.exe")
        };
        let icon_data_uri = extras::get_cached_exe_icon(&full_path);
        let (file_exists, file_size_bytes, modified_str) = file_disk_meta(&full_path);

        out.push(StartupAppEntry {
            id: format!("{source_kind}:{file_name}"),
            name: file_name.to_string(),
            command: full_path.clone(),
            exe_path: full_path,
            exe_name,
            location: location_label.to_string(),
            registry_key: dir.to_string_lossy().to_string(),
            source_kind: source_kind.to_string(),
            enabled,
            file_exists,
            file_size_bytes,
            modified_str,
            running: false,
            pids: Vec::new(),
            working_set: 0,
            private_bytes: 0,
            handle_count: 0,
            tcp_count: 0,
            impact: "Low".to_string(),
            signature_status: "Startup Shortcut".to_string(),
            icon_data_uri,
        });
    }
}

pub fn list_startup_apps() -> Vec<StartupAppEntry> {
    let mut out = Vec::new();
    read_registry_run_entries(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        "HKCU\\Run",
        "hkcu_run",
        &mut out,
    );
    read_registry_run_entries(
        HKEY_LOCAL_MACHINE,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        "HKLM\\Run",
        "hklm_run",
        &mut out,
    );
    read_registry_run_entries(
        HKEY_LOCAL_MACHINE,
        r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
        "HKLM\\WOW64",
        "hklm_wow64",
        &mut out,
    );
    if let Ok(appdata) = std::env::var("APPDATA") {
        read_startup_folder_entries(
            PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
            "User Startup Folder",
            "user_folder",
            &mut out,
        );
    }
    if let Ok(progdata) = std::env::var("PROGRAMDATA") {
        read_startup_folder_entries(
            PathBuf::from(progdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
            "Common Startup Folder",
            "common_folder",
            &mut out,
        );
    }
    // Include Task Scheduler (Logon/Boot) + MSIX/UWP Packaged Startup entries
    out.extend(crate::sys::telemetry::scan_scheduled_and_packaged_startup());
    out
}

fn startup_approved_target(source_kind: &str) -> Option<(Hkey, &'static str)> {
    match source_kind {
        "hkcu_run" => Some((
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        )),
        "hklm_run" => Some((
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        )),
        "hklm_wow64" => Some((
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
        )),
        "user_folder" => Some((
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
        )),
        "common_folder" => Some((
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
        )),
        _ => None,
    }
}

pub fn set_startup_app_enabled(
    source_kind: &str,
    name: &str,
    enable: bool,
) -> Result<StartupActionResult, RamError> {
    if source_kind == "scheduled_task" {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let tn = if name.starts_with('\\') {
            name.to_string()
        } else {
            format!("\\{name}")
        };
        let flag = if enable { "/ENABLE" } else { "/DISABLE" };
        let output = Command::new("schtasks.exe")
            .args(["/Change", "/TN", &tn, flag])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| RamError::StorageFailed {
                op: "schtasks change",
                detail: e.to_string(),
            })?;
        if output.status.success() {
            return Ok(StartupActionResult {
                ok: true,
                detail: format!(
                    "Scheduled Task '{tn}' {} successfully.",
                    if enable { "enabled" } else { "disabled" }
                ),
            });
        }
        let err_msg = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let out_msg = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !err_msg.is_empty() {
            err_msg
        } else if !out_msg.is_empty() {
            out_msg
        } else {
            "Access denied or task not found (Run as Administrator).".to_string()
        };
        return Err(RamError::InvalidInput { detail });
    }

    if source_kind == "msix_packaged" {
        return match crate::sys::telemetry::set_msix_startup_enabled(name, enable) {
            Ok(detail) => Ok(StartupActionResult { ok: true, detail }),
            Err(detail) => Err(RamError::InvalidInput { detail }),
        };
    }

    let Some((root, subkey)) = startup_approved_target(source_kind) else {
        return Err(RamError::InvalidInput {
            detail: format!("Unknown startup source: {source_kind}"),
        });
    };
    let sub_w = to_wide_nul(subkey);
    let name_w = to_wide_nul(name);
    let mut payload = [0u8; 12];
    payload[0] = if enable { 0x02 } else { 0x03 };

    unsafe {
        let mut hkey: Hkey = 0;
        let mut disp: Dword = 0;
        let st = RegCreateKeyExW(
            root,
            sub_w.as_ptr(),
            0,
            std::ptr::null(),
            0,
            KEY_WRITE,
            std::ptr::null(),
            &mut hkey,
            &mut disp,
        );
        if st != ERROR_SUCCESS {
            return Err(RamError::AccessDenied {
                target: format!("StartupApproved ({name})"),
                code: st as u32,
            });
        }
        let set_st = RegSetValueExW(
            hkey,
            name_w.as_ptr(),
            0,
            REG_BINARY,
            payload.as_ptr(),
            payload.len() as Dword,
        );
        RegCloseKey(hkey);
        if set_st != ERROR_SUCCESS {
            return Err(RamError::AccessDenied {
                target: format!("StartupApproved ({name})"),
                code: set_st as u32,
            });
        }
    }
    Ok(StartupActionResult {
        ok: true,
        detail: format!(
            "{name} {} at Windows startup.",
            if enable { "enabled" } else { "disabled" }
        ),
    })
}

pub fn delete_startup_app(
    source_kind: &str,
    name: &str,
    exe_path: &str,
) -> Result<StartupActionResult, RamError> {
    if source_kind == "scheduled_task" {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let tn = if name.starts_with('\\') {
            name.to_string()
        } else {
            format!("\\{name}")
        };
        let output = Command::new("schtasks.exe")
            .args(["/Delete", "/TN", &tn, "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| RamError::StorageFailed {
                op: "schtasks delete",
                detail: e.to_string(),
            })?;
        if output.status.success() {
            return Ok(StartupActionResult {
                ok: true,
                detail: format!("Deleted Scheduled Task '{tn}'."),
            });
        }
        let err_msg = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(RamError::InvalidInput {
            detail: if err_msg.is_empty() {
                "Failed to delete Scheduled Task (Run as Administrator).".to_string()
            } else {
                err_msg
            },
        });
    }

    if source_kind == "msix_packaged" {
        let _ = crate::sys::telemetry::set_msix_startup_enabled(name, false);
        return Ok(StartupActionResult {
            ok: true,
            detail: format!(
                "Disabled MSIX startup '{name}'. (Store apps can only be fully removed via Windows Apps & Features.)"
            ),
        });
    }

    if source_kind == "user_folder" || source_kind == "common_folder" {
        let p = std::path::Path::new(exe_path);
        if p.is_file() {
            std::fs::remove_file(p).map_err(|e| RamError::StorageFailed {
                op: "delete startup shortcut",
                detail: e.to_string(),
            })?;
        }
        return Ok(StartupActionResult {
            ok: true,
            detail: format!("Deleted startup file '{name}'."),
        });
    }

    let (root, run_subkey) = match source_kind {
        "hkcu_run" => (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        "hklm_run" => (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        "hklm_wow64" => (
            HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        ),
        _ => {
            return Err(RamError::InvalidInput {
                detail: format!("Unknown startup source: {source_kind}"),
            });
        }
    };

    let sub_w = to_wide_nul(run_subkey);
    let name_w = to_wide_nul(name);
    unsafe {
        let mut hkey: Hkey = 0;
        let st = RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_SET_VALUE, &mut hkey);
        if st != ERROR_SUCCESS {
            return Err(RamError::AccessDenied {
                target: format!("Registry Run ({name})"),
                code: st as u32,
            });
        }
        let del_st = RegDeleteValueW(hkey, name_w.as_ptr());
        RegCloseKey(hkey);
        if del_st != ERROR_SUCCESS {
            return Err(RamError::AccessDenied {
                target: format!("Delete Registry Value ({name})"),
                code: del_st as u32,
            });
        }
    }
    Ok(StartupActionResult {
        ok: true,
        detail: format!("Removed '{name}' from Windows Startup."),
    })
}

pub fn open_file_location(path: &str) -> Result<(), RamError> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(RamError::InvalidInput {
            detail: "Empty file path.".to_string(),
        });
    }
    Command::new("explorer.exe")
        .arg(format!("/select,\"{trimmed}\""))
        .spawn()
        .map(|_| ())
        .map_err(|e| RamError::StorageFailed {
            op: "open explorer",
            detail: e.to_string(),
        })
}

// ---------------------------------------------------------------------------
// 14. Native Windows Service Control Manager (All PC Services via advapi32)
// ---------------------------------------------------------------------------

type ScHandle = *mut c_void;
const SC_MANAGER_CONNECT: Dword = 0x0001;
const SC_MANAGER_ENUMERATE_SERVICE: Dword = 0x0004;
const SERVICE_WIN32: Dword = 0x0000_0030;
const SERVICE_STATE_ALL: Dword = 0x0000_0003;
const SC_ENUM_PROCESS_INFO: u32 = 0;
const SERVICE_QUERY_CONFIG: Dword = 0x0001;
const SERVICE_CHANGE_CONFIG: Dword = 0x0002;
const SERVICE_START: Dword = 0x0010;
const SERVICE_STOP: Dword = 0x0020;
const SERVICE_CONTROL_STOP: Dword = 0x0000_0001;
const SERVICE_NO_CHANGE: Dword = 0xFFFF_FFFF;

#[repr(C)]
struct ServiceStatusProcess {
    dw_service_type: Dword,
    dw_current_state: Dword,
    dw_controls_accepted: Dword,
    dw_win32_exit_code: Dword,
    dw_service_specific_exit_code: Dword,
    dw_check_point: Dword,
    dw_wait_hint: Dword,
    dw_process_id: Dword,
    dw_service_flags: Dword,
}

#[repr(C)]
struct EnumServiceStatusProcessW {
    lp_service_name: *const u16,
    lp_display_name: *const u16,
    service_status_process: ServiceStatusProcess,
}

#[repr(C)]
struct QueryServiceConfigWStruct {
    dw_service_type: Dword,
    dw_start_type: Dword,
    dw_error_control: Dword,
    lp_binary_path_name: *const u16,
    lp_load_order_group: *const u16,
    dw_tag_id: Dword,
    lp_dependencies: *const u16,
    lp_service_start_name: *const u16,
    lp_display_name: *const u16,
}

#[repr(C)]
struct ServiceStatus {
    dw_service_type: Dword,
    dw_current_state: Dword,
    dw_controls_accepted: Dword,
    dw_win32_exit_code: Dword,
    dw_service_specific_exit_code: Dword,
    dw_check_point: Dword,
    dw_wait_hint: Dword,
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenSCManagerW(
        lp_machine_name: *const u16,
        lp_database_name: *const u16,
        dw_desired_access: Dword,
    ) -> ScHandle;
    fn CloseServiceHandle(h_sc_object: ScHandle) -> Bool;
    fn EnumServicesStatusExW(
        h_sc_manager: ScHandle,
        info_level: u32,
        dw_service_type: Dword,
        dw_service_state: Dword,
        lp_services: *mut u8,
        cb_buf_size: Dword,
        pcb_bytes_needed: *mut Dword,
        lp_services_returned: *mut Dword,
        lp_resume_handle: *mut Dword,
        psz_group_name: *const u16,
    ) -> Bool;
    fn OpenServiceW(
        h_sc_manager: ScHandle,
        lp_service_name: *const u16,
        dw_desired_access: Dword,
    ) -> ScHandle;
    fn QueryServiceConfigW(
        h_service: ScHandle,
        lp_service_config: *mut u8,
        cb_buf_size: Dword,
        pcb_bytes_needed: *mut Dword,
    ) -> Bool;
    fn StartServiceW(
        h_service: ScHandle,
        dw_num_service_args: Dword,
        lp_service_arg_vectors: *const *const u16,
    ) -> Bool;
    fn ControlService(
        h_service: ScHandle,
        dw_control: Dword,
        lp_service_status: *mut ServiceStatus,
    ) -> Bool;
    fn ChangeServiceConfigW(
        h_service: ScHandle,
        dw_service_type: Dword,
        dw_start_type: Dword,
        dw_error_control: Dword,
        lp_binary_path_name: *const u16,
        lp_load_order_group: *const u16,
        lpdw_tag_id: *mut Dword,
        lp_dependencies: *const u16,
        lp_service_start_name: *const u16,
        lp_password: *const u16,
        lp_display_name: *const u16,
    ) -> Bool;
}

unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < 4096 && unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

#[repr(C)]
struct PmcShort {
    cb: Dword,
    page_fault_count: Dword,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
}

#[link(name = "psapi")]
unsafe extern "system" {
    #[link_name = "GetProcessMemoryInfo"]
    fn psapi_get_process_memory_info(
        h_process: Handle,
        ppsmem_counters: *mut PmcShort,
        cb: Dword,
    ) -> Bool;
}

const PROCESS_QUERY_LIMITED_INFORMATION: Dword = 0x1000;

fn query_pid_working_set_fast(pid: u32) -> u64 {
    if pid <= 4 {
        return 0;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return 0;
        }
        let mut pmc: PmcShort = zeroed();
        pmc.cb = size_of::<PmcShort>() as Dword;
        let ws = if psapi_get_process_memory_info(h, &mut pmc, pmc.cb) != 0 {
            pmc.working_set_size as u64
        } else {
            0
        };
        CloseHandle(h);
        ws
    }
}

fn is_critical_service(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "rpcss"
            | "dcomlaunch"
            | "lsm"
            | "samss"
            | "windefend"
            | "sense"
            | "securityhealthservice"
            | "mpssvc"
            | "bfe"
    )
}

pub fn list_windows_services() -> Vec<WindowsServiceEntry> {
    let mut out = Vec::new();
    unsafe {
        let scm = OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
        );
        if scm.is_null() {
            return out;
        }
        let mut needed: Dword = 0;
        let mut returned: Dword = 0;
        let mut resume: Dword = 0;
        let _ = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            null_mut(),
            0,
            &mut needed,
            &mut returned,
            &mut resume,
            std::ptr::null(),
        );
        if needed == 0 || needed > 32 * 1024 * 1024 {
            CloseServiceHandle(scm);
            return out;
        }
        let mut buf = vec![0u8; needed as usize];
        resume = 0;
        let ok = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            buf.as_mut_ptr(),
            buf.len() as Dword,
            &mut needed,
            &mut returned,
            &mut resume,
            std::ptr::null(),
        );
        if ok == 0 {
            CloseServiceHandle(scm);
            return out;
        }

        let item_sz = size_of::<EnumServiceStatusProcessW>();
        let mut cfg_buf = vec![0u8; 8192];
        let mut ws_cache: HashMap<u32, u64> = HashMap::new();
        for i in 0..(returned as usize) {
            let offset = i * item_sz;
            if offset + item_sz > buf.len() {
                break;
            }
            let item = &*(buf.as_ptr().add(offset) as *const EnumServiceStatusProcessW);
            let name = wide_ptr_to_string(item.lp_service_name);
            let display_name = wide_ptr_to_string(item.lp_display_name);
            let state = match item.service_status_process.dw_current_state {
                1 => "Stopped",
                2 | 3 => "Pending",
                4 => "Running",
                5..=7 => "Paused",
                _ => "Unknown",
            }
            .to_string();
            let pid = item.service_status_process.dw_process_id;
            let working_set = if pid > 4 {
                *ws_cache
                    .entry(pid)
                    .or_insert_with(|| query_pid_working_set_fast(pid))
            } else {
                0
            };

            let mut start_type = "Manual".to_string();
            let mut binary_path = String::new();
            let mut account = String::new();

            let hsvc = OpenServiceW(scm, item.lp_service_name, SERVICE_QUERY_CONFIG);
            if !hsvc.is_null() {
                let mut cfg_needed: Dword = 0;
                if QueryServiceConfigW(
                    hsvc,
                    cfg_buf.as_mut_ptr(),
                    cfg_buf.len() as Dword,
                    &mut cfg_needed,
                ) != 0
                {
                    let cfg = &*(cfg_buf.as_ptr() as *const QueryServiceConfigWStruct);
                    start_type = match cfg.dw_start_type {
                        0 => "Boot",
                        1 => "System",
                        2 => "Auto",
                        3 => "Manual",
                        4 => "Disabled",
                        _ => "Manual",
                    }
                    .to_string();
                    binary_path = wide_ptr_to_string(cfg.lp_binary_path_name);
                    account = wide_ptr_to_string(cfg.lp_service_start_name);
                }
                CloseServiceHandle(hsvc);
            }

            let exe_path = extract_exe_from_command(&binary_path);
            let critical = is_critical_service(&name);

            out.push(WindowsServiceEntry {
                name,
                display_name,
                state,
                start_type,
                pid,
                working_set,
                binary_path,
                exe_path,
                account,
                critical,
            });
        }
        CloseServiceHandle(scm);
    }
    out
}

pub fn control_windows_service(name: &str, action: &str) -> Result<StartupActionResult, RamError> {
    if is_critical_service(name) && action == "stop" {
        return Err(RamError::SafetyBlocked {
            target: name.to_string(),
            reason: "Stopping critical Windows core service can destabilize the OS.".to_string(),
        });
    }
    let name_w = to_wide_nul(name);
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err(RamError::AccessDenied {
                target: format!("SCM ({name})"),
                code: GetLastError(),
            });
        }
        let access = match action {
            "start" => SERVICE_START,
            "stop" => SERVICE_STOP,
            _ => SERVICE_START | SERVICE_STOP,
        };
        let hsvc = OpenServiceW(scm, name_w.as_ptr(), access);
        if hsvc.is_null() {
            let err = GetLastError();
            CloseServiceHandle(scm);
            return Err(RamError::AccessDenied {
                target: format!("Service {name}"),
                code: err,
            });
        }

        let res = match action {
            "start" => {
                if StartServiceW(hsvc, 0, std::ptr::null()) != 0 {
                    Ok(format!("Started service '{name}'."))
                } else {
                    Err(GetLastError())
                }
            }
            "stop" => {
                let mut st: ServiceStatus = zeroed();
                if ControlService(hsvc, SERVICE_CONTROL_STOP, &mut st) != 0 {
                    Ok(format!("Stopped service '{name}'."))
                } else {
                    Err(GetLastError())
                }
            }
            "restart" => {
                let mut st: ServiceStatus = zeroed();
                let _ = ControlService(hsvc, SERVICE_CONTROL_STOP, &mut st);
                std::thread::sleep(std::time::Duration::from_millis(650));
                if StartServiceW(hsvc, 0, std::ptr::null()) != 0 {
                    Ok(format!("Restarted service '{name}'."))
                } else {
                    Err(GetLastError())
                }
            }
            _ => {
                CloseServiceHandle(hsvc);
                CloseServiceHandle(scm);
                return Err(RamError::InvalidInput {
                    detail: format!("Unknown service action: {action}"),
                });
            }
        };

        CloseServiceHandle(hsvc);
        CloseServiceHandle(scm);

        match res {
            Ok(detail) => Ok(StartupActionResult { ok: true, detail }),
            Err(code) => Err(RamError::KernelQueryFailed {
                op: "ServiceControl",
                code,
            }),
        }
    }
}

pub fn set_service_start_type(name: &str, start_type: &str) -> Result<StartupActionResult, RamError> {
    if is_critical_service(name) && start_type.eq_ignore_ascii_case("disabled") {
        return Err(RamError::SafetyBlocked {
            target: name.to_string(),
            reason: "Disabling critical Windows core service is blocked by Safety Guard.".to_string(),
        });
    }
    let code_val: Dword = match start_type.to_ascii_lowercase().as_str() {
        "auto" => 2,
        "manual" => 3,
        "disabled" => 4,
        _ => {
            return Err(RamError::InvalidInput {
                detail: format!("Invalid service start type: {start_type}"),
            });
        }
    };
    let name_w = to_wide_nul(name);
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err(RamError::AccessDenied {
                target: format!("SCM ({name})"),
                code: GetLastError(),
            });
        }
        let hsvc = OpenServiceW(scm, name_w.as_ptr(), SERVICE_CHANGE_CONFIG);
        if hsvc.is_null() {
            let err = GetLastError();
            CloseServiceHandle(scm);
            return Err(RamError::AccessDenied {
                target: format!("Service {name}"),
                code: err,
            });
        }
        let ok = ChangeServiceConfigW(
            hsvc,
            SERVICE_NO_CHANGE,
            code_val,
            SERVICE_NO_CHANGE,
            std::ptr::null(),
            std::ptr::null(),
            null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        );
        let err = GetLastError();
        CloseServiceHandle(hsvc);
        CloseServiceHandle(scm);
        if ok != 0 {
            Ok(StartupActionResult {
                ok: true,
                detail: format!("Service '{name}' set to {start_type}."),
            })
        } else {
            Err(RamError::KernelQueryFailed {
                op: "ChangeServiceConfigW",
                code: err,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// 15. Native PC Specs Reader (Registry + Disk Free Space + Uptime) &
//     Real-Time Thermal Sensors (pdh.dll Thermal Zones + nvidia-smi)
// ---------------------------------------------------------------------------

const REG_DWORD: Dword = 4;
const PDH_FMT_DOUBLE: Dword = 0x0000_0200;
const PDH_MORE_DATA: u32 = 0x8000_07D2;

#[repr(C)]
struct PdhFmtCounterValue {
    c_status: Dword,
    double_value: f64,
}

#[repr(C)]
struct PdhFmtCounterValueItemW {
    sz_name: *const u16,
    fmt_value: PdhFmtCounterValue,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetTickCount64() -> u64;
    fn GetLogicalDriveStringsW(n_buffer_length: Dword, lp_buffer: *mut u16) -> Dword;
    fn GetDriveTypeW(lp_root_path_name: *const u16) -> Dword;
    fn GetDiskFreeSpaceExW(
        lp_directory_name: *const u16,
        lp_free_bytes_available_to_caller: *mut u64,
        lp_total_number_of_bytes: *mut u64,
        lp_total_number_of_free_bytes: *mut u64,
    ) -> Bool;
}

#[link(name = "pdh")]
unsafe extern "system" {
    fn PdhOpenQueryW(
        sz_data_source: *const u16,
        dw_user_data: usize,
        ph_query: *mut Handle,
    ) -> u32;
    fn PdhAddEnglishCounterW(
        h_query: Handle,
        sz_full_counter_path: *const u16,
        dw_user_data: usize,
        ph_counter: *mut Handle,
    ) -> u32;
    fn PdhCollectQueryData(h_query: Handle) -> u32;
    fn PdhGetFormattedCounterArrayW(
        h_counter: Handle,
        dw_format: Dword,
        lpdw_buffer_size: *mut Dword,
        lpdw_item_count: *mut Dword,
        item_buffer: *mut u8,
    ) -> u32;
    fn PdhCloseQuery(h_query: Handle) -> u32;
}

fn reg_read_string(root: Hkey, subkey: &str, value_name: &str) -> String {
    let sub_w = to_wide_nul(subkey);
    let val_w = to_wide_nul(value_name);
    unsafe {
        let mut hkey: Hkey = 0;
        if RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS {
            return String::new();
        }
        let mut buf = [0u8; 512];
        let mut len = buf.len() as Dword;
        let mut vtype: Dword = 0;
        let st = RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            null_mut(),
            &mut vtype,
            buf.as_mut_ptr(),
            &mut len,
        );
        RegCloseKey(hkey);
        if st == ERROR_SUCCESS && (vtype == REG_SZ || vtype == REG_EXPAND_SZ) && len >= 2 {
            let u16s = std::slice::from_raw_parts(buf.as_ptr().cast::<u16>(), (len as usize) / 2);
            let nul = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
            String::from_utf16_lossy(&u16s[..nul]).trim().to_string()
        } else {
            String::new()
        }
    }
}

fn reg_read_dword(root: Hkey, subkey: &str, value_name: &str) -> u32 {
    let sub_w = to_wide_nul(subkey);
    let val_w = to_wide_nul(value_name);
    unsafe {
        let mut hkey: Hkey = 0;
        if RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS {
            return 0;
        }
        let mut val: u32 = 0;
        let mut len = size_of::<u32>() as Dword;
        let mut vtype: Dword = 0;
        let st = RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            null_mut(),
            &mut vtype,
            (&raw mut val).cast::<u8>(),
            &mut len,
        );
        RegCloseKey(hkey);
        if st == ERROR_SUCCESS && vtype == REG_DWORD {
            val
        } else {
            0
        }
    }
}

fn query_fixed_storage_summary() -> String {
    let mut buf = [0u16; 512];
    let len = unsafe { GetLogicalDriveStringsW(buf.len() as Dword, buf.as_mut_ptr()) } as usize;
    if len == 0 || len > buf.len() {
        return "--".to_string();
    }
    let mut parts = Vec::new();
    let mut i = 0;
    while i < len {
        let end = buf[i..len].iter().position(|&c| c == 0).unwrap_or(len - i) + i;
        if end > i {
            let root = &buf[i..=end];
            // DRIVE_FIXED == 3
            if unsafe { GetDriveTypeW(root.as_ptr()) } == 3 {
                let mut avail = 0u64;
                let mut total = 0u64;
                let mut free = 0u64;
                if unsafe { GetDiskFreeSpaceExW(root.as_ptr(), &mut avail, &mut total, &mut free) } != 0
                    && total > 0
                {
                    let letter = String::from_utf16_lossy(&buf[i..end]).trim_end_matches('\\').to_string();
                    let used_gb = total.saturating_sub(free) as f64 / (1024.0 * 1024.0 * 1024.0);
                    let tot_gb = total as f64 / (1024.0 * 1024.0 * 1024.0);
                    parts.push(format!("{letter} {used_gb:.0}/{tot_gb:.0} GB"));
                }
            }
        }
        i = end + 1;
    }
    if parts.is_empty() {
        "--".to_string()
    } else {
        parts.join(" • ")
    }
}

pub fn query_pc_specs() -> PcSpecsInfo {
    let cpu_name = reg_read_string(
        HKEY_LOCAL_MACHINE,
        r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
        "ProcessorNameString",
    );
    let cpu_base_mhz = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
        "~MHz",
    );
    let sys_mfg = reg_read_string(
        HKEY_LOCAL_MACHINE,
        r"HARDWARE\DESCRIPTION\System\BIOS",
        "SystemManufacturer",
    );
    let sys_prod = reg_read_string(
        HKEY_LOCAL_MACHINE,
        r"HARDWARE\DESCRIPTION\System\BIOS",
        "SystemProductName",
    );
    let board_prod = reg_read_string(
        HKEY_LOCAL_MACHINE,
        r"HARDWARE\DESCRIPTION\System\BIOS",
        "BaseBoardProduct",
    );
    let bios_version = reg_read_string(
        HKEY_LOCAL_MACHINE,
        r"HARDWARE\DESCRIPTION\System\BIOS",
        "BIOSVersion",
    );
    let mut os_name = reg_read_string(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "ProductName",
    );
    let disp_ver = reg_read_string(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "DisplayVersion",
    );
    let build_str = reg_read_string(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "CurrentBuildNumber",
    );
    let build_num: u32 = build_str.parse().unwrap_or(0);
    if build_num >= 22000 && os_name.contains("Windows 10") {
        os_name = os_name.replace("Windows 10", "Windows 11");
    }
    let ubr = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "UBR",
    );
    let os_build = if !disp_ver.is_empty() {
        format!("{disp_ver} (Build {build_str}.{ubr})")
    } else {
        format!("Build {build_str}.{ubr}")
    };

    let system_model = format!("{sys_mfg} {sys_prod}").trim().to_string();
    let uptime_secs = unsafe { GetTickCount64() } / 1000;

    PcSpecsInfo {
        cpu_name: if cpu_name.is_empty() { "Unknown CPU".to_string() } else { cpu_name },
        cpu_base_mhz,
        system_model: if system_model.is_empty() { "Windows PC".to_string() } else { system_model },
        motherboard: if board_prod.is_empty() { "--".to_string() } else { board_prod },
        bios_version: if bios_version.is_empty() { "--".to_string() } else { bios_version },
        os_name: if os_name.is_empty() { "Windows".to_string() } else { os_name },
        os_build,
        storage_summary: query_fixed_storage_summary(),
        uptime_secs,
    }
}

fn read_pdh_thermal_zones() -> Vec<ThermalZoneReading> {
    let mut out = Vec::new();
    unsafe {
        let mut query: Handle = null_mut();
        if PdhOpenQueryW(std::ptr::null(), 0, &mut query) != 0 || query.is_null() {
            return out;
        }
        let path_w = to_wide_nul(r"\Thermal Zone Information(*)\Temperature");
        let mut counter: Handle = null_mut();
        if PdhAddEnglishCounterW(query, path_w.as_ptr(), 0, &mut counter) == 0 && !counter.is_null() {
            if PdhCollectQueryData(query) == 0 {
                let mut buf_size: Dword = 0;
                let mut item_count: Dword = 0;
                let st = PdhGetFormattedCounterArrayW(
                    counter,
                    PDH_FMT_DOUBLE,
                    &mut buf_size,
                    &mut item_count,
                    null_mut(),
                );
                if st == PDH_MORE_DATA && buf_size > 0 && buf_size < 1024 * 1024 {
                    let mut buf = vec![0u8; buf_size as usize];
                    if PdhGetFormattedCounterArrayW(
                        counter,
                        PDH_FMT_DOUBLE,
                        &mut buf_size,
                        &mut item_count,
                        buf.as_mut_ptr(),
                    ) == 0
                    {
                        let item_sz = size_of::<PdhFmtCounterValueItemW>();
                        for i in 0..(item_count as usize) {
                            let off = i * item_sz;
                            if off + item_sz > buf.len() {
                                break;
                            }
                            let item = &*(buf.as_ptr().add(off) as *const PdhFmtCounterValueItemW);
                            if item.fmt_value.c_status == 0 {
                                let kelvin = item.fmt_value.double_value;
                                if (250.0..=420.0).contains(&kelvin) {
                                    let c = ((kelvin - 273.15) * 10.0).round() / 10.0;
                                    let name = wide_ptr_to_string(item.sz_name);
                                    out.push(ThermalZoneReading { name, temp_c: c });
                                }
                            }
                        }
                    }
                }
            }
        }
        PdhCloseQuery(query);
    }
    out
}

fn query_nvidia_gpu_temp_cached() -> Option<f64> {
    static CACHE: OnceLock<Mutex<(std::time::Instant, Option<f64>)>> = OnceLock::new();
    let lock = CACHE.get_or_init(|| {
        Mutex::new((
            std::time::Instant::now() - std::time::Duration::from_secs(60),
            None,
        ))
    });
    if let Ok(mut guard) = lock.lock() {
        if guard.0.elapsed() < std::time::Duration::from_secs(6) {
            return guard.1;
        }
        let val = Command::new("nvidia-smi")
            .args(["--query-gpu=temperature.gpu", "--format=csv,noheader,nounits"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .next()?
                    .trim()
                    .parse::<f64>()
                    .ok()
            })
            .filter(|t| (10.0..=120.0).contains(t));
        *guard = (std::time::Instant::now(), val);
        return val;
    }
    None
}

pub fn query_thermal_sensors(gpu_name: &str) -> ThermalSensorsInfo {
    let zones = read_pdh_thermal_zones();
    let (cpu_temp_c, cpu_source) = if let Some(first) = zones.first() {
        (Some(first.temp_c), format!("ACPI {}", first.name))
    } else {
        (None, "No ACPI sensor".to_string())
    };

    let lower_gpu = gpu_name.to_ascii_lowercase();
    let vendor_gpu = crate::sys::telemetry::read_vendor_gpu_telemetry();
    let (gpu_temp_c, gpu_source) = if lower_gpu.contains("nvidia") {
        if let Some(t) = query_nvidia_gpu_temp_cached() {
            (Some(t), "NVIDIA NVML".to_string())
        } else {
            (None, "NVML N/A".to_string())
        }
    } else if let Some(vt) = vendor_gpu.temp_c {
        (Some(vt), vendor_gpu.source)
    } else if (lower_gpu.contains("intel") || lower_gpu.contains("iris") || lower_gpu.contains("uhd") || lower_gpu.contains("radeon(tm) graphics"))
        && let Some(t) = cpu_temp_c
    {
        (Some(t), "Shared SoC Die".to_string())
    } else {
        (None, "No GPU sensor".to_string())
    };

    let (ram_temp_c, ram_source) = if zones.len() >= 2 {
        (Some(zones[1].temp_c), format!("Board {}", zones[1].name))
    } else {
        (None, "No SPD sensor".to_string())
    };

    ThermalSensorsInfo {
        cpu_temp_c,
        cpu_source,
        gpu_temp_c,
        gpu_source,
        ram_temp_c,
        ram_source,
        zones,
    }
}

/// 12. Aggregate top memory-mapped files across processes (File Summary / Cached File Hunter).
pub fn aggregate_cached_files(
    scanned_processes: usize,
    per_proc_files: Vec<Vec<(String, String, &'static str, u64)>>,
) -> CachedFileSummary {
    let mut map: HashMap<String, (String, &'static str, u64, usize)> = HashMap::new();
    let mut total_mapped = 0u64;

    for files in per_proc_files {
        for (path, name, kind, size) in files {
            total_mapped = total_mapped.saturating_add(size);
            let key = path.to_ascii_lowercase();
            map.entry(key)
                .and_modify(|e| {
                    e.2 = e.2.saturating_add(size);
                    e.3 += 1;
                })
                .or_insert((path, kind, size, 1));
            let _ = name;
        }
    }

    let mut entries: Vec<CachedFileEntry> = map
        .into_values()
        .map(|(path, kind, total_bytes, process_count)| {
            let name = path.rsplit('\\').next().unwrap_or(&path).to_string();
            CachedFileEntry {
                name,
                path,
                total_bytes,
                process_count,
                kind,
            }
        })
        .collect();
    entries.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes));
    entries.truncate(40);

    CachedFileSummary {
        scanned_processes,
        total_mapped_bytes: total_mapped,
        entries,
    }
}
