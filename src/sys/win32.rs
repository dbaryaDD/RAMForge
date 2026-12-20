//! Direct Win32 & NT Native API FFI adapter — thin OS boundary for RAMForge.

use std::collections::HashMap;
use std::ffi::{CString, c_void};
use std::mem::{size_of, transmute, zeroed};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::core::engine::KernelPort;
use crate::core::model::{
    BatteryStatus, BrowserTabProcess, CachedFileSummary, FullscreenState, GpuMemoryInfo,
    KillNotRespondingResult, MappedFileEntry, MappedFilesResult, MemoryBenchmarkResult,
    NtMemoryListCmd, NumaTopologyInfo, PcSpecsInfo, PoolTagReport, PowerPlan, PriorityLevel,
    PrivilegeStatus, ProcessNetInfo, RamError, RamHardwareSpecs, RawMemoryCounters,
    RawMemoryListCounts, RawProcessInfo, RegionTotals, ShaderCacheCleanResult,
    StartupActionResult, StartupAppEntry, ThermalSensorsInfo, TimerResolutionInfo,
    WindowsServiceEntry, WslReclaimResult,
};
use crate::sys::{extras, forensics};

type Handle = *mut c_void;
type Hwnd = *mut c_void;
type Hmonitor = *mut c_void;
type Hmodule = *mut c_void;
type Bool = i32;
type Dword = u32;

const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;
const SYSTEM_MEMORY_LIST_INFORMATION: u32 = 0x50;
const CREATE_NO_WINDOW: Dword = 0x0800_0000;
const STARTUP_TASK_NAME: &str = "RAMForge_AutoStart";

const TH32CS_SNAPPROCESS: Dword = 0x0000_0002;
const PROCESS_TERMINATE: Dword = 0x0001;
const PROCESS_VM_READ: Dword = 0x0010;
const PROCESS_SET_QUOTA: Dword = 0x0100;
const PROCESS_SET_INFORMATION: Dword = 0x0200;
const PROCESS_QUERY_INFORMATION: Dword = 0x0400;
const PROCESS_SUSPEND_RESUME: Dword = 0x0800;
const PROCESS_QUERY_LIMITED_INFORMATION: Dword = 0x1000;

const TOKEN_ADJUST_PRIVILEGES: Dword = 0x0020;
const TOKEN_QUERY: Dword = 0x0008;
const SE_PRIVILEGE_ENABLED: Dword = 0x0000_0002;

const MEM_COMMIT: Dword = 0x1000;
const MEM_PRIVATE: Dword = 0x2_0000;
const MEM_MAPPED: Dword = 0x4_0000;
const MEM_IMAGE: Dword = 0x100_0000;

const MONITOR_DEFAULTTONEAREST: Dword = 2;

static TIMER_BOOSTED: AtomicBool = AtomicBool::new(false);

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const GUID_BALANCED: Guid = Guid {
    data1: 0x381b_4222,
    data2: 0xf694,
    data3: 0x41f0,
    data4: [0x96, 0x85, 0xff, 0x5b, 0xb2, 0x60, 0xdf, 0x2e],
};

const GUID_HIGH_PERF: Guid = Guid {
    data1: 0x8c5e_7fda,
    data2: 0xe8bf,
    data3: 0x4a96,
    data4: [0x9a, 0x85, 0xa6, 0xe2, 0x3a, 0x8c, 0x63, 0x5c],
};

const GUID_POWER_SAVER: Guid = Guid {
    data1: 0xa184_1308,
    data2: 0x3541,
    data3: 0x4fab,
    data4: [0xbc, 0x81, 0xf7, 0x15, 0x56, 0xf2, 0x0b, 0x4a],
};

const IID_IDXGIFACTORY1: Guid = Guid {
    data1: 0x770a_ae78,
    data2: 0xf26f,
    data3: 0x4dba,
    data4: [0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87],
};

const IID_IDXGIADAPTER3: Guid = Guid {
    data1: 0x6459_67a4,
    data2: 0x1392,
    data3: 0x4310,
    data4: [0xa7, 0x98, 0x80, 0x53, 0xce, 0x3e, 0x93, 0xfd],
};

#[repr(C)]
struct MemoryStatusEx {
    dw_length: Dword,
    dw_memory_load: Dword,
    ull_total_phys: u64,
    ull_avail_phys: u64,
    ull_total_page_file: u64,
    ull_avail_page_file: u64,
    ull_total_virtual: u64,
    ull_avail_virtual: u64,
    ull_avail_extended_virtual: u64,
}

#[repr(C)]
struct PerformanceInformation {
    cb: Dword,
    commit_total: usize,
    commit_limit: usize,
    commit_peak: usize,
    physical_total: usize,
    physical_available: usize,
    system_cache: usize,
    kernel_total: usize,
    kernel_paged: usize,
    kernel_nonpaged: usize,
    page_size: usize,
    handle_count: Dword,
    process_count: Dword,
    thread_count: Dword,
}

#[repr(C)]
struct SystemMemoryListInformation {
    zero_page_count: usize,
    free_page_count: usize,
    modified_page_count: usize,
    modified_no_write_page_count: usize,
    bad_page_count: usize,
    page_count_by_priority: [usize; 8],
    repurposed_pages_by_priority: [usize; 8],
    modified_page_count_page_file: usize,
}

#[repr(C)]
struct ProcessMemoryCountersEx {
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
    private_usage: usize,
}

#[repr(C)]
struct ProcessEntry32W {
    dw_size: Dword,
    cnt_usage: Dword,
    th32_process_id: Dword,
    th32_default_heap_id: usize,
    th32_module_id: Dword,
    cnt_threads: Dword,
    th32_parent_process_id: Dword,
    pc_pri_class_base: i32,
    dw_flags: Dword,
    sz_exe_file: [u16; 260],
}

#[repr(C)]
struct FileTime {
    dw_low_date_time: Dword,
    dw_high_date_time: Dword,
}

#[repr(C)]
struct MemoryBasicInformation {
    base_address: *mut c_void,
    allocation_base: *mut c_void,
    allocation_protect: Dword,
    partition_id: u16,
    region_size: usize,
    state: Dword,
    protect: Dword,
    mem_type: Dword,
}

#[repr(C)]
struct Luid {
    low_part: Dword,
    high_part: i32,
}

#[repr(C)]
struct LuidAndAttributes {
    luid: Luid,
    attributes: Dword,
}

#[repr(C)]
struct TokenPrivileges {
    privilege_count: Dword,
    privileges: [LuidAndAttributes; 1],
}

#[repr(C)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct MonitorInfo {
    cb_size: Dword,
    rc_monitor: Rect,
    rc_work: Rect,
    dw_flags: Dword,
}

#[repr(C)]
struct SystemTime {
    w_year: u16,
    w_month: u16,
    w_day_of_week: u16,
    w_day: u16,
    w_hour: u16,
    w_minute: u16,
    w_second: u16,
    w_milliseconds: u16,
}

#[repr(C)]
struct TimeZoneInformation {
    bias: i32,
    standard_name: [u16; 32],
    standard_date: SystemTime,
    standard_bias: i32,
    daylight_name: [u16; 32],
    daylight_date: SystemTime,
    daylight_bias: i32,
}

#[repr(C)]
struct LastInputInfo {
    cb_size: u32,
    dw_time: u32,
}

#[repr(C)]
struct SystemInfo {
    oem_id: Dword,
    page_size: Dword,
    min_app_addr: *mut c_void,
    max_app_addr: *mut c_void,
    active_processor_mask: usize,
    number_of_processors: Dword,
    processor_type: Dword,
    allocation_granularity: Dword,
    processor_level: u16,
    processor_revision: u16,
}

#[repr(C)]
struct KeybdInput {
    w_vk: u16,
    w_scan: u16,
    dw_flags: Dword,
    time: Dword,
    dw_extra_info: usize,
}

#[repr(C)]
struct InputUnion {
    ki: KeybdInput,
    _pad: [u8; 8],
}

#[repr(C)]
struct Input {
    input_type: Dword,
    u: InputUnion,
}

#[repr(C)]
struct DxgiAdapterDesc1 {
    description: [u16; 128],
    vendor_id: u32,
    device_id: u32,
    sub_sys_id: u32,
    revision: u32,
    dedicated_video_memory: usize,
    dedicated_system_memory: usize,
    shared_system_memory: usize,
    adapter_luid: Luid,
    flags: u32,
}

#[repr(C)]
struct DxgiQueryVideoMemoryInfo {
    budget: u64,
    current_usage: u64,
    available_for_reservation: u64,
    current_reservation: u64,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLastError() -> Dword;
    fn GetTickCount() -> Dword;
    fn GetCurrentProcess() -> Handle;
    fn GetCurrentProcessId() -> Dword;
    fn CloseHandle(h_object: Handle) -> Bool;
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    fn GetModuleHandleW(lp_module_name: *const u16) -> Hmodule;
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> Hmodule;
    fn GetProcAddress(h_module: Hmodule, lp_proc_name: *const i8) -> *const c_void;
    fn GetSystemInfo(lp_system_info: *mut SystemInfo);
    fn OpenProcess(dw_desired_access: Dword, b_inherit_handle: Bool, dw_process_id: Dword) -> Handle;
    fn TerminateProcess(h_process: Handle, u_exit_code: u32) -> Bool;
    fn SetProcessAffinityMask(h_process: Handle, dw_process_affinity_mask: usize) -> Bool;
    fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> Bool;
    fn CreateToolhelp32Snapshot(dw_flags: Dword, th32_process_id: Dword) -> Handle;
    fn Process32FirstW(h_snapshot: Handle, lppe: *mut ProcessEntry32W) -> Bool;
    fn Process32NextW(h_snapshot: Handle, lppe: *mut ProcessEntry32W) -> Bool;
    fn QueryFullProcessImageNameW(
        h_process: Handle,
        dw_flags: Dword,
        lp_exe_name: *mut u16,
        lpdw_size: *mut Dword,
    ) -> Bool;
    fn GetProcessTimes(
        h_process: Handle,
        lp_creation_time: *mut FileTime,
        lp_exit_time: *mut FileTime,
        lp_kernel_time: *mut FileTime,
        lp_user_time: *mut FileTime,
    ) -> Bool;
    fn GetPriorityClass(h_process: Handle) -> Dword;
    fn SetPriorityClass(h_process: Handle, dw_priority_class: Dword) -> Bool;
    fn SetSystemFileCacheSize(
        minimum_file_cache_size: usize,
        maximum_file_cache_size: usize,
        flags: Dword,
    ) -> Bool;
    fn VirtualQueryEx(
        h_process: Handle,
        lp_address: *const c_void,
        lp_buffer: *mut MemoryBasicInformation,
        dw_length: usize,
    ) -> usize;
    fn GetLogicalDrives() -> Dword;
    fn QueryDosDeviceW(
        lp_device_name: *const u16,
        lp_target_path: *mut u16,
        ucch_max: Dword,
    ) -> Dword;
    fn GetTimeZoneInformation(lp_time_zone_information: *mut TimeZoneInformation) -> Dword;
}

#[link(name = "psapi")]
unsafe extern "system" {
    fn GetPerformanceInfo(p_perf_info: *mut PerformanceInformation, cb: Dword) -> Bool;
    fn GetProcessMemoryInfo(
        process: Handle,
        ppsmem_counters: *mut ProcessMemoryCountersEx,
        cb: Dword,
    ) -> Bool;
    fn EmptyWorkingSet(h_process: Handle) -> Bool;
    fn GetMappedFileNameW(
        h_process: Handle,
        lpv: *const c_void,
        lp_filename: *mut u16,
        n_size: Dword,
    ) -> Dword;
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
    fn NtSetSystemInformation(
        system_information_class: u32,
        system_information: *const c_void,
        system_information_length: u32,
    ) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(
        process_handle: Handle,
        desired_access: Dword,
        token_handle: *mut Handle,
    ) -> Bool;
    fn LookupPrivilegeValueW(
        lp_system_name: *const u16,
        lp_name: *const u16,
        lp_luid: *mut Luid,
    ) -> Bool;
    fn AdjustTokenPrivileges(
        token_handle: Handle,
        disable_all_privileges: Bool,
        new_state: *const TokenPrivileges,
        buffer_length: Dword,
        previous_state: *mut c_void,
        return_length: *mut Dword,
    ) -> Bool;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn IsUserAnAdmin() -> Bool;
    fn ShellExecuteW(
        hwnd: Hwnd,
        lp_operation: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show_cmd: i32,
    ) -> Handle;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetForegroundWindow() -> Hwnd;
    fn GetWindowRect(hwnd: Hwnd, lp_rect: *mut Rect) -> Bool;
    fn MonitorFromWindow(hwnd: Hwnd, dw_flags: Dword) -> Hmonitor;
    fn GetMonitorInfoW(h_monitor: Hmonitor, lpmi: *mut MonitorInfo) -> Bool;
    fn GetWindowThreadProcessId(hwnd: Hwnd, lpdw_process_id: *mut Dword) -> Dword;
    fn GetLastInputInfo(plii: *mut LastInputInfo) -> Bool;
    fn SendInput(c_inputs: u32, p_inputs: *const Input, cb_size: i32) -> u32;
}

#[link(name = "powrprof")]
unsafe extern "system" {
    fn PowerGetActiveScheme(user_root_power_key: *mut c_void, active_policy_guid: *mut *mut Guid) -> Dword;
    fn PowerSetActiveScheme(user_root_power_key: *mut c_void, scheme_guid: *const Guid) -> Dword;
}

#[link(name = "dxgi")]
unsafe extern "system" {
    fn CreateDXGIFactory1(riid: *const Guid, pp_factory: *mut *mut c_void) -> i32;
}

struct OwnedHandle(Handle);

impl OwnedHandle {
    fn from_nullable(h: Handle) -> Option<Self> {
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(h))
        }
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

pub fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn from_wide_nul(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

fn last_err() -> u32 {
    unsafe { GetLastError() }
}

fn resolve_ntdll_proc(symbol: &str) -> Option<*const c_void> {
    let wmod = to_wide_null("ntdll.dll");
    let csym = CString::new(symbol).ok()?;
    unsafe {
        let hmod = GetModuleHandleW(wmod.as_ptr());
        if hmod.is_null() {
            return None;
        }
        let p = GetProcAddress(hmod, csym.as_ptr());
        if p.is_null() { None } else { Some(p) }
    }
}

pub fn local_utc_offset_seconds() -> i64 {
    unsafe {
        let mut tzi: TimeZoneInformation = zeroed();
        let mode = GetTimeZoneInformation(&mut tzi);
        let bias_mins = match mode {
            1 => tzi.bias + tzi.standard_bias,
            2 => tzi.bias + tzi.daylight_bias,
            _ => tzi.bias,
        };
        i64::from(-bias_mins) * 60
    }
}

pub fn enable_privilege(name: &str) -> bool {
    let mut token_raw: Handle = null_mut();
    let opened = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token_raw,
        )
    };
    if opened == 0 {
        return false;
    }
    let Some(token) = OwnedHandle::from_nullable(token_raw) else {
        return false;
    };

    let wide = to_wide_null(name);
    let mut luid = Luid {
        low_part: 0,
        high_part: 0,
    };
    if unsafe { LookupPrivilegeValueW(null(), wide.as_ptr(), &mut luid) } == 0 {
        return false;
    }
    let tp = TokenPrivileges {
        privilege_count: 1,
        privileges: [LuidAndAttributes {
            luid,
            attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    let ok = unsafe { AdjustTokenPrivileges(token.0, 0, &tp, 0, null_mut(), null_mut()) };
    ok != 0 && last_err() == 0
}

pub fn relaunch_current_exe_as_admin() -> bool {
    let Ok(exe_path) = std::env::current_exe() else {
        return false;
    };
    let verb = to_wide_null("runas");
    let file = to_wide_null(&exe_path.to_string_lossy());
    let dir = exe_path
        .parent()
        .map(|p| to_wide_null(&p.to_string_lossy()));
    let dir_ptr = dir.as_ref().map_or(null(), |d| d.as_ptr());
    let res = unsafe { ShellExecuteW(null_mut(), verb.as_ptr(), file.as_ptr(), null(), dir_ptr, 1) };
    (res as usize) > 32
}

fn build_device_drive_map() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mask = unsafe { GetLogicalDrives() };
    let mut buf = [0u16; 512];
    for i in 0..26u8 {
        if (mask & (1 << i)) != 0 {
            let letter = (b'A' + i) as char;
            let drive = format!("{letter}:");
            let wdrive = to_wide_null(&drive);
            let n = unsafe { QueryDosDeviceW(wdrive.as_ptr(), buf.as_mut_ptr(), buf.len() as Dword) };
            if n > 0 {
                map.insert(from_wide_nul(&buf), drive);
            }
        }
    }
    map
}

fn nt_device_to_dos(path: &str, device_map: &HashMap<String, String>) -> String {
    for (dev, drive) in device_map {
        if let Some(rest) = path.strip_prefix(dev) {
            return format!("{drive}{rest}");
        }
    }
    path.to_string()
}

fn open_process_with_fallback(
    pid: u32,
    primary_access: Dword,
    fallback_access: Dword,
) -> Option<OwnedHandle> {
    let h1 = unsafe { OpenProcess(primary_access, 0, pid) };
    if let Some(owned) = OwnedHandle::from_nullable(h1) {
        return Some(owned);
    }
    let h2 = unsafe { OpenProcess(fallback_access, 0, pid) };
    OwnedHandle::from_nullable(h2)
}

/// Safe helper to call a COM IUnknown::Release (vtable index 2).
unsafe fn com_release(obj: *mut c_void) {
    if obj.is_null() {
        return;
    }
    unsafe {
        let vtbl = *(obj as *const *const *const c_void);
        let release: unsafe extern "system" fn(*mut c_void) -> u32 = transmute(*vtbl.add(2));
        release(obj);
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Win32Kernel;

impl KernelPort for Win32Kernel {
    fn current_pid(&self) -> u32 {
        unsafe { GetCurrentProcessId() }
    }

    fn privilege_status(&self) -> PrivilegeStatus {
        PrivilegeStatus {
            is_admin: unsafe { IsUserAnAdmin() } != 0,
            profile_single_process: enable_privilege("SeProfileSingleProcessPrivilege"),
            increase_quota: enable_privilege("SeIncreaseQuotaPrivilege"),
            debug: enable_privilege("SeDebugPrivilege"),
        }
    }

    fn read_memory_counters(&self) -> Result<RawMemoryCounters, RamError> {
        unsafe {
            let mut ms: MemoryStatusEx = zeroed();
            ms.dw_length = size_of::<MemoryStatusEx>() as Dword;
            if GlobalMemoryStatusEx(&mut ms) == 0 {
                return Err(RamError::KernelQueryFailed {
                    op: "GlobalMemoryStatusEx",
                    code: last_err(),
                });
            }

            let mut pi: PerformanceInformation = zeroed();
            pi.cb = size_of::<PerformanceInformation>() as Dword;
            if GetPerformanceInfo(&mut pi, pi.cb) == 0 {
                return Err(RamError::KernelQueryFailed {
                    op: "GetPerformanceInfo",
                    code: last_err(),
                });
            }

            let mut mem_list: SystemMemoryListInformation = zeroed();
            let mut ret_len = 0u32;
            let st = NtQuerySystemInformation(
                SYSTEM_MEMORY_LIST_INFORMATION,
                (&raw mut mem_list).cast::<c_void>(),
                size_of::<SystemMemoryListInformation>() as u32,
                &mut ret_len,
            );

            let nt_memory_list = if st == 0 {
                let mut sb = [0u64; 8];
                let mut rp = [0u64; 8];
                for i in 0..8 {
                    sb[i] = mem_list.page_count_by_priority[i] as u64;
                    rp[i] = mem_list.repurposed_pages_by_priority[i] as u64;
                }
                Some(RawMemoryListCounts {
                    zero_pages: mem_list.zero_page_count as u64,
                    free_pages: mem_list.free_page_count as u64,
                    modified_pages: mem_list.modified_page_count as u64,
                    modified_no_write_pages: mem_list.modified_no_write_page_count as u64,
                    bad_pages: mem_list.bad_page_count as u64,
                    standby_by_priority: sb,
                    repurposed_by_priority: rp,
                    modified_pagefile_pages: mem_list.modified_page_count_page_file as u64,
                })
            } else {
                None
            };

            Ok(RawMemoryCounters {
                page_size: pi.page_size as u64,
                physical_total_pages: pi.physical_total as u64,
                physical_available_pages: pi.physical_available as u64,
                system_cache_pages: pi.system_cache as u64,
                kernel_total_pages: pi.kernel_total as u64,
                kernel_paged_pages: pi.kernel_paged as u64,
                kernel_nonpaged_pages: pi.kernel_nonpaged as u64,
                commit_total_pages: pi.commit_total as u64,
                commit_limit_pages: pi.commit_limit as u64,
                commit_peak_pages: pi.commit_peak as u64,
                handle_count: pi.handle_count,
                process_count: pi.process_count,
                thread_count: pi.thread_count,
                total_pagefile_bytes: ms.ull_total_page_file,
                avail_pagefile_bytes: ms.ull_avail_page_file,
                virtual_total_bytes: ms.ull_total_virtual,
                virtual_avail_bytes: ms.ull_avail_virtual,
                memory_load_pct_hint: ms.dw_memory_load,
                nt_memory_list,
            })
        }
    }

    fn list_processes(&self) -> Result<Vec<RawProcessInfo>, RamError> {
        enable_privilege("SeDebugPrivilege");
        let win_titles = extras::collect_window_titles();
        unsafe {
            let snap_raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            let Some(snap) = OwnedHandle::from_nullable(snap_raw) else {
                return Err(RamError::KernelQueryFailed {
                    op: "CreateToolhelp32Snapshot",
                    code: last_err(),
                });
            };

            let mut pe: ProcessEntry32W = zeroed();
            pe.dw_size = size_of::<ProcessEntry32W>() as Dword;
            if Process32FirstW(snap.0, &mut pe) == 0 {
                return Err(RamError::KernelQueryFailed {
                    op: "Process32FirstW",
                    code: last_err(),
                });
            }

            let mut list = Vec::with_capacity(256);
            let mut path_buf = [0u16; 1024];
            let hung_pids = forensics::collect_hung_pids();
            let suspended_pids = forensics::collect_suspended_pids();

            loop {
                let pid = pe.th32_process_id;
                let parent_pid = pe.th32_parent_process_id;
                let name = if pid == 0 {
                    "System Idle Process".to_string()
                } else {
                    from_wide_nul(&pe.sz_exe_file)
                };

                let mut working_set = 0u64;
                let mut private_bytes = 0u64;
                let mut paged_pool = 0u64;
                let mut nonpaged_pool = 0u64;
                let mut pagefile_usage = 0u64;
                let mut page_faults = 0u32;
                let mut io_read_bytes = 0u64;
                let mut io_write_bytes = 0u64;
                let mut handle_count = 0u32;
                let mut priority = PriorityLevel::Normal;
                let mut exe = String::new();
                let mut create_time_100ns = 0u64;
                let mut cpu_time_100ns = 0u64;

                if pid > 0
                    && let Some(hproc) = open_process_with_fallback(
                        pid,
                        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ,
                        PROCESS_QUERY_LIMITED_INFORMATION,
                    )
                {
                    let mut pmc: ProcessMemoryCountersEx = zeroed();
                    pmc.cb = size_of::<ProcessMemoryCountersEx>() as Dword;
                    if GetProcessMemoryInfo(
                        hproc.0,
                        &mut pmc,
                        size_of::<ProcessMemoryCountersEx>() as Dword,
                    ) != 0
                    {
                        working_set = pmc.working_set_size as u64;
                        private_bytes = pmc.private_usage as u64;
                        paged_pool = pmc.quota_paged_pool_usage as u64;
                        nonpaged_pool = pmc.quota_non_paged_pool_usage as u64;
                        pagefile_usage = pmc.pagefile_usage as u64;
                        page_faults = pmc.page_fault_count;
                    }
                    handle_count = forensics::query_process_handle_stats(hproc.0).0;
                    let (ior, iow) = forensics::query_process_io_bytes(hproc.0);
                    io_read_bytes = ior;
                    io_write_bytes = iow;

                    let pcls = GetPriorityClass(hproc.0);
                    if pcls != 0 {
                        priority = PriorityLevel::from_win32_class(pcls);
                    }

                    let mut plen = path_buf.len() as Dword;
                    if QueryFullProcessImageNameW(hproc.0, 0, path_buf.as_mut_ptr(), &mut plen) != 0
                    {
                        exe = String::from_utf16_lossy(&path_buf[..plen as usize]);
                    }

                    let (mut c_t, mut e_t, mut k_t, mut u_t): (FileTime, FileTime, FileTime, FileTime) =
                        zeroed();
                    if GetProcessTimes(hproc.0, &mut c_t, &mut e_t, &mut k_t, &mut u_t) != 0 {
                        create_time_100ns =
                            (u64::from(c_t.dw_high_date_time) << 32) | u64::from(c_t.dw_low_date_time);
                        let kt = (u64::from(k_t.dw_high_date_time) << 32) | u64::from(k_t.dw_low_date_time);
                        let ut = (u64::from(u_t.dw_high_date_time) << 32) | u64::from(u_t.dw_low_date_time);
                        cpu_time_100ns = kt.saturating_add(ut);
                    }
                }

                let window_title = win_titles.get(&pid).cloned().unwrap_or_default();
                let icon_data_uri = extras::get_cached_exe_icon(&exe);

                list.push(RawProcessInfo {
                    pid,
                    parent_pid,
                    create_time_100ns,
                    cpu_time_100ns,
                    name,
                    exe,
                    window_title,
                    icon_data_uri,
                    priority,
                    working_set,
                    private_bytes,
                    paged_pool,
                    nonpaged_pool,
                    pagefile_usage,
                    page_faults,
                    io_read_bytes,
                    io_write_bytes,
                    handle_count,
                    not_responding: hung_pids.contains(&pid),
                    externally_suspended: suspended_pids.contains(&pid),
                });

                if Process32NextW(snap.0, &mut pe) == 0 {
                    break;
                }
            }

            Ok(list)
        }
    }

    fn inspect_mapped_files(&self, pid: u32) -> Result<MappedFilesResult, RamError> {
        enable_privilege("SeDebugPrivilege");
        let Some(hproc) = open_process_with_fallback(
            pid,
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
            PROCESS_QUERY_LIMITED_INFORMATION,
        ) else {
            return Ok(MappedFilesResult {
                ok: false,
                pid,
                error: Some(
                    "Access denied (try running as Administrator for system processes).".to_string(),
                ),
                handle_count: 0,
                gdi_objects: 0,
                user_objects: 0,
                parent_pid: 0,
                parent_name: String::new(),
                exe_path: String::new(),
                command_line: String::new(),
                signature_status: "Unavailable".to_string(),
                files: Vec::new(),
                total_files: 0,
                regions: RegionTotals::default(),
            });
        };

        let (handle_count, gdi_objects, user_objects) =
            forensics::query_process_handle_stats(hproc.0);
        let mut exe_buf = [0u16; 1024];
        let mut exe_len = exe_buf.len() as Dword;
        let exe_path = unsafe {
            if QueryFullProcessImageNameW(hproc.0, 0, exe_buf.as_mut_ptr(), &mut exe_len) != 0 {
                String::from_utf16_lossy(&exe_buf[..exe_len as usize])
            } else {
                String::new()
            }
        };
        let command_line = extras::query_process_command_line(pid).unwrap_or_default();
        let signature_status = forensics::verify_exe_signature(&exe_path);
        let (parent_pid, parent_name) = self
            .list_processes()
            .ok()
            .and_then(|list| {
                let ppid = list.iter().find(|p| p.pid == pid)?.parent_pid;
                let pname = list
                    .iter()
                    .find(|p| p.pid == ppid)
                    .map(|p| p.name.clone())
                    .unwrap_or_default();
                Some((ppid, pname))
            })
            .unwrap_or((0, String::new()));

        let device_map = build_device_drive_map();
        let mut files_agg: HashMap<String, MappedFileEntry> = HashMap::new();
        let mut regions = RegionTotals::default();
        let mut name_buf = [0u16; 1024];
        let mut addr: usize = 0;
        let max_addr: usize = 0x7FFF_FFFF_FFFF;
        let mut steps = 0usize;

        unsafe {
            let mut mbi: MemoryBasicInformation = zeroed();
            while addr < max_addr && steps < 25_000 {
                let res = VirtualQueryEx(
                    hproc.0,
                    addr as *const c_void,
                    &mut mbi,
                    size_of::<MemoryBasicInformation>(),
                );
                if res == 0 || mbi.region_size == 0 {
                    break;
                }
                steps += 1;
                let size = mbi.region_size as u64;

                if mbi.state == MEM_COMMIT {
                    if mbi.mem_type == MEM_IMAGE {
                        regions.image = regions.image.saturating_add(size);
                    } else if mbi.mem_type == MEM_MAPPED {
                        regions.mapped = regions.mapped.saturating_add(size);
                    } else if mbi.mem_type == MEM_PRIVATE {
                        regions.private = regions.private.saturating_add(size);
                    }

                    if mbi.mem_type == MEM_IMAGE || mbi.mem_type == MEM_MAPPED {
                        let nchars = GetMappedFileNameW(
                            hproc.0,
                            addr as *const c_void,
                            name_buf.as_mut_ptr(),
                            name_buf.len() as Dword,
                        );
                        if nchars > 0 {
                            let nt_path = String::from_utf16_lossy(&name_buf[..nchars as usize]);
                            let dos_path = nt_device_to_dos(&nt_path, &device_map);
                            let kind = if mbi.mem_type == MEM_IMAGE {
                                "Image (EXE/DLL)"
                            } else {
                                "Mapped File"
                            };
                            let file_name = dos_path
                                .rsplit(['\\', '/'])
                                .next()
                                .unwrap_or(&dos_path)
                                .to_string();

                            files_agg
                                .entry(dos_path.clone())
                                .and_modify(|entry| {
                                    entry.size = entry.size.saturating_add(size);
                                    entry.regions = entry.regions.saturating_add(1);
                                })
                                .or_insert(MappedFileEntry {
                                    path: dos_path,
                                    name: file_name,
                                    kind,
                                    size,
                                    regions: 1,
                                });
                        }
                    }
                }

                let base = if mbi.base_address.is_null() {
                    addr
                } else {
                    mbi.base_address as usize
                };
                let Some(next) = base.checked_add(mbi.region_size) else {
                    break;
                };
                if next <= addr {
                    break;
                }
                addr = next;
            }
        }

        let mut files: Vec<MappedFileEntry> = files_agg.into_values().collect();
        files.sort_by(|a, b| b.size.cmp(&a.size));
        let total_files = files.len();
        files.truncate(250);

        Ok(MappedFilesResult {
            ok: true,
            pid,
            error: None,
            handle_count,
            gdi_objects,
            user_objects,
            parent_pid,
            parent_name,
            exe_path,
            command_line,
            signature_status,
            files,
            total_files,
            regions,
        })
    }

    fn execute_memory_list_cmd(&self, cmd: NtMemoryListCmd) -> Result<(), RamError> {
        enable_privilege("SeProfileSingleProcessPrivilege");
        let val = cmd as u32;
        let status = unsafe {
            NtSetSystemInformation(
                SYSTEM_MEMORY_LIST_INFORMATION,
                (&raw const val).cast::<c_void>(),
                size_of::<u32>() as u32,
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(RamError::NtStatusFailed {
                op: "NtSetSystemInformation",
                status,
            })
        }
    }

    fn flush_system_file_cache(&self) -> Result<(), RamError> {
        const SYSTEM_FILECACHE_INFORMATION_EX: u32 = 81;

        #[repr(C)]
        struct SystemFileCacheInformation {
            current_size: usize,
            peak_size: usize,
            page_fault_count: u32,
            _pad0: u32,
            minimum_working_set: usize,
            maximum_working_set: usize,
            current_size_including_transition_in_pages: usize,
            peak_size_including_transition_in_pages: usize,
            transition_repurpose_count: u32,
            flags: u32,
        }

        enable_privilege("SeIncreaseQuotaPrivilege");
        enable_privilege("SeProfileSingleProcessPrivilege");

        // Pass 1: Standard Win32 System File Cache flush
        let win32_ok = unsafe { SetSystemFileCacheSize(usize::MAX, usize::MAX, 0) } != 0;
        let win32_err = if win32_ok { 0 } else { last_err() };

        // Pass 2: NT Kernel SystemFileCacheInformationEx (81) full System Working Set flush
        let mut info: SystemFileCacheInformation = unsafe { zeroed() };
        info.minimum_working_set = usize::MAX;
        info.maximum_working_set = usize::MAX;
        info.flags = 0;
        let nt_status = unsafe {
            NtSetSystemInformation(
                SYSTEM_FILECACHE_INFORMATION_EX,
                (&raw mut info).cast::<c_void>(),
                size_of::<SystemFileCacheInformation>() as u32,
            )
        };

        if win32_ok || nt_status == 0 {
            Ok(())
        } else {
            Err(RamError::KernelQueryFailed {
                op: "Double-Flush System Working Set (SetSystemFileCacheSize + NtSetSystemInformation(81))",
                code: win32_err,
            })
        }
    }

    fn combine_memory_pages(&self) -> Result<u64, RamError> {
        const SYSTEM_COMBINE_PHYSICAL_MEMORY_INFORMATION: u32 = 130;

        #[repr(C)]
        struct MemoryCombineInformationEx {
            handle: Handle,
            pages_combined: usize,
            flags: u32,
            _pad: u32,
        }

        enable_privilege("SeProfileSingleProcessPrivilege");
        let mut info = MemoryCombineInformationEx {
            handle: null_mut(),
            pages_combined: 0,
            flags: 0,
            _pad: 0,
        };
        let status = unsafe {
            NtSetSystemInformation(
                SYSTEM_COMBINE_PHYSICAL_MEMORY_INFORMATION,
                (&raw mut info).cast::<c_void>(),
                size_of::<MemoryCombineInformationEx>() as u32,
            )
        };
        if status == 0 {
            Ok(info.pages_combined as u64)
        } else {
            Err(RamError::NtStatusFailed {
                op: "NtSetSystemInformation(SystemCombinePhysicalMemoryInformation)",
                status,
            })
        }
    }

    fn trim_process_working_set(&self, pid: u32) -> Result<(), RamError> {
        enable_privilege("SeDebugPrivilege");
        let Some(hproc) = open_process_with_fallback(
            pid,
            PROCESS_QUERY_INFORMATION | PROCESS_SET_QUOTA,
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA,
        ) else {
            return Err(RamError::AccessDenied {
                target: format!("PID {pid}"),
                code: last_err(),
            });
        };
        let ok = unsafe { EmptyWorkingSet(hproc.0) };
        if ok != 0 {
            Ok(())
        } else {
            Err(RamError::KernelQueryFailed {
                op: "EmptyWorkingSet",
                code: last_err(),
            })
        }
    }

    fn suspend_process(&self, pid: u32) -> Result<(), RamError> {
        enable_privilege("SeDebugPrivilege");
        let Some(ptr) = resolve_ntdll_proc("NtSuspendProcess") else {
            return Err(RamError::KernelQueryFailed {
                op: "Resolve NtSuspendProcess",
                code: 127,
            });
        };
        let Some(hproc) =
            OwnedHandle::from_nullable(unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid) })
        else {
            return Err(RamError::AccessDenied {
                target: format!("PID {pid}"),
                code: last_err(),
            });
        };
        let f: unsafe extern "system" fn(Handle) -> i32 = unsafe { transmute(ptr) };
        let st = unsafe { f(hproc.0) };
        if st == 0 {
            Ok(())
        } else {
            Err(RamError::NtStatusFailed {
                op: "NtSuspendProcess",
                status: st,
            })
        }
    }

    fn resume_process(&self, pid: u32) -> Result<(), RamError> {
        enable_privilege("SeDebugPrivilege");
        let Some(ptr) = resolve_ntdll_proc("NtResumeProcess") else {
            return Err(RamError::KernelQueryFailed {
                op: "Resolve NtResumeProcess",
                code: 127,
            });
        };
        let Some(hproc) =
            OwnedHandle::from_nullable(unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid) })
        else {
            return Err(RamError::AccessDenied {
                target: format!("PID {pid}"),
                code: last_err(),
            });
        };
        let f: unsafe extern "system" fn(Handle) -> i32 = unsafe { transmute(ptr) };
        let st = unsafe { f(hproc.0) };
        if st == 0 {
            Ok(())
        } else {
            Err(RamError::NtStatusFailed {
                op: "NtResumeProcess",
                status: st,
            })
        }
    }

    fn pin_process_efficiency_cores(&self, pid: u32, efficiency_only: bool) -> Result<u32, RamError> {
        enable_privilege("SeDebugPrivilege");
        let cores = self.logical_cpu_count().clamp(1, 64);
        let mask: usize = if efficiency_only && cores >= 4 {
            let start = cores / 2;
            let mut m = 0usize;
            for i in start..cores {
                m |= 1usize << i;
            }
            m
        } else if cores >= 64 {
            usize::MAX
        } else {
            (1usize << cores) - 1
        };

        let Some(hproc) = OwnedHandle::from_nullable(unsafe {
            OpenProcess(PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
        }) else {
            return Err(RamError::AccessDenied {
                target: format!("PID {pid}"),
                code: last_err(),
            });
        };
        if unsafe { SetProcessAffinityMask(hproc.0, mask) } != 0 {
            Ok(mask.count_ones())
        } else {
            Err(RamError::KernelQueryFailed {
                op: "SetProcessAffinityMask",
                code: last_err(),
            })
        }
    }

    fn set_process_priority(&self, pid: u32, level: PriorityLevel) -> Result<(), RamError> {
        let Some(cls) = level.to_win32_class() else {
            return Err(RamError::InvalidInput {
                detail: "Realtime priority is disabled to avoid system lockups.".to_string(),
            });
        };
        enable_privilege("SeDebugPrivilege");
        let Some(hproc) =
            OwnedHandle::from_nullable(unsafe { OpenProcess(PROCESS_SET_INFORMATION, 0, pid) })
        else {
            return Err(RamError::AccessDenied {
                target: format!("PID {pid}"),
                code: last_err(),
            });
        };
        if unsafe { SetPriorityClass(hproc.0, cls) } != 0 {
            Ok(())
        } else {
            Err(RamError::KernelQueryFailed {
                op: "SetPriorityClass",
                code: last_err(),
            })
        }
    }

    fn set_process_eco_mode(&self, pid: u32, enable: bool) -> Result<(), RamError> {
        enable_privilege("SeDebugPrivilege");
        forensics::set_process_eco_mode(pid, enable)
    }

    fn set_process_working_set_hard_limit(&self, pid: u32, max_bytes: u64) -> Result<(), RamError> {
        enable_privilege("SeDebugPrivilege");
        forensics::set_process_working_set_hard_limit(pid, max_bytes)
    }

    fn query_cpu_usage_pct(&self) -> f64 {
        forensics::query_cpu_usage_pct()
    }

    fn launch_executable(&self, exe_path: &str) -> Result<(), RamError> {
        forensics::launch_executable(exe_path)
    }

    fn foreground_pid(&self) -> Option<u32> {
        forensics::foreground_pid()
    }

    fn clean_shader_caches(&self) -> ShaderCacheCleanResult {
        forensics::clean_shader_caches()
    }

    fn query_numa_topology(&self) -> NumaTopologyInfo {
        forensics::query_numa_topology()
    }

    fn query_pool_tags(&self) -> PoolTagReport {
        forensics::query_pool_tags()
    }

    fn scan_cached_files(&self) -> CachedFileSummary {
        let Ok(mut procs) = self.list_processes() else {
            return CachedFileSummary::default();
        };
        procs.sort_by(|a, b| b.working_set.cmp(&a.working_set));
        let targets: Vec<u32> = procs
            .into_iter()
            .filter(|p| p.pid > 4 && p.working_set >= 24 * 1024 * 1024)
            .take(18)
            .map(|p| p.pid)
            .collect();
        let scanned = targets.len();
        let mut all = Vec::with_capacity(scanned);
        for pid in targets {
            if let Ok(res) = self.inspect_mapped_files(pid)
                && res.ok
            {
                let entries = res
                    .files
                    .into_iter()
                    .map(|f| (f.path, f.name, f.kind, f.size))
                    .collect();
                all.push(entries);
            }
        }
        forensics::aggregate_cached_files(scanned, all)
    }

    fn reclaim_wsl_memory(&self) -> Result<WslReclaimResult, RamError> {
        let before = self
            .list_processes()
            .ok()
            .map(|list| {
                list.into_iter()
                    .filter(|p| {
                        let n = p.name.to_ascii_lowercase();
                        n == "vmmem" || n == "vmmemwsl"
                    })
                    .map(|p| p.working_set)
                    .sum()
            })
            .unwrap_or(0);
        forensics::reclaim_wsl_memory(before)
    }

    fn query_network_sockets(&self) -> HashMap<u32, ProcessNetInfo> {
        forensics::query_network_sockets()
    }

    fn run_user_hook(&self, command: &str) -> Result<(), RamError> {
        forensics::run_user_hook(command)
    }

    fn terminate_process(&self, pid: u32) -> Result<(), RamError> {
        enable_privilege("SeDebugPrivilege");
        let Some(hproc) =
            OwnedHandle::from_nullable(unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) })
        else {
            return Err(RamError::AccessDenied {
                target: format!("PID {pid}"),
                code: last_err(),
            });
        };
        if unsafe { TerminateProcess(hproc.0, 1) } != 0 {
            Ok(())
        } else {
            Err(RamError::KernelQueryFailed {
                op: "TerminateProcess",
                code: last_err(),
            })
        }
    }

    fn detect_foreground_fullscreen(&self) -> FullscreenState {
        unsafe {
            let hwnd = GetForegroundWindow();
            if hwnd.is_null() {
                return FullscreenState::default();
            }
            let mut rect: Rect = zeroed();
            if GetWindowRect(hwnd, &mut rect) == 0 {
                return FullscreenState::default();
            }
            let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
            let mut mi: MonitorInfo = zeroed();
            mi.cb_size = size_of::<MonitorInfo>() as Dword;
            if GetMonitorInfoW(hmon, &mut mi) == 0 {
                return FullscreenState::default();
            }
            let m = mi.rc_monitor;
            let covers = rect.left <= m.left
                && rect.top <= m.top
                && rect.right >= m.right
                && rect.bottom >= m.bottom;

            let mut fg_pid = 0u32;
            GetWindowThreadProcessId(hwnd, &mut fg_pid);
            let mut proc_name = String::new();
            if fg_pid != 0 && fg_pid != GetCurrentProcessId() {
                if let Some(hp) = OwnedHandle::from_nullable(OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION,
                    0,
                    fg_pid,
                )) {
                    let mut buf = [0u16; 512];
                    let mut len = buf.len() as Dword;
                    if QueryFullProcessImageNameW(hp.0, 0, buf.as_mut_ptr(), &mut len) != 0 {
                        let full = String::from_utf16_lossy(&buf[..len as usize]);
                        proc_name = full.rsplit(['\\', '/']).next().unwrap_or("").to_string();
                    }
                }
            }

            let lower = proc_name.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "" | "explorer.exe" | "shellexperiencehost.exe" | "searchhost.exe"
            ) {
                return FullscreenState {
                    active: false,
                    process: proc_name,
                };
            }

            FullscreenState {
                active: covers,
                process: proc_name,
            }
        }
    }

    fn idle_seconds(&self) -> u64 {
        unsafe {
            let mut lii = LastInputInfo {
                cb_size: size_of::<LastInputInfo>() as u32,
                dw_time: 0,
            };
            if GetLastInputInfo(&mut lii) == 0 {
                return 0;
            }
            let now = GetTickCount();
            u64::from(now.wrapping_sub(lii.dw_time) / 1000)
        }
    }

    fn logical_cpu_count(&self) -> u32 {
        unsafe {
            let mut si: SystemInfo = zeroed();
            GetSystemInfo(&mut si);
            si.number_of_processors.max(1)
        }
    }

    fn query_ram_specs(&self) -> RamHardwareSpecs {
        extras::query_ram_hardware_specs()
    }

    fn query_pc_specs(&self) -> PcSpecsInfo {
        forensics::query_pc_specs()
    }

    fn query_thermal_sensors(&self, gpu_name: &str) -> ThermalSensorsInfo {
        forensics::query_thermal_sensors(gpu_name)
    }

    fn query_battery_status(&self) -> BatteryStatus {
        extras::query_battery_status()
    }

    fn list_browser_tabs(&self) -> Result<Vec<BrowserTabProcess>, RamError> {
        let procs = self.list_processes()?;
        let mut tabs = Vec::new();
        for p in procs {
            let lower = p.name.to_ascii_lowercase();
            let browser = match lower.as_str() {
                "chrome.exe" => "Chrome",
                "msedge.exe" => "Edge",
                "brave.exe" => "Brave",
                "opera.exe" => "Opera",
                "vivaldi.exe" => "Vivaldi",
                _ => continue,
            };
            let cmd = extras::query_process_command_line(p.pid).unwrap_or_default();
            let role = if cmd.contains("--extension-process") {
                "Extension"
            } else if cmd.contains("--type=renderer") {
                "Tab Renderer"
            } else if cmd.contains("--type=gpu-process") {
                "GPU Process"
            } else if cmd.contains("--type=utility") {
                "Utility"
            } else {
                "Main Browser"
            };
            tabs.push(BrowserTabProcess {
                pid: p.pid,
                browser: browser.to_string(),
                role: role.to_string(),
                working_set: p.working_set,
                private_bytes: p.private_bytes,
                window_title: p.window_title,
            });
        }
        tabs.sort_by(|a, b| b.working_set.cmp(&a.working_set));
        tabs.truncate(40);
        Ok(tabs)
    }

    fn run_memory_benchmark(&self) -> MemoryBenchmarkResult {
        extras::run_ram_benchmark()
    }

    fn query_gpu_memory(&self) -> GpuMemoryInfo {
        unsafe {
            let mut factory: *mut c_void = null_mut();
            let hr = CreateDXGIFactory1(&IID_IDXGIFACTORY1, &mut factory);
            if hr < 0 || factory.is_null() {
                return GpuMemoryInfo::default();
            }

            // IDXGIFactory1::EnumAdapters1 is at vtable index 12
            let f_vtbl = *(factory as *const *const *const c_void);
            let enum_adapters1: unsafe extern "system" fn(
                *mut c_void,
                u32,
                *mut *mut c_void,
            ) -> i32 = transmute(*f_vtbl.add(12));

            let mut adapter1: *mut c_void = null_mut();
            let hr_ad = enum_adapters1(factory, 0, &mut adapter1);
            if hr_ad < 0 || adapter1.is_null() {
                com_release(factory);
                return GpuMemoryInfo::default();
            }

            // IDXGIAdapter1::GetDesc1 is at vtable index 10
            let a_vtbl = *(adapter1 as *const *const *const c_void);
            let get_desc1: unsafe extern "system" fn(*mut c_void, *mut DxgiAdapterDesc1) -> i32 =
                transmute(*a_vtbl.add(10));
            let mut desc: DxgiAdapterDesc1 = zeroed();
            let mut info = GpuMemoryInfo::default();
            if get_desc1(adapter1, &mut desc) >= 0 {
                info.available = true;
                info.name = from_wide_nul(&desc.description);
                info.dedicated_total = desc.dedicated_video_memory as u64;
            }

            // QueryInterface (index 0) for IDXGIAdapter3
            let qi: unsafe extern "system" fn(
                *mut c_void,
                *const Guid,
                *mut *mut c_void,
            ) -> i32 = transmute(*a_vtbl.add(0));
            let mut adapter3: *mut c_void = null_mut();
            if qi(adapter1, &IID_IDXGIADAPTER3, &mut adapter3) >= 0 && !adapter3.is_null() {
                // IDXGIAdapter3::QueryVideoMemoryInfo is at vtable index 14
                let a3_vtbl = *(adapter3 as *const *const *const c_void);
                let query_vram: unsafe extern "system" fn(
                    *mut c_void,
                    u32,
                    u32,
                    *mut DxgiQueryVideoMemoryInfo,
                ) -> i32 = transmute(*a3_vtbl.add(14));
                let mut vram: DxgiQueryVideoMemoryInfo = zeroed();
                if query_vram(adapter3, 0, 0, &mut vram) >= 0 {
                    info.usage_bytes = vram.current_usage;
                    info.budget_bytes = vram.budget;
                }
                com_release(adapter3);
            }

            com_release(adapter1);
            com_release(factory);
            info
        }
    }

    fn reset_gpu_driver(&self) -> Result<(), RamError> {
        // Sends official Windows GPU restart shortcut: Win + Ctrl + Shift + B
        const INPUT_KEYBOARD: Dword = 1;
        const KEYEVENTF_KEYUP: Dword = 0x0002;
        const VK_LWIN: u16 = 0x5B;
        const VK_CONTROL: u16 = 0x11;
        const VK_SHIFT: u16 = 0x10;
        const VK_B: u16 = 0x42;

        let make_key = |vk: u16, up: bool| Input {
            input_type: INPUT_KEYBOARD,
            u: InputUnion {
                ki: KeybdInput {
                    w_vk: vk,
                    w_scan: 0,
                    dw_flags: if up { KEYEVENTF_KEYUP } else { 0 },
                    time: 0,
                    dw_extra_info: 0,
                },
                _pad: [0; 8],
            },
        };

        let seq = [
            make_key(VK_LWIN, false),
            make_key(VK_CONTROL, false),
            make_key(VK_SHIFT, false),
            make_key(VK_B, false),
            make_key(VK_B, true),
            make_key(VK_SHIFT, true),
            make_key(VK_CONTROL, true),
            make_key(VK_LWIN, true),
        ];
        let sent = unsafe { SendInput(seq.len() as u32, seq.as_ptr(), size_of::<Input>() as i32) };
        if sent > 0 {
            Ok(())
        } else {
            Err(RamError::KernelQueryFailed {
                op: "SendInput GPU reset",
                code: last_err(),
            })
        }
    }

    fn query_timer_resolution(&self) -> TimerResolutionInfo {
        let Some(ptr) = resolve_ntdll_proc("NtQueryTimerResolution") else {
            return TimerResolutionInfo::default();
        };
        let f: unsafe extern "system" fn(*mut u32, *mut u32, *mut u32) -> i32 =
            unsafe { transmute(ptr) };
        let (mut min_r, mut max_r, mut cur_r) = (0u32, 0u32, 0u32);
        let st = unsafe { f(&mut min_r, &mut max_r, &mut cur_r) };
        if st != 0 {
            return TimerResolutionInfo::default();
        }
        TimerResolutionInfo {
            available: true,
            min_100ns: min_r,
            max_100ns: max_r,
            current_100ns: cur_r,
            current_ms: ((cur_r as f64 / 10_000.0) * 100.0).round() / 100.0,
            boosted: TIMER_BOOSTED.load(Ordering::Relaxed) || cur_r <= 5_500,
        }
    }

    fn set_timer_boost(&self, enable: bool) -> Result<TimerResolutionInfo, RamError> {
        let Some(ptr) = resolve_ntdll_proc("NtSetTimerResolution") else {
            return Err(RamError::KernelQueryFailed {
                op: "Resolve NtSetTimerResolution",
                code: 127,
            });
        };
        let f: unsafe extern "system" fn(u32, u8, *mut u32) -> i32 = unsafe { transmute(ptr) };
        let mut current = 0u32;
        let desired = if enable { 5_000u32 } else { 0u32 };
        let st = unsafe { f(desired, u8::from(enable), &mut current) };
        if st == 0 {
            TIMER_BOOSTED.store(enable, Ordering::Relaxed);
            Ok(self.query_timer_resolution())
        } else {
            Err(RamError::NtStatusFailed {
                op: "NtSetTimerResolution",
                status: st,
            })
        }
    }

    fn flush_dns_cache(&self) -> Result<(), RamError> {
        let wlib = to_wide_null("dnsapi.dll");
        let csym = CString::new("DnsFlushResolverCache").map_err(|_| RamError::InvalidInput {
            detail: "Invalid symbol".to_string(),
        })?;
        unsafe {
            let hmod = LoadLibraryW(wlib.as_ptr());
            if hmod.is_null() {
                return Err(RamError::KernelQueryFailed {
                    op: "LoadLibrary dnsapi.dll",
                    code: last_err(),
                });
            }
            let p = GetProcAddress(hmod, csym.as_ptr());
            if p.is_null() {
                return Err(RamError::KernelQueryFailed {
                    op: "GetProcAddress DnsFlushResolverCache",
                    code: last_err(),
                });
            }
            let f: unsafe extern "system" fn() -> Bool = transmute(p);
            if f() != 0 {
                Ok(())
            } else {
                Err(RamError::KernelQueryFailed {
                    op: "DnsFlushResolverCache",
                    code: last_err(),
                })
            }
        }
    }

    fn get_power_plan(&self) -> PowerPlan {
        unsafe {
            let mut active: *mut Guid = null_mut();
            if PowerGetActiveScheme(null_mut(), &mut active) != 0 || active.is_null() {
                return PowerPlan::Unknown;
            }
            let guid = *active;
            LocalFree(active.cast::<c_void>());
            if guid == GUID_BALANCED {
                PowerPlan::Balanced
            } else if guid == GUID_HIGH_PERF {
                PowerPlan::HighPerformance
            } else if guid == GUID_POWER_SAVER {
                PowerPlan::PowerSaver
            } else {
                PowerPlan::Unknown
            }
        }
    }

    fn set_power_plan(&self, plan: PowerPlan) -> Result<(), RamError> {
        let target = match plan {
            PowerPlan::Balanced => &GUID_BALANCED,
            PowerPlan::HighPerformance => &GUID_HIGH_PERF,
            PowerPlan::PowerSaver => &GUID_POWER_SAVER,
            PowerPlan::Unknown => {
                return Err(RamError::InvalidInput {
                    detail: "Cannot set Unknown power plan".to_string(),
                });
            }
        };
        let code = unsafe { PowerSetActiveScheme(null_mut(), target) };
        if code == 0 {
            Ok(())
        } else {
            Err(RamError::KernelQueryFailed {
                op: "PowerSetActiveScheme",
                code,
            })
        }
    }

    fn query_startup_task(&self) -> bool {
        Command::new("schtasks")
            .args(["/Query", "/TN", STARTUP_TASK_NAME])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    fn set_startup_task(&self, enable: bool) -> Result<(), RamError> {
        if enable {
            let exe = std::env::current_exe().map_err(|e| RamError::StorageFailed {
                op: "resolve exe",
                detail: e.to_string(),
            })?;
            let tr = format!("\"{}\" --minimized", exe.display());
            let out = Command::new("schtasks")
                .args([
                    "/Create",
                    "/TN",
                    STARTUP_TASK_NAME,
                    "/TR",
                    &tr,
                    "/SC",
                    "ONLOGON",
                    "/RL",
                    "HIGHEST",
                    "/F",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| RamError::StorageFailed {
                    op: "schtasks create",
                    detail: e.to_string(),
                })?;
            if out.status.success() {
                Ok(())
            } else {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                Err(RamError::AccessDenied {
                    target: format!("Startup Task ({err})"),
                    code: 5,
                })
            }
        } else {
            let out = Command::new("schtasks")
                .args(["/Delete", "/TN", STARTUP_TASK_NAME, "/F"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| RamError::StorageFailed {
                    op: "schtasks delete",
                    detail: e.to_string(),
                })?;
            if out.status.success() {
                Ok(())
            } else {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                Err(RamError::StorageFailed {
                    op: "schtasks delete",
                    detail: err,
                })
            }
        }
    }

    fn sleep_settle_ms(&self, ms: u64) {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }

    fn list_startup_apps(&self) -> Vec<StartupAppEntry> {
        forensics::list_startup_apps()
    }

    fn set_startup_app_enabled(
        &self,
        source_kind: &str,
        name: &str,
        enable: bool,
    ) -> Result<StartupActionResult, RamError> {
        forensics::set_startup_app_enabled(source_kind, name, enable)
    }

    fn delete_startup_app(
        &self,
        source_kind: &str,
        name: &str,
        exe_path: &str,
    ) -> Result<StartupActionResult, RamError> {
        forensics::delete_startup_app(source_kind, name, exe_path)
    }

    fn open_file_location(&self, path: &str) -> Result<(), RamError> {
        forensics::open_file_location(path)
    }

    fn list_windows_services(&self) -> Vec<WindowsServiceEntry> {
        forensics::list_windows_services()
    }

    fn control_windows_service(
        &self,
        name: &str,
        action: &str,
    ) -> Result<StartupActionResult, RamError> {
        forensics::control_windows_service(name, action)
    }

    fn set_service_start_type(
        &self,
        name: &str,
        start_type: &str,
    ) -> Result<StartupActionResult, RamError> {
        forensics::set_service_start_type(name, start_type)
    }

    fn verify_signature(&self, exe_path: &str) -> String {
        forensics::verify_exe_signature(exe_path)
    }

    fn kill_not_responding(&self) -> Result<KillNotRespondingResult, RamError> {
        let out = Command::new("taskkill.exe")
            .args(["/F", "/FI", "STATUS eq NOT RESPONDING"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| RamError::StorageFailed {
                op: "taskkill not responding",
                detail: e.to_string(),
            })?;

        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let combined = format!("{stdout}\n{stderr}");

        let killed_count = combined
            .lines()
            .filter(|line| {
                let l = line.trim().to_ascii_lowercase();
                l.starts_with("success:") || l.contains("has been terminated")
            })
            .count();

        let detail = if killed_count > 0 {
            format!("Terminated {killed_count} Not Responding app(s).")
        } else if combined.to_ascii_lowercase().contains("no tasks")
            || out.status.success()
        {
            "No Not Responding apps found — all windows responsive.".to_string()
        } else {
            let trimmed = combined.trim();
            if trimmed.is_empty() {
                "taskkill completed with no matching tasks.".to_string()
            } else {
                trimmed.lines().next().unwrap_or("taskkill finished").to_string()
            }
        };

        Ok(KillNotRespondingResult {
            ok: true,
            killed_count,
            detail,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::model::MemorySnapshot;

    #[test]
    fn real_win32_kernel_queries_succeed() {
        let kernel = Win32Kernel;
        let raw = kernel.read_memory_counters().expect("read_memory_counters");
        assert!(raw.physical_total_pages > 0);
        assert!(raw.nt_memory_list.is_some());

        let snap = MemorySnapshot::from_raw(&raw, 1_700_000_000.0, "12:00:00".to_string());
        assert!(snap.physical_total > 0);
        assert!(snap.standby_total > 0);
        assert!(snap.pagefile.commit_limit > 0);

        let procs = kernel.list_processes().expect("list_processes");
        let self_pid = kernel.current_pid();
        assert!(procs.iter().any(|p| p.pid == self_pid));

        let mapped = kernel
            .inspect_mapped_files(self_pid)
            .expect("inspect_mapped_files");
        assert!(mapped.ok);
        assert!(mapped.total_files > 0);

        let timer = kernel.query_timer_resolution();
        assert!(timer.available);
        assert!(kernel.logical_cpu_count() >= 1);
    }
}
