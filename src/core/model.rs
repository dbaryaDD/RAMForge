//! Pure domain types, error model, and kernel memory calculations for RAMForge.
//! Zero direct IO or ambient OS calls live in this module.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

pub const DEFAULT_WHITELIST: &[&str] = &[
    "audiodg.exe",
    "csrss.exe",
    "dwm.exe",
    "explorer.exe",
    "idle",
    "lsass.exe",
    "memory compression",
    "ramforge.exe",
    "services.exe",
    "smss.exe",
    "svchost.exe",
    "system",
    "wininit.exe",
];

/// Critical OS & anti-cheat processes protected by Smart Safety Guard.
pub const CRITICAL_PROTECTED_PROCESSES: &[&str] = &[
    "system",
    "system idle process",
    "idle",
    "registry",
    "memory compression",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "ramforge.exe",
    "vgc.exe",
    "vgtray.exe",
    "easyanticheat.exe",
    "easyanticheat_eos.exe",
    "beservice.exe",
    "bedaisy.sys",
];

pub const DEFAULT_GAMES: &[&str] = &[
    "cs2.exe",
    "cyberpunk2077.exe",
    "dota2.exe",
    "eldenring.exe",
    "gta5.exe",
    "javaw.exe",
    "league of legends.exe",
    "minecraft.exe",
    "robloxplayerbeta.exe",
    "valorant-win64-shipping.exe",
];

pub fn is_critical_process(pid: u32, name: &str) -> bool {
    if pid <= 4 {
        return true;
    }
    let lower = name.trim().to_ascii_lowercase();
    CRITICAL_PROTECTED_PROCESSES.contains(&lower.as_str())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RamError {
    KernelQueryFailed { op: &'static str, code: u32 },
    NtStatusFailed { op: &'static str, status: i32 },
    AccessDenied { target: String, code: u32 },
    SafetyBlocked { target: String, reason: String },
    InvalidInput { detail: String },
    StorageFailed { op: &'static str, detail: String },
}

impl fmt::Display for RamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KernelQueryFailed { op, code } => {
                write!(f, "{op} failed (Win32 error {code})")
            }
            Self::NtStatusFailed { op, status } => {
                write!(f, "{op} failed (NTSTATUS 0x{:08X})", *status as u32)
            }
            Self::AccessDenied { target, code } => {
                write!(f, "Access denied to {target} (Win32 error {code})")
            }
            Self::SafetyBlocked { target, reason } => {
                write!(f, "Safety Guard blocked action on {target}: {reason}")
            }
            Self::InvalidInput { detail } => write!(f, "Invalid input: {detail}"),
            Self::StorageFailed { op, detail } => write!(f, "{op} storage failed: {detail}"),
        }
    }
}

impl std::error::Error for RamError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanAction {
    EmptyWorkingSets,
    EmptySystemWorkingSet,
    EmptyModified,
    EmptyStandby,
    EmptyPriority0Standby,
    CombineMemory,
    SmartClean,
    GamingBoost,
}

impl CleanAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::EmptyWorkingSets => "Empty Working Sets",
            Self::EmptySystemWorkingSet => "Double-Flush System Working Set",
            Self::EmptyModified => "Empty Modified Page List",
            Self::EmptyStandby => "Empty Standby List",
            Self::EmptyPriority0Standby => "Empty Priority 0 Standby",
            Self::CombineMemory => "Combine Duplicate Pages",
            Self::SmartClean => "Smart Deep Clean",
            Self::GamingBoost => "Gaming / Focus Boost",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum NtMemoryListCmd {
    EmptyWorkingSets = 2,
    FlushModifiedList = 3,
    PurgeStandbyList = 4,
    PurgeLowPriorityStandbyList = 5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PriorityLevel {
    Idle,
    BelowNormal,
    Normal,
    AboveNormal,
    High,
    Realtime,
}

impl PriorityLevel {
    pub fn label(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::BelowNormal => "Below Normal",
            Self::Normal => "Normal",
            Self::AboveNormal => "Above Normal",
            Self::High => "High",
            Self::Realtime => "Realtime",
        }
    }

    pub fn from_win32_class(cls: u32) -> Self {
        match cls {
            0x0000_0040 => Self::Idle,
            0x0000_4000 => Self::BelowNormal,
            0x0000_8000 => Self::AboveNormal,
            0x0000_0080 => Self::High,
            0x0000_0100 => Self::Realtime,
            _ => Self::Normal,
        }
    }

    pub fn to_win32_class(self) -> Option<u32> {
        match self {
            Self::Idle => Some(0x0000_0040),
            Self::BelowNormal => Some(0x0000_4000),
            Self::Normal => Some(0x0000_0020),
            Self::AboveNormal => Some(0x0000_8000),
            Self::High => Some(0x0000_0080),
            Self::Realtime => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    #[default]
    Light,
    Dark,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProfileId {
    #[default]
    Balanced,
    Gaming,
    Coding,
    Creator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PowerPlan {
    #[default]
    Balanced,
    HighPerformance,
    PowerSaver,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct PrivilegeStatus {
    pub is_admin: bool,
    pub profile_single_process: bool,
    pub increase_quota: bool,
    pub debug: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct GpuMemoryInfo {
    pub available: bool,
    pub name: String,
    pub dedicated_total: u64,
    pub usage_bytes: u64,
    pub budget_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TimerResolutionInfo {
    pub available: bool,
    pub min_100ns: u32,
    pub max_100ns: u32,
    pub current_100ns: u32,
    pub current_ms: f64,
    pub boosted: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PagefileInfo {
    pub commit_total: u64,
    pub commit_limit: u64,
    pub commit_peak: u64,
    pub pagefile_total: u64,
    pub pagefile_used: u64,
    pub pressure_pct: f64,
    pub high_pressure: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CompressionInfo {
    pub detected: bool,
    pub pid: u32,
    pub compressed_bytes: u64,
    pub private_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RamHardwareSpecs {
    pub available: bool,
    pub memory_type: String,
    pub speed_mts: u32,
    pub configured_speed_mts: u32,
    pub xmp_active: bool,
    pub voltage_mv: u32,
    pub data_width_bits: u16,
    pub total_width_bits: u16,
    pub ecc_supported: bool,
    pub part_number: String,
    pub rank: u8,
    pub total_slots: u32,
    pub used_slots: u32,
    pub channel_mode: String,
    pub form_factor: String,
    pub manufacturer: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PcSpecsInfo {
    pub cpu_name: String,
    pub cpu_base_mhz: u32,
    pub system_model: String,
    pub motherboard: String,
    pub bios_version: String,
    pub os_name: String,
    pub os_build: String,
    pub storage_summary: String,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ThermalZoneReading {
    pub name: String,
    pub temp_c: f64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ThermalSensorsInfo {
    pub cpu_temp_c: Option<f64>,
    pub cpu_source: String,
    pub gpu_temp_c: Option<f64>,
    pub gpu_source: String,
    pub ram_temp_c: Option<f64>,
    pub ram_source: String,
    pub zones: Vec<ThermalZoneReading>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct BatteryStatus {
    pub has_battery: bool,
    pub on_ac: bool,
    pub percent: u8,
    pub charging: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct MemoryBenchmarkResult {
    pub read_gb_s: f64,
    pub write_gb_s: f64,
    pub copy_gb_s: f64,
    pub latency_ns: f64,
    pub buffer_mb: u32,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BrowserTabProcess {
    pub pid: u32,
    pub browser: String,
    pub role: String,
    pub working_set: u64,
    pub private_bytes: u64,
    pub window_title: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QuotaAction {
    Trim,
    Freeze,
    HardLimit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppQuotaRule {
    pub process_name: String,
    pub max_mb: u32,
    pub action: QuotaAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GameShortcut {
    pub name: String,
    pub exe_path: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct MemoryHealthScore {
    pub score: u8,
    pub grade: String,
    pub summary: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct LiveSystemTelemetry {
    pub cpu_pct: f64,
    pub ram_pct: f64,
    pub disk_io_mb_s: f64,
    pub gpu_vram_pct: f64,
    pub ping_ms: Option<u32>,
    pub ping_status: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SpikePrediction {
    pub current_pct: f64,
    pub predicted_15s_pct: f64,
    pub slope_pct_per_min: f64,
    pub warning: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosisFinding {
    pub severity: &'static str, // "high" | "medium" | "info"
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosisReport {
    pub severity: &'static str,
    pub headline: String,
    pub findings: Vec<DiagnosisFinding>,
    pub recommended_action: CleanAction,
    pub recommended_label: String,
}

#[derive(Debug, Clone)]
pub struct RawMemoryCounters {
    pub page_size: u64,
    pub physical_total_pages: u64,
    pub physical_available_pages: u64,
    pub system_cache_pages: u64,
    pub kernel_total_pages: u64,
    pub kernel_paged_pages: u64,
    pub kernel_nonpaged_pages: u64,
    pub commit_total_pages: u64,
    pub commit_limit_pages: u64,
    pub commit_peak_pages: u64,
    pub handle_count: u32,
    pub process_count: u32,
    pub thread_count: u32,
    pub total_pagefile_bytes: u64,
    pub avail_pagefile_bytes: u64,
    pub virtual_total_bytes: u64,
    pub virtual_avail_bytes: u64,
    pub memory_load_pct_hint: u32,
    pub nt_memory_list: Option<RawMemoryListCounts>,
}

#[derive(Debug, Clone)]
pub struct RawMemoryListCounts {
    pub zero_pages: u64,
    pub free_pages: u64,
    pub modified_pages: u64,
    pub modified_no_write_pages: u64,
    pub bad_pages: u64,
    pub standby_by_priority: [u64; 8],
    pub repurposed_by_priority: [u64; 8],
    pub modified_pagefile_pages: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemorySnapshot {
    pub timestamp: f64,
    pub time_str: String,
    pub page_size: u64,
    pub memory_load_pct: f64,
    pub physical_total: u64,
    pub physical_available: u64,
    pub in_use_total: u64,
    pub active: u64,
    pub standby_total: u64,
    pub standby_by_priority: [u64; 8],
    pub repurposed_by_priority: [u64; 8],
    pub modified: u64,
    pub modified_no_write: u64,
    pub modified_pagefile: u64,
    pub zeroed: u64,
    pub free: u64,
    pub free_and_zeroed: u64,
    pub bad: u64,
    pub system_cache: u64,
    pub kernel_total: u64,
    pub kernel_paged: u64,
    pub kernel_nonpaged: u64,
    pub commit_total: u64,
    pub commit_limit: u64,
    pub commit_peak: u64,
    pub pagefile: PagefileInfo,
    pub virtual_total: u64,
    pub virtual_avail: u64,
    pub handles: u32,
    pub processes: u32,
    pub threads: u32,
    pub nt_query_ok: bool,
}

impl MemorySnapshot {
    pub fn from_raw(raw: &RawMemoryCounters, timestamp: f64, time_str: String) -> Self {
        let ps = raw.page_size.max(4096);
        let phys_total = raw.physical_total_pages.saturating_mul(ps);
        let phys_avail = raw.physical_available_pages.saturating_mul(ps);

        let (
            zeroed,
            free,
            modified,
            modified_no_write,
            bad,
            standby_by_priority,
            repurposed_by_priority,
            modified_pagefile,
            standby_total,
            active,
            nt_query_ok,
        ) = if let Some(list) = &raw.nt_memory_list {
            let z = list.zero_pages.saturating_mul(ps);
            let f = list.free_pages.saturating_mul(ps);
            let m = list.modified_pages.saturating_mul(ps);
            let mnw = list.modified_no_write_pages.saturating_mul(ps);
            let b = list.bad_pages.saturating_mul(ps);
            let mut sb = [0u64; 8];
            let mut rp = [0u64; 8];
            let mut sb_sum = 0u64;
            for i in 0..8 {
                sb[i] = list.standby_by_priority[i].saturating_mul(ps);
                rp[i] = list.repurposed_by_priority[i].saturating_mul(ps);
                sb_sum = sb_sum.saturating_add(sb[i]);
            }
            let mp = list.modified_pagefile_pages.saturating_mul(ps);
            let non_active = z
                .saturating_add(f)
                .saturating_add(sb_sum)
                .saturating_add(m)
                .saturating_add(mnw)
                .saturating_add(b);
            let act = phys_total.saturating_sub(non_active);
            (z, f, m, mnw, b, sb, rp, mp, sb_sum, act, true)
        } else {
            (
                phys_avail,
                0,
                0,
                0,
                0,
                [0; 8],
                [0; 8],
                0,
                0,
                phys_total.saturating_sub(phys_avail),
                false,
            )
        };

        let in_use_total = phys_total.saturating_sub(phys_avail);
        let load_pct = if phys_total > 0 {
            ((in_use_total as f64 / phys_total as f64) * 1000.0).round() / 10.0
        } else {
            f64::from(raw.memory_load_pct_hint)
        };

        let commit_total = raw.commit_total_pages.saturating_mul(ps);
        let commit_limit = raw.commit_limit_pages.saturating_mul(ps);
        let commit_peak = raw.commit_peak_pages.saturating_mul(ps);
        let pf_total = raw.total_pagefile_bytes.max(commit_limit);
        let pf_used = pf_total.saturating_sub(raw.avail_pagefile_bytes);
        let pressure_pct = if commit_limit > 0 {
            ((commit_total as f64 / commit_limit as f64) * 1000.0).round() / 10.0
        } else {
            0.0
        };

        let pagefile = PagefileInfo {
            commit_total,
            commit_limit,
            commit_peak,
            pagefile_total: pf_total,
            pagefile_used: pf_used,
            pressure_pct,
            high_pressure: pressure_pct >= 80.0,
        };

        Self {
            timestamp,
            time_str,
            page_size: ps,
            memory_load_pct: load_pct,
            physical_total: phys_total,
            physical_available: phys_avail,
            in_use_total,
            active,
            standby_total,
            standby_by_priority,
            repurposed_by_priority,
            modified,
            modified_no_write,
            modified_pagefile,
            zeroed,
            free,
            free_and_zeroed: free.saturating_add(zeroed),
            bad,
            system_cache: raw.system_cache_pages.saturating_mul(ps),
            kernel_total: raw.kernel_total_pages.saturating_mul(ps),
            kernel_paged: raw.kernel_paged_pages.saturating_mul(ps),
            kernel_nonpaged: raw.kernel_nonpaged_pages.saturating_mul(ps),
            commit_total,
            commit_limit,
            commit_peak,
            pagefile,
            virtual_total: raw.virtual_total_bytes,
            virtual_avail: raw.virtual_avail_bytes,
            handles: raw.handle_count,
            processes: raw.process_count,
            threads: raw.thread_count,
            nt_query_ok,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HistoryPoint {
    pub t: f64,
    pub label: String,
    pub active: u64,
    pub standby: u64,
    pub modified: u64,
    pub free: u64,
    pub load_pct: f64,
}

#[derive(Debug, Clone)]
pub struct RawProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub create_time_100ns: u64,
    pub cpu_time_100ns: u64,
    pub name: String,
    pub exe: String,
    pub window_title: String,
    pub icon_data_uri: String,
    pub priority: PriorityLevel,
    pub working_set: u64,
    pub private_bytes: u64,
    pub paged_pool: u64,
    pub nonpaged_pool: u64,
    pub pagefile_usage: u64,
    pub page_faults: u32,
    pub io_read_bytes: u64,
    pub io_write_bytes: u64,
    pub handle_count: u32,
    pub not_responding: bool,
    pub externally_suspended: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessView {
    pub pid: u32,
    pub parent_pid: u32,
    pub create_time_ms: u64,
    pub tree_depth: u8,
    pub name: String,
    pub exe: String,
    pub window_title: String,
    pub icon_data_uri: String,
    pub priority: String,
    pub priority_key: PriorityLevel,
    pub working_set: u64,
    pub private_bytes: u64,
    pub shareable: u64,
    pub paged_pool: u64,
    pub nonpaged_pool: u64,
    pub pagefile_usage: u64,
    pub page_faults: u32,
    pub page_faults_per_sec: u32,
    pub io_bytes_per_sec: u64,
    pub cpu_pct: f64,
    pub gpu_pct: f64,
    pub handle_count: u32,
    pub tcp_count: u32,
    pub udp_count: u32,
    pub whitelisted: bool,
    pub critical: bool,
    pub frozen: bool,
    pub not_responding: bool,
    pub eco_mode: bool,
    pub ecore_pinned: bool,
    pub delta_bytes: i64,
    pub ws_delta_bytes: i64,
    pub rate_mb_min: f64,
    pub spark: Vec<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessGroup {
    pub name: String,
    pub count: usize,
    pub window_title: String,
    pub icon_data_uri: String,
    pub working_set: u64,
    pub private_bytes: u64,
    pub pids: Vec<u32>,
    pub whitelisted: bool,
    pub critical: bool,
    pub any_frozen: bool,
    pub any_hung: bool,
    pub any_eco: bool,
    pub any_ecore: bool,
    pub tcp_count: u32,
    pub udp_count: u32,
    pub io_bytes_per_sec: u64,
    pub page_faults_per_sec: u32,
    pub ws_delta_bytes: i64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ProcessTotals {
    pub working_set: u64,
    pub private_bytes: u64,
    pub paged_pool: u64,
    pub nonpaged_pool: u64,
    pub pagefile_usage: u64,
    pub page_faults: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessSnapshot {
    pub count: usize,
    pub ghost_count: usize,
    pub totals: ProcessTotals,
    pub compression: CompressionInfo,
    pub processes: Vec<ProcessView>,
    pub groups: Vec<ProcessGroup>,
    pub tree: Vec<ProcessView>,
    pub leak_suspects: Vec<ProcessView>,
    pub resource_leaks: Vec<ResourceLeakEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MappedFileEntry {
    pub path: String,
    pub name: String,
    pub kind: &'static str,
    pub size: u64,
    pub regions: u32,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RegionTotals {
    pub image: u64,
    pub mapped: u64,
    pub private: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MappedFilesResult {
    pub ok: bool,
    pub pid: u32,
    pub error: Option<String>,
    pub handle_count: u32,
    pub gdi_objects: u32,
    pub user_objects: u32,
    pub parent_pid: u32,
    pub parent_name: String,
    pub exe_path: String,
    pub command_line: String,
    pub signature_status: String,
    pub files: Vec<MappedFileEntry>,
    pub total_files: usize,
    pub regions: RegionTotals,
}

#[derive(Debug, Clone, Serialize)]
pub struct BrowserBossResult {
    pub ok: bool,
    pub mode: String,
    pub affected: usize,
    pub saved_bytes: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CleanRecord {
    pub timestamp: f64,
    pub time_str: String,
    pub action: CleanAction,
    pub label: String,
    pub reclaimed_bytes: u64,
    pub before_used_bytes: u64,
    pub after_used_bytes: u64,
    pub before_standby_bytes: u64,
    pub after_standby_bytes: u64,
    pub trimmed_processes: u32,
    pub status: &'static str,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct SnapshotBaseline {
    pub timestamp: f64,
    pub time_str: String,
    pub in_use_total: u64,
    pub standby_total: u64,
    pub proc_ram_by_name: std::collections::HashMap<String, u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessDiffItem {
    pub name: String,
    pub before_bytes: u64,
    pub after_bytes: u64,
    pub delta_bytes: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotDiff {
    pub has_baseline: bool,
    pub baseline_time: String,
    pub elapsed_secs: u64,
    pub ram_delta_bytes: i64,
    pub standby_delta_bytes: i64,
    pub top_gainers: Vec<ProcessDiffItem>,
    pub top_reducers: Vec<ProcessDiffItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AutopilotMode {
    #[default]
    Smart,
    Standby,
    WorkingSets,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AutopilotConfig {
    pub enabled: bool,
    pub mode: AutopilotMode,
    pub ram_threshold_pct: u32,
    pub standby_threshold_gb: f64,
    pub interval_minutes: u32,
    pub cooldown_seconds: u32,
    pub pause_on_fullscreen: bool,
    pub idle_enabled: bool,
    pub idle_minutes: u32,
    pub predictive_shield: bool,
    pub dns_flush_on_boost: bool,
    pub timer_boost_on_game: bool,
    pub power_plan_on_boost: bool,
    pub battery_auto_eco: bool,
    pub foreground_booster: bool,
    pub standby_cap_gb: f64,
    pub clean_on_wake: bool,
    pub auto_clean_low_disk_gb: f64,
    pub auto_clean_high_temp_c: u32,
    pub thermal_zone_enabled: bool,
    pub live_tray_icon: bool,
    pub maintenance_interval_hours: u32,
    pub net_alert_socket_threshold: u32,
}

impl Default for AutopilotConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: AutopilotMode::Smart,
            ram_threshold_pct: 82,
            standby_threshold_gb: 4.0,
            interval_minutes: 15,
            cooldown_seconds: 45,
            pause_on_fullscreen: true,
            idle_enabled: false,
            idle_minutes: 5,
            predictive_shield: true,
            dns_flush_on_boost: true,
            timer_boost_on_game: true,
            power_plan_on_boost: false,
            battery_auto_eco: true,
            foreground_booster: false,
            standby_cap_gb: 0.0,
            clean_on_wake: true,
            auto_clean_low_disk_gb: 0.0,
            auto_clean_high_temp_c: 0,
            thermal_zone_enabled: true,
            live_tray_icon: true,
            maintenance_interval_hours: 0,
            net_alert_socket_threshold: 25,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub theme: ThemeMode,
    pub accent: String,
    pub active_profile: ProfileId,
    pub minimize_to_tray: bool,
    pub whitelist: Vec<String>,
    pub quotas: Vec<AppQuotaRule>,
    pub process_rules: Vec<ProcessRule>,
    pub macros: Vec<CleanMacro>,
    pub game_shortcuts: Vec<GameShortcut>,
    pub autopilot: AutopilotConfig,
    pub game_processes: Vec<String>,
    pub pre_game_hook: String,
    pub post_game_hook: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            theme: ThemeMode::Light,
            accent: "orange".to_string(),
            active_profile: ProfileId::Balanced,
            minimize_to_tray: true,
            whitelist: DEFAULT_WHITELIST.iter().map(|s| (*s).to_string()).collect(),
            quotas: Vec::new(),
            process_rules: Vec::new(),
            macros: Vec::new(),
            game_shortcuts: Vec::new(),
            autopilot: AutopilotConfig::default(),
            game_processes: DEFAULT_GAMES.iter().map(|s| (*s).to_string()).collect(),
            pre_game_hook: String::new(),
            post_game_hook: String::new(),
        }
    }
}

impl AppConfig {
    pub fn normalize(&mut self) {
        let mut wl: BTreeSet<String> = BTreeSet::new();
        for item in &self.whitelist {
            let trimmed = item.trim().to_ascii_lowercase();
            if !trimmed.is_empty() {
                wl.insert(trimmed);
            }
        }
        self.whitelist = wl.into_iter().collect();

        let mut gp: BTreeSet<String> = BTreeSet::new();
        for item in &self.game_processes {
            let trimmed = item.trim().to_ascii_lowercase();
            if !trimmed.is_empty() {
                gp.insert(trimmed);
            }
        }
        self.game_processes = gp.into_iter().collect();

        self.autopilot.ram_threshold_pct = self.autopilot.ram_threshold_pct.clamp(40, 98);
        self.autopilot.standby_threshold_gb = self.autopilot.standby_threshold_gb.clamp(0.5, 64.0);
        self.autopilot.interval_minutes = self.autopilot.interval_minutes.clamp(1, 180);
        self.autopilot.cooldown_seconds = self.autopilot.cooldown_seconds.clamp(10, 600);
        self.autopilot.idle_minutes = self.autopilot.idle_minutes.clamp(1, 120);
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FullscreenState {
    pub active: bool,
    pub process: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct KillNotRespondingResult {
    pub ok: bool,
    pub killed_count: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PoolTagEntry {
    pub tag: String,
    pub subsystem: String,
    pub paged_bytes: u64,
    pub nonpaged_bytes: u64,
    pub total_bytes: u64,
    pub paged_allocs: u32,
    pub nonpaged_allocs: u32,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PoolTagReport {
    pub available: bool,
    pub total_paged_bytes: u64,
    pub total_nonpaged_bytes: u64,
    pub entries: Vec<PoolTagEntry>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NumaNodeInfo {
    pub node_id: u32,
    pub available_bytes: u64,
    pub cpu_count: u32,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct NumaTopologyInfo {
    pub node_count: u32,
    pub large_page_min_bytes: u64,
    pub installed_ram_bytes: u64,
    pub page_size: u64,
    pub nodes: Vec<NumaNodeInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WslReclaimResult {
    pub ok: bool,
    pub detected: bool,
    pub before_bytes: u64,
    pub after_bytes: u64,
    pub reclaimed_bytes: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CachedFileEntry {
    pub name: String,
    pub path: String,
    pub total_bytes: u64,
    pub process_count: usize,
    pub kind: &'static str,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CachedFileSummary {
    pub scanned_processes: usize,
    pub total_mapped_bytes: u64,
    pub entries: Vec<CachedFileEntry>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CommitHeadroomReport {
    pub commit_total: u64,
    pub commit_limit: u64,
    pub headroom_bytes: u64,
    pub pressure_pct: f64,
    pub physical_ratio_pct: f64,
    pub recommended_pf_min_mb: u64,
    pub recommended_pf_max_mb: u64,
    pub risk_level: String,
    pub advice: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ShaderCacheCleanResult {
    pub ok: bool,
    pub freed_bytes: u64,
    pub files_removed: usize,
    pub scanned_dirs: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ProcessNetInfo {
    pub pid: u32,
    pub tcp_established: u32,
    pub tcp_listen: u32,
    pub udp_count: u32,
    pub top_remote: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetworkPeekEntry {
    pub pid: u32,
    pub name: String,
    pub working_set: u64,
    pub tcp_established: u32,
    pub tcp_listen: u32,
    pub udp_count: u32,
    pub top_remote: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CleanTimelinePin {
    pub t: f64,
    pub label: String,
    pub reclaimed_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupAppEntry {
    pub id: String,
    pub name: String,
    pub command: String,
    pub exe_path: String,
    pub exe_name: String,
    pub location: String,
    pub registry_key: String,
    pub source_kind: String, // "hkcu_run" | "hklm_run" | "hklm_wow64" | "user_folder" | "common_folder"
    pub enabled: bool,
    pub file_exists: bool,
    pub file_size_bytes: u64,
    pub modified_str: String,
    pub running: bool,
    pub pids: Vec<u32>,
    pub working_set: u64,
    pub private_bytes: u64,
    pub handle_count: u32,
    pub tcp_count: u32,
    pub impact: String, // "High" | "Medium" | "Low"
    pub signature_status: String,
    pub icon_data_uri: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct StartupActionResult {
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WindowsServiceEntry {
    pub name: String,
    pub display_name: String,
    pub state: String,       // "Running" | "Stopped" | "Paused" | "Pending"
    pub start_type: String,  // "Auto" | "Manual" | "Disabled" | "Boot" | "System"
    pub pid: u32,
    pub working_set: u64,
    pub binary_path: String,
    pub exe_path: String,
    pub account: String,
    pub critical: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct GhostAnomalyEntry {
    pub id: String,
    pub kind: String,     // "Process" | "Startup" | "Service"
    pub risk: String,     // "High" | "Medium" | "Low"
    pub name: String,
    pub subtitle: String,
    pub exe_path: String,
    pub command: String,
    pub pid: u32,
    pub working_set: u64,
    pub net_sockets: u32,
    pub signature_status: String,
    pub reasons: Vec<String>,
    pub source_kind: String,
    pub service_name: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct GhostScanReport {
    pub scanned_processes: usize,
    pub scanned_startup: usize,
    pub scanned_services: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub entries: Vec<GhostAnomalyEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CoreLoadEntry {
    pub core_id: u32,
    pub load_pct: f64,
    pub current_mhz: u32,
    pub max_mhz: u32,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CpuCoresTelemetry {
    pub logical_cores: u32,
    pub avg_load_pct: f64,
    pub avg_mhz: u32,
    pub cores: Vec<CoreLoadEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogicalDriveInfo {
    pub letter: String,
    pub label: String,
    pub drive_type: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub used_bytes: u64,
    pub used_pct: f64,
    pub low_space: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SmartDiskInfo {
    pub index: u32,
    pub model: String,
    pub bus_type: String,
    pub solid_state: bool,
    pub trim_enabled: Option<bool>,
    pub temp_c: Option<i32>,
    pub temp_threshold_c: Option<i32>,
    pub health_status: String,
    pub wear_pct: Option<u8>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CpuPowerInfo {
    pub available: bool,
    pub package_w: Option<f64>,
    pub cores_w: Option<f64>,
    pub graphics_w: Option<f64>,
    pub dram_w: Option<f64>,
    pub source: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct VendorGpuTelemetry {
    pub vendor: String,
    pub available: bool,
    pub temp_c: Option<f64>,
    pub clock_mhz: Option<u32>,
    pub power_w: Option<f64>,
    pub source: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PingTelemetry {
    pub host: String,
    pub ok: bool,
    pub rtt_ms: Option<u32>,
    pub jitter_ms: Option<u32>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TcpConnectionEntry {
    pub pid: u32,
    pub process_name: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub state: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileLockerEntry {
    pub pid: u32,
    pub create_time_ms: u64,
    pub app_name: String,
    pub service_name: String,
    pub kind: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FileLockReport {
    pub ok: bool,
    pub target: String,
    pub files_checked: usize,
    pub lockers: Vec<FileLockerEntry>,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct WindowsTempCleanResult {
    pub ok: bool,
    pub freed_bytes: u64,
    pub files_removed: usize,
    pub categories: Vec<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessRule {
    pub name: String,
    pub enabled: bool,
    pub priority: Option<PriorityLevel>,
    pub eco_qos: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ProcessRuleStat {
    pub name: String,
    pub applied: u32,
    pub denied: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResourceLeakEntry {
    pub kind: String,     // "HandleLeak" | "ZombieChildren" | "IdleOrphans"
    pub severity: String, // "High" | "Medium"
    pub pid: u32,
    pub create_time_ms: u64,
    pub name: String,
    pub count: u64,
    pub growth: i64,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TelemetryBundle {
    pub cpu_cores: CpuCoresTelemetry,
    pub drives: Vec<LogicalDriveInfo>,
    pub smart_disks: Vec<SmartDiskInfo>,
    pub cpu_power: CpuPowerInfo,
    pub vendor_gpu: VendorGpuTelemetry,
    pub ping: PingTelemetry,
    pub thermal_zone_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanMacro {
    pub name: String,
    pub steps: Vec<String>, // "standby" | "working_sets" | "syscache" | "combine" | "dns" | "timer" | "high_perf" | "win_temp"
}

#[derive(Debug, Clone, Serialize)]
pub struct PrefetchFileItem {
    pub name: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PrefetchReport {
    pub file_count: usize,
    pub total_bytes: u64,
    pub sysmain_state: String,
    pub sysmain_start_type: String,
    pub top_files: Vec<PrefetchFileItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostsEntryItem {
    pub ip: String,
    pub host: String,
    pub suspicious: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct HostsGuardReport {
    pub total_entries: usize,
    pub suspicious_count: usize,
    pub entries: Vec<HostsEntryItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PersistenceFinding {
    pub source: String, // "RunOnce" | "Winlogon" | "IFEO"
    pub key: String,
    pub value: String,
    pub risk: String, // "High" | "Medium" | "Info"
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MultiPingItem {
    pub label: String,
    pub host: String,
    pub ok: bool,
    pub rtt_ms: Option<u32>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CrashEventItem {
    pub event_id: u32,
    pub kind: String, // "Crash" | "Hang"
    pub time: String,
    pub app_name: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct BatteryWearReport {
    pub available: bool,
    pub name: String,
    pub design_mwh: u64,
    pub full_charge_mwh: u64,
    pub health_pct: f64,
    pub wear_pct: f64,
    pub cycle_count: u32,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupBackupItem {
    pub source_kind: String,
    pub name: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupBackupSnapshot {
    pub saved_at: String,
    pub count: usize,
    pub items: Vec<StartupBackupItem>,
}

pub fn format_hms_utc_offset(unix_secs: f64, tz_offset_secs: i64) -> String {
    let total = (unix_secs as i64).saturating_add(tz_offset_secs);
    let day_secs = total.rem_euclid(86_400);
    let h = day_secs / 3600;
    let m = (day_secs % 3600) / 60;
    let s = day_secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}
