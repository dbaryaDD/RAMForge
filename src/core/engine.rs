//! Pure Sans-IO core engine for RAMForge — by dbarya.
//! Zero direct IO, zero ambient clocks, and explicit capability injection.

use std::collections::{HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};

use super::model::{
    AppConfig, AppQuotaRule, AutopilotMode, BatteryStatus, BatteryWearReport, BrowserBossResult,
    BrowserTabProcess, CachedFileSummary, CleanAction, CleanMacro, CleanRecord, CleanTimelinePin,
    CommitHeadroomReport, CompressionInfo, CrashEventItem, DEFAULT_WHITELIST, DiagnosisFinding,
    DiagnosisReport, FileLockReport, FullscreenState, GameShortcut, GhostAnomalyEntry,
    GhostScanReport, GpuMemoryInfo, HistoryPoint, HostsGuardReport, KillNotRespondingResult,
    LiveSystemTelemetry, MappedFilesResult, MemoryBenchmarkResult, MemoryHealthScore,
    MemorySnapshot, MultiPingItem, NetworkPeekEntry, NtMemoryListCmd, NumaTopologyInfo,
    PcSpecsInfo, PersistenceFinding, PingTelemetry, PoolTagReport, PowerPlan, PrefetchReport,
    PriorityLevel, PrivilegeStatus, ProcessDiffItem, ProcessGroup, ProcessNetInfo, ProcessRule,
    ProcessRuleStat, ProcessSnapshot, ProcessTotals, ProcessView, ProfileId, QuotaAction, RamError,
    RamHardwareSpecs, RawMemoryCounters, RawProcessInfo, ResourceLeakEntry, ShaderCacheCleanResult,
    SnapshotBaseline, SnapshotDiff, SpikePrediction, StartupActionResult, StartupAppEntry,
    StartupBackupItem, StartupBackupSnapshot, TcpConnectionEntry, TelemetryBundle, ThemeMode,
    ThermalSensorsInfo, TimerResolutionInfo, WindowsServiceEntry, WindowsTempCleanResult,
    WslReclaimResult, format_hms_utc_offset, is_critical_process,
};

pub trait KernelPort {
    fn current_pid(&self) -> u32;
    fn privilege_status(&self) -> PrivilegeStatus;
    fn read_memory_counters(&self) -> Result<RawMemoryCounters, RamError>;
    fn list_processes(&self) -> Result<Vec<RawProcessInfo>, RamError>;
    fn inspect_mapped_files(&self, pid: u32) -> Result<MappedFilesResult, RamError>;
    fn execute_memory_list_cmd(&self, cmd: NtMemoryListCmd) -> Result<(), RamError>;
    fn flush_system_file_cache(&self) -> Result<(), RamError>;
    fn combine_memory_pages(&self) -> Result<u64, RamError>;
    fn trim_process_working_set(&self, pid: u32) -> Result<(), RamError>;
    fn suspend_process(&self, pid: u32) -> Result<(), RamError>;
    fn resume_process(&self, pid: u32) -> Result<(), RamError>;
    fn pin_process_efficiency_cores(&self, pid: u32, efficiency_only: bool) -> Result<u32, RamError>;
    fn set_process_priority(&self, pid: u32, level: PriorityLevel) -> Result<(), RamError>;
    fn set_process_eco_mode(&self, pid: u32, enable: bool) -> Result<(), RamError>;
    fn set_process_working_set_hard_limit(&self, pid: u32, max_bytes: u64) -> Result<(), RamError>;
    fn terminate_process(&self, pid: u32) -> Result<(), RamError>;
    fn kill_not_responding(&self) -> Result<KillNotRespondingResult, RamError>;
    fn detect_foreground_fullscreen(&self) -> FullscreenState;
    fn foreground_pid(&self) -> Option<u32>;
    fn idle_seconds(&self) -> u64;
    fn logical_cpu_count(&self) -> u32;
    fn query_cpu_usage_pct(&self) -> f64;
    fn launch_executable(&self, exe_path: &str) -> Result<(), RamError>;
    fn query_gpu_memory(&self) -> GpuMemoryInfo;
    fn reset_gpu_driver(&self) -> Result<(), RamError>;
    fn clean_shader_caches(&self) -> ShaderCacheCleanResult;
    fn query_ram_specs(&self) -> RamHardwareSpecs;
    fn query_pc_specs(&self) -> PcSpecsInfo;
    fn query_thermal_sensors(&self, gpu_name: &str) -> ThermalSensorsInfo;
    fn query_numa_topology(&self) -> NumaTopologyInfo;
    fn query_pool_tags(&self) -> PoolTagReport;
    fn scan_cached_files(&self) -> CachedFileSummary;
    fn reclaim_wsl_memory(&self) -> Result<WslReclaimResult, RamError>;
    fn query_network_sockets(&self) -> HashMap<u32, ProcessNetInfo>;
    fn run_user_hook(&self, command: &str) -> Result<(), RamError>;
    fn query_battery_status(&self) -> BatteryStatus;
    fn list_browser_tabs(&self) -> Result<Vec<BrowserTabProcess>, RamError>;
    fn run_memory_benchmark(&self) -> MemoryBenchmarkResult;
    fn query_timer_resolution(&self) -> TimerResolutionInfo;
    fn set_timer_boost(&self, enable: bool) -> Result<TimerResolutionInfo, RamError>;
    fn flush_dns_cache(&self) -> Result<(), RamError>;
    fn get_power_plan(&self) -> PowerPlan;
    fn set_power_plan(&self, plan: PowerPlan) -> Result<(), RamError>;
    fn query_startup_task(&self) -> bool;
    fn set_startup_task(&self, enable: bool) -> Result<(), RamError>;
    fn list_startup_apps(&self) -> Vec<StartupAppEntry>;
    fn set_startup_app_enabled(&self, source_kind: &str, name: &str, enable: bool) -> Result<StartupActionResult, RamError>;
    fn delete_startup_app(&self, source_kind: &str, name: &str, exe_path: &str) -> Result<StartupActionResult, RamError>;
    fn list_windows_services(&self) -> Vec<WindowsServiceEntry>;
    fn control_windows_service(&self, name: &str, action: &str) -> Result<StartupActionResult, RamError>;
    fn set_service_start_type(&self, name: &str, start_type: &str) -> Result<StartupActionResult, RamError>;
    fn verify_signature(&self, exe_path: &str) -> String;
    fn open_file_location(&self, path: &str) -> Result<(), RamError>;
    fn sleep_settle_ms(&self, ms: u64);
}

pub trait Clock {
    fn now_unix_secs(&self) -> f64;
    fn local_utc_offset_secs(&self) -> i64;
}

pub trait ConfigStore {
    fn load(&self) -> Result<Option<String>, RamError>;
    fn save(&self, json: &str) -> Result<(), RamError>;
}

pub trait ReportStore {
    fn save_report(&self, filename: &str, json: &str) -> Result<String, RamError>;
}

#[derive(Debug, Clone, Serialize)]
pub struct CleanOutcome {
    pub ok: bool,
    pub record: CleanRecord,
    pub snapshot: MemorySnapshot,
    pub total_reclaimed_bytes: u64,
    pub autopilot_trigger: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HardwareStatus {
    pub gpu: GpuMemoryInfo,
    pub ram_specs: RamHardwareSpecs,
    pub pc_specs: PcSpecsInfo,
    pub thermals: ThermalSensorsInfo,
    pub numa: NumaTopologyInfo,
    pub battery: BatteryStatus,
    pub timer: TimerResolutionInfo,
    pub power_plan: PowerPlan,
    pub cpu_cores: u32,
    pub idle_secs: u64,
    pub startup_enabled: bool,
    pub wsl_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DashboardState {
    pub snapshot: MemorySnapshot,
    pub history: Vec<HistoryPoint>,
    pub clean_pins: Vec<CleanTimelinePin>,
    pub peak_active_bytes: u64,
    pub commit_headroom: CommitHeadroomReport,
    pub health_score: MemoryHealthScore,
    pub telemetry: LiveSystemTelemetry,
    pub privileges: PrivilegeStatus,
    pub config: AppConfig,
    pub clean_logs: Vec<CleanRecord>,
    pub total_reclaimed_bytes: u64,
    pub fullscreen: FullscreenState,
    pub prediction: SpikePrediction,
    pub compression: CompressionInfo,
    pub hardware: HardwareStatus,
    pub has_baseline: bool,
    pub autopilot_event: Option<AutopilotEventView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AutopilotEventView {
    pub time: f64,
    pub trigger: String,
    pub reclaimed_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrimProcessOutcome {
    pub ok: bool,
    pub pid: u32,
    pub name: String,
    pub saved_bytes: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupActionOutcome {
    pub ok: bool,
    pub name: String,
    pub affected: u32,
    pub saved_bytes: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WhitelistOutcome {
    pub ok: bool,
    pub added: bool,
    pub whitelist: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportOutcome {
    pub ok: bool,
    pub path: String,
    pub filename: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct AutopilotPatch {
    pub enabled: Option<bool>,
    pub mode: Option<AutopilotMode>,
    pub ram_threshold_pct: Option<u32>,
    pub standby_threshold_gb: Option<f64>,
    pub interval_minutes: Option<u32>,
    pub pause_on_fullscreen: Option<bool>,
    pub idle_enabled: Option<bool>,
    pub idle_minutes: Option<u32>,
    pub predictive_shield: Option<bool>,
    pub dns_flush_on_boost: Option<bool>,
    pub timer_boost_on_game: Option<bool>,
    pub power_plan_on_boost: Option<bool>,
    pub battery_auto_eco: Option<bool>,
    pub foreground_booster: Option<bool>,
    pub standby_cap_gb: Option<f64>,
    pub clean_on_wake: Option<bool>,
    pub auto_clean_low_disk_gb: Option<f64>,
    pub auto_clean_high_temp_c: Option<u32>,
    pub thermal_zone_enabled: Option<bool>,
    pub live_tray_icon: Option<bool>,
    pub maintenance_interval_hours: Option<u32>,
    pub net_alert_socket_threshold: Option<u32>,
    pub pre_game_hook: Option<String>,
    pub post_game_hook: Option<String>,
    pub minimize_to_tray: Option<bool>,
    pub theme: Option<ThemeMode>,
    pub accent: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ReportDocument<'a> {
    app: &'static str,
    exported_unix_secs: f64,
    exported_time: String,
    privileges: &'a PrivilegeStatus,
    memory_snapshot: &'a MemorySnapshot,
    top_processes: &'a [ProcessView],
    leak_suspects: &'a [ProcessView],
    clean_logs: &'a VecDeque<CleanRecord>,
    total_reclaimed_bytes: u64,
}

pub struct RamEngine<K, C, S> {
    kernel: K,
    clock: C,
    config_store: S,
    pub config: AppConfig,
    pub privileges: PrivilegeStatus,
    pub history: VecDeque<HistoryPoint>,
    pub clean_logs: VecDeque<CleanRecord>,
    pub total_reclaimed_bytes: u64,
    proc_history: HashMap<(u32, u64), VecDeque<(f64, u64)>>,
    prev_ws_by_pid: HashMap<u32, u64>,
    prev_io_by_pid: HashMap<u32, (f64, u64, u32)>,
    prev_cpu_by_pid: HashMap<(u32, u64), (f64, u64)>,
    handle_baseline: HashMap<(u32, u64), u32>,
    rule_seen: HashSet<(u32, u64)>,
    rule_stats: HashMap<String, (u32, u32)>,
    last_ping: PingTelemetry,
    last_ping_ts: f64,
    last_maintenance_ts: f64,
    frozen_pids: HashSet<u32>,
    eco_pids: HashSet<u32>,
    ecore_pids: HashSet<u32>,
    baseline: Option<SnapshotBaseline>,
    last_compression: CompressionInfo,
    last_wsl_bytes: u64,
    last_disk_io_mb_s: f64,
    last_leak_count: usize,
    cached_ram_specs: RamHardwareSpecs,
    cached_pc_specs: PcSpecsInfo,
    cached_numa: NumaTopologyInfo,
    last_battery_on_ac: Option<bool>,
    last_boosted_fg_pid: Option<u32>,
    peak_active_bytes: u64,
    clean_pins: VecDeque<CleanTimelinePin>,
    last_autopilot_clean: Option<f64>,
    pending_autopilot_event: Option<AutopilotEventView>,
}

impl<K: KernelPort, C: Clock, S: ConfigStore> RamEngine<K, C, S> {
    pub fn new(kernel: K, clock: C, config_store: S) -> Result<Self, RamError> {
        let mut config = match config_store.load()? {
            Some(raw) => serde_json::from_str::<AppConfig>(&raw).map_err(|e| {
                RamError::StorageFailed {
                    op: "parse config",
                    detail: e.to_string(),
                }
            })?,
            None => AppConfig::default(),
        };
        config.normalize();
        let privileges = kernel.privilege_status();
        let cached_ram_specs = kernel.query_ram_specs();
        let cached_pc_specs = kernel.query_pc_specs();
        let cached_numa = kernel.query_numa_topology();

        Ok(Self {
            kernel,
            clock,
            config_store,
            config,
            privileges,
            history: VecDeque::with_capacity(90),
            clean_logs: VecDeque::with_capacity(50),
            total_reclaimed_bytes: 0,
            proc_history: HashMap::new(),
            prev_ws_by_pid: HashMap::new(),
            prev_io_by_pid: HashMap::new(),
            prev_cpu_by_pid: HashMap::new(),
            handle_baseline: HashMap::new(),
            rule_seen: HashSet::new(),
            rule_stats: HashMap::new(),
            last_ping: PingTelemetry {
                host: "1.1.1.1".to_string(),
                ok: false,
                rtt_ms: None,
                jitter_ms: None,
                status: "idle".to_string(),
            },
            last_ping_ts: 0.0,
            last_maintenance_ts: 0.0,
            frozen_pids: HashSet::new(),
            eco_pids: HashSet::new(),
            ecore_pids: HashSet::new(),
            baseline: None,
            last_compression: CompressionInfo::default(),
            last_wsl_bytes: 0,
            last_disk_io_mb_s: 0.0,
            last_leak_count: 0,
            cached_ram_specs,
            cached_pc_specs,
            cached_numa,
            last_battery_on_ac: None,
            last_boosted_fg_pid: None,
            peak_active_bytes: 0,
            clean_pins: VecDeque::with_capacity(20),
            last_autopilot_clean: None,
            pending_autopilot_event: None,
        })
    }

    pub fn take_memory_snapshot(&mut self, record_history: bool) -> Result<MemorySnapshot, RamError> {
        let raw = self.kernel.read_memory_counters()?;
        let now = self.clock.now_unix_secs();
        let tz = self.clock.local_utc_offset_secs();
        let time_str = format_hms_utc_offset(now, tz);
        let snap = MemorySnapshot::from_raw(&raw, now, time_str);

        if record_history {
            if snap.active > self.peak_active_bytes {
                self.peak_active_bytes = snap.active;
            }
            if self.history.len() >= 90 {
                self.history.pop_front();
            }
            self.history.push_back(HistoryPoint {
                t: now,
                label: snap.time_str.clone(),
                active: snap.active,
                standby: snap.standby_total,
                modified: snap.modified.saturating_add(snap.modified_no_write),
                free: snap.free_and_zeroed,
                load_pct: snap.memory_load_pct,
            });
        }
        Ok(snap)
    }

    /// Memory Commit vs Physical Headroom Predictor (pure sans-IO).
    pub fn compute_commit_headroom(&self, snap: &MemorySnapshot) -> CommitHeadroomReport {
        let limit = snap.commit_limit.max(1);
        let headroom = snap.commit_limit.saturating_sub(snap.commit_total);
        let pressure_pct = ((snap.commit_total as f64 / limit as f64) * 1000.0).round() / 10.0;
        let phys = snap.physical_total.max(1);
        let phys_ratio_pct = ((snap.commit_total as f64 / phys as f64) * 1000.0).round() / 10.0;
        let phys_mb = snap.physical_total / (1024 * 1024);
        let rec_min = (phys_mb / 2).clamp(2048, 16_384);
        let rec_max = phys_mb.saturating_mul(2).clamp(8192, 65_536);

        let (risk_level, advice) = if pressure_pct >= 88.0 {
            (
                "critical",
                "Commit near limit! Increase Pagefile or trim heavy apps to prevent OOM crashes.",
            )
        } else if pressure_pct >= 72.0 {
            (
                "elevated",
                "Commit charge rising above 72%. Consider Smart Clean or closing idle browser tabs.",
            )
        } else {
            (
                "healthy",
                "Plenty of virtual commit headroom available.",
            )
        };

        CommitHeadroomReport {
            commit_total: snap.commit_total,
            commit_limit: snap.commit_limit,
            headroom_bytes: headroom,
            pressure_pct,
            physical_ratio_pct: phys_ratio_pct,
            recommended_pf_min_mb: rec_min,
            recommended_pf_max_mb: rec_max,
            risk_level: risk_level.to_string(),
            advice: advice.to_string(),
        }
    }

    /// System Integrity & Memory Pressure Score (0–100, pure sans-IO).
    pub fn compute_health_score(
        &self,
        snap: &MemorySnapshot,
        commit: &CommitHeadroomReport,
    ) -> MemoryHealthScore {
        let mut penalty = 0.0;
        if snap.memory_load_pct > 55.0 {
            penalty += (snap.memory_load_pct - 55.0) * 1.15;
        }
        if commit.pressure_pct > 65.0 {
            penalty += (commit.pressure_pct - 65.0) * 0.85;
        }
        if snap.pagefile.pressure_pct > 60.0 {
            penalty += (snap.pagefile.pressure_pct - 60.0) * 0.5;
        }
        penalty += (self.last_leak_count.min(5) as f64) * 3.5;

        let score = (100.0 - penalty).clamp(5.0, 100.0).round() as u8;
        let (grade, summary) = match score {
            90..=100 => ("A+", "Optimal memory headroom & zero pressure."),
            80..=89 => ("A", "Healthy memory balance with strong headroom."),
            68..=79 => ("B", "Moderate load — Standby purge can free extra RAM."),
            50..=67 => ("C", "Elevated memory pressure — consider Smart Clean."),
            _ => ("D", "High RAM/Commit pressure — optimize or trim heavy apps."),
        };
        MemoryHealthScore {
            score,
            grade: grade.to_string(),
            summary: summary.to_string(),
        }
    }

    /// Pure sans-IO live tooltip string for System Tray hover telemetry.
    pub fn format_tray_tooltip(&self, snap: &MemorySnapshot, gpu: &GpuMemoryInfo) -> String {
        let used_gb = snap.in_use_total as f64 / (1024.0 * 1024.0 * 1024.0);
        let tot_gb = snap.physical_total as f64 / (1024.0 * 1024.0 * 1024.0);
        let sb_gb = snap.standby_total as f64 / (1024.0 * 1024.0 * 1024.0);
        if gpu.available {
            let gpu_gb = gpu.usage_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
            format!(
                "RAMForge • RAM {:.0}% ({:.1}/{:.0}GB) • SB {:.1}GB • GPU {:.1}GB",
                snap.memory_load_pct, used_gb, tot_gb, sb_gb, gpu_gb
            )
        } else {
            format!(
                "RAMForge • RAM {:.0}% ({:.1}/{:.0} GB) • Standby {:.1} GB",
                snap.memory_load_pct, used_gb, tot_gb, sb_gb
            )
        }
    }

    /// Predictive RAM Spike Shield: linear regression over recent load samples.
    pub fn predict_ram_spike(&self, current_pct: f64) -> SpikePrediction {
        let n = self.history.len().min(20);
        if n < 5 {
            return SpikePrediction {
                current_pct,
                predicted_15s_pct: current_pct,
                slope_pct_per_min: 0.0,
                warning: false,
            };
        }

        let slice: Vec<&HistoryPoint> = self.history.iter().rev().take(n).collect();
        let t0 = slice.last().map_or(0.0, |p| p.t);
        let mut sum_x = 0.0;
        let mut sum_y = 0.0;
        let mut sum_xx = 0.0;
        let mut sum_xy = 0.0;
        let nf = n as f64;

        for pt in &slice {
            let x = pt.t - t0;
            let y = pt.load_pct;
            sum_x += x;
            sum_y += y;
            sum_xx += x * x;
            sum_xy += x * y;
        }

        let denom = nf * sum_xx - sum_x * sum_x;
        let slope_per_sec = if denom.abs() > 1e-6 {
            (nf * sum_xy - sum_x * sum_y) / denom
        } else {
            0.0
        };
        let slope_per_min = (slope_per_sec * 60.0 * 10.0).round() / 10.0;
        let pred_15s = ((current_pct + slope_per_sec * 15.0).clamp(0.0, 100.0) * 10.0).round() / 10.0;
        let warning = slope_per_min >= 4.0 && pred_15s >= 88.0;

        SpikePrediction {
            current_pct,
            predicted_15s_pct: pred_15s,
            slope_pct_per_min: slope_per_min,
            warning,
        }
    }

    pub fn collect_processes(&mut self) -> Result<ProcessSnapshot, RamError> {
        let raw_list = self.kernel.list_processes()?;
        let now = self.clock.now_unix_secs();
        let whitelist: HashSet<String> = self.config.whitelist.iter().cloned().collect();

        let mut totals = ProcessTotals::default();
        let mut views = Vec::with_capacity(raw_list.len());
        let mut seen_keys = HashSet::with_capacity(raw_list.len());
        let mut alive_pids = HashSet::with_capacity(raw_list.len());
        let mut compression = CompressionInfo::default();
        let mut group_map: HashMap<String, ProcessGroup> = HashMap::new();
        let net_map = self.kernel.query_network_sockets();
        let mut wsl_bytes = 0u64;
        let mut total_io_bps = 0u64;
        let mut next_ws_map: HashMap<u32, u64> = HashMap::with_capacity(raw_list.len());
        let mut next_io_map: HashMap<u32, (f64, u64, u32)> = HashMap::with_capacity(raw_list.len());
        let mut next_cpu_map: HashMap<(u32, u64), (f64, u64)> = HashMap::with_capacity(raw_list.len());
        let logical_cores = self.kernel.logical_cpu_count().max(1) as f64;
        let gpu_proc_map = crate::sys::telemetry::read_per_process_gpu_pct();

        for proc_info in raw_list {
            let key = (proc_info.pid, proc_info.create_time_100ns);
            seen_keys.insert(key);
            alive_pids.insert(proc_info.pid);

            let lower_name = proc_info.name.to_ascii_lowercase();
            if lower_name == "memory compression" {
                compression = CompressionInfo {
                    detected: true,
                    pid: proc_info.pid,
                    compressed_bytes: proc_info.working_set.max(proc_info.private_bytes),
                    private_bytes: proc_info.private_bytes,
                };
            }
            if lower_name == "vmmem" || lower_name == "vmmemwsl" {
                wsl_bytes = wsl_bytes.saturating_add(proc_info.working_set);
            }

            let prev_ws = self.prev_ws_by_pid.get(&proc_info.pid).copied();
            let ws_delta_bytes = prev_ws.map_or(0, |old| proc_info.working_set as i64 - old as i64);
            next_ws_map.insert(proc_info.pid, proc_info.working_set);

            let io_total = proc_info.io_read_bytes.saturating_add(proc_info.io_write_bytes);
            let (io_bytes_per_sec, page_faults_per_sec) =
                if let Some(&(prev_t, prev_io, prev_pf)) = self.prev_io_by_pid.get(&proc_info.pid) {
                    let dt = (now - prev_t).max(0.25);
                    let dio = io_total.saturating_sub(prev_io) as f64 / dt;
                    let dpf = proc_info.page_faults.saturating_sub(prev_pf) as f64 / dt;
                    (dio as u64, dpf as u32)
                } else {
                    (0, 0)
                };
            total_io_bps = total_io_bps.saturating_add(io_bytes_per_sec);
            next_io_map.insert(proc_info.pid, (now, io_total, proc_info.page_faults));

            let cpu_pct = if let Some(&(prev_t, prev_cpu)) = self.prev_cpu_by_pid.get(&key) {
                let dt_100ns = ((now - prev_t).max(0.25)) * 10_000_000.0;
                let dcpu = proc_info.cpu_time_100ns.saturating_sub(prev_cpu) as f64;
                let pct = ((dcpu / (dt_100ns * logical_cores)) * 100.0).clamp(0.0, 100.0);
                (pct * 10.0).round() / 10.0
            } else {
                0.0
            };
            next_cpu_map.insert(key, (now, proc_info.cpu_time_100ns));
            self.handle_baseline.entry(key).or_insert(proc_info.handle_count);
            let gpu_pct = gpu_proc_map.get(&proc_info.pid).copied().unwrap_or(0.0);
            let create_time_ms = crate::sys::telemetry::filetime_to_unix_ms(proc_info.create_time_100ns);

            let hist = self
                .proc_history
                .entry(key)
                .or_insert_with(|| VecDeque::with_capacity(24));
            if hist.len() >= 24 {
                hist.pop_front();
            }
            hist.push_back((now, proc_info.private_bytes));

            let (delta_bytes, rate_mb_min) = if hist.len() >= 2 {
                let (t0, p0) = hist.front().copied().unwrap_or((now, proc_info.private_bytes));
                let dt = (now - t0).max(1.0);
                let delta = proc_info.private_bytes as i64 - p0 as i64;
                let rate = (delta as f64 / (1024.0 * 1024.0)) / (dt / 60.0);
                (delta, (rate * 100.0).round() / 100.0)
            } else {
                (0, 0.0)
            };

            let spark: Vec<u64> = hist
                .iter()
                .rev()
                .take(12)
                .map(|&(_, bytes)| bytes)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();

            totals.working_set = totals.working_set.saturating_add(proc_info.working_set);
            totals.private_bytes = totals.private_bytes.saturating_add(proc_info.private_bytes);
            totals.paged_pool = totals.paged_pool.saturating_add(proc_info.paged_pool);
            totals.nonpaged_pool = totals.nonpaged_pool.saturating_add(proc_info.nonpaged_pool);
            totals.pagefile_usage = totals.pagefile_usage.saturating_add(proc_info.pagefile_usage);
            totals.page_faults = totals.page_faults.saturating_add(u64::from(proc_info.page_faults));

            let whitelisted = whitelist.contains(&lower_name);
            let critical = is_critical_process(proc_info.pid, &proc_info.name);
            let frozen = self.frozen_pids.contains(&proc_info.pid) || proc_info.externally_suspended;
            let eco_mode = self.eco_pids.contains(&proc_info.pid);
            let ecore_pinned = self.ecore_pids.contains(&proc_info.pid);
            let shareable = proc_info.working_set.saturating_sub(proc_info.private_bytes);
            let net = net_map.get(&proc_info.pid);
            let tcp_count = net.map_or(0, |n| n.tcp_established + n.tcp_listen);
            let udp_count = net.map_or(0, |n| n.udp_count);

            group_map
                .entry(lower_name.clone())
                .and_modify(|g| {
                    g.count += 1;
                    g.working_set = g.working_set.saturating_add(proc_info.working_set);
                    g.private_bytes = g.private_bytes.saturating_add(proc_info.private_bytes);
                    g.pids.push(proc_info.pid);
                    g.any_frozen |= frozen;
                    g.any_hung |= proc_info.not_responding;
                    g.any_eco |= eco_mode;
                    g.any_ecore |= ecore_pinned;
                    g.critical |= critical;
                    g.tcp_count = g.tcp_count.saturating_add(tcp_count);
                    g.udp_count = g.udp_count.saturating_add(udp_count);
                    g.io_bytes_per_sec = g.io_bytes_per_sec.saturating_add(io_bytes_per_sec);
                    g.page_faults_per_sec = g.page_faults_per_sec.saturating_add(page_faults_per_sec);
                    g.ws_delta_bytes = g.ws_delta_bytes.saturating_add(ws_delta_bytes);
                    if g.window_title.is_empty() && !proc_info.window_title.is_empty() {
                        g.window_title = proc_info.window_title.clone();
                    }
                    if g.icon_data_uri.is_empty() && !proc_info.icon_data_uri.is_empty() {
                        g.icon_data_uri = proc_info.icon_data_uri.clone();
                    }
                })
                .or_insert_with(|| ProcessGroup {
                    name: proc_info.name.clone(),
                    count: 1,
                    window_title: proc_info.window_title.clone(),
                    icon_data_uri: proc_info.icon_data_uri.clone(),
                    working_set: proc_info.working_set,
                    private_bytes: proc_info.private_bytes,
                    pids: vec![proc_info.pid],
                    whitelisted,
                    critical,
                    any_frozen: frozen,
                    any_hung: proc_info.not_responding,
                    any_eco: eco_mode,
                    any_ecore: ecore_pinned,
                    tcp_count,
                    udp_count,
                    io_bytes_per_sec,
                    page_faults_per_sec,
                    ws_delta_bytes,
                });

            views.push(ProcessView {
                pid: proc_info.pid,
                parent_pid: proc_info.parent_pid,
                create_time_ms,
                tree_depth: 0,
                name: proc_info.name,
                exe: proc_info.exe,
                window_title: proc_info.window_title,
                icon_data_uri: proc_info.icon_data_uri,
                priority: proc_info.priority.label().to_string(),
                priority_key: proc_info.priority,
                working_set: proc_info.working_set,
                private_bytes: proc_info.private_bytes,
                shareable,
                paged_pool: proc_info.paged_pool,
                nonpaged_pool: proc_info.nonpaged_pool,
                pagefile_usage: proc_info.pagefile_usage,
                page_faults: proc_info.page_faults,
                page_faults_per_sec,
                io_bytes_per_sec,
                cpu_pct,
                gpu_pct,
                handle_count: proc_info.handle_count,
                tcp_count,
                udp_count,
                whitelisted,
                critical,
                frozen,
                not_responding: proc_info.not_responding,
                eco_mode,
                ecore_pinned,
                delta_bytes,
                ws_delta_bytes,
                rate_mb_min,
                spark,
            });
        }

        self.prev_ws_by_pid = next_ws_map;
        self.prev_io_by_pid = next_io_map;
        self.prev_cpu_by_pid = next_cpu_map;
        self.handle_baseline.retain(|k, _| seen_keys.contains(k));
        self.last_disk_io_mb_s = ((total_io_bps as f64 / (1024.0 * 1024.0)) * 10.0).round() / 10.0;
        self.proc_history.retain(|k, _| seen_keys.contains(k));
        self.frozen_pids.retain(|pid| alive_pids.contains(pid));
        self.eco_pids.retain(|pid| alive_pids.contains(pid));
        self.ecore_pids.retain(|pid| alive_pids.contains(pid));
        self.last_compression = compression.clone();
        self.last_wsl_bytes = wsl_bytes;

        views.sort_by(|a, b| b.working_set.cmp(&a.working_set));
        let ghost_count = views.iter().filter(|p| p.frozen || p.not_responding).count();
        let tree = build_process_tree(&views);

        let mut groups: Vec<ProcessGroup> = group_map.into_values().collect();
        groups.sort_by(|a, b| b.working_set.cmp(&a.working_set));

        let mut leak_suspects: Vec<ProcessView> = views
            .iter()
            .filter(|p| p.delta_bytes > 2 * 1024 * 1024)
            .cloned()
            .collect();
        leak_suspects.sort_by(|a, b| {
            b.rate_mb_min
                .partial_cmp(&a.rate_mb_min)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        leak_suspects.truncate(15);

        // Upgraded Leak Detector: Handle Leaks + Zombie Children (>=15) + Idle Orphans (>=5)
        let mut resource_leaks: Vec<ResourceLeakEntry> = Vec::new();
        let mut child_counts: HashMap<u32, usize> = HashMap::new();
        let mut orphan_groups: HashMap<String, Vec<&ProcessView>> = HashMap::new();
        for p in &views {
            if p.parent_pid > 4 {
                *child_counts.entry(p.parent_pid).or_insert(0) += 1;
            }
            let base_h = self
                .handle_baseline
                .iter()
                .find(|((pid, _), _)| *pid == p.pid)
                .map(|(_, &h)| h)
                .unwrap_or(p.handle_count);
            let h_growth = p.handle_count as i64 - base_h as i64;
            if !p.critical && (p.handle_count >= 3500 || h_growth >= 350) {
                resource_leaks.push(ResourceLeakEntry {
                    kind: "HandleLeak".to_string(),
                    severity: if p.handle_count >= 6000 || h_growth >= 1000 {
                        "High"
                    } else {
                        "Medium"
                    }
                    .to_string(),
                    pid: p.pid,
                    create_time_ms: p.create_time_ms,
                    name: p.name.clone(),
                    count: u64::from(p.handle_count),
                    growth: h_growth,
                    detail: format!(
                        "{} open handles ({:+} since baseline)",
                        p.handle_count, h_growth
                    ),
                });
            }
            if p.parent_pid > 4
                && !alive_pids.contains(&p.parent_pid)
                && !p.critical
                && !p.whitelisted
                && p.cpu_pct < 0.3
            {
                orphan_groups
                    .entry(p.name.to_ascii_lowercase())
                    .or_default()
                    .push(p);
            }
        }
        for p in &views {
            if let Some(&cnt) = child_counts.get(&p.pid)
                && cnt >= 15
                && !p.critical
                && !p.name.eq_ignore_ascii_case("explorer.exe")
                && !p.name.eq_ignore_ascii_case("svchost.exe")
            {
                resource_leaks.push(ResourceLeakEntry {
                    kind: "ZombieChildren".to_string(),
                    severity: if cnt >= 30 { "High" } else { "Medium" }.to_string(),
                    pid: p.pid,
                    create_time_ms: p.create_time_ms,
                    name: p.name.clone(),
                    count: cnt as u64,
                    growth: 0,
                    detail: format!("Parent holds {cnt} active child processes"),
                });
            }
        }
        for (_lname, list) in orphan_groups {
            if list.len() >= 5 {
                let first = list[0];
                let total_mb: u64 = list.iter().map(|x| x.working_set).sum::<u64>() / (1024 * 1024);
                resource_leaks.push(ResourceLeakEntry {
                    kind: "IdleOrphans".to_string(),
                    severity: if list.len() >= 10 { "High" } else { "Medium" }.to_string(),
                    pid: first.pid,
                    create_time_ms: first.create_time_ms,
                    name: first.name.clone(),
                    count: list.len() as u64,
                    growth: 0,
                    detail: format!(
                        "{} idle orphan instances (parent exited, ~{} MB total)",
                        list.len(),
                        total_mb
                    ),
                });
            }
        }
        resource_leaks.truncate(20);
        self.last_leak_count = leak_suspects.len() + resource_leaks.len();

        Ok(ProcessSnapshot {
            count: views.len(),
            ghost_count,
            totals,
            compression,
            processes: views,
            groups,
            tree,
            leak_suspects,
            resource_leaks,
        })
    }

    pub fn inspect_mapped_files(&self, pid: u32) -> Result<MappedFilesResult, RamError> {
        self.kernel.inspect_mapped_files(pid)
    }

    /// Before vs After Snapshot Diff (RAMMap Compare)
    pub fn capture_baseline(&mut self) -> Result<SnapshotDiff, RamError> {
        let snap = self.take_memory_snapshot(false)?;
        let procs = self.collect_processes()?;
        let mut by_name = HashMap::new();
        for g in &procs.groups {
            by_name.insert(g.name.clone(), g.working_set);
        }
        self.baseline = Some(SnapshotBaseline {
            timestamp: snap.timestamp,
            time_str: snap.time_str.clone(),
            in_use_total: snap.in_use_total,
            standby_total: snap.standby_total,
            proc_ram_by_name: by_name,
        });
        Ok(SnapshotDiff {
            has_baseline: true,
            baseline_time: snap.time_str,
            elapsed_secs: 0,
            ram_delta_bytes: 0,
            standby_delta_bytes: 0,
            top_gainers: Vec::new(),
            top_reducers: Vec::new(),
        })
    }

    pub fn compute_diff(&mut self) -> Result<SnapshotDiff, RamError> {
        let Some(base) = self.baseline.clone() else {
            return Ok(SnapshotDiff {
                has_baseline: false,
                baseline_time: String::new(),
                elapsed_secs: 0,
                ram_delta_bytes: 0,
                standby_delta_bytes: 0,
                top_gainers: Vec::new(),
                top_reducers: Vec::new(),
            });
        };

        let snap = self.take_memory_snapshot(false)?;
        let procs = self.collect_processes()?;
        let mut current_map: HashMap<String, u64> = HashMap::new();
        for g in &procs.groups {
            current_map.insert(g.name.clone(), g.working_set);
        }

        let mut all_names: HashSet<String> = base.proc_ram_by_name.keys().cloned().collect();
        for k in current_map.keys() {
            all_names.insert(k.clone());
        }

        let mut diffs = Vec::new();
        for name in all_names {
            let before = base.proc_ram_by_name.get(&name).copied().unwrap_or(0);
            let after = current_map.get(&name).copied().unwrap_or(0);
            let delta = after as i64 - before as i64;
            if delta.abs() >= 512 * 1024 {
                diffs.push(ProcessDiffItem {
                    name,
                    before_bytes: before,
                    after_bytes: after,
                    delta_bytes: delta,
                });
            }
        }

        let mut gainers: Vec<ProcessDiffItem> =
            diffs.iter().filter(|d| d.delta_bytes > 0).cloned().collect();
        gainers.sort_by(|a, b| b.delta_bytes.cmp(&a.delta_bytes));
        gainers.truncate(8);

        let mut reducers: Vec<ProcessDiffItem> =
            diffs.iter().filter(|d| d.delta_bytes < 0).cloned().collect();
        reducers.sort_by(|a, b| a.delta_bytes.cmp(&b.delta_bytes));
        reducers.truncate(8);

        Ok(SnapshotDiff {
            has_baseline: true,
            baseline_time: base.time_str,
            elapsed_secs: (snap.timestamp - base.timestamp).max(0.0) as u64,
            ram_delta_bytes: snap.in_use_total as i64 - base.in_use_total as i64,
            standby_delta_bytes: snap.standby_total as i64 - base.standby_total as i64,
            top_gainers: gainers,
            top_reducers: reducers,
        })
    }

    /// Smart "Why Is My RAM Full?" Auto-Diagnoser
    pub fn diagnose_memory(&mut self) -> Result<DiagnosisReport, RamError> {
        let snap = self.take_memory_snapshot(false)?;
        let procs = self.collect_processes()?;
        let mut findings = Vec::new();

        if let Some(top) = procs.groups.first() {
            let gb = top.working_set as f64 / (1024.0 * 1024.0 * 1024.0);
            if top.working_set >= 512 * 1024 * 1024 {
                findings.push(DiagnosisFinding {
                    severity: if gb >= 2.0 { "high" } else { "medium" },
                    title: format!("Top Consumer: {} ({} procs)", top.name, top.count),
                    detail: format!(
                        "Using {:.2} GB working set ({:.1}% of physical RAM).",
                        gb,
                        (top.working_set as f64 / snap.physical_total.max(1) as f64) * 100.0
                    ),
                });
            }
        }

        let standby_gb = snap.standby_total as f64 / (1024.0 * 1024.0 * 1024.0);
        if standby_gb >= 2.5 {
            findings.push(DiagnosisFinding {
                severity: if standby_gb >= 5.0 { "high" } else { "medium" },
                title: format!("Large Standby Cache ({standby_gb:.2} GB)"),
                detail: "Cached Standby pages can be reclaimed instantly via Standby List purge."
                    .to_string(),
            });
        }

        let nonpaged_mb = snap.kernel_nonpaged as f64 / (1024.0 * 1024.0);
        if nonpaged_mb >= 1024.0 {
            findings.push(DiagnosisFinding {
                severity: "high",
                title: format!("High Kernel Non-Paged Pool ({nonpaged_mb:.0} MB)"),
                detail: "Possible driver memory leak (network/RGB/antivirus driver).".to_string(),
            });
        }

        if snap.pagefile.high_pressure {
            findings.push(DiagnosisFinding {
                severity: "high",
                title: format!("Pagefile / Commit Pressure ({:.1}%)", snap.pagefile.pressure_pct),
                detail: "Virtual commit charge is high — trimming idle apps reduces SSD paging."
                    .to_string(),
            });
        }

        if procs.compression.detected && procs.compression.compressed_bytes >= 256 * 1024 * 1024 {
            let mb = procs.compression.compressed_bytes as f64 / (1024.0 * 1024.0);
            findings.push(DiagnosisFinding {
                severity: "info",
                title: format!("Windows Memory Compression ({mb:.0} MB)"),
                detail: "OS is actively compressing idle pages in RAM to avoid disk paging."
                    .to_string(),
            });
        }

        if findings.is_empty() {
            findings.push(DiagnosisFinding {
                severity: "info",
                title: "Memory Health Looks Clean".to_string(),
                detail: "No abnormal leaks, driver pool spikes, or pagefile bottlenecks detected."
                    .to_string(),
            });
        }

        let (severity, recommended_action) = if snap.memory_load_pct >= 80.0 {
            ("high", CleanAction::SmartClean)
        } else if standby_gb >= 3.0 {
            ("medium", CleanAction::EmptyStandby)
        } else {
            ("info", CleanAction::EmptyPriority0Standby)
        };

        let headline = format!(
            "RAM is at {:.1}% ({:.2} GB in use, {:.2} GB standby)",
            snap.memory_load_pct,
            snap.in_use_total as f64 / (1024.0 * 1024.0 * 1024.0),
            standby_gb
        );

        Ok(DiagnosisReport {
            severity,
            headline,
            findings,
            recommended_action,
            recommended_label: recommended_action.label().to_string(),
        })
    }

    fn trim_processes_excluding(&self, exclude_names: &HashSet<String>) -> u32 {
        let Ok(procs) = self.kernel.list_processes() else {
            return 0;
        };
        let self_pid = self.kernel.current_pid();
        let mut trimmed = 0u32;
        for proc_info in procs {
            if proc_info.pid <= 4 || proc_info.pid == self_pid {
                continue;
            }
            if is_critical_process(proc_info.pid, &proc_info.name) {
                continue;
            }
            if exclude_names.contains(&proc_info.name.to_ascii_lowercase()) {
                continue;
            }
            if self.kernel.trim_process_working_set(proc_info.pid).is_ok() {
                trimmed = trimmed.saturating_add(1);
            }
        }
        trimmed
    }

    /// Standby Priority Per-Level Purge: level 0 => Priority 0 only; level 1..=7 => Full P0-P7 purge.
    pub fn purge_standby_level(&mut self, max_priority: u8) -> Result<CleanOutcome, RamError> {
        let action = if max_priority == 0 {
            CleanAction::EmptyPriority0Standby
        } else {
            CleanAction::EmptyStandby
        };
        self.run_clean(action, true)
    }

    pub fn run_clean(
        &mut self,
        action: CleanAction,
        respect_whitelist: bool,
    ) -> Result<CleanOutcome, RamError> {
        let before = self.take_memory_snapshot(false)?;
        let whitelist: HashSet<String> = if respect_whitelist {
            self.config.whitelist.iter().cloned().collect()
        } else {
            HashSet::new()
        };

        let mut trimmed = 0u32;
        let ok: bool;
        let detail: String;

        match action {
            CleanAction::EmptyWorkingSets => {
                trimmed = self.trim_processes_excluding(&whitelist);
                if !respect_whitelist {
                    let nt_res = self
                        .kernel
                        .execute_memory_list_cmd(NtMemoryListCmd::EmptyWorkingSets);
                    ok = nt_res.is_ok() || trimmed > 0;
                    detail = match nt_res {
                        Ok(()) => format!("Trimmed {trimmed} processes + Kernel Working Sets"),
                        Err(_) => format!("Trimmed {trimmed} processes"),
                    };
                } else {
                    ok = trimmed > 0;
                    detail = format!("Trimmed {trimmed} non-whitelisted processes");
                }
            }
            CleanAction::EmptySystemWorkingSet => match self.kernel.flush_system_file_cache() {
                Ok(()) => {
                    ok = true;
                    detail = "Double-flushed System File Cache + System Working Set (Win32 + NT 81).".to_string();
                }
                Err(err) => {
                    ok = false;
                    detail = format!("Needs Administrator (SeIncreaseQuotaPrivilege): {err}");
                }
            },
            CleanAction::EmptyModified => {
                match self
                    .kernel
                    .execute_memory_list_cmd(NtMemoryListCmd::FlushModifiedList)
                {
                    Ok(()) => {
                        ok = true;
                        detail = "Flushed modified pages to disk/standby.".to_string();
                    }
                    Err(err) => {
                        ok = false;
                        detail = format!("Needs Administrator: {err}");
                    }
                }
            }
            CleanAction::EmptyStandby => {
                match self
                    .kernel
                    .execute_memory_list_cmd(NtMemoryListCmd::PurgeStandbyList)
                {
                    Ok(()) => {
                        ok = true;
                        detail = "Purged entire Standby cache list (P0-P7).".to_string();
                    }
                    Err(err) => {
                        ok = false;
                        detail = format!("Needs Administrator: {err}");
                    }
                }
            }
            CleanAction::EmptyPriority0Standby => {
                match self
                    .kernel
                    .execute_memory_list_cmd(NtMemoryListCmd::PurgeLowPriorityStandbyList)
                {
                    Ok(()) => {
                        ok = true;
                        detail = "Purged Priority 0 low-priority standby pages.".to_string();
                    }
                    Err(err) => {
                        ok = false;
                        detail = format!("Needs Administrator: {err}");
                    }
                }
            }
            CleanAction::CombineMemory => match self.kernel.combine_memory_pages() {
                Ok(pages) => {
                    let mb = (pages.saturating_mul(before.page_size.max(4096))) as f64 / (1024.0 * 1024.0);
                    ok = true;
                    detail = format!("Combined {pages} duplicate physical pages ({mb:.1} MB deduplicated).");
                }
                Err(err) => {
                    ok = false;
                    detail = format!("Needs Administrator (SeProfileSingleProcessPrivilege): {err}");
                }
            },
            CleanAction::SmartClean => {
                let mut steps = Vec::new();
                if self.kernel.flush_system_file_cache().is_ok() {
                    steps.push("SysCache double-flushed".to_string());
                }
                if self
                    .kernel
                    .execute_memory_list_cmd(NtMemoryListCmd::FlushModifiedList)
                    .is_ok()
                {
                    steps.push("Modified flushed".to_string());
                }
                if self
                    .kernel
                    .execute_memory_list_cmd(NtMemoryListCmd::PurgeStandbyList)
                    .is_ok()
                {
                    steps.push("Standby purged".to_string());
                }
                if let Ok(pages) = self.kernel.combine_memory_pages()
                    && pages > 0
                {
                    steps.push(format!("Combined {pages} pages"));
                }
                trimmed = self.trim_processes_excluding(&whitelist);
                if trimmed > 0 {
                    steps.push(format!("{trimmed} procs trimmed"));
                }
                ok = !steps.is_empty();
                detail = if steps.is_empty() {
                    "No memory lists could be purged.".to_string()
                } else {
                    steps.join(" • ")
                };
            }
            CleanAction::GamingBoost => {
                let fg = self.kernel.detect_foreground_fullscreen();
                let mut game_exclude = whitelist;
                for g in &self.config.game_processes {
                    game_exclude.insert(g.clone());
                }
                if !fg.process.is_empty() {
                    game_exclude.insert(fg.process.to_ascii_lowercase());
                }
                let mut extras = Vec::new();
                let p_ok = self
                    .kernel
                    .execute_memory_list_cmd(NtMemoryListCmd::PurgeStandbyList)
                    .is_ok();
                if p_ok {
                    extras.push("Standby purged");
                }
                if self.kernel.flush_system_file_cache().is_ok() {
                    extras.push("SysCache flushed");
                }
                if self.kernel.combine_memory_pages().is_ok() {
                    extras.push("RAM Combined");
                }
                trimmed = self.trim_processes_excluding(&game_exclude);
                if self.config.autopilot.dns_flush_on_boost
                    && self.kernel.flush_dns_cache().is_ok()
                {
                    extras.push("DNS flushed");
                }
                if self.config.autopilot.timer_boost_on_game
                    && self.kernel.set_timer_boost(true).is_ok()
                {
                    extras.push("0.5ms Timer");
                }
                if self.config.autopilot.power_plan_on_boost
                    && self.kernel.set_power_plan(PowerPlan::HighPerformance).is_ok()
                {
                    extras.push("High Perf Power");
                }
                if !self.config.pre_game_hook.trim().is_empty()
                    && self.kernel.run_user_hook(&self.config.pre_game_hook).is_ok()
                {
                    extras.push("Pre-Game Hook");
                }
                ok = p_ok || trimmed > 0 || !extras.is_empty();
                let extra_str = if extras.is_empty() {
                    String::new()
                } else {
                    format!(" • {}", extras.join(" • "))
                };
                detail = format!("Trimmed {trimmed} bg procs{extra_str}");
            }
        }

        self.kernel.sleep_settle_ms(140);
        let after = self.take_memory_snapshot(true)?;

        let free_gained = after.free_and_zeroed.saturating_sub(before.free_and_zeroed);
        let used_freed = before.in_use_total.saturating_sub(after.in_use_total);
        let standby_freed = before.standby_total.saturating_sub(after.standby_total);
        let reclaimed = free_gained.max(used_freed.saturating_add(standby_freed));

        let now = self.clock.now_unix_secs();
        let time_str = format_hms_utc_offset(now, self.clock.local_utc_offset_secs());
        let record = CleanRecord {
            timestamp: now,
            time_str,
            action,
            label: action.label().to_string(),
            reclaimed_bytes: reclaimed,
            before_used_bytes: before.in_use_total,
            after_used_bytes: after.in_use_total,
            before_standby_bytes: before.standby_total,
            after_standby_bytes: after.standby_total,
            trimmed_processes: trimmed,
            status: if ok { "success" } else { "needs_admin" },
            detail,
        };

        if self.clean_logs.len() >= 50 {
            self.clean_logs.pop_back();
        }
        self.clean_logs.push_front(record.clone());
        if ok {
            self.total_reclaimed_bytes = self.total_reclaimed_bytes.saturating_add(reclaimed);
            if self.clean_pins.len() >= 20 {
                self.clean_pins.pop_front();
            }
            self.clean_pins.push_back(CleanTimelinePin {
                t: now,
                label: action.label().to_string(),
                reclaimed_bytes: reclaimed,
            });
        }

        Ok(CleanOutcome {
            ok,
            record,
            snapshot: after,
            total_reclaimed_bytes: self.total_reclaimed_bytes,
            autopilot_trigger: None,
        })
    }

    pub fn trim_single_process(&self, pid: u32) -> TrimProcessOutcome {
        let procs = match self.kernel.list_processes() {
            Ok(list) => list,
            Err(err) => {
                return TrimProcessOutcome {
                    ok: false,
                    pid,
                    name: format!("PID {pid}"),
                    saved_bytes: 0,
                    error: Some(err.to_string()),
                };
            }
        };
        let Some(target) = procs.into_iter().find(|p| p.pid == pid) else {
            return TrimProcessOutcome {
                ok: false,
                pid,
                name: format!("PID {pid}"),
                saved_bytes: 0,
                error: Some(format!("Process PID {pid} not found")),
            };
        };

        if let Err(err) = self.kernel.trim_process_working_set(pid) {
            return TrimProcessOutcome {
                ok: false,
                pid,
                name: target.name,
                saved_bytes: 0,
                error: Some(err.to_string()),
            };
        }

        self.kernel.sleep_settle_ms(60);
        let after_ws = self
            .kernel
            .list_processes()
            .ok()
            .and_then(|list| list.into_iter().find(|p| p.pid == pid))
            .map_or(target.working_set, |p| p.working_set);

        TrimProcessOutcome {
            ok: true,
            pid,
            name: target.name,
            saved_bytes: target.working_set.saturating_sub(after_ws),
            error: None,
        }
    }

    pub fn toggle_freeze_process(&mut self, pid: u32, freeze: bool) -> Result<bool, RamError> {
        let procs = self.kernel.list_processes()?;
        let proc_name = procs
            .iter()
            .find(|p| p.pid == pid)
            .map(|p| p.name.clone())
            .unwrap_or_else(|| format!("PID {pid}"));

        if freeze && (pid == self.kernel.current_pid() || is_critical_process(pid, &proc_name)) {
            return Err(RamError::SafetyBlocked {
                target: proc_name,
                reason: "Freezing critical Windows/anti-cheat processes can crash the OS."
                    .to_string(),
            });
        }

        if freeze {
            self.kernel.suspend_process(pid)?;
            let _ = self.kernel.trim_process_working_set(pid);
            self.frozen_pids.insert(pid);
            Ok(true)
        } else {
            self.kernel.resume_process(pid)?;
            self.frozen_pids.remove(&pid);
            Ok(false)
        }
    }

    pub fn pin_process_ecores(&mut self, pid: u32, efficiency_only: bool) -> Result<u32, RamError> {
        let cores = self
            .kernel
            .pin_process_efficiency_cores(pid, efficiency_only)?;
        if efficiency_only {
            self.ecore_pids.insert(pid);
        } else {
            self.ecore_pids.remove(&pid);
        }
        Ok(cores)
    }

    pub fn toggle_eco_mode(&mut self, pid: u32, enable: bool) -> Result<bool, RamError> {
        let procs = self.kernel.list_processes()?;
        let proc_name = procs
            .iter()
            .find(|p| p.pid == pid)
            .map(|p| p.name.clone())
            .unwrap_or_else(|| format!("PID {pid}"));
        if enable && (pid == self.kernel.current_pid() || is_critical_process(pid, &proc_name)) {
            return Err(RamError::SafetyBlocked {
                target: proc_name,
                reason: "Efficiency Mode (EcoQoS) is blocked on critical OS processes.".to_string(),
            });
        }
        self.kernel.set_process_eco_mode(pid, enable)?;
        if enable {
            self.eco_pids.insert(pid);
        } else {
            self.eco_pids.remove(&pid);
        }
        Ok(enable)
    }

    pub fn kill_process_tree(&self, root_pid: u32) -> Result<usize, RamError> {
        if root_pid <= 4 || root_pid == self.kernel.current_pid() {
            return Err(RamError::SafetyBlocked {
                target: format!("PID {root_pid}"),
                reason: "Protected system or self process cannot be terminated.".to_string(),
            });
        }
        let procs = self.kernel.list_processes()?;
        let by_pid: HashMap<u32, &RawProcessInfo> = procs.iter().map(|p| (p.pid, p)).collect();
        if let Some(root) = by_pid.get(&root_pid)
            && is_critical_process(root.pid, &root.name)
        {
            return Err(RamError::SafetyBlocked {
                target: root.name.clone(),
                reason: "Protected by Smart Safety Guard.".to_string(),
            });
        }

        let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
        for p in &procs {
            if p.parent_pid != 0 && p.parent_pid != p.pid {
                children_map.entry(p.parent_pid).or_default().push(p.pid);
            }
        }
        let mut order = Vec::new();
        let mut visited = HashSet::new();
        collect_subtree_postorder(root_pid, &children_map, &mut visited, &mut order);

        let mut killed = 0usize;
        let self_pid = self.kernel.current_pid();
        for pid in order {
            if pid <= 4 || pid == self_pid {
                continue;
            }
            if let Some(p) = by_pid.get(&pid)
                && is_critical_process(p.pid, &p.name)
            {
                continue;
            }
            if self.kernel.terminate_process(pid).is_ok() {
                killed += 1;
            }
        }
        Ok(killed)
    }

    pub fn group_action(&mut self, name: &str, mode: &str) -> Result<GroupActionOutcome, RamError> {
        let target_lower = name.trim().to_ascii_lowercase();
        let procs = self.kernel.list_processes()?;
        let self_pid = self.kernel.current_pid();
        let matching: Vec<RawProcessInfo> = procs
            .into_iter()
            .filter(|p| p.name.to_ascii_lowercase() == target_lower && p.pid != self_pid)
            .collect();

        if matching.is_empty() {
            return Ok(GroupActionOutcome {
                ok: false,
                name: name.to_string(),
                affected: 0,
                saved_bytes: 0,
                detail: "No matching processes found.".to_string(),
            });
        }

        let critical = matching
            .iter()
            .any(|p| is_critical_process(p.pid, &p.name));
        if critical && matches!(mode, "freeze" | "kill") {
            return Err(RamError::SafetyBlocked {
                target: name.to_string(),
                reason: "Critical system or anti-cheat group is protected by Safety Guard."
                    .to_string(),
            });
        }

        let before_ws: u64 = matching.iter().map(|p| p.working_set).sum();
        let mut affected = 0u32;

        for p in &matching {
            let res = match mode {
                "trim" => self.kernel.trim_process_working_set(p.pid),
                "freeze" => self.kernel.suspend_process(p.pid).map(|()| {
                    let _ = self.kernel.trim_process_working_set(p.pid);
                    self.frozen_pids.insert(p.pid);
                }),
                "resume" => self.kernel.resume_process(p.pid).map(|()| {
                    self.frozen_pids.remove(&p.pid);
                }),
                "ecore" => self
                    .kernel
                    .pin_process_efficiency_cores(p.pid, true)
                    .map(|_| {
                        self.ecore_pids.insert(p.pid);
                    }),
                "allcores" => self
                    .kernel
                    .pin_process_efficiency_cores(p.pid, false)
                    .map(|_| {
                        self.ecore_pids.remove(&p.pid);
                    }),
                "eco" => self.kernel.set_process_eco_mode(p.pid, true).map(|()| {
                    self.eco_pids.insert(p.pid);
                }),
                "uneco" => self.kernel.set_process_eco_mode(p.pid, false).map(|()| {
                    self.eco_pids.remove(&p.pid);
                }),
                _ => Err(RamError::InvalidInput {
                    detail: format!("Unknown group action: {mode}"),
                }),
            };
            if res.is_ok() {
                affected += 1;
            }
        }

        let saved = if mode == "trim" || mode == "freeze" {
            self.kernel.sleep_settle_ms(70);
            let after_ws: u64 = self
                .kernel
                .list_processes()
                .ok()
                .map(|list| {
                    list.into_iter()
                        .filter(|p| p.name.to_ascii_lowercase() == target_lower)
                        .map(|p| p.working_set)
                        .sum()
                })
                .unwrap_or(before_ws);
            before_ws.saturating_sub(after_ws)
        } else {
            0
        };

        Ok(GroupActionOutcome {
            ok: affected > 0,
            name: name.to_string(),
            affected,
            saved_bytes: saved,
            detail: format!("{mode} applied to {affected} instance(s) of {name}"),
        })
    }

    pub fn set_process_priority(&self, pid: u32, level: PriorityLevel) -> Result<(), RamError> {
        self.kernel.set_process_priority(pid, level)
    }

    pub fn terminate_process(&self, pid: u32) -> Result<(), RamError> {
        if pid <= 4 || pid == self.kernel.current_pid() {
            return Err(RamError::SafetyBlocked {
                target: format!("PID {pid}"),
                reason: "Protected system or self process cannot be terminated.".to_string(),
            });
        }
        if let Ok(procs) = self.kernel.list_processes()
            && let Some(p) = procs.into_iter().find(|x| x.pid == pid)
            && is_critical_process(p.pid, &p.name)
        {
            return Err(RamError::SafetyBlocked {
                target: p.name,
                reason: "Protected by Smart Safety Guard (anti-crash protection).".to_string(),
            });
        }
        self.kernel.terminate_process(pid)
    }

    /// Smart Profiles: Balanced / Gaming / Coding / Creator
    pub fn apply_profile(&mut self, profile: ProfileId) -> Result<AppConfig, RamError> {
        self.config.active_profile = profile;
        let mut wl: Vec<String> = DEFAULT_WHITELIST.iter().map(|s| (*s).to_string()).collect();
        match profile {
            ProfileId::Balanced => {
                self.config.autopilot.ram_threshold_pct = 82;
                self.config.autopilot.standby_threshold_gb = 4.0;
                self.config.autopilot.pause_on_fullscreen = true;
                self.config.autopilot.power_plan_on_boost = false;
            }
            ProfileId::Gaming => {
                wl.extend([
                    "discord.exe".to_string(),
                    "obs64.exe".to_string(),
                    "steam.exe".to_string(),
                ]);
                self.config.autopilot.ram_threshold_pct = 78;
                self.config.autopilot.standby_threshold_gb = 3.0;
                self.config.autopilot.pause_on_fullscreen = true;
                self.config.autopilot.dns_flush_on_boost = true;
                self.config.autopilot.timer_boost_on_game = true;
                self.config.autopilot.power_plan_on_boost = true;
            }
            ProfileId::Coding => {
                wl.extend([
                    "code.exe".to_string(),
                    "devenv.exe".to_string(),
                    "rust-analyzer.exe".to_string(),
                    "node.exe".to_string(),
                    "docker desktop.exe".to_string(),
                    "windowsterminal.exe".to_string(),
                ]);
                self.config.autopilot.ram_threshold_pct = 85;
                self.config.autopilot.standby_threshold_gb = 5.0;
                self.config.autopilot.idle_enabled = true;
                self.config.autopilot.idle_minutes = 5;
            }
            ProfileId::Creator => {
                wl.extend([
                    "blender.exe".to_string(),
                    "adobe premiere pro.exe".to_string(),
                    "afterfx.exe".to_string(),
                    "photoshop.exe".to_string(),
                    "resolve.exe".to_string(),
                    "obs64.exe".to_string(),
                ]);
                self.config.autopilot.ram_threshold_pct = 86;
                self.config.autopilot.standby_threshold_gb = 4.5;
                self.config.autopilot.predictive_shield = true;
            }
        }
        self.config.whitelist = wl;
        self.config.normalize();
        self.persist_config()?;
        match profile {
            ProfileId::Gaming if !self.config.pre_game_hook.trim().is_empty() => {
                let _ = self.kernel.run_user_hook(&self.config.pre_game_hook);
            }
            ProfileId::Balanced if !self.config.post_game_hook.trim().is_empty() => {
                let _ = self.kernel.run_user_hook(&self.config.post_game_hook);
            }
            _ => {}
        }
        Ok(self.config.clone())
    }

    pub fn toggle_whitelist(&mut self, process_name: &str) -> Result<WhitelistOutcome, RamError> {
        let key = process_name.trim().to_ascii_lowercase();
        if key.is_empty() {
            return Ok(WhitelistOutcome {
                ok: false,
                added: false,
                whitelist: self.config.whitelist.clone(),
            });
        }

        let added = if let Some(pos) = self.config.whitelist.iter().position(|x| x == &key) {
            self.config.whitelist.remove(pos);
            false
        } else {
            self.config.whitelist.push(key);
            true
        };
        self.config.normalize();
        self.persist_config()?;
        Ok(WhitelistOutcome {
            ok: true,
            added,
            whitelist: self.config.whitelist.clone(),
        })
    }

    pub fn update_autopilot(&mut self, patch: AutopilotPatch) -> Result<AppConfig, RamError> {
        if let Some(v) = patch.enabled {
            self.config.autopilot.enabled = v;
        }
        if let Some(m) = patch.mode {
            self.config.autopilot.mode = m;
        }
        if let Some(pct) = patch.ram_threshold_pct {
            self.config.autopilot.ram_threshold_pct = pct;
        }
        if let Some(gb) = patch.standby_threshold_gb {
            self.config.autopilot.standby_threshold_gb = gb;
        }
        if let Some(mins) = patch.interval_minutes {
            self.config.autopilot.interval_minutes = mins;
        }
        if let Some(p) = patch.pause_on_fullscreen {
            self.config.autopilot.pause_on_fullscreen = p;
        }
        if let Some(v) = patch.idle_enabled {
            self.config.autopilot.idle_enabled = v;
        }
        if let Some(m) = patch.idle_minutes {
            self.config.autopilot.idle_minutes = m;
        }
        if let Some(v) = patch.predictive_shield {
            self.config.autopilot.predictive_shield = v;
        }
        if let Some(v) = patch.dns_flush_on_boost {
            self.config.autopilot.dns_flush_on_boost = v;
        }
        if let Some(v) = patch.timer_boost_on_game {
            self.config.autopilot.timer_boost_on_game = v;
        }
        if let Some(v) = patch.power_plan_on_boost {
            self.config.autopilot.power_plan_on_boost = v;
        }
        if let Some(v) = patch.battery_auto_eco {
            self.config.autopilot.battery_auto_eco = v;
        }
        if let Some(v) = patch.foreground_booster {
            self.config.autopilot.foreground_booster = v;
        }
        if let Some(v) = patch.standby_cap_gb {
            self.config.autopilot.standby_cap_gb = v.clamp(0.0, 64.0);
        }
        if let Some(v) = patch.clean_on_wake {
            self.config.autopilot.clean_on_wake = v;
        }
        if let Some(v) = patch.auto_clean_low_disk_gb {
            self.config.autopilot.auto_clean_low_disk_gb = v.clamp(0.0, 500.0);
        }
        if let Some(v) = patch.auto_clean_high_temp_c {
            self.config.autopilot.auto_clean_high_temp_c = v.min(105);
        }
        if let Some(v) = patch.thermal_zone_enabled {
            self.config.autopilot.thermal_zone_enabled = v;
        }
        if let Some(v) = patch.live_tray_icon {
            self.config.autopilot.live_tray_icon = v;
        }
        if let Some(v) = patch.maintenance_interval_hours {
            self.config.autopilot.maintenance_interval_hours = v.min(168);
        }
        if let Some(v) = patch.net_alert_socket_threshold {
            self.config.autopilot.net_alert_socket_threshold = v.clamp(5, 500);
        }
        if let Some(h) = patch.pre_game_hook {
            self.config.pre_game_hook = h.trim().to_string();
        }
        if let Some(h) = patch.post_game_hook {
            self.config.post_game_hook = h.trim().to_string();
        }
        if let Some(v) = patch.minimize_to_tray {
            self.config.minimize_to_tray = v;
        }
        if let Some(t) = patch.theme {
            self.config.theme = t;
        }
        if let Some(acc) = patch.accent {
            let clean = acc.trim().to_ascii_lowercase();
            if matches!(clean.as_str(), "orange" | "cyan" | "emerald" | "mono" | "amber") {
                self.config.accent = clean;
            }
        }
        self.config.normalize();
        self.persist_config()?;
        Ok(self.config.clone())
    }

    pub fn upsert_quota(&mut self, mut rule: AppQuotaRule) -> Result<Vec<AppQuotaRule>, RamError> {
        rule.process_name = rule.process_name.trim().to_ascii_lowercase();
        rule.max_mb = rule.max_mb.clamp(64, 65_536);
        if rule.process_name.is_empty() {
            return Err(RamError::InvalidInput {
                detail: "Process name cannot be empty.".to_string(),
            });
        }
        if let Some(existing) = self
            .config
            .quotas
            .iter_mut()
            .find(|q| q.process_name == rule.process_name)
        {
            existing.max_mb = rule.max_mb;
            existing.action = rule.action;
        } else {
            self.config.quotas.push(rule);
        }
        self.persist_config()?;
        Ok(self.config.quotas.clone())
    }

    pub fn remove_quota(&mut self, process_name: &str) -> Result<Vec<AppQuotaRule>, RamError> {
        let key = process_name.trim().to_ascii_lowercase();
        self.config.quotas.retain(|q| q.process_name != key);
        self.persist_config()?;
        Ok(self.config.quotas.clone())
    }

    pub fn add_game_shortcut(&mut self, mut sc: GameShortcut) -> Result<Vec<GameShortcut>, RamError> {
        sc.name = sc.name.trim().to_string();
        sc.exe_path = sc.exe_path.trim().trim_matches('"').to_string();
        if sc.name.is_empty() || sc.exe_path.is_empty() {
            return Err(RamError::InvalidInput {
                detail: "Game name and executable path are required.".to_string(),
            });
        }
        if let Some(existing) = self
            .config
            .game_shortcuts
            .iter_mut()
            .find(|g| g.name.eq_ignore_ascii_case(&sc.name))
        {
            existing.exe_path = sc.exe_path;
        } else {
            self.config.game_shortcuts.push(sc);
        }
        self.persist_config()?;
        Ok(self.config.game_shortcuts.clone())
    }

    pub fn remove_game_shortcut(&mut self, name: &str) -> Result<Vec<GameShortcut>, RamError> {
        let key = name.trim();
        self.config
            .game_shortcuts
            .retain(|g| !g.name.eq_ignore_ascii_case(key));
        self.persist_config()?;
        Ok(self.config.game_shortcuts.clone())
    }

    pub fn launch_game_optimized(&mut self, name: &str) -> Result<CleanOutcome, RamError> {
        let exe_path = self
            .config
            .game_shortcuts
            .iter()
            .find(|g| g.name.eq_ignore_ascii_case(name.trim()))
            .map(|g| g.exe_path.clone())
            .ok_or_else(|| RamError::InvalidInput {
                detail: format!("Game shortcut '{name}' not found."),
            })?;
        let outcome = self.run_clean(CleanAction::GamingBoost, true)?;
        self.kernel.launch_executable(&exe_path)?;
        Ok(outcome)
    }

    /// Scheduled Sleep/Wake Auto-Cleaner triggered by WM_POWERBROADCAST.
    pub fn on_system_wake(&mut self) -> Result<Option<CleanOutcome>, RamError> {
        if !self.config.autopilot.clean_on_wake {
            return Ok(None);
        }
        let now = self.clock.now_unix_secs();
        self.last_autopilot_clean = Some(now);
        let mut outcome = self.run_clean(CleanAction::SmartClean, true)?;
        outcome.autopilot_trigger = Some("Sleep/Wake Auto-Clean".to_string());
        self.pending_autopilot_event = Some(AutopilotEventView {
            time: now,
            trigger: "Sleep/Wake Auto-Clean".to_string(),
            reclaimed_bytes: outcome.record.reclaimed_bytes,
        });
        Ok(Some(outcome))
    }

    pub fn list_browser_tabs(&self) -> Result<Vec<BrowserTabProcess>, RamError> {
        self.kernel.list_browser_tabs()
    }

    /// Browser Boss Mode: `trim_all` trims all Chromium renderers; `snipe_inactive`
    /// terminates heavy background tab renderers (> 120 MB) while sparing the foreground window.
    pub fn browser_boss_mode(&mut self, mode: &str) -> Result<BrowserBossResult, RamError> {
        let tabs = self.kernel.list_browser_tabs()?;
        let fg_pid = self.kernel.foreground_pid();
        let mut affected = 0usize;
        let mut before_total = 0u64;

        for tab in &tabs {
            if Some(tab.pid) == fg_pid {
                continue;
            }
            if mode == "snipe_inactive" {
                if tab.role.eq_ignore_ascii_case("Tab Renderer")
                    && tab.working_set >= 120 * 1024 * 1024
                {
                    if self.kernel.terminate_process(tab.pid).is_ok() {
                        affected += 1;
                        before_total = before_total.saturating_add(tab.working_set);
                    }
                }
            } else if self.kernel.trim_process_working_set(tab.pid).is_ok() {
                affected += 1;
                before_total = before_total.saturating_add(tab.working_set);
            }
        }

        let saved_bytes = if mode == "snipe_inactive" {
            before_total
        } else if affected > 0 {
            self.kernel.sleep_settle_ms(90);
            let after_total: u64 = self
                .kernel
                .list_browser_tabs()
                .ok()
                .map(|t| t.into_iter().map(|x| x.working_set).sum())
                .unwrap_or(before_total);
            before_total.saturating_sub(after_total)
        } else {
            0
        };

        if saved_bytes > 0 {
            self.total_reclaimed_bytes = self.total_reclaimed_bytes.saturating_add(saved_bytes);
        }

        let detail = if mode == "snipe_inactive" {
            if affected > 0 {
                format!("Sniped {affected} heavy background tab renderer(s).")
            } else {
                "No heavy (> 120 MB) background browser tabs to snipe.".to_string()
            }
        } else if affected > 0 {
            format!("Trimmed {affected} browser renderer process(es).")
        } else {
            "No active browser tab processes found.".to_string()
        };

        Ok(BrowserBossResult {
            ok: true,
            mode: mode.to_string(),
            affected,
            saved_bytes,
            detail,
        })
    }

    pub fn run_memory_benchmark(&self) -> MemoryBenchmarkResult {
        self.kernel.run_memory_benchmark()
    }

    fn persist_config(&self) -> Result<(), RamError> {
        let serialized = serde_json::to_string_pretty(&self.config).map_err(|e| {
            RamError::StorageFailed {
                op: "serialize config",
                detail: e.to_string(),
            }
        })?;
        self.config_store.save(&serialized)
    }

    pub fn maybe_run_autopilot(&mut self) -> Result<Option<CleanOutcome>, RamError> {
        // 0. Smart Foreground Booster (Process Lasso Style)
        if self.config.autopilot.foreground_booster {
            if let Some(fg_pid) = self.kernel.foreground_pid()
                && fg_pid > 4
                && fg_pid != self.kernel.current_pid()
                && self.last_boosted_fg_pid != Some(fg_pid)
            {
                if let Some(prev_pid) = self.last_boosted_fg_pid {
                    let _ = self.kernel.set_process_priority(prev_pid, PriorityLevel::Normal);
                }
                let _ = self
                    .kernel
                    .set_process_priority(fg_pid, PriorityLevel::AboveNormal);
                self.last_boosted_fg_pid = Some(fg_pid);
            }
        } else if let Some(prev_pid) = self.last_boosted_fg_pid.take() {
            let _ = self.kernel.set_process_priority(prev_pid, PriorityLevel::Normal);
        }

        // 0b. Persistent Process Rules Engine (auto-apply Priority / EcoQoS on spawn using PID + CreateTime)
        if !self.config.process_rules.is_empty()
            && let Ok(raw_procs) = self.kernel.list_processes()
        {
            let mut active_keys = HashSet::with_capacity(raw_procs.len());
            for p in &raw_procs {
                let key = (p.pid, p.create_time_100ns);
                active_keys.insert(key);
                if self.rule_seen.contains(&key) {
                    continue;
                }
                if let Some(rule) = self
                    .config
                    .process_rules
                    .iter()
                    .find(|r| r.enabled && r.name.eq_ignore_ascii_case(&p.name))
                {
                    let mut ok_any = false;
                    let mut denied_any = false;
                    if let Some(prio) = rule.priority {
                        match self.kernel.set_process_priority(p.pid, prio) {
                            Ok(()) => ok_any = true,
                            Err(_) => denied_any = true,
                        }
                    }
                    if let Some(eco) = rule.eco_qos {
                        match self.kernel.set_process_eco_mode(p.pid, eco) {
                            Ok(()) => {
                                ok_any = true;
                                if eco {
                                    self.eco_pids.insert(p.pid);
                                } else {
                                    self.eco_pids.remove(&p.pid);
                                }
                            }
                            Err(_) => denied_any = true,
                        }
                    }
                    let stat = self
                        .rule_stats
                        .entry(rule.name.to_ascii_lowercase())
                        .or_insert((0, 0));
                    if ok_any {
                        stat.0 = stat.0.saturating_add(1);
                    }
                    if denied_any {
                        stat.1 = stat.1.saturating_add(1);
                    }
                }
                self.rule_seen.insert(key);
            }
            self.rule_seen.retain(|k| active_keys.contains(k));
        }

        // 0c. Auto-Clean Trigger on Low Free Disk Space or High Temp
        let now_check = self.clock.now_unix_secs();
        let cooldown_check = f64::from(self.config.autopilot.cooldown_seconds);
        let not_in_cd = !self
            .last_autopilot_clean
            .is_some_and(|last| now_check - last < cooldown_check);
        if not_in_cd && self.config.autopilot.auto_clean_low_disk_gb > 0.0 {
            let drives = crate::sys::telemetry::read_logical_drives();
            if let Some(low_drv) = drives.iter().find(|d| {
                d.letter.eq_ignore_ascii_case("C:")
                    && (d.free_bytes as f64 / (1024.0 * 1024.0 * 1024.0))
                        < self.config.autopilot.auto_clean_low_disk_gb
            }) {
                let res = crate::sys::telemetry::clean_windows_temp(false);
                self.last_autopilot_clean = Some(now_check);
                self.pending_autopilot_event = Some(AutopilotEventView {
                    time: now_check,
                    trigger: format!(
                        "Low Disk ({} {:.1} GB free)",
                        low_drv.letter,
                        low_drv.free_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
                    ),
                    reclaimed_bytes: res.freed_bytes,
                });
            }
        }
        if not_in_cd
            && self.config.autopilot.auto_clean_high_temp_c >= 60
            && self.config.autopilot.thermal_zone_enabled
        {
            let gpu = self.kernel.query_gpu_memory();
            let th = self.kernel.query_thermal_sensors(&gpu.name);
            let max_t = th
                .cpu_temp_c
                .unwrap_or(0.0)
                .max(th.gpu_temp_c.unwrap_or(0.0));
            if max_t >= f64::from(self.config.autopilot.auto_clean_high_temp_c) {
                if let Ok(outcome) = self.run_clean(CleanAction::SmartClean, true) {
                    self.last_autopilot_clean = Some(now_check);
                    self.pending_autopilot_event = Some(AutopilotEventView {
                        time: now_check,
                        trigger: format!("High Temp ({:.0}°C) Eco Trim", max_t),
                        reclaimed_bytes: outcome.record.reclaimed_bytes,
                    });
                }
            }
        }

        // 0d. Scheduled Maintenance Window (auto WinTemp + Combine RAM + Standby)
        let maint_hrs = self.config.autopilot.maintenance_interval_hours;
        if maint_hrs > 0 {
            let interval_secs = f64::from(maint_hrs) * 3600.0;
            if self.last_maintenance_ts == 0.0 {
                self.last_maintenance_ts = now_check;
            } else if now_check - self.last_maintenance_ts >= interval_secs {
                self.last_maintenance_ts = now_check;
                let tmp_res = crate::sys::telemetry::clean_windows_temp(false);
                let _ = self.kernel.combine_memory_pages();
                let _ = self
                    .kernel
                    .execute_memory_list_cmd(NtMemoryListCmd::PurgeStandbyList);
                self.pending_autopilot_event = Some(AutopilotEventView {
                    time: now_check,
                    trigger: format!("Scheduled Maintenance ({maint_hrs}h)"),
                    reclaimed_bytes: tmp_res.freed_bytes,
                });
            }
        }

        // 1. Battery-Aware Laptop Mode: auto-switch Power Saver when unplugged
        if self.config.autopilot.battery_auto_eco {
            let bat = self.kernel.query_battery_status();
            if bat.has_battery {
                if self.last_battery_on_ac != Some(bat.on_ac) {
                    self.last_battery_on_ac = Some(bat.on_ac);
                    if !bat.on_ac {
                        let _ = self.kernel.set_power_plan(PowerPlan::PowerSaver);
                    } else {
                        let _ = self.kernel.set_power_plan(PowerPlan::Balanced);
                    }
                }
            }
        }

        // 2. Per-App RAM Quota Auto-Trim / Auto-Freeze
        let now = self.clock.now_unix_secs();
        let cooldown = f64::from(self.config.autopilot.cooldown_seconds);
        let in_cooldown = self
            .last_autopilot_clean
            .is_some_and(|last| now - last < cooldown);

        if !self.config.quotas.is_empty() && !in_cooldown {
            let quotas = self.config.quotas.clone();
            if let Ok(procs) = self.collect_processes() {
                for rule in quotas {
                    let limit_bytes = u64::from(rule.max_mb) * 1024 * 1024;
                    if let Some(grp) = procs
                        .groups
                        .iter()
                        .find(|g| g.name.eq_ignore_ascii_case(&rule.process_name))
                        && grp.working_set >= limit_bytes
                    {
                        if rule.action == QuotaAction::HardLimit {
                            let mut limited = 0u32;
                            for &pid in &grp.pids {
                                if self
                                    .kernel
                                    .set_process_working_set_hard_limit(pid, limit_bytes)
                                    .is_ok()
                                {
                                    limited += 1;
                                }
                            }
                            if limited > 0 {
                                self.last_autopilot_clean = Some(now);
                                self.pending_autopilot_event = Some(AutopilotEventView {
                                    time: now,
                                    trigger: format!(
                                        "Hard-Limit {} <= {} MB",
                                        rule.process_name, rule.max_mb
                                    ),
                                    reclaimed_bytes: 0,
                                });
                                break;
                            }
                        } else {
                            let mode = match rule.action {
                                QuotaAction::Trim => "trim",
                                QuotaAction::Freeze => "freeze",
                                QuotaAction::HardLimit => "trim",
                            };
                            if let Ok(out) = self.group_action(&rule.process_name, mode)
                                && out.ok
                            {
                                self.last_autopilot_clean = Some(now);
                                self.pending_autopilot_event = Some(AutopilotEventView {
                                    time: now,
                                    trigger: format!(
                                        "Quota {} > {} MB",
                                        rule.process_name, rule.max_mb
                                    ),
                                    reclaimed_bytes: out.saved_bytes,
                                });
                                break;
                            }
                        }
                    }
                }
            }
        }

        // 2b. Standby List Auto-Cap Guard (gentle Priority 0-3 purge, never touches Working Sets)
        let cap_gb = self.config.autopilot.standby_cap_gb;
        if cap_gb > 0.0 && !in_cooldown {
            if let Ok(snap) = self.take_memory_snapshot(false) {
                let sb_gb = snap.standby_total as f64 / (1024.0 * 1024.0 * 1024.0);
                if sb_gb >= cap_gb
                    && let Ok(mut out) = self.purge_standby_level(3)
                {
                    self.last_autopilot_clean = Some(now);
                    let trig = format!("Standby Auto-Cap ({sb_gb:.1} >= {cap_gb:.1} GB)");
                    out.autopilot_trigger = Some(trig.clone());
                    self.pending_autopilot_event = Some(AutopilotEventView {
                        time: now,
                        trigger: trig,
                        reclaimed_bytes: out.record.reclaimed_bytes,
                    });
                    return Ok(Some(out));
                }
            }
        }

        let ap_enabled = self.config.autopilot.enabled;
        let idle_enabled = self.config.autopilot.idle_enabled;
        if !ap_enabled && !idle_enabled {
            return Ok(None);
        }

        if let Some(last) = self.last_autopilot_clean
            && now - last < cooldown
        {
            return Ok(None);
        }

        if self.config.autopilot.pause_on_fullscreen {
            let fg = self.kernel.detect_foreground_fullscreen();
            let fg_lower = fg.process.to_ascii_lowercase();
            let is_game = !fg_lower.is_empty()
                && self.config.game_processes.iter().any(|g| g == &fg_lower);
            if fg.active || is_game {
                return Ok(None);
            }
        }

        let snap = self.take_memory_snapshot(false)?;
        let standby_gb = snap.standby_total as f64 / (1024.0 * 1024.0 * 1024.0);
        let interval_secs = f64::from(self.config.autopilot.interval_minutes) * 60.0;
        let pred = self.predict_ram_spike(snap.memory_load_pct);
        let idle_secs = self.kernel.idle_seconds();
        let idle_target = u64::from(self.config.autopilot.idle_minutes) * 60;

        let trigger = if ap_enabled
            && self.config.autopilot.predictive_shield
            && pred.warning
        {
            Some(format!(
                "Predictive Spike Shield ({:.1}% -> {:.1}%)",
                pred.current_pct, pred.predicted_15s_pct
            ))
        } else if ap_enabled
            && snap.memory_load_pct >= f64::from(self.config.autopilot.ram_threshold_pct)
        {
            Some(format!(
                "RAM load {:.1}% >= {}%",
                snap.memory_load_pct, self.config.autopilot.ram_threshold_pct
            ))
        } else if ap_enabled && standby_gb >= self.config.autopilot.standby_threshold_gb {
            Some(format!(
                "Standby {:.2} GB >= {:.1} GB",
                standby_gb, self.config.autopilot.standby_threshold_gb
            ))
        } else if idle_enabled && idle_secs >= idle_target && snap.memory_load_pct >= 50.0 {
            Some(format!("Idle Optimizer ({}m AFK)", idle_secs / 60))
        } else if ap_enabled
            && let Some(last) = self.last_autopilot_clean
            && now - last >= interval_secs
        {
            Some(format!(
                "Periodic {}m timer",
                self.config.autopilot.interval_minutes
            ))
        } else {
            None
        };

        let Some(trigger_reason) = trigger else {
            return Ok(None);
        };

        self.last_autopilot_clean = Some(now);
        let action = match self.config.autopilot.mode {
            AutopilotMode::Smart => CleanAction::SmartClean,
            AutopilotMode::Standby => CleanAction::EmptyStandby,
            AutopilotMode::WorkingSets => CleanAction::EmptyWorkingSets,
        };
        let mut outcome = self.run_clean(action, true)?;
        outcome.autopilot_trigger = Some(trigger_reason.clone());
        if outcome.ok {
            self.pending_autopilot_event = Some(AutopilotEventView {
                time: now,
                trigger: trigger_reason,
                reclaimed_bytes: outcome.record.reclaimed_bytes,
            });
        }
        Ok(Some(outcome))
    }

    pub fn set_timer_boost(&self, enable: bool) -> Result<TimerResolutionInfo, RamError> {
        self.kernel.set_timer_boost(enable)
    }

    pub fn set_power_plan(&self, plan: PowerPlan) -> Result<(), RamError> {
        self.kernel.set_power_plan(plan)
    }

    pub fn reset_gpu_driver(&self) -> Result<(), RamError> {
        self.kernel.reset_gpu_driver()
    }

    pub fn flush_dns_cache(&self) -> Result<(), RamError> {
        self.kernel.flush_dns_cache()
    }

    pub fn set_startup_task(&self, enable: bool) -> Result<(), RamError> {
        self.kernel.set_startup_task(enable)
    }

    /// Lists Windows Startup Apps enriched with live running PIDs, RAM, handles, sockets, and impact.
    pub fn list_startup_apps(&self) -> Vec<StartupAppEntry> {
        let mut entries = self.kernel.list_startup_apps();
        let procs = self.kernel.list_processes().unwrap_or_default();
        let sockets = self.kernel.query_network_sockets();

        for entry in &mut entries {
            let target = entry.exe_name.to_ascii_lowercase();
            if !target.is_empty() {
                let mut pids = Vec::new();
                let mut ws_total = 0u64;
                let mut priv_total = 0u64;
                let mut handle_total = 0u32;
                let mut tcp_total = 0u32;
                for p in &procs {
                    if p.name.to_ascii_lowercase() == target {
                        pids.push(p.pid);
                        ws_total = ws_total.saturating_add(p.working_set);
                        priv_total = priv_total.saturating_add(p.private_bytes);
                        handle_total = handle_total.saturating_add(p.handle_count);
                        if let Some(n) = sockets.get(&p.pid) {
                            tcp_total = tcp_total.saturating_add(n.tcp_established + n.tcp_listen);
                        }
                    }
                }
                entry.running = !pids.is_empty();
                entry.pids = pids;
                entry.working_set = ws_total;
                entry.private_bytes = priv_total;
                entry.handle_count = handle_total;
                entry.tcp_count = tcp_total;
            }
            entry.impact = if entry.working_set >= 200 * 1024 * 1024 {
                "High".to_string()
            } else if entry.working_set >= 50 * 1024 * 1024 || entry.running {
                "Medium".to_string()
            } else {
                "Low".to_string()
            };
        }

        entries.sort_by(|a, b| {
            b.running
                .cmp(&a.running)
                .then_with(|| b.working_set.cmp(&a.working_set))
                .then_with(|| b.enabled.cmp(&a.enabled))
                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
        });
        entries
    }

    /// Lists all Windows Services (fast native SCM; Working Set already populated per unique running PID).
    pub fn list_windows_services(&self) -> Vec<WindowsServiceEntry> {
        let mut services = self.kernel.list_windows_services();
        services.sort_by(|a, b| {
            let a_run = a.state == "Running";
            let b_run = b.state == "Running";
            b_run
                .cmp(&a_run)
                .then_with(|| b.working_set.cmp(&a.working_set))
                .then_with(|| a.display_name.to_ascii_lowercase().cmp(&b.display_name.to_ascii_lowercase()))
        });
        services
    }

    pub fn control_windows_service(
        &self,
        name: &str,
        action: &str,
    ) -> Result<StartupActionResult, RamError> {
        self.kernel.control_windows_service(name, action)
    }

    pub fn set_service_start_type(
        &self,
        name: &str,
        start_type: &str,
    ) -> Result<StartupActionResult, RamError> {
        self.kernel.set_service_start_type(name, start_type)
    }

    /// Multi-signal Ghost & Anomaly Hunter across Processes, Startup Apps, and Windows Services.
    pub fn scan_ghost_anomalies(&self) -> GhostScanReport {
        let procs = self.kernel.list_processes().unwrap_or_default();
        let startup = self.list_startup_apps();
        let services = self.list_windows_services();
        let sockets = self.kernel.query_network_sockets();
        let mut entries: Vec<GhostAnomalyEntry> = Vec::new();
        let mut sig_cache: HashMap<String, String> = HashMap::new();

        let is_temp_or_suspicious_path = |p: &str| -> bool {
            let l = p.to_ascii_lowercase();
            l.contains("\\appdata\\local\\temp\\")
                || l.contains("\\users\\public\\")
                || l.contains("\\downloads\\")
                || l.contains("\\$recycle.bin\\")
                || l.contains("\\perflogs\\")
        };
        let is_lolbin_cmd = |c: &str| -> bool {
            let l = c.to_ascii_lowercase();
            l.contains("powershell") && (l.contains("-enc") || l.contains("-w hidden") || l.contains("bypass"))
                || l.contains("mshta.exe")
                || l.contains("wscript.exe")
                || l.contains("cscript.exe")
                || (l.contains("rundll32") && l.contains("appdata"))
                || (l.contains("regsvr32") && l.contains("/s"))
        };

        // 1. Scan Startup Apps for anomalies
        for st in &startup {
            let mut reasons = Vec::new();
            let mut risk_score = 0u32;
            if !st.file_exists && !st.exe_path.is_empty() {
                reasons.push("Missing binary on disk (broken/orphan startup entry)".to_string());
                risk_score += 2;
            }
            if is_temp_or_suspicious_path(&st.exe_path) {
                reasons.push("Launches from Temp / Public / Downloads directory".to_string());
                risk_score += 3;
            }
            if is_lolbin_cmd(&st.command) {
                reasons.push("Scripted / LOLBin persistence command detected".to_string());
                risk_score += 3;
            }
            if st.enabled
                && !st.signature_status.starts_with("Signed (Verified)")
                && st.signature_status != "Startup Shortcut"
                && st.signature_status != "Scheduled Task"
                && st.signature_status != "MSIX Store Package"
                && !st.exe_path.is_empty()
            {
                reasons.push(format!("Unsigned startup binary ({})", st.signature_status));
                risk_score += 1;
            }
            if !reasons.is_empty() {
                entries.push(GhostAnomalyEntry {
                    id: format!("st:{}", st.id),
                    kind: "Startup".to_string(),
                    risk: if risk_score >= 3 { "High" } else if risk_score == 2 { "Medium" } else { "Low" }.to_string(),
                    name: st.name.clone(),
                    subtitle: format!("{} • {}", st.location, if st.enabled { "Enabled" } else { "Disabled" }),
                    exe_path: st.exe_path.clone(),
                    command: st.command.clone(),
                    pid: st.pids.first().copied().unwrap_or(0),
                    working_set: st.working_set,
                    net_sockets: st.tcp_count,
                    signature_status: st.signature_status.clone(),
                    reasons,
                    source_kind: st.source_kind.clone(),
                    service_name: String::new(),
                });
            }
        }

        // 2. Scan Running Processes for hidden / unsigned / ghost anomalies
        for p in &procs {
            if p.pid <= 4 || is_critical_process(p.pid, &p.name) {
                continue;
            }
            let net = sockets.get(&p.pid);
            let net_total = net.map_or(0, |n| n.tcp_established + n.tcp_listen + n.udp_count);
            let mut reasons = Vec::new();
            let mut risk_score = 0u32;

            let in_suspicious_dir = is_temp_or_suspicious_path(&p.exe);
            let missing_on_disk = !p.exe.is_empty() && !std::path::Path::new(&p.exe).is_file();
            let hidden_net = p.window_title.is_empty() && net_total >= 2 && !p.exe.to_ascii_lowercase().starts_with("c:\\windows\\");

            if missing_on_disk {
                reasons.push("Running process image missing on disk (possible ghost/hollowed)".to_string());
                risk_score += 3;
            }
            if in_suspicious_dir {
                reasons.push("Running directly from Temp / Public / Downloads folder".to_string());
                risk_score += 3;
            }
            if p.not_responding {
                reasons.push("Window is Not Responding (hung process)".to_string());
                risk_score += 2;
            }
            if p.externally_suspended {
                reasons.push("Externally suspended ghost process".to_string());
                risk_score += 1;
            }

            let mut sig = "Not Checked".to_string();
            if in_suspicious_dir || missing_on_disk || hidden_net {
                sig = sig_cache
                    .entry(p.exe.clone())
                    .or_insert_with(|| self.kernel.verify_signature(&p.exe))
                    .clone();
                if hidden_net && !sig.starts_with("Signed (Verified)") {
                    reasons.push(format!("Hidden background process with {net_total} active sockets ({sig})"));
                    risk_score += 2;
                }
            }

            if !reasons.is_empty() {
                entries.push(GhostAnomalyEntry {
                    id: format!("proc:{}", p.pid),
                    kind: "Process".to_string(),
                    risk: if risk_score >= 3 { "High" } else if risk_score == 2 { "Medium" } else { "Low" }.to_string(),
                    name: p.name.clone(),
                    subtitle: format!("PID {} • {} Handles", p.pid, p.handle_count),
                    exe_path: p.exe.clone(),
                    command: p.window_title.clone(),
                    pid: p.pid,
                    working_set: p.working_set,
                    net_sockets: net_total,
                    signature_status: sig,
                    reasons,
                    source_kind: String::new(),
                    service_name: String::new(),
                });
            }
        }

        // 3. Scan Windows Services for suspicious / non-system / missing-binary services
        for svc in &services {
            if svc.critical || svc.exe_path.is_empty() {
                continue;
            }
            let lower_exe = svc.exe_path.to_ascii_lowercase();
            let outside_windows = !lower_exe.starts_with("c:\\windows\\")
                && !lower_exe.starts_with("c:\\program files");
            let in_temp = is_temp_or_suspicious_path(&svc.exe_path);
            let missing = !std::path::Path::new(&svc.exe_path).is_file();

            if !outside_windows && !in_temp && !missing {
                continue;
            }
            let mut reasons = Vec::new();
            let mut risk_score = 0u32;
            if missing && svc.start_type != "Disabled" {
                reasons.push("Service executable missing on disk (orphan service)".to_string());
                risk_score += 2;
            }
            if in_temp {
                reasons.push("Service runs from Temp / Public / Downloads".to_string());
                risk_score += 3;
            }
            let sig = sig_cache
                .entry(svc.exe_path.clone())
                .or_insert_with(|| self.kernel.verify_signature(&svc.exe_path))
                .clone();
            if outside_windows && !sig.starts_with("Signed (Verified)") && svc.start_type == "Auto" {
                reasons.push(format!("Unsigned Auto-Start service outside System/Program Files ({sig})"));
                risk_score += 2;
            }

            if !reasons.is_empty() {
                entries.push(GhostAnomalyEntry {
                    id: format!("svc:{}", svc.name),
                    kind: "Service".to_string(),
                    risk: if risk_score >= 3 { "High" } else if risk_score == 2 { "Medium" } else { "Low" }.to_string(),
                    name: svc.display_name.clone(),
                    subtitle: format!("{} • {} ({})", svc.name, svc.state, svc.start_type),
                    exe_path: svc.exe_path.clone(),
                    command: svc.binary_path.clone(),
                    pid: svc.pid,
                    working_set: svc.working_set,
                    net_sockets: 0,
                    signature_status: sig,
                    reasons,
                    source_kind: String::new(),
                    service_name: svc.name.clone(),
                });
            }
        }

        // 4. Hosts File & DNS Hijack Guard
        let hosts = crate::sys::powertools::scan_hosts_file_guard();
        for h in hosts.entries.into_iter().filter(|x| x.suspicious) {
            entries.push(GhostAnomalyEntry {
                id: format!("hosts:{}", h.host),
                kind: "Hosts".to_string(),
                risk: "High".to_string(),
                name: h.host.clone(),
                subtitle: format!("Hosts Redirect -> {}", h.ip),
                exe_path: r"C:\Windows\System32\drivers\etc\hosts".to_string(),
                command: format!("{} {}", h.ip, h.host),
                pid: 0,
                working_set: 0,
                net_sockets: 0,
                signature_status: "DNS Hijack Check".to_string(),
                reasons: vec![h.reason],
                source_kind: String::new(),
                service_name: String::new(),
            });
        }

        // 5. Registry RunOnce, Winlogon & IFEO Persistence Scanner
        for f in crate::sys::powertools::scan_persistence_runonce_winlogon_ifeo() {
            entries.push(GhostAnomalyEntry {
                id: format!("persist:{}", f.key),
                kind: f.source.clone(),
                risk: f.risk,
                name: f.key,
                subtitle: format!("Registry Persistence ({})", f.source),
                exe_path: String::new(),
                command: f.value,
                pid: 0,
                working_set: 0,
                net_sockets: 0,
                signature_status: "Registry Persistence".to_string(),
                reasons: vec![f.reason],
                source_kind: String::new(),
                service_name: String::new(),
            });
        }

        entries.sort_by(|a, b| {
            let rank = |r: &str| match r {
                "High" => 0,
                "Medium" => 1,
                _ => 2,
            };
            rank(&a.risk)
                .cmp(&rank(&b.risk))
                .then_with(|| b.working_set.cmp(&a.working_set))
        });

        let high_count = entries.iter().filter(|e| e.risk == "High").count();
        let medium_count = entries.iter().filter(|e| e.risk == "Medium").count();

        GhostScanReport {
            scanned_processes: procs.len(),
            scanned_startup: startup.len(),
            scanned_services: services.len(),
            high_count,
            medium_count,
            entries,
        }
    }

    pub fn set_startup_app_enabled(
        &self,
        source_kind: &str,
        name: &str,
        enable: bool,
    ) -> Result<StartupActionResult, RamError> {
        self.kernel.set_startup_app_enabled(source_kind, name, enable)
    }

    pub fn delete_startup_app(
        &self,
        source_kind: &str,
        name: &str,
        exe_path: &str,
    ) -> Result<StartupActionResult, RamError> {
        self.kernel.delete_startup_app(source_kind, name, exe_path)
    }

    pub fn kill_startup_app(&self, exe_name: &str) -> Result<StartupActionResult, RamError> {
        let target = exe_name.trim().to_ascii_lowercase();
        if target.is_empty() {
            return Err(RamError::InvalidInput {
                detail: "Missing executable name.".to_string(),
            });
        }
        let procs = self.kernel.list_processes()?;
        let self_pid = self.kernel.current_pid();
        let matching: Vec<RawProcessInfo> = procs
            .into_iter()
            .filter(|p| p.name.to_ascii_lowercase() == target && p.pid != self_pid)
            .collect();
        if matching.is_empty() {
            return Ok(StartupActionResult {
                ok: true,
                detail: format!("{exe_name} is not currently running."),
            });
        }
        if matching.iter().any(|p| is_critical_process(p.pid, &p.name)) {
            return Err(RamError::SafetyBlocked {
                target: exe_name.to_string(),
                reason: "Protected by Smart Safety Guard (critical Windows process).".to_string(),
            });
        }
        let mut killed = 0usize;
        for p in &matching {
            if self.kernel.terminate_process(p.pid).is_ok() {
                killed += 1;
            }
        }
        Ok(StartupActionResult {
            ok: killed > 0,
            detail: format!("Killed {killed} running process(es) of {exe_name}."),
        })
    }

    pub fn open_file_location(&self, path: &str) -> Result<(), RamError> {
        self.kernel.open_file_location(path)
    }

    pub fn build_dashboard_state(&mut self) -> Result<DashboardState, RamError> {
        let snapshot = self.take_memory_snapshot(true)?;
        let fullscreen = self.kernel.detect_foreground_fullscreen();
        let prediction = self.predict_ram_spike(snapshot.memory_load_pct);
        let commit_headroom = self.compute_commit_headroom(&snapshot);
        let health_score = self.compute_health_score(&snapshot, &commit_headroom);
        let autopilot_event = self.pending_autopilot_event.take();
        let gpu = self.kernel.query_gpu_memory();
        let gpu_vram_pct = if gpu.available && gpu.dedicated_total > 0 {
            ((gpu.usage_bytes as f64 / gpu.dedicated_total as f64) * 1000.0).round() / 10.0
        } else {
            0.0
        };
        let now_ping = self.clock.now_unix_secs();
        if now_ping - self.last_ping_ts >= 5.0 {
            self.last_ping = crate::sys::telemetry::measure_ping_icmp("1.1.1.1");
            self.last_ping_ts = now_ping;
        }
        let telemetry = LiveSystemTelemetry {
            cpu_pct: self.kernel.query_cpu_usage_pct(),
            ram_pct: snapshot.memory_load_pct,
            disk_io_mb_s: self.last_disk_io_mb_s,
            gpu_vram_pct,
            ping_ms: self.last_ping.rtt_ms,
            ping_status: self.last_ping.status.clone(),
        };
        let thermals = if self.config.autopilot.thermal_zone_enabled {
            self.kernel.query_thermal_sensors(&gpu.name)
        } else {
            ThermalSensorsInfo {
                cpu_temp_c: None,
                cpu_source: "Paused (ACPI Safety)".to_string(),
                gpu_temp_c: crate::sys::telemetry::read_vendor_gpu_telemetry().temp_c,
                gpu_source: "Vendor GPU".to_string(),
                ram_temp_c: None,
                ram_source: "Paused".to_string(),
                zones: Vec::new(),
            }
        };
        let mut pc_specs = self.cached_pc_specs.clone();
        pc_specs.uptime_secs = self.kernel.query_pc_specs().uptime_secs;
        let hardware = HardwareStatus {
            gpu,
            ram_specs: self.cached_ram_specs.clone(),
            pc_specs,
            thermals,
            numa: self.cached_numa.clone(),
            battery: self.kernel.query_battery_status(),
            timer: self.kernel.query_timer_resolution(),
            power_plan: self.kernel.get_power_plan(),
            cpu_cores: self.kernel.logical_cpu_count(),
            idle_secs: self.kernel.idle_seconds(),
            startup_enabled: self.kernel.query_startup_task(),
            wsl_bytes: self.last_wsl_bytes,
        };

        Ok(DashboardState {
            snapshot,
            history: self.history.iter().cloned().collect(),
            clean_pins: self.clean_pins.iter().cloned().collect(),
            peak_active_bytes: self.peak_active_bytes,
            commit_headroom,
            health_score,
            telemetry,
            privileges: self.privileges.clone(),
            config: self.config.clone(),
            clean_logs: self.clean_logs.iter().cloned().collect(),
            total_reclaimed_bytes: self.total_reclaimed_bytes,
            fullscreen,
            prediction,
            compression: self.last_compression.clone(),
            hardware,
            has_baseline: self.baseline.is_some(),
            autopilot_event,
        })
    }

    pub fn live_tray_tooltip(&mut self) -> Option<String> {
        let snap = self.take_memory_snapshot(false).ok()?;
        let gpu = self.kernel.query_gpu_memory();
        Some(self.format_tray_tooltip(&snap, &gpu))
    }

    pub fn live_tray_status(&mut self) -> Option<(f64, String, bool)> {
        let snap = self.take_memory_snapshot(false).ok()?;
        let gpu = self.kernel.query_gpu_memory();
        let tip = self.format_tray_tooltip(&snap, &gpu);
        Some((snap.memory_load_pct, tip, self.config.autopilot.live_tray_icon))
    }

    pub fn build_telemetry_bundle(&mut self) -> TelemetryBundle {
        let now = self.clock.now_unix_secs();
        if now - self.last_ping_ts >= 3.0 {
            self.last_ping = crate::sys::telemetry::measure_ping_icmp("1.1.1.1");
            self.last_ping_ts = now;
        }
        TelemetryBundle {
            cpu_cores: crate::sys::telemetry::read_per_core_cpu(),
            drives: crate::sys::telemetry::read_logical_drives(),
            smart_disks: crate::sys::telemetry::read_smart_disks(),
            cpu_power: crate::sys::telemetry::read_cpu_power_rapl(),
            vendor_gpu: crate::sys::telemetry::read_vendor_gpu_telemetry(),
            ping: self.last_ping.clone(),
            thermal_zone_note: "Note: Polling ACPI Thermal Zone can trigger passive throttling on some laptop firmwares; toggle off in Auto-Pilot if needed.".to_string(),
        }
    }

    pub fn list_tcp_connections(&self) -> Vec<TcpConnectionEntry> {
        let procs = self.kernel.list_processes().unwrap_or_default();
        let names: HashMap<u32, String> = procs.into_iter().map(|p| (p.pid, p.name)).collect();
        crate::sys::telemetry::list_tcp_connections(&names)
    }

    pub fn kill_tcp_connection(
        &self,
        local_ip: &str,
        local_port: u16,
        remote_ip: &str,
        remote_port: u16,
    ) -> Result<String, String> {
        crate::sys::telemetry::kill_tcp_connection(local_ip, local_port, remote_ip, remote_port)
    }

    pub fn find_file_lockers(&self, path: &str) -> FileLockReport {
        crate::sys::telemetry::find_file_lockers(path)
    }

    pub fn clean_windows_temp(&mut self, include_winsxs: bool) -> WindowsTempCleanResult {
        let res = crate::sys::telemetry::clean_windows_temp(include_winsxs);
        if res.freed_bytes > 0 {
            self.total_reclaimed_bytes = self
                .total_reclaimed_bytes
                .saturating_add(res.freed_bytes);
        }
        res
    }

    pub fn add_process_rule(&mut self, mut rule: ProcessRule) -> Result<Vec<ProcessRule>, RamError> {
        rule.name = rule.name.trim().to_ascii_lowercase();
        if rule.name.is_empty() {
            return Err(RamError::InvalidInput {
                detail: "Process name cannot be empty".to_string(),
            });
        }
        self.config
            .process_rules
            .retain(|r| !r.name.eq_ignore_ascii_case(&rule.name));
        self.config.process_rules.push(rule);
        self.rule_seen.clear();
        self.persist_config()?;
        Ok(self.config.clone().process_rules)
    }

    pub fn remove_process_rule(&mut self, name: &str) -> Result<Vec<ProcessRule>, RamError> {
        let target = name.trim();
        self.config
            .process_rules
            .retain(|r| !r.name.eq_ignore_ascii_case(target));
        self.persist_config()?;
        Ok(self.config.process_rules.clone())
    }

    pub fn get_process_rule_stats(&self) -> Vec<ProcessRuleStat> {
        self.rule_stats
            .iter()
            .map(|(name, &(applied, denied))| ProcessRuleStat {
                name: name.clone(),
                applied,
                denied,
            })
            .collect()
    }

    pub fn verify_pid_birth(&self, pid: u32, expected_birth_ms: Option<u64>) -> Result<(), RamError> {
        let Some(expected) = expected_birth_ms else {
            return Ok(());
        };
        if expected == 0 {
            return Ok(());
        }
        let procs = self.kernel.list_processes()?;
        if let Some(p) = procs.iter().find(|x| x.pid == pid) {
            let actual = crate::sys::telemetry::filetime_to_unix_ms(p.create_time_100ns);
            if actual > 0 && actual.abs_diff(expected) > 2_000 {
                return Err(RamError::SafetyBlocked {
                    target: format!("PID {pid}"),
                    reason: "PID was recycled by Windows (ProcessBirthMs mismatch)".to_string(),
                });
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // 18-Feature Power Tools Engine Methods
    // -----------------------------------------------------------------------

    pub fn save_macro(&mut self, mut m: CleanMacro) -> Result<Vec<CleanMacro>, RamError> {
        m.name = m.name.trim().to_string();
        if m.name.is_empty() || m.steps.is_empty() {
            return Err(RamError::InvalidInput {
                detail: "Macro needs a name and at least one step.".to_string(),
            });
        }
        self.config
            .macros
            .retain(|x| !x.name.eq_ignore_ascii_case(&m.name));
        self.config.macros.push(m);
        self.persist_config()?;
        Ok(self.config.macros.clone())
    }

    pub fn remove_macro(&mut self, name: &str) -> Result<Vec<CleanMacro>, RamError> {
        let target = name.trim();
        self.config
            .macros
            .retain(|x| !x.name.eq_ignore_ascii_case(target));
        self.persist_config()?;
        Ok(self.config.macros.clone())
    }

    pub fn run_macro(&mut self, name: &str) -> Result<String, RamError> {
        let Some(m) = self
            .config
            .macros
            .iter()
            .find(|x| x.name.eq_ignore_ascii_case(name.trim()))
            .cloned()
        else {
            return Err(RamError::InvalidInput {
                detail: format!("Macro '{name}' not found."),
            });
        };
        let mut ran = Vec::new();
        for step in &m.steps {
            match step.as_str() {
                "standby" => {
                    if self.run_clean(CleanAction::EmptyStandby, true).is_ok() {
                        ran.push("Standby");
                    }
                }
                "working_sets" => {
                    if self.run_clean(CleanAction::EmptyWorkingSets, true).is_ok() {
                        ran.push("Working Sets");
                    }
                }
                "syscache" => {
                    if self.run_clean(CleanAction::EmptySystemWorkingSet, true).is_ok() {
                        ran.push("SysCache");
                    }
                }
                "combine" => {
                    if self.run_clean(CleanAction::CombineMemory, true).is_ok() {
                        ran.push("Combine RAM");
                    }
                }
                "dns" => {
                    if self.kernel.flush_dns_cache().is_ok() {
                        ran.push("DNS Flush");
                    }
                }
                "timer" => {
                    if self.kernel.set_timer_boost(true).is_ok() {
                        ran.push("0.5ms Timer");
                    }
                }
                "high_perf" => {
                    if self.kernel.set_power_plan(PowerPlan::HighPerformance).is_ok() {
                        ran.push("High Perf");
                    }
                }
                "win_temp" => {
                    let _ = self.clean_windows_temp(false);
                    ran.push("WinTemp");
                }
                _ => {}
            }
        }
        Ok(format!(
            "Macro '{}' executed: {}",
            m.name,
            if ran.is_empty() {
                "No steps succeeded".to_string()
            } else {
                ran.join(" • ")
            }
        ))
    }

    pub fn create_startup_backup(&self, backup_path: &std::path::Path) -> Result<StartupBackupSnapshot, RamError> {
        let entries = self.list_startup_apps();
        let items: Vec<StartupBackupItem> = entries
            .into_iter()
            .map(|e| StartupBackupItem {
                source_kind: e.source_kind,
                name: e.name,
                enabled: e.enabled,
            })
            .collect();
        let now = self.clock.now_unix_secs();
        let snap = StartupBackupSnapshot {
            saved_at: format_hms_utc_offset(now, self.clock.local_utc_offset_secs()),
            count: items.len(),
            items,
        };
        let json = serde_json::to_string_pretty(&snap).map_err(|e| RamError::StorageFailed {
            op: "serialize startup backup",
            detail: e.to_string(),
        })?;
        std::fs::write(backup_path, json).map_err(|e| RamError::StorageFailed {
            op: "write startup backup",
            detail: e.to_string(),
        })?;
        Ok(snap)
    }

    pub fn restore_startup_backup(&self, backup_path: &std::path::Path) -> Result<String, RamError> {
        let raw = std::fs::read_to_string(backup_path).map_err(|e| RamError::StorageFailed {
            op: "read startup backup",
            detail: format!("No backup found yet ({e})"),
        })?;
        let snap: StartupBackupSnapshot =
            serde_json::from_str(&raw).map_err(|e| RamError::InvalidInput {
                detail: format!("Invalid backup JSON: {e}"),
            })?;
        let mut restored = 0usize;
        for item in &snap.items {
            if self
                .kernel
                .set_startup_app_enabled(&item.source_kind, &item.name, item.enabled)
                .is_ok()
            {
                restored += 1;
            }
        }
        Ok(format!(
            "Restored {restored}/{} startup states from snapshot ({}).",
            snap.items.len(),
            snap.saved_at
        ))
    }

    pub fn export_portable_config_json(&self) -> Result<String, RamError> {
        serde_json::to_string_pretty(&self.config).map_err(|e| RamError::StorageFailed {
            op: "export portable config",
            detail: e.to_string(),
        })
    }

    pub fn import_portable_config_json(&mut self, json: &str) -> Result<AppConfig, RamError> {
        let mut parsed: AppConfig =
            serde_json::from_str(json).map_err(|e| RamError::InvalidInput {
                detail: format!("Invalid preset JSON: {e}"),
            })?;
        parsed.normalize();
        self.config = parsed;
        self.persist_config()?;
        Ok(self.config.clone())
    }

    pub fn build_health_report_doc(&mut self, format: &str) -> Result<(String, String), RamError> {
        let snap = self.take_memory_snapshot(false)?;
        let procs = self.collect_processes()?;
        let tb = self.build_telemetry_bundle();
        let bat = crate::sys::powertools::inspect_battery_wear_health();
        let pc = &self.cached_pc_specs;
        let ram = &self.cached_ram_specs;
        let headroom = self.compute_commit_headroom(&snap);
        let score = self.compute_health_score(&snap, &headroom);
        let now_str = format_hms_utc_offset(
            self.clock.now_unix_secs(),
            self.clock.local_utc_offset_secs(),
        );
        let top_procs: String = procs
            .groups
            .iter()
            .take(10)
            .map(|g| {
                let mb = g.working_set as f64 / (1024.0 * 1024.0);
                if format == "html" {
                    format!(
                        "<tr><td>{}</td><td>{}</td><td>{:.1} MB</td></tr>",
                        g.name, g.count, mb
                    )
                } else {
                    format!("| {} | {} | {:.1} MB |\n", g.name, g.count, mb)
                }
            })
            .collect();
        let disks_str: String = tb
            .smart_disks
            .iter()
            .map(|d| {
                format!(
                    "{} ({}) — {} • Temp: {}°C",
                    d.model,
                    d.bus_type,
                    d.health_status,
                    d.temp_c.map(|t| t.to_string()).unwrap_or_else(|| "N/A".into())
                )
            })
            .collect::<Vec<_>>()
            .join(if format == "html" { "<br/>" } else { "\n- " });

        if format == "html" {
            let html = format!(
                r#"<!DOCTYPE html><html><head><meta charset="utf-8"><title>RAMForge Health Report — by dbarya</title>
<style>body{{font-family:Segoe UI,system-ui,sans-serif;max-width:860px;margin:28px auto;padding:0 18px;color:#111;background:#fafafa}}
h1{{margin:0 0 4px}} .card{{background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:16px;margin:14px 0}}
table{{width:100%;border-collapse:collapse}} th,td{{text-align:left;padding:6px 8px;border-bottom:1px solid #eee}}</style></head>
<body><h1>RAMForge PC Health &amp; Hardware Report</h1><p>Generated at {now_str} • <strong>by dbarya</strong></p>
<div class="card"><h3>System &amp; Memory Score: {}/100 ({})</h3>
<p><strong>Model:</strong> {} • <strong>CPU:</strong> {} ({} threads)</p>
<p><strong>Motherboard:</strong> {} • <strong>OS:</strong> {} ({})</p>
<p><strong>RAM:</strong> {} @ {} MT/s ({}, XMP: {}, {} mV) • <strong>Load:</strong> {:.1}%</p>
<p><strong>Battery Wear:</strong> {}</p>
<p><strong>Storage SMART:</strong><br/>{}</p></div>
<div class="card"><h3>Top 10 Memory Consumers</h3><table><tr><th>App</th><th>Instances</th><th>Working Set</th></tr>{top_procs}</table></div>
</body></html>"#,
                score.score,
                score.grade,
                pc.system_model,
                pc.cpu_name,
                tb.cpu_cores.logical_cores,
                pc.motherboard,
                pc.os_name,
                pc.os_build,
                ram.memory_type,
                ram.speed_mts,
                ram.channel_mode,
                if ram.xmp_active { "Yes" } else { "No" },
                ram.voltage_mv,
                snap.memory_load_pct,
                bat.detail,
                disks_str
            );
            Ok(("ramforge_health_report.html".to_string(), html))
        } else {
            let md = format!(
                "# RAMForge PC Health & Hardware Report (by dbarya)\n\
                Generated: `{now_str}`\n\n\
                ## Summary\n\
                - **Memory Health Score**: `{}/100 ({})`\n\
                - **System**: `{}` | **CPU**: `{}` ({} threads)\n\
                - **Motherboard**: `{}` | **OS**: `{} ({})`\n\
                - **RAM**: `{} @ {} MT/s` ({}, XMP: {}, {} mV) — Load `{:.1}%`\n\
                - **Battery Wear**: `{}`\n\n\
                ## Storage SMART\n- {}\n\n\
                ## Top 10 Memory Consumers\n| App | Instances | Working Set |\n|---|---|---|\n{top_procs}",
                score.score,
                score.grade,
                pc.system_model,
                pc.cpu_name,
                tb.cpu_cores.logical_cores,
                pc.motherboard,
                pc.os_name,
                pc.os_build,
                ram.memory_type,
                ram.speed_mts,
                ram.channel_mode,
                if ram.xmp_active { "Yes" } else { "No" },
                ram.voltage_mv,
                snap.memory_load_pct,
                bat.detail,
                disks_str
            );
            Ok(("ramforge_health_report.md".to_string(), md))
        }
    }

    pub fn prefetch_report(&self) -> PrefetchReport {
        crate::sys::powertools::analyze_prefetch_and_sysmain()
    }
    pub fn hosts_guard_report(&self) -> HostsGuardReport {
        crate::sys::powertools::scan_hosts_file_guard()
    }
    pub fn persistence_findings(&self) -> Vec<PersistenceFinding> {
        crate::sys::powertools::scan_persistence_runonce_winlogon_ifeo()
    }
    pub fn multi_server_ping(&self) -> Vec<MultiPingItem> {
        crate::sys::powertools::ping_multi_servers()
    }
    pub fn crash_hang_log(&self) -> Vec<CrashEventItem> {
        crate::sys::powertools::read_app_crash_hang_log()
    }
    pub fn battery_wear_report(&self) -> BatteryWearReport {
        crate::sys::powertools::inspect_battery_wear_health()
    }

    pub fn query_pool_tags(&self) -> PoolTagReport {
        self.kernel.query_pool_tags()
    }

    pub fn scan_cached_files(&self) -> CachedFileSummary {
        self.kernel.scan_cached_files()
    }

    pub fn reclaim_wsl_memory(&mut self) -> Result<WslReclaimResult, RamError> {
        let res = self.kernel.reclaim_wsl_memory()?;
        if res.reclaimed_bytes > 0 {
            self.total_reclaimed_bytes = self
                .total_reclaimed_bytes
                .saturating_add(res.reclaimed_bytes);
        }
        Ok(res)
    }

    pub fn clean_shader_caches(&self) -> ShaderCacheCleanResult {
        self.kernel.clean_shader_caches()
    }

    pub fn network_peek(&mut self) -> Result<Vec<NetworkPeekEntry>, RamError> {
        let procs = self.kernel.list_processes()?;
        let sockets = self.kernel.query_network_sockets();
        let mut entries = Vec::new();
        for p in procs {
            if let Some(net) = sockets.get(&p.pid)
                && (net.tcp_established > 0 || net.tcp_listen > 0 || net.udp_count > 0)
            {
                entries.push(NetworkPeekEntry {
                    pid: p.pid,
                    name: p.name,
                    working_set: p.working_set,
                    tcp_established: net.tcp_established,
                    tcp_listen: net.tcp_listen,
                    udp_count: net.udp_count,
                    top_remote: net.top_remote.clone(),
                });
            }
        }
        entries.sort_by(|a, b| {
            (b.tcp_established, b.tcp_listen + b.udp_count, b.working_set)
                .cmp(&(a.tcp_established, a.tcp_listen + a.udp_count, a.working_set))
        });
        entries.truncate(40);
        Ok(entries)
    }

    pub fn export_report<R: ReportStore>(
        &mut self,
        report_store: &R,
    ) -> Result<ExportOutcome, RamError> {
        let snap = self.take_memory_snapshot(false)?;
        let procs = self.collect_processes()?;
        let now = self.clock.now_unix_secs();
        let time_str = format_hms_utc_offset(now, self.clock.local_utc_offset_secs());
        let top_end = procs.processes.len().min(30);

        let doc = ReportDocument {
            app: "RAMForge by dbarya",
            exported_unix_secs: now,
            exported_time: time_str,
            privileges: &self.privileges,
            memory_snapshot: &snap,
            top_processes: &procs.processes[..top_end],
            leak_suspects: &procs.leak_suspects,
            clean_logs: &self.clean_logs,
            total_reclaimed_bytes: self.total_reclaimed_bytes,
        };
        let json = serde_json::to_string_pretty(&doc).map_err(|e| RamError::StorageFailed {
            op: "serialize report",
            detail: e.to_string(),
        })?;
        let filename = format!("ramforge_report_{}.json", now as u64);
        let path = report_store.save_report(&filename, &json)?;
        Ok(ExportOutcome {
            ok: true,
            path,
            filename,
        })
    }

    pub fn kill_not_responding(&mut self) -> Result<KillNotRespondingResult, RamError> {
        let before = self.take_memory_snapshot(false)?;
        let res = self.kernel.kill_not_responding()?;
        if res.killed_count > 0 {
            self.kernel.sleep_settle_ms(120);
        }
        let after = self.take_memory_snapshot(true)?;
        let reclaimed = before.active.saturating_sub(after.active);
        self.total_reclaimed_bytes = self.total_reclaimed_bytes.saturating_add(reclaimed);
        let now = self.clock.now_unix_secs();
        let rec = CleanRecord {
            timestamp: now,
            time_str: format_hms_utc_offset(now, self.clock.local_utc_offset_secs()),
            action: CleanAction::SmartClean,
            label: "Kill Not Responding".to_string(),
            status: if res.ok { "success" } else { "needs_admin" },
            reclaimed_bytes: reclaimed,
            before_used_bytes: before.physical_total.saturating_sub(before.physical_available),
            after_used_bytes: after.physical_total.saturating_sub(after.physical_available),
            before_standby_bytes: before.standby_total,
            after_standby_bytes: after.standby_total,
            trimmed_processes: res.killed_count as u32,
            detail: res.detail.clone(),
        };
        self.clean_logs.insert(0, rec);
        self.clean_logs.truncate(50);
        Ok(res)
    }
}

fn collect_subtree_postorder(
    pid: u32,
    children_map: &HashMap<u32, Vec<u32>>,
    visited: &mut HashSet<u32>,
    out: &mut Vec<u32>,
) {
    if !visited.insert(pid) {
        return;
    }
    if let Some(kids) = children_map.get(&pid) {
        for &child in kids {
            collect_subtree_postorder(child, children_map, visited, out);
        }
    }
    out.push(pid);
}

fn build_process_tree(views: &[ProcessView]) -> Vec<ProcessView> {
    let mut by_pid: HashMap<u32, &ProcessView> = HashMap::with_capacity(views.len());
    for v in views {
        by_pid.insert(v.pid, v);
    }
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    let mut roots: Vec<u32> = Vec::new();
    for v in views {
        if v.parent_pid != 0 && v.parent_pid != v.pid && by_pid.contains_key(&v.parent_pid) {
            children.entry(v.parent_pid).or_default().push(v.pid);
        } else {
            roots.push(v.pid);
        }
    }
    roots.sort_by(|a, b| {
        by_pid[b]
            .working_set
            .cmp(&by_pid[a].working_set)
            .then_with(|| a.cmp(b))
    });
    for list in children.values_mut() {
        list.sort_by(|a, b| {
            by_pid[b]
                .working_set
                .cmp(&by_pid[a].working_set)
                .then_with(|| a.cmp(b))
        });
    }

    let mut out = Vec::with_capacity(views.len());
    let mut visited = HashSet::with_capacity(views.len());

    fn dfs(
        pid: u32,
        depth: u8,
        by_pid: &HashMap<u32, &ProcessView>,
        children: &HashMap<u32, Vec<u32>>,
        visited: &mut HashSet<u32>,
        out: &mut Vec<ProcessView>,
    ) {
        if !visited.insert(pid) {
            return;
        }
        if let Some(&v) = by_pid.get(&pid) {
            let mut item = v.clone();
            item.tree_depth = depth.min(6);
            out.push(item);
            if let Some(kids) = children.get(&pid) {
                for &k in kids {
                    dfs(k, depth.saturating_add(1), by_pid, children, visited, out);
                }
            }
        }
    }

    for r in roots {
        dfs(r, 0, &by_pid, &children, &mut visited, &mut out);
    }
    for v in views {
        if !visited.contains(&v.pid) {
            dfs(v.pid, 0, &by_pid, &children, &mut visited, &mut out);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::model::{MappedFileEntry, RawMemoryListCounts, RegionTotals};
    use std::cell::{Cell, RefCell};

    struct FakeClock {
        now: Cell<f64>,
    }

    impl FakeClock {
        fn new(start: f64) -> Self {
            Self {
                now: Cell::new(start),
            }
        }
        fn advance(&self, secs: f64) {
            self.now.set(self.now.get() + secs);
        }
    }

    impl Clock for &FakeClock {
        fn now_unix_secs(&self) -> f64 {
            self.now.get()
        }
        fn local_utc_offset_secs(&self) -> i64 {
            7 * 3600
        }
    }

    #[derive(Default)]
    struct MemConfigStore {
        data: RefCell<Option<String>>,
    }

    impl ConfigStore for &MemConfigStore {
        fn load(&self) -> Result<Option<String>, RamError> {
            Ok(self.data.borrow().clone())
        }
        fn save(&self, json: &str) -> Result<(), RamError> {
            *self.data.borrow_mut() = Some(json.to_string());
            Ok(())
        }
    }

    #[derive(Default)]
    struct MemReportStore {
        saved: RefCell<Vec<(String, String)>>,
    }

    impl ReportStore for MemReportStore {
        fn save_report(&self, filename: &str, json: &str) -> Result<String, RamError> {
            self.saved
                .borrow_mut()
                .push((filename.to_string(), json.to_string()));
            Ok(format!("mem://{filename}"))
        }
    }

    struct FakeKernel {
        counters: RefCell<RawMemoryCounters>,
        procs: RefCell<Vec<RawProcessInfo>>,
        fullscreen: RefCell<FullscreenState>,
        idle: Cell<u64>,
        cmds: RefCell<Vec<NtMemoryListCmd>>,
        trimmed_pids: RefCell<Vec<u32>>,
        suspended_pids: RefCell<Vec<u32>>,
        dns_flushed: Cell<bool>,
        timer_boosted: Cell<bool>,
        power_plan: Cell<PowerPlan>,
        battery_on_ac: Cell<bool>,
    }

    impl FakeKernel {
        fn new() -> Self {
            let mut standby = [0u64; 8];
            standby[0] = 50_000;
            standby[4] = 150_000;
            standby[5] = 300_000;
            Self {
                counters: RefCell::new(RawMemoryCounters {
                    page_size: 4096,
                    physical_total_pages: 4_000_000,
                    physical_available_pages: 1_500_000,
                    system_cache_pages: 120_000,
                    kernel_total_pages: 180_000,
                    kernel_paged_pages: 130_000,
                    kernel_nonpaged_pages: 50_000,
                    commit_total_pages: 2_600_000,
                    commit_limit_pages: 5_000_000,
                    commit_peak_pages: 2_900_000,
                    handle_count: 80_000,
                    process_count: 150,
                    thread_count: 2_100,
                    total_pagefile_bytes: 20 * 1024 * 1024 * 1024,
                    avail_pagefile_bytes: 10 * 1024 * 1024 * 1024,
                    virtual_total_bytes: 128 * 1024 * 1024 * 1024,
                    virtual_avail_bytes: 120 * 1024 * 1024 * 1024,
                    memory_load_pct_hint: 62,
                    nt_memory_list: Some(RawMemoryListCounts {
                        zero_pages: 990_000,
                        free_pages: 10_000,
                        modified_pages: 40_000,
                        modified_no_write_pages: 500,
                        bad_pages: 0,
                        standby_by_priority: standby,
                        repurposed_by_priority: [0; 8],
                        modified_pagefile_pages: 39_000,
                    }),
                }),
                procs: RefCell::new(vec![
                    RawProcessInfo {
                        pid: 100,
                        parent_pid: 4,
                        create_time_100ns: 111,
                        cpu_time_100ns: 0,
                        name: "csrss.exe".to_string(),
                        exe: "C:\\Windows\\System32\\csrss.exe".to_string(),
                        window_title: String::new(),
                        icon_data_uri: String::new(),
                        priority: PriorityLevel::High,
                        working_set: 20 * 1024 * 1024,
                        private_bytes: 10 * 1024 * 1024,
                        paged_pool: 128 * 1024,
                        nonpaged_pool: 32 * 1024,
                        pagefile_usage: 10 * 1024 * 1024,
                        page_faults: 500,
                        io_read_bytes: 0,
                        io_write_bytes: 0,
                        handle_count: 320,
                        not_responding: false,
                        externally_suspended: false,
                    },
                    RawProcessInfo {
                        pid: 2020,
                        parent_pid: 100,
                        create_time_100ns: 222,
                        cpu_time_100ns: 0,
                        name: "chrome.exe".to_string(),
                        exe: "C:\\Chrome\\chrome.exe".to_string(),
                        window_title: "YouTube - Google Chrome".to_string(),
                        icon_data_uri: String::new(),
                        priority: PriorityLevel::Normal,
                        working_set: 600 * 1024 * 1024,
                        private_bytes: 500 * 1024 * 1024,
                        paged_pool: 1024 * 1024,
                        nonpaged_pool: 128 * 1024,
                        pagefile_usage: 500 * 1024 * 1024,
                        page_faults: 5400,
                        io_read_bytes: 50 * 1024 * 1024,
                        io_write_bytes: 12 * 1024 * 1024,
                        handle_count: 1400,
                        not_responding: false,
                        externally_suspended: false,
                    },
                    RawProcessInfo {
                        pid: 2021,
                        parent_pid: 2020,
                        create_time_100ns: 223,
                        cpu_time_100ns: 0,
                        name: "chrome.exe".to_string(),
                        exe: "C:\\Chrome\\chrome.exe".to_string(),
                        window_title: String::new(),
                        icon_data_uri: String::new(),
                        priority: PriorityLevel::Normal,
                        working_set: 400 * 1024 * 1024,
                        private_bytes: 350 * 1024 * 1024,
                        paged_pool: 512 * 1024,
                        nonpaged_pool: 64 * 1024,
                        pagefile_usage: 350 * 1024 * 1024,
                        page_faults: 3200,
                        io_read_bytes: 10 * 1024 * 1024,
                        io_write_bytes: 2 * 1024 * 1024,
                        handle_count: 420,
                        not_responding: false,
                        externally_suspended: false,
                    },
                ]),
                fullscreen: RefCell::new(FullscreenState::default()),
                idle: Cell::new(0),
                cmds: RefCell::new(Vec::new()),
                trimmed_pids: RefCell::new(Vec::new()),
                suspended_pids: RefCell::new(Vec::new()),
                dns_flushed: Cell::new(false),
                timer_boosted: Cell::new(false),
                power_plan: Cell::new(PowerPlan::Balanced),
                battery_on_ac: Cell::new(true),
            }
        }
    }

    impl KernelPort for &FakeKernel {
        fn current_pid(&self) -> u32 {
            9999
        }
        fn privilege_status(&self) -> PrivilegeStatus {
            PrivilegeStatus {
                is_admin: true,
                profile_single_process: true,
                increase_quota: true,
                debug: true,
            }
        }
        fn read_memory_counters(&self) -> Result<RawMemoryCounters, RamError> {
            Ok(self.counters.borrow().clone())
        }
        fn list_processes(&self) -> Result<Vec<RawProcessInfo>, RamError> {
            Ok(self.procs.borrow().clone())
        }
        fn inspect_mapped_files(&self, pid: u32) -> Result<MappedFilesResult, RamError> {
            Ok(MappedFilesResult {
                ok: true,
                pid,
                error: None,
                handle_count: 420,
                gdi_objects: 64,
                user_objects: 32,
                parent_pid: 100,
                parent_name: "csrss.exe".to_string(),
                exe_path: "C:\\Chrome\\chrome.exe".to_string(),
                command_line: "\"C:\\Chrome\\chrome.exe\" --type=renderer".to_string(),
                signature_status: "Signed (Verified)".to_string(),
                files: vec![MappedFileEntry {
                    path: "C:\\Windows\\System32\\ntdll.dll".to_string(),
                    name: "ntdll.dll".to_string(),
                    kind: "Image (EXE/DLL)",
                    size: 2 * 1024 * 1024,
                    regions: 4,
                }],
                total_files: 1,
                regions: RegionTotals {
                    image: 2 * 1024 * 1024,
                    mapped: 0,
                    private: 8 * 1024 * 1024,
                },
            })
        }
        fn execute_memory_list_cmd(&self, cmd: NtMemoryListCmd) -> Result<(), RamError> {
            self.cmds.borrow_mut().push(cmd);
            let mut c = self.counters.borrow_mut();
            if let Some(list) = &mut c.nt_memory_list {
                match cmd {
                    NtMemoryListCmd::PurgeStandbyList => {
                        let purged: u64 = list.standby_by_priority.iter().sum();
                        list.standby_by_priority = [0; 8];
                        list.zero_pages += purged;
                    }
                    NtMemoryListCmd::FlushModifiedList => {
                        let m = list.modified_pages;
                        list.modified_pages = 0;
                        list.standby_by_priority[0] += m;
                    }
                    _ => {}
                }
            }
            Ok(())
        }
        fn flush_system_file_cache(&self) -> Result<(), RamError> {
            Ok(())
        }
        fn combine_memory_pages(&self) -> Result<u64, RamError> {
            Ok(128)
        }
        fn trim_process_working_set(&self, pid: u32) -> Result<(), RamError> {
            self.trimmed_pids.borrow_mut().push(pid);
            let mut procs = self.procs.borrow_mut();
            if let Some(p) = procs.iter_mut().find(|p| p.pid == pid) {
                p.working_set /= 2;
            }
            Ok(())
        }
        fn suspend_process(&self, pid: u32) -> Result<(), RamError> {
            self.suspended_pids.borrow_mut().push(pid);
            Ok(())
        }
        fn resume_process(&self, _pid: u32) -> Result<(), RamError> {
            Ok(())
        }
        fn pin_process_efficiency_cores(&self, _pid: u32, _eff: bool) -> Result<u32, RamError> {
            Ok(4)
        }
        fn set_process_priority(&self, _pid: u32, _level: PriorityLevel) -> Result<(), RamError> {
            Ok(())
        }
        fn set_process_eco_mode(&self, _pid: u32, _enable: bool) -> Result<(), RamError> {
            Ok(())
        }
        fn set_process_working_set_hard_limit(&self, _pid: u32, _max_bytes: u64) -> Result<(), RamError> {
            Ok(())
        }
        fn terminate_process(&self, _pid: u32) -> Result<(), RamError> {
            Ok(())
        }
        fn kill_not_responding(&self) -> Result<KillNotRespondingResult, RamError> {
            Ok(KillNotRespondingResult {
                ok: true,
                killed_count: 2,
                detail: "Terminated 2 Not Responding tasks.".to_string(),
            })
        }
        fn detect_foreground_fullscreen(&self) -> FullscreenState {
            self.fullscreen.borrow().clone()
        }
        fn foreground_pid(&self) -> Option<u32> {
            Some(2020)
        }
        fn idle_seconds(&self) -> u64 {
            self.idle.get()
        }
        fn logical_cpu_count(&self) -> u32 {
            16
        }
        fn query_cpu_usage_pct(&self) -> f64 {
            24.5
        }
        fn launch_executable(&self, _exe_path: &str) -> Result<(), RamError> {
            Ok(())
        }
        fn query_gpu_memory(&self) -> GpuMemoryInfo {
            GpuMemoryInfo {
                available: true,
                name: "Test GPU".to_string(),
                dedicated_total: 8 * 1024 * 1024 * 1024,
                usage_bytes: 2 * 1024 * 1024 * 1024,
                budget_bytes: 7 * 1024 * 1024 * 1024,
            }
        }
        fn reset_gpu_driver(&self) -> Result<(), RamError> {
            Ok(())
        }
        fn clean_shader_caches(&self) -> ShaderCacheCleanResult {
            ShaderCacheCleanResult {
                ok: true,
                freed_bytes: 128 * 1024 * 1024,
                files_removed: 42,
                scanned_dirs: 3,
                detail: "Cleaned 42 shader cache files.".to_string(),
            }
        }
        fn query_ram_specs(&self) -> RamHardwareSpecs {
            RamHardwareSpecs {
                available: true,
                memory_type: "DDR5".to_string(),
                speed_mts: 5600,
                total_slots: 2,
                used_slots: 2,
                channel_mode: "Dual Channel".to_string(),
                form_factor: "SODIMM".to_string(),
                manufacturer: "Samsung".to_string(),
                ..Default::default()
            }
        }
        fn query_pc_specs(&self) -> PcSpecsInfo {
            PcSpecsInfo {
                cpu_name: "Intel Core i5-1135G7".to_string(),
                cpu_base_mhz: 2400,
                system_model: "Axioo Mybook Pro K5V".to_string(),
                motherboard: "Mybook Pro K5V".to_string(),
                bios_version: "1.0".to_string(),
                os_name: "Windows 11 Pro".to_string(),
                os_build: "26100".to_string(),
                storage_summary: "C: 200/476 GB".to_string(),
                uptime_secs: 3600,
            }
        }
        fn query_thermal_sensors(&self, _gpu_name: &str) -> ThermalSensorsInfo {
            ThermalSensorsInfo {
                cpu_temp_c: Some(58.5),
                cpu_source: "ACPI Thermal Zone".to_string(),
                gpu_temp_c: Some(58.5),
                gpu_source: "Shared SoC Die".to_string(),
                ram_temp_c: None,
                ram_source: "No SPD sensor".to_string(),
                zones: Vec::new(),
            }
        }
        fn query_numa_topology(&self) -> NumaTopologyInfo {
            NumaTopologyInfo {
                node_count: 1,
                large_page_min_bytes: 2 * 1024 * 1024,
                installed_ram_bytes: 16 * 1024 * 1024 * 1024,
                page_size: 4096,
                nodes: Vec::new(),
            }
        }
        fn query_pool_tags(&self) -> PoolTagReport {
            PoolTagReport::default()
        }
        fn scan_cached_files(&self) -> CachedFileSummary {
            CachedFileSummary::default()
        }
        fn reclaim_wsl_memory(&self) -> Result<WslReclaimResult, RamError> {
            Ok(WslReclaimResult {
                ok: true,
                detected: false,
                before_bytes: 0,
                after_bytes: 0,
                reclaimed_bytes: 0,
                detail: "WSL2 not running.".to_string(),
            })
        }
        fn query_network_sockets(&self) -> HashMap<u32, ProcessNetInfo> {
            HashMap::new()
        }
        fn run_user_hook(&self, _command: &str) -> Result<(), RamError> {
            Ok(())
        }
        fn query_battery_status(&self) -> BatteryStatus {
            BatteryStatus {
                has_battery: true,
                on_ac: self.battery_on_ac.get(),
                percent: 78,
                charging: self.battery_on_ac.get(),
            }
        }
        fn list_browser_tabs(&self) -> Result<Vec<BrowserTabProcess>, RamError> {
            Ok(vec![BrowserTabProcess {
                pid: 2020,
                browser: "Chrome".to_string(),
                role: "Tab Renderer".to_string(),
                working_set: 600 * 1024 * 1024,
                private_bytes: 500 * 1024 * 1024,
                window_title: "YouTube".to_string(),
            }])
        }
        fn run_memory_benchmark(&self) -> MemoryBenchmarkResult {
            MemoryBenchmarkResult {
                read_gb_s: 38.4,
                write_gb_s: 32.1,
                copy_gb_s: 29.7,
                latency_ns: 62.5,
                buffer_mb: 32,
                elapsed_ms: 120,
            }
        }
        fn query_timer_resolution(&self) -> TimerResolutionInfo {
            TimerResolutionInfo {
                available: true,
                min_100ns: 156_250,
                max_100ns: 5_000,
                current_100ns: if self.timer_boosted.get() { 5_000 } else { 156_250 },
                current_ms: if self.timer_boosted.get() { 0.5 } else { 15.625 },
                boosted: self.timer_boosted.get(),
            }
        }
        fn set_timer_boost(&self, enable: bool) -> Result<TimerResolutionInfo, RamError> {
            self.timer_boosted.set(enable);
            Ok(self.query_timer_resolution())
        }
        fn flush_dns_cache(&self) -> Result<(), RamError> {
            self.dns_flushed.set(true);
            Ok(())
        }
        fn get_power_plan(&self) -> PowerPlan {
            self.power_plan.get()
        }
        fn set_power_plan(&self, plan: PowerPlan) -> Result<(), RamError> {
            self.power_plan.set(plan);
            Ok(())
        }
        fn query_startup_task(&self) -> bool {
            false
        }
        fn set_startup_task(&self, _enable: bool) -> Result<(), RamError> {
            Ok(())
        }
        fn list_startup_apps(&self) -> Vec<StartupAppEntry> {
            vec![StartupAppEntry {
                id: "hkcu_run:ChromeAuto".to_string(),
                name: "ChromeAuto".to_string(),
                command: "\"C:\\Chrome\\chrome.exe\" --background".to_string(),
                exe_path: "C:\\Chrome\\chrome.exe".to_string(),
                exe_name: "chrome.exe".to_string(),
                location: "HKCU\\Run".to_string(),
                registry_key: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run".to_string(),
                source_kind: "hkcu_run".to_string(),
                enabled: true,
                file_exists: true,
                file_size_bytes: 2_400_000,
                modified_str: "2026-01-01".to_string(),
                running: false,
                pids: Vec::new(),
                working_set: 0,
                private_bytes: 0,
                handle_count: 0,
                tcp_count: 0,
                impact: "Low".to_string(),
                signature_status: "Signed (Verified)".to_string(),
                icon_data_uri: String::new(),
            }]
        }
        fn set_startup_app_enabled(
            &self,
            _source_kind: &str,
            name: &str,
            enable: bool,
        ) -> Result<StartupActionResult, RamError> {
            Ok(StartupActionResult {
                ok: true,
                detail: format!("{name} {}", if enable { "enabled" } else { "disabled" }),
            })
        }
        fn delete_startup_app(
            &self,
            _source_kind: &str,
            name: &str,
            _exe_path: &str,
        ) -> Result<StartupActionResult, RamError> {
            Ok(StartupActionResult {
                ok: true,
                detail: format!("Removed {name} from startup."),
            })
        }
        fn list_windows_services(&self) -> Vec<WindowsServiceEntry> {
            vec![WindowsServiceEntry {
                name: "Spooler".to_string(),
                display_name: "Print Spooler".to_string(),
                state: "Running".to_string(),
                start_type: "Auto".to_string(),
                pid: 2020,
                working_set: 0,
                binary_path: "C:\\Windows\\System32\\spoolsv.exe".to_string(),
                exe_path: "C:\\Windows\\System32\\spoolsv.exe".to_string(),
                account: "LocalSystem".to_string(),
                critical: false,
            }]
        }
        fn control_windows_service(
            &self,
            name: &str,
            action: &str,
        ) -> Result<StartupActionResult, RamError> {
            Ok(StartupActionResult {
                ok: true,
                detail: format!("Service {name}: {action} ok."),
            })
        }
        fn set_service_start_type(
            &self,
            name: &str,
            start_type: &str,
        ) -> Result<StartupActionResult, RamError> {
            Ok(StartupActionResult {
                ok: true,
                detail: format!("Service {name} start type set to {start_type}."),
            })
        }
        fn verify_signature(&self, _exe_path: &str) -> String {
            "Signed (Verified)".to_string()
        }
        fn open_file_location(&self, _path: &str) -> Result<(), RamError> {
            Ok(())
        }
        fn sleep_settle_ms(&self, _ms: u64) {}
    }

    #[test]
    fn safety_guard_blocks_critical_terminate_and_freeze() {
        let kernel = FakeKernel::new();
        let clock = FakeClock::new(1_700_000_000.0);
        let store = MemConfigStore::default();
        let mut engine = RamEngine::new(&kernel, &clock, &store).expect("init");

        assert!(matches!(
            engine.terminate_process(100),
            Err(RamError::SafetyBlocked { .. })
        ));
        assert!(matches!(
            engine.toggle_freeze_process(100, true),
            Err(RamError::SafetyBlocked { .. })
        ));
        assert!(engine.toggle_freeze_process(2020, true).expect("freeze ok"));
    }

    #[test]
    fn grouped_apps_and_snapshot_diff_track_changes() {
        let kernel = FakeKernel::new();
        let clock = FakeClock::new(1_700_000_000.0);
        let store = MemConfigStore::default();
        let mut engine = RamEngine::new(&kernel, &clock, &store).expect("init");

        let procs = engine.collect_processes().expect("procs");
        let chrome = procs.groups.iter().find(|g| g.name == "chrome.exe").expect("chrome");
        assert_eq!(chrome.count, 2);
        assert_eq!(chrome.working_set, 1_000 * 1024 * 1024);

        engine.capture_baseline().expect("base");
        clock.advance(30.0);
        let grp = engine.group_action("chrome.exe", "trim").expect("trim group");
        assert_eq!(grp.affected, 2);

        let diff = engine.compute_diff().expect("diff");
        assert!(diff.has_baseline);
        assert_eq!(diff.top_reducers[0].name, "chrome.exe");
        assert!(diff.top_reducers[0].delta_bytes < 0);
    }

    #[test]
    fn diagnoser_profiles_and_gaming_boost_combo_work() {
        let kernel = FakeKernel::new();
        let clock = FakeClock::new(1_700_000_000.0);
        let store = MemConfigStore::default();
        let mut engine = RamEngine::new(&kernel, &clock, &store).expect("init");

        let diag = engine.diagnose_memory().expect("diag");
        assert!(!diag.findings.is_empty());

        engine.apply_profile(ProfileId::Gaming).expect("gaming");
        assert_eq!(engine.config.active_profile, ProfileId::Gaming);
        let out = engine.run_clean(CleanAction::GamingBoost, true).expect("boost");
        assert!(out.ok);
        assert!(kernel.dns_flushed.get());
        assert!(kernel.timer_boosted.get());
        assert_eq!(kernel.power_plan.get(), PowerPlan::HighPerformance);
    }

    #[test]
    fn idle_optimizer_and_predictive_spike_shield_trigger() {
        let kernel = FakeKernel::new();
        let clock = FakeClock::new(1_700_000_000.0);
        let store = MemConfigStore::default();
        let mut engine = RamEngine::new(&kernel, &clock, &store).expect("init");

        engine
            .update_autopilot(AutopilotPatch {
                idle_enabled: Some(true),
                idle_minutes: Some(5),
                ..Default::default()
            })
            .expect("idle cfg");
        kernel.idle.set(360);
        let res = engine.maybe_run_autopilot().expect("idle trigger");
        assert!(res.is_some());
        assert!(res.unwrap().autopilot_trigger.unwrap().contains("Idle"));

        let reports = MemReportStore::default();
        assert!(engine.export_report(&reports).expect("exp").ok);
    }

    #[test]
    fn quota_auto_trim_and_battery_eco_mode_work() {
        let kernel = FakeKernel::new();
        let clock = FakeClock::new(1_700_000_000.0);
        let store = MemConfigStore::default();
        let mut engine = RamEngine::new(&kernel, &clock, &store).expect("init");

        engine
            .upsert_quota(AppQuotaRule {
                process_name: "chrome.exe".to_string(),
                max_mb: 800,
                action: QuotaAction::Trim,
            })
            .expect("quota");

        kernel.battery_on_ac.set(false);
        let _ = engine.maybe_run_autopilot().expect("tick");
        assert_eq!(kernel.power_plan.get(), PowerPlan::PowerSaver);
        assert!(kernel.trimmed_pids.borrow().contains(&2020));
    }

    #[test]
    fn forensics_tree_commit_headroom_and_eco_mode_work() {
        let kernel = FakeKernel::new();
        let clock = FakeClock::new(1_700_000_000.0);
        let store = MemConfigStore::default();
        let mut engine = RamEngine::new(&kernel, &clock, &store).expect("init");

        let procs = engine.collect_processes().expect("procs");
        assert_eq!(procs.tree.len(), 3);
        let child = procs.tree.iter().find(|p| p.pid == 2021).expect("child");
        assert!(child.tree_depth >= 1, "child PID 2021 must be indented under 2020");

        assert!(engine.toggle_eco_mode(2020, true).expect("eco on"));
        assert!(engine.toggle_eco_mode(100, true).is_err(), "critical OS process blocked");

        let dash = engine.build_dashboard_state().expect("dash");
        assert!(dash.commit_headroom.commit_limit > 0);
        assert!(dash.commit_headroom.recommended_pf_min_mb >= 2048);

        let tip = engine.live_tray_tooltip().expect("tooltip");
        assert!(tip.contains("RAMForge") && tip.contains("RAM"));

        assert_eq!(engine.kill_process_tree(2020).expect("kill tree"), 2);

        let startup = engine.list_startup_apps();
        assert_eq!(startup.len(), 1);
        assert!(startup[0].running, "chrome.exe should be matched as running");
        assert_eq!(startup[0].pids.len(), 2);
        assert_eq!(startup[0].impact, "High");
        assert!(engine.kill_startup_app("chrome.exe").expect("kill startup").ok);
    }
}
