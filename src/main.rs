#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod core;
mod sys;

use std::borrow::Cow;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::platform::windows::WindowExtWindows;
use tao::window::WindowBuilder;
use wry::{WebContext, WebViewBuilder};
use wry::http::{Method, Response, StatusCode, header::CONTENT_TYPE};

use crate::core::engine::{AutopilotPatch, RamEngine};
use crate::core::model::{
    AppQuotaRule, CleanAction, CleanMacro, GameShortcut, PowerPlan, PriorityLevel, ProcessRule,
    ProfileId,
};
use crate::sys::platform::{DiskReportStore, JsonFileConfigStore, SystemClock};
use crate::sys::tray::{
    TrayCommand, acquire_single_instance, apply_window_app_icon, notify_minimized_to_tray,
    spawn_system_tray, update_tray_live_meter,
};
use crate::sys::win32::{Win32Kernel, relaunch_current_exe_as_admin};

const INDEX_HTML: &[u8] = include_bytes!("../ui/index.html");
const STYLES_CSS: &[u8] = include_bytes!("../ui/styles.css");
const APP_JS: &[u8] = include_bytes!("../ui/app.js");
const LOGO_PNG: &[u8] = include_bytes!("../ui/logo.png");

type SharedEngine = Arc<Mutex<RamEngine<Win32Kernel, SystemClock, JsonFileConfigStore>>>;

#[derive(Debug)]
enum AppEvent {
    SetCompact(bool),
    ToggleHud(bool),
    DragWindow,
    ShowWindow,
    CloseApp,
}

#[derive(Deserialize)]
struct PidReq {
    pid: u32,
}

#[derive(Deserialize)]
struct EmptyReq {
    action: CleanAction,
    #[serde(default = "default_true")]
    respect_whitelist: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct StandbyLevelReq {
    max_priority: u8,
}

#[derive(Deserialize)]
struct FreezeReq {
    pid: u32,
    freeze: bool,
}

#[derive(Deserialize)]
struct EcoreReq {
    pid: u32,
    efficiency_only: bool,
}

#[derive(Deserialize)]
struct EcoModeReq {
    pid: u32,
    enable: bool,
}

#[derive(Deserialize)]
struct GroupReq {
    name: String,
    mode: String,
}

#[derive(Deserialize)]
struct PriorityReq {
    pid: u32,
    level: PriorityLevel,
}

#[derive(Deserialize)]
struct WhitelistReq {
    process_name: String,
}

#[derive(Deserialize)]
struct ProfileReq {
    profile: ProfileId,
}

#[derive(Deserialize)]
struct BoolReq {
    enable: bool,
}

#[derive(Deserialize)]
struct PowerPlanReq {
    plan: PowerPlan,
}

#[derive(Deserialize)]
struct CompactReq {
    compact: bool,
}

#[derive(Serialize)]
struct SimpleOk {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compact: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    frozen: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cores: Option<u32>,
}

fn json_response(status: StatusCode, body: Vec<u8>) -> Response<Cow<'static, [u8]>> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .header("Cache-Control", "no-store")
        .body(Cow::Owned(body))
        .unwrap_or_else(|_| Response::new(Cow::Borrowed(b"{}".as_slice())))
}

fn static_response(bytes: &'static [u8], mime: &'static str) -> Response<Cow<'static, [u8]>> {
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, mime)
        .body(Cow::Borrowed(bytes))
        .unwrap_or_else(|_| Response::new(Cow::Borrowed(bytes)))
}

fn serialize_json<T: Serialize>(value: &T) -> Response<Cow<'static, [u8]>> {
    match serde_json::to_vec(value) {
        Ok(bytes) => json_response(StatusCode::OK, bytes),
        Err(err) => err_response(StatusCode::INTERNAL_SERVER_ERROR, &err.to_string()),
    }
}

fn ok_msg() -> Response<Cow<'static, [u8]>> {
    serialize_json(&SimpleOk {
        ok: true,
        error: None,
        compact: None,
        frozen: None,
        cores: None,
    })
}

fn fail_msg(msg: String) -> Response<Cow<'static, [u8]>> {
    serialize_json(&SimpleOk {
        ok: false,
        error: Some(msg),
        compact: None,
        frozen: None,
        cores: None,
    })
}

fn err_response(status: StatusCode, message: &str) -> Response<Cow<'static, [u8]>> {
    let payload = serde_json::to_vec(&SimpleOk {
        ok: false,
        error: Some(message.to_string()),
        compact: None,
        frozen: None,
        cores: None,
    })
    .unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
    json_response(status, payload)
}

fn resolve_app_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        let s = parent.to_string_lossy().to_ascii_lowercase();
        if !s.ends_with("\\target\\debug") && !s.ends_with("\\target\\release") {
            return parent.to_path_buf();
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn handle_api(
    path: &str,
    method: &Method,
    body: &[u8],
    engine: &SharedEngine,
    report_store: &DiskReportStore,
    proxy: &EventLoopProxy<AppEvent>,
) -> Response<Cow<'static, [u8]>> {
    match (method, path) {
        (&Method::GET, "/api/dashboard") => {
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.build_dashboard_state() {
                Ok(state) => serialize_json(&state),
                Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            }
        }
        (&Method::GET, "/api/processes") => {
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.collect_processes() {
                Ok(procs) => serialize_json(&procs),
                Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            }
        }
        (&Method::GET, "/api/diagnose") => {
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.diagnose_memory() {
                Ok(diag) => serialize_json(&diag),
                Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            }
        }
        (&Method::GET, "/api/diff") => {
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.compute_diff() {
                Ok(diff) => serialize_json(&diff),
                Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            }
        }
        (&Method::POST, "/api/diff_capture") => {
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.capture_baseline() {
                Ok(diff) => serialize_json(&diff),
                Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            }
        }
        (&Method::POST, "/api/mapped_files") => {
            let Ok(req) = serde_json::from_slice::<PidReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid PID payload");
            };
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.inspect_mapped_files(req.pid) {
                Ok(res) => serialize_json(&res),
                Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            }
        }
        (&Method::POST, "/api/empty") => {
            let Ok(req) = serde_json::from_slice::<EmptyReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid clean action payload");
            };
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.run_clean(req.action, req.respect_whitelist) {
                Ok(outcome) => serialize_json(&outcome),
                Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            }
        }
        (&Method::POST, "/api/purge_standby_level") => {
            let Ok(req) = serde_json::from_slice::<StandbyLevelReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid standby level payload");
            };
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.purge_standby_level(req.max_priority) {
                Ok(outcome) => serialize_json(&outcome),
                Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            }
        }
        (&Method::POST, "/api/trim_process") => {
            let Ok(req) = serde_json::from_slice::<PidReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid PID payload");
            };
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            serialize_json(&guard.trim_single_process(req.pid))
        }
        (&Method::POST, "/api/freeze_process") => {
            let Ok(req) = serde_json::from_slice::<FreezeReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid freeze payload");
            };
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.toggle_freeze_process(req.pid, req.freeze) {
                Ok(frozen) => serialize_json(&SimpleOk {
                    ok: true,
                    error: None,
                    compact: None,
                    frozen: Some(frozen),
                    cores: None,
                }),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/pin_ecores") => {
            let Ok(req) = serde_json::from_slice::<EcoreReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid affinity payload");
            };
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.pin_process_ecores(req.pid, req.efficiency_only) {
                Ok(cores) => serialize_json(&SimpleOk {
                    ok: true,
                    error: None,
                    compact: None,
                    frozen: None,
                    cores: Some(cores),
                }),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/group_action") => {
            let Ok(req) = serde_json::from_slice::<GroupReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid group action payload");
            };
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.group_action(&req.name, &req.mode) {
                Ok(outcome) => serialize_json(&outcome),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/set_priority") => {
            let Ok(req) = serde_json::from_slice::<PriorityReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid priority payload");
            };
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.set_process_priority(req.pid, req.level) {
                Ok(()) => ok_msg(),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/terminate") => {
            let Ok(req) = serde_json::from_slice::<PidReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid PID payload");
            };
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.terminate_process(req.pid) {
                Ok(()) => ok_msg(),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/whitelist") => {
            let Ok(req) = serde_json::from_slice::<WhitelistReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid whitelist payload");
            };
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.toggle_whitelist(&req.process_name) {
                Ok(res) => serialize_json(&res),
                Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            }
        }
        (&Method::POST, "/api/profile") => {
            let Ok(req) = serde_json::from_slice::<ProfileReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid profile payload");
            };
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.apply_profile(req.profile) {
                Ok(cfg) => serialize_json(&cfg),
                Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            }
        }
        (&Method::POST, "/api/autopilot") => {
            let Ok(patch) = serde_json::from_slice::<AutopilotPatch>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid autopilot payload");
            };
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.update_autopilot(patch) {
                Ok(cfg) => serialize_json(&cfg),
                Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            }
        }
        (&Method::POST, "/api/timer_boost") => {
            let Ok(req) = serde_json::from_slice::<BoolReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid timer payload");
            };
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.set_timer_boost(req.enable) {
                Ok(info) => serialize_json(&info),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/power_plan") => {
            let Ok(req) = serde_json::from_slice::<PowerPlanReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid power plan payload");
            };
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.set_power_plan(req.plan) {
                Ok(()) => ok_msg(),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/gpu_reset") => {
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.reset_gpu_driver() {
                Ok(()) => ok_msg(),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/dns_flush") => {
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.flush_dns_cache() {
                Ok(()) => ok_msg(),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/startup_task") => {
            let Ok(req) = serde_json::from_slice::<BoolReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid startup payload");
            };
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.set_startup_task(req.enable) {
                Ok(()) => ok_msg(),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::GET, "/api/browser_tabs") => {
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.list_browser_tabs() {
                Ok(tabs) => serialize_json(&tabs),
                Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            }
        }
        (&Method::POST, "/api/benchmark") => {
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            serialize_json(&guard.run_memory_benchmark())
        }
        (&Method::POST, "/api/quota_upsert") => {
            let Ok(rule) = serde_json::from_slice::<AppQuotaRule>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid quota rule payload");
            };
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.upsert_quota(rule) {
                Ok(list) => serialize_json(&list),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/quota_remove") => {
            let Ok(req) = serde_json::from_slice::<WhitelistReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid quota remove payload");
            };
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.remove_quota(&req.process_name) {
                Ok(list) => serialize_json(&list),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/export") => {
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.export_report(report_store) {
                Ok(exp) => serialize_json(&exp),
                Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            }
        }
        (&Method::POST, "/api/kill_not_responding") => {
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.kill_not_responding() {
                Ok(res) => serialize_json(&res),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::GET, "/api/pool_tags") => {
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            serialize_json(&guard.query_pool_tags())
        }
        (&Method::GET, "/api/cached_files") => {
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            serialize_json(&guard.scan_cached_files())
        }
        (&Method::GET, "/api/network_peek") => {
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.network_peek() {
                Ok(entries) => serialize_json(&entries),
                Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            }
        }
        (&Method::POST, "/api/wsl_reclaim") => {
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.reclaim_wsl_memory() {
                Ok(res) => serialize_json(&res),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/shader_clean") => {
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            serialize_json(&guard.clean_shader_caches())
        }
        (&Method::POST, "/api/eco_mode") => {
            let Ok(req) = serde_json::from_slice::<EcoModeReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid eco mode payload");
            };
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.toggle_eco_mode(req.pid, req.enable) {
                Ok(_) => ok_msg(),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/kill_tree") => {
            let Ok(req) = serde_json::from_slice::<PidReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid kill tree payload");
            };
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.kill_process_tree(req.pid) {
                Ok(killed) => serialize_json(&serde_json::json!({ "ok": true, "killed": killed })),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/browser_boss") => {
            #[derive(Deserialize)]
            struct BossReq {
                mode: String,
            }
            let Ok(req) = serde_json::from_slice::<BossReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid browser boss payload");
            };
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.browser_boss_mode(&req.mode) {
                Ok(res) => serialize_json(&res),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/game_add") => {
            let Ok(req) = serde_json::from_slice::<GameShortcut>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid game shortcut payload");
            };
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.add_game_shortcut(req) {
                Ok(list) => serialize_json(&list),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/game_remove") => {
            #[derive(Deserialize)]
            struct NameReq {
                name: String,
            }
            let Ok(req) = serde_json::from_slice::<NameReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid game remove payload");
            };
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.remove_game_shortcut(&req.name) {
                Ok(list) => serialize_json(&list),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/game_launch") => {
            #[derive(Deserialize)]
            struct NameReq {
                name: String,
            }
            let Ok(req) = serde_json::from_slice::<NameReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid game launch payload");
            };
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.launch_game_optimized(&req.name) {
                Ok(out) => serialize_json(&out),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::GET, "/api/startup_apps") => {
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            serialize_json(&guard.list_startup_apps())
        }
        (&Method::POST, "/api/startup_toggle") => {
            #[derive(Deserialize)]
            struct StartupToggleReq {
                source_kind: String,
                name: String,
                enable: bool,
            }
            let Ok(req) = serde_json::from_slice::<StartupToggleReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid startup toggle payload");
            };
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.set_startup_app_enabled(&req.source_kind, &req.name, req.enable) {
                Ok(res) => serialize_json(&res),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/startup_delete") => {
            #[derive(Deserialize)]
            struct StartupDelReq {
                source_kind: String,
                name: String,
                exe_path: String,
            }
            let Ok(req) = serde_json::from_slice::<StartupDelReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid startup delete payload");
            };
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.delete_startup_app(&req.source_kind, &req.name, &req.exe_path) {
                Ok(res) => serialize_json(&res),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/startup_kill") => {
            #[derive(Deserialize)]
            struct ExeReq {
                exe_name: String,
            }
            let Ok(req) = serde_json::from_slice::<ExeReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid startup kill payload");
            };
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.kill_startup_app(&req.exe_name) {
                Ok(res) => serialize_json(&res),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/open_location") => {
            #[derive(Deserialize)]
            struct PathReq {
                path: String,
            }
            let Ok(req) = serde_json::from_slice::<PathReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid path payload");
            };
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.open_file_location(&req.path) {
                Ok(()) => ok_msg(),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::GET, "/api/services") => {
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            serialize_json(&guard.list_windows_services())
        }
        (&Method::POST, "/api/service_action") => {
            #[derive(Deserialize)]
            struct SvcActReq {
                name: String,
                action: String,
            }
            let Ok(req) = serde_json::from_slice::<SvcActReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid service action payload");
            };
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.control_windows_service(&req.name, &req.action) {
                Ok(res) => serialize_json(&res),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/service_start_type") => {
            #[derive(Deserialize)]
            struct SvcStartReq {
                name: String,
                start_type: String,
            }
            let Ok(req) = serde_json::from_slice::<SvcStartReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid service start_type payload");
            };
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.set_service_start_type(&req.name, &req.start_type) {
                Ok(res) => serialize_json(&res),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::GET, "/api/ghost_scan") => {
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            serialize_json(&guard.scan_ghost_anomalies())
        }
        (&Method::GET, "/api/telemetry_bundle") => {
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            serialize_json(&guard.build_telemetry_bundle())
        }
        (&Method::GET, "/api/tcp_connections") => {
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            serialize_json(&guard.list_tcp_connections())
        }
        (&Method::POST, "/api/kill_tcp") => {
            #[derive(Deserialize)]
            struct KillTcpReq {
                local_ip: String,
                local_port: u16,
                remote_ip: String,
                remote_port: u16,
            }
            let Ok(req) = serde_json::from_slice::<KillTcpReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid TCP kill payload");
            };
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.kill_tcp_connection(
                &req.local_ip,
                req.local_port,
                &req.remote_ip,
                req.remote_port,
            ) {
                Ok(detail) => serialize_json(&serde_json::json!({ "ok": true, "detail": detail })),
                Err(e) => fail_msg(e),
            }
        }
        (&Method::POST, "/api/file_lockers") => {
            #[derive(Deserialize)]
            struct FileLockReq {
                path: String,
            }
            let Ok(req) = serde_json::from_slice::<FileLockReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid file path payload");
            };
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            serialize_json(&guard.find_file_lockers(&req.path))
        }
        (&Method::POST, "/api/clean_win_temp") => {
            #[derive(Deserialize)]
            struct WinTempReq {
                #[serde(default)]
                include_winsxs: bool,
            }
            let req = serde_json::from_slice::<WinTempReq>(body).unwrap_or(WinTempReq {
                include_winsxs: false,
            });
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            serialize_json(&guard.clean_windows_temp(req.include_winsxs))
        }
        (&Method::GET, "/api/process_rules") => {
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            serialize_json(&serde_json::json!({
                "rules": guard.config.process_rules,
                "stats": guard.get_process_rule_stats()
            }))
        }
        (&Method::POST, "/api/process_rules/add") => {
            let Ok(rule) = serde_json::from_slice::<ProcessRule>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid process rule payload");
            };
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.add_process_rule(rule) {
                Ok(rules) => serialize_json(&serde_json::json!({
                    "ok": true,
                    "rules": rules,
                    "stats": guard.get_process_rule_stats()
                })),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/process_rules/remove") => {
            #[derive(Deserialize)]
            struct RemoveRuleReq {
                name: String,
            }
            let Ok(req) = serde_json::from_slice::<RemoveRuleReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid remove rule payload");
            };
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.remove_process_rule(&req.name) {
                Ok(rules) => serialize_json(&serde_json::json!({
                    "ok": true,
                    "rules": rules,
                    "stats": guard.get_process_rule_stats()
                })),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/verify_birth_kill") => {
            #[derive(Deserialize)]
            struct BirthKillReq {
                pid: u32,
                create_time_ms: Option<u64>,
            }
            let Ok(req) = serde_json::from_slice::<BirthKillReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid birth kill payload");
            };
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            if let Err(e) = guard.verify_pid_birth(req.pid, req.create_time_ms) {
                return fail_msg(e.to_string());
            }
            match guard.kill_process_tree(req.pid) {
                Ok(cnt) => serialize_json(&serde_json::json!({ "ok": true, "killed": cnt })),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/hud_mode") => {
            #[derive(Deserialize)]
            struct HudReq {
                enabled: bool,
            }
            let Ok(req) = serde_json::from_slice::<HudReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid hud payload");
            };
            let _ = proxy.send_event(AppEvent::ToggleHud(req.enabled));
            serialize_json(&serde_json::json!({ "ok": true, "hud": req.enabled }))
        }
        (&Method::POST, "/api/hud_drag") => {
            let _ = proxy.send_event(AppEvent::DragWindow);
            ok_msg()
        }
        (&Method::GET, "/api/prefetch") => {
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            serialize_json(&guard.prefetch_report())
        }
        (&Method::POST, "/api/prefetch_purge") => {
            match crate::sys::powertools::purge_prefetch_folder() {
                Ok(detail) => serialize_json(&serde_json::json!({ "ok": true, "detail": detail })),
                Err(e) => fail_msg(e),
            }
        }
        (&Method::GET, "/api/hosts_guard") => {
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            serialize_json(&guard.hosts_guard_report())
        }
        (&Method::GET, "/api/persistence_scan") => {
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            serialize_json(&guard.persistence_findings())
        }
        (&Method::GET, "/api/multi_ping") => {
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            serialize_json(&guard.multi_server_ping())
        }
        (&Method::POST, "/api/net_quick_reset") => {
            match crate::sys::powertools::quick_reset_network_adapter() {
                Ok(detail) => serialize_json(&serde_json::json!({ "ok": true, "detail": detail })),
                Err(e) => fail_msg(e),
            }
        }
        (&Method::GET, "/api/crash_log") => {
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            serialize_json(&guard.crash_hang_log())
        }
        (&Method::GET, "/api/battery_wear") => {
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            serialize_json(&guard.battery_wear_report())
        }
        (&Method::POST, "/api/restart_explorer") => {
            match crate::sys::powertools::restart_windows_explorer() {
                Ok(detail) => serialize_json(&serde_json::json!({ "ok": true, "detail": detail })),
                Err(e) => fail_msg(e),
            }
        }
        (&Method::POST, "/api/startup_backup") => {
            let backup_path = resolve_local_data_dir().join("startup_backup.json");
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.create_startup_backup(&backup_path) {
                Ok(snap) => serialize_json(&serde_json::json!({
                    "ok": true,
                    "snapshot": snap,
                    "path": backup_path.to_string_lossy()
                })),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/startup_restore") => {
            let backup_path = resolve_local_data_dir().join("startup_backup.json");
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.restore_startup_backup(&backup_path) {
                Ok(detail) => serialize_json(&serde_json::json!({ "ok": true, "detail": detail })),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/macro_save") => {
            let Ok(m) = serde_json::from_slice::<CleanMacro>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid macro payload");
            };
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.save_macro(m) {
                Ok(macros) => serialize_json(&serde_json::json!({ "ok": true, "macros": macros })),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/macro_remove") => {
            #[derive(Deserialize)]
            struct NameReq {
                name: String,
            }
            let Ok(req) = serde_json::from_slice::<NameReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid macro name");
            };
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.remove_macro(&req.name) {
                Ok(macros) => serialize_json(&serde_json::json!({ "ok": true, "macros": macros })),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/macro_run") => {
            #[derive(Deserialize)]
            struct NameReq {
                name: String,
            }
            let Ok(req) = serde_json::from_slice::<NameReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid macro name");
            };
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.run_macro(&req.name) {
                Ok(detail) => serialize_json(&serde_json::json!({ "ok": true, "detail": detail })),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/health_report") => {
            #[derive(Deserialize)]
            struct RepReq {
                format: String,
            }
            let fmt = serde_json::from_slice::<RepReq>(body)
                .map(|r| r.format)
                .unwrap_or_else(|_| "html".to_string());
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.build_health_report_doc(&fmt) {
                Ok((fname, content)) => {
                    let dir = resolve_app_dir().join("reports");
                    match crate::sys::powertools::save_text_report(&dir, &fname, &content) {
                        Ok(path) => {
                            let _ = guard.open_file_location(&path);
                            serialize_json(&serde_json::json!({ "ok": true, "path": path }))
                        }
                        Err(e) => fail_msg(e),
                    }
                }
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::GET, "/api/config_export") => {
            let Ok(guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.export_portable_config_json() {
                Ok(json) => serialize_json(&serde_json::json!({ "ok": true, "json": json })),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/config_import") => {
            #[derive(Deserialize)]
            struct ImpReq {
                json: String,
            }
            let Ok(req) = serde_json::from_slice::<ImpReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid config import payload");
            };
            let Ok(mut guard) = engine.lock() else {
                return err_response(StatusCode::INTERNAL_SERVER_ERROR, "Engine lock poisoned");
            };
            match guard.import_portable_config_json(&req.json) {
                Ok(cfg) => serialize_json(&serde_json::json!({ "ok": true, "config": cfg })),
                Err(e) => fail_msg(e.to_string()),
            }
        }
        (&Method::POST, "/api/compact") => {
            let Ok(req) = serde_json::from_slice::<CompactReq>(body) else {
                return err_response(StatusCode::BAD_REQUEST, "Invalid compact payload");
            };
            let _ = proxy.send_event(AppEvent::SetCompact(req.compact));
            serialize_json(&SimpleOk {
                ok: true,
                error: None,
                compact: Some(req.compact),
                frozen: None,
                cores: None,
            })
        }
        (&Method::POST, "/api/elevate") => {
            let ok = relaunch_current_exe_as_admin();
            if ok {
                let _ = proxy.send_event(AppEvent::CloseApp);
            }
            serialize_json(&SimpleOk {
                ok,
                error: if ok {
                    None
                } else {
                    Some("UAC elevation cancelled or denied.".to_string())
                },
                compact: None,
                frozen: None,
                cores: None,
            })
        }
        _ => err_response(StatusCode::NOT_FOUND, "Unknown API route"),
    }
}

fn resolve_local_data_dir() -> PathBuf {
    let dir = if let Ok(local) = std::env::var("LOCALAPPDATA")
        && !local.trim().is_empty()
    {
        PathBuf::from(local).join("RAMForge")
    } else {
        std::env::temp_dir().join("RAMForge")
    };
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let Some(_instance_guard) = acquire_single_instance() else {
        return Ok(());
    };
    let start_minimized = std::env::args().any(|a| a == "--minimized");
    let app_dir = resolve_app_dir();
    let local_data_dir = resolve_local_data_dir();
    let webview_dir = local_data_dir.join("WebView2");
    let _ = std::fs::create_dir_all(&webview_dir);
    let config_store = JsonFileConfigStore::new(local_data_dir.join("ramforge_config.json"));
    let report_store = DiskReportStore::new(app_dir.join("reports"));

    let engine: SharedEngine = Arc::new(Mutex::new(RamEngine::new(
        Win32Kernel,
        SystemClock,
        config_store,
    )?));

    let stop_flag = Arc::new(AtomicBool::new(false));
    let daemon_engine = Arc::clone(&engine);
    let daemon_stop = Arc::clone(&stop_flag);
    let _daemon_handle = std::thread::Builder::new()
        .name("ramforge-autopilot".to_string())
        .spawn(move || {
            while !daemon_stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_secs(3));
                if daemon_stop.load(Ordering::Relaxed) {
                    break;
                }
                if let Ok(mut guard) = daemon_engine.lock() {
                    let _ = guard.maybe_run_autopilot();
                    if let Some((ram_pct, tip, live_icon)) = guard.live_tray_status() {
                        update_tray_live_meter(ram_pct, &tip, live_icon);
                    }
                }
            }
        })?;

    let event_loop = EventLoopBuilder::<AppEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let tray_proxy = proxy.clone();
    let tray_engine = Arc::clone(&engine);
    spawn_system_tray(move |cmd| match cmd {
        TrayCommand::Open => {
            let _ = tray_proxy.send_event(AppEvent::ShowWindow);
        }
        TrayCommand::SmartClean => {
            let eng = Arc::clone(&tray_engine);
            std::thread::spawn(move || {
                if let Ok(mut g) = eng.lock() {
                    let _ = g.run_clean(CleanAction::SmartClean, true);
                }
            });
        }
        TrayCommand::GameBoost => {
            let eng = Arc::clone(&tray_engine);
            std::thread::spawn(move || {
                if let Ok(mut g) = eng.lock() {
                    let _ = g.run_clean(CleanAction::GamingBoost, true);
                }
            });
        }
        TrayCommand::WakeResume => {
            let eng = Arc::clone(&tray_engine);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(4));
                if let Ok(mut g) = eng.lock() {
                    let _ = g.on_system_wake();
                }
            });
        }
        TrayCommand::Exit => {
            let _ = tray_proxy.send_event(AppEvent::CloseApp);
        }
    });

    let window = WindowBuilder::new()
        .with_title("RAMForge — Kernel Memory Cleaner | by dbarya")
        .with_inner_size(LogicalSize::new(960.0, 760.0))
        .with_min_inner_size(LogicalSize::new(420.0, 620.0))
        .with_visible(!start_minimized)
        .build(&event_loop)?;
    apply_window_app_icon(window.hwnd());

    let proto_engine = Arc::clone(&engine);
    let proto_reports = report_store.clone();
    let proto_proxy = proxy.clone();

    let mut web_context = WebContext::new(Some(webview_dir));
    let _webview = WebViewBuilder::new_with_web_context(&mut web_context)
        .with_asynchronous_custom_protocol("ramforge".to_string(), move |_id, req, responder| {
            let path = req.uri().path().to_string();
            let method = req.method().clone();
            match path.as_str() {
                "/" | "/index.html" => {
                    responder.respond(static_response(INDEX_HTML, "text/html; charset=utf-8"));
                }
                "/styles.css" => {
                    responder.respond(static_response(STYLES_CSS, "text/css; charset=utf-8"));
                }
                "/app.js" => {
                    responder.respond(static_response(
                        APP_JS,
                        "application/javascript; charset=utf-8",
                    ));
                }
                "/logo.png" => {
                    responder.respond(static_response(LOGO_PNG, "image/png"));
                }
                p if p.starts_with("/api/") => {
                    let eng = Arc::clone(&proto_engine);
                    let rep = proto_reports.clone();
                    let prx = proto_proxy.clone();
                    let body = req.into_body();
                    std::thread::spawn(move || {
                        let resp = handle_api(&path, &method, &body, &eng, &rep, &prx);
                        responder.respond(resp);
                    });
                }
                _ => {
                    responder.respond(err_response(StatusCode::NOT_FOUND, "Not found"));
                }
            }
        })
        .with_url("ramforge://localhost/index.html")
        .build(&window)?;

    let close_engine = Arc::clone(&engine);
    event_loop.run(move |event, _, control_flow| {
        let _keep_alive = (&_webview, &web_context, &_instance_guard);
        *control_flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                let min_tray = close_engine
                    .lock()
                    .map(|g| g.config.minimize_to_tray)
                    .unwrap_or(false);
                if min_tray {
                    window.set_visible(false);
                    notify_minimized_to_tray();
                } else {
                    stop_flag.store(true, Ordering::Relaxed);
                    *control_flow = ControlFlow::Exit;
                }
            }
            Event::UserEvent(AppEvent::ShowWindow) => {
                window.set_minimized(false);
                window.set_visible(true);
                window.set_focus();
            }
            Event::UserEvent(AppEvent::SetCompact(wide)) => {
                if wide {
                    window.set_inner_size(LogicalSize::new(960.0, 760.0));
                } else {
                    window.set_inner_size(LogicalSize::new(430.0, 820.0));
                }
            }
            Event::UserEvent(AppEvent::ToggleHud(enabled)) => {
                if enabled {
                    window.set_decorations(false);
                    window.set_always_on_top(true);
                    window.set_min_inner_size(Some(LogicalSize::new(340.0, 50.0)));
                    window.set_inner_size(LogicalSize::new(410.0, 52.0));
                } else {
                    window.set_decorations(true);
                    window.set_always_on_top(false);
                    window.set_min_inner_size(Some(LogicalSize::new(420.0, 620.0)));
                    window.set_inner_size(LogicalSize::new(960.0, 760.0));
                }
            }
            Event::UserEvent(AppEvent::DragWindow) => {
                let _ = window.drag_window();
            }
            Event::UserEvent(AppEvent::CloseApp) => {
                stop_flag.store(true, Ordering::Relaxed);
                *control_flow = ControlFlow::Exit;
            }
            Event::LoopDestroyed => {
                stop_flag.store(true, Ordering::Relaxed);
            }
            _ => {}
        }
    });
}
