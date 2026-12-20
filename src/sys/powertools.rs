//! Native Windows Power Tools for RAMForge (by dbarya):
//! - Prefetch & Superfetch (SysMain) Analyzer + Purge
//! - Hosts File & DNS Hijack Guard
//! - Registry RunOnce, Winlogon & IFEO Persistence Scanner
//! - Multi-Server ICMP Ping Tester & Quick Network Reset
//! - Windows Event Log App Crash (1000) & Hang (1002) Reader
//! - Power & Battery Wear Health Inspector (Design vs Full Charge mWh & Cycles)
//! - Instant Explorer.exe Restart

use std::ffi::c_void;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::null_mut;

use crate::core::model::{
    BatteryWearReport, CrashEventItem, HostsEntryItem, HostsGuardReport, MultiPingItem,
    PersistenceFinding, PrefetchFileItem, PrefetchReport,
};
use crate::sys::telemetry::measure_ping_icmp;
use crate::sys::win32::to_wide_null;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
type Hkey = isize;

const HKEY_CURRENT_USER: Hkey = -2147483647isize;
const HKEY_LOCAL_MACHINE: Hkey = -2147483646isize;
const KEY_READ: u32 = 0x20019;

// ---------------------------------------------------------------------------
// 1. Windows Prefetch & Superfetch (SysMain) Analyzer & Purge
// ---------------------------------------------------------------------------

pub fn analyze_prefetch_and_sysmain() -> PrefetchReport {
    let dir = Path::new(r"C:\Windows\Prefetch");
    let mut files: Vec<PrefetchFileItem> = Vec::new();
    let mut total_bytes = 0u64;

    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file()
                && p.extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("pf"))
            {
                let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
                total_bytes = total_bytes.saturating_add(sz);
                files.push(PrefetchFileItem {
                    name: entry.file_name().to_string_lossy().into_owned(),
                    size_bytes: sz,
                });
            }
        }
    }
    let file_count = files.len();
    files.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    files.truncate(15);

    let (sysmain_state, sysmain_start_type) = query_sysmain_status();

    PrefetchReport {
        file_count,
        total_bytes,
        sysmain_state,
        sysmain_start_type,
        top_files: files,
    }
}

fn query_sysmain_status() -> (String, String) {
    let services = crate::sys::forensics::list_windows_services();
    if let Some(s) = services
        .into_iter()
        .find(|x| x.name.eq_ignore_ascii_case("SysMain"))
    {
        (s.state, s.start_type)
    } else {
        ("Not Found".to_string(), "Unknown".to_string())
    }
}

pub fn purge_prefetch_folder() -> Result<String, String> {
    let dir = Path::new(r"C:\Windows\Prefetch");
    let rd = fs::read_dir(dir)
        .map_err(|e| format!("Cannot read C:\\Windows\\Prefetch (Admin required): {e}"))?;
    let mut removed = 0usize;
    let mut freed = 0u64;
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_file()
            && p.extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("pf"))
        {
            let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
            if fs::remove_file(&p).is_ok() {
                removed += 1;
                freed = freed.saturating_add(sz);
            }
        }
    }
    let mb = freed as f64 / (1024.0 * 1024.0);
    Ok(format!(
        "Removed {removed} Prefetch files ({mb:.1} MB freed)."
    ))
}

// ---------------------------------------------------------------------------
// 2. Hosts File & DNS Hijack Guard
// ---------------------------------------------------------------------------

pub fn scan_hosts_file_guard() -> HostsGuardReport {
    let path = Path::new(r"C:\Windows\System32\drivers\etc\hosts");
    let Ok(text) = fs::read_to_string(path) else {
        return HostsGuardReport::default();
    };

    let sensitive_domains = [
        "google.",
        "microsoft.",
        "windowsupdate.",
        "github.",
        "paypal.",
        "bca.",
        "mandiri.",
        "bri.",
        "bni.",
        "steam",
        "cloudflare.",
        "virustotal.",
        "kaspersky.",
        "malwarebytes.",
        "defender",
    ];

    let mut entries = Vec::new();
    let mut suspicious_count = 0usize;

    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(ip) = parts.next() else {
            continue;
        };
        for host in parts {
            let lower_host = host.to_ascii_lowercase();
            let is_loopback = ip == "127.0.0.1" || ip == "::1" || ip == "0.0.0.0";
            let is_local_name = lower_host == "localhost"
                || lower_host.ends_with(".local")
                || lower_host.ends_with(".test")
                || lower_host == "host.docker.internal"
                || lower_host == "gateway.docker.internal";

            let mut suspicious = false;
            let mut reason = String::new();

            if !is_loopback && !is_local_name {
                if sensitive_domains.iter().any(|d| lower_host.contains(d)) {
                    suspicious = true;
                    reason = format!("External DNS redirect of sensitive domain to {ip}");
                } else {
                    suspicious = true;
                    reason = format!("Non-loopback custom IP override ({ip})");
                }
            } else if is_loopback
                && (lower_host.contains("virustotal")
                    || lower_host.contains("windowsupdate")
                    || lower_host.contains("defender"))
            {
                suspicious = true;
                reason = "Security / Windows Update domain blocked via hosts file".to_string();
            }

            if suspicious {
                suspicious_count += 1;
            }
            entries.push(HostsEntryItem {
                ip: ip.to_string(),
                host: host.to_string(),
                suspicious,
                reason,
            });
        }
    }

    entries.sort_by(|a, b| b.suspicious.cmp(&a.suspicious));
    let total_entries = entries.len();
    entries.truncate(80);

    HostsGuardReport {
        total_entries,
        suspicious_count,
        entries,
    }
}

// ---------------------------------------------------------------------------
// 3. Registry RunOnce, Winlogon & IFEO Persistence Scanner
// ---------------------------------------------------------------------------

pub fn scan_persistence_runonce_winlogon_ifeo() -> Vec<PersistenceFinding> {
    let mut findings = Vec::new();

    // A. HKCU & HKLM RunOnce
    for (root, label, sub) in [
        (
            HKEY_CURRENT_USER,
            "HKCU\\RunOnce",
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM\\RunOnce",
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
    ] {
        for (name, val) in enum_reg_string_values(root, sub) {
            findings.push(PersistenceFinding {
                source: "RunOnce".to_string(),
                key: format!("{label}\\{name}"),
                value: val,
                risk: "Medium".to_string(),
                reason: "One-time autorun persistence entry scheduled on next logon".to_string(),
            });
        }
    }

    // B. Winlogon Shell & Userinit hijack check
    let wl_sub = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    if let Some(shell) = read_reg_string(HKEY_LOCAL_MACHINE, wl_sub, "Shell") {
        let lower = shell.trim().to_ascii_lowercase();
        if lower != "explorer.exe" && !lower.is_empty() {
            findings.push(PersistenceFinding {
                source: "Winlogon".to_string(),
                key: "HKLM\\...\\Winlogon\\Shell".to_string(),
                value: shell,
                risk: "High".to_string(),
                reason: "Winlogon Shell modified from default 'explorer.exe'!".to_string(),
            });
        }
    }
    if let Some(userinit) = read_reg_string(HKEY_LOCAL_MACHINE, wl_sub, "Userinit") {
        let lower = userinit.trim().to_ascii_lowercase();
        let expected = r"c:\windows\system32\userinit.exe,";
        if lower != expected && lower != r"c:\windows\system32\userinit.exe" && !lower.is_empty() {
            findings.push(PersistenceFinding {
                source: "Winlogon".to_string(),
                key: "HKLM\\...\\Winlogon\\Userinit".to_string(),
                value: userinit,
                risk: "High".to_string(),
                reason: "Winlogon Userinit modified from standard system value!".to_string(),
            });
        }
    }

    // C. Image File Execution Options (IFEO) Debugger hijack check
    let ifeo_sub = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    for sub_name in enum_reg_subkeys(HKEY_LOCAL_MACHINE, ifeo_sub) {
        let full = format!("{ifeo_sub}\\{sub_name}");
        if let Some(dbg) = read_reg_string(HKEY_LOCAL_MACHINE, &full, "Debugger")
            && !dbg.trim().is_empty()
        {
            let lower_dbg = dbg.to_ascii_lowercase();
            let is_known_safe = lower_dbg.contains("vsjitdebugger") || lower_dbg.contains("procexp");
            findings.push(PersistenceFinding {
                source: "IFEO".to_string(),
                key: format!("IFEO\\{sub_name}\\Debugger"),
                value: dbg,
                risk: if is_known_safe { "Info" } else { "High" }.to_string(),
                reason: format!("Launching '{sub_name}' is intercepted by IFEO Debugger"),
            });
        }
    }

    findings.truncate(50);
    findings
}

// ---------------------------------------------------------------------------
// 4. Multi-Server ICMP Ping Tester & Quick Network Reset
// ---------------------------------------------------------------------------

pub fn ping_multi_servers() -> Vec<MultiPingItem> {
    let targets = [
        ("Cloudflare", "1.1.1.1"),
        ("Google DNS", "8.8.8.8"),
        ("Quad9", "9.9.9.9"),
        ("OpenDNS", "208.67.222.222"),
    ];
    let handles: Vec<_> = targets
        .iter()
        .map(|&(label, host)| {
            std::thread::spawn(move || {
                let p = measure_ping_icmp(host);
                MultiPingItem {
                    label: label.to_string(),
                    host: host.to_string(),
                    ok: p.ok,
                    rtt_ms: p.rtt_ms,
                    status: p.status,
                }
            })
        })
        .collect();

    handles
        .into_iter()
        .filter_map(|h| h.join().ok())
        .collect()
}

pub fn quick_reset_network_adapter() -> Result<String, String> {
    let mut done = Vec::new();
    // 1. Flush DNS
    let r1 = Command::new("ipconfig.exe")
        .arg("/flushdns")
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    if r1.is_ok_and(|s| s.success()) {
        done.push("DNS Flushed");
    }
    // 2. Refresh ARP cache (safe, does not drop Wi-Fi)
    let r2 = Command::new("netsh.exe")
        .args(["interface", "ip", "delete", "arpcache"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    if r2.is_ok_and(|s| s.success()) {
        done.push("ARP Cache Reset");
    }
    // 3. Re-register DNS
    let r3 = Command::new("ipconfig.exe")
        .arg("/registerdns")
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    if r3.is_ok_and(|s| s.success()) {
        done.push("DNS Re-registered");
    }

    if done.is_empty() {
        Err("Network reset commands failed (Run as Administrator).".to_string())
    } else {
        Ok(format!("Network Quick Reset: {}.", done.join(" • ")))
    }
}

// ---------------------------------------------------------------------------
// 5. App Crash & Hang History Log (Windows Event Log ID 1000 & 1002)
// ---------------------------------------------------------------------------

pub fn read_app_crash_hang_log() -> Vec<CrashEventItem> {
    let Ok(out) = Command::new("wevtutil.exe")
        .args([
            "qe",
            "Application",
            "/q:*[System[(EventID=1000 or EventID=1002)]]",
            "/c:15",
            "/rd:true",
            "/f:text",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }

    let text = String::from_utf8_lossy(&out.stdout);
    let mut items = Vec::new();
    let mut cur_id = 0u32;
    let mut cur_time = String::new();
    let mut cur_app = String::new();
    let mut cur_detail = String::new();

    let flush = |items: &mut Vec<CrashEventItem>, id: u32, time: &str, app: &str, detail: &str| {
        if id == 1000 || id == 1002 {
            items.push(CrashEventItem {
                event_id: id,
                kind: if id == 1000 { "Crash" } else { "Hang" }.to_string(),
                time: time.to_string(),
                app_name: if app.is_empty() {
                    "Unknown App".to_string()
                } else {
                    app.to_string()
                },
                detail: detail.to_string(),
            });
        }
    };

    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with("Event[") {
            flush(&mut items, cur_id, &cur_time, &cur_app, &cur_detail);
            cur_id = 0;
            cur_time.clear();
            cur_app.clear();
            cur_detail.clear();
        } else if let Some(rest) = line.strip_prefix("Date:") {
            cur_time = rest.trim().chars().take(19).collect();
        } else if let Some(rest) = line.strip_prefix("Event ID:") {
            cur_id = rest.trim().parse::<u32>().unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("Faulting application name:") {
            cur_app = rest.split(',').next().unwrap_or("").trim().to_string();
        } else if let Some(rest) = line.strip_prefix("Faulting module name:") {
            let m = rest.split(',').next().unwrap_or("").trim();
            cur_detail = format!("Fault module: {m}");
        } else if let Some(rest) = line.strip_prefix("Exception code:") {
            if !cur_detail.is_empty() {
                cur_detail.push_str(" • ");
            }
            cur_detail.push_str(&format!("Code {}", rest.trim()));
        } else if line.contains("stopped interacting with Windows") {
            let app = line.strip_prefix("The program ").unwrap_or(line);
            cur_app = app.split_whitespace().next().unwrap_or("App").to_string();
            cur_detail = "Application stopped responding (Hang)".to_string();
        }
    }
    flush(&mut items, cur_id, &cur_time, &cur_app, &cur_detail);
    items
}

// ---------------------------------------------------------------------------
// 6. Power & Battery Wear Health Inspector (powercfg XML)
// ---------------------------------------------------------------------------

pub fn inspect_battery_wear_health() -> BatteryWearReport {
    let tmp = std::env::temp_dir().join("ramforge_bat_report.xml");
    let _ = fs::remove_file(&tmp);

    let ok = Command::new("powercfg.exe")
        .args(["/batteryreport", "/xml", "/output"])
        .arg(&tmp)
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .is_ok_and(|s| s.success());

    if !ok || !tmp.exists() {
        return BatteryWearReport {
            available: false,
            detail: "No battery detected (Desktop PC or ACPI battery report unavailable).".to_string(),
            ..Default::default()
        };
    }

    let xml = fs::read_to_string(&tmp).unwrap_or_default();
    let _ = fs::remove_file(&tmp);

    let extract = |tag: &str| -> Option<String> {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let start = xml.find(&open)? + open.len();
        let rest = &xml[start..];
        let end = rest.find(&close)?;
        Some(rest[..end].trim().to_string())
    };

    let design_mwh = extract("DesignCapacity")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let full_charge_mwh = extract("FullChargeCapacity")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let cycle_count = extract("CycleCount")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let name = extract("Id")
        .or_else(|| extract("Manufacturer"))
        .unwrap_or_else(|| "System Battery".to_string());

    if design_mwh == 0 {
        return BatteryWearReport {
            available: false,
            detail: "No internal battery capacity reported.".to_string(),
            ..Default::default()
        };
    }

    let health_pct = (((full_charge_mwh as f64 / design_mwh as f64) * 1000.0).round() / 10.0)
        .clamp(0.0, 100.0);
    let wear_pct = ((100.0 - health_pct) * 10.0).round() / 10.0;

    BatteryWearReport {
        available: true,
        name,
        design_mwh,
        full_charge_mwh,
        health_pct,
        wear_pct,
        cycle_count,
        detail: format!(
            "{health_pct:.1}% Health ({full_charge_mwh} / {design_mwh} mWh • {cycle_count} cycles)"
        ),
    }
}

// ---------------------------------------------------------------------------
// 7. Desktop Icon & Explorer.exe Instant Restart
// ---------------------------------------------------------------------------

pub fn restart_windows_explorer() -> Result<String, String> {
    let _ = Command::new("taskkill.exe")
        .args(["/F", "/IM", "explorer.exe"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    std::thread::sleep(std::time::Duration::from_millis(350));
    Command::new("explorer.exe")
        .spawn()
        .map_err(|e| format!("Failed to relaunch explorer.exe: {e}"))?;
    Ok("Windows Explorer & Taskbar restarted cleanly.".to_string())
}

// ---------------------------------------------------------------------------
// 8. Save Hardware & Health Report (HTML / Markdown)
// ---------------------------------------------------------------------------

pub fn save_text_report(dir: &Path, filename: &str, content: &str) -> Result<String, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let full: PathBuf = dir.join(filename);
    fs::write(&full, content).map_err(|e| e.to_string())?;
    Ok(full.to_string_lossy().into_owned())
}

// ---------------------------------------------------------------------------
// Minimal Registry Read Helpers
// ---------------------------------------------------------------------------

fn read_reg_string(root: Hkey, subkey: &str, value_name: &str) -> Option<String> {
    let sub_w = to_wide_null(subkey);
    let val_w = to_wide_null(value_name);
    let mut hkey: Hkey = 0;
    if unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) } != 0 {
        return None;
    }
    let mut buf = vec![0u16; 512];
    let mut bytes = (buf.len() * 2) as u32;
    let mut kind = 0u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            null_mut(),
            &mut kind,
            buf.as_mut_ptr() as *mut u8,
            &mut bytes,
        )
    };
    unsafe { RegCloseKey(hkey) };
    if rc != 0 || (kind != 1 && kind != 2) {
        return None;
    }
    let len = (bytes as usize / 2).min(buf.len());
    let end = buf[..len].iter().position(|&c| c == 0).unwrap_or(len);
    Some(String::from_utf16_lossy(&buf[..end]).trim().to_string())
}

fn enum_reg_string_values(root: Hkey, subkey: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let sub_w = to_wide_null(subkey);
    let mut hkey: Hkey = 0;
    if unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) } != 0 {
        return out;
    }
    let mut idx = 0u32;
    let mut name_buf = [0u16; 256];
    let mut data_buf = [0u16; 512];
    loop {
        let mut nlen = name_buf.len() as u32;
        let mut dbytes = (data_buf.len() * 2) as u32;
        let mut kind = 0u32;
        let rc = unsafe {
            RegEnumValueW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut nlen,
                null_mut(),
                &mut kind,
                data_buf.as_mut_ptr() as *mut u8,
                &mut dbytes,
            )
        };
        if rc != 0 {
            break;
        }
        idx += 1;
        if kind == 1 || kind == 2 {
            let name = String::from_utf16_lossy(&name_buf[..nlen as usize]);
            let dlen = (dbytes as usize / 2).min(data_buf.len());
            let end = data_buf[..dlen].iter().position(|&c| c == 0).unwrap_or(dlen);
            let val = String::from_utf16_lossy(&data_buf[..end]);
            out.push((name, val));
        }
    }
    unsafe { RegCloseKey(hkey) };
    out
}

fn enum_reg_subkeys(root: Hkey, subkey: &str) -> Vec<String> {
    let mut out = Vec::new();
    let sub_w = to_wide_null(subkey);
    let mut hkey: Hkey = 0;
    if unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) } != 0 {
        return out;
    }
    let mut idx = 0u32;
    let mut name_buf = [0u16; 256];
    loop {
        let mut nlen = name_buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut nlen,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if rc != 0 {
            break;
        }
        idx += 1;
        out.push(String::from_utf16_lossy(&name_buf[..nlen as usize]));
        if out.len() >= 1500 {
            break;
        }
    }
    unsafe { RegCloseKey(hkey) };
    out
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        h_key: Hkey,
        lp_sub_key: *const u16,
        ul_options: u32,
        sam_desired: u32,
        phk_result: *mut Hkey,
    ) -> i32;
    fn RegQueryValueExW(
        h_key: Hkey,
        lp_value_name: *const u16,
        lp_reserved: *mut u32,
        lp_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> i32;
    fn RegEnumValueW(
        h_key: Hkey,
        dw_index: u32,
        lp_value_name: *mut u16,
        lpcch_value_name: *mut u32,
        lp_reserved: *mut u32,
        lp_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> i32;
    fn RegEnumKeyExW(
        h_key: Hkey,
        dw_index: u32,
        lp_name: *mut u16,
        lpcch_name: *mut u32,
        lp_reserved: *mut u32,
        lp_class: *mut u16,
        lpcch_class: *mut u32,
        lpft_last_write_time: *mut c_void,
    ) -> i32;
    fn RegCloseKey(h_key: Hkey) -> i32;
}
