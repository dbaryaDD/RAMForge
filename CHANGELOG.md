# Changelog

All notable changes to **RAMForge** (`by dbarya`) are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/) and [Keep a Changelog](https://keepachangelog.com/).

---

## [1.0.0] — 2026-12-20 — Initial Stable Release

### Kernel Memory & RAMMap64+ Engine
- **Full 5-Command Sysinternals RAMMap64 Parity**: Native `NtSetSystemInformation(SystemMemoryListInformation = 80)` & `SetSystemFileCacheSize` implementation for:
  - `Empty Working Sets` (Whitelist-aware or full kernel `cmd = 2`)
  - `Double-Flush System Working Set` (`SetSystemFileCacheSize(MAX, MAX, 0)` + `NtSetSystemInformation(SystemFileCacheInformationEx = 81)`)
  - `Empty Modified Page List` (`cmd = 3`)
  - `Empty Standby List` (`cmd = 4`)
  - `Empty Priority 0 Standby List` (`cmd = 5`)
- **Memory Combining (`NtSetSystemInformation(130)`)**: Physical 4 KB duplicate page deduplication (`SystemCombinePhysicalMemoryInformation`) with exact `pages_combined` & MB savings reporting.
- **Smart Deep Clean & Gaming Boost Combos**: Orchestrated multi-stage purge (SysCache Double-Flush + Modified + Standby + Combine RAM + Whitelist-safe Working Set trim + optional DNS flush, 0.5ms timer, High Perf power plan, and Pre/Post-Game hooks).
- **Kill Not Responding (`Kill Hang`)**: One-click frozen-app terminator (`taskkill /F /FI "status eq NOT RESPONDING"`) with Shockwave Ring visual feedback.
- **Smart "Why Is My RAM Full?" Auto-Diagnoser**: Automated root-cause analysis of Standby pressure, Modified pages, Memory Compression, Commit headroom, and top memory hogs.

### Process Manager, Tree & Forensics Inspector
- **Multi-View Process Engine**: Switch smoothly between `Grouped`, `Flat`, `Parent-Child Tree` (collapsible branches with animated connector lines), and `Ghosts` (`IsHungAppWindow` + `NtQuerySystemInformation(5)` suspended detector).
- **Live Per-Process Telemetry**: Per-process **CPU%**, **GPU Engine%**, **Disk I/O MB/s**, **Page Faults/s**, **TCP/UDP socket counts**, **Live RAM Delta Flash (`+MB`/`-MB`)**, and native cached `.exe` icons.
- **Process Controls & PID-Reuse Safety**: Trim Working Set, Freeze/Resume (`NtSuspendProcess`), Windows 11 Efficiency Mode (`EcoQoS`), E-Core Pinning, Working Set Hard-Limit (`SetProcessWorkingSetSizeEx`), Kill Tree, and `(PID, ProcessBirthMs)` identity verification.
- **Multi-Select Batch Actions**: Sticky batch toolbar for **Batch Trim**, **Batch EcoQoS**, **Batch Freeze**, and **Batch Kill**.
- **Deep Inspector Drawer**: Interactive **Node-Link Process Dependency Graph Canvas** (`Parent -> Process -> Loaded DLLs`), `WinVerifyTrust` Authenticode digital signature verification, Command-Line, Handle/GDI/USER counters, and searchable loaded DLL list.

### Startup Manager, Ghost Hunter & All Windows Services
- **Full Startup Coverage**: Enumerates `HKCU/HKLM/WOW64 Run`, `StartupApproved`, Startup Folders, **Task Scheduler (`Logon`/`Boot` XML)**, and **MSIX/UWP Packaged Startup** — all supporting **Enable / Disable / Delete / Multi-Select Batch**, **Startup Boot Impact Timeline**, and **1-Click JSON Backup & Restore**.
- **Ghost & Anomaly Hunter (Radar Sonar Sweep)**: Multi-signal scanner across Processes, Startup, Services, **Hosts File DNS Hijack Guard**, and **Registry `RunOnce` / `Winlogon` / `IFEO` Persistence**.
- **Native Windows Services Manager (`advapi32.dll` SCM)**: Color-coded status rows (`Running` / `Stopped` / `Disabled`), fast per-PID Working Set readout, batched rendering, and instant **Start / Stop / Restart / Auto / Manual / Disable** with smooth morph transitions.

### Kernel Forensics, Network & Power Tools
- **2D Memory Heatmap**: Interactive liquid-morph treemap with cursor-following **Hover Preview Card**.
- **Browser Tab Sniper + Boss Mode**: Inspect, trim, or snipe bloated Chrome, Edge, Brave, Opera, and Vivaldi renderer tabs.
- **Kernel Forensics Suite**:
  - **PoolMon Kernel Pool Tag Inspector** (`NtQuerySystemInformation(22)`) & **Cached File Hunter**.
  - **Network Sockets, 60 FPS Traffic Particle Flow & 1-Click TCP Killer** (`SetTcpEntry` `MIB_TCP_STATE_DELETE_TCB`), **Per-Process Socket Alert Guard + Throttle**, **Multi-Server ICMP Ping Tester** (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`, `208.67.222.222`), and **Quick Network Reset**.
  - **"Who's Locking This File?" (File Locker Hunter)**: Native Windows Restart Manager (`rstrtmgr.dll`) with `ProcessBirthMs`-verified Kill Locker.
  - **Windows Prefetch & Superfetch (`SysMain`) Analyzer + Purge** and **App Crash & Hang Event Log Reader** (Event ID `1000` & `1002`).
- **Upgraded Leak Detector**: Tracks **RAM Leaks**, **Handle Leaks**, **Zombie Children (≥15)**, and **Idle Orphans (≥5)**.

### Hardware, Extended SMBIOS & Thermal Telemetry
- **PC Specs & Live Thermal Heat-Map Aura**: Dynamic Cool Cyan / Warm Amber / Hot Crimson breathing glow + **1-Click HTML & Markdown Health Report Exporter**.
- **Per-Core CPU Load & Clock Equalizer**: `NtQuerySystemInformation(8)` + `CallNtPowerInformation(11)` per-thread live equalizer + **Windows RAPL / EMI CPU Package Wattage** + safe ACPI Thermal Zone toggle.
- **Extended SMBIOS Physical RAM Reader**: DDR4/DDR5, Rated vs Configured MT/s, **XMP/EXPO detection**, Voltage (mV), Data/Total Width & ECC check, Rank, Part Number, **3D Isometric RAM Stick Visualizer**, and **32 MB RAM Bandwidth & Latency Benchmark**.
- **Storage & GPU Suite**: **Animated Disk Space Rings (`C:`, `D:`, `E:`)**, **NVMe/ATA SMART Health & Temperature**, **Windows Update / Delivery Optimization / WinSxS Cleaner**, **Intel IGCL (`ControlLib.dll`) / AMD ADL (`atiadlxx.dll`) / NVIDIA NVML / DXGI VRAM**, **Shader Cache Cleaner**, **NUMA Topology & WSL2 Vmmem Reclaim**, **Battery Wear Health Inspector** (mWh + cycles), **0.5ms Timer**, **Power Plan Switcher**, and **Instant `explorer.exe` Restart**.

### Auto-Pilot, 60 FPS Animations & System Integration
- **Smart Profiles & Automation**: `Balanced` / `Gaming` / `Coding` / `Creator`, Predictive Spike Shield, Standby Auto-Cap Guard, Idle Optimizer, Sleep/Wake Auto-Cleaner (`WM_POWERBROADCAST`), Low-Disk & High-Temp Auto-Clean, Scheduled Maintenance Window, Foreground Booster, Battery-Aware Laptop Eco Mode, Per-App Quotas, **Persistent Process Spawn Rules**, **Custom Clean Macro Builder**, and **Portable `.ramforge.json` Preset Sync**.
- **60 FPS Visuals & Desktop Presence**: **Floating Always-on-Top Mini HUD Pill**, **Live Dynamic GDI RAM% System Tray Icon**, Live Standby Priority Waterfall (`P0–P7`), Liquid Mercury Arc Gauges, Memory Pressure Dock Heartbeat, Smooth Number Roll, Adaptive Accent Themes, Light/Dark View-Transition Ripple, and Single-Instance Mutex wake.

### Architecture & Engineering Highlights
- **Pure Rust (Edition 2024)** with **85/15 Sans-IO Core**, zero external Win32 wrapper crates, direct FFI with RAII resource cleanup, and **~2.9 MB** standalone executable.
- Clean user-data isolation under `%LOCALAPPDATA%\RAMForge\` (zero clutter next to `RAMForge.exe`).
- Verified with `cargo test` (8/8 unit & native Win32 tests passing) and automated GitHub Actions Windows x64 Release CI.
