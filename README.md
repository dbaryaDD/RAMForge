<div align="center">

<img src="ui/logo.png" width="110" height="110" alt="RAMForge Logo" />

# RAMForge

**Ultra-Fast Native Windows Kernel Memory Cleaner, RAMMap64+ Engine, Process & Ghost Hunter, and Hardware Telemetry Suite**

*Engineered in pure Rust (Edition 2024) with direct Windows NT/Win32 FFI — zero Electron bloat, ~2.9 MB standalone executable, 60 FPS GPU-accelerated UI.*

<p align="center">
  <img src="https://img.shields.io/badge/Rust-Edition%202024-000000?style=for-the-badge&logo=rust&logoColor=white" alt="Rust Edition 2024" />
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20x64-0078D4?style=for-the-badge&logo=windows11&logoColor=white" alt="Windows 10/11 x64" />
  <img src="https://img.shields.io/badge/Binary-~2.9%20MB%20Native-10B981?style=for-the-badge" alt="~2.9 MB Binary" />
  <img src="https://img.shields.io/badge/Engine-Direct%20NT%2FWin32%20FFI-FF4D1A?style=for-the-badge" alt="Direct NT/Win32 FFI" />
  <a href="https://github.com/dbaryaDD/RAMForge/releases"><img src="https://img.shields.io/github/v/release/dbaryaDD/RAMForge?style=for-the-badge&color=6366F1&label=Release" alt="Latest Release" /></a>
  <a href="https://github.com/dbaryaDD/RAMForge/actions"><img src="https://img.shields.io/github/actions/workflow/status/dbaryaDD/RAMForge/release.yml?style=for-the-badge&label=CI%20Build" alt="CI Build" /></a>
</p>

**[Download Latest Release](https://github.com/dbaryaDD/RAMForge/releases/latest)** · **[Full Changelog](CHANGELOG.md)** · **by dbarya**

</div>

---

## Screenshots

<table>
  <tr>
    <td width="50%" align="center">
      <strong>Light Mode (Alabaster) — Kernel Memory Overview</strong><br/><br/>
      <img src="docs/screenshots/overview_hero.png" alt="RAMForge Overview Light Mode" width="100%" />
    </td>
    <td width="50%" align="center">
      <strong>Dark Mode (Obsidian) — Hardware &amp; Kernel Suite</strong><br/><br/>
      <img src="docs/screenshots/hardware_dark.jpg" alt="RAMForge Hardware Suite Dark Mode" width="100%" />
    </td>
  </tr>
</table>

---

## Why Rust + Direct NT/Win32 FFI?

Most modern Windows system utilities are built with **Electron (150–300 MB RAM overhead)** or **.NET/C# with heavy managed wrappers**. **RAMForge** is engineered from the ground up with systems-level Rust discipline:

- **~2.9 MB Standalone Executable**: Single native binary with embedded UAC manifest, custom multi-size ICO, and embedded WebView2 UI assets — zero external runtime installers required.
- **Direct Windows Kernel Syscalls (`ntdll.dll`, `kernel32.dll`, `advapi32.dll`, `pdh.dll`, `iphlpapi.dll`, `rstrtmgr.dll`)**: Zero heavy Win32 crate bloat. Direct `extern "system"` FFI with strict RAII handle guards (`CloseHandle`, `DestroyIcon`, `FreeLibrary`) prevents handle/GDI leaks.
- **85/15 Sans-IO Core Architecture**: Core memory calculations, leak detection, spike prediction, process tree assembly, and safety guards live in a pure, unit-tested Rust engine (`src/core/`) cleanly decoupled from OS adapters (`src/sys/`).
- **Zero GC Pauses & PID-Reuse Safety**: Deterministic memory footprint with `(PID, ProcessBirthMs)` identity verification so recycled PIDs are never mis-targeted.
- **60 FPS Adaptive UI**: Hardware-accelerated SVG Liquid Mercury gauges, Canvas particle streams, Floating Always-on-Top Mini HUD pill, and zero-blink in-place DOM patching.

---

## RAMForge vs RAMMap64 vs Windows Task Manager

| Capability | **RAMForge** | Sysinternals RAMMap64 | Windows Task Manager |
| :--- | :---: | :---: | :---: |
| **5 Core Kernel Empty Commands** (`NtSetSystemInformation(80)` + `SetSystemFileCacheSize`) | **Yes (100% Identical)** | Yes | No |
| **Memory Combining (`NtSetSystemInformation(130)`)** & **Double-Flush (`NT 81`)** | **Yes** | No | No |
| **Smart Whitelist & Critical OS / Anti-Cheat Guard** | **Yes** | No | No |
| **Live Standby Priority Waterfall (P0–P7) & Auto-Cap** | **Yes** | Table Only | No |
| **Process EcoQoS, E-Core Pinning, Freeze & Hard Working-Set Limit** | **Yes** | No | Partial (Eco only) |
| **Startup Apps (Registry + Task Scheduler + MSIX) & Backup/Restore** | **Yes** | No | Basic |
| **Ghost Hunter (Unsigned Temp/AppData, LOLBins, Hosts DNS, IFEO/Winlogon)** | **Yes** | No | No |
| **1-Click TCP Connection Killer (`SetTcpEntry`) & File Locker Hunter** | **Yes** | No | No |
| **Extended SMBIOS (XMP/Voltage/ECC), Per-Core CPU Equalizer, NVMe SMART & RAPL Watts** | **Yes** | No | Basic |
| **Floating Always-on-Top Mini HUD & Live Dynamic RAM% Tray Icon** | **Yes** | No | No |

---

## Complete Feature Suite

### 1. Overview & RAMMap64+ Kernel Purge Engine
- **Full Kernel Memory Purge Suite**: `Working Sets`, `System Cache` (**Double-Flush**: Win32 `SetSystemFileCacheSize` + NT `SystemFileCacheInformationEx (81)`), `Modified List`, `Standby All`, `Priority 0`, and **`Combine RAM`** (`NtSetSystemInformation(130)` physical page deduplication).
- **One-Click Combos**: `Optimize` (Smart Deep Clean), `Boost` (Gaming Boost + DNS Flush + 0.5ms Timer + High Perf), `Kill Hang` (`taskkill /F /FI "status eq NOT RESPONDING"` + Shockwave FX), and Smart *"Why Is My RAM Full?"* Auto-Diagnoser.
- **Live Visual Telemetry**: 60 FPS Liquid Mercury Arc Gauges, Physical RAM Dot-Grid Matrix (`Flat | Radar | Pulse`), **Live Standby Priority Waterfall (`P0–P7`)**, Session Reclaim Flip-Board Counter & Timeline Graph, and **Floating Always-on-Top Mini HUD Pill**.
- **Topbar Sparkbar**: Smooth number-roll readout for **CPU% | RAM% | Disk MB/s | VRAM% | Live ICMP Ping (ms)**.

### 2. Processes & Deep Inspector
- **Multi-View Engine**: `Grouped`, `Flat`, and `Tree` (collapsible parent-child branches with animated connector lines) + `Ghosts` filter (Suspended & Not Responding).
- **Per-Process Breakdown**: Live **CPU%**, **GPU Engine%**, **Disk I/O**, **Page Faults/s**, **TCP/UDP sockets**, **RAM Delta Flash (`+MB`/`-MB`)**, and real native app icons.
- **Multi-Select Batch Actions**: Select multiple processes for **Batch Trim**, **Batch EcoQoS**, **Batch Freeze (`NtSuspendProcess`)**, or **Batch Kill**.
- **Interactive Process Inspector Drawer**: **Node-Link Process Dependency Graph Canvas** (`Parent → Process → Loaded DLLs`), `WinVerifyTrust` Authenticode digital signature status, command-line, handles/GDI/USER counts, and searchable loaded DLL list.

### 3. Startup Manager, Ghost Hunter & All Windows Services
- **Complete Startup Scanner**: Covers `HKCU/HKLM/WOW64 Run`, `StartupApproved`, Startup Folders, **Task Scheduler (`Logon`/`Boot` XML)**, and **MSIX/UWP Packaged Startup** — all supporting **Enable / Disable / Delete / Multi-Select Batch** plus **Startup Boot Impact Timeline** and **1-Click JSON Backup & Restore**.
- **Ghost & Anomaly Hunter (with Radar Sonar Sweep)**: Multi-signal scanner across Processes, Startup, Services, **Hosts File DNS Hijack Guard**, and **Registry `RunOnce` / `Winlogon` / `IFEO` Persistence**.
- **All Windows Services (Native SCM)**: Color-coded status rows (`Running` / `Stopped` / `Disabled`), live Working Set per service PID, instant **Start / Stop / Restart / Auto / Manual / Disable** with smooth status morph transitions.

### 4. Kernel Forensics & Hardware Telemetry Suite (`Tools`)
- **2D Memory Heatmap**: Interactive liquid-morph treemap with **floating cursor Hover Preview Card** and 1-click trim.
- **Browser Tab Sniper + Boss Mode**: Inspect and trim bloated Chrome / Edge / Brave / Opera / Vivaldi renderer processes.
- **Kernel Forensics**:
  - **PoolMon Kernel Pool Tag Inspector** (`NtQuerySystemInformation(22)`) & **Cached File Hunter**.
  - **Network Sockets, Live Traffic Particle Flow & 1-Click TCP Killer** (`SetTcpEntry`), **Per-Process Socket Alert Guard + Throttle**, **Multi-Server ICMP Ping Tester** (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`, `208.67.222.222`), and **Quick Network Reset**.
  - **"Who's Locking This File?"** (Native Windows Restart Manager `rstrtmgr.dll`) with `ProcessBirthMs`-verified Kill Locker.
  - **Windows Prefetch & Superfetch (`SysMain`) Analyzer + Purge**, **Hosts & Persistence Auditor**, and **App Crash & Hang Event Log Reader** (Event ID `1000` / `1002`).
- **Upgraded Leak Detector**: Tracks **RAM Leaks**, **Handle Leaks**, **Zombie Children (≥15)**, and **Idle Orphans (≥5)**.
- **Hardware & Thermal Suite (`HW`)**:
  - **PC Specs Card with Live Thermal Heat-Map Aura** (Cool Cyan → Warm Amber → Hot Crimson) + **1-Click HTML & Markdown Health Report Exporter**.
  - **Real-Time Per-Core CPU Bar Visualizer** (`NtQuerySystemInformation(8)` + `CallNtPowerInformation(11)`), **Windows RAPL / EMI CPU Package Wattage**, and **Intel IGCL (`ControlLib.dll`) / AMD ADL (`atiadlxx.dll`) / NVIDIA NVML** GPU telemetry.
  - **Extended SMBIOS Physical RAM Reader** (DDR4/DDR5, Rated vs Configured MT/s, **XMP/EXPO detection**, Voltage mV, Width/ECC, Rank, Part Number) + **3D Isometric RAM Stick Visualizer** + **32 MB RAM Bandwidth & Latency Benchmark**.
  - **Animated Disk Space Rings (`C:`, `D:`, `E:`)**, **NVMe / ATA SMART Health & Temperature**, **Windows Update / Delivery Optimization / WinSxS Cleaner**, **DXGI VRAM + Shader Cache Cleaner**, **NUMA Topology & WSL2 Vmmem Reclaim**, **Battery Wear Health Inspector** (mWh + cycles + charge flow animation), **0.5ms Timer**, **Power Plan Switcher**, and **Instant `explorer.exe` Restart**.

### 5. Auto-Pilot, Rules, Macros & System Integration
- **Smart Profiles**: `Balanced`, `Gaming`, `Coding`, `Creator` presets.
- **Auto-Pilot Automation**: RAM % & Standby GB triggers, Predictive Spike Shield, Standby Auto-Cap Guard, Idle-Time Optimizer, Sleep/Wake Auto-Cleaner (`WM_POWERBROADCAST`), **Auto-Clean on Low Disk Space / High Temp**, **Scheduled Maintenance Window**, Smart Foreground Booster, and Battery-Aware Laptop Eco Mode.
- **Per-App RAM Quotas & Persistent Process Spawn Rules**: Auto-trim, freeze, or apply OS hard working-set limits (`SetProcessWorkingSetSizeEx`), plus auto-apply Priority & EcoQoS whenever specific apps launch.
- **Custom Clean Macro Builder & Portable Profile Sync**: Build custom 1-click cleaning macros and export/import your entire config + theme as `.ramforge.json`.
- **Single-Instance & Live Dynamic System Tray Icon**: Crisp GDI-rendered live RAM% meter directly in the taskbar tray, single-instance mutex wake, and clean `%LOCALAPPDATA%\RAMForge\` data storage.

---

## Quick Start

### Option 1: Run Pre-Built Binary (Recommended)
1. Download or clone this repository.
2. Double-click **`RAMForge.exe`** (or **`run_admin.bat`**) — Administrator privileges are requested automatically for full kernel purge, SMART sensors, and Service/Task controls.

### Option 2: Build from Source
Requirements: **Windows 10/11 (x64)** + **Rust 1.85+ (Edition 2024)** + **MSVC Build Tools**.

```powershell
# Run unit tests
cargo test

# Build optimized release binary (~2.9 MB)
cargo build --release

# Copy & launch
Copy-Item -Force target\release\ramforge.exe RAMForge.exe
.\RAMForge.exe
```

---

## Architecture Overview

```text
ramforge/
├── src/
│   ├── main.rs              # Single-instance host, WebView2 IPC router, Floating HUD mode
│   ├── core/
│   │   ├── model.rs         # Pure domain types, configs, error model, telemetry structs
│   │   └── engine.rs        # 85/15 Sans-IO engine (Auto-Pilot, Rules, Leaks, Ghost Hunter, Macros)
│   └── sys/
│       ├── win32.rs         # Direct NT/Win32 kernel memory purge, DXGI, processes, privileges
│       ├── forensics.rs     # SCM Services, Startup, PoolMon, WinVerifyTrust, PDH Thermals
│       ├── telemetry.rs     # Per-core CPU, SMART NVMe/ATA, IGCL/ADL, RAPL, ICMP, TCP Killer, RmGetList
│       ├── powertools.rs    # Prefetch/SysMain, Hosts Guard, RunOnce/IFEO, Event Log, Battery Wear
│       ├── extras.rs        # Extended SMBIOS Type 17, Icons, RAM Bandwidth Benchmark
│       ├── tray.rs          # Live Dynamic GDI RAM% System Tray Icon & Single-Instance Mutex
│       └── platform.rs      # Clock, JSON config & report storage adapters
├── ui/
│   ├── index.html           # Bento UI, Floating HUD, Drawers & Modals
│   ├── styles.css           # Light/Dark themes, Adaptive Accents, 60 FPS GPU animations
│   ├── app.js               # Zero-blink DOM patching, Canvas FX, Dep Graph & RPC client
│   └── logo.png             # RAMForge vector-style brand emblem
├── .github/workflows/
│   └── release.yml          # Automated Windows CI build, test & GitHub Release workflow
├── run.bat / run_admin.bat  # 1-Click launchers
└── upload_github.bat        # 1-Click GitHub auto-uploader
```

---

<div align="center">
  <sub>Built with Rust &amp; zero bloat — <strong>RAMForge by dbarya</strong></sub>
</div>
