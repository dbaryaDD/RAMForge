//! Native Win32 hardware & process extras:
//! - SMBIOS Type 17 RAM Specs (GetSystemFirmwareTable)
//! - Battery Status (GetSystemPowerStatus)
//! - Visible Window Titles per PID (EnumWindows)
//! - Native App Icon Extractor -> cached 16x16 BMP base64 data URI (ExtractIconExW + GetDIBits)
//! - Browser Tab Sniper (NtQueryInformationProcess(60))
//! - Pure Rust Memory Bandwidth & Latency Benchmark

use std::collections::HashMap;
use std::ffi::c_void;
use std::hint::black_box;
use std::mem::{size_of, zeroed};
use std::ptr::null_mut;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use crate::core::model::{BatteryStatus, MemoryBenchmarkResult, RamHardwareSpecs};
use crate::sys::win32::to_wide_null;

type Handle = *mut c_void;
type Hwnd = *mut c_void;
type Hicon = *mut c_void;
type Hdc = *mut c_void;
type Hbitmap = *mut c_void;
type Bool = i32;
type Dword = u32;

const RSMB_SIGNATURE: u32 = 0x5253_4D42; // 'RSMB'
const PROCESS_COMMAND_LINE_INFO: u32 = 60;
const PROCESS_QUERY_LIMITED_INFORMATION: Dword = 0x1000;
const DIB_RGB_COLORS: u32 = 0;

#[repr(C)]
struct SystemPowerStatus {
    ac_line_status: u8,
    battery_flag: u8,
    battery_life_percent: u8,
    system_status_flag: u8,
    battery_life_time: u32,
    battery_full_life_time: u32,
}

#[repr(C)]
struct IconInfo {
    f_icon: Bool,
    x_hotspot: Dword,
    y_hotspot: Dword,
    hbm_mask: Hbitmap,
    hbm_color: Hbitmap,
}

#[repr(C)]
struct BitmapInfoHeader {
    bi_size: Dword,
    bi_width: i32,
    bi_height: i32,
    bi_planes: u16,
    bi_bit_count: u16,
    bi_compression: Dword,
    bi_size_image: Dword,
    bi_x_pels_per_meter: i32,
    bi_y_pels_per_meter: i32,
    bi_clr_used: Dword,
    bi_clr_important: Dword,
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemFirmwareTable(
        firmware_table_provider_signature: u32,
        firmware_table_id: u32,
        p_firmware_table_buffer: *mut c_void,
        buffer_size: u32,
    ) -> u32;
    fn GetSystemPowerStatus(lp_system_power_status: *mut SystemPowerStatus) -> Bool;
    fn OpenProcess(dw_desired_access: Dword, b_inherit_handle: Bool, dw_process_id: Dword) -> Handle;
    fn CloseHandle(h_object: Handle) -> Bool;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn EnumWindows(
        lp_enum_func: unsafe extern "system" fn(Hwnd, isize) -> Bool,
        l_param: isize,
    ) -> Bool;
    fn IsWindowVisible(hwnd: Hwnd) -> Bool;
    fn GetWindowTextLengthW(hwnd: Hwnd) -> i32;
    fn GetWindowTextW(hwnd: Hwnd, lp_string: *mut u16, n_max_count: i32) -> i32;
    fn GetWindowThreadProcessId(hwnd: Hwnd, lpdw_process_id: *mut Dword) -> Dword;
    fn GetIconInfo(h_icon: Hicon, piconinfo: *mut IconInfo) -> Bool;
    fn DestroyIcon(h_icon: Hicon) -> Bool;
    fn GetDC(hwnd: Hwnd) -> Hdc;
    fn ReleaseDC(hwnd: Hwnd, hdc: Hdc) -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn GetDIBits(
        hdc: Hdc,
        hbm: Hbitmap,
        start: u32,
        c_lines: u32,
        lpv_bits: *mut c_void,
        lpbmi: *mut BitmapInfoHeader,
        usage: u32,
    ) -> i32;
    fn DeleteObject(ho: Handle) -> Bool;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn ExtractIconExW(
        lpsz_file: *const u16,
        n_icon_index: i32,
        phicon_large: *mut Hicon,
        phicon_small: *mut Hicon,
        n_icons: u32,
    ) -> u32;
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process_handle: Handle,
        process_information_class: u32,
        process_information: *mut c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

// ---------------------------------------------------------------------------
// 1. Hardware RAM Specs Reader (SMBIOS Type 17)
// ---------------------------------------------------------------------------

fn smbios_string(data: &[u8], str_table_offset: usize, index: u8) -> String {
    if index == 0 || str_table_offset >= data.len() {
        return String::new();
    }
    let mut cur = str_table_offset;
    let mut idx = 1u8;
    while cur < data.len() && data[cur] != 0 {
        let start = cur;
        while cur < data.len() && data[cur] != 0 {
            cur += 1;
        }
        if idx == index {
            return String::from_utf8_lossy(&data[start..cur]).trim().to_string();
        }
        idx = idx.saturating_add(1);
        cur += 1;
    }
    String::new()
}

pub fn query_ram_hardware_specs() -> RamHardwareSpecs {
    unsafe {
        let needed = GetSystemFirmwareTable(RSMB_SIGNATURE, 0, null_mut(), 0);
        if needed < 16 || needed > 4 * 1024 * 1024 {
            return RamHardwareSpecs::default();
        }
        let mut buf = vec![0u8; needed as usize];
        let written = GetSystemFirmwareTable(
            RSMB_SIGNATURE,
            0,
            buf.as_mut_ptr().cast::<c_void>(),
            needed,
        );
        if written < 16 {
            return RamHardwareSpecs::default();
        }

        // RawSMBIOSData header is 8 bytes
        let data = &buf[8..written as usize];
        let mut i = 0usize;
        let mut total_slots = 0u32;
        let mut used_slots = 0u32;
        let mut speed_mts = 0u32;
        let mut configured_speed_mts = 0u32;
        let mut voltage_mv = 0u32;
        let mut data_width_bits = 0u16;
        let mut total_width_bits = 0u16;
        let mut rank = 0u8;
        let mut part_number = String::new();
        let mut mem_type = String::new();
        let mut form_factor = String::new();
        let mut manufacturer = String::new();

        while i + 4 <= data.len() {
            let stype = data[i];
            let slen = data[i + 1] as usize;
            if slen < 4 || i + slen > data.len() {
                break;
            }
            let str_table = i + slen;

            if stype == 17 && slen >= 0x1B {
                total_slots += 1;
                let size_word = u16::from_le_bytes([data[i + 0x0C], data[i + 0x0D]]);
                let ext_size = if slen >= 0x20 {
                    u32::from_le_bytes([
                        data[i + 0x1C],
                        data[i + 0x1D],
                        data[i + 0x1E],
                        data[i + 0x1F],
                    ])
                } else {
                    0
                };
                let populated = (size_word != 0 && size_word != 0xFFFF) || ext_size > 0;
                if populated {
                    used_slots += 1;
                    if form_factor.is_empty() {
                        form_factor = match data[i + 0x0E] {
                            0x09 => "DIMM",
                            0x0D => "SODIMM",
                            0x0F => "Soldered",
                            _ => "DIMM",
                        }
                        .to_string();
                    }
                    if mem_type.is_empty() {
                        mem_type = match data[i + 0x12] {
                            0x18 => "DDR3",
                            0x1A => "DDR4",
                            0x1C => "LPDDR3",
                            0x1D | 0x1E => "LPDDR4",
                            0x22 => "DDR5",
                            0x23 => "LPDDR5",
                            _ => "DDR",
                        }
                        .to_string();
                    }
                    let raw_speed = u16::from_le_bytes([data[i + 0x15], data[i + 0x16]]) as u32;
                    let cfg_speed = if slen >= 0x22 {
                        u16::from_le_bytes([data[i + 0x20], data[i + 0x21]]) as u32
                    } else {
                        0
                    };
                    if raw_speed > 0 && raw_speed < 20_000 && raw_speed > speed_mts {
                        speed_mts = raw_speed;
                    }
                    if cfg_speed > 0 && cfg_speed < 20_000 && cfg_speed > configured_speed_mts {
                        configured_speed_mts = cfg_speed;
                    }
                    if slen >= 0x28 {
                        let v = u16::from_le_bytes([data[i + 0x26], data[i + 0x27]]) as u32;
                        if (500..=2500).contains(&v) && voltage_mv == 0 {
                            voltage_mv = v;
                        }
                    }
                    let tw = u16::from_le_bytes([data[i + 0x08], data[i + 0x09]]);
                    let dw = u16::from_le_bytes([data[i + 0x0A], data[i + 0x0B]]);
                    if dw > 0 && dw != 0xFFFF && data_width_bits == 0 {
                        data_width_bits = dw;
                    }
                    if tw > 0 && tw != 0xFFFF && total_width_bits == 0 {
                        total_width_bits = tw;
                    }
                    if slen >= 0x1C && rank == 0 {
                        rank = data[i + 0x1B] & 0x0F;
                    }
                    if part_number.is_empty() && slen >= 0x1B {
                        let pn = smbios_string(data, str_table, data[i + 0x1A]);
                        if !pn.is_empty() && !pn.eq_ignore_ascii_case("unknown") {
                            part_number = pn;
                        }
                    }
                    if manufacturer.is_empty() {
                        let m = smbios_string(data, str_table, data[i + 0x17]);
                        if !m.is_empty() && !m.eq_ignore_ascii_case("unknown") {
                            manufacturer = m;
                        }
                    }
                }
            }

            // Advance past double-null terminated string table
            let mut next = str_table;
            while next + 1 < data.len() {
                if data[next] == 0 && data[next + 1] == 0 {
                    next += 2;
                    break;
                }
                next += 1;
            }
            if next <= i {
                break;
            }
            i = next;
        }

        if total_slots == 0 {
            return RamHardwareSpecs::default();
        }
        let channel_mode = match used_slots {
            0 => "Unknown",
            1 => "Single Channel",
            2 | 3 => "Dual Channel",
            _ => "Quad Channel",
        }
        .to_string();

        let effective_speed = if configured_speed_mts > 0 {
            configured_speed_mts
        } else {
            speed_mts
        };
        let xmp_active = (configured_speed_mts > speed_mts && speed_mts > 0)
            || voltage_mv >= 1300
            || (mem_type == "DDR4" && effective_speed > 3200)
            || (mem_type == "DDR5" && effective_speed > 5600);
        let ecc_supported = total_width_bits > data_width_bits && data_width_bits > 0;

        RamHardwareSpecs {
            available: true,
            memory_type: if mem_type.is_empty() {
                "DDR".to_string()
            } else {
                mem_type
            },
            speed_mts: effective_speed,
            configured_speed_mts,
            xmp_active,
            voltage_mv,
            data_width_bits,
            total_width_bits,
            ecc_supported,
            part_number,
            rank,
            total_slots,
            used_slots,
            channel_mode,
            form_factor: if form_factor.is_empty() {
                "DIMM".to_string()
            } else {
                form_factor
            },
            manufacturer,
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Battery-Aware Laptop Status
// ---------------------------------------------------------------------------

pub fn query_battery_status() -> BatteryStatus {
    unsafe {
        let mut sps: SystemPowerStatus = zeroed();
        if GetSystemPowerStatus(&mut sps) == 0 {
            return BatteryStatus::default();
        }
        let has_battery = (sps.battery_flag & 128) == 0 && sps.battery_flag != 255;
        BatteryStatus {
            has_battery,
            on_ac: sps.ac_line_status == 1 || !has_battery,
            percent: if sps.battery_life_percent <= 100 {
                sps.battery_life_percent
            } else {
                100
            },
            charging: (sps.battery_flag & 8) != 0,
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Visible Window Titles per PID (EnumWindows)
// ---------------------------------------------------------------------------

unsafe extern "system" fn enum_win_cb(hwnd: Hwnd, l_param: isize) -> Bool {
    unsafe {
        if IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 || len > 256 {
            return 1;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == 0 {
            return 1;
        }
        let mut buf = vec![0u16; (len + 1) as usize];
        let copied = GetWindowTextW(hwnd, buf.as_mut_ptr(), len + 1);
        if copied > 0 {
            let title = String::from_utf16_lossy(&buf[..copied as usize])
                .trim()
                .to_string();
            if !title.is_empty() {
                let map = &mut *(l_param as *mut HashMap<u32, String>);
                map.entry(pid).or_insert(title);
            }
        }
        1
    }
}

pub fn collect_window_titles() -> HashMap<u32, String> {
    let mut map: HashMap<u32, String> = HashMap::new();
    unsafe {
        let ptr = (&raw mut map) as isize;
        EnumWindows(enum_win_cb, ptr);
    }
    map
}

// ---------------------------------------------------------------------------
// 4. Native App Icon Extractor -> Cached 16x16 BMP Base64 Data URI
// ---------------------------------------------------------------------------

fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn extract_exe_icon_uncached(exe_path: &str) -> String {
    if exe_path.is_empty() {
        return String::new();
    }
    let wpath = to_wide_null(exe_path);
    unsafe {
        let mut hsmall: Hicon = null_mut();
        let count = ExtractIconExW(wpath.as_ptr(), 0, null_mut(), &mut hsmall, 1);
        if count == 0 || hsmall.is_null() {
            return String::new();
        }
        let mut ii: IconInfo = zeroed();
        let got_info = GetIconInfo(hsmall, &mut ii) != 0;
        if !got_info || ii.hbm_color.is_null() {
            if !ii.hbm_mask.is_null() {
                DeleteObject(ii.hbm_mask);
            }
            DestroyIcon(hsmall);
            return String::new();
        }

        const W: i32 = 16;
        const H: i32 = 16;
        let mut bmi = BitmapInfoHeader {
            bi_size: size_of::<BitmapInfoHeader>() as Dword,
            bi_width: W,
            bi_height: H, // bottom-up standard BMP
            bi_planes: 1,
            bi_bit_count: 32,
            bi_compression: 0,
            bi_size_image: (W * H * 4) as Dword,
            bi_x_pels_per_meter: 0,
            bi_y_pels_per_meter: 0,
            bi_clr_used: 0,
            bi_clr_important: 0,
        };
        let mut pixels = vec![0u8; (W * H * 4) as usize];
        let hdc = GetDC(null_mut());
        let lines = GetDIBits(
            hdc,
            ii.hbm_color,
            0,
            H as u32,
            pixels.as_mut_ptr().cast::<c_void>(),
            &mut bmi,
            DIB_RGB_COLORS,
        );
        ReleaseDC(null_mut(), hdc);
        DeleteObject(ii.hbm_color);
        if !ii.hbm_mask.is_null() {
            DeleteObject(ii.hbm_mask);
        }
        DestroyIcon(hsmall);

        if lines == 0 {
            return String::new();
        }

        // Build 14-byte BITMAPFILEHEADER + 40-byte BITMAPINFOHEADER + 1024-byte BGRA pixels
        let file_size = 54u32 + pixels.len() as u32;
        let mut bmp = Vec::with_capacity(file_size as usize);
        bmp.extend_from_slice(b"BM");
        bmp.extend_from_slice(&file_size.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&54u32.to_le_bytes());
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.extend_from_slice(&W.to_le_bytes());
        bmp.extend_from_slice(&H.to_le_bytes());
        bmp.extend_from_slice(&1u16.to_le_bytes());
        bmp.extend_from_slice(&32u16.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&(pixels.len() as u32).to_le_bytes());
        bmp.extend_from_slice(&0i32.to_le_bytes());
        bmp.extend_from_slice(&0i32.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&pixels);

        format!("data:image/bmp;base64,{}", b64_encode(&bmp))
    }
}

pub fn get_cached_exe_icon(exe_path: &str) -> String {
    if exe_path.is_empty() {
        return String::new();
    }
    static ICON_CACHE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    let cache = ICON_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(val) = guard.get(exe_path)
    {
        return val.clone();
    }
    let extracted = extract_exe_icon_uncached(exe_path);
    if let Ok(mut guard) = cache.lock() {
        if guard.len() > 256 {
            guard.clear();
        }
        guard.insert(exe_path.to_string(), extracted.clone());
    }
    extracted
}

// ---------------------------------------------------------------------------
// 5. Process Command Line via NtQueryInformationProcess(60) for Browser Sniper
// ---------------------------------------------------------------------------

pub fn query_process_command_line(pid: u32) -> Option<String> {
    unsafe {
        let hproc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if hproc.is_null() {
            return None;
        }
        let mut buf = vec![0u8; 4096];
        let mut ret = 0u32;
        let st = NtQueryInformationProcess(
            hproc,
            PROCESS_COMMAND_LINE_INFO,
            buf.as_mut_ptr().cast::<c_void>(),
            buf.len() as u32,
            &mut ret,
        );
        CloseHandle(hproc);
        if st != 0 || ret < size_of::<UnicodeString>() as u32 {
            return None;
        }
        let us = &*(buf.as_ptr().cast::<UnicodeString>());
        if us.buffer.is_null() || us.length == 0 {
            return None;
        }
        let chars = (us.length / 2) as usize;
        let slice = std::slice::from_raw_parts(us.buffer, chars);
        Some(String::from_utf16_lossy(slice))
    }
}

// ---------------------------------------------------------------------------
// 6. Live Memory Benchmark (32 MB Read / Write / Copy + Pointer-Chase Latency)
// ---------------------------------------------------------------------------

pub fn run_ram_benchmark() -> MemoryBenchmarkResult {
    const BUFFER_MB: u32 = 32;
    const COUNT: usize = (BUFFER_MB as usize * 1024 * 1024) / size_of::<u64>();
    const BYTES_F64: f64 = (BUFFER_MB as f64) * 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;

    let total_start = Instant::now();
    let mut src = vec![0u64; COUNT];
    let mut dst = vec![0u64; COUNT];

    // Write benchmark (2 passes)
    let t_write = Instant::now();
    for pass in 0..2u64 {
        for (i, slot) in src.iter_mut().enumerate() {
            *slot = (i as u64).wrapping_mul(6364136223846793005).wrapping_add(pass);
        }
    }
    black_box(&src);
    let write_secs = t_write.elapsed().as_secs_f64().max(1e-6);
    let write_gb_s = ((BYTES_F64 * 2.0) / GB) / write_secs;

    // Read benchmark (3 passes)
    let t_read = Instant::now();
    let mut acc = 0u64;
    for _ in 0..3 {
        for chunk in src.chunks_exact(8) {
            acc = acc
                .wrapping_add(chunk[0])
                .wrapping_add(chunk[1])
                .wrapping_add(chunk[2])
                .wrapping_add(chunk[3])
                .wrapping_add(chunk[4])
                .wrapping_add(chunk[5])
                .wrapping_add(chunk[6])
                .wrapping_add(chunk[7]);
        }
    }
    black_box(acc);
    let read_secs = t_read.elapsed().as_secs_f64().max(1e-6);
    let read_gb_s = ((BYTES_F64 * 3.0) / GB) / read_secs;

    // Copy benchmark (2 passes)
    let t_copy = Instant::now();
    for _ in 0..2 {
        dst.copy_from_slice(&src);
        black_box(&dst);
    }
    let copy_secs = t_copy.elapsed().as_secs_f64().max(1e-6);
    let copy_gb_s = ((BYTES_F64 * 2.0) / GB) / copy_secs;

    // Random pointer-chase latency (cache-line strided 64B = 8 u64s)
    const STRIDE: usize = 8;
    const NODES: usize = COUNT / STRIDE;
    let mut idx = 0usize;
    let mut rng = 0x9E37_79B9_7F4A_7C15u64;
    for n in 0..NODES {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let next = ((rng >> 33) as usize) % NODES;
        src[n * STRIDE] = (next * STRIDE) as u64;
    }
    const HOPS: usize = 400_000;
    let t_lat = Instant::now();
    for _ in 0..HOPS {
        idx = src[idx] as usize;
    }
    black_box(idx);
    let latency_ns = (t_lat.elapsed().as_nanos() as f64) / (HOPS as f64);

    MemoryBenchmarkResult {
        read_gb_s: (read_gb_s * 10.0).round() / 10.0,
        write_gb_s: (write_gb_s * 10.0).round() / 10.0,
        copy_gb_s: (copy_gb_s * 10.0).round() / 10.0,
        latency_ns: (latency_ns * 10.0).round() / 10.0,
        buffer_mb: BUFFER_MB,
        elapsed_ms: total_start.elapsed().as_millis() as u64,
    }
}
