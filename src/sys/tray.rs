//! Native Win32 System Tray icon & context menu (Shell_NotifyIconW).
//! Zero external crates; runs on a dedicated hidden message-window thread.

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicIsize, Ordering};

use crate::sys::win32::to_wide_null;

type Handle = *mut c_void;
type Hwnd = *mut c_void;
type Hinstance = *mut c_void;
type Hicon = *mut c_void;
type Hmenu = *mut c_void;
type Bool = i32;
type Uint = u32;
type Lresult = isize;

const WM_USER: Uint = 0x0400;
const WM_TRAYICON: Uint = WM_USER + 1;
const WM_SHOW_EXISTING: Uint = WM_USER + 2;
const WM_COMMAND: Uint = 0x0111;
const WM_POWERBROADCAST: Uint = 0x0218;
const PBT_APMRESUMESUSPEND: usize = 0x0007;
const PBT_APMRESUMEAUTOMATIC: usize = 0x0012;
const WM_DESTROY: Uint = 0x0002;
const WM_LBUTTONUP: isize = 0x0202;
const WM_LBUTTONDBLCLK: isize = 0x0203;
const WM_RBUTTONUP: isize = 0x0205;

const ERROR_ALREADY_EXISTS: u32 = 183;
const ASFW_ANY: u32 = 0xFFFF_FFFF;
const MSGFLT_ALLOW: u32 = 1;
const TRAY_WINDOW_CLASS: &str = "RAMForgeTrayWindow";
const SINGLE_INSTANCE_MUTEX: &str = "Local\\RAMForge_SingleInstance_dbarya_v1";

const NIM_ADD: u32 = 0x0000_0000;
const NIM_MODIFY: u32 = 0x0000_0001;
const NIM_DELETE: u32 = 0x0000_0002;
const NIF_MESSAGE: u32 = 0x0000_0001;
const NIF_ICON: u32 = 0x0000_0002;
const NIF_TIP: u32 = 0x0000_0004;
const NIF_INFO: u32 = 0x0000_0010;
const NIIF_INFO: u32 = 0x0000_0001;

const MF_STRING: Uint = 0x0000_0000;
const MF_SEPARATOR: Uint = 0x0000_0800;
const TPM_BOTTOMALIGN: Uint = 0x0020;
const TPM_LEFTALIGN: Uint = 0x0000;

const IDI_APPLICATION: *const u16 = 32512 as *const u16;
const IDI_APP_RESOURCE: *const u16 = 1 as *const u16;
const WM_SETICON: Uint = 0x0080;
const ICON_SMALL: usize = 0;
const ICON_BIG: usize = 1;
const IMAGE_ICON: Uint = 1;
const LR_DEFAULTCOLOR: Uint = 0x0000;

const CMD_OPEN: usize = 1001;
const CMD_CLEAN: usize = 1002;
const CMD_BOOST: usize = 1003;
const CMD_EXIT: usize = 1004;

#[derive(Debug, Clone, Copy)]
pub enum TrayCommand {
    Open,
    SmartClean,
    GameBoost,
    WakeResume,
    Exit,
}

static TRAY_CALLBACK: OnceLock<Box<dyn Fn(TrayCommand) + Send + Sync>> = OnceLock::new();
static TRAY_HWND: AtomicIsize = AtomicIsize::new(0);
static WM_TASKBAR_CREATED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static LIVE_TRAY_HICON: AtomicIsize = AtomicIsize::new(0);
static LAST_TRAY_BUCKET: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

#[repr(C)]
struct BitmapInfoHeader {
    bi_size: u32,
    bi_width: i32,
    bi_height: i32,
    bi_planes: u16,
    bi_bit_count: u16,
    bi_compression: u32,
    bi_size_image: u32,
    bi_x_pels_per_meter: i32,
    bi_y_pels_per_meter: i32,
    bi_clr_used: u32,
    bi_clr_important: u32,
}

#[repr(C)]
struct IconInfo {
    f_icon: Bool,
    x_hotspot: u32,
    y_hotspot: u32,
    hbm_mask: Handle,
    hbm_color: Handle,
}

/// 3x5 tiny crisp pixel font for digits 0..9 rendered directly on 16x16 tray icon.
const DIGIT_3X5: [[u8; 5]; 10] = [
    [0b111, 0b101, 0b101, 0b101, 0b111], // 0
    [0b010, 0b110, 0b010, 0b010, 0b111], // 1
    [0b111, 0b001, 0b111, 0b100, 0b111], // 2
    [0b111, 0b001, 0b111, 0b001, 0b111], // 3
    [0b101, 0b101, 0b111, 0b001, 0b001], // 4
    [0b111, 0b100, 0b111, 0b001, 0b111], // 5
    [0b111, 0b100, 0b111, 0b101, 0b111], // 6
    [0b111, 0b001, 0b001, 0b010, 0b010], // 7
    [0b111, 0b101, 0b111, 0b101, 0b111], // 8
    [0b111, 0b101, 0b111, 0b001, 0b111], // 9
];

unsafe fn create_live_ram_hicon(ram_pct: u8) -> Hicon {
    const W: i32 = 16;
    const H: i32 = 16;
    unsafe {
        let mut bi: BitmapInfoHeader = zeroed();
        bi.bi_size = size_of::<BitmapInfoHeader>() as u32;
        bi.bi_width = W;
        bi.bi_height = -H; // top-down BGRA
        bi.bi_planes = 1;
        bi.bi_bit_count = 32;
        bi.bi_compression = 0; // BI_RGB

        let mut bits: *mut c_void = null_mut();
        let hdc = GetDC(null_mut());
        let hbm_color = CreateDIBSection(hdc, &bi, 0, &mut bits, null_mut(), 0);
        let hbm_mask = CreateBitmap(W, H, 1, 1, null());
        let _ = ReleaseDC(null_mut(), hdc);
        if hbm_color.is_null() || bits.is_null() || hbm_mask.is_null() {
            if !hbm_color.is_null() {
                DeleteObject(hbm_color);
            }
            if !hbm_mask.is_null() {
                DeleteObject(hbm_mask);
            }
            return null_mut();
        }

        let px = std::slice::from_raw_parts_mut(bits as *mut u32, (W * H) as usize);
        let pct = ram_pct.min(99);

        // Color palette (BGRA): Emerald <75%, Amber 75..88%, Crimson >=88%
        let (accent, bg) = if pct >= 88 {
            (0xFF_38_38_EFu32, 0xE8_1C_14_2Bu32)
        } else if pct >= 75 {
            (0xFF_0B_9E_F5u32, 0xE8_18_20_28u32)
        } else {
            (0xFF_81_B9_10u32, 0xE8_14_20_1Cu32)
        };
        let fg = 0xFF_FF_FF_FFu32;
        let bar_bg = 0xFF_38_38_38u32;

        // Fill rounded dark tile
        for y in 0..H {
            for x in 0..W {
                let corner = (x == 0 || x == W - 1) && (y == 0 || y == H - 1);
                px[(y * W + x) as usize] = if corner { 0x00_00_00_00 } else { bg };
            }
        }

        // Draw 2-digit percentage (rows 2..7)
        let tens = (pct / 10) as usize;
        let ones = (pct % 10) as usize;
        let mut draw_digit = |d: usize, ox: i32, oy: i32| {
            let glyph = DIGIT_3X5[d.min(9)];
            for (ry, row_bits) in glyph.iter().enumerate() {
                for rx in 0..3 {
                    if (row_bits >> (2 - rx)) & 1 != 0 {
                        let gx = ox + rx;
                        let gy = oy + ry as i32;
                        if (0..W).contains(&gx) && (0..H).contains(&gy) {
                            px[(gy * W + gx) as usize] = fg;
                        }
                    }
                }
            }
        };
        if tens > 0 {
            draw_digit(tens, 4, 2);
            draw_digit(ones, 9, 2);
        } else {
            draw_digit(ones, 6, 2);
        }

        // Draw live bottom meter bar (rows 11..14, cols 2..14)
        let bar_w = 12i32;
        let fill_w = ((pct as i32 * bar_w + 50) / 100).clamp(1, bar_w);
        for y in 11..14 {
            for x in 2..(2 + bar_w) {
                let color = if x - 2 < fill_w { accent } else { bar_bg };
                px[(y * W + x) as usize] = color;
            }
        }

        let ii = IconInfo {
            f_icon: 1,
            x_hotspot: 0,
            y_hotspot: 0,
            hbm_mask,
            hbm_color,
        };
        let hicon = CreateIconIndirect(&ii);
        DeleteObject(hbm_color);
        DeleteObject(hbm_mask);
        hicon
    }
}

/// Updates the System Tray icon with a live crisp RAM% meter and tooltip.
pub fn update_tray_live_meter(ram_pct: f64, tip: &str, enable_live_icon: bool) {
    let raw = TRAY_HWND.load(Ordering::Relaxed);
    if raw == 0 {
        return;
    }
    let pct_u8 = ram_pct.round().clamp(0.0, 99.0) as u8;
    unsafe {
        let mut nid: NotifyIconDataW = zeroed();
        nid.cb_size = size_of::<NotifyIconDataW>() as u32;
        nid.h_wnd = raw as Hwnd;
        nid.u_id = 1;
        nid.u_flags = NIF_TIP;
        let wide = to_wide_null(tip);
        let copy_len = wide.len().min(nid.sz_tip.len() - 1);
        nid.sz_tip[..copy_len].copy_from_slice(&wide[..copy_len]);

        let bucket = if enable_live_icon { pct_u8 as i32 } else { -2 };
        let prev_bucket = LAST_TRAY_BUCKET.swap(bucket, Ordering::Relaxed);
        if bucket != prev_bucket {
            if enable_live_icon {
                let new_icon = create_live_ram_hicon(pct_u8);
                if !new_icon.is_null() {
                    nid.u_flags |= NIF_ICON;
                    nid.h_icon = new_icon;
                    let old = LIVE_TRAY_HICON.swap(new_icon as isize, Ordering::Relaxed);
                    if Shell_NotifyIconW(NIM_MODIFY, &nid) == 0 {
                        add_or_refresh_tray_icon(raw as Hwnd, tip, None);
                    }
                    if old != 0 {
                        DestroyIcon(old as Hicon);
                    }
                    return;
                }
            } else {
                let hinst = GetModuleHandleW(null());
                nid.u_flags |= NIF_ICON;
                nid.h_icon = load_tray_icon(hinst);
                let old = LIVE_TRAY_HICON.swap(0, Ordering::Relaxed);
                let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
                if old != 0 {
                    DestroyIcon(old as Hicon);
                }
                return;
            }
        }

        if Shell_NotifyIconW(NIM_MODIFY, &nid) == 0 {
            add_or_refresh_tray_icon(raw as Hwnd, tip, None);
        }
    }
}

unsafe fn add_or_refresh_tray_icon(hwnd: Hwnd, tip: &str, balloon: Option<(&str, &str)>) {
    unsafe {
        let hinst = GetModuleHandleW(null());
        let mut nid: NotifyIconDataW = zeroed();
        nid.cb_size = size_of::<NotifyIconDataW>() as u32;
        nid.h_wnd = hwnd;
        nid.u_id = 1;
        nid.u_flags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.u_callback_message = WM_TRAYICON;
        nid.h_icon = load_tray_icon(hinst);
        let wide = to_wide_null(tip);
        let copy_len = wide.len().min(nid.sz_tip.len() - 1);
        nid.sz_tip[..copy_len].copy_from_slice(&wide[..copy_len]);

        if let Some((title, body)) = balloon {
            nid.u_flags |= NIF_INFO;
            nid.dw_info_flags = NIIF_INFO;
            let wt = to_wide_null(title);
            let wb = to_wide_null(body);
            let tl = wt.len().min(nid.sz_info_title.len() - 1);
            let bl = wb.len().min(nid.sz_info.len() - 1);
            nid.sz_info_title[..tl].copy_from_slice(&wt[..tl]);
            nid.sz_info[..bl].copy_from_slice(&wb[..bl]);
        }

        if Shell_NotifyIconW(NIM_MODIFY, &nid) == 0 {
            let _ = Shell_NotifyIconW(NIM_ADD, &nid);
        }
    }
}

/// Ensures the tray icon exists and shows a brief notification when minimizing to tray.
pub fn notify_minimized_to_tray() {
    let raw = TRAY_HWND.load(Ordering::Relaxed);
    if raw == 0 {
        return;
    }
    unsafe {
        add_or_refresh_tray_icon(
            raw as Hwnd,
            "RAMForge — Running in System Tray (click to open)",
            Some((
                "RAMForge minimized to tray",
                "Still monitoring RAM in background. Click the tray icon or reopen RAMForge.exe to restore.",
            )),
        );
    }
}

/// Updates the live System Tray hover tooltip telemetry (truncated safely to 127 UTF-16 chars).
pub fn update_tray_tooltip(tip: &str) {
    let raw = TRAY_HWND.load(Ordering::Relaxed);
    if raw == 0 {
        return;
    }
    unsafe {
        let mut nid: NotifyIconDataW = zeroed();
        nid.cb_size = size_of::<NotifyIconDataW>() as u32;
        nid.h_wnd = raw as Hwnd;
        nid.u_id = 1;
        nid.u_flags = NIF_TIP;
        let wide = to_wide_null(tip);
        let copy_len = wide.len().min(nid.sz_tip.len() - 1);
        nid.sz_tip[..copy_len].copy_from_slice(&wide[..copy_len]);
        if Shell_NotifyIconW(NIM_MODIFY, &nid) == 0 {
            add_or_refresh_tray_icon(raw as Hwnd, tip, None);
        }
    }
}

#[repr(C)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
struct Msg {
    hwnd: Hwnd,
    message: Uint,
    w_param: usize,
    l_param: isize,
    time: u32,
    pt: Point,
}

#[repr(C)]
struct WndClassW {
    style: Uint,
    lpfn_wnd_proc: unsafe extern "system" fn(Hwnd, Uint, usize, isize) -> Lresult,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: Hinstance,
    h_icon: Hicon,
    h_cursor: Handle,
    hbr_background: Handle,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
}

#[repr(C)]
struct NotifyIconDataW {
    cb_size: u32,
    h_wnd: Hwnd,
    u_id: u32,
    u_flags: u32,
    u_callback_message: u32,
    h_icon: Hicon,
    sz_tip: [u16; 128],
    dw_state: u32,
    dw_state_mask: u32,
    sz_info: [u16; 256],
    u_version: u32,
    sz_info_title: [u16; 64],
    dw_info_flags: u32,
    guid_item: [u8; 16],
    h_balloon_icon: Hicon,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(lp_module_name: *const u16) -> Hinstance;
    fn CreateMutexW(
        lp_mutex_attributes: *const c_void,
        b_initial_owner: Bool,
        lp_name: *const u16,
    ) -> Handle;
    fn GetLastError() -> u32;
    fn CloseHandle(h_object: Handle) -> Bool;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn RegisterClassW(lp_wnd_class: *const WndClassW) -> u16;
    fn RegisterWindowMessageW(lp_string: *const u16) -> Uint;
    fn CreateWindowExW(
        dw_ex_style: u32,
        lp_class_name: *const u16,
        lp_window_name: *const u16,
        dw_style: u32,
        x: i32,
        y: i32,
        n_width: i32,
        n_height: i32,
        h_wnd_parent: Hwnd,
        h_menu: Hmenu,
        h_instance: Hinstance,
        lp_param: *mut c_void,
    ) -> Hwnd;
    fn DefWindowProcW(hwnd: Hwnd, msg: Uint, w_param: usize, l_param: isize) -> Lresult;
    fn GetMessageW(lp_msg: *mut Msg, hwnd: Hwnd, min: Uint, max: Uint) -> Bool;
    fn TranslateMessage(lp_msg: *const Msg) -> Bool;
    fn DispatchMessageW(lp_msg: *const Msg) -> Lresult;
    fn PostQuitMessage(exit_code: i32);
    fn LoadIconW(h_instance: Hinstance, lp_icon_name: *const u16) -> Hicon;
    fn LoadImageW(
        h_inst: Hinstance,
        name: *const u16,
        img_type: Uint,
        cx: i32,
        cy: i32,
        fu_load: Uint,
    ) -> Handle;
    fn SendMessageW(hwnd: Hwnd, msg: Uint, w_param: usize, l_param: isize) -> Lresult;
    fn CreatePopupMenu() -> Hmenu;
    fn AppendMenuW(h_menu: Hmenu, u_flags: Uint, u_id_new_item: usize, lp_new_item: *const u16) -> Bool;
    fn TrackPopupMenu(
        h_menu: Hmenu,
        u_flags: Uint,
        x: i32,
        y: i32,
        n_reserved: i32,
        hwnd: Hwnd,
        prc_rect: *const c_void,
    ) -> Bool;
    fn DestroyMenu(h_menu: Hmenu) -> Bool;
    fn GetCursorPos(lp_point: *mut Point) -> Bool;
    fn SetForegroundWindow(hwnd: Hwnd) -> Bool;
    fn FindWindowW(lp_class_name: *const u16, lp_window_name: *const u16) -> Hwnd;
    fn PostMessageW(hwnd: Hwnd, msg: Uint, w_param: usize, l_param: isize) -> Bool;
    fn AllowSetForegroundWindow(dw_process_id: u32) -> Bool;
    fn ChangeWindowMessageFilterEx(
        hwnd: Hwnd,
        message: Uint,
        action: u32,
        p_change_filter_struct: *mut c_void,
    ) -> Bool;
    fn GetDC(hwnd: Hwnd) -> Handle;
    fn ReleaseDC(hwnd: Hwnd, hdc: Handle) -> i32;
    fn CreateIconIndirect(piconinfo: *const IconInfo) -> Hicon;
    fn DestroyIcon(hicon: Hicon) -> Bool;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateDIBSection(
        hdc: Handle,
        pbmi: *const BitmapInfoHeader,
        usage: u32,
        ppv_bits: *mut *mut c_void,
        h_section: Handle,
        offset: u32,
    ) -> Handle;
    fn CreateBitmap(
        n_width: i32,
        n_height: i32,
        n_planes: u32,
        n_bit_count: u32,
        lp_bits: *const c_void,
    ) -> Handle;
    fn DeleteObject(ho: Handle) -> Bool;
}

/// Holds the named OS mutex ensuring only one RAMForge process runs at a time.
pub struct SingleInstanceGuard(Handle);

// Mutex handle is only closed on drop; safe to move into the event loop closure.
unsafe impl Send for SingleInstanceGuard {}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Acquires the single-instance lock. If RAMForge is already running (including
/// minimized in the system tray), wakes and restores the existing window and
/// returns `None` so the second process exits cleanly.
pub fn acquire_single_instance() -> Option<SingleInstanceGuard> {
    acquire_single_instance_with_name(SINGLE_INSTANCE_MUTEX, true)
}

fn acquire_single_instance_with_name(mutex_name: &str, wake_existing: bool) -> Option<SingleInstanceGuard> {
    unsafe {
        let name_w = to_wide_null(mutex_name);
        let handle = CreateMutexW(null(), 0, name_w.as_ptr());
        if handle.is_null() {
            return None;
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            CloseHandle(handle);
            if wake_existing {
                wake_existing_instance();
            }
            return None;
        }
        Some(SingleInstanceGuard(handle))
    }
}

fn wake_existing_instance() {
    unsafe {
        AllowSetForegroundWindow(ASFW_ANY);
        let cls_w = to_wide_null(TRAY_WINDOW_CLASS);
        for _ in 0..8 {
            let hwnd = FindWindowW(cls_w.as_ptr(), null());
            if !hwnd.is_null() {
                PostMessageW(hwnd, WM_SHOW_EXISTING, 0, 0);
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(40));
        }
    }
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn Shell_NotifyIconW(dw_message: u32, lp_data: *const NotifyIconDataW) -> Bool;
}

fn emit(cmd: TrayCommand) {
    if let Some(cb) = TRAY_CALLBACK.get() {
        cb(cmd);
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: Hwnd,
    msg: Uint,
    w_param: usize,
    l_param: isize,
) -> Lresult {
    match msg {
        WM_TRAYICON => {
            if l_param == WM_LBUTTONUP || l_param == WM_LBUTTONDBLCLK {
                emit(TrayCommand::Open);
            } else if l_param == WM_RBUTTONUP {
                unsafe {
                    let hmenu = CreatePopupMenu();
                    if !hmenu.is_null() {
                        let m_open = to_wide_null("Open RAMForge");
                        let m_clean = to_wide_null("Optimize RAM (Smart Clean)");
                        let m_boost = to_wide_null("Game Boost");
                        let m_exit = to_wide_null("Exit RAMForge");
                        AppendMenuW(hmenu, MF_STRING, CMD_OPEN, m_open.as_ptr());
                        AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
                        AppendMenuW(hmenu, MF_STRING, CMD_CLEAN, m_clean.as_ptr());
                        AppendMenuW(hmenu, MF_STRING, CMD_BOOST, m_boost.as_ptr());
                        AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
                        AppendMenuW(hmenu, MF_STRING, CMD_EXIT, m_exit.as_ptr());

                        let mut pt = Point { x: 0, y: 0 };
                        GetCursorPos(&mut pt);
                        SetForegroundWindow(hwnd);
                        TrackPopupMenu(
                            hmenu,
                            TPM_BOTTOMALIGN | TPM_LEFTALIGN,
                            pt.x,
                            pt.y,
                            0,
                            hwnd,
                            null(),
                        );
                        DestroyMenu(hmenu);
                    }
                }
            }
            0
        }
        WM_SHOW_EXISTING => {
            emit(TrayCommand::Open);
            0
        }
        WM_POWERBROADCAST => {
            if w_param == PBT_APMRESUMEAUTOMATIC || w_param == PBT_APMRESUMESUSPEND {
                emit(TrayCommand::WakeResume);
            }
            1
        }
        WM_COMMAND => {
            match w_param & 0xFFFF {
                CMD_OPEN => emit(TrayCommand::Open),
                CMD_CLEAN => emit(TrayCommand::SmartClean),
                CMD_BOOST => emit(TrayCommand::GameBoost),
                CMD_EXIT => {
                    emit(TrayCommand::Exit);
                    unsafe {
                        let mut nid: NotifyIconDataW = zeroed();
                        nid.cb_size = size_of::<NotifyIconDataW>() as u32;
                        nid.h_wnd = hwnd;
                        nid.u_id = 1;
                        Shell_NotifyIconW(NIM_DELETE, &nid);
                        PostQuitMessage(0);
                    }
                }
                _ => {}
            }
            0
        }
        WM_DESTROY => {
            unsafe {
                let mut nid: NotifyIconDataW = zeroed();
                nid.cb_size = size_of::<NotifyIconDataW>() as u32;
                nid.h_wnd = hwnd;
                nid.u_id = 1;
                Shell_NotifyIconW(NIM_DELETE, &nid);
                PostQuitMessage(0);
            }
            0
        }
        _ => {
            let tb_msg = WM_TASKBAR_CREATED.load(Ordering::Relaxed);
            if tb_msg != 0 && msg == tb_msg {
                unsafe {
                    add_or_refresh_tray_icon(hwnd, "RAMForge — Kernel Memory Cleaner | by dbarya", None);
                }
                return 0;
            }
            unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
        }
    }
}

/// Applies the embedded RAMForge application icon (resource ID 1) to a Win32 window
/// so the titlebar, Taskbar, and Alt+Tab switcher all show the custom logo.
pub fn apply_window_app_icon(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    unsafe {
        let hinst = GetModuleHandleW(null());
        let small = LoadImageW(hinst, IDI_APP_RESOURCE, IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR);
        let big = LoadImageW(hinst, IDI_APP_RESOURCE, IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR);
        if !small.is_null() {
            SendMessageW(hwnd as Hwnd, WM_SETICON, ICON_SMALL, small as isize);
        }
        if !big.is_null() {
            SendMessageW(hwnd as Hwnd, WM_SETICON, ICON_BIG, big as isize);
        }
    }
}

fn load_tray_icon(hinst: Hinstance) -> Hicon {
    unsafe {
        let custom = LoadImageW(hinst, IDI_APP_RESOURCE, IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR);
        if !custom.is_null() {
            return custom;
        }
        let fallback = LoadIconW(hinst, IDI_APP_RESOURCE);
        if !fallback.is_null() {
            return fallback;
        }
        LoadIconW(null_mut(), IDI_APPLICATION)
    }
}

pub fn spawn_system_tray<F>(on_command: F)
where
    F: Fn(TrayCommand) + Send + Sync + 'static,
{
    let _ = TRAY_CALLBACK.set(Box::new(on_command));
    let _ = std::thread::Builder::new()
        .name("ramforge-tray".to_string())
        .spawn(|| unsafe {
            let hinst = GetModuleHandleW(null());
            let cls_name = to_wide_null(TRAY_WINDOW_CLASS);
            let wc = WndClassW {
                style: 0,
                lpfn_wnd_proc: tray_wnd_proc,
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: hinst,
                h_icon: null_mut(),
                h_cursor: null_mut(),
                hbr_background: null_mut(),
                lpsz_menu_name: null(),
                lpsz_class_name: cls_name.as_ptr(),
            };
            RegisterClassW(&wc);

            let hwnd = CreateWindowExW(
                0,
                cls_name.as_ptr(),
                cls_name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                hinst,
                null_mut(),
            );
            if hwnd.is_null() {
                return;
            }
            TRAY_HWND.store(hwnd as isize, Ordering::Relaxed);
            let tb_str = to_wide_null("TaskbarCreated");
            let tb_msg = RegisterWindowMessageW(tb_str.as_ptr());
            WM_TASKBAR_CREATED.store(tb_msg, Ordering::Relaxed);
            // Allow even non-elevated second launches to wake an elevated instance.
            ChangeWindowMessageFilterEx(hwnd, WM_SHOW_EXISTING, MSGFLT_ALLOW, null_mut());
            if tb_msg != 0 {
                ChangeWindowMessageFilterEx(hwnd, tb_msg, MSGFLT_ALLOW, null_mut());
            }

            for _ in 0..5 {
                let mut nid: NotifyIconDataW = zeroed();
                nid.cb_size = size_of::<NotifyIconDataW>() as u32;
                nid.h_wnd = hwnd;
                nid.u_id = 1;
                nid.u_flags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
                nid.u_callback_message = WM_TRAYICON;
                nid.h_icon = load_tray_icon(hinst);
                let tip = to_wide_null("RAMForge — Kernel Memory Cleaner | by dbarya");
                let copy_len = tip.len().min(nid.sz_tip.len() - 1);
                nid.sz_tip[..copy_len].copy_from_slice(&tip[..copy_len]);
                if Shell_NotifyIconW(NIM_ADD, &nid) != 0 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(250));
            }

            let mut msg: Msg = zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_instance_mutex_blocks_duplicate_until_dropped() {
        let name = format!("Local\\RAMForge_UnitTest_{}", std::process::id());
        let first = acquire_single_instance_with_name(&name, false);
        assert!(first.is_some(), "first instance should acquire mutex");

        let second = acquire_single_instance_with_name(&name, false);
        assert!(second.is_none(), "second instance must be rejected while first is alive");

        drop(first);

        let third = acquire_single_instance_with_name(&name, false);
        assert!(third.is_some(), "mutex should be acquirable again after drop");
    }
}
