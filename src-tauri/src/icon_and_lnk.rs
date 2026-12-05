use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use std::ffi::OsStr;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use windows::core::PCWSTR;
use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
use windows::Win32::Graphics::Gdi::{
    CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO,
    BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC,
};
use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
use windows::Win32::UI::Controls::{IImageList, ILD_TRANSPARENT};
use windows::Win32::UI::Shell::{
    SHGetFileInfoW, SHGetImageList, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON, SHGFI_SYSICONINDEX,
    SHIL_EXTRALARGE,
};
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};

#[derive(Debug, Clone)]
pub struct ResolvedApp {
    pub name: String,
    pub exe_path: String,
    pub args: String,
    pub working_dir: String,
    pub icon_base64: Option<String>,
}

pub fn strip_verbatim_prefix(p: &str) -> String {
    p.strip_prefix(r"\\?\").unwrap_or(p).to_string()
}

pub fn normalize_existing_path(p: &str) -> String {
    let trimmed = strip_verbatim_prefix(p.trim());
    if trimmed.is_empty() {
        return trimmed;
    }
    match std::fs::canonicalize(&trimmed) {
        Ok(canon) => strip_verbatim_prefix(&canon.to_string_lossy()),
        Err(_) => trimmed,
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    let mut wide: Vec<u16> = OsStr::new(s).encode_wide().collect();
    wide.push(0);
    wide
}

pub fn resolve_dropped_path(raw_path: &str) -> Result<ResolvedApp, String> {
    let clean = strip_verbatim_prefix(raw_path.trim());
    let path = Path::new(&clean);
    if !path.exists() {
        return Err(format!("文件不存在: {clean}"));
    }

    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let (name, exe_path, args, working_dir) = match ext.as_str() {
        "exe" => {
            let norm_exe = normalize_existing_path(&clean);
            let norm_path = Path::new(&norm_exe);
            let name = norm_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("Application")
                .to_string();
            let working_dir = norm_path
                .parent()
                .map(|p| normalize_existing_path(&p.to_string_lossy()))
                .unwrap_or_default();
            (name, norm_exe, String::new(), working_dir)
        }
        "lnk" => resolve_lnk_file(path)?,
        _ => {
            return Err(format!(
                "仅支持 .exe 可执行文件或 .lnk 快捷方式: {clean}"
            ))
        }
    };

    if !Path::new(&exe_path).exists() {
        return Err(format!("快捷方式指向的目标不存在: {exe_path}"));
    }

    let icon_base64 = extract_icon_base64(&exe_path);

    Ok(ResolvedApp {
        name,
        exe_path,
        args,
        working_dir,
        icon_base64,
    })
}

fn resolve_lnk_file(lnk_path: &Path) -> Result<(String, String, String, String), String> {
    let lnk = parselnk::Lnk::try_from(lnk_path)
        .map_err(|e| format!("解析 .lnk 快捷方式失败: {e:?}"))?;

    let lnk_dir = lnk_path.parent().unwrap_or_else(|| Path::new(""));

    let target_from_info = lnk
        .link_info
        .local_base_path
        .as_ref()
        .map(|s| strip_verbatim_prefix(s));

    let target_from_rel = lnk.string_data.relative_path.as_ref().map(|rel| {
        let joined: PathBuf = lnk_dir.join(rel);
        strip_verbatim_prefix(&joined.to_string_lossy())
    });

    let exe_path = target_from_info
        .filter(|p| !p.is_empty() && Path::new(p).exists())
        .or_else(|| target_from_rel.filter(|p| !p.is_empty()))
        .map(|p| normalize_existing_path(&p))
        .ok_or_else(|| "快捷方式未包含有效的本地可执行路径".to_string())?;

    let exe_ext = Path::new(&exe_path)
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if exe_ext != "exe" {
        return Err(format!("快捷方式目标不是 .exe 程序: {exe_path}"));
    }

    let name = lnk_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Shortcut")
        .to_string();

    let args = lnk
        .string_data
        .command_line_arguments
        .clone()
        .unwrap_or_default();

    let working_dir = lnk
        .string_data
        .working_dir
        .as_ref()
        .map(|p| normalize_existing_path(&p.to_string_lossy()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            Path::new(&exe_path)
                .parent()
                .map(|p| normalize_existing_path(&p.to_string_lossy()))
                .unwrap_or_default()
        });

    Ok((name, exe_path, args, working_dir))
}

/// Extracts a 48x48 transparent PNG icon (data URI) from a Windows executable.
pub fn extract_icon_base64(exe_path: &str) -> Option<String> {
    unsafe {
        let hr_init = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let should_uninit = hr_init.is_ok();
        if hr_init.is_err() && hr_init != RPC_E_CHANGED_MODE {
            return None;
        }

        let result = extract_icon_inner(exe_path);

        if should_uninit {
            CoUninitialize();
        }
        result
    }
}

unsafe fn extract_icon_inner(exe_path: &str) -> Option<String> {
    let wide_path = to_wide_null(exe_path);
    let mut shfi: SHFILEINFOW = zeroed();

    let res = SHGetFileInfoW(
        PCWSTR(wide_path.as_ptr()),
        FILE_ATTRIBUTE_NORMAL,
        Some(&mut shfi),
        size_of::<SHFILEINFOW>() as u32,
        SHGFI_SYSICONINDEX,
    );

    let mut hicon: HICON = HICON::default();
    if res != 0 {
        if let Ok(image_list) = SHGetImageList::<IImageList>(SHIL_EXTRALARGE as i32) {
            if let Ok(icon) = image_list.GetIcon(shfi.iIcon, ILD_TRANSPARENT.0) {
                hicon = icon;
            }
        }
    }

    if hicon.is_invalid() || hicon.0.is_null() {
        let mut shfi_fb: SHFILEINFOW = zeroed();
        let fb = SHGetFileInfoW(
            PCWSTR(wide_path.as_ptr()),
            FILE_ATTRIBUTE_NORMAL,
            Some(&mut shfi_fb),
            size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        );
        if fb == 0 || shfi_fb.hIcon.is_invalid() {
            return None;
        }
        hicon = shfi_fb.hIcon;
    }

    let png_bytes = hicon_to_png(hicon);
    let _ = DestroyIcon(hicon);
    png_bytes.map(|bytes| format!("data:image/png;base64,{}", STANDARD.encode(bytes)))
}

unsafe fn read_bitmap_bgra(hdc: HDC, hbm: HBITMAP, width: i32, height: i32) -> Option<Vec<u8>> {
    let mut bmi: BITMAPINFO = zeroed();
    bmi.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
    bmi.bmiHeader.biWidth = width;
    // Negative height requests top-down pixel order directly.
    bmi.bmiHeader.biHeight = -height;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB.0;

    let mut pixels = vec![0u8; (width as usize) * (height as usize) * 4];
    let rows = GetDIBits(
        hdc,
        hbm,
        0,
        height as u32,
        Some(pixels.as_mut_ptr() as *mut core::ffi::c_void),
        &mut bmi,
        DIB_RGB_COLORS,
    );
    if rows == 0 {
        None
    } else {
        Some(pixels)
    }
}

unsafe fn hicon_to_png(hicon: HICON) -> Option<Vec<u8>> {
    let mut icon_info: ICONINFO = zeroed();
    if GetIconInfo(hicon, &mut icon_info).is_err() {
        return None;
    }

    let result = (|| -> Option<Vec<u8>> {
        if icon_info.hbmColor.is_invalid() || icon_info.hbmColor.0.is_null() {
            return None;
        }

        let mut bmp: BITMAP = zeroed();
        if GetObjectW(
            icon_info.hbmColor,
            size_of::<BITMAP>() as i32,
            Some(&mut bmp as *mut BITMAP as *mut core::ffi::c_void),
        ) == 0
        {
            return None;
        }

        let width = bmp.bmWidth;
        let height = bmp.bmHeight.abs();
        if width <= 0 || height <= 0 {
            return None;
        }

        let hdc = CreateCompatibleDC(None);
        if hdc.is_invalid() || hdc.0.is_null() {
            return None;
        }

        let mut bgra = read_bitmap_bgra(hdc, icon_info.hbmColor, width, height);

        if let Some(ref mut buf) = bgra {
            let has_alpha = buf.chunks_exact(4).any(|px| px[3] != 0);
            if !has_alpha {
                if !icon_info.hbmMask.is_invalid() && !icon_info.hbmMask.0.is_null() {
                    if let Some(mask) = read_bitmap_bgra(hdc, icon_info.hbmMask, width, height) {
                        for (px, m) in buf.chunks_exact_mut(4).zip(mask.chunks_exact(4)) {
                            px[3] = if m[0] == 0 && m[1] == 0 && m[2] == 0 {
                                255
                            } else {
                                0
                            };
                        }
                    } else {
                        for px in buf.chunks_exact_mut(4) {
                            px[3] = 255;
                        }
                    }
                } else {
                    for px in buf.chunks_exact_mut(4) {
                        px[3] = 255;
                    }
                }
            }
        }

        let _ = DeleteDC(hdc);

        let mut rgba = bgra?;
        for px in rgba.chunks_exact_mut(4) {
            px.swap(0, 2); // BGRA -> RGBA
        }

        let mut png_out = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut png_out, width as u32, height as u32);
            encoder.set_color(png::ColorType::Rgba);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder.write_header().ok()?;
            writer.write_image_data(&rgba).ok()?;
        }
        Some(png_out)
    })();

    if !icon_info.hbmColor.is_invalid() && !icon_info.hbmColor.0.is_null() {
        let _ = DeleteObject(icon_info.hbmColor);
    }
    if !icon_info.hbmMask.is_invalid() && !icon_info.hbmMask.0.is_null() {
        let _ = DeleteObject(icon_info.hbmMask);
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_notepad_icon_as_png_data_uri() {
        let notepad = r"C:\Windows\System32\notepad.exe";
        if Path::new(notepad).exists() {
            let b64 = extract_icon_base64(notepad).expect("notepad icon should be extracted");
            assert!(b64.starts_with("data:image/png;base64,"));
            let raw = STANDARD
                .decode(b64.trim_start_matches("data:image/png;base64,"))
                .expect("valid base64");
            assert!(raw.starts_with(&[0x89, b'P', b'N', b'G']));
        }
    }
}
