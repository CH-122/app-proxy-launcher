use serde::Serialize;
use std::env;
use std::fs::File;
use std::io::{Read, Write};
use std::net::{SocketAddrV4, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tauri::AppHandle;

#[cfg(windows)]
use std::ffi::OsStr;
#[cfg(windows)]
use std::mem::{size_of, transmute, zeroed};
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use tauri::path::BaseDirectory;
#[cfg(windows)]
use tauri::Manager;
#[cfg(windows)]
use windows::core::{PCWSTR, PWSTR};
#[cfg(windows)]
use windows::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, WAIT_OBJECT_0};
#[cfg(windows)]
use windows::Win32::System::Diagnostics::Debug::WriteProcessMemory;
#[cfg(windows)]
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
#[cfg(windows)]
use windows::Win32::System::Memory::{
    VirtualAllocEx, VirtualFreeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};
#[cfg(windows)]
use windows::Win32::System::Threading::{
    CreateProcessW, CreateRemoteThread, OpenProcess, ResumeThread, TerminateProcess,
    WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    PROCESS_CREATE_THREAD, PROCESS_INFORMATION, PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION,
    PROCESS_VM_READ, PROCESS_VM_WRITE, STARTUPINFOW,
};

#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeArch {
    X64,
    X86,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LaunchResult {
    pub pid: u32,
    pub arch: String,
    pub restarted: bool,
    pub already_proxied: bool,
}

pub fn strip_verbatim_prefix(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s))
}

pub(crate) fn is_versioned_app_subdir(dir_name: &str) -> bool {
    let lower = dir_name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if lower == "current" {
        return true;
    }
    if let Some(rest) = lower.strip_prefix("app-") {
        return rest.as_bytes().first().is_some_and(u8::is_ascii_digit);
    }
    if let Some(rest) = lower.strip_prefix('v') {
        return rest.as_bytes().first().is_some_and(u8::is_ascii_digit) && rest.contains('.');
    }
    lower.as_bytes().first().is_some_and(u8::is_ascii_digit) && lower.contains('.')
}

pub(crate) fn windows_exe_matches_target(candidate_key: &str, target_key: &str) -> bool {
    if candidate_key.is_empty() || target_key.is_empty() {
        return false;
    }
    if candidate_key == target_key {
        return true;
    }
    let (Some((target_dir, target_file)), Some((cand_dir, cand_file))) =
        (target_key.rsplit_once('\\'), candidate_key.rsplit_once('\\'))
    else {
        return false;
    };
    if cand_file != target_file {
        return false;
    }
    let Some((cand_parent_dir, cand_subdir)) = cand_dir.rsplit_once('\\') else {
        return false;
    };
    cand_parent_dir == target_dir && is_versioned_app_subdir(cand_subdir)
}

fn parse_version_tuple(dir_name: &str) -> Vec<u64> {
    dir_name
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse::<u64>().ok())
        .collect()
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn resolve_windows_launch_exe(exe_path: &Path) -> PathBuf {
    let (Some(parent), Some(file_name)) = (exe_path.parent(), exe_path.file_name()) else {
        return exe_path.to_path_buf();
    };
    let Ok(entries) = std::fs::read_dir(parent) else {
        return exe_path.to_path_buf();
    };

    let mut best: Option<(Vec<u64>, String, PathBuf)> = None;
    for entry in entries.flatten() {
        let subdir = entry.path();
        if !subdir.is_dir() {
            continue;
        }
        let Some(subdir_name) = entry.file_name().into_string().ok() else {
            continue;
        };
        if !is_versioned_app_subdir(&subdir_name) {
            continue;
        }
        let candidate = subdir.join(file_name);
        if !candidate.is_file() {
            continue;
        }
        let key = (
            parse_version_tuple(&subdir_name),
            subdir_name.to_ascii_lowercase(),
        );
        let is_better = match &best {
            None => true,
            Some((best_ver, best_name, _)) => key.0 > *best_ver || (key.0 == *best_ver && key.1 > *best_name),
        };
        if is_better {
            best = Some((key.0, key.1, candidate));
        }
    }

    best.map(|(_, _, path)| path)
        .unwrap_or_else(|| exe_path.to_path_buf())
}

/// Splits a shell-style argument string into individual arguments, supporting
/// single quotes, double quotes, and backslash escapes outside single quotes.
pub fn split_args(input: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut has_token = false;

    for ch in input.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            has_token = true;
            continue;
        }
        if ch == '\\' && !in_single {
            escaped = true;
            has_token = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            has_token = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            has_token = true;
            continue;
        }
        if ch.is_whitespace() && !in_single && !in_double {
            if has_token {
                args.push(std::mem::take(&mut current));
                has_token = false;
            }
            continue;
        }
        current.push(ch);
        has_token = true;
    }

    if escaped {
        current.push('\\');
        has_token = true;
    }
    if has_token {
        args.push(current);
    }
    args
}

/// Writes the active proxy and UDP telemetry addresses into a well-known temp file
/// so DLLs injected into externally launched processes (without inherited env vars)
/// can still pick up the current settings.
pub fn sync_runtime_config(proxy_addr: &str, log_addr: Option<&str>) {
    let path = env::temp_dir().join("appproxy_launcher_runtime.ini");
    let tmp_path = env::temp_dir().join(format!(
        "appproxy_launcher_runtime_{}.tmp",
        std::process::id()
    ));
    let mut content = format!("MY_PROXY_ADDR={}\n", proxy_addr.trim());
    if let Some(log) = log_addr {
        if !log.trim().is_empty() {
            content.push_str(&format!("MY_PROXY_LOG_ADDR={}\n", log.trim()));
        }
    }
    if let Ok(mut file) = File::create(&tmp_path) {
        if file.write_all(content.as_bytes()).is_ok() {
            let _ = file.flush();
            let _ = std::fs::rename(&tmp_path, &path);
        }
    }
}

#[cfg(windows)]
pub fn detect_pe_arch(exe_path: &Path) -> Result<PeArch, String> {
    let mut file =
        File::open(exe_path).map_err(|e| format!("无法打开目标程序 {}: {e}", exe_path.display()))?;
    let mut dos = [0u8; 64];
    file.read_exact(&mut dos)
        .map_err(|e| format!("读取 PE DOS 头失败: {e}"))?;
    if &dos[0..2] != b"MZ" {
        return Err("无效的 Windows PE 可执行文件 (缺少 MZ 头)".to_string());
    }

    let pe_offset = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]) as u64;
    use std::io::Seek;
    file.seek(std::io::SeekFrom::Start(pe_offset))
        .map_err(|e| format!("定位 PE 头失败: {e}"))?;

    let mut pe_hdr = [0u8; 6];
    file.read_exact(&mut pe_hdr)
        .map_err(|e| format!("读取 PE 签名失败: {e}"))?;
    if &pe_hdr[0..4] != b"PE\0\0" {
        return Err("无效的 PE 签名".to_string());
    }

    let machine = u16::from_le_bytes([pe_hdr[4], pe_hdr[5]]);
    match machine {
        0x8664 => Ok(PeArch::X64),
        0x014c => Ok(PeArch::X86),
        other => Err(format!("不支持的 PE 架构: 0x{other:04x}")),
    }
}

#[cfg(windows)]
pub fn resolve_resource_file(app_handle: &AppHandle, filename: &str) -> Result<PathBuf, String> {
    if let Ok(resolved) = app_handle
        .path()
        .resolve(format!("resources/{filename}"), BaseDirectory::Resource)
    {
        let clean = strip_verbatim_prefix(&resolved);
        if clean.exists() {
            return Ok(clean);
        }
    }

    let dev_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("resources")
        .join(filename);
    let clean_dev = strip_verbatim_prefix(&dev_path);
    if clean_dev.exists() {
        return Ok(clean_dev);
    }

    Err(format!(
        "缺少注入组件资源文件 {filename}，请先运行 bun run build:hooks"
    ))
}

#[cfg(windows)]
fn stage_hook_dll(src: &Path, filename: &str) -> PathBuf {
    static STAGE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    let Ok(meta) = std::fs::metadata(src) else {
        return src.to_path_buf();
    };
    let expected_len = meta.len();
    let mtime_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let tag = if expected_len > 0 || mtime_secs > 0 {
        format!("{expected_len}_{mtime_secs}")
    } else {
        "default".to_string()
    };

    let target_dir = env::temp_dir().join("appproxy_launcher_hooks").join(tag);
    let target = target_dir.join(filename);

    if std::fs::metadata(&target).is_ok_and(|m| m.len() == expected_len) {
        return target;
    }

    if std::fs::create_dir_all(&target_dir).is_err() {
        return src.to_path_buf();
    }

    let seq = STAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_path = target_dir.join(format!("{filename}.{}.{seq}.tmp", std::process::id()));
    if std::fs::copy(src, &tmp_path).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return src.to_path_buf();
    }

    if std::fs::rename(&tmp_path, &target).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }

    if target.exists() {
        target
    } else {
        src.to_path_buf()
    }
}

#[cfg(windows)]
pub fn resolve_hook_dll(app_handle: &AppHandle, filename: &str) -> Result<PathBuf, String> {
    let src = resolve_resource_file(app_handle, filename)?;
    Ok(stage_hook_dll(&src, filename))
}

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    let mut wide: Vec<u16> = OsStr::new(s).encode_wide().collect();
    wide.push(0);
    wide
}

#[cfg(windows)]
fn build_unicode_env_block(proxy_addr: &str, dll_path: &str) -> Vec<u16> {
    let mut vars: Vec<(String, String)> = env::vars()
        .filter(|(k, _)| {
            !k.eq_ignore_ascii_case("MY_PROXY_ADDR") && !k.eq_ignore_ascii_case("MY_PROXY_DLL_PATH")
        })
        .collect();
    vars.push(("MY_PROXY_ADDR".to_string(), proxy_addr.to_string()));
    vars.push(("MY_PROXY_DLL_PATH".to_string(), dll_path.to_string()));
    vars.sort_by(|a, b| a.0.to_ascii_uppercase().cmp(&b.0.to_ascii_uppercase()));

    let mut block = Vec::new();
    for (k, v) in vars {
        let entry = format!("{k}={v}");
        block.extend(entry.encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

#[cfg(windows)]
pub fn launch_with_proxy(
    app_handle: &AppHandle,
    exe_path: &str,
    args: &str,
    working_dir: &str,
    proxy_addr: &str,
) -> Result<LaunchResult, String> {
    let clean_exe = strip_verbatim_prefix(Path::new(exe_path));
    if !clean_exe.exists() {
        return Err(format!("可执行文件不存在: {}", clean_exe.display()));
    }
    proxy_addr
        .trim()
        .parse::<SocketAddrV4>()
        .map_err(|_| format!("无效的代理地址格式 (应为 IPv4:端口): {proxy_addr}"))?;

    let launch_exe = resolve_windows_launch_exe(&clean_exe);
    let arch = detect_pe_arch(&launch_exe)?;
    let launch_exe_str = launch_exe.to_string_lossy().into_owned();
    let clean_cwd = if working_dir.trim().is_empty() {
        launch_exe
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    } else {
        strip_verbatim_prefix(Path::new(working_dir.trim()))
            .to_string_lossy()
            .into_owned()
    };

    match arch {
        PeArch::X64 => {
            let dll_path = resolve_hook_dll(app_handle, "hook_x64.dll")?;
            let pid = launch_and_inject_x64(
                &launch_exe_str,
                args,
                &clean_cwd,
                &dll_path.to_string_lossy(),
                proxy_addr.trim(),
            )?;
            Ok(LaunchResult {
                pid,
                arch: "x64".to_string(),
                restarted: false,
                already_proxied: false,
            })
        }
        PeArch::X86 => {
            let dll_path = resolve_hook_dll(app_handle, "hook_x86.dll")?;
            let helper_path = resolve_resource_file(app_handle, "inject_helper_x86.exe")?;
            let pid = launch_and_inject_x86(
                &helper_path,
                &launch_exe_str,
                args,
                &clean_cwd,
                &dll_path.to_string_lossy(),
                proxy_addr.trim(),
            )?;
            Ok(LaunchResult {
                pid,
                arch: "x86".to_string(),
                restarted: false,
                already_proxied: false,
            })
        }
    }
}

#[cfg(not(windows))]
pub fn launch_with_proxy(
    _app_handle: &AppHandle,
    exe_path: &str,
    args: &str,
    working_dir: &str,
    proxy_addr: &str,
) -> Result<LaunchResult, String> {
    let clean_exe = strip_verbatim_prefix(Path::new(exe_path));
    if !clean_exe.exists() {
        return Err(format!("可执行文件不存在: {}", clean_exe.display()));
    }
    let proxy = proxy_addr.trim();
    proxy
        .parse::<SocketAddrV4>()
        .map_err(|_| format!("无效的代理地址格式 (应为 IPv4:端口): {proxy_addr}"))?;

    let user_args = split_args(args);
    let is_electron = crate::icon_and_lnk::find_enclosing_app_bundle(&clean_exe)
        .is_some_and(|bundle| crate::icon_and_lnk::is_electron_or_chromium_bundle(&bundle));

    let mut final_args = Vec::new();
    if is_electron
        && !user_args
            .iter()
            .any(|a| a.starts_with("--proxy-server"))
    {
        final_args.push(format!("--proxy-server=socks5://{proxy}"));
        final_args.push("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".to_string());
    }
    final_args.extend(user_args);

    let clean_cwd = if working_dir.trim().is_empty() {
        clean_exe
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    } else {
        strip_verbatim_prefix(Path::new(working_dir.trim()))
            .to_string_lossy()
            .into_owned()
    };

    let http_proxy = format!("http://{proxy}");
    let socks_proxy = format!("socks5://{proxy}");
    let no_proxy = "127.0.0.1,localhost,::1";

    let mut cmd = Command::new(&clean_exe);
    cmd.args(&final_args)
        .env("HTTP_PROXY", &http_proxy)
        .env("HTTPS_PROXY", &http_proxy)
        .env("ALL_PROXY", &socks_proxy)
        .env("http_proxy", &http_proxy)
        .env("https_proxy", &http_proxy)
        .env("all_proxy", &socks_proxy)
        .env("NO_PROXY", no_proxy)
        .env("no_proxy", no_proxy)
        .env("APPPROXY_LAUNCHER_MANAGED", "1")
        .env("APPPROXY_PROXY_ADDR", proxy)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    if !clean_cwd.is_empty() && Path::new(&clean_cwd).exists() {
        cmd.current_dir(&clean_cwd);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("启动应用失败 ({}): {e}", clean_exe.display()))?;
    let pid = child.id();

    // Reap exited child in the background so it never becomes a <defunct> zombie
    // while still running detached in its own process group.
    std::thread::spawn(move || {
        let _ = child.wait();
    });

    Ok(LaunchResult {
        pid,
        arch: if is_electron {
            "macos-electron".to_string()
        } else {
            "macos-env".to_string()
        },
        restarted: false,
        already_proxied: false,
    })
}

#[cfg(target_os = "macos")]
pub fn activate_app_bundle(exe_path: &str) -> bool {
    let clean_exe = strip_verbatim_prefix(Path::new(exe_path));
    let Some(bundle) = crate::icon_and_lnk::find_enclosing_app_bundle(&clean_exe) else {
        return false;
    };
    let Ok(mut child) = Command::new("/usr/bin/open")
        .arg("-a")
        .arg(&bundle)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    true
}

#[cfg(not(target_os = "macos"))]
#[allow(dead_code)]
pub fn activate_app_bundle(_exe_path: &str) -> bool {
    false
}

#[cfg(windows)]
pub fn launch_and_inject_x64(
    exe_path: &str,
    args: &str,
    working_dir: &str,
    dll_path: &str,
    proxy_addr: &str,
) -> Result<u32, String> {
    let cmdline = if args.trim().is_empty() {
        format!("\"{exe_path}\"")
    } else {
        format!("\"{exe_path}\" {}", args.trim())
    };
    let exe_wide = to_wide_null(exe_path);
    let mut cmdline_wide = to_wide_null(&cmdline);
    let cwd_wide = if working_dir.trim().is_empty() {
        None
    } else {
        Some(to_wide_null(working_dir))
    };
    let dll_wide = to_wide_null(dll_path);
    let env_block = build_unicode_env_block(proxy_addr, dll_path);

    unsafe {
        let mut si: STARTUPINFOW = zeroed();
        si.cb = size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = zeroed();

        CreateProcessW(
            PCWSTR(exe_wide.as_ptr()),
            PWSTR(cmdline_wide.as_mut_ptr()),
            None,
            None,
            false,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            Some(env_block.as_ptr() as *const core::ffi::c_void),
            cwd_wide
                .as_ref()
                .map_or(PCWSTR::null(), |w| PCWSTR(w.as_ptr())),
            &si,
            &mut pi,
        )
        .map_err(|e| format!("启动目标进程失败: {e}"))?;

        let cleanup_process = |pi: &PROCESS_INFORMATION| {
            let _ = TerminateProcess(pi.hProcess, 1);
            let _ = CloseHandle(pi.hThread);
            let _ = CloseHandle(pi.hProcess);
        };

        let byte_len = dll_wide.len() * size_of::<u16>();
        let remote_mem = VirtualAllocEx(
            pi.hProcess,
            None,
            byte_len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        );
        if remote_mem.is_null() {
            let err = GetLastError();
            cleanup_process(&pi);
            return Err(format!("VirtualAllocEx 失败: {err:?}"));
        }

        let mut written = 0usize;
        if let Err(e) = WriteProcessMemory(
            pi.hProcess,
            remote_mem,
            dll_wide.as_ptr() as *const core::ffi::c_void,
            byte_len,
            Some(&mut written),
        ) {
            let _ = VirtualFreeEx(pi.hProcess, remote_mem, 0, MEM_RELEASE);
            cleanup_process(&pi);
            return Err(format!("WriteProcessMemory 失败: {e}"));
        }

        let k32_wide = to_wide_null("kernel32.dll");
        let k32 = GetModuleHandleW(PCWSTR(k32_wide.as_ptr()))
            .map_err(|e| format!("GetModuleHandleW(kernel32.dll) 失败: {e}"))?;
        let load_lib = GetProcAddress(k32, windows::core::s!("LoadLibraryW"));
        let Some(load_lib_fn) = load_lib else {
            let _ = VirtualFreeEx(pi.hProcess, remote_mem, 0, MEM_RELEASE);
            cleanup_process(&pi);
            return Err("无法解析 LoadLibraryW 地址".to_string());
        };

        type ThreadProc = unsafe extern "system" fn(*mut core::ffi::c_void) -> u32;
        let routine: ThreadProc = transmute(load_lib_fn);

        let remote_thread: HANDLE = match CreateRemoteThread(
            pi.hProcess,
            None,
            0,
            Some(routine),
            Some(remote_mem),
            0,
            None,
        ) {
            Ok(h) => h,
            Err(e) => {
                let _ = VirtualFreeEx(pi.hProcess, remote_mem, 0, MEM_RELEASE);
                cleanup_process(&pi);
                return Err(format!("CreateRemoteThread 注入失败: {e}"));
            }
        };

        WaitForSingleObject(remote_thread, 10_000);
        let _ = CloseHandle(remote_thread);
        let _ = VirtualFreeEx(pi.hProcess, remote_mem, 0, MEM_RELEASE);

        ResumeThread(pi.hThread);
        let pid = pi.dwProcessId;
        let _ = CloseHandle(pi.hThread);
        let _ = CloseHandle(pi.hProcess);

        Ok(pid)
    }
}

#[cfg(windows)]
fn launch_and_inject_x86(
    helper_path: &Path,
    exe_path: &str,
    args: &str,
    working_dir: &str,
    dll_path: &str,
    proxy_addr: &str,
) -> Result<u32, String> {
    let mut child = Command::new(helper_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW.0)
        .spawn()
        .map_err(|e| format!("启动 32 位注入助手失败: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        let payload = format!(
            "{}\n{}\n{}\n{}\n{}\n",
            exe_path.replace(['\r', '\n'], " "),
            args.replace(['\r', '\n'], " "),
            working_dir.replace(['\r', '\n'], " "),
            dll_path.replace(['\r', '\n'], " "),
            proxy_addr.replace(['\r', '\n'], " "),
        );
        stdin
            .write_all(payload.as_bytes())
            .map_err(|e| format!("向 32 位注入助手写入参数失败: {e}"))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("等待 32 位注入助手失败: {e}"))?;
    if !output.status.success() {
        let err_msg = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if err_msg.is_empty() {
            format!("32 位注入失败 (退出码 {:?})", output.status.code())
        } else {
            err_msg
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .trim()
        .parse::<u32>()
        .map_err(|e| format!("解析 32 位进程 PID 失败 ({stdout}): {e}"))
}

#[cfg(windows)]
pub fn attach_existing_process(
    app_handle: &AppHandle,
    pid: u32,
    exe_path: &str,
) -> Result<String, String> {
    let clean_exe = strip_verbatim_prefix(Path::new(exe_path));
    if !clean_exe.exists() {
        return Err(format!("可执行文件不存在: {}", clean_exe.display()));
    }

    let arch = detect_pe_arch(&clean_exe)?;
    match arch {
        PeArch::X64 => {
            let dll_path = resolve_hook_dll(app_handle, "hook_x64.dll")?;
            attach_x64_pid(pid, &dll_path.to_string_lossy())?;
            Ok("x64".to_string())
        }
        PeArch::X86 => {
            let dll_path = resolve_hook_dll(app_handle, "hook_x86.dll")?;
            let helper_path = resolve_resource_file(app_handle, "inject_helper_x86.exe")?;
            attach_x86_pid(&helper_path, pid, &dll_path.to_string_lossy())?;
            Ok("x86".to_string())
        }
    }
}

#[cfg(windows)]
pub fn attach_x64_pid(pid: u32, dll_path: &str) -> Result<(), String> {
    let dll_wide = to_wide_null(dll_path);
    let byte_len = dll_wide.len() * size_of::<u16>();

    unsafe {
        let h_process = OpenProcess(
            PROCESS_CREATE_THREAD
                | PROCESS_QUERY_INFORMATION
                | PROCESS_VM_OPERATION
                | PROCESS_VM_WRITE
                | PROCESS_VM_READ,
            false,
            pid,
        )
        .map_err(|e| format!("OpenProcess({pid}) 失败 (若目标为管理员权限进程，请以管理员身份运行本程序): {e}"))?;

        let remote_mem = VirtualAllocEx(
            h_process,
            None,
            byte_len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        );
        if remote_mem.is_null() {
            let err = GetLastError();
            let _ = CloseHandle(h_process);
            return Err(format!("VirtualAllocEx 失败: {err:?}"));
        }

        let mut written = 0usize;
        if let Err(e) = WriteProcessMemory(
            h_process,
            remote_mem,
            dll_wide.as_ptr() as *const core::ffi::c_void,
            byte_len,
            Some(&mut written),
        ) {
            let _ = VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE);
            let _ = CloseHandle(h_process);
            return Err(format!("WriteProcessMemory 失败: {e}"));
        }

        let k32_wide = to_wide_null("kernel32.dll");
        let k32 = GetModuleHandleW(PCWSTR(k32_wide.as_ptr())).map_err(|e| {
            let _ = VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE);
            let _ = CloseHandle(h_process);
            format!("GetModuleHandleW(kernel32.dll) 失败: {e}")
        })?;
        let load_lib = GetProcAddress(k32, windows::core::s!("LoadLibraryW"));
        let Some(load_lib_fn) = load_lib else {
            let _ = VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE);
            let _ = CloseHandle(h_process);
            return Err("无法解析 LoadLibraryW 地址".to_string());
        };

        type ThreadProc = unsafe extern "system" fn(*mut core::ffi::c_void) -> u32;
        let routine: ThreadProc = transmute(load_lib_fn);

        let remote_thread: HANDLE = match CreateRemoteThread(
            h_process,
            None,
            0,
            Some(routine),
            Some(remote_mem),
            0,
            None,
        ) {
            Ok(h) => h,
            Err(e) => {
                let _ = VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE);
                let _ = CloseHandle(h_process);
                return Err(format!("CreateRemoteThread 注入失败: {e}"));
            }
        };

        let wait_res = WaitForSingleObject(remote_thread, 5_000);
        let _ = CloseHandle(remote_thread);
        let _ = VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE);
        let _ = CloseHandle(h_process);
        if wait_res != WAIT_OBJECT_0 {
            return Err(format!(
                "CreateRemoteThread 等待超时或失败 (wait={wait_res:?})"
            ));
        }
        Ok(())
    }
}

#[cfg(windows)]
fn attach_x86_pid(helper_path: &Path, pid: u32, dll_path: &str) -> Result<(), String> {
    let output = Command::new(helper_path)
        .arg("--attach")
        .arg(pid.to_string())
        .arg(dll_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW.0)
        .output()
        .map_err(|e| format!("启动 32 位附加注入助手失败: {e}"))?;

    if !output.status.success() {
        let err_msg = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if err_msg.is_empty() {
            format!("32 位附加注入失败 (退出码 {:?})", output.status.code())
        } else {
            err_msg
        });
    }
    Ok(())
}

pub fn test_socks5_proxy(proxy_addr: &str) -> Result<u64, String> {
    let addr: SocketAddrV4 = proxy_addr
        .trim()
        .parse()
        .map_err(|_| format!("无效的代理地址格式 (应为 IPv4:端口): {proxy_addr}"))?;

    let start = Instant::now();
    let mut stream = TcpStream::connect_timeout(&addr.into(), Duration::from_secs(2))
        .map_err(|e| format!("连接代理 {proxy_addr} 失败: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    stream
        .write_all(&[0x05, 0x01, 0x00])
        .map_err(|e| format!("发送 SOCKS5 握手包失败: {e}"))?;

    let mut reply = [0u8; 2];
    stream
        .read_exact(&mut reply)
        .map_err(|e| format!("读取 SOCKS5 响应失败: {e}"))?;

    if reply != [0x05, 0x00] {
        return Err(format!(
            "代理未返回有效的无认证 SOCKS5 响应: {:02x?}",
            reply
        ));
    }

    Ok(start.elapsed().as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_args_handles_quotes_and_escapes() {
        assert_eq!(
            split_args(r#"--proxy-server="socks5://127.0.0.1:7897" --user-data-dir='/tmp/my app' --flag\ value"#),
            vec![
                "--proxy-server=socks5://127.0.0.1:7897",
                "--user-data-dir=/tmp/my app",
                "--flag value",
            ]
        );
        assert_eq!(split_args("   "), Vec::<String>::new());
        assert_eq!(split_args(r#"--empty="""#), vec!["--empty="]);
    }

    #[test]
    fn recognizes_versioned_app_subdirs() {
        assert!(is_versioned_app_subdir("current"));
        assert!(is_versioned_app_subdir("Current"));
        assert!(is_versioned_app_subdir("app-1.29.2"));
        assert!(is_versioned_app_subdir("app-1.9.0"));
        assert!(is_versioned_app_subdir("v1.2.3"));
        assert!(is_versioned_app_subdir("2.0.1"));
        assert!(!is_versioned_app_subdir("resources"));
        assert!(!is_versioned_app_subdir("locales"));
        assert!(!is_versioned_app_subdir("bin"));
        assert!(!is_versioned_app_subdir("Crashpad"));
        assert!(!is_versioned_app_subdir("app-helper"));
        assert!(!is_versioned_app_subdir("v1"));
        assert!(!is_versioned_app_subdir("123"));
        assert!(!is_versioned_app_subdir(""));
    }

    #[test]
    fn matches_windows_exe_in_versioned_subdir() {
        let target = r"c:\users\admin\appdata\local\google\gemini\gemini.exe";
        assert!(windows_exe_matches_target(target, target));
        assert!(windows_exe_matches_target(
            r"c:\users\admin\appdata\local\google\gemini\app-1.29.2\gemini.exe",
            target
        ));
        assert!(windows_exe_matches_target(
            r"c:\users\admin\appdata\local\google\gemini\current\gemini.exe",
            target
        ));
        assert!(!windows_exe_matches_target(
            r"c:\users\admin\appdata\local\google\gemini\resources\gemini.exe",
            target
        ));
        assert!(!windows_exe_matches_target(
            r"c:\users\admin\appdata\local\google\gemini\app-1.29.2\other.exe",
            target
        ));
        assert!(!windows_exe_matches_target(
            r"c:\users\admin\appdata\local\google\gemini\a\app-1.29.2\gemini.exe",
            target
        ));
        assert!(!windows_exe_matches_target("", target));
    }

    #[test]
    fn resolves_highest_versioned_windows_launch_exe() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = env::temp_dir().join(format!("appproxy_ver_resolve_{}_{nanos}", std::process::id()));
        let stub = dir.join("Gemini.exe");
        let old_dir = dir.join("app-1.9.0");
        let new_dir = dir.join("app-1.29.2");
        let res_dir = dir.join("resources");
        std::fs::create_dir_all(&old_dir).unwrap();
        std::fs::create_dir_all(&new_dir).unwrap();
        std::fs::create_dir_all(&res_dir).unwrap();
        std::fs::write(&stub, b"stub").unwrap();
        std::fs::write(old_dir.join("Gemini.exe"), b"old").unwrap();
        std::fs::write(new_dir.join("Gemini.exe"), b"new").unwrap();
        std::fs::write(res_dir.join("Gemini.exe"), b"res").unwrap();

        let resolved = resolve_windows_launch_exe(&stub);
        assert_eq!(resolved, new_dir.join("Gemini.exe"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, windows))]
mod win_tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn detects_pe_arch_of_built_hooks() {
        let res_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources");
        let x64 = res_dir.join("hook_x64.dll");
        let x86 = res_dir.join("hook_x86.dll");
        if x64.exists() {
            assert_eq!(detect_pe_arch(&x64).unwrap(), PeArch::X64);
        }
        if x86.exists() {
            assert_eq!(detect_pe_arch(&x86).unwrap(), PeArch::X86);
        }
    }

    #[test]
    fn stages_hook_dll_into_temp_dir_preserving_filename() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let src_dir = env::temp_dir().join(format!("appproxy_stage_src_{}_{nanos}", std::process::id()));
        std::fs::create_dir_all(&src_dir).unwrap();
        let src_dll = src_dir.join("hook_x64.dll");
        let payload = b"dummy-dll-bytes";
        std::fs::write(&src_dll, payload).unwrap();

        let staged = stage_hook_dll(&src_dll, "hook_x64.dll");
        assert_ne!(staged, src_dll);
        assert_eq!(
            staged.file_name().and_then(|n| n.to_str()),
            Some("hook_x64.dll")
        );
        assert_eq!(std::fs::read(&staged).unwrap(), payload);

        if let Some(staged_dir) = staged.parent() {
            let _ = std::fs::remove_dir_all(staged_dir);
        }
        let _ = std::fs::remove_dir_all(&src_dir);
    }

    fn spawn_mock_socks5_http_server(
        expected_domain: &'static str,
        expected_path: &'static str,
        response_body: &'static str,
    ) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock socks5");
        let proxy_port = listener.local_addr().unwrap().port();
        let proxy_addr = format!("127.0.0.1:{proxy_port}");
        listener
            .set_nonblocking(true)
            .expect("set listener nonblocking");

        let handle = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut sock = loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            panic!("timed out waiting for client connection to mock SOCKS5 server");
                        }
                        thread::sleep(Duration::from_millis(25));
                    }
                    Err(e) => panic!("accept client failed: {e}"),
                }
            };
            sock.set_nonblocking(false).expect("set client blocking");
            let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
            let mut greeting = [0u8; 3];
            sock.read_exact(&mut greeting).expect("read greeting");
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            sock.write_all(&[0x05, 0x00]).expect("write method reply");

            let mut req_hdr = [0u8; 4];
            sock.read_exact(&mut req_hdr).expect("read connect hdr");
            assert_eq!(req_hdr[0], 0x05);
            assert_eq!(req_hdr[1], 0x01);
            assert_eq!(req_hdr[3], 0x03, "expected ATYP=0x03 domain mode");

            let mut dlen = [0u8; 1];
            sock.read_exact(&mut dlen).expect("read domain len");
            let mut domain_buf = vec![0u8; dlen[0] as usize];
            sock.read_exact(&mut domain_buf).expect("read domain");
            let mut port_buf = [0u8; 2];
            sock.read_exact(&mut port_buf).expect("read port");

            let domain = String::from_utf8(domain_buf).unwrap();
            let port = u16::from_be_bytes(port_buf);
            assert_eq!(domain, expected_domain);
            assert_eq!(port, 8080);

            // Reply with SOCKS5 success + 10.0.0.1:8080 BND.ADDR/PORT to test draining
            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 10, 0, 0, 1, 0x1F, 0x90])
                .expect("write connect reply");

            let mut reader = BufReader::new(sock.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).expect("read http request line");
            let expected_prefix = format!("GET {expected_path}");
            assert!(
                line.starts_with(&expected_prefix),
                "unexpected HTTP line: {line}"
            );

            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            sock.write_all(resp.as_bytes()).expect("write http response");
        });

        (proxy_addr, handle)
    }

    fn wait_for_file_content(path: &Path, expected: &str, timeout_iters: usize) -> String {
        for _ in 0..timeout_iters {
            if path.exists() {
                if let Ok(content) = std::fs::read_to_string(path) {
                    if content == expected {
                        return content;
                    }
                }
            }
            thread::sleep(Duration::from_millis(100));
        }
        std::fs::read_to_string(path).unwrap_or_default()
    }

    #[test]
    fn e2e_injected_curl_uses_fake_ip_and_socks5_domain_mode() {
        let dll = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("resources")
            .join("hook_x64.dll");
        let curl_exe = Path::new(r"C:\Windows\System32\curl.exe");
        if !dll.exists() || !curl_exe.exists() {
            return;
        }

        let (proxy_addr, server_handle) = spawn_mock_socks5_http_server(
            "appproxy-e2e.invalid",
            "/hello",
            "APPPROXY_E2E_OK",
        );

        let out_file = std::env::temp_dir().join(format!(
            "appproxy_e2e_{}.txt",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&out_file);

        let args = format!(
            "-sS --noproxy \"*\" -o \"{}\" http://appproxy-e2e.invalid:8080/hello",
            out_file.display()
        );
        let pid = launch_and_inject_x64(
            r"C:\Windows\System32\curl.exe",
            &args,
            r"C:\Windows\System32",
            &strip_verbatim_prefix(&dll).to_string_lossy(),
            &proxy_addr,
        )
        .expect("launch and inject curl.exe");

        let content = wait_for_file_content(&out_file, "APPPROXY_E2E_OK", 50);
        server_handle.join().expect("mock socks5 server thread");
        assert_eq!(content, "APPPROXY_E2E_OK");
        let _ = std::fs::remove_file(&out_file);
        assert!(pid > 0);
    }

    #[test]
    fn e2e_injected_dotnet_connectex_uses_fake_ip_and_socks5_domain_mode() {
        let dll = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("resources")
            .join("hook_x64.dll");
        let pwsh_exe = env::var_os("PATH")
            .and_then(|paths| {
                env::split_paths(&paths)
                    .map(|dir| dir.join("pwsh.exe"))
                    .find(|p| p.exists())
            })
            .or_else(|| {
                [
                    r"E:\Apps\PowerShell\7\7\pwsh.exe",
                    r"C:\Program Files\PowerShell\7\pwsh.exe",
                ]
                .into_iter()
                .map(PathBuf::from)
                .find(|p| p.exists())
            })
            .expect("pwsh.exe should be available for ConnectEx E2E test");
        if !dll.exists() {
            return;
        }

        let (proxy_addr, server_handle) = spawn_mock_socks5_http_server(
            "appproxy-connectex-e2e.invalid",
            "/ping",
            "APPPROXY_CONNECTEX_OK",
        );

        let out_file = std::env::temp_dir().join(format!(
            "appproxy_connectex_e2e_{}.txt",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&out_file);

        let ps_script = format!(
            "$h=[System.Net.Http.SocketsHttpHandler]::new();$h.UseProxy=$false;$c=[System.Net.Http.HttpClient]::new($h);$b=$c.GetStringAsync('http://appproxy-connectex-e2e.invalid:8080/ping').GetAwaiter().GetResult();[IO.File]::WriteAllText('{}',$b)",
            out_file.display()
        );
        let args = format!("-NoProfile -NonInteractive -Command \"{ps_script}\"");

        let pid = launch_and_inject_x64(
            &pwsh_exe.to_string_lossy(),
            &args,
            r"C:\Windows\System32",
            &strip_verbatim_prefix(&dll).to_string_lossy(),
            &proxy_addr,
        )
        .expect("launch and inject pwsh.exe");

        let content = wait_for_file_content(&out_file, "APPPROXY_CONNECTEX_OK", 100);
        server_handle.join().expect("mock socks5 server thread");
        assert_eq!(content, "APPPROXY_CONNECTEX_OK");
        let _ = std::fs::remove_file(&out_file);
        assert!(pid > 0);
    }

    #[test]
    fn e2e_late_attach_dotnet_connectex_uses_fake_ip_and_socks5_domain_mode() {
        let dll = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("resources")
            .join("hook_x64.dll");
        let pwsh_exe = env::var_os("PATH")
            .and_then(|paths| {
                env::split_paths(&paths)
                    .map(|dir| dir.join("pwsh.exe"))
                    .find(|p| p.exists())
            })
            .or_else(|| {
                [
                    r"E:\Apps\PowerShell\7\7\pwsh.exe",
                    r"C:\Program Files\PowerShell\7\pwsh.exe",
                ]
                .into_iter()
                .map(PathBuf::from)
                .find(|p| p.exists())
            })
            .expect("pwsh.exe should be available for late-attach ConnectEx E2E test");
        if !dll.exists() {
            return;
        }

        // Local HTTP server for the pre-injection ConnectEx call so .NET loads mswsock.dll
        // and caches the ConnectEx function pointer before hook_x64.dll is attached.
        let pre_listener = TcpListener::bind("127.0.0.1:0").expect("bind pre-attach listener");
        let pre_port = pre_listener.local_addr().unwrap().port();
        let pre_handle = thread::spawn(move || {
            if let Ok((mut s, _)) = pre_listener.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
            }
        });

        let (proxy_addr, server_handle) = spawn_mock_socks5_http_server(
            "appproxy-lateattach-e2e.invalid",
            "/late",
            "APPPROXY_LATEATTACH_OK",
        );

        let nonce = std::process::id();
        let ready_file = std::env::temp_dir().join(format!("appproxy_late_ready_{nonce}.txt"));
        let go_file = std::env::temp_dir().join(format!("appproxy_late_go_{nonce}.txt"));
        let out_file = std::env::temp_dir().join(format!("appproxy_late_out_{nonce}.txt"));
        let _ = std::fs::remove_file(&ready_file);
        let _ = std::fs::remove_file(&go_file);
        let _ = std::fs::remove_file(&out_file);

        let ps_script = format!(
            "$h=[System.Net.Http.SocketsHttpHandler]::new();$h.UseProxy=$false;$c=[System.Net.Http.HttpClient]::new($h);$null=$c.GetStringAsync('http://127.0.0.1:{pre_port}/').GetAwaiter().GetResult();[IO.File]::WriteAllText('{}','READY');while(-not (Test-Path '{}')){{Start-Sleep -Milliseconds 25}};$b=$c.GetStringAsync('http://appproxy-lateattach-e2e.invalid:8080/late').GetAwaiter().GetResult();[IO.File]::WriteAllText('{}',$b)",
            ready_file.display(),
            go_file.display(),
            out_file.display()
        );

        let mut child = Command::new(&pwsh_exe)
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
            .env("MY_PROXY_ADDR", &proxy_addr)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn pwsh.exe without proxy DLL");

        let ready = wait_for_file_content(&ready_file, "READY", 100);
        if ready != "READY" {
            let _ = child.kill();
            let _ = child.wait();
            panic!("pwsh did not complete pre-attach ConnectEx call in time");
        }
        pre_handle.join().expect("pre-attach server thread");

        attach_x64_pid(child.id(), &strip_verbatim_prefix(&dll).to_string_lossy())
            .expect("late-attach hook_x64.dll");
        thread::sleep(Duration::from_millis(250));
        std::fs::write(&go_file, "GO").expect("write go file");

        let content = wait_for_file_content(&out_file, "APPPROXY_LATEATTACH_OK", 100);
        let _ = child.wait();
        server_handle.join().expect("mock socks5 server thread");
        let _ = std::fs::remove_file(&ready_file);
        let _ = std::fs::remove_file(&go_file);
        let _ = std::fs::remove_file(&out_file);
        assert_eq!(content, "APPPROXY_LATEATTACH_OK");
    }
}
