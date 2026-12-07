use std::env;
use std::ffi::OsStr;
use std::io::Read;
use std::mem::{size_of, transmute, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, FALSE};
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    VirtualAllocEx, VirtualFreeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, CreateRemoteThread, OpenProcess, ResumeThread, TerminateProcess,
    WaitForSingleObject, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, PROCESS_CREATE_THREAD,
    PROCESS_INFORMATION, PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ,
    PROCESS_VM_WRITE, STARTUPINFOW,
};

fn to_wide(s: &str) -> Vec<u16> {
    let mut w: Vec<u16> = OsStr::new(s).encode_wide().collect();
    w.push(0);
    w
}

/// Builds a null-terminated UTF-16 environment block merging current process env
/// with `MY_PROXY_ADDR` and `MY_PROXY_DLL_PATH`.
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

fn strip_verbatim_prefix(path: &str) -> &str {
    path.strip_prefix(r"\\?\").unwrap_or(path)
}

fn attach_existing(pid: u32, dll_path: &str) {
    let dll_wide = to_wide(strip_verbatim_prefix(dll_path));
    let byte_len = dll_wide.len() * size_of::<u16>();

    unsafe {
        let h_process = OpenProcess(
            PROCESS_CREATE_THREAD
                | PROCESS_QUERY_INFORMATION
                | PROCESS_VM_OPERATION
                | PROCESS_VM_WRITE
                | PROCESS_VM_READ,
            FALSE,
            pid,
        );
        if h_process.is_null() {
            eprintln!("OpenProcess({pid}) failed: Win32 error {}", GetLastError());
            std::process::exit(1);
        }

        let remote_mem = VirtualAllocEx(
            h_process,
            null(),
            byte_len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        );
        if remote_mem.is_null() {
            let err = GetLastError();
            CloseHandle(h_process);
            eprintln!("VirtualAllocEx failed: Win32 error {err}");
            std::process::exit(1);
        }

        let mut written: usize = 0;
        if WriteProcessMemory(
            h_process,
            remote_mem,
            dll_wide.as_ptr() as *const core::ffi::c_void,
            byte_len,
            &mut written,
        ) == FALSE
        {
            let err = GetLastError();
            VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE);
            CloseHandle(h_process);
            eprintln!("WriteProcessMemory failed: Win32 error {err}");
            std::process::exit(1);
        }

        let k32_wide = to_wide("kernel32.dll");
        let k32 = GetModuleHandleW(k32_wide.as_ptr());
        let load_lib = if k32.is_null() {
            None
        } else {
            GetProcAddress(k32, b"LoadLibraryW\0".as_ptr())
        };
        let Some(load_lib_addr) = load_lib else {
            VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE);
            CloseHandle(h_process);
            eprintln!("GetProcAddress(LoadLibraryW) failed");
            std::process::exit(1);
        };

        type ThreadRoutine = unsafe extern "system" fn(*mut core::ffi::c_void) -> u32;
        let routine: ThreadRoutine = transmute(load_lib_addr);
        let remote_thread = CreateRemoteThread(
            h_process,
            null(),
            0,
            Some(routine),
            remote_mem,
            0,
            null_mut(),
        );
        if remote_thread.is_null() {
            let err = GetLastError();
            VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE);
            CloseHandle(h_process);
            eprintln!("CreateRemoteThread failed: Win32 error {err}");
            std::process::exit(1);
        }

        WaitForSingleObject(remote_thread, 5_000);
        CloseHandle(remote_thread);
        VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE);
        CloseHandle(h_process);
    }
}

fn main() {
    let cli_args: Vec<String> = env::args().collect();
    if cli_args.len() >= 4 && cli_args[1] == "--attach" {
        let pid: u32 = match cli_args[2].trim().parse() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("invalid pid '{}': {e}", cli_args[2]);
                std::process::exit(1);
            }
        };
        attach_existing(pid, &cli_args[3]);
        return;
    }

    // Expect 5 newline-delimited fields on stdin:
    // line 0: exe_path
    // line 1: args (may be empty)
    // line 2: working_dir (may be empty)
    // line 3: dll_path
    // line 4: proxy_addr
    let mut input = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut input) {
        eprintln!("failed to read stdin: {e}");
        std::process::exit(1);
    }
    let lines: Vec<&str> = input.lines().collect();
    if lines.len() < 5 {
        eprintln!("expected 5 input lines, got {}", lines.len());
        std::process::exit(1);
    }

    let exe_path = strip_verbatim_prefix(lines[0].trim());
    let args = lines[1].trim();
    let working_dir = strip_verbatim_prefix(lines[2].trim());
    let dll_path = strip_verbatim_prefix(lines[3].trim());
    let proxy_addr = lines[4].trim();

    let cmdline = if args.is_empty() {
        format!("\"{exe_path}\"")
    } else {
        format!("\"{exe_path}\" {args}")
    };
    let mut cmdline_wide = to_wide(&cmdline);
    let exe_wide = to_wide(exe_path);
    let cwd_wide = if working_dir.is_empty() {
        None
    } else {
        Some(to_wide(working_dir))
    };
    let dll_wide = to_wide(dll_path);
    let env_block = build_unicode_env_block(proxy_addr, dll_path);

    unsafe {
        let mut si: STARTUPINFOW = zeroed();
        si.cb = size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = zeroed();

        let ok = CreateProcessW(
            exe_wide.as_ptr(),
            cmdline_wide.as_mut_ptr(),
            null(),
            null(),
            FALSE,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            env_block.as_ptr() as *const core::ffi::c_void,
            cwd_wide.as_ref().map_or(null(), |w| w.as_ptr()),
            &si,
            &mut pi,
        );
        if ok == FALSE {
            eprintln!("CreateProcessW failed: Win32 error {}", GetLastError());
            std::process::exit(1);
        }

        let byte_len = dll_wide.len() * size_of::<u16>();
        let remote_mem = VirtualAllocEx(
            pi.hProcess,
            null(),
            byte_len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        );
        if remote_mem.is_null() {
            let err = GetLastError();
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            eprintln!("VirtualAllocEx failed: Win32 error {err}");
            std::process::exit(1);
        }

        let mut written: usize = 0;
        if WriteProcessMemory(
            pi.hProcess,
            remote_mem,
            dll_wide.as_ptr() as *const core::ffi::c_void,
            byte_len,
            &mut written,
        ) == FALSE
        {
            let err = GetLastError();
            VirtualFreeEx(pi.hProcess, remote_mem, 0, MEM_RELEASE);
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            eprintln!("WriteProcessMemory failed: Win32 error {err}");
            std::process::exit(1);
        }

        let k32_wide = to_wide("kernel32.dll");
        let k32 = GetModuleHandleW(k32_wide.as_ptr());
        let load_lib = if k32.is_null() {
            None
        } else {
            GetProcAddress(k32, b"LoadLibraryW\0".as_ptr())
        };
        let Some(load_lib_addr) = load_lib else {
            VirtualFreeEx(pi.hProcess, remote_mem, 0, MEM_RELEASE);
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            eprintln!("GetProcAddress(LoadLibraryW) failed");
            std::process::exit(1);
        };

        type ThreadRoutine = unsafe extern "system" fn(*mut core::ffi::c_void) -> u32;
        let routine: ThreadRoutine = transmute(load_lib_addr);
        let remote_thread = CreateRemoteThread(
            pi.hProcess,
            null(),
            0,
            Some(routine),
            remote_mem,
            0,
            null_mut(),
        );
        if remote_thread.is_null() {
            let err = GetLastError();
            VirtualFreeEx(pi.hProcess, remote_mem, 0, MEM_RELEASE);
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            eprintln!("CreateRemoteThread failed: Win32 error {err}");
            std::process::exit(1);
        }

        WaitForSingleObject(remote_thread, 10_000);
        CloseHandle(remote_thread);
        VirtualFreeEx(pi.hProcess, remote_mem, 0, MEM_RELEASE);

        ResumeThread(pi.hThread);
        let pid = pi.dwProcessId;
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);

        println!("{pid}");
    }
}
