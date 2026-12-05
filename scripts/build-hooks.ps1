$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$HookDir = Join-Path $Root "hook-dll"
$ResDir = Join-Path $Root "src-tauri\resources"

New-Item -ItemType Directory -Force -Path $ResDir | Out-Null

Push-Location $HookDir
try {
    Write-Host "[build-hooks] Building 64-bit hook DLL (x86_64-pc-windows-msvc)..."
    cargo build --release --lib --target x86_64-pc-windows-msvc
    if ($LASTEXITCODE -ne 0) { throw "x64 hook build failed" }

    Write-Host "[build-hooks] Building 32-bit hook DLL & inject_helper (i686-pc-windows-msvc)..."
    cargo build --release --target i686-pc-windows-msvc
    if ($LASTEXITCODE -ne 0) { throw "x86 hook build failed" }

    Copy-Item -Force (Join-Path $HookDir "target\x86_64-pc-windows-msvc\release\proxy_hook.dll") (Join-Path $ResDir "hook_x64.dll")
    Copy-Item -Force (Join-Path $HookDir "target\i686-pc-windows-msvc\release\proxy_hook.dll") (Join-Path $ResDir "hook_x86.dll")
    Copy-Item -Force (Join-Path $HookDir "target\i686-pc-windows-msvc\release\inject_helper.exe") (Join-Path $ResDir "inject_helper_x86.exe")

    Write-Host "[build-hooks] Copied artifacts to $ResDir"
}
finally {
    Pop-Location
}
