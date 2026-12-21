# BusTap uninstaller (copied into the install folder by install.ps1).
# Removes the program folder, its shortcuts and the "Apps & features" entry.
# Captures in Documents\BusTap are kept. Plain ASCII on purpose (Windows PowerShell 5.1).
param([switch]$Quiet)
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Windows.Forms
$Title = "Uninstall BusTap"
$Target = $PSScriptRoot

function Say([string]$text, [string]$icon = "Information") {
    if ($Quiet) { Write-Output $text } else { [void][Windows.Forms.MessageBox]::Show($text, $Title, "OK", $icon) }
}

try {
    if (-not (Test-Path (Join-Path $Target "bustap\__init__.py"))) { throw "$Target is not a BusTap folder" }
    $info = Get-Content (Join-Path $Target "install.json") -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json
    if (-not $Quiet -and [Windows.Forms.MessageBox]::Show(
            "Remove BusTap from`n$Target ?`n`nYour captures in Documents\BusTap are kept.",
            $Title, "YesNo", "Question") -ne "Yes") { exit 1 }
    $running = Get-Process python, pythonw -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.Path.StartsWith($Target + "\", [StringComparison]::OrdinalIgnoreCase) }
    if ($running) { throw "BusTap is still running. Close it, then uninstall again." }

    if ($info) {
        if ($info.start_menu -and (Test-Path (Join-Path $info.start_menu "BusTap.lnk"))) {
            Remove-Item $info.start_menu -Recurse -Force
        }
        if ($info.desktop -and (Test-Path $info.desktop)) { Remove-Item $info.desktop -Force }
        if ($info.registered) {
            Remove-Item "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\BusTap" -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    $kept = Join-Path $Target "sessions"
    if (Test-Path $kept) {   # sessions from running in the program folder: move them to Documents\BusTap
        $data = if ($info -and $info.data) { $info.data } else { Join-Path ([Environment]::GetFolderPath("MyDocuments")) "BusTap" }
        $dest = Join-Path $data ("sessions-from-program-folder-" + (Get-Date -Format "yyyyMMdd-HHmmss"))
        New-Item -ItemType Directory -Force $data | Out-Null
        Move-Item $kept $dest
    }
    Set-Location $env:TEMP
    Remove-Item $Target -Recurse -Force
    Say "BusTap was removed. Your captures in Documents\BusTap were kept."
    exit 0
} catch {
    Say "Uninstall failed: $($_.Exception.Message)" "Error"
    exit 2
}
