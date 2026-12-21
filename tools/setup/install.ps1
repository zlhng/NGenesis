# BusTap installer, run by BusTap-setup.exe (IExpress) from its temporary folder.
# Per user, no admin: unpacks BusTap-portable.zip, adds Start menu shortcuts and an
# "Apps & features" entry. Captures go to Documents\BusTap and are never touched by
# an upgrade or uninstall. Plain ASCII on purpose: Windows PowerShell 5.1 reads BOM-less files as ANSI.
#
#   BusTap-setup.exe                 asks for the folder, then installs
#   BusTap-setup.exe /Q              quiet install into the default folder
#   install.ps1 -Target D -Quiet -StartMenu D2 -Data D3 -NoRegister   (tests: nothing outside D*)
param(
    [string]$Target = (Join-Path $env:LOCALAPPDATA "Programs\BusTap"),
    [switch]$Quiet,
    [string]$StartMenu = (Join-Path ([Environment]::GetFolderPath("Programs")) "BusTap"),
    [switch]$NoRegister,
    [string]$Data = (Join-Path ([Environment]::GetFolderPath("MyDocuments")) "BusTap"),
    [string]$Zip = (Join-Path $PSScriptRoot "BusTap-portable.zip")
)
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.IO.Compression.FileSystem
Add-Type -AssemblyName Microsoft.VisualBasic
$Title = "BusTap setup"

function Say([string]$text, [string]$icon = "Information") {
    if ($Quiet) { Write-Output $text } else { [void][Windows.Forms.MessageBox]::Show($text, $Title, "OK", $icon) }
}
function Ask([string]$text) {
    if ($Quiet) { return $false }
    return [Windows.Forms.MessageBox]::Show($text, $Title, "YesNo", "Question") -eq "Yes"
}
function Test-BusTapFolder([string]$dir) {
    return (Test-Path (Join-Path $dir "bustap\__init__.py")) -and (Test-Path (Join-Path $dir "python\python.exe"))
}
function New-Shortcut([string]$lnk, [string]$exe, [string]$arguments, [string]$workdir, [string]$icon, [switch]$Admin) {
    $sh = New-Object -ComObject WScript.Shell
    $s = $sh.CreateShortcut($lnk)
    $s.TargetPath = $exe
    $s.Arguments = $arguments
    $s.WorkingDirectory = $workdir
    if ($icon) { $s.IconLocation = $icon }
    $s.Save()
    if ($Admin) {   # "Run as administrator" flag: byte 0x15 of the .lnk, bit 0x20
        $b = [IO.File]::ReadAllBytes($lnk); $b[0x15] = $b[0x15] -bor 0x20; [IO.File]::WriteAllBytes($lnk, $b)
    }
}

try {
    if (-not (Test-Path $Zip)) { throw "BusTap-portable.zip is missing next to install.ps1" }
    if (-not $Quiet) {
        $answer = [Microsoft.VisualBasic.Interaction]::InputBox(
            "Install BusTap for this Windows user into:`n`n(no administrator rights needed; your captures are saved in Documents\BusTap)",
            $Title, $Target)
        if (-not $answer) { exit 1 }
        $Target = $answer.Trim().TrimEnd("\")
    }
    $Target = [IO.Path]::GetFullPath($Target)
    # never wipe a folder that is not a BusTap install: use a BusTap subfolder instead
    if ((Test-Path $Target) -and (Get-ChildItem $Target -Force | Select-Object -First 1) -and -not (Test-BusTapFolder $Target)) {
        $Target = Join-Path $Target "BusTap"
        if ((Test-Path $Target) -and (Get-ChildItem $Target -Force | Select-Object -First 1) -and -not (Test-BusTapFolder $Target)) {
            throw "$Target already exists and is not a BusTap folder. Choose another folder."
        }
    }
    $running = Get-Process python, pythonw -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.Path.StartsWith($Target + "\", [StringComparison]::OrdinalIgnoreCase) }
    if ($running) { throw "BusTap is running from $Target. Close it, then run setup again." }

    $data = $Data
    $stage = "$Target.setup-tmp"
    if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
    Write-Output "unpacking to $stage"
    [IO.Compression.ZipFile]::ExtractToDirectory($Zip, $stage)
    $new = Join-Path $stage "BusTap-portable"
    if (-not (Test-BusTapFolder $new)) { throw "the package inside setup is incomplete" }

    $upgrade = Test-Path $Target
    if ($upgrade) {
        # sessions captured by an older install that ran from its own folder stay with the new one
        $old = Join-Path $Target "sessions"
        if (Test-Path $old) { Move-Item $old (Join-Path $new "sessions") }
        Remove-Item $Target -Recurse -Force
    }
    New-Item -ItemType Directory -Force (Split-Path $Target) | Out-Null
    Move-Item $new $Target
    Remove-Item $stage -Recurse -Force
    New-Item -ItemType Directory -Force $data | Out-Null
    Copy-Item (Join-Path $PSScriptRoot "uninstall.ps1") $Target -Force

    # command line: bustap.bat on PATH inside "BusTap command prompt"
    Set-Content (Join-Path $Target "bustap.bat") -Encoding Ascii -Value @(
        '@"%~dp0python\python.exe" -I -m bustap %*')
    Set-Content (Join-Path $Target "bustap-prompt.bat") -Encoding Ascii -Value @(
        '@echo off', 'title BusTap', 'set "PATH=%~dp0;%PATH%"',
        'echo BusTap command line. Captures are saved under %CD%\sessions',
        'echo   bustap doctor    bustap list    bustap capture --eth all --com COM3@115200 --one-file',
        'echo.')

    $pyw = Join-Path $Target "python\pythonw.exe"
    $cmd = Join-Path $env:SystemRoot "System32\cmd.exe"
    $ps = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
    $uninstall = "-NoProfile -ExecutionPolicy Bypass -File `"$Target\uninstall.ps1`""
    New-Item -ItemType Directory -Force $StartMenu | Out-Null
    New-Shortcut (Join-Path $StartMenu "BusTap.lnk") $pyw "-I -m bustap gui" $data "$pyw,0"
    New-Shortcut (Join-Path $StartMenu "BusTap (administrator).lnk") $pyw "-I -m bustap gui" $data "$pyw,0" -Admin
    New-Shortcut (Join-Path $StartMenu "BusTap command prompt.lnk") $cmd "/k `"$Target\bustap-prompt.bat`"" $data "$cmd,0"
    New-Shortcut (Join-Path $StartMenu "Uninstall BusTap.lnk") $ps $uninstall $Target "$ps,0"
    $desktop = $null
    if (-not $upgrade -and (Ask "Put a BusTap shortcut on the desktop?")) {
        $desktop = Join-Path ([Environment]::GetFolderPath("Desktop")) "BusTap.lnk"
        New-Shortcut $desktop $pyw "-I -m bustap gui" $data "$pyw,0"
    } elseif ($upgrade) {
        $prev = Join-Path ([Environment]::GetFolderPath("Desktop")) "BusTap.lnk"
        if (Test-Path $prev) { $desktop = $prev; New-Shortcut $desktop $pyw "-I -m bustap gui" $data "$pyw,0" }
    }

    $version = (Select-String -Path (Join-Path $Target "bustap\__init__.py") -Pattern '__version__\s*=\s*"([^"]+)"').Matches[0].Groups[1].Value
    if (-not $NoRegister) {   # per-user "Apps & features" entry, no admin needed
        $key = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\BusTap"
        New-Item $key -Force | Out-Null
        $kb = [int]((Get-ChildItem $Target -Recurse -File | Measure-Object Length -Sum).Sum / 1KB)
        $values = @{ DisplayName = "BusTap"; DisplayVersion = $version; InstallLocation = $Target
                     DisplayIcon = "$pyw,0"; UninstallString = "`"$ps`" $uninstall"
                     QuietUninstallString = "`"$ps`" $uninstall -Quiet" }
        foreach ($k in $values.Keys) { Set-ItemProperty $key $k $values[$k] }
        Set-ItemProperty $key NoModify 1 -Type DWord; Set-ItemProperty $key NoRepair 1 -Type DWord
        Set-ItemProperty $key EstimatedSize $kb -Type DWord
    }
    @{ version = $version; start_menu = $StartMenu; desktop = $desktop; registered = (-not $NoRegister); data = $data } |
        ConvertTo-Json | Set-Content (Join-Path $Target "install.json") -Encoding Ascii

    $verb = if ($upgrade) { "updated" } else { "installed" }
    Write-Output "BusTap $version $verb in $Target"
    if (Ask ("BusTap $version $verb in`n$Target`n`nCaptures are saved in $data\sessions.`n" +
             "For Ethernet or USB capture open Setup > Install prerequisites once.`n`nStart BusTap now?")) {
        Start-Process $pyw -ArgumentList "-I -m bustap gui" -WorkingDirectory $data
    }
    exit 0
} catch {
    Say "Setup failed: $($_.Exception.Message)" "Error"
    exit 2
}
