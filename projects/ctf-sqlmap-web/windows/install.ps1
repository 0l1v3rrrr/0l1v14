param(
    [switch]$StartOnLogin,
    [switch]$Remove
)

$ErrorActionPreference = 'Stop'

$projectDir = Split-Path -Parent $PSScriptRoot
$desktop = [Environment]::GetFolderPath('Desktop')
$startup = [Environment]::GetFolderPath('Startup')
$desktopLink = Join-Path $desktop 'SQLMap CTF Runner.lnk'
$startupLink = Join-Path $startup 'SQLMap CTF Runner (server).lnk'

if ($Remove) {
    foreach ($path in @($desktopLink, $startupLink)) {
        if (Test-Path -LiteralPath $path) {
            Remove-Item -LiteralPath $path -Force
        }
    }
    Write-Host 'SQLMap CTF Runner shortcuts removed.'
    exit 0
}

$powershell = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
$icon = Join-Path $PSScriptRoot 'app.ico'
$openScript = Join-Path $PSScriptRoot 'open-runner.ps1'
$serverScript = Join-Path $PSScriptRoot 'start-server.ps1'

foreach ($required in @($powershell, $icon, $openScript, $serverScript)) {
    if (-not (Test-Path -LiteralPath $required)) {
        throw "Required file not found: $required"
    }
}

$runtimeDir = Join-Path $env:LOCALAPPDATA 'SQLMapCTFRunner'
New-Item -ItemType Directory -Force -Path $runtimeDir | Out-Null

$shell = New-Object -ComObject WScript.Shell
$runtimeIcon = Join-Path $runtimeDir 'app.ico'
Copy-Item -LiteralPath $icon -Destination $runtimeIcon -Force

$shortcut = $shell.CreateShortcut($desktopLink)
$shortcut.TargetPath = $powershell
$shortcut.Arguments = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $openScript + '"'
$shortcut.WorkingDirectory = $projectDir
$shortcut.IconLocation = $runtimeIcon + ',0'
$shortcut.Description = 'Open SQLMap CTF Runner'
$shortcut.WindowStyle = 7
$shortcut.Save()

if ($StartOnLogin) {
    $shortcut = $shell.CreateShortcut($startupLink)
    $shortcut.TargetPath = $powershell
    $shortcut.Arguments = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $serverScript + '"'
    $shortcut.WorkingDirectory = $projectDir
    $shortcut.IconLocation = $runtimeIcon + ',0'
    $shortcut.Description = 'Start SQLMap CTF Runner local server at login'
    $shortcut.WindowStyle = 7
    $shortcut.Save()
    Write-Host 'Login auto-start enabled.'
} elseif (Test-Path -LiteralPath $startupLink) {
    Remove-Item -LiteralPath $startupLink -Force
    Write-Host 'Existing login auto-start removed.'
}

Write-Host "Desktop shortcut: $desktopLink"
Write-Host "Runtime log: $runtimeDir\launcher.log"
Write-Host 'Start the shortcut to open http://127.0.0.1:8787/'
