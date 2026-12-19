$ErrorActionPreference = 'Stop'

$projectDir = Split-Path -Parent $PSScriptRoot
$runtimeDir = Join-Path $env:LOCALAPPDATA 'SQLMapCTFRunner'
$launcherLog = Join-Path $runtimeDir 'launcher.log'

function Write-LauncherLog {
    param([string]$Message)
    try {
        New-Item -ItemType Directory -Force -Path $runtimeDir | Out-Null
        $line = '[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
        Add-Content -LiteralPath $launcherLog -Value $line -Encoding UTF8
    } catch {
    }
}

try {
    $health = Invoke-RestMethod -Uri 'http://127.0.0.1:8787/api/health' -TimeoutSec 2
    if ($health.app -eq 'sqlmap-ctf-runner') {
        exit 0
    }
} catch {
}

try {
    $python = (Get-Command python.exe -ErrorAction SilentlyContinue).Source
    $prefixArgs = @()
    if (-not $python) {
        $py = (Get-Command py.exe -ErrorAction SilentlyContinue).Source
        if (-not $py) {
            throw 'Python 3.10+ was not found on PATH.'
        }
        $python = $py
        $prefixArgs = @('-3')
    }

    New-Item -ItemType Directory -Force -Path $runtimeDir | Out-Null
    $outLog = Join-Path $runtimeDir 'server.out.log'
    $errLog = Join-Path $runtimeDir 'server.err.log'
    $env:PYTHONDONTWRITEBYTECODE = '1'

    $localEnv = Join-Path $runtimeDir 'local.env'
    if (Test-Path -LiteralPath $localEnv) {
        Get-Content -LiteralPath $localEnv -Encoding UTF8 | ForEach-Object {
            $line = $_.Trim()
            if ($line -and -not $line.StartsWith('#') -and $line.Contains('=')) {
                $name, $value = $line -split '=', 2
                $name = $name.Trim()
                $value = $value.Trim()
                if ($name) {
                    [Environment]::SetEnvironmentVariable($name, $value, 'Process')
                }
            }
        }
    }

    $arguments = $prefixArgs + @('app.py', '--port', '8787')
    Start-Process -FilePath $python -ArgumentList $arguments -WorkingDirectory $projectDir -WindowStyle Hidden -RedirectStandardOutput $outLog -RedirectStandardError $errLog
} catch {
    Write-LauncherLog $_.Exception.Message
    exit 1
}
