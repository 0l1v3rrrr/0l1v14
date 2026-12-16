param(
    [switch]$CheckOnly
)

$ErrorActionPreference = 'Stop'

function Test-Server {
    try {
        $health = Invoke-RestMethod -Uri 'http://127.0.0.1:8787/api/health' -TimeoutSec 2
        return ($health.app -eq 'sqlmap-ctf-runner')
    } catch {
        return $false
    }
}

if (-not (Test-Server)) {
    & (Join-Path $PSScriptRoot 'start-server.ps1')
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Milliseconds 500
        if (Test-Server) {
            break
        }
    }
}

if (-not $CheckOnly) {
    Start-Process 'http://127.0.0.1:8787/'
}
