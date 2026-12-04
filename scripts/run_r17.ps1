# R17 on one machine without building images: two API instances, one worker, nginx in front.
#   powershell -ExecutionPolicy Bypass -File scripts\run_r17.ps1
# Then open http://localhost:8080 (through nginx). To show failover:
#   Stop-Process -Id <api-1 pid>      -> nginx routes to api-2 within its fail_timeout; the UI keeps working
#   Stop-Process -Id <worker pid>     -> the API stays up, actions queue, alert (2) fires on GET /meta
#   python -m chabagan.worker         -> queued work resumes; a replayed action is applied once
# nginx runs from Docker with pset_final/stack/lb/nginx.conf (upstreams host.docker.internal:8001/8002).
# Without Docker, any local nginx works with the same file (change the upstream hosts to 127.0.0.1).
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$env:CHABAGAN_WORKER = "external"
$procs = @()
foreach ($i in 1, 2) {
    $env:CHABAGAN_INSTANCE = "api-$i"
    $procs += Start-Process python -ArgumentList "-m", "uvicorn", "chabagan.adapters.api.app:app", "--port", "800$i" `
        -PassThru -WindowStyle Minimized
}
$env:CHABAGAN_INSTANCE = "worker-1"
$procs += Start-Process python -ArgumentList "-m", "chabagan.worker", "--name", "worker-1" -PassThru -WindowStyle Minimized
Write-Host "api-1 pid $($procs[0].Id) on :8001, api-2 pid $($procs[1].Id) on :8002, worker pid $($procs[2].Id)"
$conf = Join-Path $root "pset_final\stack\lb\nginx.conf"
docker run -d --rm --name chabagan-lb -p 8080:8080 -v "${conf}:/etc/nginx/nginx.conf:ro" `
    --add-host=host.docker.internal:host-gateway nginx:1.27.2-alpine | Out-Null
if ($LASTEXITCODE -eq 0) { Write-Host "nginx on http://localhost:8080 (docker rm -f chabagan-lb to stop)" }
else { Write-Host "Docker is not running: start nginx with $conf yourself, or use :8001 / :8002 directly" }
