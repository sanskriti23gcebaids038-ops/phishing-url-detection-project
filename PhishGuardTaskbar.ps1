$ErrorActionPreference = "Stop"
$project = Split-Path -Parent $MyInvocation.MyCommand.Path
$python = Join-Path $project ".venv\Scripts\python.exe"
$url = "http://127.0.0.1:8765"
$healthUrl = "$url/_stcore/health"
$server = $null
$startedServer = $false

try {
    if (-not (Test-Path -LiteralPath $python)) {
        throw "Python environment not found. Run the setup commands in README.md first."
    }

    $healthy = $false
    try {
        $response = Invoke-WebRequest -Uri $healthUrl -UseBasicParsing -TimeoutSec 2
        $healthy = $response.StatusCode -eq 200 -and $response.Content.Trim() -eq "ok"
    } catch {
        $healthy = $false
    }

    if (-not $healthy) {
        $logFolder = Join-Path $project "logs"
        New-Item -ItemType Directory -Path $logFolder -Force | Out-Null
        $stdout = Join-Path $logFolder "taskbar-app.log"
        $stderr = Join-Path $logFolder "taskbar-app-error.log"
        $streamlitArgs = "-m streamlit run app.py --server.headless=true --server.address=127.0.0.1 --server.port=8765"
        $server = Start-Process -FilePath $python -ArgumentList $streamlitArgs -WorkingDirectory $project -WindowStyle Hidden -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
        $startedServer = $true

        for ($attempt = 0; $attempt -lt 90; $attempt++) {
            Start-Sleep -Milliseconds 500
            if ($server.HasExited) {
                throw "PhishGuard did not start. See logs\taskbar-app-error.log."
            }
            try {
                $response = Invoke-WebRequest -Uri $healthUrl -UseBasicParsing -TimeoutSec 2
                if ($response.StatusCode -eq 200 -and $response.Content.Trim() -eq "ok") {
                    $healthy = $true
                    break
                }
            } catch {
                # Streamlit may need a few seconds to start.
            }
        }
        if (-not $healthy) {
            throw "PhishGuard did not start in time. See logs\taskbar-app-error.log."
        }
    }

    $programFiles = [Environment]::GetFolderPath("ProgramFiles")
    $programFilesX86 = [Environment]::GetFolderPath("ProgramFilesX86")
    $browserCandidates = @(
        (Join-Path $programFilesX86 "Microsoft\Edge\Application\msedge.exe"),
        (Join-Path $programFiles "Microsoft\Edge\Application\msedge.exe"),
        (Join-Path $programFiles "Google\Chrome\Application\chrome.exe"),
        (Join-Path $programFilesX86 "Google\Chrome\Application\chrome.exe"),
        (Join-Path $env:LOCALAPPDATA "Google\Chrome\Application\chrome.exe")
    )
    $browserPath = $browserCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if ($browserPath) {
        $profile = Join-Path $env:LOCALAPPDATA "PhishGuard\BrowserProfile"
        New-Item -ItemType Directory -Path $profile -Force | Out-Null
        $quote = [char]34
        $browserArgs = "--app=$url --user-data-dir=$quote$profile$quote --no-first-run"
        $window = Start-Process -FilePath $browserPath -ArgumentList $browserArgs -PassThru
        $window.WaitForExit()
    } else {
        $startedServer = $false
        Start-Process $url
        Add-Type -AssemblyName System.Windows.Forms
        [System.Windows.Forms.MessageBox]::Show(
            "PhishGuard opened in your default browser. The local server will stay on until you close it manually.",
            "PhishGuard"
        ) | Out-Null
    }
} catch {
    Add-Type -AssemblyName System.Windows.Forms
    [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, "PhishGuard") | Out-Null
} finally {
    if ($startedServer -and $server -and -not $server.HasExited) {
        Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
    }
}
