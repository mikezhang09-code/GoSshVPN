# Live Windows test for sshvpn proxy mode, run by the windows-live CI
# job. The CI user on the VPS is SFTP-only in a chroot (/upload) and
# may forward only to 1.1.1.1:443/80/53 and 8.8.8.8:53.
$ErrorActionPreference = 'Stop'
$exe = Join-Path $PWD 'sshvpn.exe'
$state = Join-Path $env:LOCALAPPDATA 'sshvpn'
$failed = $false
$exportFile = Join-Path $env:RUNNER_TEMP 'ci-profiles.sshvpn'

function Step($msg) { Write-Host "`n=== $msg" }
function Fail($msg) { Write-Host "FAIL: $msg"; $script:failed = $true }
function Run {
    & $exe @args
    if ($LASTEXITCODE -ne 0) { throw "sshvpn $($args -join ' ') exited $LASTEXITCODE" }
}
function Procs($name) { @(Get-Process -Name $name -ErrorAction SilentlyContinue) }

foreach ($v in 'CI_HOST', 'CI_KEY', 'CI_KNOWN_HOSTS') {
    if (-not [Environment]::GetEnvironmentVariable($v)) { throw "$v is not set" }
}

Step 'setup: key, pinned host key'
$sshDir = Join-Path $env:USERPROFILE '.ssh'
New-Item -ItemType Directory -Force $sshDir | Out-Null
$key = Join-Path $sshDir 'sshvpn_ci'
[IO.File]::WriteAllText($key, ($env:CI_KEY -replace "`r`n", "`n").TrimEnd() + "`n")
icacls $key /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null
Add-Content -Path (Join-Path $sshDir 'known_hosts') -Value ($env:CI_KNOWN_HOSTS -replace "`r`n", "`n").TrimEnd()
Run version

try {
    Step 'start (daemon + GUI in the background)'
    Run start
    $gui = Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:18080/' -TimeoutSec 10
    if ($gui.StatusCode -ne 200) { Fail "GUI answered $($gui.StatusCode)" }
    Run autostart on
    Run autostart status
    Run autostart off

    Step 'add the CI VPS'
    Run vps add ci --host $env:CI_HOST --user sshvpnci --key $key --pool 2
    Run vps list

    Step 'sshvpn ssh --print (OpenSSH command preview)'
    $preview = (& $exe ssh ci --print) -join "`n"
    Write-Host $preview
    if ($preview -notmatch '^ssh -i .*sshvpn_ci.* sshvpnci@') { Fail 'unexpected ssh preview' }

    Step 'TUN mode is refused on Windows'
    & $exe connect ci --mode tun
    if ($LASTEXITCODE -eq 0) { Fail 'connect --mode tun succeeded on Windows' }

    Step 'export, delete and re-import the CI VPS (the engines below use the imported key)'
    $env:SSHVPN_PASSPHRASE = 'ci-export-passphrase'
    Run vps export $exportFile ci
    Run vps rm ci
    Remove-Item -Force $key
    Run vps import $exportFile --list
    Run vps import $exportFile
    Remove-Item Env:SSHVPN_PASSPHRASE
    if (-not (Test-Path $key)) { Fail "import did not restore the key at $key" }
    $listed = (& $exe vps list) -join "`n"
    if ($listed -notmatch '(?m)^ci\s') { Fail 'ci is missing after import' }

    foreach ($engine in 'native', 'openssh') {
        Step "engine ${engine}: connect"
        Run vps engine ci $engine
        Run connect ci
        Run status

        Step "engine ${engine}: SOCKS5, HTTP proxy, DNS"
        $trace = (curl.exe -s --max-time 20 --socks5-hostname 127.0.0.1:1080 https://1.1.1.1/cdn-cgi/trace) -join "`n"
        if ($trace -notmatch ('(?m)^ip=' + [regex]::Escape($env:CI_HOST) + '$')) { Fail "SOCKS5 exit IP is not the VPS" }
        $trace = (curl.exe -s --max-time 20 -x http://127.0.0.1:8080 https://1.1.1.1/cdn-cgi/trace) -join "`n"
        if ($trace -notmatch ('(?m)^ip=' + [regex]::Escape($env:CI_HOST) + '$')) { Fail "HTTP CONNECT exit IP is not the VPS" }
        # Plain HTTP: 1.1.1.1 answers port 80 with a redirect to HTTPS,
        # so follow it (the second hop goes through CONNECT).
        $code = curl.exe -s --max-time 20 -x http://127.0.0.1:8080 -o NUL -w '%{http_code}' http://1.1.1.1/cdn-cgi/trace
        if ($code -notmatch '^[23]\d\d$') { Fail "plain HTTP through the proxy answered $code" }
        $trace = (curl.exe -sL --max-time 20 -x http://127.0.0.1:8080 http://1.1.1.1/cdn-cgi/trace) -join "`n"
        if ($trace -notmatch ('(?m)^ip=' + [regex]::Escape($env:CI_HOST) + '$')) { Fail "HTTP proxy exit IP is not the VPS" }
        $dns = Resolve-DnsName -Name one.one.one.one -Type A -Server 127.0.0.1 -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue
        if (-not ($dns | Where-Object { $_.IPAddress -eq '1.1.1.1' })) { Fail "DNS via 127.0.0.1:53 did not resolve one.one.one.one" }

        Step "engine ${engine}: SFTP put/get round trip"
        $name = "live-$engine.bin"
        $src = Join-Path $env:RUNNER_TEMP $name
        $bytes = New-Object byte[] (8MB)
        [Random]::new().NextBytes($bytes)
        [IO.File]::WriteAllBytes($src, $bytes)
        $dl = Join-Path $env:RUNNER_TEMP "dl-$engine"
        New-Item -ItemType Directory -Force $dl | Out-Null
        Run put ci $src /upload --replace
        Run get ci "/upload/$name" $dl --replace
        $a = (Get-FileHash $src).Hash
        $b = (Get-FileHash (Join-Path $dl $name)).Hash
        if ($a -ne $b) { Fail "SFTP round trip changed the file ($engine)" } else { Write-Host "SHA256 match $a" }

        if ($engine -eq 'openssh') {
            Step 'openssh: ssh.exe children die with a killed daemon (job object)'
            $n = (Procs ssh).Count
            Write-Host "ssh.exe running: $n"
            if ($n -lt 1) { Fail 'no ssh.exe children while connected with the openssh engine' }
            $dpid = [int](Get-Content (Join-Path $state 'daemon.pid'))
            Stop-Process -Id $dpid -Force
            Start-Sleep -Seconds 3
            $n = (Procs ssh).Count
            if ($n -ne 0) { Fail "$n ssh.exe left after the daemon was killed" } else { Write-Host 'no ssh.exe left' }
            Run start --no-gui
        } else {
            Run disconnect
        }
    }

    Step 'stop'
    $out = (& $exe stop 2>&1) -join "`n"
    Write-Host $out
    if ($LASTEXITCODE -ne 0) { Fail "sshvpn stop exited $LASTEXITCODE" }
    if ($out -match 'still answering') { Fail 'stop left the control socket answering' }
    & $exe status | Out-Null
    Start-Sleep -Seconds 2
    $left = (Procs sshvpn).Count + (Procs ssh).Count
    if ($left -ne 0) { Fail "$left sshvpn.exe/ssh.exe processes left after stop" }
}
catch {
    Fail $_
}
finally {
    foreach ($f in 'daemon.log', 'gui.log') {
        $p = Join-Path $state $f
        if (Test-Path $p) { Step "$f (last 60 lines)"; Get-Content $p -Tail 60 }
    }
    & $exe stop 2>$null | Out-Null
    Remove-Item -Force $key, "$key.pub", $exportFile -ErrorAction SilentlyContinue
}
if ($failed) { exit 1 }
Write-Host "`nLIVE TEST PASSED"
