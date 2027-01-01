# Live Windows test for sshvpn proxy mode, run by the windows-live CI
# job. The CI user on the VPS is SFTP-only in a chroot (/upload) and
# may forward only to 1.1.1.1:443/80/53, 8.8.8.8:53 and 127.0.0.1:22
# (its own sshd, the target of the jump-host test).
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
function B64($s) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($s)) }
function FromB64($s) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)) }
function Fresh-Dir($p) {
    Remove-Item -Recurse -Force -LiteralPath $p -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force $p | Out-Null
}
# Compare-Tree checks that folder $b holds the same files as $a.
function Compare-Tree($a, $b, $label) {
    $fa = @(Get-ChildItem -Recurse -File -LiteralPath $a)
    $fb = @(Get-ChildItem -Recurse -File -LiteralPath $b)
    if ($fa.Count -ne $fb.Count) { Fail "${label}: $($fb.Count) files, want $($fa.Count)"; return }
    foreach ($f in $fa) {
        $rel = $f.FullName.Substring($a.Length)
        $g = Join-Path $b $rel
        if (-not (Test-Path -LiteralPath $g)) { Fail "${label}: $rel is missing"; continue }
        if ((Get-FileHash -LiteralPath $f.FullName).Hash -ne (Get-FileHash -LiteralPath $g).Hash) { Fail "${label}: $rel differs" }
    }
    Write-Host "${label}: $($fa.Count) files match"
}
$guiURL = 'http://127.0.0.1:18080'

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
    Run start --no-open
    $gui = Invoke-WebRequest -UseBasicParsing -Uri "$guiURL/" -TimeoutSec 10
    if ($gui.StatusCode -ne 200) { Fail "GUI answered $($gui.StatusCode)" }
    $st = Invoke-RestMethod -Uri "$guiURL/api/status" -TimeoutSec 10
    if ($st.platform -ne 'windows' -or $st.tun_supported -ne $false) { Fail "GUI status: platform=$($st.platform) tun_supported=$($st.tun_supported)" }
    Run autostart on
    $as = (& $exe autostart status) -join "`n"
    Write-Host $as
    if ($as -notmatch 'start --no-open') { Fail 'autostart does not run start --no-open' }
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

        Step "engine ${engine}: SFTP folder tree (spaces, non-ASCII names, empty file)"
        $uni = "$([char]0x6DF1)$([char]0x5C42) $([char]0x00FC)n$([char]0x00EF)code"
        $notesName = "notes $([char]0x00E9).txt"
        $treeName = "tree-$engine"
        $tree = Join-Path $env:RUNNER_TEMP $treeName
        Fresh-Dir $tree
        $deep = Join-Path (Join-Path $tree 'sub dir') $uni
        New-Item -ItemType Directory -Force $deep | Out-Null
        $bytes = New-Object byte[] (1MB)
        [Random]::new().NextBytes($bytes)
        [IO.File]::WriteAllBytes((Join-Path $tree 'top.bin'), $bytes)
        $notes = Join-Path (Join-Path $tree 'sub dir') $notesName
        [IO.File]::WriteAllText($notes, "first`n")
        [IO.File]::WriteAllBytes((Join-Path $deep 'empty.txt'), [byte[]]@())
        Run put ci $tree /upload --replace
        $back = Join-Path $env:RUNNER_TEMP "back-$engine"
        Fresh-Dir $back
        Run get ci "/upload/$treeName" $back --replace
        Compare-Tree $tree (Join-Path $back $treeName) "tree ($engine)"

        Step "engine ${engine}: a conflict without a flag is skipped"
        [IO.File]::WriteAllText($notes, "second`n")
        $out = (& $exe put ci $tree /upload 2>&1) -join "`n"
        Write-Host $out
        if ($LASTEXITCODE -ne 0) { Fail "put without a conflict flag exited $LASTEXITCODE" }
        if ($out -notmatch 'Copied 0, skipped [1-9]') { Fail 'put without a flag did not skip the existing files' }
        $back2 = Join-Path $env:RUNNER_TEMP "back2-$engine"
        Fresh-Dir $back2
        Run get ci "/upload/$treeName/sub dir" $back2 --replace
        $got = [IO.File]::ReadAllText((Join-Path (Join-Path $back2 'sub dir') $notesName))
        if ($got -ne "first`n") { Fail "a skipped file was overwritten ($engine)" } else { Write-Host 'existing file kept' }

        if ($engine -eq 'native') {
            Step 'GUI Files API: Windows local paths, remote listing, download'
            $loc = Invoke-RestMethod -Uri "$guiURL/api/files/local?path=$([Uri]::EscapeDataString((B64 $tree)))" -TimeoutSec 20
            $names = @($loc.entries | ForEach-Object { FromB64 $_.name_b64 })
            if (-not ($names -contains 'top.bin' -and $names -contains 'sub dir')) { Fail "local listing: $($names -join ', ')" }
            $subPath = FromB64 (@($loc.entries | Where-Object { (FromB64 $_.name_b64) -eq 'sub dir' })[0].path_b64)
            if ($subPath -ne (Join-Path $tree 'sub dir')) { Fail "local entry path is $subPath" }
            if ((FromB64 $loc.parent_path_b64) -ne (Split-Path $tree)) { Fail "local parent is $(FromB64 $loc.parent_path_b64)" }
            $rem = Invoke-RestMethod -Uri "$guiURL/api/files/remote?profile=ci&path=$([Uri]::EscapeDataString((B64 "/upload/$treeName/sub dir")))" -TimeoutSec 60
            $rnames = @($rem.listing.entries | ForEach-Object { FromB64 $_.name_b64 })
            if (-not ($rnames -contains $uni -and $rnames -contains $notesName)) { Fail "remote listing: $($rnames -join ', ')" }
            $guiDl = Join-Path $env:RUNNER_TEMP 'gui-dl'
            Fresh-Dir $guiDl
            $body = @{ profile = 'ci'; direction = 'download'; sources_b64 = @(B64 "/upload/$treeName"); dest_dir_b64 = (B64 $guiDl) } | ConvertTo-Json
            Invoke-RestMethod -Method Post -Uri "$guiURL/api/files/transfer" -Headers @{ Origin = $guiURL } -ContentType 'application/json' -Body $body -TimeoutSec 20 | Out-Null
            $deadline = (Get-Date).AddSeconds(120)
            do {
                Start-Sleep -Milliseconds 500
                $ts = Invoke-RestMethod -Uri "$guiURL/api/files/transfer" -TimeoutSec 20
            } while ($ts.running -and (Get-Date) -lt $deadline)
            if ($ts.running) { Fail 'GUI download still running after 120s' }
            elseif ($ts.error) { Fail "GUI download: $($ts.error)" }
            else {
                Write-Host "GUI download: copied $($ts.summary.copied), skipped $($ts.summary.skipped)"
                Compare-Tree (Join-Path $back $treeName) (Join-Path $guiDl $treeName) 'GUI download'
            }
        }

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

    Step 'jump host: the CI host reached through itself (target 127.0.0.1:22)'
    # The target is the CI host's own sshd, so its host key is pinned
    # again under 127.0.0.1; the CI user may forward to 127.0.0.1:22.
    $pins = @(($env:CI_KNOWN_HOSTS -replace "`r`n", "`n").Trim() -split "`n" |
        Where-Object { $_ -and -not $_.StartsWith('@') } |
        ForEach-Object { $f = $_ -split '\s+'; "127.0.0.1 $($f[1]) $($f[2])" })
    Add-Content -Path (Join-Path $sshDir 'known_hosts') -Value $pins
    Run vps add cijump --host 127.0.0.1 --user sshvpnci --key $key --pool 2 --jump-host $env:CI_HOST
    $listed = (& $exe vps list) -join "`n"
    Write-Host $listed
    if ($listed -notmatch '(?m)^cijump\s+sshvpnci@127\.0\.0\.1:22\s+sshvpnci@') { Fail 'vps list does not show the jump host' }
    $preview = (& $exe ssh cijump --print) -join "`n"
    Write-Host $preview
    if ($preview -notmatch 'ProxyCommand=.*-W') { Fail 'ssh preview has no ProxyCommand' }
    foreach ($engine in 'native', 'openssh') {
        Step "jump, engine ${engine}: vps test, connect, SOCKS5, put/get"
        Run vps engine cijump $engine
        Run vps test cijump
        Run connect cijump
        Run status
        $trace = (curl.exe -s --max-time 20 --socks5-hostname 127.0.0.1:1080 https://1.1.1.1/cdn-cgi/trace) -join "`n"
        if ($trace -notmatch ('(?m)^ip=' + [regex]::Escape($env:CI_HOST) + '$')) { Fail "jump ${engine}: SOCKS5 exit IP is not the VPS" }
        $name = "jump-$engine.bin"
        $src = Join-Path $env:RUNNER_TEMP $name
        $bytes = New-Object byte[] (4MB)
        [Random]::new().NextBytes($bytes)
        [IO.File]::WriteAllBytes($src, $bytes)
        $dl = Join-Path $env:RUNNER_TEMP "jump-dl-$engine"
        Fresh-Dir $dl
        Run put cijump $src /upload --replace
        Run get cijump "/upload/$name" $dl --replace
        if ((Get-FileHash $src).Hash -ne (Get-FileHash (Join-Path $dl $name)).Hash) { Fail "jump ${engine}: SFTP round trip changed the file" } else { Write-Host 'SHA256 match' }
        if ($engine -eq 'native') {
            $rem = Invoke-RestMethod -Uri "$guiURL/api/files/remote?profile=cijump&path=$([Uri]::EscapeDataString((B64 '/upload')))" -TimeoutSec 60
            $rnames = @($rem.listing.entries | ForEach-Object { FromB64 $_.name_b64 })
            if (-not ($rnames -contains $name)) { Fail "jump: GUI remote listing: $($rnames -join ', ')" } else { Write-Host 'GUI remote listing through the jump host OK' }
        }
        Run disconnect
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
