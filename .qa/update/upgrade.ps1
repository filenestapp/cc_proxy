$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$root = Join-Path $env:RUNNER_TEMP 'aifree-isolated-updater'
$destination = Join-Path $env:RUNNER_TEMP 'aifree-desktop'
$origin = 'downloads.aifree.sg'
$stateRoot = Join-Path $env:APPDATA 'cc-proxy'
$marker = Join-Path $stateRoot 'qa-upgrade-marker'
$old = Join-Path $root 'old.exe'
$hostsFile = Join-Path $env:WINDIR 'System32/drivers/etc/hosts'
$hostsBefore = [System.IO.File]::ReadAllBytes($hostsFile)
$log = Join-Path $root 'https.log'
$desktopLog = Join-Path $root 'desktop.log'
$server = $null
$oldApp = $null
$runnerCertificates = @()

function Assert-Signed([string] $file) {
    $signature = Get-AuthenticodeSignature -LiteralPath $file
    if ($signature.Status -ne 'Valid' -or -not $signature.TimeStamperCertificate) {
        throw "Invalid or untimestamped Authenticode signature for $file ($($signature.Status))"
    }
}

New-Item -ItemType Directory -Path $root, $stateRoot -Force | Out-Null
try {
    Invoke-WebRequest -Uri 'https://github.com/filenestapp/cc_proxy/releases/download/desktop%2Fv0.2.7/aifree_0.2.7_x64-setup.exe' -OutFile $old
    if ((Get-FileHash $old -Algorithm SHA256).Hash -ne '0af595d414bf290a9e6a54774d9080f7f9ad78bf5c64c6f81d4f2c23586ae5a6') {
        throw 'Unexpected baseline Windows installer hash'
    }
    Assert-Signed $old
    $package = @(Get-ChildItem -Path candidate -Recurse -Filter 'aifree_0.2.8_x64-setup.exe' -File)
    if ($package.Count -ne 1) { throw 'Missing Windows x64 candidate' }
    Assert-Signed $package[0].FullName

    $packageDir = Join-Path $root 'www/desktop/0.2.8/windows-x86_64'
    New-Item -ItemType Directory -Path $packageDir -Force | Out-Null
    Copy-Item $package[0].FullName $packageDir
    $manifest = @{
        version = '0.2.8'
        platforms = @{
            'windows-x86_64' = @{
                url = "https://$origin/desktop/0.2.8/windows-x86_64/$($package[0].Name)"
                signature = (Get-Content -LiteralPath "$($package[0].FullName).sig" -Raw).Trim()
            }
        }
    } | ConvertTo-Json -Depth 4
    Set-Content -LiteralPath (Join-Path $root 'www/desktop/stable.json') -Value $manifest -Encoding utf8NoBOM
    $installer = Start-Process -FilePath $old -ArgumentList @('/S', "/D=$destination") -Wait -PassThru
    if ($installer.ExitCode -ne 0) { throw "Baseline installer exited with $($installer.ExitCode)" }
    $cli = Join-Path $destination 'aifree.exe'
    $desktop = Join-Path $destination 'ccproxy-desktop.exe'
    if ((& $cli --version) -ne 'aifree 0.2.7') { throw 'Baseline Windows release not installed' }
    Set-Content -LiteralPath $marker -Value 'preserve this profile' -Encoding utf8NoBOM

    $openssl = Join-Path $env:ProgramFiles 'Git/usr/bin/openssl.exe'
    $ext = Join-Path $root 'certificate.ext'
    @('basicConstraints=critical,CA:FALSE','keyUsage=critical,digitalSignature,keyEncipherment',
      'extendedKeyUsage=serverAuth',"subjectAltName=DNS:$origin") | Set-Content $ext -Encoding ascii
    Push-Location $root
    try {
        & $openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Isolated aifree update fixture' -addext 'basicConstraints=critical,CA:TRUE' -keyout ca.key -out ca.crt 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Temporary CA generation failed' }
        & $openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$origin" -keyout server.key -out server.csr 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Fixture HTTPS certificate request failed' }
        & $openssl x509 -req -days 1 -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -extfile certificate.ext -out server.crt 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Fixture HTTPS certificate signing failed' }
        Remove-Item -LiteralPath ca.key, server.csr
        foreach ($store in @('Cert:\LocalMachine\Root', 'Cert:\CurrentUser\Root')) {
            $certificate = Import-Certificate -FilePath (Join-Path $root 'ca.crt') -CertStoreLocation $store
            $runnerCertificates += "$store\$($certificate.Thumbprint)"
        }
    } finally {
        Pop-Location
    }

    Add-Content -Path $hostsFile -Value ("`r`n127.0.0.1 " + $origin) -Encoding ascii
    Clear-DnsClientCache
    $server = Start-Process -FilePath 'python' -ArgumentList @('-u', '.qa/update/server.py', $root) -RedirectStandardError $log -PassThru
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    do {
        Start-Sleep -Milliseconds 350
        try {
            $ready = (Invoke-RestMethod -TimeoutSec 2 -Uri "https://$origin/desktop/stable.json").version -eq '0.2.8'
        } catch {
            $ready = $false
        }
    } until ($ready -or $server.HasExited -or [DateTime]::UtcNow -gt $deadline)
    if (-not $ready) { throw 'Private HTTPS feed failed to start' }

    $env:SSL_CERT_FILE = Join-Path $root 'ca.crt'
    $env:NO_PROXY = $origin
    $env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS = '--disable-gpu'
    $oldApp = Start-Process -FilePath $desktop -PassThru -RedirectStandardError $desktopLog
    $deadline = [DateTime]::UtcNow.AddSeconds(125)
    do {
        Start-Sleep -Seconds 2
        $requests = Get-Content -LiteralPath $log -ErrorAction SilentlyContinue
        $payload = @($requests | Select-String 'GET /desktop/0.2.8/windows-x86_64/aifree_0.2.8_x64-setup.exe HTTP/1.1" 200').Count
        $checks = @($requests | Select-String 'GET /desktop/stable.json HTTP/1.1" 200').Count
        $newApp = Get-Process -Name 'ccproxy-desktop' -ErrorAction SilentlyContinue |
            Where-Object { $_.Path -eq $desktop -and $_.Id -ne $oldApp.Id }
        if ($payload -gt 0 -and $checks -ge 3 -and $newApp -and (Test-Path $cli) -and
            ((& $cli --version) -eq 'aifree 0.2.8')) {
            Assert-Signed $desktop
            if ((Get-Content -LiteralPath $marker) -ne 'preserve this profile') { throw 'Profile marker was lost' }
            Write-Output 'Installed signed Windows x64 0.2.7, fetched and installed signed 0.2.8, and reopened the feed after restart with the same profile.'
            exit 0
        }
        if ($payload -eq 0 -and $oldApp.HasExited) {
            throw "The baseline GUI exited before fetching the update ($($oldApp.ExitCode))"
        }
    } until ([DateTime]::UtcNow -gt $deadline)
    throw 'The Windows client did not complete the updater acceptance check'
} finally {
    if (Test-Path $log) { Get-Content -LiteralPath $log -Tail 15 }
    if (Test-Path $desktopLog) { Get-Content -LiteralPath $desktopLog -Tail 15 }
    if ($server -and -not $server.HasExited) { Stop-Process -Id $server.Id }
    Get-Process -Name 'ccproxy-desktop' -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -eq $desktop } | Stop-Process -ErrorAction SilentlyContinue
    $runnerCertificates | ForEach-Object { if (Test-Path -LiteralPath $_) { Remove-Item -LiteralPath $_ } }
    [System.IO.File]::WriteAllBytes($hostsFile, $hostsBefore)
    Clear-DnsClientCache
    $fixtureKey = Join-Path $root 'server.key'
    if (Test-Path $fixtureKey) { Remove-Item -LiteralPath $fixtureKey }
}
