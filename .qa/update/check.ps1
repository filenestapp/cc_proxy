$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$root = Join-Path $env:RUNNER_TEMP 'aifree-isolated-updater'
$destination = Join-Path $env:RUNNER_TEMP 'aifree-desktop'
$origin = 'downloads.aifree.sg'
$hostsFile = Join-Path $env:WINDIR 'System32/drivers/etc/hosts'
$hostsBefore = [System.IO.File]::ReadAllBytes($hostsFile)
$log = Join-Path $root 'https.log'
$desktopLog = Join-Path $root 'desktop.log'
$server = $null
$runnerCertificates = @()

function Assert-Signed([string] $file) {
    $signature = Get-AuthenticodeSignature -LiteralPath $file
    if ($signature.Status -ne 'Valid' -or -not $signature.TimeStamperCertificate) {
        throw "Invalid or untimestamped Authenticode signature for $file ($($signature.Status))"
    }
}

New-Item -ItemType Directory -Path $root -Force | Out-Null
try {
    $package = @(Get-ChildItem -Path candidate -Recurse -Filter 'aifree_0.2.7_x64-setup.exe' -File)
    if ($package.Count -ne 1) { throw 'Missing Windows x64 candidate' }
    Assert-Signed $package[0].FullName

    $packageDir = Join-Path $root 'www/desktop/0.2.7/windows-x86_64'
    New-Item -ItemType Directory -Path $packageDir -Force | Out-Null
    Copy-Item $package[0].FullName $packageDir
    $manifest = @{
        version = '0.2.7'
        platforms = @{
            'windows-x86_64' = @{
                url = "https://$origin/desktop/0.2.7/windows-x86_64/$($package[0].Name)"
                signature = (Get-Content -LiteralPath "$($package[0].FullName).sig" -Raw).Trim()
            }
        }
    } | ConvertTo-Json -Depth 4
    Set-Content -LiteralPath (Join-Path $root 'www/desktop/stable.json') -Value $manifest -Encoding utf8NoBOM
    $installer = Start-Process -FilePath $package[0].FullName -ArgumentList @('/S', "/D=$destination") -Wait -PassThru
    if ($installer.ExitCode -ne 0) { throw "Candidate installer exited with $($installer.ExitCode)" }
    $cli = Join-Path $destination 'aifree.exe'
    $desktop = Join-Path $destination 'ccproxy-desktop.exe'
    if ((& $cli --version) -ne 'aifree 0.2.7') { throw 'Candidate Windows release not installed' }
    Assert-Signed $desktop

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
            $ready = (Invoke-RestMethod -TimeoutSec 2 -Uri "https://$origin/desktop/stable.json").version -eq '0.2.7'
        } catch {
            $ready = $false
        }
    } until ($ready -or $server.HasExited -or [DateTime]::UtcNow -gt $deadline)
    if (-not $ready) { throw 'Private HTTPS feed failed to start' }

    $env:SSL_CERT_FILE = Join-Path $root 'ca.crt'
    $env:NO_PROXY = $origin
    $env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS = '--disable-gpu'
    $preflightChecks = @(Get-Content -LiteralPath $log | Select-String 'GET /desktop/stable.json HTTP/1.1" 200').Count
    $desktopApp = Start-Process -FilePath $desktop -PassThru -RedirectStandardError $desktopLog
    $deadline = [DateTime]::UtcNow.AddSeconds(35)
    do {
        Start-Sleep -Seconds 1
        $checks = @(Get-Content -LiteralPath $log | Select-String 'GET /desktop/stable.json HTTP/1.1" 200').Count
        if ($checks -gt $preflightChecks -and -not $desktopApp.HasExited) {
            Write-Output 'Installed aifree 0.2.7 x64, verified Authenticode, and observed the signed Windows desktop request the HTTPS update feed.'
            exit 0
        }
        if ($desktopApp.HasExited) {
            throw "The signed Windows client exited before reading the feed ($($desktopApp.ExitCode))"
        }
    } until ([DateTime]::UtcNow -gt $deadline)
    throw 'The installed signed Windows desktop never requested the update feed'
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
