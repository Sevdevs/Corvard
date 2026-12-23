# Downloads the latest Windows builds of subfinder, httpx, nuclei and ffuf
# into .\tools, verifying each against the release's published SHA-256
# checksums, then fetches the Nuclei templates. Nmap is checked for but not
# installed automatically (its installer also sets up the Npcap driver).
#
# Run from the release folder:
#   powershell -ExecutionPolicy Bypass -File .\install_tools.ps1

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"   # Invoke-WebRequest is far faster without the progress bar
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$root  = Split-Path -Parent $MyInvocation.MyCommand.Path
$tools = Join-Path $root "tools"
New-Item -ItemType Directory -Force -Path $tools | Out-Null

$toolset = @(
    @{ Name = "subfinder"; Repo = "projectdiscovery/subfinder" },
    @{ Name = "httpx";     Repo = "projectdiscovery/httpx" },
    @{ Name = "nuclei";    Repo = "projectdiscovery/nuclei" },
    @{ Name = "dnsx";      Repo = "projectdiscovery/dnsx" },
    @{ Name = "katana";    Repo = "projectdiscovery/katana" },
    @{ Name = "ffuf";      Repo = "ffuf/ffuf" }
)

foreach ($t in $toolset) {
    Write-Host ""
    Write-Host "== $($t.Name) ==" -ForegroundColor Cyan
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$($t.Repo)/releases/latest" `
                                 -Headers @{ "User-Agent" = "elucetic-installer" }
    $asset = $release.assets | Where-Object { $_.name -match "windows_amd64\.zip$" } | Select-Object -First 1
    if (-not $asset) { Write-Warning "No Windows x64 build in $($release.tag_name); skipping."; continue }

    $zip = Join-Path $env:TEMP $asset.name
    Write-Host "Downloading $($asset.name) ($($release.tag_name))..."
    Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $zip -UseBasicParsing

    $sumAsset = $release.assets | Where-Object { $_.name -match "checksums\.txt$" } | Select-Object -First 1
    if ($sumAsset) {
        $sums = (Invoke-WebRequest -Uri $sumAsset.browser_download_url -UseBasicParsing).Content
        if ($sums -is [byte[]]) { $sums = [Text.Encoding]::UTF8.GetString($sums) }
        $line = ($sums -split "`r?`n") | Where-Object { $_ -match [regex]::Escape($asset.name) } | Select-Object -First 1
        $expected = if ($line) { ($line.Trim() -split "\s+")[0].ToLower() } else { $null }
        $actual = (Get-FileHash -Path $zip -Algorithm SHA256).Hash.ToLower()
        if (-not $expected) {
            Write-Warning "No checksum listed for $($asset.name); continuing without verification."
        } elseif ($expected -ne $actual) {
            Remove-Item $zip -Force
            throw "Checksum mismatch for $($asset.name). Download discarded."
        } else {
            Write-Host "Checksum verified."
        }
    } else {
        Write-Warning "Release has no checksums file; continuing without verification."
    }

    $extract = Join-Path $env:TEMP ("elucetic-tool-" + $t.Name)
    if (Test-Path $extract) { Remove-Item -Recurse -Force $extract }
    Expand-Archive -Path $zip -DestinationPath $extract -Force
    $exe = Get-ChildItem -Path $extract -Recurse -Filter "$($t.Name).exe" | Select-Object -First 1
    if (-not $exe) { Write-Warning "$($t.Name).exe not found in the archive."; continue }
    Copy-Item $exe.FullName (Join-Path $tools "$($t.Name).exe") -Force
    Remove-Item $zip -Force
    Remove-Item -Recurse -Force $extract
    Write-Host "Installed $($t.Name) $($release.tag_name)" -ForegroundColor Green
}

# gowitness ships a bare .exe per release (no zip, no checksums file), so it
# is handled separately from the zip-based tools above.
Write-Host ""
Write-Host "== gowitness ==" -ForegroundColor Cyan
try {
    $gw = Invoke-RestMethod -Uri "https://api.github.com/repos/sensepost/gowitness/releases/latest" `
                            -Headers @{ "User-Agent" = "elucetic-installer" }
    $gwAsset = $gw.assets | Where-Object { $_.name -match "windows-amd64\.exe$" } | Select-Object -First 1
    if ($gwAsset) {
        Write-Host "Downloading $($gwAsset.name) ($($gw.tag_name))..."
        Invoke-WebRequest -Uri $gwAsset.browser_download_url -OutFile (Join-Path $tools "gowitness.exe") -UseBasicParsing
        Write-Host "Installed gowitness $($gw.tag_name)" -ForegroundColor Green
    } else {
        Write-Warning "No Windows x64 gowitness build found; screenshots will be unavailable."
    }
} catch {
    Write-Warning "Could not fetch gowitness: $($_.Exception.Message)"
}

$nuclei = Join-Path $tools "nuclei.exe"
if (Test-Path $nuclei) {
    Write-Host ""
    Write-Host "Downloading / updating Nuclei templates..." -ForegroundColor Cyan
    & $nuclei -update-templates -duc
}

Write-Host ""
Write-Host "sslyze (TLS checks) installs into Elucetic's Python environment the first" -ForegroundColor Cyan
Write-Host "time you run start_windows.bat - it's a pip dependency, not a download here."

Write-Host ""
$nmapFound = (Get-Command nmap -ErrorAction SilentlyContinue) -or `
             (Test-Path "${env:ProgramFiles(x86)}\Nmap\nmap.exe") -or `
             (Test-Path "$env:ProgramFiles\Nmap\nmap.exe")
if ($nmapFound) {
    Write-Host "Nmap: found." -ForegroundColor Green
} else {
    Write-Host "Nmap: not installed." -ForegroundColor Yellow
    Write-Host "  Install it from https://nmap.org/download.html (the installer includes Npcap),"
    Write-Host "  or run:  winget install -e --id Insecure.Nmap"
}
Write-Host ""
Write-Host "Done. Start Elucetic with start_windows.bat."
