#Requires -Version 5.1
<#
.SYNOPSIS
Installs a SHA256-verified XOps CLI release for Windows (x64 or ARM64).
.PARAMETER Version
Release version (latest, v0.12.0 or 0.12.0). Defaults to XOPS_VERSION or latest.
.PARAMETER Repo
GitHub owner/repository. Defaults to XOPS_REPO or wentf9/xops-cli.
.PARAMETER GitHubToken
Optional token for GitHub API and private assets. Defaults to GITHUB_TOKEN or GH_TOKEN.
.PARAMETER InstallDir
Destination directory. Defaults to XOPS_INSTALL_DIR or LOCALAPPDATA\Programs\xops.
.PARAMETER NoPath
Skip updating the user and current process PATH.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string]$Version = $(if ($env:XOPS_VERSION) { $env:XOPS_VERSION } else { 'latest' }),
    [ValidatePattern('^(?!\.{1,2}/)[A-Za-z0-9_.-]+/(?!\.{1,2}$)[A-Za-z0-9_.-]+$')]
    [string]$Repo = $(if ($env:XOPS_REPO) { $env:XOPS_REPO } else { 'wentf9/xops-cli' }),
    [string]$GitHubToken = $(if ($env:GITHUB_TOKEN) { $env:GITHUB_TOKEN } else { $env:GH_TOKEN }),
    [string]$InstallDir = $(if ($env:XOPS_INSTALL_DIR) { $env:XOPS_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\xops' }),
    [switch]$NoPath
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    throw 'This installer only supports Windows.'
}

$repoSegments = $Repo -split '/'
if ($repoSegments.Count -ne 2 -or $repoSegments[0] -eq '.' -or $repoSegments[0] -eq '..' -or $repoSegments[1] -eq '.' -or $repoSegments[1] -eq '..') {
    throw 'Repo must be owner/repository and must not contain . or .. path segments.'
}

# Query machine registry first so x64-emulated PowerShell on Windows 11 ARM64 still detects ARM64.
$architecture = $null
try {
    $regArch = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' `
        -Name 'PROCESSOR_ARCHITECTURE' -ErrorAction SilentlyContinue
    if ($regArch -and $regArch.PROCESSOR_ARCHITECTURE) {
        $architecture = [string]$regArch.PROCESSOR_ARCHITECTURE
    }
} catch {
    $architecture = $null
}
if (-not $architecture) {
    $architecture = $env:PROCESSOR_ARCHITEW6432
}
if (-not $architecture) {
    $architecture = $env:PROCESSOR_ARCHITECTURE
}
$architecture = "$architecture".Trim().ToUpperInvariant()
switch ($architecture) {
    'AMD64' {
        $archiveAssetName = 'xops-windows-amd64.zip'
        $legacyAssetName = 'xops.exe'
    }
    'ARM64' {
        $archiveAssetName = 'xops-windows-arm64.zip'
        $legacyAssetName = 'xops-arm64.exe'
    }
    default { throw "Unsupported Windows architecture: $architecture" }
}

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    throw 'InstallDir must not be empty.'
}
$InstallDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($InstallDir.Trim())
if ($InstallDir.Contains(';')) {
    throw 'InstallDir must not contain a semicolon (PATH separator).'
}
$script:tempFiles = New-Object 'System.Collections.Generic.List[string]'
$script:stage = 'Preparing installation'
$headers = @{ 'User-Agent' = 'xops-installer'; 'Accept' = 'application/vnd.github+json' }
if ($GitHubToken) { $headers['Authorization'] = "Bearer $GitHubToken" }
$releaseURL = "https://api.github.com/repos/$Repo/releases/latest"
if ($Version -ne 'latest') {
    $tag = if ($Version.StartsWith('v')) { $Version } else { "v$Version" }
    $releaseURL = "https://api.github.com/repos/$Repo/releases/tags/$([Uri]::EscapeDataString($tag))"
}

function Resolve-ReleaseAsset($Release, [string]$ArchiveName, [string]$LegacyName) {
    $assets = @($Release.assets | Where-Object { $_.name -ceq $ArchiveName })
    if ($assets.Count -eq 0) {
        $assets = @($Release.assets | Where-Object { $_.name -ceq $LegacyName })
    }
    if ($assets.Count -ne 1 -or -not $assets[0].browser_download_url) {
        throw "Release $($Release.tag_name) does not contain a unique $ArchiveName (or legacy $LegacyName) asset for $architecture. Check https://github.com/$Repo/releases."
    }
    $assetName = [string]$assets[0].name
    $digest = [string]$assets[0].digest
    if ($digest -cnotmatch '^sha256:([a-fA-F0-9]{64})$') {
        throw "Release asset $assetName has no valid GitHub SHA256 digest. Choose a release whose asset metadata includes a SHA256 digest."
    }
    return @{
        Asset        = $assets[0]
        Name         = $assetName
        ExpectedHash = $Matches[1]
    }
}

$script:allowedDownloadHosts = @(
    'github.com',
    'objects.githubusercontent.com',
    'release-assets.githubusercontent.com',
    'codeload.github.com'
)

function Get-LocationHeader($Headers) {
    if ($null -eq $Headers) { return $null }
    if ($Headers -is [System.Collections.IDictionary]) {
        foreach ($key in $Headers.Keys) {
            if ("$key" -ieq 'Location') {
                $val = $Headers[$key]
                if ($null -ne $val) {
                    $first = @($val)[0]
                    if ($first -is [Uri]) { return $first.OriginalString }
                    return [string]$first
                }
            }
        }
        return $null
    }
    if ($Headers -is [System.Collections.Specialized.NameValueCollection]) {
        return $Headers.Get('Location')
    }
    if ($null -ne $Headers.PSObject.Properties['Location'] -and $null -ne $Headers.Location) {
        if ($Headers.Location -is [Uri]) { return $Headers.Location.OriginalString }
        return [string]$Headers.Location
    }
    if ($Headers.PSObject.Methods['TryGetValues']) {
        [System.Collections.Generic.IEnumerable[string]]$values = $null
        if ($Headers.TryGetValues('Location', [ref]$values)) {
            $first = @($values)[0]
            if ($null -ne $first) { return [string]$first }
        }
    }
    return $null
}

function Save-ReleaseAsset($Asset, [string]$OutputFile) {
    $maxRedirects = 5
    if ($GitHubToken) {
        if ("$($Asset.id)" -notmatch '^\d+$') { throw 'Release asset has no valid GitHub asset ID.' }
        $currentUri = New-Object -TypeName System.Uri -ArgumentList "https://api.github.com/repos/$Repo/releases/assets/$($Asset.id)"
        $requestHeaders = @{
            'User-Agent'    = 'xops-installer'
            'Accept'        = 'application/octet-stream'
            'Authorization' = "Bearer $GitHubToken"
        }
    } else {
        try {
            $currentUri = New-Object -TypeName System.Uri -ArgumentList ([string]$Asset.browser_download_url)
        } catch {
            throw 'Release asset must have an HTTPS download URL on github.com.'
        }
        if (-not $currentUri.IsAbsoluteUri -or $currentUri.Scheme -ne 'https' -or $currentUri.Host -ne 'github.com' -or -not [string]::IsNullOrEmpty($currentUri.UserInfo) -or -not $currentUri.IsDefaultPort) {
            throw 'Release asset must have an HTTPS download URL on github.com.'
        }
        $requestHeaders = @{
            'User-Agent' = 'xops-installer'
            'Accept'     = 'application/octet-stream'
        }
    }

    for ($hop = 0; $hop -le $maxRedirects; $hop++) {
        $response = $null
        $caughtError = $null
        $iwrErr = @()
        try {
            $response = Invoke-WebRequest -UseBasicParsing -Uri $currentUri -Headers $requestHeaders `
                -OutFile $OutputFile -PassThru -MaximumRedirection 0 -TimeoutSec 300 `
                -ErrorAction SilentlyContinue -ErrorVariable iwrErr
        } catch {
            $caughtError = $_
        }

        $statusCode = $null
        $location = $null
        if ($null -ne $response) {
            $statusCode = [int]$response.StatusCode
            $location = Get-LocationHeader $response.Headers
        } else {
            $errRecord = $null
            if ($null -ne $caughtError) {
                $errRecord = $caughtError
            } elseif ($iwrErr -and $iwrErr.Count -gt 0) {
                foreach ($item in $iwrErr) {
                    if ($null -ne $item -and $null -ne $item.Exception -and $null -ne $item.Exception.Response) {
                        $errRecord = $item
                        break
                    }
                }
                if ($null -eq $errRecord) {
                    $errRecord = $iwrErr[0]
                }
            }
            if ($null -ne $errRecord -and $null -ne $errRecord.Exception -and $null -ne $errRecord.Exception.Response) {
                $errResp = $errRecord.Exception.Response
                $statusCode = [int]$errResp.StatusCode
                if ($statusCode -notin @(301, 302, 303, 307, 308)) {
                    throw $errRecord
                }
                $location = Get-LocationHeader $errResp.Headers
                if ($errResp -is [System.IDisposable]) {
                    $errResp.Dispose()
                }
            } elseif ($null -ne $errRecord) {
                throw $errRecord
            } else {
                throw 'Release asset download returned no HTTP response.'
            }
        }

        if ($statusCode -eq 200) {
            return
        }

        if (Test-Path -LiteralPath $OutputFile) {
            Remove-Item -LiteralPath $OutputFile -Force -ErrorAction SilentlyContinue
        }

        if ($statusCode -in @(301, 302, 303, 307, 308)) {
            if ($hop -eq $maxRedirects) {
                throw "Release asset download exceeded $maxRedirects redirects."
            }
            if ([string]::IsNullOrWhiteSpace($location)) {
                throw "Release asset redirect (HTTP $statusCode) is missing a Location header."
            }
            try {
                $redirectUri = New-Object -TypeName System.Uri -ArgumentList @($currentUri, $location.Trim())
            } catch {
                throw 'Release asset redirect returned an invalid Location URI.'
            }
            if (-not $redirectUri.IsAbsoluteUri -or $redirectUri.Scheme -ne 'https' -or -not [string]::IsNullOrEmpty($redirectUri.UserInfo) -or -not $redirectUri.IsDefaultPort -or ($script:allowedDownloadHosts -notcontains $redirectUri.Host.ToLowerInvariant())) {
                throw "Refusing to follow redirect to disallowed location '$($redirectUri.Scheme)://$($redirectUri.Host)'."
            }
            $currentUri = $redirectUri
            $requestHeaders = @{ 'User-Agent' = 'xops-installer' }
            continue
        }

        throw "Unexpected HTTP status $statusCode while downloading release asset."
    }
}

function Expand-XopsZipBinary([string]$ZipPath, [string]$OutputFile, [string]$ExpectedEntryName) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        if ($archive.Entries.Count -ne 1 -or $archive.Entries[0].FullName -cne $ExpectedEntryName) {
            throw 'Release archive contains unexpected entries; existing installation was not replaced.'
        }
        $inStream = $archive.Entries[0].Open()
        try {
            $outStream = [System.IO.File]::Open($OutputFile, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            try {
                $inStream.CopyTo($outStream)
            } finally {
                $outStream.Dispose()
            }
        } finally {
            $inStream.Dispose()
        }
    } finally {
        $archive.Dispose()
    }
}

function Get-StagedReleaseBinary($AssetInfo, [string]$ExpectedEntryName, [string]$ReleaseTag, [string]$TempPrefix) {
    $assetName = $AssetInfo.Name
    $expectedHash = $AssetInfo.ExpectedHash
    # Stage beside destination so System.IO.File::Replace stays on the same volume.
    $dlFile = Join-Path $InstallDir (".${TempPrefix}-dl-" + [Guid]::NewGuid().ToString('N') + '.tmp')
    $script:tempFiles.Add($dlFile)

    $script:stage = "Downloading $assetName from $Repo ($ReleaseTag)"
    Write-Host "Downloading $assetName ($ReleaseTag)..."
    Save-ReleaseAsset $AssetInfo.Asset $dlFile
    if ((Get-Item -LiteralPath $dlFile -Force).Length -eq 0) {
        throw 'The downloaded file is empty.'
    }

    $script:stage = "Verifying SHA256 for $assetName"
    $actualHash = (Get-FileHash -LiteralPath $dlFile -Algorithm SHA256).Hash
    if ($actualHash -ne $expectedHash) {
        throw "SHA256 mismatch for $assetName. Expected $expectedHash; received $actualHash. Existing installation was not replaced."
    }
    Write-Host "SHA256 verified: $actualHash"

    if ($assetName.EndsWith('.zip')) {
        $script:stage = "Extracting $assetName"
        $stagedFile = Join-Path $InstallDir (".${TempPrefix}-" + [Guid]::NewGuid().ToString('N') + '.tmp')
        $script:tempFiles.Add($stagedFile)
        Expand-XopsZipBinary -ZipPath $dlFile -OutputFile $stagedFile -ExpectedEntryName $ExpectedEntryName
        if ((Get-Item -LiteralPath $stagedFile -Force).Length -eq 0) {
            throw 'The extracted binary is empty.'
        }
        Remove-Item -LiteralPath $dlFile -Force -ErrorAction SilentlyContinue
        return $stagedFile
    }
    return $dlFile
}

function Install-StagedBinary([string]$StagedFile, [string]$Destination) {
    $script:stage = "Installing '$Destination' (close running XOps processes and check write permissions)"
    if (Test-Path -LiteralPath $Destination) {
        # A failed replacement (e.g. binary is running) preserves the old binary.
        [System.IO.File]::Replace($StagedFile, $Destination, [System.Management.Automation.Language.NullString]::Value)
    } else {
        [System.IO.File]::Move($StagedFile, $Destination)
    }
}

function Write-InstallReceipt([string]$InstalledVersion, [string]$BinaryPath) {
    $xopsHome = if (-not [string]::IsNullOrWhiteSpace($env:XOPS_HOME)) { $env:XOPS_HOME.Trim() } else { Join-Path $env:USERPROFILE '.xops' }
    $xopsHome = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($xopsHome)
    $receiptPath = Join-Path $xopsHome 'install-receipt.json'
    $script:stage = "Writing installation receipt '$receiptPath'"
    New-Item -ItemType Directory -Path $xopsHome -Force | Out-Null

    $receiptObj = [ordered]@{
        schema_version    = 1
        install_method    = 'script'
        repo              = $Repo
        install_dir       = $InstallDir
        binary_path       = $BinaryPath
        installed_version = $InstalledVersion
        installed_at      = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    }
    $receiptJson = ($receiptObj | ConvertTo-Json -Depth 2) + "`n"
    $receiptTemp = Join-Path $xopsHome ('.install-receipt-' + [Guid]::NewGuid().ToString('N') + '.tmp')
    $script:tempFiles.Add($receiptTemp)
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($receiptTemp, $receiptJson, $utf8NoBom)
    if (Test-Path -LiteralPath $receiptPath) {
        [System.IO.File]::Replace($receiptTemp, $receiptPath, [System.Management.Automation.Language.NullString]::Value)
    } else {
        [System.IO.File]::Move($receiptTemp, $receiptPath)
    }
}

$previousSecurityProtocol = [Net.ServicePointManager]::SecurityProtocol
try {
    # Windows PowerShell 5.1 may otherwise default to an older TLS version.
    [Net.ServicePointManager]::SecurityProtocol = $previousSecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $script:stage = "Fetching release '$Version' from $Repo"
    Write-Host "$($script:stage)..."
    $release = Invoke-RestMethod -Uri $releaseURL -Headers $headers -TimeoutSec 30
    if (-not $release.tag_name) {
        throw "Release metadata from $Repo is missing tag_name."
    }
    $releaseTag = [string]$release.tag_name

    $xopsAssetInfo = Resolve-ReleaseAsset -Release $release -ArchiveName $archiveAssetName -LegacyName $legacyAssetName

    $script:stage = "Creating installation directory '$InstallDir' (check write permissions)"
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null

    $stagedXops = Get-StagedReleaseBinary -AssetInfo $xopsAssetInfo -ExpectedEntryName 'xops.exe' -ReleaseTag $releaseTag -TempPrefix 'xops'

    $script:stage = "Cleaning up stale backup binaries in '$InstallDir'"
    Get-ChildItem -LiteralPath $InstallDir -Force -ErrorAction SilentlyContinue |
        Where-Object {
            -not $_.PSIsContainer -and
            (($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) -and
            $_.Name -imatch '^\.xops\.exe(\..+)?\.old$'
        } |
        ForEach-Object {
            Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
        }

    $destination = Join-Path $InstallDir 'xops.exe'
    Install-StagedBinary -StagedFile $stagedXops -Destination $destination

    Write-InstallReceipt -InstalledVersion $releaseTag -BinaryPath $destination

    if (-not $NoPath) {
        $script:stage = "Updating user PATH (binary installed at '$destination'; retry with -NoPath to skip this step)"
        # Read User PATH separately; never persist the merged process/machine PATH.
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        $userEntries = @($userPath -split ';' | Where-Object { $_ })
        $normalizedEntries = @($userEntries | ForEach-Object {
            [Environment]::ExpandEnvironmentVariables($_).Trim().TrimEnd('\')
        })
        if ($normalizedEntries -notcontains $InstallDir.TrimEnd('\')) {
            $newUserPath = (@($userEntries) + $InstallDir) -join ';'
            [Environment]::SetEnvironmentVariable('Path', $newUserPath, 'User')
        }
        $processEntries = @($env:PATH -split ';' | ForEach-Object { $_.Trim().TrimEnd('\') })
        if ($processEntries -notcontains $InstallDir.TrimEnd('\')) {
            $env:PATH = $InstallDir + ';' + $env:PATH
        }
    }

    Write-Host "Installed XOps CLI $releaseTag to $destination"
    if ($NoPath) {
        Write-Host "Run: & '$destination' --help"
    } else {
        Write-Host 'Run: xops --help. Restart other terminals to pick up the updated user PATH.'
    }
} catch {
    $message = $_.Exception.Message
    $statusCode = $null
    if ($_.Exception.Response) { $statusCode = [int]$_.Exception.Response.StatusCode }
    switch ($statusCode) {
        401 { $message = 'GitHub authentication failed (HTTP 401). Check GITHUB_TOKEN / GH_TOKEN or -GitHubToken.' }
        403 { $message = 'GitHub denied access or the API rate limit was reached (HTTP 403). Check token permissions, or wait and retry.' }
        404 { $message = "GitHub release or asset not found (HTTP 404). Check -Repo '$Repo', -Version '$Version' and private repository access." }
        429 { $message = 'GitHub rate limit reached (HTTP 429). Wait before retrying; use a GitHub token for authenticated requests.' }
    }
    $failure = "$($script:stage) failed: $message"
    if ($GitHubToken) { $failure = $failure.Replace($GitHubToken, '[REDACTED]') }
    throw $failure
} finally {
    [Net.ServicePointManager]::SecurityProtocol = $previousSecurityProtocol
    foreach ($tempPath in $script:tempFiles) {
        if ($tempPath -and (Test-Path -LiteralPath $tempPath)) {
            Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue
        }
    }
}
