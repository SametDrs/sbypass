<#
.SYNOPSIS
  Builds and signs a sbypass release and writes latest.json for the in-app updater.

.DESCRIPTION
  Nothing is pushed or published. The signing key is read only from the environment variables
  TAURI_SIGNING_PRIVATE_KEY and TAURI_SIGNING_PRIVATE_KEY_PASSWORD, and only the bundling step sees it.
  The working tree must match HEAD, apart from the version edits made by -SetVersion.

.PARAMETER Version
  Release version as X.Y.Z. The release tag must be vX.Y.Z.

.PARAMETER SetVersion
  Writes Version to every version file first. Without it, a version that differs stops the script.

.PARAMETER Notes
  Release notes stored in latest.json.

.PARAMETER CiPassedFor
  Full id of the current commit, stating that CI passed for it. Required when not elevated, because the Rust
  tests only run elevated.

.EXAMPLE
  powershell -File scripts\release.ps1 -Version 0.2.0 -SetVersion
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$')][string]$Version,
    [switch]$SetVersion,
    [string]$Notes = '',
    [string]$CiPassedFor = ''
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$repository = 'https://github.com/SametDrs/sbypass'
$root = Split-Path -Parent $PSScriptRoot
$desktop = Join-Path $root 'desktop'
$tauri = Join-Path $desktop 'src-tauri'
$keyNames = 'TAURI_SIGNING_PRIVATE_KEY', 'TAURI_SIGNING_PRIVATE_KEY_PASSWORD'

# The first group of each pattern is the version of sbypass itself.
$versionFields = @(
    @{ Path = Join-Path $tauri 'tauri.conf.json'; Pattern = '(?m)^  "version": "([^"]+)"' }
    @{ Path = Join-Path $root 'core\CMakeLists.txt'; Pattern = 'project\(sbypassCore VERSION (\d+\.\d+\.\d+)' }
    @{ Path = Join-Path $tauri 'Cargo.toml'; Pattern = '\[package\]\s+name = "sbypass"\s+version = "([^"]+)"' }
    @{ Path = Join-Path $tauri 'Cargo.lock'; Pattern = 'name = "sbypass"\r?\nversion = "([^"]+)"' }
    @{ Path = Join-Path $tauri 'app.manifest'; Pattern = 'name="sbypass\.Desktop" version="(\d+\.\d+\.\d+)\.0"' }
    @{ Path = Join-Path $desktop 'package.json'; Pattern = '(?m)^  "version": "([^"]+)"' }
    @{ Path = Join-Path $desktop 'package-lock.json'; Pattern = '(?m)^  "version": "([^"]+)"' }
    @{ Path = Join-Path $desktop 'package-lock.json'; Pattern = '"": \{\s+"name": "sbypass",\s+"version": "([^"]+)"' }
)

function Get-VersionField($Field, [string]$Text = [IO.File]::ReadAllText($Field.Path)) {
    $match = [regex]::Match($Text, $Field.Pattern)
    if (-not $match.Success) { throw "No sbypass version found in $($Field.Path)" }
    $match.Groups[1]
}

function Write-Utf8([string]$Path, [string]$Text) {
    # Windows PowerShell's own UTF-8 output starts with a BOM, which the updater's JSON parser rejects.
    [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding $false))
}

function Invoke-Git {
    $lines = @(git -C $root @args)
    if ($LASTEXITCODE -ne 0) { throw "git $args failed (exit code $LASTEXITCODE)" }
    $lines
}

# Throws unless the working tree matches HEAD apart from the sbypass version. Returns the files with such an edit.
function Get-VersionEdits {
    foreach ($line in @(Invoke-Git status --porcelain --untracked-files=all)) {
        $path = $line.Substring(3)
        $fields = @($versionFields | Where-Object { $_.Path.Substring($root.Length + 1).Replace('\', '/') -eq $path })
        $same = $false
        if ($fields.Count -and $line -match '^[ M]{2} ') {
            # With the committed version put back, the file must be the committed one.
            $committed = @(Invoke-Git show "HEAD:$path") -join "`n"
            $text = [IO.File]::ReadAllText($fields[0].Path)
            foreach ($field in $fields) {
                $group = Get-VersionField $field $text
                $text = $text.Remove($group.Index, $group.Length).Insert($group.Index, (Get-VersionField $field $committed).Value)
            }
            $temp = [IO.Path]::GetTempFileName()
            try {
                Write-Utf8 $temp $text
                $same = (Invoke-Git hash-object "--path=$path" $temp) -eq (Invoke-Git rev-parse "HEAD:$path")
            } finally { Remove-Item -LiteralPath $temp }
        }
        if (-not $same) { throw "The working tree has changes that are not part of the release commit: $line" }
        $path
    }
}

function Invoke-Step([string]$Name, [scriptblock]$Command) {
    Write-Host "== $Name"
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "$Name failed (exit code $LASTEXITCODE)" }
}

function ConvertFrom-Base64Text([string]$Value) {
    [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Value.Trim()))
}

# The second line of a minisign key or signature holds a 2-byte algorithm followed by the 8-byte key id.
function Get-KeyId([string]$MinisignText) {
    $bytes = [Convert]::FromBase64String(($MinisignText -split "\r?\n")[1])
    [BitConverter]::ToString($bytes, 2, 8)
}

$keys = @{}
foreach ($name in $keyNames) {
    $value = [Environment]::GetEnvironmentVariable($name, 'Process')
    if ([string]::IsNullOrEmpty($value)) { throw "Environment variable $name is not set. The release cannot be signed." }
    $keys[$name] = $value
}

$commit = Invoke-Git rev-parse HEAD
Get-VersionEdits | Out-Null

$principal = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
$elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($CiPassedFor -and $CiPassedFor -ne $commit) { throw "-CiPassedFor names another commit than HEAD ($commit)." }
if (-not $elevated -and -not $CiPassedFor) {
    throw "The Rust tests need an elevated shell. Run elevated, or pass -CiPassedFor $commit after CI passed for that commit."
}

if ($SetVersion) {
    foreach ($field in $versionFields) {
        $group = Get-VersionField $field
        if ($group.Value -ne $Version) {
            $text = [IO.File]::ReadAllText($field.Path)
            Write-Utf8 $field.Path $text.Remove($group.Index, $group.Length).Insert($group.Index, $Version)
        }
    }
}
$different = @($versionFields | Where-Object { (Get-VersionField $_).Value -ne $Version } |
    ForEach-Object { "  $($_.Path): $((Get-VersionField $_).Value)" })
if ($different.Count) {
    throw "These files do not have version ${Version}. Use -SetVersion to change them.`n$($different -join "`n")"
}

$setup = "sbypass_${Version}_x64-setup.exe"
$output = Join-Path $tauri 'target\release\bundle\nsis'
$setupPath = Join-Path $output $setup
$manifestPath = Join-Path $output 'latest.json'
$sourcePath = Join-Path $output "sbypass_${Version}_source.txt"

try {
    # Build scripts, npm packages and compilers have no business with the signing key.
    foreach ($name in $keyNames) { [Environment]::SetEnvironmentVariable($name, $null, 'Process') }

    Push-Location $root
    try {
        Invoke-Step 'Configure engine' { cmake -S core -B core/build -A x64 }
        Invoke-Step 'Build engine' { cmake --build core/build --config Release }
        $searchPath = $env:PATH
        $env:PATH = "$root\drivers\WinDivert\x64;$searchPath"
        try {
            Invoke-Step 'Test engine' { ctest --test-dir core/build -C Release --output-on-failure --no-tests=error }
        } finally { $env:PATH = $searchPath }
    } finally { Pop-Location }

    Push-Location $desktop
    try {
        Invoke-Step 'Install npm packages' { npm.cmd ci }
        Invoke-Step 'Build app' { npm.cmd run tauri -- build --no-bundle --ci -- --locked }
        # After the app build, because the tests embed the built frontend too.
        if ($elevated) {
            Push-Location $tauri
            try { Invoke-Step 'Test app' { cargo test --locked } } finally { Pop-Location }
        }

        # Sign only what the recorded commit describes, even when something changed during the build.
        $edits = @(Get-VersionEdits)
        if ((Invoke-Git rev-parse HEAD) -ne $commit) { throw 'HEAD changed during the build.' }

        # Leftovers of an earlier run must not be mistaken for this release.
        foreach ($path in $setupPath, "$setupPath.sig", $manifestPath, $sourcePath) {
            if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path }
        }
        foreach ($name in $keyNames) { [Environment]::SetEnvironmentVariable($name, $keys[$name], 'Process') }
        Invoke-Step 'Bundle and sign' {
            npm.cmd run tauri -- bundle --bundles nsis --ci --config src-tauri/tauri.release.conf.json
        }
    } finally { Pop-Location }
} finally {
    foreach ($name in $keyNames) { [Environment]::SetEnvironmentVariable($name, $keys[$name], 'Process') }
}

foreach ($path in $setupPath, "$setupPath.sig") {
    if (-not (Test-Path -LiteralPath $path)) { throw "Expected build output is missing: $path" }
}

# Installed apps reject a package signed with another key or for another version, so stop here instead.
$signature = [IO.File]::ReadAllText("$setupPath.sig").Trim()
$signatureText = ConvertFrom-Base64Text $signature
$config = [IO.File]::ReadAllText((Join-Path $tauri 'tauri.conf.json')) | ConvertFrom-Json
if ((Get-KeyId $signatureText) -ne (Get-KeyId (ConvertFrom-Base64Text $config.plugins.updater.pubkey))) {
    throw 'The signing key does not belong to the updater public key in tauri.conf.json.'
}
$comment = ($signatureText -split "\r?\n")[2] -replace '^trusted comment: ', ''
if (($comment -split "`t") -notcontains "version:$Version") {
    throw "The signature is not bound to version $Version."
}

$manifest = [ordered]@{
    version   = $Version
    notes     = $Notes
    pub_date  = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    platforms = [ordered]@{
        'windows-x86_64' = [ordered]@{
            signature = $signature
            url       = "$repository/releases/download/v$Version/$setup"
        }
    }
}
Write-Utf8 $manifestPath (($manifest | ConvertTo-Json -Depth 5) + "`n")

$source = @("Commit: $commit")
if ($edits.Count) {
    $source += "Uncommitted version edits ($Version), to be committed before tagging:"
    $source += $edits | ForEach-Object { "  $_" }
}
$source += if ($elevated) { 'Rust tests: passed in this run' } else { 'Rust tests: not run here, CI stated as passed for this commit' }
Write-Utf8 $sourcePath (($source -join "`n") + "`n")

Write-Host ''
$source | Write-Host
Write-Host "Release $Version is ready. Nothing was published. Attach these files to the GitHub release v${Version}:"
Write-Host "  $setupPath"
Write-Host "  $manifestPath"
