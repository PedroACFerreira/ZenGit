<#
.SYNOPSIS
Installs or removes ZenGit (zgit) for the current user on Windows (x86_64 and ARM64).

.DESCRIPTION
Works in Windows PowerShell 5.1 and PowerShell 7, and never needs administrator rights.

The binary comes from the first of these that applies:
  1. The GitHub release named by -Version, checked against its SHA-256 sums.
  2. The checkout this script is in, built with cargo.
  3. The extracted release archive this script is in.
  4. The latest GitHub release, checked against its SHA-256 sums.

When -Mode auto is used, any existing git.exe in the install folder that is not ZenGit's is kept
next to it as git.exe.bak-pre-zgit, and -Uninstall puts it back.

  irm https://raw.githubusercontent.com/PedroACFerreira/ZenGit/main/scripts/install.ps1 | iex
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/PedroACFerreira/ZenGit/main/scripts/install.ps1))) -Mode auto

.PARAMETER Mode
zgit-only (default) installs zgit.exe side-by-side (and restores any previous git.exe shim if -Mode auto was used earlier).
auto (or git-alias) also wires git.exe -> zgit.exe in the install folder. Note: Windows resolves Machine PATH entries before User PATH, so a system-wide Git for Windows on Machine PATH takes precedence unless reordered.

.PARAMETER Prefix
Where to install. Default: %USERPROFILE%\.local\bin, or ZGIT_INSTALL_DIR / ZGIT_INSTALL_PREFIX if set.

.PARAMETER Version
A release to download, such as 0.1.0, or latest. Without it, files next to this script are preferred.

.PARAMETER Native
Compile with -C target-cpu=native when building from a source checkout.

.PARAMETER NoPath
Do not add the install folder to the user PATH.

.PARAMETER NoAutoUpdate
Disable automatic 24-hour background GitHub Release updates (enabled by default).

.PARAMETER Uninstall
Remove ZenGit and restore any git.exe it replaced.

.PARAMETER DryRun
Print what would be done without changing anything.

.EXAMPLE
.\scripts\install.ps1 -Mode auto -DryRun
#>
[CmdletBinding()]
param(
    [ValidateSet('zgit-only', 'side-by-side', 'standalone', 'auto', 'git-alias')]
    [string]$Mode = 'zgit-only',
    [string]$Prefix = '',
    [string]$Version = '',
    [switch]$Native,
    [switch]$NoPath,
    [switch]$NoAutoUpdate,
    [switch]$Uninstall,
    [switch]$DryRun
)

& {
    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    $RepoSlug = 'PedroACFerreira/ZenGit'
    $Latin1 = [Text.Encoding]::GetEncoding(28591)

    function Write-Step([string]$Text) {
        if ($DryRun) { Write-Host "[dry-run] $Text" } else { Write-Host "  -> $Text" }
    }

    function Resolve-Prefix([string]$Raw) {
        if ($Raw -match '[;"<>|*?\x00-\x1f]' -or $Raw -notmatch '^([A-Za-z]:[\\/]|[\\/]{2}[^\\/])') {
            throw "invalid -Prefix '$Raw' (expected an absolute folder such as C:\Tools\bin)"
        }
        $full = [IO.Path]::GetFullPath($Raw).TrimEnd('\')
        if ($full -eq [IO.Path]::GetPathRoot($full).TrimEnd('\')) {
            throw "refusing -Prefix '$Raw' (it is the root of a drive)"
        }
        if (Test-Path -LiteralPath $full -PathType Leaf) { throw "-Prefix '$full' is a file" }
        $full
    }

    function Test-Exists([string]$Path) {
        try { $null = [IO.File]::GetAttributes($Path); $true } catch { $false }
    }

    function Test-Link([string]$Path) {
        (Test-Exists $Path) -and
            [bool]([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint)
    }

    function Remove-Quietly([string]$Path) {
        try { [IO.File]::Delete($Path) } catch { Write-Verbose "$Path is still in use" }
    }

    function Read-State {
        $state = @{}
        if (-not (Test-Path -LiteralPath $StateFile -PathType Leaf)) { return $state }
        try {
            $json = [IO.File]::ReadAllText($StateFile) | ConvertFrom-Json
            foreach ($entry in $json.PSObject.Properties) {
                $backups = @{}
                foreach ($b in $entry.Value.backups.PSObject.Properties) { $backups[$b.Name] = [string]$b.Value }
                $state[$entry.Name] = @{ addedPath = [bool]$entry.Value.addedPath; backups = $backups }
            }
        } catch {
            Write-Warning "ignoring $StateFile, which is damaged: $_"
            $state = @{}
        }
        $state
    }

    function Save-State {
        if ($DryRun) { return }
        if ($State.Count -eq 0) {
            if (Test-Exists $StateFile) { [IO.File]::Delete($StateFile) }
            return
        }
        $null = [IO.Directory]::CreateDirectory((Split-Path -Parent $StateFile))
        $new = "$StateFile.$PID.new"
        [IO.File]::WriteAllText($new, ($State | ConvertTo-Json -Depth 5))
        Move-IntoPlace $new $StateFile
    }

    function Move-IntoPlace([string]$New, [string]$Dest) {
        if (Test-Link $Dest) { [IO.File]::Delete($Dest) }
        if (-not (Test-Exists $Dest)) { [IO.File]::Move($New, $Dest); return }
        $old = Join-Path (Split-Path -Parent $Dest) ('.zgit-old-' + [guid]::NewGuid().ToString('N'))
        try {
            [IO.File]::Replace($New, $Dest, $old, $true)
        } catch {
            [IO.File]::Move($Dest, $old)
            try {
                [IO.File]::Move($New, $Dest)
            } catch {
                try { [IO.File]::Move($old, $Dest) } catch {}
                throw
            }
        }
        Remove-Quietly $old
    }

    function Test-Executable([string]$Path) {
        $stream = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
        try { $stream.ReadByte() -eq 0x4d -and $stream.ReadByte() -eq 0x5a } finally { $stream.Dispose() }
    }

    function Test-Managed([string]$Path) {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
        $stream = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
        try {
            if ($stream.Length -lt 64 -or $stream.Length -gt 33554432) { return $false }
            if ($stream.ReadByte() -ne 0x4d -or $stream.ReadByte() -ne 0x5a) { return $false }
            $stream.Position = 0
            $buf = New-Object byte[] ([int]$stream.Length)
            $off = 0
            while ($off -lt $buf.Length) {
                $n = $stream.Read($buf, $off, $buf.Length - $off)
                if ($n -le 0) { break }
                $off += $n
            }
            $text = $Latin1.GetString($buf, 0, $off)
            $marker = ('ZGIT_SELF_' + '9F4A2C')
            return ($text.IndexOf($marker, [StringComparison]::Ordinal) -ge 0)
        } finally {
            $stream.Dispose()
        }
    }

    function Assert-Replaceable([string]$Dest) {
        if (Test-Path -LiteralPath $Dest -PathType Container) { throw "'$Dest' is a folder; refusing to replace it" }
    }

    function Backup-Foreign([string]$Dest) {
        if (-not (Test-Exists $Dest) -or (Test-Managed $Dest)) { return }
        $backup = "$Dest.bak-pre-zgit"
        if (Test-Exists $backup) {
            $stamp = "$Dest.bak-pre-zgit." + [DateTime]::Now.ToString('yyyyMMddHHmmss')
            $backup = $stamp
            for ($i = 1; Test-Exists $backup; $i++) { $backup = "$stamp.$i" }
        }
        Write-Step "keep the existing $Dest as $backup"
        if ($DryRun) { return }
        [IO.File]::Move($Dest, $backup)
        $backup
    }

    function Install-Binary([string]$Source, [string]$Name) {
        $dest = Join-Path $Prefix "$Name.exe"
        $backup = Backup-Foreign $dest
        Write-Step "install $dest"
        if ($DryRun) { return }
        $new = Join-Path $Prefix ('.zgit-new-' + [guid]::NewGuid().ToString('N'))
        try {
            if ($backup) {
                $Entry.backups[$dest] = $backup
                Save-State
            }
            [IO.File]::Copy($Source, $new)
            Unblock-File -LiteralPath $new -ErrorAction SilentlyContinue
            Move-IntoPlace $new $dest
        } catch {
            Remove-Quietly $new
            if ($backup -and -not (Test-Exists $dest)) {
                [IO.File]::Move($backup, $dest)
                $Entry.backups.Remove($dest)
                Save-State
            }
            throw
        }
    }

    function Restore-Original([string]$Name) {
        $dest = Join-Path $Prefix "$Name.exe"
        $exists = Test-Exists $dest
        if ($exists -and -not (Test-Managed $dest)) {
            Write-Host "  -> leaving $dest alone, as it is not ZenGit's"
            return
        }
        $backup = ''
        if ($Entry.backups.ContainsKey($dest)) {
            $backup = $Entry.backups[$dest]
            if ((Split-Path -Parent $backup) -ne $Prefix -or
                (Split-Path -Leaf $backup) -notmatch ('^' + [regex]::Escape("$Name.exe") + '\.bak-pre-zgit(\.[0-9.]+)?$')) {
                Write-Warning "ignoring unexpected backup path '$backup' for $dest"
                $backup = ''
            }
        } elseif ($exists) {
            if (Test-Exists "$dest.bak-pre-zgit") {
                $backup = "$dest.bak-pre-zgit"
            } elseif (Test-Path -LiteralPath $Prefix -PathType Container) {
                $stamped = @([IO.Directory]::GetFiles($Prefix, "$Name.exe.bak-pre-zgit.*") |
                    Where-Object { -not (Test-Managed $_) } | Sort-Object)
                if ($stamped.Count -gt 0) { $backup = $stamped[-1] }
            }
        }
        if ($backup -and (-not (Test-Exists $backup) -or (Test-Path -LiteralPath $backup -PathType Container) -or (Test-Managed $backup))) {
            $backup = ''
        }
        if ($backup) { Write-Step "restore $dest from $backup" }
        elseif ($exists) { Write-Step "remove $dest" }
        if ($DryRun) { return }
        if ($exists) {
            $old = Join-Path $Prefix ('.zgit-old-' + [guid]::NewGuid().ToString('N'))
            [IO.File]::Move($dest, $old)
            Remove-Quietly $old
        }
        if ($backup) { [IO.File]::Move($backup, $dest) }
        $Entry.backups.Remove($dest)
    }

    function Clear-Leftovers {
        if ($DryRun -or -not (Test-Path -LiteralPath $Prefix -PathType Container)) { return }
        foreach ($f in [IO.Directory]::GetFiles($Prefix, '.zgit-*')) {
            if ((Split-Path -Leaf $f) -match '^\.zgit-(old|new)-[0-9a-f]{32}$') { Remove-Quietly $f }
        }
    }

    function Get-PathKey([string]$Folder) {
        [Environment]::ExpandEnvironmentVariables($Folder).Trim().Trim('"').Replace('/', '\').TrimEnd('\').ToLowerInvariant()
    }

    function Test-InPath([string]$Path) {
        $want = Get-PathKey $Prefix
        [bool](@($Path.Split(';') | Where-Object { $_ -and (Get-PathKey $_) -eq $want }).Count)
    }

    function Edit-UserPath([bool]$Add) {
        $key = if ($DryRun) {
            [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $false)
        } else {
            [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
        }
        try {
            $path = if ($key) { [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames') } else { '' }
            if ((Test-InPath $path) -eq $Add) { return $false }
            if ($Add) {
                Write-Step "prepend $Prefix to your user PATH"
                $path = (@($Prefix) + @($path) | Where-Object { $_ }) -join ';'
            } else {
                Write-Step "remove $Prefix from your user PATH"
                $gone = Get-PathKey $Prefix
                $path = @($path.Split(';') | Where-Object { (Get-PathKey $_) -ne $gone }) -join ';'
            }
            if ($DryRun) { return $false }
            $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
            if ($key.GetValueNames() -contains 'Path') { $kind = $key.GetValueKind('Path') }
            $key.SetValue('Path', $path, $kind)
        } finally {
            if ($key) { $key.Dispose() }
        }
        [Environment]::SetEnvironmentVariable('ZGIT_INSTALL_NOTIFY', $null, 'User')
        $true
    }

    function Find-Program([string]$Name) {
        # New Windows terminals concatenate Machine PATH ahead of User PATH.
        $path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
        foreach ($folder in $path.Split(';')) {
            try { $file = [IO.Path]::Combine($folder.Trim().Trim('"'), "$Name.exe") } catch { continue }
            if ([IO.Path]::IsPathRooted($file) -and [IO.File]::Exists($file)) { return $file }
        }
    }

    function Get-Target {
        $arch = $env:PROCESSOR_ARCHITEW6432
        if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
        $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
        $machine = Get-ItemProperty -LiteralPath $key -Name PROCESSOR_ARCHITECTURE -ErrorAction SilentlyContinue
        if ($machine) { $arch = $machine.PROCESSOR_ARCHITECTURE }
        switch ($arch) {
            'AMD64' { 'x86_64-pc-windows-msvc' }
            'ARM64' { 'aarch64-pc-windows-msvc' }
            default { throw "there is no ZenGit build for this processor architecture: '$arch'" }
        }
    }

    function Test-Checkout([string]$Folder) {
        $toml = Join-Path $Folder 'Cargo.toml'
        (Test-Path -LiteralPath $toml -PathType Leaf) -and
            [bool](Select-String -LiteralPath $toml -Pattern '^name = "zengit"$' -Quiet)
    }

    function Invoke-Cargo([string[]]$Arguments) {
        Write-Step ("cargo " + ($Arguments -join ' '))
        if ($DryRun) { return }
        & cargo @Arguments | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "cargo failed with exit code $LASTEXITCODE" }
    }

    function Build-Checkout([string]$Root) {
        if (-not (Get-Command cargo -CommandType Application -ErrorAction SilentlyContinue)) {
            if (-not $DryRun) { throw 'cargo was not found. Install Rust 1.89+ from https://rustup.rs, or pass -Version latest to download a release.' }
        }
        $prevFlags = $env:RUSTFLAGS
        Push-Location -LiteralPath $Root
        try {
            if ($Native) {
                if ($prevFlags) { $env:RUSTFLAGS = "$prevFlags -C target-cpu=native" }
                else { $env:RUSTFLAGS = '-C target-cpu=native' }
            }
            $out = @($env:CARGO_TARGET_DIR, $env:CARGO_BUILD_TARGET_DIR, 'target' | Where-Object { $_ })[0]
            if (-not [IO.Path]::IsPathRooted($out)) { $out = Join-Path $Root $out }
            $args = @('build', '--release', '--target-dir', $out)
            if (Test-Path -LiteralPath (Join-Path $Root 'Cargo.lock')) { $args += '--locked' }
            $started = [DateTime]::UtcNow.AddSeconds(-1)
            Invoke-Cargo $args
            if ($env:CARGO_BUILD_TARGET) { return Join-Path (Join-Path $out $env:CARGO_BUILD_TARGET) 'release' }
            $rel = Join-Path $out 'release'
            if (-not $DryRun) {
                $def = Join-Path $rel 'zgit.exe'
                $defFresh = (Test-Path -LiteralPath $def -PathType Leaf) -and ([IO.File]::GetLastWriteTimeUtc($def) -ge $started)
                if (-not $defFresh -and (Test-Path -LiteralPath $out -PathType Container)) {
                    foreach ($sub in [IO.Directory]::GetDirectories($out)) {
                        $cand = Join-Path $sub 'release\zgit.exe'
                        if (-not (Test-Path -LiteralPath $cand -PathType Leaf)) { continue }
                        if (-not (Test-Path -LiteralPath $def -PathType Leaf) -or ([IO.File]::GetLastWriteTimeUtc($cand) -ge $started)) {
                            try { $null = & $cand --zgit-version 2>$null; if ($LASTEXITCODE -eq 0) { $rel = Split-Path -Parent $cand } } catch {}
                        }
                    }
                }
            }
            $rel
        } finally {
            $env:RUSTFLAGS = $prevFlags
            Pop-Location
        }
    }

    function Get-File([string]$Url, [string]$OutFile) {
        try {
            Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -TimeoutSec 60
        } catch {
            throw "could not download ${Url}: $($_.Exception.Message)"
        }
    }

    function Get-Release([string]$Scratch) {
        $target = Get-Target
        $url = "https://github.com/$RepoSlug/releases/latest/download"
        if ($Version -and $Version -ne 'latest') { $url = "https://github.com/$RepoSlug/releases/download/v$Version" }
        Write-Step "download ZenGit for $target from $url"
        if ($DryRun) { return $Scratch }

        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        # Add TLS 1.3 only when the runtime knows it, instead of OR-ing onto legacy Ssl3/Tls defaults.
        try {
            [Net.ServicePointManager]::SecurityProtocol =
                [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls13
        } catch {}
        $null = [IO.Directory]::CreateDirectory($Scratch)
        $sums = Join-Path $Scratch 'SHA256SUMS'
        Get-File "$url/SHA256SUMS" $sums
        $pattern = '^([0-9A-Fa-f]{64}) [ *](zengit-[0-9A-Za-z.+-]+-' + [regex]::Escape($target) + '\.zip)$'
        $found = @([IO.File]::ReadAllLines($sums) | Where-Object { $_ -match $pattern })
        if ($found.Count -ne 1) { throw "the release has no single archive for $target" }
        $null = $found[0] -match $pattern
        $want, $name = $Matches[1], $Matches[2]

        $zip = Join-Path $Scratch $name
        Get-File "$url/$name" $zip
        $got = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
        if ($got -ne $want) { throw "SHA-256 mismatch for ${name}: expected $want, got $got" }
        Write-Host "  -> SHA-256 of $name verified"

        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $out = Join-Path $Scratch 'out'
        $archive = [IO.Compression.ZipFile]::OpenRead($zip)
        try {
            $fullOutPrefix = [IO.Path]::GetFullPath($out).TrimEnd('\') + '\'
            foreach ($entry in $archive.Entries) {
                if ($entry.FullName -match '^[\\/]|:|(^|[\\/])\.\.([\\/]|$)') {
                    throw "refusing to extract ${name}, which has the unsafe path '$($entry.FullName)'"
                }
                $entryPath = [IO.Path]::GetFullPath((Join-Path $out $entry.FullName))
                if (-not $entryPath.StartsWith($fullOutPrefix, [StringComparison]::OrdinalIgnoreCase)) {
                    throw "refusing to extract ${name}, whose entry '$($entry.FullName)' escapes the extraction folder"
                }
            }
        } finally {
            $archive.Dispose()
        }
        [IO.Compression.ZipFile]::ExtractToDirectory($zip, $out)
        Join-Path $out ([IO.Path]::GetFileNameWithoutExtension($name))
    }

    if ([Environment]::OSVersion.Platform -ne 'Win32NT') { throw 'this installer is for Windows; use install.sh elsewhere' }
    if (-not $env:USERPROFILE -or -not [IO.Path]::IsPathRooted($env:USERPROFILE)) { throw 'USERPROFILE is not set to a folder' }
    switch ($Mode) {
        { $_ -in 'side-by-side', 'standalone' } { $Mode = 'zgit-only' }
        'git-alias' { $Mode = 'auto' }
    }
    $Version = $Version -replace '^v(?=\d)', ''
    if ($Version -and $Version -ne 'latest' -and $Version -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$') {
        throw "invalid -Version '$Version' (expected latest, or a version such as 0.1.0)"
    }
    if (-not $Prefix) { $Prefix = $env:ZGIT_INSTALL_DIR }
    if (-not $Prefix) { $Prefix = $env:ZGIT_INSTALL_PREFIX }
    if (-not $Prefix) { $Prefix = Join-Path $env:USERPROFILE '.local\bin' }
    $Prefix = Resolve-Prefix $Prefix

    $local_data = $env:LOCALAPPDATA
    if (-not $local_data) { $local_data = Join-Path $env:USERPROFILE 'AppData\Local' }
    $StateFile = Join-Path $local_data 'zgit\install-state.json'
    $State = Read-State
    if (-not $State.ContainsKey($Prefix)) { $State[$Prefix] = @{ addedPath = $false; backups = @{} } }
    $Entry = $State[$Prefix]

    if ($Uninstall) {
        Write-Host "Uninstalling ZenGit from $Prefix"
        Restore-Original 'git'
        Restore-Original 'zgit'
        Clear-Leftovers
        $in_use = (Test-Path -LiteralPath $Prefix -PathType Container) -and
            @([IO.Directory]::GetFileSystemEntries($Prefix) | Where-Object { (Split-Path -Leaf $_) -notlike '.zgit-old-*' }).Count
        if ($Entry.addedPath -and ($DryRun -or -not $in_use)) { $null = Edit-UserPath $false }
        elseif ($Entry.addedPath) { Write-Host "  -> leaving $Prefix on your user PATH, as it has other files" }
        $State.Remove($Prefix)
        Save-State
        if (-not $DryRun -and $env:APPDATA -and $State.Count -eq 0) {
            Remove-Item -LiteralPath (Join-Path $env:APPDATA 'zgit\autoupdate') -Force -ErrorAction SilentlyContinue
        }
        Write-Host 'Done.'
        return
    }

    $scratch = Join-Path ([IO.Path]::GetTempPath()) ('zgit-install-' + [guid]::NewGuid().ToString('N'))
    try {
        $here = $PSScriptRoot
        Write-Host "Installing ZenGit to $Prefix (mode: $Mode)"
        if (-not $Version -and $here -and (Split-Path -Leaf $here) -eq 'scripts' -and
            (Test-Checkout (Split-Path -Parent $here))) {
            $source = Build-Checkout (Split-Path -Parent $here)
        } elseif (-not $Version -and $here -and (Test-Path -LiteralPath (Join-Path $here 'zgit.exe') -PathType Leaf)) {
            $source = $here
        } else {
            $source = Get-Release $scratch
        }

        $exe = Join-Path $source 'zgit.exe'
        if (-not $DryRun -and -not (Test-Managed $exe)) { throw "'$exe' is missing or is not a ZenGit program" }
        Assert-Replaceable (Join-Path $Prefix 'zgit.exe')
        if ($Mode -eq 'auto') { Assert-Replaceable (Join-Path $Prefix 'git.exe') }
        if (-not $DryRun) {
            Unblock-File -LiteralPath $exe -ErrorAction SilentlyContinue
            $banner = @(& $exe --zgit-version)
            if ($LASTEXITCODE -ne 0 -or -not $banner) { throw "'$exe' does not run on this computer" }
            $null = [IO.Directory]::CreateDirectory($Prefix)
        }
        Clear-Leftovers

        Install-Binary $exe 'zgit'
        if ($Mode -eq 'auto') {
            Install-Binary $exe 'git'
        } else {
            Restore-Original 'git'
        }
        if (-not $DryRun -and $NoAutoUpdate) {
            try {
                & (Join-Path $Prefix 'zgit.exe') --auto-update off *> $null
                if ($LASTEXITCODE -ne 0) { throw 'non-zero exit' }
            } catch {
                Write-Warning 'Could not save auto-update preference'
            }
        }
        if (-not $NoPath) {
            if (Edit-UserPath $true) { $Entry.addedPath = $true }
            if (-not $DryRun -and -not (Test-InPath $env:Path)) { $env:Path = "$Prefix;$env:Path" }
        }
        Save-State
    } finally {
        if (Test-Path -LiteralPath $scratch) { Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue }
    }
    if ($DryRun) { return }

    Write-Host "Installed $($banner[0])"
    if ($Mode -eq 'auto') {
        $first = Find-Program 'git'
        if ($first -and (Get-PathKey (Split-Path -Parent $first)) -ne (Get-PathKey $Prefix)) {
            Write-Warning "'git' still runs $first, which comes earlier on PATH"
        }
    }
    if (-not $NoPath) { Write-Host 'Open a new terminal to use it everywhere.' }
}
