# Installs ZenGit from a staged folder outside the repository checkout, exercises
# -DryRun, -Mode auto, foreign git.exe backup, live-process replacement, downgrade
# to -Mode zgit-only, and -Uninstall, asserting user PATH and files are restored.
param([Parameter(Mandatory)][string]$BinDir)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Assert([bool]$Ok, [string]$What) {
    if (-not $Ok) { throw "failed: $What" }
    Write-Host "ok: $What"
}
function Get-Hash([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash }
function Get-RawPath {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment')
    [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
}

$root = Join-Path ([IO.Path]::GetTempPath()) ('zgit-test-' + [guid]::NewGuid().ToString('N'))
$stage = Join-Path $root 'stage'
$prefix = Join-Path $root 'tools\bin'
$null = New-Item -ItemType Directory -Path $stage, $prefix
Copy-Item (Join-Path $BinDir 'zgit.exe') $stage
$install = Join-Path $stage 'install.ps1'
Copy-Item (Join-Path $PSScriptRoot '..\scripts\install.ps1') $install
$foreign = Join-Path $env:SystemRoot 'System32\where.exe'
$git = Join-Path $prefix 'git.exe'
Copy-Item $foreign $git
$path_before = Get-RawPath

try {
    foreach ($badVer in 'v', '.', '0.1..2', '0.1.0-a..b', '0.1.0-a.', '0.1.0-.', '0.1.0+.') {
        $rejected = $false
        try { & $install -Prefix $prefix -Version $badVer -DryRun *> $null } catch { $rejected = $true }
        Assert $rejected "rejects invalid -Version '$badVer'"
    }

    & $install -Prefix $prefix -Mode auto -DryRun
    Assert (@(Get-ChildItem $prefix).Count -eq 1 -and (Get-RawPath) -ceq $path_before) 'a dry run changes nothing'

    & $install -Prefix $prefix -Mode auto
    foreach ($name in 'zgit', 'git') {
        Assert (Test-Path -LiteralPath (Join-Path $prefix "$name.exe")) "$name.exe is installed"
    }
    Assert ((Get-Hash $git) -eq (Get-Hash (Join-Path $stage 'zgit.exe'))) 'git.exe is zgit'
    Assert ((Get-Hash "$git.bak-pre-zgit") -eq (Get-Hash $foreign)) 'the previous git.exe is backed up'
    Assert ("$(& (Join-Path $prefix 'zgit.exe') --zgit-version)" -match 'zgit') 'zgit.exe runs'
    $path_full = Get-RawPath
    Assert (@($path_full.Split(';') | Where-Object { $_ -eq $prefix }).Count -eq 1) 'the folder is on the user PATH once'

    # Hold zgit.exe and git.exe open with Windows loader sharing (Read | Delete, no Write) to
    # prove live-process upgrades succeed while agents are actively executing zgit.exe/git.exe.
    $held_zgit = [IO.File]::Open((Join-Path $prefix 'zgit.exe'), 'Open', 'Read', 'Read, Delete')
    $held_git  = [IO.File]::Open($git, 'Open', 'Read', 'Read, Delete')
    try {
        & $install -Prefix $prefix -Mode auto
    } finally {
        $held_git.Dispose()
        $held_zgit.Dispose()
    }
    Assert ((Get-RawPath) -ceq $path_full) 'a live-locked upgrade leaves PATH alone'
    Assert ((Get-Hash "$git.bak-pre-zgit") -eq (Get-Hash $foreign)) 'a live-locked upgrade leaves the backup alone'
    Assert ("$(& (Join-Path $prefix 'zgit.exe') --zgit-version)" -match 'zgit') 'upgraded zgit.exe still runs'

    & $install -Prefix $prefix -Mode zgit-only
    Assert ((Get-Hash $git) -eq (Get-Hash $foreign)) 'a lesser mode restores the previous git.exe'

    [IO.File]::Delete($git)
    & $install -Prefix $prefix -Uninstall
    Assert (@(Get-ChildItem $prefix -Force).Count -eq 0) 'uninstalling leaves nothing behind'
    Assert ((Get-RawPath) -ceq $path_before) 'uninstalling restores PATH'
} finally {
    & $install -Prefix $prefix -Uninstall
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
