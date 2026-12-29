param(
    [ValidateSet('all','static','boot','routing','faults','failover','dns','reboot')]
    [string]$Group = 'all',
    [switch]$Offline,
    [switch]$PrepareOnly,
    [string]$Distro = 'Ubuntu'
)
$ErrorActionPreference = 'Stop'
try {
    if ($Offline -and $PrepareOnly) { throw 'Choose either Offline or PrepareOnly' }
    $mode = if ($Offline) { 'offline' } elseif ($PrepareOnly) { 'prepare' } else { 'auto' }
    $wsl = (Get-Command wsl.exe).Source
    & $wsl -d $Distro --cd $PSScriptRoot --exec bash ./run.sh $mode $Group.ToLowerInvariant()
    if ($LASTEXITCODE -ne 0) { throw "WSL exit $LASTEXITCODE" }
} catch {
    Write-Host "FAIL runner $_"
    exit 1
}
exit 0
