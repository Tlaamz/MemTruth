<#
.SYNOPSIS
  Run the MemTruth verifier. Without images only the smoke checks run.
.EXAMPLE
  .\tools\verify.ps1 -VolPy ".\tools\vol_cli.py" -WinDump ".\case.raw" -WinSymDir ".\symbols" -CasePid $ProcessId -OutDir ".\reports"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$VolPy,
    [string]$VolCache,
    [string]$WinDump,
    [string]$LinuxDump,
    [string]$LinuxSymDir,
    [string]$OutDir = ".\judge_outputs",
    [switch]$Offline,
    [switch]$ScanUsnClock,
    [switch]$BenchmarkMultiplier,
    [int]$BenchWinPid,
    [int]$ExpectWinHits,
    [int]$ExpectLinuxHits,
    [string]$WinSymDir,
    [switch]$FoundationCI,
    [switch]$AuditPages,
    [switch]$BenchOnly,
    [switch]$RequireRetention,
    [int[]]$ExpectWinCounts,
    [int[]]$ExpectLinuxCounts,
    [int]$BenchLinuxPid,
    [int]$CasePid
)

$ErrorActionPreference = "Stop"
$argsList = @("-B", (Join-Path $PSScriptRoot "verify.py"), "--vol-py", $VolPy,
              "--out-dir", $OutDir)
if ($VolCache)            { $argsList += @("--vol-cache", $VolCache) }
if ($WinDump)             { $argsList += @("--win-dump", $WinDump) }
if ($WinSymDir)           { $argsList += @("--win-sym-dir", $WinSymDir) }
if ($LinuxDump)           { $argsList += @("--linux-dump", $LinuxDump) }
if ($LinuxSymDir)         { $argsList += @("--linux-sym-dir", $LinuxSymDir) }
if ($Offline)             { $argsList += "--offline" }
if ($ScanUsnClock)       { $argsList += "--scan-usn-clock" }
if ($BenchmarkMultiplier) { $argsList += "--benchmark-multiplier" }
if ($AuditPages)         { $argsList += "--audit-pages" }
if ($FoundationCI)        { $argsList += "--foundation-ci" }
if ($BenchOnly)           { $argsList += "--bench-only" }
if ($RequireRetention)    { $argsList += "--require-retention" }
if ($PSBoundParameters.ContainsKey("CasePid"))           { $argsList += @("--case-pid", $CasePid) }
if ($PSBoundParameters.ContainsKey("BenchWinPid"))       { $argsList += @("--bench-win-pid", $BenchWinPid) }
if ($PSBoundParameters.ContainsKey("BenchLinuxPid"))     { $argsList += @("--bench-linux-pid", $BenchLinuxPid) }
if ($PSBoundParameters.ContainsKey("ExpectWinCounts"))   { $argsList += "--expect-win-counts"; $argsList += $ExpectWinCounts }
if ($PSBoundParameters.ContainsKey("ExpectLinuxCounts")) { $argsList += "--expect-linux-counts"; $argsList += $ExpectLinuxCounts }
if ($PSBoundParameters.ContainsKey("ExpectWinHits"))   { $argsList += @("--expect-win-hits", $ExpectWinHits) }
if ($PSBoundParameters.ContainsKey("ExpectLinuxHits")) { $argsList += @("--expect-linux-hits", $ExpectLinuxHits) }

& python @argsList
if ($LASTEXITCODE -ne 0) { throw "verify.py failed with exit code $LASTEXITCODE" }
