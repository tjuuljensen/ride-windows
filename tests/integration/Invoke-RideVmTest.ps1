<#
.SYNOPSIS
  Stage this checkout in a disposable Windows VM and run RIDE validation,
  Pester, and optionally the real-Windows integration suite.

.DESCRIPTION
  - Supports AutomatedLab and PowerShell Direct transports.
  - Skips AutomatedLab definition validation when importing an existing lab;
  the VM must already have been provisioned successfully.
  - Waits up to five minutes for AutomatedLab guest remoting after VM startup.
  - Uses ShouldProcess before staging files or running guest commands.
  - Removes its temporary host staging directory after the run.
  - Optional ResultDirectory exports guest transcript, Pester XML, summary and
  saved RIDE state before the task controller restores the checkpoint.
  - Copies the working tree to the guest and runs validation and Pester.
  - Runs guest tests in a fresh Windows PowerShell process to isolate the mock
  call stack from the remoting thread.
  - Unless UnitOnly is set, changes guest Windows state and installs/removes
  packages; restore the guest's clean checkpoint after the run.

.PARAMETER Transport
  AutomatedLab or PowerShellDirect; required for operational invocation. PowerShellDirect prompts
  for guest administrator credentials.

.PARAMETER LabName
  Existing AutomatedLab definition; required for the AutomatedLab transport.

.PARAMETER VMName
  Existing disposable Hyper-V guest; defaults to RIDE-Win11-Test.

.PARAMETER RepositoryPath
  Source checkout including uncommitted files; defaults to this script's repository root.

.PARAMETER ExcludeLegacySource
  For the focused ApplicationsBatch1TMOG v3 acceptance only, omit the historical legacy directory
  from the guest staging copy. The suite does not load legacy/v2; this keeps unrelated v2 host-file
  routines out of the v3 package test input.

.PARAMETER GuestRepositoryPath
  Guest checkout directory below a drive root; defaults to C:\RIDE\ride-windows. Match the source
  directory name for AutomatedLab copying.

.PARAMETER UnitOnly
  Run catalog generation, static validation, and Pester in the guest without the state-changing
  integration suite.

.PARAMETER IntegrationSuite
  MachineFontRegression selects MachineFonts.Tests.ps1. ControllerRegression selects
  the watchdog and controller tests. Both run without guest integration.
  ApplicationsBatch1 selects the complete installed/portable application migration suite. Use ApplicationsBatch1Machine and ApplicationsBatch1User to run its machine and limited-user packages separately;
  ApplicationsBatch2 selects the remaining installed/portable application migration tests;
  ApplicationsBatch3 selects both Docker Desktop installation variants.
  ApplicationsBatch3AllUsers selects only the elevated Docker Desktop variant.
  ApplicationsBatch4 selects the Slack and Discord current-user EXE candidates.
  ApplicationsBatch5 selects the Microsoft Visual C++ v14 runtime lifecycle candidate on Windows 11.
  ApplicationsBatch6 selects the twelve Artcraft machine-scope MSI applications on Windows 11.
  ApplicationsBatch7 selects only the current-user ArtCraft Launcher MSI on Windows 11; it does not launch the app.
  ApplicationsBatch8 selects four side-by-side Microsoft OpenJDK MSIs on Windows Server 2025.
  ApplicationsBatch9 selects the MiTeC InfoBar 4.6.2 Windows 11 installer lifecycle; it does not launch the application.
  ApplicationsBatch10 selects the MiTeC Project Maker 1.9.0 Windows 11 installer lifecycle; it does not launch the application.
  ApplicationsBatch13 selects only Mail Checker 7.2.0 installer lifecycle on
  Windows 11; mail account configuration and message operations are excluded.
  ApplicationsBatch11 selects HashCheck through an elevated interactive guest task;
  the intended guest admin must have exactly one signed-in desktop session.
  SettingsRemainingBatch1 and SettingsRemainingBatch2 select the two focused migration suites.
  Full (default) runs all integration scenarios. SettingsBatch40 runs the forty-setting
  registry migration suite without package downloads; SettingsBatch60 selects the sixty-setting suite; cannot be combined with UnitOnly.
  SettingsBatch60Recovery selects only its BCD policy and eleven coordinated settings.

.PARAMETER ResultDirectory
  Optional host directory for correlated transcript, Pester XML, summary, and saved-state exports.

.PARAMETER AutomatedLabPreflightOnly
  Read-only controller child check. Imports the named lab, verifies the pinned host VM/checkpoint,
  records identity and module evidence, and exits without starting the VM or staging source.

.PARAMETER StartVmAfterLabImport
  Registered execution path. Imports and verifies the lab while the pinned VM is Off, then starts
  that VM in the same PowerShell process before guest remoting.

.PARAMETER ExpectedVmId
  Registered Hyper-V VM GUID used by AutomatedLabPreflightOnly and StartVmAfterLabImport.

.PARAMETER ExpectedCheckpointId
  Registered checkpoint GUID used by AutomatedLabPreflightOnly and StartVmAfterLabImport.

.PARAMETER ExpectedCheckpointName
  Registered checkpoint name used by AutomatedLabPreflightOnly and StartVmAfterLabImport.

.PARAMETER ExpectedHostAccountSid
  Registered controller account SID required by AutomatedLabPreflightOnly.

.PARAMETER ExpectedSourceManifestPath
  Controller-owned source file manifest used to verify the exact staged checkout before and after
  transfer to the guest.

.PARAMETER RunId
  32 lowercase hexadecimal characters for result correlation; defaults to a newly generated GUID in
  N format.

.PARAMETER GuestGitHubAuthentication
  Anonymous (default) or explicit PAT; PAT requires the focused GitHubAuthentication suite.

.PARAMETER AuthenticationConfigurationPath
  Protected installed controller configuration supplying the dedicated VmTest reference.

.PARAMETER AuthenticationDeadlineUtc
  Absolute request deadline; bounds the transient guest credential lifetime.

.PARAMETER AuthenticationCredentialRevision
  Nonsecret credential revision pinned by the controller for delivery and evidence scanning.

.PARAMETER GitHubTestScenario
  Acquire (default), FailAfterDelivery or WaitForTimeout; focused-suite recovery scenarios.

.PARAMETER Version
  Print the existing script version and return before module imports or operational checks.

.EXAMPLE
  .\tests\integration\Invoke-RideVmTest.ps1 -Version

.EXAMPLE
  .\tests\integration\Invoke-RideVmTest.ps1 -Transport AutomatedLab -LabName RIDEWin11Pilot -VMName RIDE-W11-Pilot -WhatIf

.INPUTS
  None. Parameters are supplied explicitly.

.OUTPUTS
  System.Object. Guest validation/test output and host progress messages; optional evidence files.

.NOTES
  Compatibility: Windows PowerShell 5.1 or PowerShell 7 on Windows with Hyper-V management
  support; the guest must be Windows 11 or Windows Server 2025.
  Prerequisites: - Host access to the selected VM transport; guest PowerShellGet and
  PowerShell Gallery HTTPS if Pester 5.7.1 is missing. The guest runner installs the
  pinned test dependency for its current user. Registered-task runs restore the
  checkpoint automatically; direct invocations require operator recovery.
  - AutomatedLab commands for AutomatedLab transport, or a configured
  PowerShell Direct-capable Hyper-V VM.
  File/environment inputs: - Transport, optional lab/VM names and checkout/guest paths, and
  UnitOnly and IntegrationSuite.
  - Optional ResultDirectory and RunId correlate guest exports with a host request.
  - PowerShell Direct prompts for a guest administrator credential.
  Recovery: Use the configured clean disposable-VM checkpoint and the linked runbook; no developer
  workstation integration runs.
  Author: RIDE-Windows maintainers.
  Version: 0.38.0
  Changelog:
    0.38.0: Use the runner digest for both manifests and preserve execution errors during result export.
    0.37.0: Trace pre-import validation and staging boundaries without discovering AutomatedLab commands before import.
    0.36.0: Persist startup context traces to the registered run folder even when ResultDirectory is unbound, without auto-importing lab commands.
    0.35.0: Trace AutomatedLab module-scoped lab data across execution startup and retain diagnostic-write failures.
    0.34.0: Verify the staged manifest without importing the controller module before AutomatedLab.
    0.33.0: Import and verify the pinned lab in the execution process before that process starts the VM.
    0.32.0: Explicitly load pinned AutomatedLab modules and verify the imported lab in the execution process.
    0.31.0: Add read-only AutomatedLab import and exact VM/checkpoint preflight for the clean controller child.
    0.30.0: Ignore malformed existing Defender exclusion entries while verifying the exact staged hosts-template path.
    0.29.0: Apply and capture the staged-file Defender exclusion through an explicit guest administrator session.
    0.28.0: Preserve the original guest-staging failure when no correlated results directory was created.
    0.27.0: Always apply and verify an exact-path Defender exclusion for the staged components/files/hosts template before copying the checkout.
    0.26.0: Allow the focused TMOG v3 batch to omit its unused telemetry-blocking hosts-file template from guest staging.
    0.25.0: Allow the focused TMOG v3 batch to omit unrelated legacy source from guest staging.
    0.24.0: Release the progress lock before parsing and add bounded controller regression checks.
    0.23.0: Add the fixed machine-font unit regression selection.
    0.22.0: Update guest test dependency requirements for on-demand pinned Pester setup.
    0.21.0: Add fixed ApplicationsBatch13 Mail Checker lifecycle selection.
    0.20.0: Accept fixed Gpg4win/TMOG guest lifecycle selections.
    0.19.0: Run HashCheck acceptance in the intended interactive guest session with single dispatch and retained cleanup evidence.
    0.15.1: Pass the VM name explicitly when reconnecting for guest result export.
    0.15.0: Forward separate ApplicationsBatch1 machine- and limited-user acceptance suites.
    0.14.1: Reconnect an unavailable AutomatedLab session before collecting guest results.
    0.14.0: Forward Server 2025 Microsoft OpenJDK side-by-side acceptance.
    0.13.0: Forward the dedicated ArtCraft Launcher ApplicationsBatch7 suite.
    0.12.0: Forward the focused Slack and Discord package acceptance suite.
    0.11.0: Add explicit GitHub PAT selection and credential-safe acceptance boundaries.
    0.10.0: Accept application migration suites through the VM runner.
  - 0.9.0: Forward remaining-settings acceptance batches without package downloads.
  - 0.8.0: Select the twelve outstanding BCD/coordinated recovery scenarios.
  - 0.7.0: Select SettingsBatch60 without package integration.
  - 0.6.0: Add explicit selection of the settings-only integration suite.
  - 0.5.0: Run guest validation and tests outside the remoting thread.
  - 0.4.0: Export acquisition observations with correlated guest evidence.
    - 0.3.0: Wait for guest WinRM before staging files and running commands.
  - 0.2.0: Add opt-in correlated result export for the task controller.
  - 0.1.0: Initial versioned VM test runner.

.LINK
  tests/integration/automatedlab-tasks.md

.LINK
  tests/integration/automatedlab.md

#>


[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
  [ValidateSet('AutomatedLab', 'PowerShellDirect')]
  [string] $Transport,

  [string] $LabName,
  [string] $VMName = 'RIDE-Win11-Test',
  [string] $RepositoryPath,
  [string] $GuestRepositoryPath = 'C:\RIDE\ride-windows',
  [switch] $ExcludeLegacySource,
  [switch] $AutomatedLabPreflightOnly,
  [switch] $StartVmAfterLabImport,
  [ValidatePattern('^[0-9a-fA-F-]{36}$')][string] $ExpectedVmId,
  [ValidatePattern('^[0-9a-fA-F-]{36}$')][string] $ExpectedCheckpointId,
  [string] $ExpectedCheckpointName,
  [ValidatePattern('^S-1-[0-9-]+$')][string] $ExpectedHostAccountSid,
  [string] $ExpectedSourceManifestPath,
  [switch] $UnitOnly,
  [ValidateSet('Full', 'MachineFontRegression', 'ControllerRegression', 'SettingsBatch40', 'SettingsBatch60', 'SettingsBatch60Recovery', 'SettingsRemainingBatch1', 'SettingsRemainingBatch2', 'ApplicationsBatch1', 'ApplicationsBatch1Machine', 'ApplicationsBatch1User', 'ApplicationsBatch1Gpg4win', 'ApplicationsBatch1TMOG', 'ApplicationsBatch2', 'ApplicationsBatch3', 'ApplicationsBatch3AllUsers', 'ApplicationsBatch4', 'ApplicationsBatch5', 'ApplicationsBatch6', 'ApplicationsBatch7', 'ApplicationsBatch8', 'ApplicationsBatch9', 'ApplicationsBatch10', 'ApplicationsBatch11', 'ApplicationsBatch12', 'ApplicationsBatch13', 'GitHubAuthentication')][string] $IntegrationSuite = 'Full',
  [string] $ResultDirectory,
  [ValidateSet('Anonymous','PAT')][string] $GuestGitHubAuthentication = 'Anonymous',
  [ValidateSet('Acquire','FailAfterDelivery','WaitForTimeout')][string] $GitHubTestScenario = 'Acquire',
  [string] $AuthenticationConfigurationPath,
  [datetime] $AuthenticationDeadlineUtc,
  [ValidatePattern('^[0-9a-f]{32}$')][string] $AuthenticationCredentialRevision,
  [ValidatePattern('^[0-9a-f]{32}$')]
  [string] $RunId = ([guid]::NewGuid().ToString('N')),

  [switch] $Version
)

function Get-RideVmTestManifestDigest {
  [CmdletBinding()]
  param([Parameter(Mandatory)][object[]] $Entries)
  [string[]]$rows = @($Entries | ForEach-Object {
    '{0}={1}' -f ([string]$_.Path).Replace('\','/'), ([string]$_.SHA256).ToUpperInvariant()
  })
  [Array]::Sort($rows, [StringComparer]::Ordinal)
  $canonical = $rows -join "`n"
  $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($canonical)
  $algorithm = [System.Security.Cryptography.SHA256]::Create()
  try { ([BitConverter]::ToString($algorithm.ComputeHash($bytes))).Replace('-','') }
  finally { $algorithm.Dispose() }
}

function Write-RideAutomatedLabContextTrace {
  [CmdletBinding()]
  param([Parameter(Mandatory)][string] $Stage)

  if (-not $ResultDirectory -or $WhatIfPreference) { return }
  try {
    if (-not (Test-Path -LiteralPath $ResultDirectory -PathType Container)) { return }
    $moduleStates = @(Get-Module -All | Where-Object Name -eq 'AutomatedLabCore' | ForEach-Object {
      $module = $_
      $data = & $module {
        $labData = $script:data
        [pscustomobject]@{
          Name = $ExecutionContext.SessionState.Module.Name
          Path = $ExecutionContext.SessionState.Module.Path
          Guid = $ExecutionContext.SessionState.Module.Guid.ToString()
          DataPresent = [bool]$labData
          LabName = if ($labData) { [string]$labData.Name } else { $null }
        }
      }
      $data
    })
    $commandStates = @()
    if ($moduleStates.Count -gt 0) {
      $commandStates = @('Import-Lab','Get-Lab','New-LabPSSession') | ForEach-Object {
        $command = Get-Command $_ -ListImported -ErrorAction SilentlyContinue
        if ($command) {
          [pscustomobject]@{
            Name = $command.Name
            ModuleName = [string]$command.ModuleName
            ModulePath = [string]$command.Module.Path
            ModuleGuid = if ($command.Module) { $command.Module.Guid.ToString() } else { $null }
          }
        }
      }
    }
    $entry = [pscustomobject][ordered]@{
      SchemaVersion = 1
      RunId = $RunId
      Stage = $Stage
      RecordedAtUtc = [datetime]::UtcNow.ToString('o')
      PowerShellVersion = $PSVersionTable.PSVersion.ToString()
      IdentitySid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
      ScriptPath = $PSCommandPath
      ResultDirectoryParameter = $ResultDirectory
      ExpectedSourceManifestParameter = $ExpectedSourceManifestPath
      Transport = $Transport
      PreflightOnly = [bool]$AutomatedLabPreflightOnly
      StartVmAfterLabImport = [bool]$StartVmAfterLabImport
      UnitOnly = [bool]$UnitOnly
      IntegrationSuite = $IntegrationSuite
      ResultDirectoryExists = (-not [string]::IsNullOrWhiteSpace($ResultDirectory) -and (Test-Path -LiteralPath $ResultDirectory -PathType Container))
      AutomatedLabCoreModules = $moduleStates
      LabCommands = @($commandStates)
    }
    $json = $entry | ConvertTo-Json -Depth 8 -Compress
    $tracePath = Join-Path $ResultDirectory 'automatedlab-execution-context-trace.jsonl'
    [IO.File]::AppendAllText($tracePath, ($json + [Environment]::NewLine), [Text.UTF8Encoding]::new($false))
    [Console]::Out.WriteLine(('RIDE_AUTOMATEDLAB_TRACE {0}' -f $json))
  }
  catch {
    [Console]::Error.WriteLine(('AutomatedLab context trace failed at {0}: {1}' -f $Stage, $_.Exception.Message))
  }
}

$script:ScriptVersion = '0.38.0'
if ($Version) {
  Write-Output $script:ScriptVersion
  return
}

if ($Transport -eq 'AutomatedLab') {
  Write-RideAutomatedLabContextTrace -Stage 'Controller runner entered'
}

if (-not $Transport) {
  throw "Specify -Transport as 'AutomatedLab' or 'PowerShellDirect'."
}

$ErrorActionPreference = 'Stop'
if ($ExcludeLegacySource -and $IntegrationSuite -cne 'ApplicationsBatch1TMOG') {
  throw '-ExcludeLegacySource is limited to ApplicationsBatch1TMOG.'
}
if (-not $UnitOnly -and $IntegrationSuite -in @('MachineFontRegression','ControllerRegression')) { throw 'The selected regression requires -UnitOnly.' }
if ($UnitOnly -and $IntegrationSuite -notin @('Full','MachineFontRegression','ControllerRegression')) { throw 'IntegrationSuite cannot be selected with UnitOnly.' }
if ($IntegrationSuite -eq 'ApplicationsBatch11' -and -not $ResultDirectory) { throw 'HashCheck interactive acceptance requires ResultDirectory for task, worker and suite evidence.' }
if ($GuestGitHubAuthentication -eq 'PAT' -and ($UnitOnly -or $IntegrationSuite -ne 'GitHubAuthentication' -or -not $ResultDirectory -or -not $AuthenticationConfigurationPath)) { throw 'PAT requires the focused GitHubAuthentication suite, retained results and protected configuration.' }
if ($GuestGitHubAuthentication -eq 'PAT') {
  $configurationFullPath = [IO.Path]::GetFullPath($AuthenticationConfigurationPath)
  $configurationRoot = Split-Path -Parent $configurationFullPath
  $controllerName = Split-Path -Leaf $configurationRoot
  $protectedRoot = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) ('RIDE\TestAutomation\' + $controllerName)
  if ($controllerName -notmatch '^RIDE[A-Za-z0-9-]{1,55}$' -or (Split-Path -Leaf $configurationFullPath) -ne 'configuration.json' -or $configurationRoot -ne $protectedRoot -or [IO.Path]::GetFullPath($PSScriptRoot).TrimEnd('\') -ne (Join-Path $protectedRoot 'bin')) { throw 'PAT guest delivery must run from the registered protected controller installation.' }
}

if ($Transport -eq 'AutomatedLab' -and -not $LabName) {
  throw "-LabName is required when -Transport is 'AutomatedLab'."
}

if (-not $RepositoryPath) {
  $RepositoryPath = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
}
$resolvedRepositoryPath = (Resolve-Path -LiteralPath $RepositoryPath).Path
foreach ($requiredPath in @('tools/validate.ps1', 'tools/Export-RideCatalog.ps1', 'tests/Catalog.Tests.ps1')) {
  if (-not (Test-Path -LiteralPath (Join-Path $resolvedRepositoryPath $requiredPath) -PathType Leaf)) {
    throw "'$resolvedRepositoryPath' is not a RIDE-Windows checkout; missing '$requiredPath'."
  }
}

if ([string]::IsNullOrWhiteSpace($GuestRepositoryPath) -or $GuestRepositoryPath -match '^[A-Za-z]:\\?$') {
  throw '-GuestRepositoryPath must identify a guest directory below a drive root.'
}

if ($AutomatedLabPreflightOnly) {
  if ($Transport -ne 'AutomatedLab' -or -not $LabName -or -not $ResultDirectory -or -not $RunId -or
      -not $ExpectedVmId -or -not $ExpectedCheckpointId -or -not $ExpectedCheckpointName -or -not $ExpectedHostAccountSid) {
    throw 'AutomatedLabPreflightOnly requires AutomatedLab transport, correlated results, and all registered VM/checkpoint/account pins.'
  }
  if (-not (Test-Path -LiteralPath $ResultDirectory -PathType Container)) { throw 'Preflight ResultDirectory must already exist.' }
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  $principal = [Security.Principal.WindowsPrincipal]::new($identity)
  if ($identity.User.Value -cne $ExpectedHostAccountSid) { throw 'AutomatedLab preflight identity SID differs from the registered controller account.' }
  if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'AutomatedLab preflight process is not elevated.' }
  Import-Module AutomatedLab -RequiredVersion '5.61.0' -ErrorAction Stop
  if ((Get-Module AutomatedLab.Common).Version -ne [version]'2.3.37' -or
      (Get-Module AutomatedLabCore).Version -ne [version]'5.61.0') {
    throw 'The clean controller process loaded an unexpected AutomatedLab module version.'
  }
  if (-not (Get-Command Import-Lab -ErrorAction SilentlyContinue) -or -not (Get-Command Get-LabVM -ErrorAction SilentlyContinue)) {
    throw 'AutomatedLab commands are unavailable in the clean controller process.'
  }
  Import-Lab -Name $LabName -NoValidation -ErrorAction Stop
  $labs = @(Get-Lab -ErrorAction Stop)
  $selectedLab = @($labs | Where-Object { [string]$_.Name -ceq $LabName })
  if ($selectedLab.Count -ne 1) { throw 'The clean controller process did not load exactly one pinned AutomatedLab definition.' }
  $labMachines = @(Get-LabVM -ComputerName $VMName -ErrorAction Stop)
  if ($labMachines.Count -ne 1 -or [string]$labMachines[0].HostType -ne 'HyperV') { throw 'The pinned lab does not resolve exactly one Hyper-V guest with the configured name.' }
  $vmId = [guid]$ExpectedVmId
  $vm = Get-VM -Id $vmId -ErrorAction Stop
  if ($vm.Name -cne $VMName -or $vm.Id.ToString() -ine $vmId.ToString()) { throw 'AutomatedLab preflight VM name and GUID do not match the registered target.' }
  $checkpointId = [guid]$ExpectedCheckpointId
  $checkpoints = @(Get-VMSnapshot -VM $vm -Name $ExpectedCheckpointName -ErrorAction Stop)
  if ($checkpoints.Count -ne 1 -or $checkpoints[0].Id.ToString() -ine $checkpointId.ToString()) { throw 'AutomatedLab preflight checkpoint name and GUID do not match the registered pin.' }
  $modules = @(Get-Module | Where-Object { $_.Name -like 'AutomatedLab*' } | Sort-Object Name | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Version = $_.Version.ToString() } })
  $receipt = [pscustomobject][ordered]@{
    SchemaVersion = 1
    RunId = $RunId
    Status = 'Passed'
    LabName = $LabName
    LabPath = [string]$selectedLab[0].LabPath
    VMName = $vm.Name
    VMId = $vm.Id.ToString()
    VmState = [string]$vm.State
    CheckpointName = $checkpoints[0].Name
    CheckpointId = $checkpoints[0].Id.ToString()
    IdentityName = $identity.Name
    IdentitySid = $identity.User.Value
    Elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    ProcessId = $PID
    PowerShellVersion = $PSVersionTable.PSVersion.ToString()
    Modules = $modules
    CompletedAtUtc = [datetime]::UtcNow.ToString('o')
  }
  $preflightPath = Join-Path $ResultDirectory 'automatedlab-preflight.json'
  $receipt | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $preflightPath -Encoding UTF8 -ErrorAction Stop
  $receipt
  return
}
if ($StartVmAfterLabImport -and $Transport -ne 'AutomatedLab') { throw 'StartVmAfterLabImport requires AutomatedLab transport.' }
if ($ExpectedSourceManifestPath -and (-not $ResultDirectory -or [IO.Path]::GetFullPath($ExpectedSourceManifestPath) -ine [IO.Path]::GetFullPath((Join-Path $ResultDirectory 'source-files.json')))) {
  throw 'ExpectedSourceManifestPath must be the correlated source-files.json inside ResultDirectory.'
}
if ($Transport -eq 'AutomatedLab') { Write-RideAutomatedLabContextTrace -Stage 'Runner parameters validated' }

$runIntegration = -not $UnitOnly
$action = if ($runIntegration) { 'copy the checkout and run validation, Pester, and VM integration tests' } else { 'copy the checkout and run validation and Pester' }
if (-not $PSCmdlet.ShouldProcess("$VMName via $Transport", $action)) { return }
if ($Transport -eq 'AutomatedLab') { Write-RideAutomatedLabContextTrace -Stage 'ShouldProcess approved' }

$stageRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('ride-vm-test-' + [guid]::NewGuid().ToString('N'))
$stagedRepository = Join-Path $stageRoot 'ride-windows'
$session = $null
$resultSession = $null
$guestTestInvocationStarted = $false
$guestTestInvocationCompleted = $false
$executionFailure = $null
$authenticationContext = $null
$leaseSession = $null
$lease = $null
$guestResultsPath = if ($ResultDirectory) { "C:\RIDE\TestResults\$RunId" } else { '' }
if ($ResultDirectory) { New-Item -ItemType Directory -Path $ResultDirectory -Force | Out-Null }

try {
  if ($Transport -eq 'AutomatedLab') { Write-RideAutomatedLabContextTrace -Stage 'Before local checkout staging' }
  if ($GuestGitHubAuthentication -eq 'PAT') {
    Import-Module (Join-Path $PSScriptRoot 'RIDE.TestAutomation.psm1') -ErrorAction Stop
    Import-Module (Join-Path $PSScriptRoot 'RIDE.GitHubVmAuthentication.psm1') -ErrorAction Stop
    $authConfiguration = Read-RideAutomationConfiguration $AuthenticationConfigurationPath
    if ($authConfiguration.VMName -ne $VMName -or $authConfiguration.GuestRepositoryPath -ne $GuestRepositoryPath -or $AuthenticationDeadlineUtc.ToUniversalTime() -le [datetime]::UtcNow) { throw 'Authentication target or request deadline does not match.' }
    if ((Get-VM -Name $VMName -ErrorAction Stop).Id -ne [guid]$authConfiguration.VMId) { throw 'Authentication VM identity differs from its configured pin.' }
    $authenticationContext = Get-RideVmGitHubContext $authConfiguration
    if ($authenticationContext.Revision -ne $AuthenticationCredentialRevision) { throw 'Credential changed after request preflight; submit a new request.' }
  }
  New-Item -ItemType Directory -Path $stagedRepository -Force | Out-Null
  Get-ChildItem -LiteralPath $resolvedRepositoryPath -Force |
    Where-Object {
      $_.Name -notin @('.git', '.local', 'testResults.xml') -and
      (-not $ExcludeLegacySource -or $_.Name -cne 'legacy')
    } |
    ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination $stagedRepository -Recurse -Force }
  if ($Transport -eq 'AutomatedLab') { Write-RideAutomatedLabContextTrace -Stage 'After local checkout staging' }
  $expectedSourceFiles = @()
  $guestSourceManifest = $null
  if ($ExpectedSourceManifestPath) {
    if ($Transport -eq 'AutomatedLab') { Write-RideAutomatedLabContextTrace -Stage 'Before source manifest validation' }
    if (-not (Test-Path -LiteralPath $ExpectedSourceManifestPath -PathType Leaf)) { throw 'The controller-provided source manifest is missing.' }
    $expectedSourceFiles = Get-Content -LiteralPath $ExpectedSourceManifestPath -Raw -ErrorAction Stop | ConvertFrom-Json
    $expectedSourceFiles = @($expectedSourceFiles)
    $snapshotSummaryPath = Join-Path $ResultDirectory 'source-manifest.json'
    if (-not (Test-Path -LiteralPath $snapshotSummaryPath -PathType Leaf)) { throw 'The controller source-manifest summary is missing.' }
    $snapshotSummary = Get-Content -LiteralPath $snapshotSummaryPath -Raw -ErrorAction Stop | ConvertFrom-Json
    $snapshotDigest = Get-RideVmTestManifestDigest -Entries $expectedSourceFiles
    if ($snapshotSummary.RunId -cne $RunId -or $snapshotSummary.FileCount -ne $expectedSourceFiles.Count -or $snapshotSummary.ManifestSha256 -cne $snapshotDigest) {
      throw 'The source manifest does not match the controller snapshot summary.'
    }
    $expectedSourceByPath = [System.Collections.Generic.Dictionary[string,string]]::new([System.StringComparer]::Ordinal)
    foreach ($entry in $expectedSourceFiles) {
      $relativePath = ([string]$entry.Path).Replace('\','/')
      if ([string]::IsNullOrWhiteSpace($relativePath) -or [IO.Path]::IsPathRooted($relativePath) -or $relativePath -match '(^|/)\.\.(/|$)') { throw 'The controller source manifest contains an unsafe relative path.' }
      if ($ExcludeLegacySource -and $relativePath -match '^legacy/') { continue }
      $expectedSourceByPath.Add($relativePath, ([string]$entry.SHA256).ToUpperInvariant())
    }
    $actualSourceFiles = [Collections.Generic.List[object]]::new()
    foreach ($file in Get-ChildItem -LiteralPath $stagedRepository -File -Recurse -Force) {
      $relativePath = $file.FullName.Substring($stagedRepository.Length + 1).Replace('\','/')
      $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()
      if (-not $expectedSourceByPath.ContainsKey($relativePath) -or $expectedSourceByPath[$relativePath] -cne $hash) { throw "Staged checkout differs from the controller source manifest: $relativePath" }
      $actualSourceFiles.Add([pscustomobject]@{ Path = $relativePath; SHA256 = $hash })
    }
    if ($actualSourceFiles.Count -ne $expectedSourceByPath.Count) { throw 'Staged checkout file count differs from the controller source manifest.' }
    $guestSourceManifest = [pscustomobject][ordered]@{
      SchemaVersion = 1
      RunId = $RunId
      FileCount = $actualSourceFiles.Count
      ManifestSha256 = Get-RideVmTestManifestDigest -Entries $actualSourceFiles.ToArray()
      Files = @($actualSourceFiles | Sort-Object -Property Path -CaseSensitive)
    }
    if ($ResultDirectory) { $guestSourceManifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $ResultDirectory 'guest-source-manifest.expected.json') -Encoding UTF8 -ErrorAction Stop }
    if (-not $ResultDirectory) { throw 'Source-manifest verification requires a retained ResultDirectory.' }
    if ($Transport -eq 'AutomatedLab') { Write-RideAutomatedLabContextTrace -Stage 'After source manifest validation' }
  }
  $stagedHostsTemplate = Join-Path $stagedRepository 'components/files/hosts'
  if (-not (Test-Path -LiteralPath $stagedHostsTemplate -PathType Leaf)) {
    throw 'The components/files/hosts template is required so the guest Defender exclusion targets the staged file.'
  }
  if ($Transport -eq 'AutomatedLab') { Write-RideAutomatedLabContextTrace -Stage 'Guest staging prerequisites validated' }
  $guestHostsTemplate = Join-Path $GuestRepositoryPath 'components/files/hosts'
  $verifyGuestSourceManifest = {
    param([string] $RepositoryPath, [string] $ManifestPath, [string] $ExpectedRunId)
    $ErrorActionPreference = 'Stop'
    $root = [IO.Path]::GetFullPath($RepositoryPath).TrimEnd('\')
    $manifest = Get-Content -LiteralPath $ManifestPath -Raw -ErrorAction Stop | ConvertFrom-Json
    if ($manifest.RunId -cne $ExpectedRunId -or $manifest.SchemaVersion -ne 1) { throw 'Guest source manifest correlation failed.' }
    $expected = [System.Collections.Generic.Dictionary[string,string]]::new([System.StringComparer]::Ordinal)
    foreach ($entry in @($manifest.Files)) {
      $relative = ([string]$entry.Path).Replace('/','\')
      if ([string]::IsNullOrWhiteSpace($relative) -or [IO.Path]::IsPathRooted($relative) -or $relative -match '(^|\\)\.\.(\\|$)') { throw 'Guest source manifest contains an unsafe relative path.' }
      $fullPath = [IO.Path]::GetFullPath((Join-Path $root $relative))
      if (-not $fullPath.StartsWith($root + '\',[StringComparison]::OrdinalIgnoreCase)) { throw 'Guest source manifest path escapes the staged repository.' }
      if ($expected.ContainsKey($relative)) { throw 'Guest source manifest contains a duplicate path.' }
      $expected[$relative] = ([string]$entry.SHA256).ToUpperInvariant()
      if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) { throw "Staged guest source file is missing: $relative" }
      $actualHash = (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()
      if ($actualHash -cne $expected[$relative]) { throw "Staged guest source hash differs: $relative" }
    }
    $actualFiles = @(Get-ChildItem -LiteralPath $root -File -Recurse -Force)
    if ($actualFiles.Count -ne $expected.Count) { throw 'Staged guest source file count differs from its manifest.' }
    foreach ($file in $actualFiles) {
      $relative = $file.FullName.Substring($root.Length + 1)
      if (-not $expected.ContainsKey($relative)) { throw "Unexpected file exists in staged guest source: $relative" }
    }
    [pscustomobject]@{
      SchemaVersion = 1
      RunId = $ExpectedRunId
      Status = 'Verified'
      FileCount = $manifest.FileCount
      ManifestSha256 = $manifest.ManifestSha256
      GuestIdentitySid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
      GuestComputerName = $env:COMPUTERNAME
      VerifiedAtUtc = [datetime]::UtcNow.ToString('o')
    }
  }
  $configureHostsExclusion = {
    param([string] $Path)
    $ErrorActionPreference = 'Stop'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
      throw 'Guest administrator rights are required to configure the hosts-template Defender exclusion.'
    }
    $fullPath = [IO.Path]::GetFullPath($Path)
    $preference = Get-MpPreference -ErrorAction Stop
    $matchesExactPath = {
      param([object[]] $CandidatePaths, [string] $ExpectedPath)
      foreach ($candidatePath in @($CandidatePaths)) {
        if ([string]::IsNullOrWhiteSpace([string] $candidatePath)) { continue }
        try { $normalizedPath = [IO.Path]::GetFullPath([string] $candidatePath) }
        catch { continue }
        if ([string]::Equals($normalizedPath, $ExpectedPath, [StringComparison]::OrdinalIgnoreCase)) { return $true }
      }
      return $false
    }
    $alreadyPresent = & $matchesExactPath $preference.ExclusionPath $fullPath
    if (-not $alreadyPresent) { Add-MpPreference -ExclusionPath $fullPath -ErrorAction Stop }
    $verifiedPreference = Get-MpPreference -ErrorAction Stop
    $verified = & $matchesExactPath $verifiedPreference.ExclusionPath $fullPath
    if (-not $verified) { throw 'The exact staged hosts-template Defender exclusion could not be verified.' }
    [pscustomobject]@{
      Path = $fullPath
      Status = 'Verified'
      AddedByThisRun = (-not $alreadyPresent)
      VerifiedAtUtc = [datetime]::UtcNow.ToString('o')
    }
  }

  $remoteTest = {
    param(
      [string] $GuestPath,
      [bool] $RunIntegration,
      [string] $ResultsPath,
      [string] $ResultRunId,
      [string] $SelectedSuite,
      [string] $AuthenticationMode,
      [string] $ExpectedCredentialSid,
      [string] $AuthenticationScenario
    )

    $ErrorActionPreference = 'Stop'
    $guestRunner = Join-Path $GuestPath 'tests\integration\Invoke-RideGuestTests.ps1'
    if (-not (Test-Path -LiteralPath $guestRunner -PathType Leaf)) { throw 'The staged checkout is missing the guest test runner.' }
    # Keep Pester's mock call stack on a fresh powershell.exe main thread.
    $previousGuestMarker = $env:RIDE_TEST_GUEST
    try {
      $env:RIDE_TEST_GUEST = '1'
      if ($RunIntegration -and $SelectedSuite -eq 'ApplicationsBatch11') {
        $interactiveRunner = Join-Path $GuestPath 'tests\integration\Invoke-RideInteractiveGuestTests.ps1'
        if (-not (Test-Path -LiteralPath $interactiveRunner -PathType Leaf)) { throw 'The staged checkout lacks the HashCheck interactive guest runner; update the source before retrying.' }
        $interactiveArguments = @('-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $interactiveRunner,
          '-GuestPath', $GuestPath, '-ResultsPath', $ResultsPath, '-RunId', $ResultRunId, '-ExpectedComputerName', $env:COMPUTERNAME)
        & (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') @interactiveArguments
        if ($LASTEXITCODE -ne 0) { throw "HashCheck interactive guest process failed with exit code $LASTEXITCODE." }
        [pscustomobject]@{ RunId = $ResultRunId; Interactive = $true; Completed = $true }
        return
      }
      $arguments = @('-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $guestRunner, '-GuestPath', $GuestPath)
      if ($ResultsPath) { $arguments += @('-ResultsPath', $ResultsPath, '-ResultRunId', $ResultRunId) }
      # File arguments do not reliably accept Boolean strings on Windows PowerShell 5.1.
      if ($RunIntegration) { $arguments += '-Integration' }
      $arguments += @('-IntegrationSuite', $SelectedSuite)
      if ($SelectedSuite -eq 'GitHubAuthentication') { $arguments += @('-GuestGitHubAuthentication', $AuthenticationMode, '-GitHubTestScenario', $AuthenticationScenario) }
      if ($AuthenticationMode -eq 'PAT') { $arguments += @('-ExpectedCredentialSid', $ExpectedCredentialSid) }
      & (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') @arguments
      if ($LASTEXITCODE -ne 0) { throw "Guest test process failed with exit code $LASTEXITCODE." }
    }
    finally { $env:RIDE_TEST_GUEST = $previousGuestMarker }
  }

  if ($Transport -eq 'AutomatedLab') {
    Write-RideAutomatedLabContextTrace -Stage 'Before AutomatedLab execution branch'
    Write-RideAutomatedLabContextTrace -Stage 'Before AutomatedLab module import'
    Import-Module AutomatedLab -RequiredVersion '5.61.0' -ErrorAction Stop
    Write-RideAutomatedLabContextTrace -Stage 'After AutomatedLab module import'
    if ((Get-Module AutomatedLab.Common).Version -ne [version]'2.3.37' -or
        (Get-Module AutomatedLabCore).Version -ne [version]'5.61.0') {
      throw 'The test controller loaded an unexpected AutomatedLab module version.'
    }
    if (-not (Get-Command Import-Lab -ErrorAction SilentlyContinue) -or -not (Get-Command Copy-LabFileItem -ErrorAction SilentlyContinue)) {
      throw 'AutomatedLab commands are unavailable. Install/import AutomatedLab or select -Transport PowerShellDirect.'
    }

    try {
      Write-RideAutomatedLabContextTrace -Stage 'Before Import-Lab'
      Import-Lab -Name $LabName -NoValidation -ErrorAction Stop
      Write-RideAutomatedLabContextTrace -Stage 'After Import-Lab'
      Write-RideAutomatedLabContextTrace -Stage 'Before execution Get-Lab'
      $executionLab = @((Get-Lab -ErrorAction Stop) | Where-Object { [string]$_.Name -ceq $LabName })
      if ($executionLab.Count -ne 1) { throw 'The execution process did not load exactly one configured AutomatedLab definition.' }
      Write-RideAutomatedLabContextTrace -Stage 'After execution Get-Lab'
    }
    catch {
      $importFailure = $_
      try {
        $diagnostic = ($importFailure | Format-List * -Force | Out-String) + "`nScriptStackTrace:`n$($importFailure.ScriptStackTrace)"
        [IO.File]::WriteAllText((Join-Path $ResultDirectory 'automatedlab-execution-import-errors.txt'), $diagnostic, [Text.UTF8Encoding]::new($false))
      }
      catch {
        [Console]::Error.WriteLine(('Could not save AutomatedLab import diagnostics: {0}' -f $_.Exception.Message))
        [Console]::Error.WriteLine(($importFailure | Format-List * -Force | Out-String))
      }
      throw $importFailure
    }
    if ($StartVmAfterLabImport) {
      if (-not $ExpectedVmId -or -not $ExpectedCheckpointId -or -not $ExpectedCheckpointName -or -not $ResultDirectory) {
        throw 'StartVmAfterLabImport requires registered VM/checkpoint pins and a retained ResultDirectory.'
      }
      $pinnedVmId = [guid]$ExpectedVmId
      $pinnedCheckpointId = [guid]$ExpectedCheckpointId
      Write-RideAutomatedLabContextTrace -Stage 'Before pinned Get-VM'
      $pinnedVm = Get-VM -Id $pinnedVmId -ErrorAction Stop
      if ($pinnedVm.Name -cne $VMName -or $pinnedVm.Id.ToString() -ine $pinnedVmId.ToString()) { throw 'The execution process VM identity differs from the registered pin.' }
      Write-RideAutomatedLabContextTrace -Stage 'After pinned Get-VM'
      Write-RideAutomatedLabContextTrace -Stage 'Before pinned Get-VMSnapshot'
      $pinnedSnapshots = @(Get-VMSnapshot -VM $pinnedVm -Name $ExpectedCheckpointName -ErrorAction Stop)
      Write-RideAutomatedLabContextTrace -Stage 'After pinned Get-VMSnapshot'
      if ($pinnedSnapshots.Count -ne 1 -or $pinnedSnapshots[0].Id.ToString() -ine $pinnedCheckpointId.ToString() -or
          $pinnedVm.ParentSnapshotId.ToString() -ine $pinnedCheckpointId.ToString() -or $pinnedVm.State -ne 'Off') {
        throw 'The execution process requires the pinned VM Off at its exact checkpoint before startup.'
      }
      Write-RideAutomatedLabContextTrace -Stage 'Before Start-VM'
      Start-VM -VM $pinnedVm -ErrorAction Stop | Out-Null
      Write-RideAutomatedLabContextTrace -Stage 'After Start-VM'
      $startDeadline = [datetime]::UtcNow.AddMinutes(2)
      do {
        Start-Sleep -Seconds 1
        $pinnedVm = Get-VM -Id $pinnedVmId -ErrorAction Stop
        if ($pinnedVm.State -eq 'Running') { break }
      } while ([datetime]::UtcNow -lt $startDeadline)
      if ($pinnedVm.State -ne 'Running') { throw 'The pinned VM did not reach Running within two minutes after startup.' }
      Write-RideAutomatedLabContextTrace -Stage 'After VM reached Running'
      [pscustomobject][ordered]@{
        SchemaVersion = 1
        RunId = $RunId
        Status = 'Passed'
        LabName = $LabName
        VMName = $pinnedVm.Name
        VMId = $pinnedVm.Id.ToString()
        CheckpointName = $pinnedSnapshots[0].Name
        CheckpointId = $pinnedSnapshots[0].Id.ToString()
        VmStateAfterStart = $pinnedVm.State.ToString()
        PowerShellVersion = $PSVersionTable.PSVersion.ToString()
        AutomatedLabVersion = (Get-Module AutomatedLab).Version.ToString()
        AutomatedLabCoreVersion = (Get-Module AutomatedLabCore).Version.ToString()
        AutomatedLabCommonVersion = (Get-Module AutomatedLab.Common).Version.ToString()
        CompletedAtUtc = [datetime]::UtcNow.ToString('o')
      } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $ResultDirectory 'automatedlab-execution-import.json') -Encoding UTF8 -ErrorAction Stop
    }
    Write-Output "Waiting up to five minutes for the AutomatedLab session to '$VMName'."
    $readinessSession = $null
    try {
      Write-RideAutomatedLabContextTrace -Stage 'Before readiness New-LabPSSession'
      $readinessSession = New-LabPSSession -ComputerName $VMName -Retries 30 -Interval 10 -ErrorAction Stop
      Write-RideAutomatedLabContextTrace -Stage 'After readiness New-LabPSSession'
    }
    catch {
      throw "Could not establish guest WinRM for '$VMName' after waiting up to five minutes. Confirm that Windows has completed startup and the guest WinRM listener and firewall rule are enabled. $($_.Exception.Message)"
    }
    finally {
      if ($readinessSession) { Remove-PSSession -Session $readinessSession -ErrorAction SilentlyContinue }
    }
    if ($ResultDirectory) {
      # Session creation is bounded by the outer task controller timeout.
      $resultSession = New-LabPSSession -ComputerName $VMName -Retries 20 -Interval 5
      Invoke-Command -Session $resultSession -ScriptBlock {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        if (-not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Guest session is not elevated.' }
      } -ErrorAction Stop
    }
    Invoke-LabCommand -ComputerName $VMName -ScriptBlock {
      param([string] $Path)
      New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force | Out-Null
    } -ArgumentList $GuestRepositoryPath | Out-Null

    $ownsExclusionSession = -not [bool]$resultSession
    $exclusionSession = if ($resultSession) { $resultSession } else { New-LabPSSession -ComputerName $VMName -Retries 20 -Interval 5 -ErrorAction Stop }
    try { $exclusionResults = @(Invoke-Command -Session $exclusionSession -ScriptBlock $configureHostsExclusion -ArgumentList $guestHostsTemplate -ErrorAction Stop) }
    finally { if ($ownsExclusionSession -and $exclusionSession) { Remove-PSSession -Session $exclusionSession -ErrorAction SilentlyContinue } }
    if ($exclusionResults.Count -ne 1) { throw 'Guest Defender exclusion setup did not return exactly one verification record; checkout staging stopped.' }
    $hostsExclusionEvidence = $exclusionResults[0]
    if ($hostsExclusionEvidence.Status -cne 'Verified' -or $hostsExclusionEvidence.Path -ine [IO.Path]::GetFullPath($guestHostsTemplate)) { throw 'The exact guest Defender exclusion was not verified; checkout staging stopped.' }
    if ($ResultDirectory) { $hostsExclusionEvidence | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $ResultDirectory 'defender-hosts-template-exclusion.json') -Encoding UTF8 }

    Copy-LabFileItem -Path $stagedRepository -ComputerName $VMName -DestinationFolderPath (Split-Path -Parent $GuestRepositoryPath) -Recurse
    if ($guestSourceManifest) {
      $guestEvidencePath = "C:\ProgramData\RIDE\TestAutomation\GuestSourceEvidence\$RunId"
      $sourceSession = $resultSession
      $ownsSourceSession = -not [bool]$sourceSession
      if (-not $sourceSession) { $sourceSession = New-LabPSSession -ComputerName $VMName -Retries 20 -Interval 5 -ErrorAction Stop }
      try {
        Invoke-Command -Session $sourceSession -ScriptBlock { param([string]$Path) New-Item -ItemType Directory -Path $Path -Force | Out-Null } -ArgumentList $guestEvidencePath -ErrorAction Stop
        Copy-LabFileItem -Path (Join-Path $ResultDirectory 'guest-source-manifest.expected.json') -ComputerName $VMName -DestinationFolderPath $guestEvidencePath
        $guestSourceResults = @(Invoke-Command -Session $sourceSession -ScriptBlock $verifyGuestSourceManifest -ArgumentList @($GuestRepositoryPath, (Join-Path $guestEvidencePath 'guest-source-manifest.expected.json'), $RunId) -ErrorAction Stop)
      }
      finally { if ($ownsSourceSession -and $sourceSession) { Remove-PSSession -Session $sourceSession -ErrorAction SilentlyContinue } }
      if ($guestSourceResults.Count -ne 1 -or $guestSourceResults[0].Status -cne 'Verified') { throw 'Guest source manifest verification did not return one verified receipt.' }
      $guestSourceResults[0] | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $ResultDirectory 'guest-source-verification.json') -Encoding UTF8 -ErrorAction Stop
    }
    if ($GuestGitHubAuthentication -eq 'PAT') {
      $leaseSession = $resultSession
      $lease = New-RideVmGitHubLease $leaseSession $GuestRepositoryPath $RunId $authenticationContext $AuthenticationDeadlineUtc
      $lease | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $ResultDirectory 'guest-authentication.json') -Encoding UTF8
      $guestTestInvocationStarted = $true
      Invoke-Command -Session $leaseSession -ScriptBlock $remoteTest -ArgumentList @($GuestRepositoryPath, [bool]$runIntegration, $guestResultsPath, $RunId, $IntegrationSuite, $GuestGitHubAuthentication, $lease.WindowsSid, $GitHubTestScenario) -ErrorAction Stop
      $guestTestInvocationCompleted = $true
    } else {
      $labCommand = @{ ComputerName = $VMName; ScriptBlock = $remoteTest; ArgumentList = @($GuestRepositoryPath, [bool]$runIntegration, $guestResultsPath, $RunId, $IntegrationSuite, $GuestGitHubAuthentication, '', $GitHubTestScenario); PassThru = $true }
      # AutomatedLab 5.61 can replay a no-output invocation. Never replay this task dispatch.
      if ($IntegrationSuite -eq 'ApplicationsBatch11') { $labCommand.Retries = 1 }
      $guestTestInvocationStarted = $true
      Invoke-LabCommand @labCommand
      $guestTestInvocationCompleted = $true
    }
  }
  else {
    $credential = Get-Credential -Message "Enter the local administrator account for guest VM '$VMName'."
    $session = New-PSSession -VMName $VMName -Credential $credential
    Invoke-Command -Session $session -ScriptBlock {
      param([string] $Path)
      New-Item -ItemType Directory -Path $Path -Force | Out-Null
    } -ArgumentList $GuestRepositoryPath | Out-Null

    $exclusionResults = @(Invoke-Command -Session $session -ScriptBlock $configureHostsExclusion -ArgumentList $guestHostsTemplate -ErrorAction Stop)
    if ($exclusionResults.Count -ne 1) { throw 'Guest Defender exclusion setup did not return exactly one verification record; checkout staging stopped.' }
    $hostsExclusionEvidence = $exclusionResults[0]
    if ($hostsExclusionEvidence.Status -cne 'Verified' -or $hostsExclusionEvidence.Path -ine [IO.Path]::GetFullPath($guestHostsTemplate)) { throw 'The exact guest Defender exclusion was not verified; checkout staging stopped.' }
    if ($ResultDirectory) { $hostsExclusionEvidence | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $ResultDirectory 'defender-hosts-template-exclusion.json') -Encoding UTF8 }

    Copy-Item -Path (Join-Path $stagedRepository '*') -Destination $GuestRepositoryPath -ToSession $session -Recurse -Force
    if ($guestSourceManifest) {
      $guestEvidencePath = "C:\ProgramData\RIDE\TestAutomation\GuestSourceEvidence\$RunId"
      Invoke-Command -Session $session -ScriptBlock { param([string]$Path) New-Item -ItemType Directory -Path $Path -Force | Out-Null } -ArgumentList $guestEvidencePath -ErrorAction Stop
      Copy-Item -LiteralPath (Join-Path $ResultDirectory 'guest-source-manifest.expected.json') -Destination $guestEvidencePath -ToSession $session -Force -ErrorAction Stop
      $guestSourceResults = @(Invoke-Command -Session $session -ScriptBlock $verifyGuestSourceManifest -ArgumentList @($GuestRepositoryPath, (Join-Path $guestEvidencePath 'guest-source-manifest.expected.json'), $RunId) -ErrorAction Stop)
      if ($guestSourceResults.Count -ne 1 -or $guestSourceResults[0].Status -cne 'Verified') { throw 'Guest source manifest verification did not return one verified receipt.' }
      $guestSourceResults[0] | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $ResultDirectory 'guest-source-verification.json') -Encoding UTF8 -ErrorAction Stop
    }
    if ($GuestGitHubAuthentication -eq 'PAT') {
      $leaseSession = $session
      $lease = New-RideVmGitHubLease $leaseSession $GuestRepositoryPath $RunId $authenticationContext $AuthenticationDeadlineUtc
      $lease | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $ResultDirectory 'guest-authentication.json') -Encoding UTF8
    }
    $guestTestInvocationStarted = $true
    Invoke-Command -Session $session -ScriptBlock $remoteTest -ArgumentList @($GuestRepositoryPath, [bool]$runIntegration, $guestResultsPath, $RunId, $IntegrationSuite, $GuestGitHubAuthentication, $(if ($lease) { $lease.WindowsSid } else { '' }), $GitHubTestScenario)
    $guestTestInvocationCompleted = $true
  }

}
catch {
  $executionFailure = $_
  throw
}
finally {
  try {
    if ($leaseSession) { $null = Remove-RideVmGitHubLease $leaseSession $GuestRepositoryPath $RunId }
    # Before dispatch there is no guest evidence to reconnect for, and the lab may not be loaded.
    if ($ResultDirectory -and $guestTestInvocationStarted) {
      if ($Transport -eq 'AutomatedLab') {
        Import-Module (Join-Path $PSScriptRoot 'RIDE.TestAutomation.psm1') -ErrorAction Stop
        $candidateSession = if ($resultSession) { $resultSession } else { $null }
        $reconnect = {
          param([string] $ComputerName)
          New-LabPSSession -ComputerName $ComputerName -Retries 20 -Interval 5 -ErrorAction Stop
        }
        $exportSession = Get-RideAutomationResultSession -Session $candidateSession -Reconnect $reconnect -ReconnectArgumentList @($VMName)
      }
      else {
        $exportSession = $session
      }
      if (-not $exportSession) { throw 'No guest session available to export results.' }
      $guestResultsAvailable = $false
      try {
        $guestResultsAvailable = [bool](Invoke-Command -Session $exportSession -ScriptBlock {
          param([string] $Path)
          Test-Path -LiteralPath $Path -PathType Container
        } -ArgumentList $guestResultsPath -ErrorAction Stop)
      }
      catch { Write-Warning "Could not check for correlated guest results: $($_.Exception.Message)" }
      if ($guestResultsAvailable) {
        Copy-Item -LiteralPath $guestResultsPath -Destination (Join-Path $ResultDirectory 'guest') -FromSession $exportSession -Recurse -Force -ErrorAction Stop
        $guestResult = Get-Content -LiteralPath (Join-Path $ResultDirectory 'guest\summary.json') -Raw | ConvertFrom-Json
        if ($guestResult.RunId -ne $RunId -or ($guestTestInvocationCompleted -and $guestResult.Status -ne 'Passed')) { throw 'Guest results are mismatched or unsuccessful. Inspect exported summary.json.' }
        if ($IntegrationSuite -eq 'ApplicationsBatch11') {
          Import-Module (Join-Path $PSScriptRoot 'RIDE.TestAutomation.psm1') -ErrorAction Stop
          Assert-RideAutomationInteractiveEvidence -Path (Join-Path $ResultDirectory 'guest') -RunId $RunId
        }
      }
      elseif ($guestTestInvocationCompleted) {
        throw 'Guest test invocation returned without its correlated results directory.'
      }
      else {
        Write-Warning 'Guest test invocation did not complete and no correlated results directory exists; preserving the original error.'
      }
    }
  }
  catch {
    if (-not $executionFailure) { throw }
    [Console]::Error.WriteLine(('Secondary guest cleanup or export failure: {0}' -f $_.FullyQualifiedErrorId))
  }
  finally {
    if ($authenticationContext) { $authenticationContext.Token.Dispose() }
    if ($resultSession) { Remove-PSSession -Session $resultSession -ErrorAction SilentlyContinue }
    if ($session) { Remove-PSSession -Session $session -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $stageRoot) {
      $resolvedStage = (Resolve-Path -LiteralPath $stageRoot).Path
      $expectedStage = [IO.Path]::GetFullPath($stageRoot)
      if ($resolvedStage -ne $expectedStage -or (Split-Path -Leaf $resolvedStage) -notmatch '^ride-vm-test-[0-9a-f]{32}$') { throw 'Refusing to delete an unexpected staging directory.' }
      Remove-Item -LiteralPath $resolvedStage -Recurse -Force
    }
  }
}
Write-Output "RIDE VM test completed on '$VMName'. Restore the VM's clean checkpoint before its next integration run."
