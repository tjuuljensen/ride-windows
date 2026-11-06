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
  Version: 0.25.0
  Changelog:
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

$script:ScriptVersion = '0.25.0'
if ($Version) {
  Write-Output $script:ScriptVersion
  return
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

$runIntegration = -not $UnitOnly
$action = if ($runIntegration) { 'copy the checkout and run validation, Pester, and VM integration tests' } else { 'copy the checkout and run validation and Pester' }
if (-not $PSCmdlet.ShouldProcess("$VMName via $Transport", $action)) { return }

$stageRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('ride-vm-test-' + [guid]::NewGuid().ToString('N'))
$stagedRepository = Join-Path $stageRoot 'ride-windows'
$session = $null
$resultSession = $null
$authenticationContext = $null
$leaseSession = $null
$lease = $null
$guestResultsPath = if ($ResultDirectory) { "C:\RIDE\TestResults\$RunId" } else { '' }
if ($ResultDirectory) { New-Item -ItemType Directory -Path $ResultDirectory -Force | Out-Null }

try {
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
    if (-not (Get-Command Import-Lab -ErrorAction SilentlyContinue) -or -not (Get-Command Copy-LabFileItem -ErrorAction SilentlyContinue)) {
      throw 'AutomatedLab commands are unavailable. Install/import AutomatedLab or select -Transport PowerShellDirect.'
    }

    Import-Lab -Name $LabName -NoValidation
    Write-Output "Waiting up to five minutes for the AutomatedLab session to '$VMName'."
    $readinessSession = $null
    try {
      $readinessSession = New-LabPSSession -ComputerName $VMName -Retries 30 -Interval 10 -ErrorAction Stop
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

    Copy-LabFileItem -Path $stagedRepository -ComputerName $VMName -DestinationFolderPath (Split-Path -Parent $GuestRepositoryPath) -Recurse
    if ($GuestGitHubAuthentication -eq 'PAT') {
      $leaseSession = $resultSession
      $lease = New-RideVmGitHubLease $leaseSession $GuestRepositoryPath $RunId $authenticationContext $AuthenticationDeadlineUtc
      $lease | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $ResultDirectory 'guest-authentication.json') -Encoding UTF8
      Invoke-Command -Session $leaseSession -ScriptBlock $remoteTest -ArgumentList @($GuestRepositoryPath, [bool]$runIntegration, $guestResultsPath, $RunId, $IntegrationSuite, $GuestGitHubAuthentication, $lease.WindowsSid, $GitHubTestScenario) -ErrorAction Stop
    } else {
      $labCommand = @{ ComputerName = $VMName; ScriptBlock = $remoteTest; ArgumentList = @($GuestRepositoryPath, [bool]$runIntegration, $guestResultsPath, $RunId, $IntegrationSuite, $GuestGitHubAuthentication, '', $GitHubTestScenario); PassThru = $true }
      # AutomatedLab 5.61 can replay a no-output invocation. Never replay this task dispatch.
      if ($IntegrationSuite -eq 'ApplicationsBatch11') { $labCommand.Retries = 1 }
      Invoke-LabCommand @labCommand
    }
  }
  else {
    $credential = Get-Credential -Message "Enter the local administrator account for guest VM '$VMName'."
    $session = New-PSSession -VMName $VMName -Credential $credential
    Invoke-Command -Session $session -ScriptBlock {
      param([string] $Path)
      New-Item -ItemType Directory -Path $Path -Force | Out-Null
    } -ArgumentList $GuestRepositoryPath | Out-Null

    Copy-Item -Path (Join-Path $stagedRepository '*') -Destination $GuestRepositoryPath -ToSession $session -Recurse -Force
    if ($GuestGitHubAuthentication -eq 'PAT') {
      $leaseSession = $session
      $lease = New-RideVmGitHubLease $leaseSession $GuestRepositoryPath $RunId $authenticationContext $AuthenticationDeadlineUtc
      $lease | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $ResultDirectory 'guest-authentication.json') -Encoding UTF8
    }
    Invoke-Command -Session $session -ScriptBlock $remoteTest -ArgumentList @($GuestRepositoryPath, [bool]$runIntegration, $guestResultsPath, $RunId, $IntegrationSuite, $GuestGitHubAuthentication, $(if ($lease) { $lease.WindowsSid } else { '' }), $GitHubTestScenario)
  }

  Write-Output "RIDE VM test completed on '$VMName'. Restore the VM's clean checkpoint before its next integration run."
}
finally {
  try {
    if ($leaseSession) { $null = Remove-RideVmGitHubLease $leaseSession $GuestRepositoryPath $RunId }
    if ($ResultDirectory) {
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
      Copy-Item -LiteralPath $guestResultsPath -Destination (Join-Path $ResultDirectory 'guest') -FromSession $exportSession -Recurse -Force -ErrorAction Stop
      $guestResult = Get-Content -LiteralPath (Join-Path $ResultDirectory 'guest\summary.json') -Raw | ConvertFrom-Json
      if ($guestResult.RunId -ne $RunId -or $guestResult.Status -ne 'Passed') { throw 'Guest results are mismatched or unsuccessful. Inspect exported summary.json.' }
      if ($IntegrationSuite -eq 'ApplicationsBatch11') {
        Import-Module (Join-Path $PSScriptRoot 'RIDE.TestAutomation.psm1') -ErrorAction Stop
        Assert-RideAutomationInteractiveEvidence -Path (Join-Path $ResultDirectory 'guest') -RunId $RunId
      }
    }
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
