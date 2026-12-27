<#
.SYNOPSIS
  Test disposable-VM task orchestration with mocked host and process calls.

.DESCRIPTION
  Tests configuration/watch filtering, snapshot isolation, task principal/actions, request
  correlation, timeout/error/evidence handling, worker serialization, and checkpoint identity. Uses
  mocks and TestDrive rather than provisioning or controlling a real VM. Checks the guest
  entry point's version, workstation guard and read-only preview.
  Verifies partial-evidence copying with locked files and correlated path bounds.

.EXAMPLE
  Invoke-Pester .\tests\TestAutomation.Tests.ps1

.INPUTS
  None. Parameters are supplied explicitly.

.OUTPUTS
  Pester test results through Invoke-Pester; no standalone CLI output contract.

.NOTES
  Compatibility: Windows PowerShell 5.1 and PowerShell 7 on Windows; system integration remains
  unverified in this walkthrough.
  Prerequisites: Pester 5.x on Windows; integration helper module and test fixtures.
  File/environment inputs: TestDrive files, fake process objects, and mocked
  Hyper-V/AutomatedLab/scheduled-task commands.
  Recovery: Pester fixture cleanup and mock teardown; no runtime controller registration occurs.
  Author: RIDE-Windows maintainers.
  Version: Repository test fixture; no independent released version.
  Changelog:
    2026-10-27: Give each guest-suite preview isolated generated checkout and result paths.
    2026-10-27: Verify reconnect arguments avoid capturing unrelated typed values from the caller scope.
    2026-10-24: Count decoded JSON-array rows consistently on Windows PowerShell 5.1 and PowerShell 7.
    2026-10-13: Retain valid UTC queue timestamps under Danish culture on both PowerShell editions.
    2026-10-13: Verify controller execution does not inspect host UAC; preserve elevation and recovery checks.
    2026-10-12: Verify controller JSON write failures prevent caller continuation.
    2026-10-11: Cover retained partial evidence and rejection of escaped guest paths.
    2026-10-08: Document test purpose, isolation, and invocation without changing assertions.

  Versioning exception: Pester fixtures are invoked by Pester, not as standalone CLI tools. This
  review does not invent a separate script release or CLI.

#>


BeforeDiscovery {
  Import-Module (Join-Path $PSScriptRoot 'integration\RIDE.TestAutomation.psm1') -Force
}

Describe 'Invoke-RideVmTest focused TMOG staging scope' {
  It 'accepts the v3-only historical-source option for the focused TMOG suite without starting the VM' {
    $runner = Join-Path $PSScriptRoot 'integration/Invoke-RideVmTest.ps1'
    { & $runner -Transport AutomatedLab -LabName 'SyntheticLab' -VMName 'SyntheticVm' -IntegrationSuite ApplicationsBatch1TMOG -ExcludeLegacySource -WhatIf -Confirm:$false -RunId ('a' * 32) } | Should -Not -Throw
  }

  It 'rejects the v3-only staging option for other suites before staging' {
    $runner = Join-Path $PSScriptRoot 'integration/Invoke-RideVmTest.ps1'
    { & $runner -Transport AutomatedLab -LabName 'SyntheticLab' -VMName 'SyntheticVm' -IntegrationSuite ApplicationsBatch1 -ExcludeLegacySource -WhatIf -Confirm:$false -RunId ('b' * 32) } | Should -Throw '*limited to ApplicationsBatch1TMOG*'
  }

  It 'rejects attempts to use the removed hosts-template omission switch' {
    $runner = Join-Path $PSScriptRoot 'integration/Invoke-RideVmTest.ps1'
    { & $runner -Transport AutomatedLab -LabName 'SyntheticLab' -VMName 'SyntheticVm' -IntegrationSuite ApplicationsBatch1 -ExcludeHostsTemplate -WhatIf -Confirm:$false -RunId ('d' * 32) } | Should -Throw '*parameter cannot be found*'
  }
}

Describe 'Invoke-RideVmTest AutomatedLab process imports' {
  It 'loads pinned AutomatedLab modules and confirms the lab in the execution process' {
    $runner = Join-Path $PSScriptRoot 'integration/Invoke-RideVmTest.ps1'
    $source = Get-Content -LiteralPath $runner -Raw
    $moduleImport = $source.IndexOf("Import-Module AutomatedLab -RequiredVersion '5.61.0' -ErrorAction Stop", [StringComparison]::Ordinal)
    $labImport = $source.IndexOf('Import-Lab -Name $LabName -NoValidation -ErrorAction Stop', [StringComparison]::Ordinal)
    $labReadback = $source.IndexOf('Get-Lab -ErrorAction Stop', $labImport, [StringComparison]::Ordinal)
    $moduleImport | Should -BeGreaterThan -1
    $labImport | Should -BeGreaterThan $moduleImport
    $labReadback | Should -BeGreaterThan $labImport
    $source | Should -Match "Get-Module AutomatedLab.Common\)\.Version -ne \[version\]'2\.3\.37'"
  }

  It 'starts the registered VM only after import and pin checks in that process' {
    $runner = Join-Path $PSScriptRoot 'integration/Invoke-RideVmTest.ps1'
    $source = Get-Content -LiteralPath $runner -Raw
    $import = $source.IndexOf('Import-Lab -Name $LabName -NoValidation -ErrorAction Stop', [StringComparison]::Ordinal)
    $verifyLab = $source.IndexOf('if ($executionLab.Count -ne 1)', $import, [StringComparison]::Ordinal)
    $verifyCheckpoint = $source.IndexOf('The execution process requires the pinned VM Off at its exact checkpoint before startup.', $verifyLab, [StringComparison]::Ordinal)
    $start = $source.IndexOf('Start-VM -VM $pinnedVm', $verifyCheckpoint, [StringComparison]::Ordinal)
    $import | Should -BeGreaterThan -1
    $verifyLab | Should -BeGreaterThan $import
    $verifyCheckpoint | Should -BeGreaterThan $verifyLab
    $start | Should -BeGreaterThan $verifyCheckpoint
  }

  It 'verifies source manifests without importing the controller module before AutomatedLab' {
    $runner = Join-Path $PSScriptRoot 'integration/Invoke-RideVmTest.ps1'
    $source = Get-Content -LiteralPath $runner -Raw
    $start = $source.IndexOf('if ($ExpectedSourceManifestPath)', [StringComparison]::Ordinal)
    $end = $source.IndexOf('$stagedHostsTemplate =', $start, [StringComparison]::Ordinal)
    $manifestPath = $source.Substring($start, $end - $start)
    $source | Should -Match 'function Get-RideVmTestManifestDigest'
    $manifestPath | Should -Match 'Get-RideVmTestManifestDigest -Entries \$expectedSourceFiles'
    $manifestPath | Should -Match 'Get-RideVmTestManifestDigest -Entries \$actualSourceFiles\.ToArray\(\)'
    $manifestPath | Should -Not -Match 'Get-RideAutomationManifestDigest'
    $manifestPath | Should -Not -Match 'Import-Module.*RIDE\.TestAutomation'
  }
}

Describe 'Invoke-RideVmTest staged-host Defender exclusion' {
  It 'sets and verifies the exact staged file path before source transfer' {
    $runner = Join-Path $PSScriptRoot 'integration/Invoke-RideVmTest.ps1'
    $source = Get-Content -LiteralPath $runner -Raw
    $add = $source.IndexOf('Add-MpPreference -ExclusionPath $fullPath', [StringComparison]::Ordinal)
    $verify = $source.IndexOf('The exact guest Defender exclusion was not verified', [StringComparison]::Ordinal)
    $labCopy = $source.IndexOf('Copy-LabFileItem -Path $stagedRepository', [StringComparison]::Ordinal)
    $directCopy = $source.IndexOf("Copy-Item -Path (Join-Path `$stagedRepository '*')", [StringComparison]::Ordinal)
    $add | Should -BeGreaterThan -1
    $verify | Should -BeGreaterThan $add
    $labCopy | Should -BeGreaterThan $verify
    $directCopy | Should -BeGreaterThan $verify
    $source | Should -Match 'Get-MpPreference -ErrorAction Stop'
    $source | Should -Match 'try \{ \$normalizedPath = \[IO.Path\]::GetFullPath\(\[string\] \$candidatePath\) \}\s*catch \{ continue \}'
  }

  It 'uses a dedicated guest administrator session and retains the verification record' {
    $runner = Join-Path $PSScriptRoot 'integration/Invoke-RideVmTest.ps1'
    $source = Get-Content -LiteralPath $runner -Raw
    $source | Should -Match 'New-LabPSSession -ComputerName \$VMName -Retries 20 -Interval 5'
    $source | Should -Match 'Invoke-Command -Session \$exclusionSession'
    $source | Should -Match 'defender-hosts-template-exclusion\.json'
    $source | Should -Not -Match 'Set-MpPreference'
  }
}

Describe 'Invoke-RideVmTest result-export failure handling' {
  It 'checks for the correlated guest directory before copying and preserves an earlier staging failure' {
    $runner = Join-Path $PSScriptRoot 'integration/Invoke-RideVmTest.ps1'
    $source = Get-Content -LiteralPath $runner -Raw
    $check = $source.IndexOf('$guestResultsAvailable = [bool](Invoke-Command', [StringComparison]::Ordinal)
    $copy = $source.IndexOf('Copy-Item -LiteralPath $guestResultsPath', [StringComparison]::Ordinal)
    $preserve = $source.IndexOf('preserving the original error', [StringComparison]::Ordinal)
    $check | Should -BeGreaterThan -1
    $preserve | Should -BeGreaterThan $check
    $copy | Should -BeGreaterThan $check
    $source | Should -Match 'if \(\$ResultDirectory -and \$guestTestInvocationStarted\)'
    $source | Should -Match 'if \(-not \$executionFailure\) \{ throw \}'
    $source | Should -Match 'elseif \(\$guestTestInvocationCompleted\)'
  }
}

Describe 'Collected interactive guest evidence' {
  BeforeEach {
    $taskRecord = @{ RunId='interactive-probe'; LastTaskResult=0; TaskRemoved=$true; Error=$null; CleanupError=$null; ExpectedUserSid='S-1-5-21-1-2-3-1000'; ExpectedSessionId=1 }
    $workerRecord = @{ RunId='interactive-probe'; Status='Passed'; Error=$null; Context=@{SID='S-1-5-21-1-2-3-1000';SessionId=1;Elevated=$true;UserInteractive=$true} }
  }
  It 'accepts correlated successful task removal and worker context' {
    $taskRecord | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $TestDrive 'interactive-task.json')
    $workerRecord | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $TestDrive 'interactive-worker.json')
    { Assert-RideAutomationInteractiveEvidence -Path $TestDrive -RunId 'interactive-probe' } | Should -Not -Throw
  }
  It 'rejects <Failure> even when the lifecycle summary could have passed' -ForEach @(
    @{Failure='task cleanup'}, @{Failure='exit code'}, @{Failure='correlation'}, @{Failure='worker context'}, @{Failure='missing worker'}
  ) {
    switch($Failure) {
      'task cleanup' {$taskRecord.TaskRemoved=$false; $taskRecord.CleanupError='Task remains'}
      'exit code' {$taskRecord.LastTaskResult=1}
      'correlation' {$workerRecord.RunId='another-run'}
      'worker context' {$workerRecord.Context.SessionId=0}
    }
    $taskRecord | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $TestDrive 'interactive-task.json')
    if($Failure -ne 'missing worker') {$workerRecord | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $TestDrive 'interactive-worker.json')}
    else { Remove-Item (Join-Path $TestDrive 'interactive-worker.json') -ErrorAction SilentlyContinue }
    { Assert-RideAutomationInteractiveEvidence -Path $TestDrive -RunId 'interactive-probe' } | Should -Throw
  }
}

Describe 'Controller JSON write failures' {
  It 'stops the caller when the destination parent is missing' {
    $path = Join-Path $TestDrive 'missing-parent/result.json'
    $continued = $false
    $writeError = $null
    try {
      Write-RideAutomationJson -Path $path -Value @{ RunId = 'probe' }
      $continued = $true
    }
    catch { $writeError = $_ }
    $continued | Should -BeFalse
    $writeError | Should -Not -BeNullOrEmpty
    Test-Path -LiteralPath $path | Should -BeFalse
  }
}

Describe 'Protected controller source manifest' {
  InModuleScope RIDE.TestAutomation {
    BeforeEach {
      $script:manifestRepository = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
      $script:manifestController = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
      $map = @(
        @{ Path = 'tests/integration/RIDE.TestAutomation.psm1'; Name = 'RIDE.TestAutomation.psm1' },
        @{ Path = 'tests/integration/RIDE.GitHubVmAuthentication.psm1'; Name = 'RIDE.GitHubVmAuthentication.psm1' },
        @{ Path = 'tests/integration/Invoke-RideVmTestTaskWorker.ps1'; Name = 'Invoke-RideVmTestTaskWorker.ps1' },
        @{ Path = 'tests/integration/Invoke-RideVmTestRequest.ps1'; Name = 'Invoke-RideVmTestRequest.ps1' },
        @{ Path = 'tests/integration/Invoke-RideVmTest.ps1'; Name = 'Invoke-RideVmTest.ps1' },
        @{ Path = 'tests/integration/Invoke-RideVmTestTask.ps1'; Name = 'Invoke-RideVmTestTask.ps1' },
        @{ Path = 'tests/integration/Export-RideVmTestEvidence.ps1'; Name = 'Export-RideVmTestEvidence.ps1' },
        @{ Path = 'tests/integration/Invoke-RidePortableVmAcceptance.ps1'; Name = 'Invoke-RidePortableVmAcceptance.ps1' },
        @{ Path = 'tests/integration/RIDE.PortableAcceptance.psm1'; Name = 'RIDE.PortableAcceptance.psm1' },
        @{ Path = 'modules/RIDE.GitHubAuthentication.psm1'; Name = 'RIDE.GitHubAuthentication.psm1' },
        @{ Path = 'modules/RIDE.CatalogData.psm1'; Name = 'RIDE.CatalogData.psm1' }
      )
      $bin = Join-Path $script:manifestController 'bin'
      $null = New-Item -ItemType Directory -Path $bin -Force
      foreach ($entry in $map) {
        $source = Join-Path $script:manifestRepository ($entry.Path -replace '/', '\')
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $source) -Force
        Set-Content -LiteralPath $source -Value "source $($entry.Name)"
        Copy-Item -LiteralPath $source -Destination (Join-Path $bin $entry.Name)
      }
    }

    It 'accepts the exact eleven-file protected controller and returns a stable digest' {
      $manifest = Assert-RideAutomationControllerDeployment -RepositoryPath $script:manifestRepository -ControllerRoot $script:manifestController
      $manifest.FileCount | Should -Be 11
      $manifest.ManifestSha256 | Should -Match '^[A-F0-9]{64}$'
      (Get-RideAutomationManifestDigest -Entries @($manifest.Files)) | Should -Be $manifest.ManifestSha256
    }

    It 'refuses a stale protected file before a request can be dispatched' {
      Set-Content -LiteralPath (Join-Path $script:manifestController 'bin/Invoke-RideVmTest.ps1') -Value 'stale'
      { Assert-RideAutomationControllerDeployment -RepositoryPath $script:manifestRepository -ControllerRoot $script:manifestController } | Should -Throw '*refresh before dispatch*'
    }
  }
}

Describe 'Guest result export session recovery' {
  It 'reuses a connected, available guest session' {
    $session = [pscustomobject]@{ State = 'Opened'; Availability = 'Available' }
    $reconnect = { throw 'A healthy result session should be reused.' }

    $actual = Get-RideAutomationResultSession -Session $session -Reconnect $reconnect

    $actual | Should -Be $session
  }

  It 'reconnects after the guest session is disconnected' {
    $session = [pscustomobject]@{ State = 'Disconnected'; Availability = 'None' }
    $replacement = [pscustomobject]@{ State = 'Opened'; Availability = 'Available' }
    $tracker = [pscustomobject]@{ Calls = 0 }
    $reconnect = { $tracker.Calls++; $replacement }.GetNewClosure()

    $actual = Get-RideAutomationResultSession -Session $session -Reconnect $reconnect

    $actual | Should -Be $replacement
    $tracker.Calls | Should -Be 1
  }

  It 'passes reconnect arguments without closing over caller variables' {
    $session = [pscustomobject]@{ State = 'Disconnected'; Availability = 'None' }
    $reconnect = {
      param([string] $ComputerName)
      [pscustomobject]@{ State = 'Opened'; Availability = 'Available'; ComputerName = $ComputerName }
    }

    $actual = Get-RideAutomationResultSession -Session $session -Reconnect $reconnect -ReconnectArgumentList @('RIDE-Win11-Test')

    $actual.State | Should -BeExactly 'Opened'
    $actual.ComputerName | Should -BeExactly 'RIDE-Win11-Test'
  }

  It 'does not replace a session that still has a command running' {
    $session = [pscustomobject]@{ State = 'Opened'; Availability = 'Busy' }
    $tracker = [pscustomobject]@{ Calls = 0 }
    $reconnect = { $tracker.Calls++; [pscustomobject]@{ State = 'Opened'; Availability = 'Available' } }.GetNewClosure()

    { Get-RideAutomationResultSession -Session $session -Reconnect $reconnect } | Should -Throw '*still busy*'
    $tracker.Calls | Should -Be 0
  }
}

Describe 'Partial guest evidence with unavailable files' {
  BeforeAll {
    $tokens=$null;$errors=$null
    $collectorAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'integration/Export-RideVmTestEvidence.ps1'),[ref]$tokens,[ref]$errors)
    $copyFunction=$collectorAst.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Copy-RidePartialGuestEvidence'},$true)
    Invoke-Expression $copyFunction.Extent.Text
    function Invoke-Command {param($Session,$ArgumentList,$ScriptBlock,$ErrorAction)}
    function Copy-Item {param($LiteralPath,$Destination,$FromSession,[switch]$Force,$ErrorAction)}
  }
  It 'retains readable evidence after a locked transcript and reports the omission' {
    Mock Invoke-Command {@(
      [pscustomobject]@{ Path='C:\RIDE\TestResults\run\transcript.log'; SHA256=('a'*64); Error=$null },
      [pscustomobject]@{ Path='C:\RIDE\TestResults\run\state\saved.json'; SHA256=('b'*64); Error=$null }
    )}
    Mock Copy-Item {
      if($LiteralPath -like '*transcript.log'){throw 'File is locked by another process.'}
      [IO.File]::WriteAllText($Destination,'saved recovery evidence')
    }
    Copy-RidePartialGuestEvidence -Session 'mock' -GuestPath 'C:\RIDE\TestResults\run' -Destination $TestDrive -WarningAction SilentlyContinue
    Get-Content -LiteralPath (Join-Path $TestDrive 'state/saved.json') -Raw | Should -Be 'saved recovery evidence'
    $omissions=@(Get-Content -LiteralPath (Join-Path $TestDrive 'collection-omissions.json') -Raw | ConvertFrom-Json)
    $omissions.Count | Should -Be 1
    $omissions[0].Path | Should -Be 'transcript.log'
    $omissions[0].Error | Should -Match 'locked'
  }
  It 'refuses evidence outside the correlated directory before copying' {
    Mock Invoke-Command {@([pscustomobject]@{ Path='C:\RIDE\TestResults\another-run\secret.json'; SHA256=('a'*64); Error=$null })}
    Mock Copy-Item {}
    {Copy-RidePartialGuestEvidence -Session 'mock' -GuestPath 'C:\RIDE\TestResults\run' -Destination $TestDrive} | Should -Throw '*escaped*'
    Should -Invoke Copy-Item -Times 0 -Exactly
  }
  It 'retains hundreds of identical exported state files without repeating remoting copies' {
    $script:exportedFiles = @(foreach ($index in 1..400) {
      $target = Join-Path $TestDrive "state/$index.json"
      $null = New-Item -ItemType Directory -Path (Split-Path -Parent $target) -Force
      [IO.File]::WriteAllText($target, "saved evidence $index")
      [pscustomobject]@{ Path="C:\RIDE\TestResults\run\state\$index.json"; SHA256=(Get-FileHash -LiteralPath $target).Hash; Error=$null }
    })
    Mock Invoke-Command { $script:exportedFiles }
    Mock Copy-Item { throw 'Identical exported files must not be transferred again.' }
    Copy-RidePartialGuestEvidence -Session 'mock' -GuestPath 'C:\RIDE\TestResults\run' -Destination $TestDrive
    Should -Invoke Copy-Item -Times 0 -Exactly
    @((Get-Content (Join-Path $TestDrive 'collection-omissions.json') -Raw | ConvertFrom-Json)).Count | Should -Be 0
    Get-Content (Join-Path $TestDrive 'state/400.json') -Raw | Should -Be 'saved evidence 400'
  }
  It 'refreshes an existing file whose bytes changed even when its length is unchanged' {
    $target = Join-Path $TestDrive 'summary.json'
    [IO.File]::WriteAllText($target,'old')
    $expected = Join-Path $TestDrive 'expected.json'
    [IO.File]::WriteAllText($expected,'new')
    $script:changedFile = [pscustomobject]@{ Path='C:\RIDE\TestResults\run\summary.json'; SHA256=(Get-FileHash -LiteralPath $expected).Hash; Error=$null }
    Mock Invoke-Command { @($script:changedFile) }
    Mock Copy-Item { [IO.File]::WriteAllText($Destination,'new') }
    Copy-RidePartialGuestEvidence -Session 'mock' -GuestPath 'C:\RIDE\TestResults\run' -Destination $TestDrive
    Should -Invoke Copy-Item -Times 1 -Exactly
    Get-Content $target -Raw | Should -Be 'new'
  }
  It 'reports unreadable guest evidence while retaining an already exported recovery file' {
    $target=Join-Path $TestDrive 'state/saved.json'
    $null=New-Item -ItemType Directory -Path (Split-Path -Parent $target) -Force
    [IO.File]::WriteAllText($target,'saved recovery evidence')
    $script:retainedHash=(Get-FileHash -LiteralPath $target).Hash
    Mock Invoke-Command { @(
      [pscustomobject]@{ Path='C:\RIDE\TestResults\run\transcript.log'; SHA256=$null; Error='File is locked by another process.' },
      [pscustomobject]@{ Path='C:\RIDE\TestResults\run\state\saved.json'; SHA256=$script:retainedHash; Error=$null }
    ) }
    Mock Copy-Item { throw 'No transfer is needed for these records.' }
    Copy-RidePartialGuestEvidence -Session 'mock' -GuestPath 'C:\RIDE\TestResults\run' -Destination $TestDrive -WarningAction SilentlyContinue
    Should -Invoke Copy-Item -Times 0 -Exactly
    $omissions=@(Get-Content (Join-Path $TestDrive 'collection-omissions.json') -Raw | ConvertFrom-Json)
    $omissions.Count | Should -Be 1
    $omissions[0].Path | Should -Be 'transcript.log'
    Get-Content $target -Raw | Should -Be 'saved recovery evidence'
  }
}

Describe 'Task configuration and read-only watch selection' {
  It 'requires the WFN capability before queue admission' {
    {Assert-RideAutomationSuiteCapability -Configuration ([pscustomobject]@{Capabilities=@('FocusedPortableV1')}) -Suite WindowsFirewallNotifier}|Should -Throw '*WfnPortableLifecycleV1*'
    {Assert-RideAutomationSuiteCapability -Configuration ([pscustomobject]@{Capabilities=@('FocusedPortableV1','WfnPortableLifecycleV1')}) -Suite WindowsFirewallNotifier}|Should -Not -Throw
    {Assert-RideAutomationSuiteCapability -Configuration ([pscustomobject]@{}) -Suite WindowsFirewallNotifier}|Should -Throw '*WfnPortableLifecycleV1*'
  }
  It 'admits <Suite> only as a registered unit request' -ForEach @(
    @{Suite='MachineFontRegression';Capability='MachineFontRegressionV1'},@{Suite='ControllerRegression';Capability='ControllerRegressionV1'}
  ) {
    {Assert-RideAutomationSuiteCapability ([pscustomobject]@{}) $Suite}|Should -Throw "*$Capability*"
    {Assert-RideAutomationSuiteCapability ([pscustomobject]@{Capabilities=@($Capability)}) $Suite}|Should -Not -Throw
    $request=[pscustomobject]@{RunId=('a'*32);Source='Local';UnitOnly=$true;IntegrationSuite=$Suite;TimeoutMinutes=25;SubmittedAtUtc=[datetime]::UtcNow.ToString('o')}
    {Assert-RideAutomationRequest $request}|Should -Not -Throw
    $request.UnitOnly=$false
    {Assert-RideAutomationRequest $request}|Should -Throw '*requires UnitOnly*'
  }
  It 'requires the Mail Checker capability before queue admission' {
    {Assert-RideAutomationSuiteCapability -Configuration ([pscustomobject]@{Capabilities=@('ApplicationsBatch10ProjectMakerV1')}) -Suite ApplicationsBatch13}|Should -Throw '*ApplicationsBatch13MailCheckerV1*'
    {Assert-RideAutomationSuiteCapability -Configuration ([pscustomobject]@{Capabilities=@('ApplicationsBatch13MailCheckerV1')}) -Suite ApplicationsBatch13}|Should -Not -Throw
    {Assert-RideAutomationSuiteCapability -Configuration ([pscustomobject]@{}) -Suite ApplicationsBatch13}|Should -Throw '*ApplicationsBatch13MailCheckerV1*'
  }
  It 'requires the remaining MiTeC capability before admission for <Suite>' -ForEach @(@{Suite='MiTeCViewers'},@{Suite='MiTeCDevelopment'},@{Suite='MiTeCNetworkUtilities'},@{Suite='MiTeCSystemViewers'}) {
    {Assert-RideAutomationSuiteCapability -Configuration ([pscustomobject]@{Capabilities=@('FocusedPortableV1')}) -Suite $Suite}|Should -Throw '*RemainingMiTeCPortableV1*'
    {Assert-RideAutomationSuiteCapability -Configuration ([pscustomobject]@{Capabilities=@('RemainingMiTeCPortableV1')}) -Suite $Suite}|Should -Not -Throw
    {Assert-RideAutomationSuiteCapability -Configuration ([pscustomobject]@{}) -Suite $Suite}|Should -Throw '*RemainingMiTeCPortableV1*'
  }
  It 'requires the fixed installer capability before admission for <Suite>' -ForEach @(@{Suite='ApplicationsBatch1Gpg4win'},@{Suite='ApplicationsBatch1TMOG'}) {
    {Assert-RideAutomationSuiteCapability -Configuration ([pscustomobject]@{Capabilities=@('ApplicationsBatch1SplitV1')}) -Suite $Suite}|Should -Throw '*Gpg4winTmogLifecycleV1*'
    {Assert-RideAutomationSuiteCapability -Configuration ([pscustomobject]@{Capabilities=@('Gpg4winTmogLifecycleV1')}) -Suite $Suite}|Should -Not -Throw
    {Assert-RideAutomationSuiteCapability -Configuration ([pscustomobject]@{}) -Suite $Suite}|Should -Throw '*Gpg4winTmogLifecycleV1*'
  }
  It 'requires the fixed RegRipper/Rufus capability before admission for <Suite>' -ForEach @(@{Suite='RegRipper'},@{Suite='Rufus'}) {
    {Assert-RideAutomationSuiteCapability -Configuration ([pscustomobject]@{Capabilities=@('FocusedPortableV1')}) -Suite $Suite}|Should -Throw '*RegRipperRufusPortableV1*'
    {Assert-RideAutomationSuiteCapability -Configuration ([pscustomobject]@{Capabilities=@('FocusedPortableV1','RegRipperRufusPortableV1')}) -Suite $Suite}|Should -Not -Throw
    {Assert-RideAutomationSuiteCapability -Configuration ([pscustomobject]@{}) -Suite $Suite}|Should -Throw '*RegRipperRufusPortableV1*'
  }
  It 'completes the declared task source and setup action values' {
    $client = Get-Command (Join-Path $PSScriptRoot 'integration\Invoke-RideVmTestTask.ps1')
    $setup = Get-Command (Join-Path $PSScriptRoot 'integration\Register-RideVmTestTask.ps1')
    ($client.Parameters.Source.Attributes | Where-Object { $_ -is [Management.Automation.ValidateSetAttribute] }).ValidValues | Should -Be @('Local', 'CI')
    ($client.Parameters.IntegrationSuite.Attributes | Where-Object { $_ -is [Management.Automation.ValidateSetAttribute] }).ValidValues | Should -Be @('Full', 'MachineFontRegression', 'ControllerRegression', 'SettingsBatch40', 'SettingsBatch60', 'SettingsBatch60Recovery', 'SettingsRemainingBatch1', 'SettingsRemainingBatch2', 'ApplicationsBatch1', 'ApplicationsBatch1Machine', 'ApplicationsBatch1User', 'ApplicationsBatch1Gpg4win', 'ApplicationsBatch1TMOG', 'ApplicationsBatch2', 'ApplicationsBatch3', 'ApplicationsBatch3AllUsers', 'ApplicationsBatch4', 'ApplicationsBatch5', 'ApplicationsBatch6', 'ApplicationsBatch7', 'ApplicationsBatch8', 'ApplicationsBatch9', 'ApplicationsBatch10', 'ApplicationsBatch11', 'ApplicationsBatch12', 'ApplicationsBatch13', 'GitHubAuthentication', 'NTCore', 'NTCoreAdditional', 'MiTeCMailHistoryViewers', 'MiTeCAnalysisTools', 'MiTeCSystemAndTelephony', 'PSScriptTools', 'OfflineCaffeine', 'SQLiteQuery', 'MiTeCUtilityFiles', 'SysinternalsSuite', 'SysinternalsProducts', 'ImageMagick', 'RawCopy', 'WinPmem', 'RegRipper', 'Rufus', 'MiTeCViewers', 'MiTeCDevelopment', 'MiTeCNetworkUtilities', 'MiTeCSystemViewers', 'WindowsFirewallNotifier')
    ($client.Parameters.GuestGitHubAuthentication.Attributes | Where-Object { $_ -is [Management.Automation.ValidateSetAttribute] }).ValidValues | Should -Be @('Anonymous','PAT')
    ($setup.Parameters.Action.Attributes | Where-Object { $_ -is [Management.Automation.ValidateSetAttribute] }).ValidValues | Should -Be @('Register', 'Remove')
  }

  It 'requires a registered split-suite capability before accepting the client request' {
    $current=[pscustomobject]@{Capabilities=@('ApplicationsBatch1SplitV1','ApplicationsBatch9InfoBarV1','ApplicationsBatch10ProjectMakerV1','ApplicationsBatch11HashCheckV1','ApplicationsBatch11InteractiveV1','ApplicationsBatch12NtcoreExplorerSuiteV1','MiTeCAnalysisToolsV1','MiTeCSystemAndTelephonyV1')}
    $stale=[pscustomobject]@{Capabilities=@('FocusedPortableV1')}
    { Assert-RideAutomationSuiteCapability -Configuration $current -Suite 'ApplicationsBatch1Machine' } | Should -Not -Throw
    { Assert-RideAutomationSuiteCapability -Configuration $stale -Suite 'ApplicationsBatch1User' } | Should -Throw '*ApplicationsBatch1SplitV1*'
    { Assert-RideAutomationSuiteCapability -Configuration $current -Suite 'ApplicationsBatch9' } | Should -Not -Throw
    { Assert-RideAutomationSuiteCapability -Configuration $stale -Suite 'ApplicationsBatch9' } | Should -Throw '*ApplicationsBatch9InfoBarV1*'
    { Assert-RideAutomationSuiteCapability -Configuration $current -Suite 'ApplicationsBatch10' } | Should -Not -Throw
    { Assert-RideAutomationSuiteCapability -Configuration $stale -Suite 'ApplicationsBatch10' } | Should -Throw '*ApplicationsBatch10ProjectMakerV1*'
    { Assert-RideAutomationSuiteCapability -Configuration $current -Suite 'ApplicationsBatch11' } | Should -Not -Throw
    { Assert-RideAutomationSuiteCapability -Configuration $stale -Suite 'ApplicationsBatch11' } | Should -Throw '*ApplicationsBatch11HashCheckV1*'
    { Assert-RideAutomationSuiteCapability -Configuration ([pscustomobject]@{Capabilities=@('ApplicationsBatch11HashCheckV1')}) -Suite 'ApplicationsBatch11' } | Should -Throw '*ApplicationsBatch11InteractiveV1*'
    { Assert-RideAutomationSuiteCapability -Configuration $current -Suite 'ApplicationsBatch12' } | Should -Not -Throw
    { Assert-RideAutomationSuiteCapability -Configuration $stale -Suite 'ApplicationsBatch12' } | Should -Throw '*ApplicationsBatch12NtcoreExplorerSuiteV1*'
    { Assert-RideAutomationSuiteCapability -Configuration ([pscustomobject]@{Capabilities=@('MiTeCAnalysisToolsV1')}) -Suite 'MiTeCAnalysisTools' } | Should -Not -Throw
    { Assert-RideAutomationSuiteCapability -Configuration $stale -Suite 'MiTeCAnalysisTools' } | Should -Throw '*MiTeCAnalysisToolsV1*'
    { Assert-RideAutomationSuiteCapability -Configuration ([pscustomobject]@{Capabilities=@('MiTeCSystemAndTelephonyV1')}) -Suite 'MiTeCSystemAndTelephony' } | Should -Not -Throw
    { Assert-RideAutomationSuiteCapability -Configuration $stale -Suite 'MiTeCSystemAndTelephony' } | Should -Throw '*MiTeCSystemAndTelephonyV1*'
    $client=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'integration/Invoke-RideVmTestTask.ps1') -Raw
    $client | Should -Match 'Assert-RideAutomationSuiteCapability -Configuration \$config -Suite \$IntegrationSuite'
    $register=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'integration/Register-RideVmTestTask.ps1') -Raw
    $register | Should -Match "Capabilities = @\('HostPreparationWatchdogV1','MachineFontRegressionV1','ControllerRegressionV1','GitHubPatGuestV1','FocusedPortableV1','ApplicationsBatch1SplitV1','ApplicationsBatch9InfoBarV1','ApplicationsBatch10ProjectMakerV1','ApplicationsBatch11HashCheckV1','ApplicationsBatch11InteractiveV1','ApplicationsBatch12NtcoreExplorerSuiteV1','MiTeCAnalysisToolsV1','MiTeCSystemAndTelephonyV1','RegRipperRufusPortableV1','Gpg4winTmogLifecycleV1','RemainingMiTeCPortableV1','ApplicationsBatch13MailCheckerV1','WfnPortableLifecycleV1'\)"
  }

  It 'rejects implicit non-disposable configurations' {
    $path = Join-Path $TestDrive 'configuration.json'
    @{ SchemaVersion = 1; Name = 'RIDETest'; LabName = 'RIDETest'; VMName = 'RIDE-Test'; VMId = [guid]::NewGuid().ToString(); CheckpointName = 'clean'; GuestRepositoryPath = 'C:\RIDE\ride-windows'; LocalRepositoryPath = 'C:\local\ride-windows'; CIRepositoryPath = 'C:\ci\ride-windows'; IsDisposable = $false } | ConvertTo-Json | Set-Content $path
    # Capture expected errors directly to avoid nested exception assertions in guest remoting.
    $configurationError = $null
    try { $null = Read-RideAutomationConfiguration $path }
    catch { $configurationError = $_ }
    $configurationError | Should -Not -BeNullOrEmpty
    $configurationError.Exception.Message | Should -Match 'IsDisposable'
  }

  It 'watches maintained files and their parent directories' -TestCases @(
    @{ Path = 'modules' }, @{ Path = 'catalog/operations.psd1' }, @{ Path = 'tests/TestAutomation.Tests.ps1' }, @{ Path = 'components/fonts/font.otf' }, @{ Path = 'ride.ps1' }, @{ Path = 'docs/bootstrap.ps1' }
  ) {
    param($Path)
    Test-RideAutomationWatchPath $Path | Should -BeTrue
  }

  It 'ignores generated outputs and metadata' -TestCases @(
    @{ Path = '.git/index' }, @{ Path = 'docs/OPERATIONS.md' }, @{ Path = 'testResults.xml' }, @{ Path = 'tests/results/result.json' }, @{ Path = 'modules/.codex/log.txt' }
  ) {
    param($Path)
    Test-RideAutomationWatchPath $Path | Should -BeFalse
  }

  It 'snapshots uncommitted files and catalog data without the local observation lock' {
    $source = Join-Path $TestDrive 'checkout'
    $null = New-Item -ItemType Directory (Join-Path $source 'tools') -Force
    $null = New-Item -ItemType Directory (Join-Path $source 'catalog') -Force
    '{}' | Set-Content (Join-Path $source 'catalog/artifact-observations.json')
    $null = New-Item -ItemType File -Path (Join-Path $source 'catalog/artifact-observations.json.lock')
    $null = New-Item -ItemType File -Path (Join-Path $source 'catalog/other.lock')
    'example' | Set-Content (Join-Path $source 'tools/validate.ps1')
    'uncommitted' | Set-Content (Join-Path $source 'new.ps1')
    $manifest = @(Copy-RideAutomationSnapshot $source (Join-Path $TestDrive 'staged'))
    $manifest.Path | Should -Contain 'catalog\artifact-observations.json'
    $manifest.Path | Should -Contain 'catalog\other.lock'
    $manifest.Path | Should -Not -Contain 'catalog\artifact-observations.json.lock'
    Join-Path $TestDrive 'staged/catalog/artifact-observations.json.lock' | Should -Not -Exist
    Join-Path $source 'catalog/artifact-observations.json.lock' | Should -Exist
    $manifest.Path | Should -Contain 'new.ps1'
    (Get-Content (Join-Path $TestDrive 'staged/new.ps1')) | Should -Be 'uncommitted'
  }
  It 'snapshots only portable runtime roots without reading unrelated assets' {
    $source = Join-Path $TestDrive 'portable-checkout'
    foreach($root in @('tools','modules','catalog','docs','components/files','components/profiles','legacy/v2')) {
      $null=New-Item -ItemType Directory -Path (Join-Path $source $root) -Force
    }
    foreach($path in @('tools/validate.ps1','modules/fixture.psm1','catalog/fixture.psd1','docs/fixture.json','ride.ps1','components/profiles/terminal-color-schemes.psd1','components/profiles/microsoft-terminal-LICENSE.txt','components/files/inert-fixture.txt','legacy/v2/inert-fixture.txt')) {
      'Inert snapshot fixture' | Set-Content -LiteralPath (Join-Path $source $path)
    }
    Mock Get-FileHash -ModuleName RIDE.TestAutomation {throw 'Excluded content must not be read.'} -ParameterFilter {$LiteralPath -match '[\\/](components[\\/]files|legacy)[\\/]'}
    $manifest=@(Copy-RideAutomationSnapshot -Source $source -Destination (Join-Path $TestDrive 'portable-staged') -PortableRuntime)
    $manifest.Count | Should -Be 7
    @($manifest | Where-Object Path -Match '^components[\\/]profiles[\\/]').Count | Should -Be 2
    @($manifest | Where-Object Path -Match '^(components[\\/]files|legacy)[\\/]').Count | Should -Be 0
    Test-Path -LiteralPath (Join-Path $TestDrive 'portable-staged/components/profiles/terminal-color-schemes.psd1') | Should -BeTrue
    Test-Path -LiteralPath (Join-Path $TestDrive 'portable-staged/components/files') | Should -BeFalse
    Should -Invoke Get-FileHash -ModuleName RIDE.TestAutomation -Times 0 -Exactly -ParameterFilter {$LiteralPath -match '[\\/](components[\\/]files|legacy)[\\/]'}
  }

  It 'reports the guest entry point version before checking the VM marker' {
    & (Join-Path $PSScriptRoot 'integration/Invoke-RideGuestTests.ps1') -Version | Should -Match '^\d+\.\d+\.\d+$'
  }

  It 'selects focused catalog, lifecycle, presentation and controller tests for remaining-settings VM batches' {
    $guestTests=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'integration/Invoke-RideGuestTests.ps1') -Raw
    $suitePattern=[regex]::Escape("IntegrationSuite -in @('SettingsRemainingBatch1', 'SettingsRemainingBatch2')")
    $guestTests | Should -Match $suitePattern
    foreach($name in @('Catalog.Tests.ps1','CliShouldProcess.Tests.ps1','HashValueContextMenu.Tests.ps1','RemainingSettings.Tests.ps1','SettingPresentation.Tests.ps1','TestAutomation.Tests.ps1')){
      $pathPattern=[regex]::Escape(".\tests\$name")
      $guestTests | Should -Match $pathPattern
    }
    $guestTests | Should -Match "Remaining settings catalog, lifecycle, registry value-set recovery, presentation and controller regression"
  }

  It 'dispatches <Suite> to its requested scenario without real integration calls' -ForEach @(
    @{ Suite='Full'; Expected='Full' },
    @{ Suite='SettingsBatch40'; Expected='Batch40' },
    @{ Suite='SettingsBatch60'; Expected='Batch60/' },
    @{ Suite='SettingsBatch60Recovery'; Expected='Batch60/Recovery12' },
    @{ Suite='SettingsRemainingBatch1'; Expected='Remaining/1' },
    @{ Suite='SettingsRemainingBatch2'; Expected='Remaining/2' },
    @{ Suite='ApplicationsBatch1'; Expected='Applications/1' },
    @{ Suite='ApplicationsBatch2'; Expected='Applications/2' },
    @{ Suite='ApplicationsBatch8'; Expected='Applications/8' },
    @{ Suite='ApplicationsBatch9'; Expected='Applications/9' },
    @{ Suite='ApplicationsBatch10'; Expected='Applications/10' },
    @{ Suite='ApplicationsBatch11'; Expected='Applications/11' },
    @{ Suite='ApplicationsBatch12'; Expected='Applications/12' },
    @{ Suite='ApplicationsBatch13'; Expected='Applications/13' },
    @{ Suite='GitHubAuthentication'; Expected='Authentication/Anonymous/Acquire' }
  ) {
    $tokens=$null; $errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'integration/Invoke-RideGuestTests.ps1'),[ref]$tokens,[ref]$errors)
    $dispatch=@($ast.FindAll({param($node)
      $node -is [Management.Automation.Language.IfStatementAst] -and
      @($node.Clauses | Where-Object { $_.Item1.Extent.Text -eq '$IntegrationSuite -eq ''SettingsBatch40''' }).Count -eq 1
    },$true))
    $dispatch.Count | Should -Be 1
    $scripts=Join-Path $TestDrive 'tests/integration'
    $null=New-Item -ItemType Directory -Path $scripts -Force
    '"Full"' | Set-Content (Join-Path $scripts 'Invoke-RideVmSuite.ps1')
    '"Batch40"' | Set-Content (Join-Path $scripts 'Invoke-RideSettingsBatch.ps1')
    'param($Selection); "Batch60/$Selection"' | Set-Content (Join-Path $scripts 'Invoke-RideSettingsBatch60.ps1')
    'param($Batch); "Remaining/$Batch"' | Set-Content (Join-Path $scripts 'Invoke-RideRemainingSettings.ps1')
    'param($Batch); "Applications/$Batch"' | Set-Content (Join-Path $scripts 'Invoke-RideApplicationBatch.ps1')
    'param($RunId,$ResultsPath,$Authentication,$Scenario); "Authentication/$Authentication/$Scenario"' | Set-Content (Join-Path $scripts 'Invoke-RideGitHubAuthentication.ps1')
    $fixture = $null; $GuestGitHubAuthentication = 'Anonymous'; $GitHubTestScenario = 'Acquire'
    $IntegrationSuite=$Suite
    Push-Location $TestDrive
    try { & ([scriptblock]::Create($dispatch[0].Extent.Text)) | Should -Be $Expected }
    finally { Pop-Location }
  }

  It 'refuses the guest entry point outside the VM runner' {
    $previousMarker = $env:RIDE_TEST_GUEST
    try {
      $env:RIDE_TEST_GUEST = $null
      { & (Join-Path $PSScriptRoot 'integration/Invoke-RideGuestTests.ps1') -GuestPath $TestDrive } | Should -Throw '*must not run on a developer workstation*'
    }
    finally { $env:RIDE_TEST_GUEST = $previousMarker }
  }

  It 'previews <Suite> guest tests without starting tests or creating evidence' -ForEach @(@{ Suite = 'Full' }, @{ Suite = 'SettingsBatch40' }, @{ Suite = 'SettingsBatch60' }, @{ Suite = 'SettingsBatch60Recovery' }, @{ Suite = 'SettingsRemainingBatch1' }, @{ Suite = 'SettingsRemainingBatch2' }, @{ Suite = 'ApplicationsBatch1' }, @{ Suite = 'ApplicationsBatch1Machine' }, @{ Suite = 'ApplicationsBatch1User' }, @{ Suite = 'ApplicationsBatch1Gpg4win' }, @{ Suite = 'ApplicationsBatch1TMOG' }, @{ Suite = 'ApplicationsBatch2' }, @{ Suite = 'ApplicationsBatch3' }, @{ Suite = 'ApplicationsBatch3AllUsers' }, @{ Suite = 'ApplicationsBatch4' }, @{ Suite = 'ApplicationsBatch5' }, @{ Suite = 'ApplicationsBatch6' }, @{ Suite = 'ApplicationsBatch7' }, @{ Suite = 'ApplicationsBatch8' }, @{ Suite = 'ApplicationsBatch9' }, @{ Suite = 'ApplicationsBatch10' }, @{ Suite = 'ApplicationsBatch11' }, @{ Suite = 'ApplicationsBatch12' }, @{ Suite = 'ApplicationsBatch13' }) {
    $source = Join-Path $TestDrive ('guest-preview-checkout-{0}' -f $Suite)
    $null = New-Item -ItemType Directory -Path (Join-Path $source 'tools') -Force
    'throw "Preview must not run validation"' | Set-Content -LiteralPath (Join-Path $source 'tools/validate.ps1')
    $results = Join-Path $TestDrive ('guest-preview-results-{0}' -f $Suite)
    $previousMarker = $env:RIDE_TEST_GUEST
    try {
      $env:RIDE_TEST_GUEST = '1'
      & (Join-Path $PSScriptRoot 'integration/Invoke-RideGuestTests.ps1') -GuestPath $source -ResultsPath $results -ResultRunId ('b' * 32) -Integration -IntegrationSuite $Suite -WhatIf
      Test-Path -LiteralPath $results | Should -BeFalse
    }
    finally { $env:RIDE_TEST_GUEST = $previousMarker }
  }

  It 'previews the existing runner without staging or invoking guest operations' {
    $source = Join-Path $TestDrive 'preview-checkout'
    foreach ($file in @('tools/validate.ps1', 'tools/Export-RideCatalog.ps1', 'tests/Catalog.Tests.ps1')) {
      $path = Join-Path $source $file
      $null = New-Item -ItemType Directory (Split-Path -Parent $path) -Force
      '' | Set-Content -LiteralPath $path
    }
    $results = Join-Path $TestDrive 'preview-results'
    & (Join-Path $PSScriptRoot 'integration/Invoke-RideVmTest.ps1') -Transport AutomatedLab -LabName RIDEPilot -VMName RIDE-Pilot -RepositoryPath $source -ResultDirectory $results -WhatIf
    Test-Path -LiteralPath $results | Should -BeFalse
  }

  It 'rejects an integration-suite selection when integration is disabled' {
    $previousMarker = $env:RIDE_TEST_GUEST
    try {
      $env:RIDE_TEST_GUEST = '1'
      { & (Join-Path $PSScriptRoot 'integration/Invoke-RideGuestTests.ps1') -GuestPath $TestDrive -IntegrationSuite MachineFontRegression -Integration } | Should -Throw '*requires unit-only*'
      { & (Join-Path $PSScriptRoot 'integration/Invoke-RideVmTestTask.ps1') -IntegrationSuite MachineFontRegression } | Should -Throw '*requires -UnitOnly*'
      { & (Join-Path $PSScriptRoot 'integration/Invoke-RideGuestTests.ps1') -GuestPath $TestDrive -IntegrationSuite SettingsBatch40 } | Should -Throw '*Specify -Integration*'
      { & (Join-Path $PSScriptRoot 'integration/Invoke-RideVmTest.ps1') -Transport AutomatedLab -LabName RIDEPilot -UnitOnly -IntegrationSuite SettingsBatch40 } | Should -Throw '*cannot be selected with UnitOnly*'
      { & (Join-Path $PSScriptRoot 'integration/Invoke-RideVmTestTask.ps1') -UnitOnly -IntegrationSuite SettingsBatch60Recovery } | Should -Throw '*cannot be selected with UnitOnly*'
    }
    finally { $env:RIDE_TEST_GUEST = $previousMarker }
  }

  It 'refuses the forty-setting integration script on a workstation' {
    & (Join-Path $PSScriptRoot 'integration/Invoke-RideSettingsBatch.ps1') -Version | Should -Be '0.1.0'
    $previousMarker = $env:RIDE_INTEGRATION_VM
    try {
      $env:RIDE_INTEGRATION_VM = $null
      { & (Join-Path $PSScriptRoot 'integration/Invoke-RideSettingsBatch.ps1') } | Should -Throw '*only inside a disposable VM*'
    }
    finally { $env:RIDE_INTEGRATION_VM = $previousMarker }
  }

  InModuleScope RIDE.TestAutomation {
    BeforeAll {
      function New-ScheduledTaskAction { param($Execute, $Argument, $WorkingDirectory) }
      function New-ScheduledTaskPrincipal { param($UserId, $LogonType, $RunLevel) }
      function New-ScheduledTaskSettingsSet { param($MultipleInstances, $ExecutionTimeLimit, [switch]$AllowStartIfOnBatteries, [switch]$DontStopIfGoingOnBatteries) }
    }
    It 'uses a fixed hidden action and an interactive highest-privilege principal' {
      Mock New-ScheduledTaskAction { @{ Executable = $Execute; Arguments = $Argument } }
      Mock New-ScheduledTaskPrincipal { @{ UserId = $UserId; LogonType = $LogonType; RunLevel = $RunLevel } }
      Mock New-ScheduledTaskSettingsSet { @{ MultipleInstances = $MultipleInstances } }
      $parameters = Get-RideAutomationTaskParameters ([pscustomobject]@{ Name = 'RIDETest'; HostAccountSid = 'S-1-5-21-1' }) 'C:\configuration.json'
      $parameters.Principal.LogonType | Should -Be 'Interactive'
      $parameters.Principal.RunLevel | Should -Be 'Highest'
      $parameters.Action.Arguments | Should -Match '-NonInteractive -WindowStyle Hidden -File'
      $parameters.Settings.MultipleInstances | Should -Be 'IgnoreNew'
    }
  }
}

Describe 'Application batch incremental evidence serialization' {
  It 'uses the exported engine state reader for prerequisite-dependent package checks' {
    $path=Join-Path $PSScriptRoot 'integration/Invoke-RideApplicationBatch.ps1'
    $source=Get-Content -LiteralPath $path -Raw
    $source | Should -Match '\$installedDependents=@\(\$dependentOperations\|Where-Object \{ \(Get-RideCurrentState \$_\)\.Present \}\)'
    $source | Should -Not -Match '\$installedDependents=@\(\$dependentOperations\|Where-Object \{ \(Get-RideInstalledPackage'
  }

  It 'writes each result as a compact valid JSON array without reserializing prior rows' {
    $path=Join-Path $PSScriptRoot 'integration/Invoke-RideApplicationBatch.ps1'
    $source=Get-Content -LiteralPath $path -Raw
    $source | Should -Match '\$workerEvidencePath=\$workerRoot\.Replace'
    $source | Should -Not -Match '\$evidencePath=\$workerRoot\.Replace'
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
    $errors | Should -BeNullOrEmpty
    $helper=@($ast.FindAll({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Add-RideApplicationBatchResult'},$true))
    $helper.Count | Should -Be 1
    $body=@'
{0}
$results=New-Object System.Collections.Generic.List[object]
$jsonRecords=New-Object System.Collections.Generic.List[string]
$evidencePath=$args[0]
Add-RideApplicationBatchResult -Results $results -JsonRecords $jsonRecords -Result ([pscustomobject]@{Id='package.first';Status='Passed'}) -EvidencePath $evidencePath
    $firstJson=Get-Content -LiteralPath $evidencePath -Raw
    $firstCount=[regex]::Matches($firstJson,'"Id"\s*:').Count
Add-RideApplicationBatchResult -Results $results -JsonRecords $jsonRecords -Result ([pscustomobject]@{Id='package.second';Status='Failed';Diagnostics=@('line one','line two')}) -EvidencePath $evidencePath
    $finalJson=Get-Content -LiteralPath $evidencePath -Raw
    $final=ConvertFrom-Json -InputObject $finalJson
    $finalIds=@($final | ForEach-Object { $_.Id })
    $diagnostics=@($final | Where-Object Id -eq 'package.second' | ForEach-Object Diagnostics)
    [pscustomobject]@{FirstCount=$firstCount;FinalCount=[regex]::Matches($finalJson,'"Id"\s*:').Count;Ids=$finalIds;Diagnostics=$diagnostics}
'@
    $script=[scriptblock]::Create($body.Replace('{0}',$helper[0].Extent.Text))
    $actual=& $script (Join-Path $TestDrive 'applications-batch.json')
    $actual.FirstCount | Should -Be 1
    $actual.FinalCount | Should -Be 2
    $actual.Ids | Should -Be @('package.first','package.second')
    $actual.Diagnostics | Should -Be @('line one','line two')
  }
}

Describe 'ApplicationsBatch1 vendor user-data preservation fixtures' {
  BeforeAll {
    $path=Join-Path $PSScriptRoot 'integration/Invoke-RideApplicationBatch.ps1'
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
    $errors | Should -BeNullOrEmpty
    $script:FixtureHelper=@($ast.FindAll({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'New-RideApplicationUserDataFixtures'},$true))[0]
    $script:AssertHelper=@($ast.FindAll({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Assert-RideApplicationUserDataPreserved'},$true))[0]
  }

  It 'provides isolated synthetic user-data fixtures for every selected vendor package' {
    $create=[scriptblock]::Create("param([string]`$PackageId,[hashtable]`$Roots)`n$($FixtureHelper.Extent.Text)`nNew-RideApplicationUserDataFixtures -PackageId `$PackageId -Roots `$Roots")
    $roots=@{}
    foreach($name in @('Roaming','Local','Profile','Documents')){$roots[$name]=Join-Path $TestDrive $name;New-Item -ItemType Directory -Path $roots[$name] -Force | Out-Null}
    $expected=@('package.vscode','package.firefox','package.sqlitebrowser','package.autopsy','package.chrome','package.wireshark','package.signal','package.thunderbird','package.tmog','package.phoenix-protector','package.gpg4win')
    $actual=@()
    foreach($id in $expected){
      $fixtures=@(& $create -PackageId $id -Roots $roots)
      $fixtures.Count | Should -BeGreaterThan 0 -Because "$id must have a user-data fixture"
      foreach($fixture in $fixtures){
        Test-Path -LiteralPath $fixture.Path -PathType Leaf | Should -BeTrue
        (Get-FileHash -LiteralPath $fixture.Path -Algorithm SHA256).Hash | Should -BeExactly $fixture.Sha256
        $fixture.Path.StartsWith([IO.Path]::GetFullPath($roots[$fixture.Root]) + [IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase) | Should -BeTrue
      }
      $actual += $id
    }
    $actual | Should -Be $expected
  }

  It 'detects deleted or modified vendor data at the uninstall checkpoint' {
    $create=[scriptblock]::Create("param([string]`$PackageId,[hashtable]`$Roots)`n$($FixtureHelper.Extent.Text)`nNew-RideApplicationUserDataFixtures -PackageId `$PackageId -Roots `$Roots")
    $assert=[scriptblock]::Create("param([object[]]`$Fixtures,[string]`$Stage)`n$($AssertHelper.Extent.Text)`nAssert-RideApplicationUserDataPreserved -Fixtures `$Fixtures -Stage `$Stage")
    $roots=@{}
    foreach($name in @('Roaming','Local','Profile','Documents')){$roots[$name]=Join-Path $TestDrive $name;New-Item -ItemType Directory -Path $roots[$name] -Force | Out-Null}
    $fixtures=@(& $create -PackageId 'package.firefox' -Roots $roots)
    { & $assert -Fixtures $fixtures -Stage 'Vendor uninstall' } | Should -Not -Throw
    [IO.File]::WriteAllText($fixtures[0].Path,'modified')
    { & $assert -Fixtures $fixtures -Stage 'Vendor uninstall' } | Should -Throw '*modified user data fixture*'
    Remove-Item -LiteralPath $fixtures[0].Path -Force
    { & $assert -Fixtures $fixtures -Stage 'Vendor uninstall' } | Should -Throw '*removed user data fixture*'
  }

  It 'keeps the TMOG fixture under LocalAppData and detects changed bytes' {
    $create=[scriptblock]::Create("param([string]`$PackageId,[hashtable]`$Roots)`n$($FixtureHelper.Extent.Text)`nNew-RideApplicationUserDataFixtures -PackageId `$PackageId -Roots `$Roots")
    $assert=[scriptblock]::Create("param([object[]]`$Fixtures,[string]`$Stage)`n$($AssertHelper.Extent.Text)`nAssert-RideApplicationUserDataPreserved -Fixtures `$Fixtures -Stage `$Stage")
    $localRoot=Join-Path $TestDrive 'Local'
    New-Item -ItemType Directory -Path $localRoot -Force | Out-Null
    $fixtures=@(& $create -PackageId 'package.tmog' -Roots @{Local=$localRoot})
    $fixtures.Count | Should -Be 1
    $fixtures[0].Root | Should -BeExactly 'Local'
    $fixtures[0].Name | Should -BeExactly 'TMOG user data'
    $fixtures[0].RelativePath | Should -Match '^TMOG\\ride-preservation-[0-9a-f]{32}\.txt$'
    $expectedRoot=[IO.Path]::GetFullPath((Join-Path $localRoot 'TMOG')) + [IO.Path]::DirectorySeparatorChar
    $fixtures[0].Path.StartsWith($expectedRoot,[StringComparison]::OrdinalIgnoreCase) | Should -BeTrue
    (Get-FileHash -LiteralPath $fixtures[0].Path -Algorithm SHA256).Hash | Should -BeExactly $fixtures[0].Sha256
    { & $assert -Fixtures $fixtures -Stage 'TMOG vendor uninstall' } | Should -Not -Throw
    [IO.File]::WriteAllText($fixtures[0].Path,'modified TMOG user data')
    { & $assert -Fixtures $fixtures -Stage 'TMOG vendor uninstall' } | Should -Throw '*modified user data fixture*'
  }
}

Describe 'Controller host preflight' -Skip:($PSVersionTable.PSEdition -ne 'Desktop' -or -not [Environment]::Is64BitProcess) {
  InModuleScope RIDE.TestAutomation {
    BeforeAll {
      function Get-VMHost { [CmdletBinding()] param() }
      function Set-PSFConfig { [CmdletBinding()] param($FullName, $Value, [switch]$EnableException) }
      function Test-LabHostRemoting { }
    }
    BeforeEach {
      Mock Test-RideAutomationAdministrator { $true }
      Mock Get-ItemProperty { throw 'Host registry inspection is outside controller preflight.' }
      Mock Get-Service { [pscustomobject]@{ Status = 'Running' } }
      Mock Get-VMHost { }
      Mock Import-Module { } -ParameterFilter { $Name -in @('PSFramework', 'AutomatedLab') }
      Mock Set-PSFConfig { }
      Mock Get-Module {
        if ($Name -contains 'AutomatedLab.Common') { [pscustomobject]@{ Name = 'AutomatedLab.Common'; Version = [version]'2.3.37' } }
        else { [pscustomobject]@{ Name = 'AutomatedLab'; Version = [version]'5.61.0' } }
      } -ParameterFilter { $Name -like 'AutomatedLab*' }
      Mock Test-LabHostRemoting { $true }
    }

    It 'validates a prepared elevated host without reading its UAC configuration' {
      Assert-RideAutomationHost | Should -BeNullOrEmpty
      Should -Invoke Get-ItemProperty -Times 0 -Exactly
      Should -Invoke Test-LabHostRemoting -Times 1 -Exactly
    }

    It 'accepts pinned guest Pester when a different host version is loaded' {
      Mock Get-Module {
        [pscustomobject]@{ Name = 'Pester'; Version = [version]'6.2.0' }
      } -ParameterFilter { $Name -eq 'Pester' -and -not $ListAvailable }
      Mock Get-Module {
        @(
          [pscustomobject]@{ Name = 'Pester'; Version = [version]'6.2.0' }
          [pscustomobject]@{ Name = 'Pester'; Version = [version]'5.7.1' }
          [pscustomobject]@{ Name = 'Pester'; Version = [version]'3.4.0' }
        )
      } -ParameterFilter { $Name -eq 'Pester' -and $ListAvailable }
      $configuration = [pscustomobject]@{ DependencyVersions = @(@{ Name = 'Pester'; Version = '5.7.1' }) }

      { Assert-RideAutomationHost $configuration } | Should -Not -Throw
      Should -Invoke Get-Module -Times 1 -Exactly -ParameterFilter { $Name -eq 'Pester' -and -not $ListAvailable }
      Should -Invoke Get-Module -Times 1 -Exactly -ParameterFilter { $Name -eq 'Pester' -and $ListAvailable }
    }

    It 'rejects a pinned dependency that is not installed at the exact version' {
      Mock Get-Module { } -ParameterFilter { $Name -eq 'Pester' -and -not $ListAvailable }
      Mock Get-Module {
        [pscustomobject]@{ Name = 'Pester'; Version = [version]'6.2.0' }
      } -ParameterFilter { $Name -eq 'Pester' -and $ListAvailable }
      $configuration = [pscustomobject]@{ DependencyVersions = @(@{ Name = 'Pester'; Version = '5.7.1' }) }

      { Assert-RideAutomationHost $configuration } | Should -Throw '*must be installed*'
      Should -Invoke Test-LabHostRemoting -Times 0 -Exactly
    }

    It 'rejects a conflicting loaded version of a host dependency' {
      Mock Get-Module {
        [pscustomobject]@{ Name = 'PSFramework'; Version = [version]'1.15.0' }
      } -ParameterFilter { $Name -eq 'PSFramework' -and -not $ListAvailable }
      Mock Get-Module {
        [pscustomobject]@{ Name = 'PSFramework'; Version = [version]'1.14.457' }
      } -ParameterFilter { $Name -eq 'PSFramework' -and $ListAvailable }
      $configuration = [pscustomobject]@{ DependencyVersions = @(@{ Name = 'PSFramework'; Version = '1.14.457' }) }

      { Assert-RideAutomationHost $configuration } | Should -Throw '*conflicting loaded host version*'
      Should -Invoke Test-LabHostRemoting -Times 0 -Exactly
    }

    It 'still refuses a process without administrator elevation' {
      Mock Test-RideAutomationAdministrator { $false }
      { Assert-RideAutomationHost } | Should -Throw '*elevated process*'
      Should -Invoke Get-ItemProperty -Times 0 -Exactly
      Should -Invoke Import-Module -Times 0 -Exactly -ParameterFilter { $Name -in @('PSFramework', 'AutomatedLab') }
    }

  }
}

Describe 'Correlated execution, failures and VM recovery' {
  InModuleScope RIDE.TestAutomation {
    BeforeAll {
      function Start-VM { [CmdletBinding()] param($VM) }
      function Get-VM { param($Id) }
      function Stop-VM { param($VM, [switch]$TurnOff, [switch]$Force, [switch]$Confirm) }
      function Restore-VMSnapshot { param($VMSnapshot, [switch]$Confirm) }
      function Get-RideVmGitHubContext { param($Configuration) }
      function Publish-RideVmGitHubEvidence { param($ResultDirectory,$RunId,$Token,$Summary) }
    }
    BeforeEach {
      $script:testRoot = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
      $null = New-Item -ItemType Directory (Join-Path $script:testRoot 'runtime') -Force
      '{}' | Set-Content -LiteralPath (Join-Path $script:testRoot 'configuration.json')
      $script:config = [pscustomobject]@{ Name = 'RIDETest'; VMId = [guid]::NewGuid().ToString(); CheckpointId = [guid]::NewGuid().ToString(); HostAccountSid = 'S-1-5-21-111-222-333-1001'; LocalRepositoryPath = 'C:\local\ride-windows'; CIRepositoryPath = 'C:\ci\ride-windows'; LabName = 'RIDETest'; VMName = 'RIDE-Test'; CheckpointName = 'RIDE-clean-test-base'; GuestRepositoryPath = 'C:\RIDE\ride-windows' }
      $script:request = [pscustomobject]@{ RunId = [guid]::NewGuid().ToString('N'); Source = 'Local'; UnitOnly = $false; TimeoutMinutes = 90; SubmittedAtUtc = [datetime]::UtcNow.ToString('o'); ControllerManifestSha256 = ('A' * 64); ConfigurationSha256 = (Get-FileHash -LiteralPath (Join-Path $script:testRoot 'configuration.json') -Algorithm SHA256).Hash }
      Mock Assert-RideAutomationHost { }
      Mock Assert-RideAutomationControllerDeployment { [pscustomobject]@{ SchemaVersion = 1; FileCount = 11; ManifestSha256 = ('A' * 64); Files = @() } }
      Mock Invoke-RideAutomationLabChildPreflight { param($Configuration,$Root,$ResultDirectory,$RunId) [pscustomobject]@{ RunId = $RunId; Status = 'Passed'; LabName = $Configuration.LabName; VMId = $Configuration.VMId; CheckpointId = $Configuration.CheckpointId; IdentitySid = $Configuration.HostAccountSid; Elevated = $true } }
      Mock Import-Module { } -ParameterFilter { $Name -like '*RIDE.GitHubVmAuthentication.psm1' }
      Mock Get-RideVmGitHubContext { [pscustomobject]@{ Revision = ('c'*32); Token = ConvertTo-SecureString 'synthetic-controller-canary' -AsPlainText -Force } }
      Mock Publish-RideVmGitHubEvidence { }
      Mock Import-RideAutomationLab { [pscustomobject]@{ VM = [pscustomobject]@{ State = 'Running' }; Snapshot = 'clean' } }
      Mock Reset-RideAutomationVm { }
      Mock Save-RideAutomationFailureEvidence {
        if ($VerifyGitHubCredentialAbsence) {
          $guest = Join-Path $ResultDirectory 'guest'; $null = New-Item -ItemType Directory $guest -Force
          @{ RunId = $RunId; CredentialAbsent = $true } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $guest 'credential-recovery.json')
        }
      }
      Mock Stop-RideAutomationProcess { }
      Mock Get-VM { [pscustomobject]@{ Id = [guid]$script:config.VMId; Name = $script:config.VMName } }
      Mock Start-VM { }
      Mock Copy-RideAutomationSnapshot { @(@{ Path = 'ride.ps1'; SHA256 = 'abc' }) }
      Mock Start-Process {
        $suite = if ($script:request.PSObject.Properties.Name -contains 'IntegrationSuite') { $script:request.IntegrationSuite } else { 'Full' }
        if ($suite -in @('SysinternalsSuite','SysinternalsProducts','ImageMagick','RawCopy','WinPmem','RegRipper','Rufus','MiTeCViewers','MiTeCDevelopment','MiTeCNetworkUtilities','MiTeCSystemViewers','WindowsFirewallNotifier','NTCore','NTCoreAdditional','MiTeCMailHistoryViewers','MiTeCAnalysisTools','MiTeCSystemAndTelephony','PSScriptTools','OfflineCaffeine','SQLiteQuery','MiTeCUtilityFiles')) {
          $focused = Join-Path $script:testRoot "results\$($script:request.RunId)\focused"
          $null = New-Item -ItemType Directory $focused -Force
          @{ RunId = $script:request.RunId; Batch = $suite; Status = 'Passed'; Cleanup = 'ResetAndOff'; EvidenceCollected = $true; ToolExecuted = ($suite -in @('ImageMagick','NTCore','RawCopy','SQLiteQuery') -or $suite -like 'MiTeC*') } | ConvertTo-Json | Set-Content (Join-Path $focused 'result.json')
        } else {
          $hostRun = Join-Path $script:testRoot "results\$($script:request.RunId)"
          @{ RunId = $script:request.RunId; Status = 'Passed'; VMId = $script:config.VMId; CheckpointId = $script:config.CheckpointId; AutomatedLabVersion = '5.61.0'; AutomatedLabCoreVersion = '5.61.0'; AutomatedLabCommonVersion = '2.3.37' } | ConvertTo-Json | Set-Content (Join-Path $hostRun 'automatedlab-execution-import.json')
          $guest = Join-Path $script:testRoot "results\$($script:request.RunId)\guest"
          $null = New-Item -ItemType Directory $guest -Force
        $mode = if ($script:request.PSObject.Properties.Name -contains 'GuestGitHubAuthentication') { $script:request.GuestGitHubAuthentication } else { 'Anonymous' }
        @{ RunId = $script:request.RunId; Status = 'Passed'; ValidationPassed = $true; IntegrationPassed = $true; IntegrationSuite = $suite; Pester = @{ Total = 3; Failed = 0 }; GuestGitHubAuthentication = $mode; GitHubTestScenario = 'Acquire'; CredentialCleanupVerified = $true } | ConvertTo-Json | Set-Content (Join-Path $guest 'summary.json')
        '<test-results />' | Set-Content (Join-Path $guest 'pester.xml')
        $hostRun = Join-Path $script:testRoot "results\$($script:request.RunId)"
        $sourceManifest = Get-Content -LiteralPath (Join-Path $hostRun 'source-manifest.json') -Raw | ConvertFrom-Json
        @{ RunId = $script:request.RunId; Status = 'Verified'; FileCount = $sourceManifest.FileCount; ManifestSha256 = $sourceManifest.ManifestSha256 } | ConvertTo-Json | Set-Content (Join-Path $hostRun 'guest-source-verification.json')
        }
        $process = [pscustomobject]@{ Handle = [intptr]1; ExitCode = 0; Id = 123 }
        $process | Add-Member ScriptMethod WaitForExit { param($Milliseconds) return $true }
        $process | Add-Member ScriptMethod Refresh { }
        $process
      }
    }

    It 'correlates PAT evidence, verifies post-reset absence and scans before terminal publication' {
      $script:request | Add-Member -NotePropertyMembers @{ SchemaVersion=2; GuestGitHubAuthentication='PAT'; IntegrationSuite='GitHubAuthentication' }
      $result = Invoke-RideAutomationRequest $script:config $script:request $script:testRoot
      $result.Status | Should -Be Passed
      $result.CredentialCleanupVerified | Should -BeTrue
      Should -Invoke Get-RideVmGitHubContext -Exactly 1
      Should -Invoke Reset-RideAutomationVm -Exactly 3
      Should -Invoke Save-RideAutomationFailureEvidence -Exactly 1 -ParameterFilter { $VerifyGitHubCredentialAbsence }
      Should -Invoke Publish-RideVmGitHubEvidence -Exactly 1 -ParameterFilter { $Summary.GuestGitHubAuthentication -eq 'PAT' }
      Should -Invoke Start-Process -Exactly 1 -ParameterFilter { $ArgumentList -match '-AuthenticationCredentialRevision c{32}' -and $ArgumentList -notmatch 'synthetic-controller-canary' }
    }

    It 'stops before source staging or VM reset when the clean runner cannot import the lab' {
      Mock Invoke-RideAutomationLabChildPreflight { throw 'Lab data unavailable in clean child.' }
      $result = Invoke-RideAutomationRequest $script:config $script:request $script:testRoot -Supervised
      $result.Status | Should -Be 'Failed'
      $result.Error | Should -Match 'Lab data unavailable in clean child'
      Should -Invoke Invoke-RideAutomationLabChildPreflight -Exactly 1
      Should -Invoke Copy-RideAutomationSnapshot -Exactly 0
      Should -Invoke Reset-RideAutomationVm -Exactly 0
      Should -Invoke Start-VM -Exactly 0
    }

    It 'refuses a queued controller fingerprint that changed before execution' {
      Mock Assert-RideAutomationControllerDeployment { [pscustomobject]@{ SchemaVersion = 1; FileCount = 11; ManifestSha256 = ('B' * 64); Files = @() } }
      $result = Invoke-RideAutomationRequest $script:config $script:request $script:testRoot -Supervised
      $result.Status | Should -Be 'Failed'
      $result.Error | Should -Match 'changed after the request was submitted'
      Should -Invoke Assert-RideAutomationHost -Exactly 0
      Should -Invoke Copy-RideAutomationSnapshot -Exactly 0
      Should -Invoke Reset-RideAutomationVm -Exactly 0
      Should -Invoke Start-VM -Exactly 0
    }

    It 'refuses unavailable PAT credentials before touching the VM' {
      $script:request | Add-Member -NotePropertyMembers @{ SchemaVersion=2; GuestGitHubAuthentication='PAT'; IntegrationSuite='GitHubAuthentication' }
      Mock Get-RideVmGitHubContext { throw 'GitHub CredentialExpired.' }
      $result = Invoke-RideAutomationRequest $script:config $script:request $script:testRoot
      $result.Status | Should -Be Failed
      Should -Invoke Reset-RideAutomationVm -Exactly 0
      Should -Invoke Start-Process -Exactly 0
      Should -Invoke Publish-RideVmGitHubEvidence -Exactly 0
    }

    It 'retains a recovery block when post-reset credential absence cannot be verified' {
      $script:request | Add-Member -NotePropertyMembers @{ SchemaVersion=2; GuestGitHubAuthentication='PAT'; IntegrationSuite='GitHubAuthentication' }
      Mock Save-RideAutomationFailureEvidence { throw 'Recovery probe unavailable.' } -ParameterFilter { $VerifyGitHubCredentialAbsence }
      $result = Invoke-RideAutomationRequest $script:config $script:request $script:testRoot
      $result.Status | Should -Be Failed
      $result.CleanupError | Should -Match 'Recovery probe'
      Test-Path -LiteralPath (Join-Path $script:testRoot 'runtime/blocked.json') | Should -BeTrue
      Should -Invoke Reset-RideAutomationVm -Exactly 3
    }

    It 'fails acceptance when evidence scanning cannot complete' {
      $script:request | Add-Member -NotePropertyMembers @{ SchemaVersion=2; GuestGitHubAuthentication='PAT'; IntegrationSuite='GitHubAuthentication' }
      Mock Publish-RideVmGitHubEvidence { throw 'synthetic scanner detail' }
      $result = Invoke-RideAutomationRequest $script:config $script:request $script:testRoot
      $result.Status | Should -Be Failed
      $result.EvidenceExportError | Should -Match 'export refused'
      ($result | ConvertTo-Json) | Should -Not -Match 'synthetic scanner detail'
    }

    It 'recovers and gates export after PAT <Failure> without accepting acquisition' -TestCases @(@{Failure='GuestExit';Expected='Failed'},@{Failure='Timeout';Expected='TimedOut'}) {
      param($Failure,$Expected)
      $script:request | Add-Member -NotePropertyMembers @{ SchemaVersion=2; GuestGitHubAuthentication='PAT'; IntegrationSuite='GitHubAuthentication' }
      $script:controllerTimeout = $Failure -eq 'Timeout'
      Mock Start-Process {
        $process = [pscustomobject]@{ Handle=[intptr]1; ExitCode=7; Id=123; TimedOut=$script:controllerTimeout }
        $process | Add-Member ScriptMethod WaitForExit { param($Milliseconds) -not $this.TimedOut }
        $process | Add-Member ScriptMethod Refresh { }
        $process
      }
      $result = Invoke-RideAutomationRequest $script:config $script:request $script:testRoot
      $result.Status | Should -Be $Expected
      $result.CredentialCleanupVerified | Should -BeTrue
      Should -Invoke Save-RideAutomationFailureEvidence -Exactly 2
      Should -Invoke Reset-RideAutomationVm -Exactly 3
      Should -Invoke Publish-RideVmGitHubEvidence -Exactly 1
      Should -Invoke Stop-RideAutomationProcess -Exactly ([int]$script:controllerTimeout)
    }

    It 'restores before and after a successful run and returns only its correlated result' {
      $result = Invoke-RideAutomationRequest $script:config $script:request $script:testRoot
      $result.Status | Should -Be 'Passed'
      $result.RunId | Should -Be $script:request.RunId
      Should -Invoke Reset-RideAutomationVm -Times 2 -Exactly
      $result.IntegrationSuite | Should -Be 'Full'
      Should -Invoke Start-Process -Times 1 -Exactly -ParameterFilter { $ArgumentList -match ' -IntegrationSuite Full$' }
      Should -Invoke Copy-RideAutomationSnapshot -Times 1 -Exactly -ParameterFilter { -not $PortableRuntime }
    }

    It 'records possible VM changes before reset and retains supervised phase order' {
      Mock Reset-RideAutomationVm {
        $phase=Get-Content (Join-Path $script:testRoot "results/$($script:request.RunId)/host-phase.json") -Raw|ConvertFrom-Json
        $phase.VmMayHaveChanged|Should -BeTrue
      }
      $result=Invoke-RideAutomationRequest $script:config $script:request $script:testRoot -Supervised
      $result.Status|Should -Be 'Passed'
      $stages=@(Get-Content (Join-Path $script:testRoot "results/$($script:request.RunId)/host-progress.jsonl")|ForEach-Object{$_|ConvertFrom-Json})
      ($stages.Phase|Select-Object -Unique) -join ','|Should -Be 'Preparation,Execution,Recovery'
      Should -Invoke Reset-RideAutomationVm -Exactly 2
    }

      It 'forwards <Suite> and correlates its acceptance evidence' -ForEach @(@{ Suite = 'SettingsBatch60Recovery' }, @{ Suite = 'SettingsRemainingBatch1' }, @{ Suite = 'SettingsRemainingBatch2' }, @{ Suite = 'ApplicationsBatch1' }, @{ Suite = 'ApplicationsBatch1Machine' }, @{ Suite = 'ApplicationsBatch1User' }, @{ Suite = 'ApplicationsBatch1Gpg4win' }, @{ Suite = 'ApplicationsBatch1TMOG' }, @{ Suite = 'ApplicationsBatch2' }, @{ Suite = 'ApplicationsBatch3' }, @{ Suite = 'ApplicationsBatch3AllUsers' }, @{ Suite = 'ApplicationsBatch4' }, @{ Suite = 'ApplicationsBatch5' }, @{ Suite = 'ApplicationsBatch6' }, @{ Suite = 'ApplicationsBatch7' }, @{ Suite = 'ApplicationsBatch8' }, @{ Suite = 'ApplicationsBatch9' }, @{ Suite = 'ApplicationsBatch10' }, @{ Suite = 'ApplicationsBatch11' }, @{ Suite = 'ApplicationsBatch12' }, @{ Suite = 'ApplicationsBatch13' }, @{ Suite = 'SysinternalsSuite' }, @{ Suite = 'SysinternalsProducts' }, @{ Suite = 'ImageMagick' }, @{ Suite = 'RawCopy' }, @{ Suite = 'WinPmem' }, @{ Suite = 'RegRipper' }, @{ Suite = 'Rufus' }, @{ Suite = 'MiTeCViewers' }, @{ Suite = 'MiTeCDevelopment' }, @{ Suite = 'MiTeCNetworkUtilities' }, @{ Suite = 'MiTeCSystemViewers' }, @{ Suite = 'WindowsFirewallNotifier' }, @{ Suite = 'MiTeCMailHistoryViewers' }, @{ Suite = 'MiTeCAnalysisTools' }, @{ Suite = 'MiTeCSystemAndTelephony' }) {
      $script:request | Add-Member NoteProperty IntegrationSuite $Suite
      if ($Suite -eq 'WindowsFirewallNotifier') {
        $script:config | Add-Member NoteProperty Capabilities @('FocusedPortableV1','WfnPortableLifecycleV1')
        Mock Import-RideAutomationLab { [pscustomobject]@{ VM = [pscustomobject]@{ State = 'Off' }; Snapshot = 'clean' } }
      }
      if ($Suite -in @('ApplicationsBatch1Gpg4win','ApplicationsBatch1TMOG')) {
        $script:config | Add-Member NoteProperty Capabilities @('Gpg4winTmogLifecycleV1')
      }
      if ($Suite -in @('ApplicationsBatch1Machine','ApplicationsBatch1User')) {
        $script:config | Add-Member NoteProperty Capabilities @('ApplicationsBatch1SplitV1')
      }
      if ($Suite -eq 'ApplicationsBatch9') {
        $script:config | Add-Member NoteProperty Capabilities @('ApplicationsBatch9InfoBarV1')
      }
      if ($Suite -eq 'ApplicationsBatch10') {
        $script:config | Add-Member NoteProperty Capabilities @('ApplicationsBatch10ProjectMakerV1')
      }
      if ($Suite -eq 'ApplicationsBatch11') {
        $script:config | Add-Member NoteProperty Capabilities @('ApplicationsBatch11HashCheckV1','ApplicationsBatch11InteractiveV1')
      }
      if ($Suite -eq 'ApplicationsBatch12') {
        $script:config | Add-Member NoteProperty Capabilities @('ApplicationsBatch12NtcoreExplorerSuiteV1')
      }
      if ($Suite -eq 'ApplicationsBatch13') {
        $script:config | Add-Member NoteProperty Capabilities @('ApplicationsBatch13MailCheckerV1')
      }
      if ($Suite -in @('SysinternalsSuite','SysinternalsProducts','ImageMagick','RawCopy','WinPmem','RegRipper','Rufus','MiTeCViewers','MiTeCDevelopment','MiTeCNetworkUtilities','MiTeCSystemViewers','NTCore','NTCoreAdditional','MiTeCMailHistoryViewers','MiTeCAnalysisTools','MiTeCSystemAndTelephony','PSScriptTools','OfflineCaffeine','SQLiteQuery','MiTeCUtilityFiles')) {
        $capabilities = if ($Suite -eq 'MiTeCAnalysisTools') { @('FocusedPortableV1','MiTeCAnalysisToolsV1') } elseif ($Suite -eq 'MiTeCSystemAndTelephony') { @('FocusedPortableV1','MiTeCSystemAndTelephonyV1') } elseif ($Suite -in @('MiTeCViewers','MiTeCDevelopment','MiTeCNetworkUtilities','MiTeCSystemViewers')) { @('FocusedPortableV1','RemainingMiTeCPortableV1') } elseif ($Suite -in @('RegRipper','Rufus')) { @('FocusedPortableV1','RegRipperRufusPortableV1') } else { @('FocusedPortableV1') }
        $script:config | Add-Member NoteProperty Capabilities $capabilities
        Mock Import-RideAutomationLab { [pscustomobject]@{ VM = [pscustomobject]@{ State = 'Off' }; Snapshot = 'clean' } }
      }
      $result = Invoke-RideAutomationRequest $script:config $script:request $script:testRoot
      $result.Status | Should -Be 'Passed'
      $result.IntegrationSuite | Should -Be $Suite
      if ($Suite -in @('SysinternalsSuite','SysinternalsProducts','ImageMagick','RawCopy','WinPmem','RegRipper','Rufus','MiTeCViewers','MiTeCDevelopment','MiTeCNetworkUtilities','MiTeCSystemViewers','WindowsFirewallNotifier','NTCore','NTCoreAdditional','MiTeCMailHistoryViewers','MiTeCAnalysisTools','MiTeCSystemAndTelephony','PSScriptTools','OfflineCaffeine','SQLiteQuery','MiTeCUtilityFiles')) {
        Should -Invoke Start-Process -Times 1 -Exactly -ParameterFilter { $ArgumentList -match 'Invoke-RidePortableVmAcceptance.ps1' -and $ArgumentList -match "-Batch $Suite" -and $ArgumentList -notmatch ' -IntegrationSuite ' }
      } else {
        Should -Invoke Start-Process -Times 1 -Exactly -ParameterFilter { $ArgumentList.EndsWith(" -IntegrationSuite $Suite") }
      }
      Should -Invoke Reset-RideAutomationVm -Times $(if ($Suite -in @('SysinternalsSuite','SysinternalsProducts','ImageMagick','RawCopy','WinPmem','RegRipper','Rufus','MiTeCViewers','MiTeCDevelopment','MiTeCNetworkUtilities','MiTeCSystemViewers','WindowsFirewallNotifier','NTCore','NTCoreAdditional','MiTeCMailHistoryViewers','MiTeCAnalysisTools','MiTeCSystemAndTelephony','PSScriptTools','OfflineCaffeine','SQLiteQuery','MiTeCUtilityFiles')) { 1 } else { 2 }) -Exactly
      $runtimeSnapshotExpected=$Suite -in @('ApplicationsBatch9','ApplicationsBatch10','ApplicationsBatch12','ApplicationsBatch13','ApplicationsBatch1Gpg4win','ApplicationsBatch1TMOG','SysinternalsSuite','SysinternalsProducts','ImageMagick','RawCopy','WinPmem','RegRipper','Rufus','MiTeCViewers','MiTeCDevelopment','MiTeCNetworkUtilities','MiTeCSystemViewers','WindowsFirewallNotifier','NTCore','NTCoreAdditional','MiTeCMailHistoryViewers','MiTeCAnalysisTools','MiTeCSystemAndTelephony','PSScriptTools','OfflineCaffeine','SQLiteQuery','MiTeCUtilityFiles')
      Should -Invoke Copy-RideAutomationSnapshot -Times 1 -Exactly -ParameterFilter { [bool]$PortableRuntime -eq $runtimeSnapshotExpected }
    }

    It 'rejects a split suite against a stale registered controller before VM import or snapshot' {
      $script:request | Add-Member NoteProperty IntegrationSuite 'ApplicationsBatch1Machine'
      $script:config | Add-Member NoteProperty Capabilities @('FocusedPortableV1')
      $result=Invoke-RideAutomationRequest $script:config $script:request $script:testRoot
      $result.Status | Should -Be 'Failed'
      $result.Error | Should -Match 'ApplicationsBatch1SplitV1'
      Should -Invoke Import-RideAutomationLab -Times 0 -Exactly
      Should -Invoke Copy-RideAutomationSnapshot -Times 0 -Exactly
      Should -Invoke Start-Process -Times 0 -Exactly
      Should -Invoke Reset-RideAutomationVm -Times 0 -Exactly
    }

    It 'rejects arbitrary suite strings before launching a controller' {
      $script:request | Add-Member NoteProperty IntegrationSuite 'Full -Command arbitrary'
      { Invoke-RideAutomationRequest $script:config $script:request $script:testRoot } | Should -Throw '*Invalid request IntegrationSuite*'
      Should -Invoke Start-Process -Times 0 -Exactly
      Should -Invoke Reset-RideAutomationVm -Times 0 -Exactly
    }

    It 'rejects focused integration when the request is unit-only' {
      $script:request | Add-Member NoteProperty IntegrationSuite 'SettingsBatch60Recovery'
      $script:request.UnitOnly = $true
      { Invoke-RideAutomationRequest $script:config $script:request $script:testRoot } | Should -Throw '*cannot be selected with UnitOnly*'
      Should -Invoke Start-Process -Times 0 -Exactly
    }

    It 'does not accept a different guest suite as focused acceptance' {
      $script:request | Add-Member NoteProperty IntegrationSuite 'SettingsBatch60Recovery'
      Mock Start-Process {
        $hostRun = Join-Path $script:testRoot "results\$($script:request.RunId)"
        @{ RunId = $script:request.RunId; Status = 'Passed'; VMId = $script:config.VMId; CheckpointId = $script:config.CheckpointId; AutomatedLabVersion = '5.61.0'; AutomatedLabCoreVersion = '5.61.0'; AutomatedLabCommonVersion = '2.3.37' } | ConvertTo-Json | Set-Content (Join-Path $hostRun 'automatedlab-execution-import.json')
        $guest = Join-Path $script:testRoot "results\$($script:request.RunId)\guest"
        $null = New-Item -ItemType Directory $guest -Force
        @{ RunId = $script:request.RunId; Status = 'Passed'; ValidationPassed = $true; IntegrationPassed = $true; IntegrationSuite = 'Full'; Pester = @{ Total = 3; Failed = 0 } } | ConvertTo-Json | Set-Content (Join-Path $guest 'summary.json')
        $process = [pscustomobject]@{ Handle = [intptr]1; ExitCode = 0; Id = 123 }
        $process | Add-Member ScriptMethod WaitForExit { param($Milliseconds) $true }
        $process | Add-Member ScriptMethod Refresh { }
        $process
      }
      $result = Invoke-RideAutomationRequest $script:config $script:request $script:testRoot
      $result.Status | Should -Be 'Failed'
      $result.Error | Should -Match 'suite does not match'
      Should -Invoke Reset-RideAutomationVm -Times 2 -Exactly
    }

    Context 'Fixed preregistered portable batches' {
      BeforeEach {
        $script:config|Add-Member NoteProperty Capabilities @('FocusedPortableV1','MiTeCAnalysisToolsV1','MiTeCSystemAndTelephonyV1')
        $script:request|Add-Member NoteProperty IntegrationSuite 'PSScriptTools'
        Mock Import-RideAutomationLab { [pscustomobject]@{ VM = [pscustomobject]@{ State = 'Off' }; Snapshot = 'clean' } }
        $script:focusedOverride=@{}
        Mock Start-Process {
          $path=Join-Path $script:testRoot ('results/'+$script:request.RunId+'/focused')
          $null=New-Item -ItemType Directory -Path $path -Force
          $result=@{RunId=$script:request.RunId;Batch=$script:request.IntegrationSuite;Status='Passed';Cleanup='ResetAndOff';EvidenceCollected=$true;ToolExecuted=($script:request.IntegrationSuite -in @('NTCore','ImageMagick','RawCopy','SQLiteQuery') -or $script:request.IntegrationSuite -like 'MiTeC*')}
          foreach($key in $script:focusedOverride.Keys){$result[$key]=$script:focusedOverride[$key]}
          $result|ConvertTo-Json|Set-Content -LiteralPath (Join-Path $path 'result.json')
          $process=[pscustomobject]@{Handle=[intptr]1;ExitCode=0;Id=123}
          $process|Add-Member ScriptMethod WaitForExit {param($Milliseconds) $true}
          $process|Add-Member ScriptMethod Refresh {}
          $process
        }
      }
      It 'dispatches <Suite> without RunAs or acquiring the worker lock again' -ForEach @(@{Suite='NTCore'},@{Suite='NTCoreAdditional'},@{Suite='MiTeCMailHistoryViewers'},@{Suite='MiTeCAnalysisTools'},@{Suite='MiTeCSystemAndTelephony'},@{Suite='PSScriptTools'},@{Suite='OfflineCaffeine'},@{Suite='SQLiteQuery'},@{Suite='MiTeCUtilityFiles'},@{Suite='WinPmem'}) {
        $script:request.IntegrationSuite=$Suite
        (Invoke-RideAutomationRequest $script:config $script:request $script:testRoot).Status|Should -Be Passed
        Should -Invoke Start-Process -Times 1 -Exactly -ParameterFilter {$ArgumentList -match 'Invoke-RidePortableVmAcceptance.ps1' -and $ArgumentList -match "-ControllerRunId $($script:request.RunId) -Batch $Suite" -and $Verb -ne 'RunAs'}
        Should -Invoke Start-VM -Times 0 -Exactly
        Should -Invoke Reset-RideAutomationVm -Times 1 -Exactly
      }
      It 'refuses an old controller before staging or VM mutation' {
        $script:config.PSObject.Properties.Remove('Capabilities')
        (Invoke-RideAutomationRequest $script:config $script:request $script:testRoot).Error|Should -Match 'FocusedPortableV1'
        Should -Invoke Copy-RideAutomationSnapshot -Times 0 -Exactly
        Should -Invoke Start-Process -Times 0 -Exactly
        Should -Invoke Reset-RideAutomationVm -Times 0 -Exactly
      }
      It 'requires the approved MiTeC startup evidence flag' {
        $script:request.IntegrationSuite='MiTeCAnalysisTools'
        $script:focusedOverride.ToolExecuted=$false
        (Invoke-RideAutomationRequest $script:config $script:request $script:testRoot).Status|Should -Be Failed
        Should -Invoke Reset-RideAutomationVm -Times 1 -Exactly
      }
      It 'rejects CI and caller supplied paths' {
        $script:request.Source='CI'
        {Assert-RideAutomationRequest $script:request}|Should -Throw '*Local source*'
        $script:request.Source='Local'
        $script:request|Add-Member NoteProperty ArtifactManifestPath 'C:\arbitrary.json'
        {Assert-RideAutomationRequest $script:request}|Should -Throw '*unsupported field*'
      }
      It 'leaves an already running VM untouched' {
        Mock Import-RideAutomationLab { [pscustomobject]@{ VM = [pscustomobject]@{ State = 'Running' } } }
        (Invoke-RideAutomationRequest $script:config $script:request $script:testRoot).Error|Should -Match 'VM to be Off'
        Should -Invoke Start-Process -Times 0 -Exactly
        Should -Invoke Reset-RideAutomationVm -Times 0 -Exactly
      }
      It 'rejects incomplete <Field> evidence and still recovers' -ForEach @(
        @{Field='RunId';Value=('a'*32)},@{Field='Batch';Value='AllReviewed'},@{Field='Cleanup';Value='Failed'},
        @{Field='EvidenceCollected';Value=$false},@{Field='ToolExecuted';Value=$true},@{Field='Status';Value='Failed'}
      ) {
        $script:focusedOverride[$Field]=$Value
        (Invoke-RideAutomationRequest $script:config $script:request $script:testRoot).Status|Should -Be Failed
        Should -Invoke Reset-RideAutomationVm -Times 1 -Exactly
      }
    }

    It 'delegates VM startup until the execution process imports the pinned lab' {
      $result = Invoke-RideAutomationRequest $script:config $script:request $script:testRoot
      $result.Status | Should -Be 'Passed'
      Should -Invoke Start-VM -Times 0 -Exactly
      Should -Invoke Start-Process -Times 1 -Exactly -ParameterFilter { $ArgumentList -match '-StartVmAfterLabImport -ExpectedVmId' }
    }

    It 'retains the controller handle before waiting so the successful exit code remains available' {
      $script:request.UnitOnly = $true
      Mock Start-Process {
        $hostRun = Join-Path $script:testRoot "results\$($script:request.RunId)"
        @{ RunId = $script:request.RunId; Status = 'Passed'; VMId = $script:config.VMId; CheckpointId = $script:config.CheckpointId; AutomatedLabVersion = '5.61.0'; AutomatedLabCoreVersion = '5.61.0'; AutomatedLabCommonVersion = '2.3.37' } | ConvertTo-Json | Set-Content (Join-Path $hostRun 'automatedlab-execution-import.json')
        $guest = Join-Path $script:testRoot "results\$($script:request.RunId)\guest"
        $null = New-Item -ItemType Directory $guest -Force
        @{ RunId = $script:request.RunId; Status = 'Passed'; ValidationPassed = $true; IntegrationPassed = $false; Pester = @{ Total = 3; Failed = 0 } } | ConvertTo-Json | Set-Content (Join-Path $guest 'summary.json')
        $sourceManifest = Get-Content -LiteralPath (Join-Path $hostRun 'source-manifest.json') -Raw | ConvertFrom-Json
        @{ RunId = $script:request.RunId; Status = 'Verified'; FileCount = $sourceManifest.FileCount; ManifestSha256 = $sourceManifest.ManifestSha256 } | ConvertTo-Json | Set-Content (Join-Path $hostRun 'guest-source-verification.json')
        '<test-results />' | Set-Content (Join-Path $guest 'pester.xml')
        $process = [pscustomobject]@{ ExitCode = $null; HandleRetained = $false }
        $process | Add-Member ScriptProperty Handle { $this.HandleRetained = $true; [intptr]1 }
        $process | Add-Member ScriptMethod WaitForExit { param($Milliseconds) if ($this.HandleRetained) { $this.ExitCode = 0 }; $true }
        $process | Add-Member ScriptMethod Refresh { }
        $process
      }
      (Invoke-RideAutomationRequest $script:config $script:request $script:testRoot).Status | Should -Be 'Passed'
      Should -Invoke Save-RideAutomationFailureEvidence -Times 0 -Exactly
      Should -Invoke Reset-RideAutomationVm -Times 2 -Exactly
    }

    It 'reports an explicit failure when the controller exit code is unavailable' {
      Mock Start-Process {
        $process = [pscustomobject]@{ Handle = [intptr]1; ExitCode = $null }
        $process | Add-Member ScriptMethod WaitForExit { param($Milliseconds) $true }
        $process | Add-Member ScriptMethod Refresh { }
        $process
      }
      $result = Invoke-RideAutomationRequest $script:config $script:request $script:testRoot
      $result.Status | Should -Be 'Failed'
      $result.Error | Should -Match 'Could not read the test controller exit code'
    }

    It 'restores the VM even if controller launch fails' {
      Mock Start-Process { throw 'launch failed' }
      $result = Invoke-RideAutomationRequest $script:config $script:request $script:testRoot
      $result.Status | Should -Be 'Failed'
      $result.Error | Should -Match 'launch failed'
      Should -Invoke Reset-RideAutomationVm -Times 2 -Exactly
    }

    It 'rejects a nonzero controller exit even without a thrown remoting error' {
      Mock Start-Process {
        $process = [pscustomobject]@{ Handle = [intptr]1; ExitCode = 7 }
        $process | Add-Member ScriptMethod WaitForExit { param($Milliseconds) return $true }
        $process | Add-Member ScriptMethod Refresh { }
        $process
      }
      (Invoke-RideAutomationRequest $script:config $script:request $script:testRoot).Error | Should -Match 'code 7'
      Should -Invoke Reset-RideAutomationVm -Times 2 -Exactly
    }

    It 'refuses mismatched or missing guest results' {
      Mock Start-Process {
        $process = [pscustomobject]@{ Handle = [intptr]1; ExitCode = 0 }
        $process | Add-Member ScriptMethod WaitForExit { param($Milliseconds) return $true }
        $process | Add-Member ScriptMethod Refresh { }
        $process
      }
      (Invoke-RideAutomationRequest $script:config $script:request $script:testRoot).Status | Should -Be 'Failed'
      Should -Invoke Reset-RideAutomationVm -Times 2 -Exactly
    }

    It 'terminates a timed-out controller, attempts evidence collection and restores the VM' {
      Mock Start-Process {
        $process = [pscustomobject]@{ Handle = [intptr]1; ExitCode = 0; Id = 123 }
        $process | Add-Member ScriptMethod WaitForExit { param($Milliseconds) return $false }
        $process
      }
      $result = Invoke-RideAutomationRequest $script:config $script:request $script:testRoot
      $result.Status | Should -Be 'TimedOut'
      Should -Invoke Stop-RideAutomationProcess -Times 1 -Exactly
      Should -Invoke Save-RideAutomationFailureEvidence -Times 1 -Exactly
      Should -Invoke Reset-RideAutomationVm -Times 2 -Exactly
    }

    It 'blocks subsequent runs if a timed-out controller cannot be terminated' {
      Mock Start-Process {
        $process = [pscustomobject]@{ Handle = [intptr]1; ExitCode = 0; Id = 123 }
        $process | Add-Member ScriptMethod WaitForExit { param($Milliseconds) return $false }
        $process
      }
      Mock Stop-RideAutomationProcess { throw 'termination failed' }
      $result = Invoke-RideAutomationRequest $script:config $script:request $script:testRoot
      $result.Status | Should -Be 'Failed'
      $result.CleanupError | Should -Be 'termination failed'
      Test-Path (Join-Path $script:testRoot 'runtime/blocked.json') | Should -BeTrue
    }

    It 'rejects a successful-looking result for another request' {
      Mock Start-Process {
        $hostRun = Join-Path $script:testRoot "results\$($script:request.RunId)"
        @{ RunId = $script:request.RunId; Status = 'Passed'; VMId = $script:config.VMId; CheckpointId = $script:config.CheckpointId; AutomatedLabVersion = '5.61.0'; AutomatedLabCoreVersion = '5.61.0'; AutomatedLabCommonVersion = '2.3.37' } | ConvertTo-Json | Set-Content (Join-Path $hostRun 'automatedlab-execution-import.json')
        $guest = Join-Path $script:testRoot "results\$($script:request.RunId)\guest"
        $null = New-Item -ItemType Directory $guest -Force
        @{ RunId = [guid]::NewGuid().ToString('N'); Status = 'Passed'; ValidationPassed = $true; IntegrationPassed = $true; Pester = @{ Total = 3; Failed = 0 } } | ConvertTo-Json | Set-Content (Join-Path $guest 'summary.json')
        $process = [pscustomobject]@{ Handle = [intptr]1; ExitCode = 0 }
        $process | Add-Member ScriptMethod WaitForExit { param($Milliseconds) return $true }
        $process | Add-Member ScriptMethod Refresh { }
        $process
      }
      (Invoke-RideAutomationRequest $script:config $script:request $script:testRoot).Error | Should -Match 'mismatched'
    }

    It 'blocks all subsequent execution after cleanup fails' {
      $script:resets = 0
      Mock Reset-RideAutomationVm { $script:resets++; if ($script:resets -eq 2) { throw 'restore failed' } }
      $result = Invoke-RideAutomationRequest $script:config $script:request $script:testRoot
      $result.Status | Should -Be 'Failed'
      $result.CleanupError | Should -Be 'restore failed'
      Test-Path (Join-Path $script:testRoot 'runtime/blocked.json') | Should -BeTrue
      $script:request.RunId = [guid]::NewGuid().ToString('N')
      (Invoke-RideAutomationRequest $script:config $script:request $script:testRoot).Error | Should -Match 'blocked'
      Should -Invoke Start-Process -Times 1 -Exactly
    }

    It 'does not change a VM when the checkpoint preflight fails' {
      Mock Import-RideAutomationLab { throw 'checkpoint missing' }
      $result = Invoke-RideAutomationRequest $script:config $script:request $script:testRoot
      $result.Error | Should -Be 'checkpoint missing'
      Should -Invoke Reset-RideAutomationVm -Times 0 -Exactly
    }

    It 'expires queued requests without touching the VM' {
      $script:request.SubmittedAtUtc = [datetime]::UtcNow.AddHours(-2).ToString('o')
      (Invoke-RideAutomationRequest $script:config $script:request $script:testRoot).Error | Should -Match 'expired'
      Should -Invoke Reset-RideAutomationVm -Times 0 -Exactly
    }

    It 'finishes without reading host UAC or writing UAC observations' {
      Mock Get-ItemProperty { throw 'Host registry inspection is outside test execution.' }
      $result = Invoke-RideAutomationRequest $script:config $script:request $script:testRoot
      $result.Status | Should -Be 'Passed'
      $saved = Get-Content -LiteralPath (Join-Path $script:testRoot "results/$($script:request.RunId)/result.json") -Raw | ConvertFrom-Json
      $saved.PSObject.Properties.Name | Should -Not -Contain 'UacBefore'
      $saved.PSObject.Properties.Name | Should -Not -Contain 'UacAfter'
      Should -Invoke Get-ItemProperty -Times 0 -Exactly
      Should -Invoke Reset-RideAutomationVm -Times 2 -Exactly
    }

    It 'rejects malformed requests before running a controller' {
      $script:request.RunId = '..\escape'
      $requestError = $null
      try { Assert-RideAutomationRequest $script:request }
      catch { $requestError = $_ }
      $requestError | Should -Not -BeNullOrEmpty
      Should -Invoke Start-Process -Times 0 -Exactly
    }

  }
}

Describe 'Failure-evidence collector process results' {
  InModuleScope RIDE.TestAutomation {
    BeforeEach {
      Mock Start-Process {
        $process = [pscustomobject]@{ ExitCode = $null; HandleRetained = $false; CompletedExitCode = $script:collectorExitCode }
        $process | Add-Member ScriptProperty Handle { $this.HandleRetained = $true; [intptr]1 }
        $process | Add-Member ScriptMethod WaitForExit { param($Milliseconds) if ($Milliseconds -ne 90000) { throw 'Unexpected collector deadline.' }; if ($this.HandleRetained) { $this.ExitCode = $this.CompletedExitCode }; $true }
        $process | Add-Member ScriptMethod Refresh { }
        $process
      }
    }

    It 'recognizes successful evidence collection after retaining the process handle' {
      $script:collectorExitCode = 0
      { Save-RideAutomationFailureEvidence -Root $TestDrive -RunId ('a' * 32) -ResultDirectory $TestDrive } | Should -Not -Throw
    }

    It 'still rejects unsuccessful evidence collection' {
      $script:collectorExitCode = 7
      $collectionError = $null
      try { Save-RideAutomationFailureEvidence -Root $TestDrive -RunId ('a' * 32) -ResultDirectory $TestDrive }
      catch { $collectionError = $_ }
      $collectionError | Should -Not -BeNullOrEmpty
      $collectionError.Exception.Message | Should -Match 'Partial-evidence collection failed'
    }

    It 'rejects an unavailable collector exit code' {
      $script:collectorExitCode = $null
      $collectionError = $null
      try { Save-RideAutomationFailureEvidence -Root $TestDrive -RunId ('a' * 32) -ResultDirectory $TestDrive }
      catch { $collectionError = $_ }
      $collectionError | Should -Not -BeNullOrEmpty
      $collectionError.Exception.Message | Should -Match 'Could not read the partial-evidence collector exit code'
    }
  }
}

Describe 'Queue serialization and exact checkpoint reset' {
  It 'claims a valid UTC request under Danish culture without losing its submission instant' {
    $root = Join-Path $TestDrive 'culture-queue-test'
    foreach ($folder in @('pending', 'running', 'finished')) { $null = New-Item -ItemType Directory (Join-Path $root "queue\$folder") -Force }
    $id = [guid]::NewGuid().ToString('N')
    $timestamp = '2026-10-13T12:00:00.1234567Z'
    Write-RideAutomationJson (Join-Path $root "queue\pending\$id.json") @{ RunId = $id; Source = 'CI'; UnitOnly = $true; TimeoutMinutes = 90; SubmittedAtUtc = $timestamp }
    $priorCulture = [cultureinfo]::CurrentCulture
    try {
      [cultureinfo]::CurrentCulture = [cultureinfo]::GetCultureInfo('da-DK')
      $claim = Get-RideAutomationClaim $root
      $claim.Request.RunId | Should -Be $id
      $claim.Request.SubmittedAtUtc | Should -BeOfType ([string])
      ([datetime]::Parse($claim.Request.SubmittedAtUtc).ToUniversalTime()).Ticks | Should -Be ([datetime]::Parse($timestamp).ToUniversalTime()).Ticks
      @(Get-ChildItem (Join-Path $root 'queue/finished') -Filter 'invalid-*.json').Count | Should -Be 0
    }
    finally { [cultureinfo]::CurrentCulture = $priorCulture }
  }

  It 'allows only one worker to hold a controller lock' {
    $root = Join-Path $TestDrive 'lock-test'
    $null = New-Item -ItemType Directory (Join-Path $root 'runtime') -Force
    $first = Enter-RideAutomationWorker $root
    try { Enter-RideAutomationWorker $root | Should -BeNullOrEmpty }
    finally { $first.Dispose() }
    $next = Enter-RideAutomationWorker $root
    try { $next | Should -Not -BeNullOrEmpty }
    finally { $next.Dispose() }
  }

  It 'claims queued requests once in submission order and quarantines malformed files' {
    $root = Join-Path $TestDrive 'queue-test'
    foreach ($folder in @('pending', 'running', 'finished')) { $null = New-Item -ItemType Directory (Join-Path $root "queue\$folder") -Force }
    'invalid-json' | Set-Content (Join-Path $root 'queue/pending/invalid.json')
    $ids = @([guid]::NewGuid().ToString('N'), [guid]::NewGuid().ToString('N'))
    for ($index = 0; $index -lt 2; $index++) {
      $path = Join-Path $root "queue\pending\$($ids[$index]).json"
      Write-RideAutomationJson $path @{ RunId = $ids[$index]; Source = 'Local'; UnitOnly = $false; TimeoutMinutes = 90; SubmittedAtUtc = [datetime]::UtcNow.ToString('o') }
      (Get-Item -LiteralPath $path).LastWriteTimeUtc = [datetime]::UtcNow.AddSeconds($index - 10)
    }
    (Get-RideAutomationClaim $root).Request.RunId | Should -Be $ids[0]
    (Get-RideAutomationClaim $root).Request.RunId | Should -Be $ids[1]
    Get-RideAutomationClaim $root | Should -BeNullOrEmpty
    @(Get-ChildItem (Join-Path $root 'queue/running')).Count | Should -Be 2
    @(Get-ChildItem (Join-Path $root 'queue/finished') -Filter 'invalid-*.json').Count | Should -Be 1
  }

  InModuleScope RIDE.TestAutomation {
    BeforeAll {
      function Stop-VM { param($VM, [switch]$TurnOff, [switch]$Force, [switch]$Confirm) }
      function Restore-VMSnapshot { param($VMSnapshot, [switch]$Confirm) }
    }
    It 'stops the verified VM before restoring the verified snapshot' {
      $script:order = [Collections.Generic.List[string]]::new()
      Mock Import-RideAutomationLab { [pscustomobject]@{ VM = [pscustomobject]@{ State = 'Running'; Name = 'pilot' }; Snapshot = 'verified-clean' } }
      Mock Stop-VM { $VM.Name | Should -Be 'pilot'; $script:order.Add('stop') }
      Mock Restore-VMSnapshot { $VMSnapshot | Should -Be 'verified-clean'; $script:order.Add('restore') }
      Reset-RideAutomationVm ([pscustomobject]@{})
      $script:order.ToArray() | Should -Be @('stop', 'restore')
    }
  }
}
