# Windows 11 Pro v3 release-candidate readiness

## Candidate scope, 2026-12-27

The candidate is `v3.0.0-rc.1` for a Windows 11 Pro workstation. The reference
image is build 26300.9711. Use the [quick start](../../README.md#quick-start)
to preview the default profile. Its settings are personal choices. Review
them before applying anything. The release check changes only the current
user's file-extension preference and then restores the captured value.

The [local controller regression](controller-certification.md#windows-11-pro-controller-1291-local-regression-2026-12-27)
passed all 219 tests on controller 1.29.1 and runner 0.38.0. The guest verified
2,327 source files after the credential and checkpoint repair. The controller
recovered to `RIDE-clean-pro-20261227`, Off. This resolves the lab import,
WinRM and staging failures for this route. The earlier queued TMOG request never
reached package execution. Its separate direct lifecycle result stands.

## Evidence and support boundary

| Capability | Pro evidence | RC claim |
| --- | --- | --- |
| `windows.show-known-extensions` | Apply/readback/repeat, exact restore and controlled-interruption recovery | Lifecycle passed on build 26300.9711; GUI and managed-policy effects remain unverified |
| OpenSSH Client | Focused install/repeat/remove/saved-state restore | This operation lifecycle passed on build 26300.9711 |
| RSAT DNS capability | Focused preview/install/repeat/remove/restore | This capability only passed; full RSAT group and other capabilities remain `NotValidated` |
| TMOG 1.0.1.0 | Install/repeat/version/startup observation/uninstall/compensating recovery/user-data preservation | Bounded lifecycle passed; TMOG feature and interactive behavior deferred |
| Mail Checker 7.2.0.0 | Install/repeat/startup observation/removal/recovery; Defender pre/postflight; exact staged-host exclusion | Bounded lifecycle passed; accounts and mail actions untested; no further RC run |
| Local Pro controller | Clean lab import, WinRM, source verification, 219/219 Pester and recovery | Local testing only. Formal certification and queued package acceptance remain open. |

The [operation ledger](component-edition-support-decisions-2026-11-04.md) and
[migration evidence](../MIGRATION-PLAN.md) record the limits of each result.
The catalog determines operation eligibility. No edition-wide support, full
default-profile apply, or Enterprise or Server parity follows from this sample.

## Practical smoke passed, 2026-12-27

On Windows 11 Pro 26300.9711 with Windows PowerShell 5.1, the bootstrapper
downloaded the release branch into a fresh directory with `-NoRun`. All 2,321
files matched commit `c9d62a42ef0df33a3bc0020341d731777ef4d624`.
The guest used the exact staged `components/files/hosts` exclusion. The
[smoke record](../archive/evidence/pro-rc1-smoke-2026-12-27.json) includes
both attempts, six verified exports from the pass and checkpoint recovery.

- The preview listed all 70 selections. The file-extension value and saved
  run inventory stayed unchanged. The full profile was never applied.
- A one-setting profile enabled `windows.show-known-extensions`. Status agreed
  with the registry change from DWORD 1 to 0. Restoring run
  `dabfb61f3ee243898ea834bb399cf3cd` returned the value to DWORD 1 before
  checkpoint recovery.
- Both attempts ended Off at `RIDE-clean-pro-20261227`. The controller was
  Ready with empty queues, a free lock and no hold.

**Redirected input limitation.** In PowerShell Direct the first preview
stopped before applying anything. Windows PowerShell 5.1 with `-File` detected
pipeline input, which RIDE accepts only for `show`. In an automated session,
start in the extracted repository as the intended user and invoke the script
directly. The successful retry used this read-only preview form.

```powershell
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "& .\ride.ps1 plan | Out-String -Width 320"
```

The [first validation run](https://github.com/tjuuljensen/ride-windows/actions/runs/52064817521)
found a CRLF parsing error in the Store documentation test. GitHub cancelled
the other matrix job. The corrected test still requires all 22 identities and
passed in both shells. Only tests and evidence documents changed after the
smoke. Check the annotated RC tag for the final revision and hosted CI result.

## Release checks

1. Run [Validate](../../.github/workflows/validate.yml) on the candidate commit.
   Require catalog and syntax validation and the full Pester suite on both
   Windows PowerShell 5.1 and PowerShell 7. Check the
   [shared behavior review](../fedora-alignment.md#pro-rc1-review-2026-12-27).
2. On the clean Pro VM, download the candidate using the
   [bootstrapper](../bootstrap.ps1) into a fresh directory. Verify the source
   against the candidate commit. For an update, use a separate directory and
   retain the previous installation and personal profile. Preview the default
   profile without applying it.
3. In the same session, capture the original value and type, including absence,
   for `windows.show-known-extensions`. Apply one explicit profile with the
   opposite visible preference. Compare status and registry readback, restore
   by saved run ID and verify exact recovery. Export and verify evidence before
   restoring the checkpoint. Confirm the VM is Off and the controller idle.
4. Only after these checks pass, tag that commit. Verify the tag download and
   record the commit, CI run, image, smoke results and checkpoint recovery with
   the candidate. A failure affecting installation, data integrity, recovery or
   an advertised workflow blocks publication.

## Deferred work

The RIDE maintainer tracks [formal controller certification](controller-certification.md#remaining-work-and-sequence)
and [remaining migration work](../../TODO.md) separately. Leave Mail Checker
accounts, TMOG interactive features, all-RSAT coverage, extra package variants,
GUI behavior and policy enforcement out of this RC. Repeat a scenario only when
a relevant change or unresolved failure invalidates its evidence.
