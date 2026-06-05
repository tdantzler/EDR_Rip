# EDR_Rip — SentinelOne removal tool

Removes the **SentinelOne** EDR agent from a Windows endpoint so a replacement
EDR product can be installed cleanly. Built for unattended use via an RMM
(Syncro, etc.) or interactive admin use.

> **Scope:** Windows endpoints. The tool performs only documented, supported
> SentinelOne removal actions. It does **not** attempt to defeat, disable, or
> evade SentinelOne's anti-tamper protection.

---

## ⚠️ Read this first: anti-tamper and the passphrase

SentinelOne's anti-tamper ("anti-removal") is **designed to stop a local
administrator from uninstalling the agent**. That is the whole point of the
control. There are only two supported ways to remove a tamper-protected agent:

1. **Per-agent passphrase** — generated in the SentinelOne management console
   (`Sentinels → endpoint → Actions → Show Passphrase`). It is unique per
   endpoint. Supply it to this tool with `-Passphrase` and the agent uninstalls
   cleanly.
2. **Console-pushed uninstall** — an admin in the console sends Uninstall to the
   endpoint.

**If you no longer have access to the old SentinelOne console** (e.g. you are
replacing a previous MSP/vendor), you cannot generate the passphrase yourself.
Your supported options are:

- Ask the **previous provider / console owner** to either push an uninstall or
  hand over the per-agent passphrases (your customer owns the endpoints, so they
  are entitled to this).
- Open a case with **SentinelOne support** for site decommissioning / removal
  assistance — they can deactivate the site or provide removal passphrases for
  endpoints the customer owns.

This tool will **not** force a tamper-protected agent off without a passphrase.
When it detects that situation it stops and returns exit code **20** so your RMM
can flag the endpoint for that follow-up, instead of leaving the machine in a
half-broken state.

> If you find that anti-tamper happens to be **disabled** on some endpoints, the
> tool uninstalls them without a passphrase automatically — run it and see.

---

## Files

| File | Purpose |
|------|---------|
| `scripts/Remove-SentinelOne.ps1` | Detect, uninstall, clean up, and verify. |
| `docs/SYNCRO.md` | Deploying as a Syncro RMM script. |

---

## Usage

Run elevated (administrator or SYSTEM).

**Pre-flight / inventory only — make no changes:**
```powershell
.\scripts\Remove-SentinelOne.ps1 -DetectOnly
```
Reports installed version, services, and whether anti-tamper is ON. Use this
across the fleet first to see which endpoints will need a passphrase.

**Uninstall with a console passphrase, then sweep remnants:**
```powershell
.\scripts\Remove-SentinelOne.ps1 -Passphrase 'xxxxxxxxxxxxxxxx' -CleanupRemnants
```

**Pass the passphrase via environment variable** (keeps it off the command line
and out of process listings — preferred for RMM):
```powershell
$env:S1_PASSPHRASE = 'xxxxxxxxxxxxxxxx'
.\scripts\Remove-SentinelOne.ps1 -CleanupRemnants
```

**Endpoints where anti-tamper is already off** (no passphrase needed):
```powershell
.\scripts\Remove-SentinelOne.ps1 -CleanupRemnants
```

**Preview actions without changing anything** (`-WhatIf` is supported):
```powershell
.\scripts\Remove-SentinelOne.ps1 -CleanupRemnants -WhatIf
```

### Parameters

| Parameter | Description |
|-----------|-------------|
| `-Passphrase` | Per-agent removal passphrase from the console. Or set `S1_PASSPHRASE`. |
| `-CleanupRemnants` | After uninstall, remove leftover services/drivers/files/registry keys. |
| `-DetectOnly` | Report status only; make no changes. |
| `-InstallerPath` | Optional path to the matching `SentinelOneInstaller_windows_64bit*.exe` for the `-c` clean command. |
| `-LogPath` | Override the log file location. |

---

## What it does

1. **Pre-flight** — confirms Windows and elevation.
2. **Detect** — finds the agent via Uninstall registry entries, `SentinelCtl.exe`
   (its path embeds the version), and services.
3. **Tamper check** — queries `SentinelCtl status`; if ON and no passphrase, it
   stops with exit code 20.
4. **Uninstall** (supported paths, in order):
   - `SentinelCtl unprotect -k <passphrase>` to disable anti-tamper, then
   - `SentinelOneInstaller -c` (if `-InstallerPath` given), then
   - `SentinelCtl uninstall`, then
   - `msiexec /x <ProductCode> /qn /norestart`.
5. **Cleanup** (`-CleanupRemnants`) — removes leftover services, drivers, the
   `SentinelOne` / `Sentinel` directories, and registry keys. Only leftover
   artifacts are touched; this never runs against a live, protected agent.
6. **Verify** — re-detects and reports whether the endpoint is clean.

The passphrase is masked in all log output.

---

## Exit codes

| Code | Meaning | RMM action |
|------|---------|------------|
| `0`  | Not installed, or fully removed. | Proceed to install new EDR. |
| `10` | Removed — **reboot required** to finish. | Reboot, then install new EDR. |
| `20` | Blocked — anti-tamper ON, no valid passphrase. | Obtain passphrase / console uninstall. |
| `30` | Uninstall attempted but failed. | Review log. |
| `40` | Uninstall ran but remnants remain. | Re-run with `-CleanupRemnants` or reboot. |
| `5`  | Cannot run (not Windows / not elevated / bad input). | Fix invocation. |

---

## Logs

Default: `%ProgramData%\Knowlogix\EDR_Rip\Remove-SentinelOne_<timestamp>.log`
(override with `-LogPath`). Collect these via your RMM for an audit trail of the
migration.

---

## Recommended rollout

1. Run `-DetectOnly` fleet-wide. Triage into: not installed / tamper-off /
   tamper-on-needs-passphrase.
2. Remove the tamper-off and not-installed groups immediately.
3. For the tamper-on group, obtain passphrases or a console-pushed uninstall
   (see top section), then run with `-Passphrase`.
4. Reboot any endpoint that returned exit code 10.
5. Confirm exit code 0, then deploy the new EDR.
