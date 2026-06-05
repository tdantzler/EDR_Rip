# Deploying via Syncro RMM

`Remove-SentinelOne.ps1` is designed to run unattended from Syncro's PowerShell
script runner (which executes as **SYSTEM**, so it is already elevated).

## 1. Create the script

In Syncro: **Admin → Scripting → New Script**, type **PowerShell**. Paste the
contents of `scripts/Remove-SentinelOne.ps1`.

## 2. Add a script variable for the passphrase

Add a Syncro **Script Variable** named `Passphrase` (Runtime / platform
variable). Syncro injects variables as `$Passphrase` automatically, which lines
up with the script's parameter. Leave it blank for endpoints where anti-tamper
is already off.

Alternatively, set the `S1_PASSPHRASE` environment variable in a preceding step
and call the script with no passphrase argument.

> Passphrases are **per agent**. If you are scripting across many endpoints,
> drive the passphrase from a Syncro asset custom field rather than a single
> shared value.

## 3. Suggested run modes

**Inventory pass (safe, no changes) — run fleet-wide first:**
```powershell
.\Remove-SentinelOne.ps1 -DetectOnly
```

**Removal pass:**
```powershell
.\Remove-SentinelOne.ps1 -Passphrase $Passphrase -CleanupRemnants
```

## 4. Map exit codes to Syncro outcomes

Syncro surfaces the script exit code. Use it to branch automation / alerts:

| Exit | Handle as |
|------|-----------|
| 0  | Success — trigger new-EDR install policy. |
| 10 | Success, needs reboot — schedule reboot, then install. |
| 20 | Needs passphrase — create a ticket to obtain it from the old console owner / SentinelOne support. |
| 30 | Failed — create a ticket, attach the log. |
| 40 | Remnants remain — re-run with `-CleanupRemnants` or reboot. |
| 5  | Misconfiguration — check the run context. |

## 5. Collect logs

Pull `%ProgramData%\Knowlogix\EDR_Rip\*.log` back via a Syncro file-fetch /
follow-up script for an audit trail of the migration.

## Notes

- The script is idempotent — safe to re-run. If SentinelOne is already gone it
  exits 0.
- Chain the new EDR installer as a **separate** Syncro step gated on exit code 0
  (or 10 after reboot), so you never install the new agent on top of a
  still-present SentinelOne.
