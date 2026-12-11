---
mode: agent
description: 'NemesIIS step 4: scan Windows servers for IIS, ASP.NET, affected products and fix status'
---
Find out which Windows servers actually host ASP.NET and whether they have the CVE-2026-142748 fix. Follow `.github/copilot-instructions.md`.

1. Read `scripts/Find-NemesiisExposure.ps1` and explain in three lines what it checks. It is read-only.
2. Azure VMs: run `scripts/Invoke-AzVmExposureScan.ps1` for the in-scope subscriptions. Tier 1 machines first if I give you a list.
3. Azure Arc machines: generate (do not run) the `New-AzConnectedMachineRunCommand` commands to run the same script, one per machine, and show them to me.
4. On-premises without Arc: generate a ConfigMgr Run Script or Intune remediation package description that runs `Find-NemesiisExposure.ps1` and collects JSON output. Also give me an `Invoke-Command` example for a list of servers in `servers.txt`.
5. Merge all results into `output/server-exposure.csv` and summarise by verdict: `Exposed`, `PatchedRebootPending`, `Patched`, `UnsupportedOS`, `NoAspNetHost`, `Unknown`, `NotScanned`, `ScanFailed`.
6. Cross-check with `output/triage.md`: list every Tier 1 or Tier 2 system with verdict `Exposed`, `UnsupportedOS` or `Unknown` at the top, in bold.
7. For `ScanFailed`, `NotScanned` and `Unknown`, give the likely cause and next step. Do not treat any of these states as patched.
