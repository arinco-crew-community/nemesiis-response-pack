---
mode: agent
description: 'NemesIIS step 5: build the out-of-band patch plan with reboot windows and exceptions'
---
Build the emergency patch plan for CVE-2026-142748. Follow `.github/copilot-instructions.md`.

1. Run `queries/arg-assessment-freshness.kql`. Treat missing or stale assessment rows as **Unknown**, never as patched. For any machine assessed before 9 Dec 2026 or missing an assessment, generate (do not run) the command to trigger an on-demand Azure Update Manager assessment: `az vm assess-patches` for VMs and the Arc equivalent. Show me the list.
2. After I confirm assessments have run, execute `queries/arg-patch-status.kql` and join it with `output/server-exposure.csv` and `reference/msrc-fix-kbs.csv`. A machine absent from the pending-KB query is not proof of installation; verify its current assessment and installed update evidence. For each machine show OS, .NET version, required KB, assessment status and tier.
3. Group machines into waves:
   - **Wave 0 (within 24 hours)**: Tier 1, and anything running Exchange, SharePoint, WSUS, RD Web or Citrix StoreFront.
   - **Wave 1 (within 72 hours)**: Tier 2.
   - **Wave 2 (next maintenance window, no later than 14 days)**: Tier 3.
   Within each wave, order by dependency (for example, patch one node of a pair, test, then the other).
4. For each wave, draft the Azure Update Manager one-time deployment: machines, classifications (Critical, Security), KB include list, reboot setting, maintenance window. Present it as a table and as the `az` commands, but do not run them.
5. List exceptions: unsupported OS, failed assessment, reboot cannot be scheduled, application owner refused. For each, state the compensating control (WAF rule in place, internet route removed, enhanced monitoring) and the exception owner.
6. Draft the change request text: scope, risk, back-out (uninstall KB and restart), test plan (application smoke test, event logs), communications.
