---
mode: agent
description: 'NemesIIS step 8: produce the customer status update and evidence pack'
---
Produce the customer status update for CVE-2026-142748 from the files in `output/`. Follow `.github/copilot-instructions.md`.

Write `output/status-update.md` with these sections, in plain Australian English, no jargon a business stakeholder would not know:

1. **Overall status**: one line, RAG (Red: any Tier 1 system is exposed, unknown, or lacks an enforcing control; Amber: every Tier 1 route has an enabled Block rule on a Prevention-mode WAF or is patched/taken offline, while patching continues; Green: all in-scope systems are patched or formally excepted). A `Current` rule in Detection mode or behind an earlier Allow rule is not mitigation.
2. **Done since last update**: WAF policies confirmed enforcing, machines patched, systems taken offline, hunts completed.
3. **Remaining exposure**: every system not yet patched, with its compensating control and target date.
4. **Customer actions needed**: approvals, reboot windows, developer checks, container rebuilds, exception sign-offs.
5. **Hunt findings**: summary from `output/hunt-findings.md`, with stated limits.
6. **Next update**: time and channel.

Then build `output/evidence/` with copies of the deployment log, WAF backups, scan results and patch reports, and list what each file proves.
