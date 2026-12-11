---
mode: agent
description: 'NemesIIS step 3: preflight, what-if and (after approval) deploy the Microsoft v4.0 WAF rule'
---
Deploy the CVE-2026-142748 Azure WAF mitigation safely. Follow `.github/copilot-instructions.md`.

1. Open `output/waf-policy-inventory.csv`. For each policy, show me: platform, mode, linked resources, rule variant, target priority, CVE rule status and issues. Use `queries/arg-ingress-paths.kql` and `queries/arg-firewall-dnat.kql` to cross-check public routes and legacy WAF configurations. For Application Gateway for Containers, use the policy link count but map its frontends and backends separately.
2. Recommend which rows should be set to `Deploy=Yes`. Exclude policies with `LinkedResources=0` unless I say otherwise, but do not treat the policy inventory as complete: legacy Application Gateway WAF configurations have no policy row and may need migration to a WAF policy first. Call out:
   - policies in Detection mode (the rule only logs until Prevention; switching to Prevention also enforces managed rules). Set `SetPreventionMode=Yes` only on rows for which I explicitly approve that additional policy-wide effect.
   - priority clashes and Allow rules that run first; suggest a free lower numeric priority in the existing `PriorityOverride` column. If an Allow rule already has priority 1, stop and require that rule/traffic path to change; the script must not skip the guard.
   - Front Door Classic policies and App Gateway policies on CRS 3.1 or older (rule applied, plus an upgrade recommendation)
   - direct/public routes and uncovered backends that bypass the WAF policy
3. Wait for me to confirm the rows, any per-row `SetPreventionMode=Yes` changes, and the change reference.
4. Run `scripts/Deploy-WafCveRule.ps1 -InventoryCsv output/waf-policy-inventory.csv -Mode WhatIf` and summarise the what-if. It is advisory because ARM may not evaluate nested-module runtime references. The live ETag lookup is unverified against ARM for both policy types; do not treat it as a working concurrency guard until tested on non-production policies. Stop if anything besides the CVE custom rule (and policy mode for rows with `SetPreventionMode=Yes`) would change, or if the ETag check reports a stale policy.
5. Only after I type `approved to deploy <change reference>`, run the same script with `-Mode Deploy -ChangeReference <ref>`. The script passes the preflight ETag and the template is coded to compare it with a live reference, but this has not been validated against ARM. Before any customer/production deployment, validate the ETag lookup on a non-production policy of the matching provider; if unavailable, stop and report `ETag guard unverified against live ARM`. Even after validation, a write after comparison can still race. Coordinate one writer and no concurrent policy edits for the change window.
6. Report from the deployment log: each policy, outcome, rule status, action, state, policy mode and pre-change snapshot path. `AppliedNotEnforcing` is not mitigation; do not count it as complete.
7. Remind me to: smoke-test each application, check `queries/law-waf-cve-blocks.kql` for false positives after 30 minutes, and confirm WAF diagnostic logging is on for every updated policy.

Removal is `-Mode Remove -ChangeReference <ref>` and removes only the CVE rule. The raw ARM snapshot is evidence/reference data, not a directly deployable rollback template.
