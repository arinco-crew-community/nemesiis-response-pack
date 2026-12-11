// CVE-2026-142748 (NemesIIS) mitigation for an existing Application Gateway WAF policy.
// The service owns Application Gateway for Containers links; they are detected but excluded from the PUT payload.
//
// Use scripts/Deploy-WafCveRule.ps1 for writes; it captures the preflight ETag and passes expectedEtag.
// The live `reference(..., 'Full').etag` lookup is unverified against ARM; test it in non-production before relying on it.
// Bicep cannot send If-Match, so a write after comparison can still race. Coordinate a single writer.
// Run scripts/Invoke-WafPreflight.ps1 first to review and export the policy snapshot.
// Gateways still using a legacy WAF configuration (no WAF policy) must be migrated to a policy first.

targetScope = 'resourceGroup'

@description('Name of the existing Application Gateway WAF policy in this resource group.')
param policyName string

@description('ETag captured by preflight. The deployment fails if the live policy ETag differs.')
@minLength(1)
param expectedEtag string

@description('Apply adds or replaces the CVE rule. Remove deletes it and changes nothing else.')
@allowed([
  'Apply'
  'Remove'
])
param operation string = 'Apply'

@description('Auto picks the rule from the managed ruleset: CRS 3.2 / DRS 2.x gets the priority-9 rule, CRS 3.1 or older gets the priority-6 rule.')
@allowed([
  'Auto'
  'Crs32Drs'
  'Crs31'
])
param ruleVariant string = 'Auto'

@description('Custom rule name.')
param ruleName string = 'CVE2026142748'

@description('Custom rule priority. 0 uses the Microsoft default (9 CRS 3.2/DRS, 6 CRS 3.1). Must not clash with an existing rule.')
@minValue(0)
@maxValue(100)
param priority int = 0

@description('Rule action. Microsoft guidance is Block.')
@allowed([
  'Block'
  'Log'
])
param action string = 'Block'

@description('Set the policy to Prevention mode. Leave false unless the change approval covers managed-rule enforcement.')
param setPreventionMode bool = false

// Latest stable policy schema. The resource provider receives a full update; no If-Match precondition is available.
resource existingPolicy 'Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies@2026-05-01' existing = {
  name: policyName
}

module update 'modules/appgw-waf-policy.bicep' = {
  name: 'cve2026142748-agw-${uniqueString(policyName, operation)}'
  params: {
    policyName: policyName
    location: existingPolicy.location
    tags: existingPolicy.?tags ?? {}
    existingProperties: existingPolicy.properties
    expectedEtag: expectedEtag
    currentEtag: reference(existingPolicy.id, '2026-05-01', 'Full').etag
    operation: operation
    ruleVariant: ruleVariant
    ruleName: ruleName
    priority: priority
    action: action
    setPreventionMode: setPreventionMode
  }
}

output ruleVariantApplied string = update.outputs.ruleVariantApplied
output rulePriority int = update.outputs.rulePriority
output policyMode string = update.outputs.policyMode
output customRuleCount int = update.outputs.customRuleCount
