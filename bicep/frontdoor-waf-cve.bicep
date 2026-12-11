// CVE-2026-142748 (NemesIIS) mitigation for an existing Azure Front Door WAF policy.
//
// Use scripts/Deploy-WafCveRule.ps1 for writes; it captures the preflight ETag and passes expectedEtag.
// The live `reference(..., 'Full').etag` lookup is unverified against ARM; test it in non-production before relying on it.
// Bicep cannot send If-Match, so a write after comparison can still race. Coordinate a single writer.
// Run scripts/Invoke-WafPreflight.ps1 first to review and export the policy snapshot.

targetScope = 'resourceGroup'

@description('Name of the existing Front Door WAF policy in this resource group.')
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

@description('Auto selects the Classic rule for Classic_AzureFrontDoor policies and the Standard/Premium rule otherwise.')
@allowed([
  'Auto'
  'StandardPremium'
  'Classic'
])
param ruleVariant string = 'Auto'

@description('Custom rule name. Alphanumeric only. Microsoft\'s post names the Standard/Premium rule CVE2028142748, which is a typo; this pack uses CVE2026142748.')
param ruleName string = 'CVE2026142748'

@description('Custom rule priority. 0 uses the Microsoft default (17 Standard/Premium, 15 Classic). Must not clash with an existing rule.')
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
resource existingPolicy 'Microsoft.Network/FrontDoorWebApplicationFirewallPolicies@2026-04-01' existing = {
  name: policyName
}

module update 'modules/frontdoor-waf-policy.bicep' = {
  name: 'cve2026142748-afd-${uniqueString(policyName, operation)}'
  params: {
    policyName: policyName
    location: existingPolicy.location
    sku: existingPolicy.sku
    tags: existingPolicy.?tags ?? {}
    existingProperties: existingPolicy.properties
    expectedEtag: expectedEtag
    currentEtag: reference(existingPolicy.id, '2026-04-01', 'Full').etag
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
