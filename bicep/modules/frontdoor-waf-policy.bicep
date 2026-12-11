// Rewrites an existing Azure Front Door WAF policy with the CVE-2026-142748 (NemesIIS) custom rule.
// Uses the latest stable API and carries forward properties returned by that API. The provider receives a full update.
// The code fails if the received ETags differ, but the root template's live ARM reference is unverified. This is not atomic.
// Earlier versions of the CVE rule (any custom rule whose name contains '142748') are replaced in place.

@description('Name of the existing Front Door WAF policy.')
param policyName string

@description('Location of the existing policy (always Global for Front Door).')
param location string

@description('SKU of the existing policy, read from the live resource.')
param sku object

@description('Tags of the existing policy, read from the live resource.')
param tags object

@description('Properties of the existing policy, read from the live resource.')
param existingProperties object

@description('ETag captured by preflight.')
@minLength(1)
param expectedEtag string

@description('ETag of the existing policy read at deployment evaluation.')
param currentEtag string

@description('Apply adds or replaces the CVE rule. Remove deletes it and changes nothing else.')
@allowed([
  'Apply'
  'Remove'
])
param operation string

@description('Auto selects the Classic rule for Classic_AzureFrontDoor policies and the Standard/Premium rule otherwise.')
@allowed([
  'Auto'
  'StandardPremium'
  'Classic'
])
param ruleVariant string

@description('Custom rule name. Alphanumeric only.')
param ruleName string

@description('Custom rule priority. 0 uses the Microsoft default for the variant (17 Standard/Premium, 15 Classic).')
param priority int

@description('Rule action. Microsoft guidance is Block. Log is for a short detection-only window.')
@allowed([
  'Block'
  'Log'
])
param action string

@description('Set the policy to Prevention mode. Changes enforcement for managed rules too.')
param setPreventionMode bool

// Microsoft rule definitions, Azure Network Security Blog v4.0 (10 Dec 2026), loaded verbatim.
var msftStandardPremium = loadJsonContent('../../rules/afd-std-premium.json')
var msftClassic = loadJsonContent('../../rules/afd-classic.json')

var isClassic = ruleVariant == 'Classic' || (ruleVariant == 'Auto' && sku.name == 'Classic_AzureFrontDoor')
var baseRule = isClassic ? msftClassic : msftStandardPremium
var effectivePriority = priority > 0 ? priority : baseRule.priority

var cveRule = union(baseRule, {
  name: ruleName
  priority: effectivePriority
  action: action
  enabledState: 'Enabled'
})

var existingRules = existingProperties.?customRules.?rules ?? []
var otherRules = filter(existingRules, r => !contains(string(r.name), '142748'))
var newRules = operation == 'Apply' ? concat(otherRules, [cveRule]) : otherRules

var excludedKeys = [
  'provisioningState'
  'resourceState'
  'frontendEndpointLinks'
  'routingRuleLinks'
  'securityPolicyLinks'
  'customRules'
  'policySettings'
]
var carriedProperties = toObject(
  filter(items(existingProperties), i => !contains(excludedKeys, i.key)),
  i => i.key,
  i => i.value
)

var currentSettings = existingProperties.?policySettings ?? {}
var newSettings = setPreventionMode ? union(currentSettings, { mode: 'Prevention' }) : currentSettings
var etagMatches = !empty(expectedEtag) && !empty(currentEtag) && expectedEtag == currentEtag
var updatedProperties = etagMatches ? union(carriedProperties, {
  policySettings: newSettings
  customRules: {
    rules: newRules
  }
}) : fail('WAF policy ETag changed since preflight or is unavailable. No update sent; rerun preflight and review the change.')

resource policy 'Microsoft.Network/FrontDoorWebApplicationFirewallPolicies@2026-04-01' = {
  name: policyName
  location: location
  sku: sku
  tags: tags
  properties: updatedProperties
}

output ruleVariantApplied string = operation == 'Apply' ? (isClassic ? 'Classic' : 'StandardPremium') : 'Removed'
output rulePriority int = effectivePriority
output policyMode string = newSettings.?mode ?? 'unknown'
output customRuleCount int = length(newRules)
