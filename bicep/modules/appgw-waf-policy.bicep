// Rewrites an existing Application Gateway WAF policy with the CVE-2026-142748 (NemesIIS) custom rule.
// Uses the latest stable API and carries forward properties returned by that API. The provider receives a full update.
// The code fails if the received ETags differ, but the root template's live ARM reference is unverified. This is not atomic.
// Earlier versions of the CVE rule (any custom rule whose name contains '142748') are replaced in place.

@description('Name of the existing Application Gateway WAF policy.')
param policyName string

@description('Location of the existing policy.')
param location string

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

@description('Auto selects the CRS 3.2 / DRS rule when the policy runs OWASP 3.2 or Microsoft_DefaultRuleSet, and the CRS 3.1 rule otherwise.')
@allowed([
  'Auto'
  'Crs32Drs'
  'Crs31'
])
param ruleVariant string

@description('Custom rule name.')
param ruleName string

@description('Custom rule priority. 0 uses the Microsoft default for the variant (9 CRS 3.2/DRS, 6 CRS 3.1).')
param priority int

@description('Rule action. Microsoft guidance is Block.')
@allowed([
  'Block'
  'Log'
])
param action string

@description('Set the policy to Prevention mode. Changes enforcement for managed rules too.')
param setPreventionMode bool

// Microsoft rule definitions, Azure Network Security Blog v4.0 (10 Dec 2026), loaded verbatim.
var msftCrs32Drs = loadJsonContent('../../rules/agw-crs32-drs.json')
var msftCrs31 = loadJsonContent('../../rules/agw-crs31.json')

var managedRuleSets = existingProperties.?managedRules.?managedRuleSets ?? []
var modernRuleSets = filter(
  managedRuleSets,
  s => s.ruleSetType == 'Microsoft_DefaultRuleSet' || (s.ruleSetType == 'OWASP' && s.ruleSetVersion == '3.2')
)
var useCrs32 = ruleVariant == 'Crs32Drs' || (ruleVariant == 'Auto' && length(modernRuleSets) > 0)
var baseRule = useCrs32 ? msftCrs32Drs : msftCrs31
var effectivePriority = priority > 0 ? priority : baseRule.priority

var cveRule = union(baseRule, {
  name: ruleName
  priority: effectivePriority
  action: action
  state: 'Enabled'
})

var existingRules = existingProperties.?customRules ?? []
var otherRules = filter(existingRules, r => !contains(string(r.name), '142748'))
var newRules = operation == 'Apply' ? concat(otherRules, [cveRule]) : otherRules

var excludedKeys = [
  'provisioningState'
  'resourceState'
  'applicationGateways'
  'applicationGatewayForContainers'
  'httpListeners'
  'pathBasedRules'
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
  customRules: newRules
}) : fail('WAF policy ETag changed since preflight or is unavailable. No update sent; rerun preflight and review the change.')

resource policy 'Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies@2026-05-01' = {
  name: policyName
  location: location
  tags: tags
  properties: updatedProperties
}

output ruleVariantApplied string = operation == 'Apply' ? (useCrs32 ? 'Crs32Drs' : 'Crs31') : 'Removed'
output rulePriority int = effectivePriority
output policyMode string = newSettings.?mode ?? 'unknown'
output customRuleCount int = length(newRules)
