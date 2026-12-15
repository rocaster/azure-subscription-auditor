# Best-practice checks: required tags, Azure Advisor recommendations, VM backup, leftover NICs.

# Resource types that do not support tags or are created by the platform.
$script:TagExcludedTypes = @(
    'microsoft.compute/virtualmachines/extensions',
    'microsoft.network/networkwatchers',
    'microsoft.network/networkwatchers/flowlogs',
    'microsoft.alertsmanagement/smartdetectoralertrules',
    'microsoft.insights/activitylogalerts',
    'microsoft.security/automations',
    'microsoft.compute/restorepointcollections'
)

function Get-MissingTags {
    <#
    .SYNOPSIS
        Returns the required tag names that are absent or empty (case-insensitive) in $Tags.
    #>
    param($Tags, [string[]]$RequiredTags)
    $present = @{}
    if ($Tags) {
        $pairs = if ($Tags -is [System.Collections.IDictionary]) { $Tags.GetEnumerator() } else { $Tags.PSObject.Properties }
        foreach ($t in $pairs) {
            $name = if ($t.PSObject.Properties['Key']) { $t.Key } else { $t.Name }
            if (-not [string]::IsNullOrWhiteSpace([string]$t.Value)) { $present[$name.ToLowerInvariant()] = $true }
        }
    }
    return @($RequiredTags | Where-Object { -not $present.ContainsKey($_.ToLowerInvariant()) })
}

function ConvertTo-AuditSeverity {
    param([string]$AdvisorImpact)
    switch ($AdvisorImpact) {
        'High' { 'High' }
        'Medium' { 'Medium' }
        default { 'Low' }
    }
}

function Get-BestPracticeFindings {
    param(
        [Parameter(Mandatory)][string[]]$Subscription,
        [string[]]$RequiredTags = @(),
        [switch]$SkipTags,
        [string]$Currency
    )

    # --- Required tags on resource groups and resources ---
    if (-not $SkipTags -and $RequiredTags.Count -gt 0) {
        $excluded = ($script:TagExcludedTypes | ForEach-Object { "'$_'" }) -join ', '
        $groups = Invoke-AuditGraphQuery -Subscription $Subscription -Query @"
resourcecontainers
| where type =~ 'microsoft.resources/subscriptions/resourcegroups'
| project id, name, type, resourceGroup = name, subscriptionId, tags
"@
        $resources = Invoke-AuditGraphQuery -Subscription $Subscription -Query @"
resources
| where type !in~ ($excluded)
| project id, name, type, resourceGroup, subscriptionId, tags
"@
        $taggable = @($groups) + @($resources)
        foreach ($r in $taggable) {
            $missing = Get-MissingTags -Tags $r.tags -RequiredTags $RequiredTags
            if ($missing.Count -eq 0) { continue }
            $isGroup = $r.type -ieq 'microsoft.resources/subscriptions/resourcegroups'
            New-AuditFinding -Category 'Best practices' -Severity 'Low' -Rule 'BP-001' `
                -Title 'Missing required tags' -ResourceName $r.name -ResourceType ($isGroup ? 'Resource group' : $r.type) `
                -ResourceGroup $r.resourceGroup -SubscriptionId $r.subscriptionId -ResourceId $r.id `
                -Detail "Missing: $($missing -join ', ')." `
                -Recommendation 'Add the tags, and enforce them with the Azure Policy "Require a tag on resources" or "Inherit a tag from the resource group".'
        }
    }

    # --- Azure Advisor recommendations ---
    $advisor = Invoke-AuditGraphQuery -Subscription $Subscription -Query @"
advisorresources
| where type =~ 'microsoft.advisor/recommendations'
| extend category = tostring(properties.category), impact = tostring(properties.impact),
         problem = tostring(properties.shortDescription.problem),
         solution = tostring(properties.shortDescription.solution),
         impactedType = tostring(properties.impactedField),
         impactedName = tostring(properties.impactedValue),
         resourceId = tostring(properties.resourceMetadata.resourceId),
         savings = todouble(properties.extendedProperties.savingsAmount),
         annualSavings = todouble(properties.extendedProperties.annualSavingsAmount),
         savingsCurrency = tostring(properties.extendedProperties.savingsCurrency)
| project id, subscriptionId, category, impact, problem, solution, impactedType, impactedName,
          resourceId, savings, annualSavings, savingsCurrency
"@
    foreach ($a in $advisor) {
        $category = switch ($a.category) {
            'Cost' { 'Cost' }
            'Security' { 'Security' }
            default { 'Best practices' }
        }
        $monthly = $null
        if ($a.annualSavings) { $monthly = [double]$a.annualSavings / 12 }
        elseif ($a.savings) { $monthly = [double]$a.savings }
        $detail = "Azure Advisor ($($a.category), impact $($a.impact)): $($a.problem)"
        New-AuditFinding -Category $category -Severity (ConvertTo-AuditSeverity $a.impact) -Rule 'ADV-001' `
            -Title $a.problem -ResourceName ($a.impactedName ?? (Get-ResourceNameFromId $a.resourceId)) `
            -ResourceType $a.impactedType -ResourceGroup (Get-ResourceGroupFromId $a.resourceId) `
            -SubscriptionId $a.subscriptionId -ResourceId $a.resourceId -Detail $detail `
            -Recommendation ($a.solution ? $a.solution : 'See the recommendation in Azure Advisor.') `
            -MonthlyCost $monthly -Currency ($a.savingsCurrency ? $a.savingsCurrency : $Currency)
    }

    # --- VMs without Azure Backup ---
    $vms = Invoke-AuditGraphQuery -Subscription $Subscription -Query @"
resources
| where type =~ 'microsoft.compute/virtualmachines'
| project id, name, resourceGroup, subscriptionId, location
"@
    if ($vms.Count -gt 0) {
        $protected = Invoke-AuditGraphQuery -Subscription $Subscription -Query @"
recoveryservicesresources
| where type =~ 'microsoft.recoveryservices/vaults/backupfabrics/protectioncontainers/protecteditems'
| extend vmId = tolower(coalesce(tostring(properties.sourceResourceId), tostring(properties.dataSourceInfo.resourceID)))
| where isnotempty(vmId)
| project vmId
"@
        $protectedIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($p in $protected) { [void]$protectedIds.Add($p.vmId) }
        foreach ($vm in $vms) {
            if ($protectedIds.Contains($vm.id)) { continue }
            New-AuditFinding -Category 'Best practices' -Severity 'Medium' -Rule 'BP-002' `
                -Title 'VM without Azure Backup' -ResourceName $vm.name -ResourceType 'Virtual machine' `
                -ResourceGroup $vm.resourceGroup -SubscriptionId $vm.subscriptionId -ResourceId $vm.id `
                -Detail 'No Recovery Services vault protects this VM.' `
                -Recommendation 'Enable Azure Backup with a daily policy, or document why the VM does not need one (for example, stateless and rebuilt from code).'
        }
    }

    # --- Network interfaces not attached to anything ---
    $nics = Invoke-AuditGraphQuery -Subscription $Subscription -Query @"
resources
| where type =~ 'microsoft.network/networkinterfaces'
| where isnull(properties.virtualMachine) and isnull(properties.privateEndpoint) and isnull(properties.privateLinkService)
| project id, name, resourceGroup, subscriptionId
"@
    foreach ($n in $nics) {
        New-AuditFinding -Category 'Best practices' -Severity 'Low' -Rule 'BP-003' `
            -Title 'Orphaned network interface' -ResourceName $n.name -ResourceType 'Network interface' `
            -ResourceGroup $n.resourceGroup -SubscriptionId $n.subscriptionId -ResourceId $n.id `
            -Detail 'Not attached to a VM or private endpoint. No direct cost, but it keeps private IPs reserved and clutters the subscription.' `
            -Recommendation 'Delete the NIC if it is left over from a deleted VM.'
    }
}
