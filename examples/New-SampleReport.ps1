#Requires -Version 7.2
<#
.SYNOPSIS
    Builds a report from fictional sample data, without connecting to Azure.
    Useful to preview the report layout or to show a prospect what they will receive.
#>
param([string]$OutputPath = (Join-Path $PWD 'reports'))

$root = Split-Path $PSScriptRoot -Parent
foreach ($file in 'Helpers', 'Report') { . (Join-Path $root "src/$file.ps1") }

$sub = '11111111-2222-3333-4444-555555555555'
$rg = "/subscriptions/$sub/resourceGroups"
$findings = @(
    New-AuditFinding -Category Cost -Severity High -Rule COST-003 -Title 'VM stopped but not deallocated' -ResourceName 'vm-erp-old' -ResourceType 'Virtual machine' -ResourceGroup 'rg-erp' -SubscriptionId $sub -ResourceId "$rg/rg-erp/providers/Microsoft.Compute/virtualMachines/vm-erp-old" -Detail 'Size Standard_D4s_v5. Shut down from inside the OS, so compute is still billed.' -Recommendation 'Stop the VM from the portal / Stop-AzVM (deallocate), or delete it if it is no longer needed.' -MonthlyCost 812.40 -Currency BRL
    New-AuditFinding -Category Cost -Severity Medium -Rule COST-001 -Title 'Unattached managed disk' -ResourceName 'vm-test_OsDisk_1' -ResourceType 'Disk' -ResourceGroup 'rg-test' -SubscriptionId $sub -Detail '128 GB, SKU Premium_LRS. Not attached to any VM but still billed.' -Recommendation 'Confirm the data is not needed, then delete the disk.' -MonthlyCost 104.90 -Currency BRL
    New-AuditFinding -Category Cost -Severity Medium -Rule COST-002 -Title 'Unused public IP address' -ResourceName 'pip-old-vpn' -ResourceType 'Public IP' -ResourceGroup 'rg-network' -SubscriptionId $sub -Detail 'SKU Standard, Static 20.10.30.40.' -Recommendation 'Delete the public IP if it is not reserved for a planned use.' -MonthlyCost 18.25 -Currency BRL
    New-AuditFinding -Category Cost -Severity Medium -Rule COST-006 -Title 'Empty App Service Plan' -ResourceName 'asp-staging' -ResourceType 'App Service Plan' -ResourceGroup 'rg-web' -SubscriptionId $sub -Detail 'Tier PremiumV3 (P1v3) with no apps.' -Recommendation 'Delete the plan.' -MonthlyCost 640.00 -Currency BRL
    New-AuditFinding -Category Cost -Severity Low -Rule COST-005 -Title 'Snapshot older than 90 days' -ResourceName 'snap-before-upgrade' -ResourceType 'Snapshot' -ResourceGroup 'rg-erp' -SubscriptionId $sub -Detail '256 GB, 410 days old.' -Recommendation 'Delete it if it is not part of a retention policy.' -MonthlyCost 31.10 -Currency BRL
    New-AuditFinding -Category Cost -Severity Medium -Rule ADV-001 -Title 'Right-size or shutdown underutilized virtual machines' -ResourceName 'vm-app01' -ResourceType 'Microsoft.Compute/virtualMachines' -ResourceGroup 'rg-app' -SubscriptionId $sub -Detail 'Azure Advisor (Cost, impact Medium).' -Recommendation 'Resize to Standard_B2ms.' -MonthlyCost 210.00 -Currency BRL
    New-AuditFinding -Category Security -Severity Critical -Rule SEC-001 -Title 'NSG allows 3389 (RDP) from the internet' -ResourceName 'nsg-vm-erp / AllowRDP' -ResourceType 'Network security group' -ResourceGroup 'rg-erp' -SubscriptionId $sub -Detail "Rule 'AllowRDP' (priority 300, protocol TCP) allows inbound traffic from any source." -Recommendation 'Restrict the source to known IPs, or use Azure Bastion or Just-in-time VM access.'
    New-AuditFinding -Category Security -Severity High -Rule SEC-002 -Title 'Secrets stored in App Settings instead of Key Vault' -ResourceName 'app-portal' -ResourceType 'App Service' -ResourceGroup 'rg-web' -SubscriptionId $sub -Detail "Plain-text values found in: App Setting 'SMTP_PASSWORD', connection string 'DefaultConnection'." -Recommendation 'Move each secret to Azure Key Vault and use Key Vault references. Rotate the exposed secrets.'
    New-AuditFinding -Category Security -Severity High -Rule SEC-003 -Title 'Storage allows anonymous blob access' -ResourceName 'stportalfiles' -ResourceType 'Storage account' -ResourceGroup 'rg-web' -SubscriptionId $sub -Detail 'allowBlobPublicAccess is enabled.' -Recommendation 'Disable "Allow Blob anonymous access".'
    New-AuditFinding -Category Security -Severity Medium -Rule SEC-007 -Title 'Key Vault without purge protection' -ResourceName 'kv-portal' -ResourceType 'Key Vault' -ResourceGroup 'rg-web' -SubscriptionId $sub -Detail 'Deleted secrets can be purged permanently.' -Recommendation 'Enable purge protection.'
    New-AuditFinding -Category 'Best practices' -Severity Medium -Rule BP-002 -Title 'VM without Azure Backup' -ResourceName 'vm-app01' -ResourceType 'Virtual machine' -ResourceGroup 'rg-app' -SubscriptionId $sub -Detail 'No Recovery Services vault protects this VM.' -Recommendation 'Enable Azure Backup with a daily policy.'
    New-AuditFinding -Category 'Best practices' -Severity Low -Rule BP-001 -Title 'Missing required tags' -ResourceName 'rg-test' -ResourceType 'Resource group' -ResourceGroup 'rg-test' -SubscriptionId $sub -Detail 'Missing: owner, environment.' -Recommendation 'Add the tags and enforce them with Azure Policy.'
)

$costData = @([pscustomobject]@{
    SubscriptionId = $sub; Currency = 'BRL'; MonthToDate = 6420.55; ByResource = @{}
    ByGroup = @(
        [pscustomobject]@{ SubscriptionId = $sub; ResourceGroup = 'rg-erp'; MonthToDate = 2890.10; Currency = 'BRL' }
        [pscustomobject]@{ SubscriptionId = $sub; ResourceGroup = 'rg-web'; MonthToDate = 1850.35; Currency = 'BRL' }
        [pscustomobject]@{ SubscriptionId = $sub; ResourceGroup = 'rg-app'; MonthToDate = 1120.00; Currency = 'BRL' }
        [pscustomobject]@{ SubscriptionId = $sub; ResourceGroup = 'rg-network'; MonthToDate = 410.60; Currency = 'BRL' }
        [pscustomobject]@{ SubscriptionId = $sub; ResourceGroup = 'rg-test'; MonthToDate = 149.50; Currency = 'BRL' }
    )
})

$out = Export-AuditReport -Findings $findings -CostData $costData `
    -Subscriptions @([pscustomobject]@{ Id = $sub; Name = 'Sample subscription' }) `
    -OutputFolder (Join-Path $OutputPath 'audit-sample') -ClientName 'Sample client (fictional data)' `
    -Notes @('This report was generated from fictional sample data.')
Write-Host "Sample report: $($out.Html)"
