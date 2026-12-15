# Cost Management data and idle-resource checks.

function ConvertFrom-CostQueryRows {
    param([Parameter(Mandatory)]$Properties)
    $columns = @($Properties.columns | ForEach-Object { $_.name })
    foreach ($row in @($Properties.rows)) {
        $item = [ordered]@{}
        for ($i = 0; $i -lt $columns.Count; $i++) { $item[$columns[$i]] = $row[$i] }
        [pscustomobject]$item
    }
}

function Invoke-CostQuery {
    <#
    .SYNOPSIS
        Runs a Cost Management query at subscription scope and returns every row (follows nextLink).
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][hashtable]$Body
    )
    $uri = "$(Get-ArmBaseUrl)/subscriptions/$SubscriptionId/providers/Microsoft.CostManagement/query?api-version=2023-11-01"
    $rows = [System.Collections.Generic.List[object]]::new()
    while ($uri) {
        $response = Invoke-AuditArmRequest -Uri $uri -Method POST -Body $Body
        if ([int]$response.StatusCode -ne 200) {
            $message = try { ($response.Content | ConvertFrom-Json).error.message } catch { $response.Content }
            throw "Cost Management query failed (HTTP $($response.StatusCode)): $message"
        }
        $json = $response.Content | ConvertFrom-Json
        foreach ($r in ConvertFrom-CostQueryRows -Properties $json.properties) { $rows.Add($r) }
        $uri = $json.properties.nextLink
    }
    return , $rows
}

function Get-CostValue {
    param($Row)
    foreach ($name in 'PreTaxCost', 'Cost', 'CostUSD') {
        if ($Row.PSObject.Properties[$name]) { return [double]$Row.$name }
    }
    return 0
}

function Get-AuditCostData {
    <#
    .SYNOPSIS
        Collects month-to-date cost per resource group and last-30-days cost per resource.
        The per-resource cost is what the report uses as the "monthly cost" of an idle resource.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId)

    $aggregation = @{ totalCost = @{ name = 'PreTaxCost'; function = 'Sum' } }

    $byGroupRows = Invoke-CostQuery -SubscriptionId $SubscriptionId -Body @{
        type      = 'ActualCost'
        timeframe = 'MonthToDate'
        dataset   = @{
            granularity = 'None'
            aggregation = $aggregation
            grouping    = @(@{ type = 'Dimension'; name = 'ResourceGroupName' })
        }
    }

    $to = (Get-Date).ToUniversalTime().Date
    $from = $to.AddDays(-30)
    $byResourceRows = Invoke-CostQuery -SubscriptionId $SubscriptionId -Body @{
        type       = 'ActualCost'
        timeframe  = 'Custom'
        timePeriod = @{ from = $from.ToString('yyyy-MM-ddT00:00:00Z'); to = $to.AddSeconds(-1).ToString('yyyy-MM-ddTHH:mm:ssZ') }
        dataset    = @{
            granularity = 'None'
            aggregation = $aggregation
            grouping    = @(@{ type = 'Dimension'; name = 'ResourceId' })
        }
    }

    $currency = ((@($byGroupRows) + @($byResourceRows)) | Where-Object { $_.Currency } | Select-Object -First 1).Currency

    $byGroup = foreach ($row in $byGroupRows) {
        [pscustomobject]@{
            SubscriptionId = $SubscriptionId
            ResourceGroup  = if ($row.ResourceGroupName) { $row.ResourceGroupName } else { '(no resource group)' }
            MonthToDate    = [math]::Round((Get-CostValue $row), 2)
            Currency       = $row.Currency
        }
    }

    $byResource = @{}
    foreach ($row in $byResourceRows) {
        if (-not $row.ResourceId) { continue }
        $key = ([string]$row.ResourceId).ToLowerInvariant()
        $byResource[$key] = ($byResource[$key] ?? 0) + (Get-CostValue $row)
    }

    [pscustomobject]@{
        SubscriptionId = $SubscriptionId
        Currency       = $currency
        ByGroup        = @($byGroup | Sort-Object MonthToDate -Descending)
        ByResource     = $byResource
        MonthToDate    = [math]::Round((($byGroup | Measure-Object MonthToDate -Sum).Sum ?? 0), 2)
    }
}

function Get-ResourceMonthlyCost {
    param([hashtable]$CostIndex, [string]$ResourceId)
    if (-not $CostIndex -or -not $ResourceId) { return $null }
    $value = $CostIndex[$ResourceId.ToLowerInvariant()]
    if ($null -eq $value) { return $null }
    return [double]$value
}

function Get-CostFindings {
    <#
    .SYNOPSIS
        Finds resources that keep billing while doing nothing useful.
    #>
    param(
        [Parameter(Mandatory)][string[]]$Subscription,
        [hashtable]$CostIndex,
        [string]$Currency,
        [int]$SnapshotAgeDays = 90
    )

    $costArgs = { param($id) @{ MonthlyCost = (Get-ResourceMonthlyCost -CostIndex $CostIndex -ResourceId $id); Currency = $Currency } }

    # Unattached managed disks
    $disks = Invoke-AuditGraphQuery -Subscription $Subscription -Query @"
resources
| where type =~ 'microsoft.compute/disks'
| where tostring(properties.diskState) =~ 'Unattached'
| project id, name, resourceGroup, subscriptionId, location, sku = tostring(sku.name),
          sizeGb = toint(properties.diskSizeGB), timeCreated = tostring(properties.timeCreated)
"@
    foreach ($d in $disks) {
        $c = & $costArgs $d.id
        New-AuditFinding -Category 'Cost' -Severity 'Medium' -Rule 'COST-001' `
            -Title 'Unattached managed disk' -ResourceName $d.name -ResourceType 'Disk' `
            -ResourceGroup $d.resourceGroup -SubscriptionId $d.subscriptionId -ResourceId $d.id `
            -Detail "$($d.sizeGb) GB, SKU $($d.sku), created $($d.timeCreated). Not attached to any VM but still billed." `
            -Recommendation 'Confirm the data is not needed (or take a snapshot / move it to cheaper storage), then delete the disk.' `
            @c
    }

    # Public IPs not associated with anything
    $ips = Invoke-AuditGraphQuery -Subscription $Subscription -Query @"
resources
| where type =~ 'microsoft.network/publicipaddresses'
| where isnull(properties.ipConfiguration) and isnull(properties.natGateway)
| project id, name, resourceGroup, subscriptionId, location, sku = tostring(sku.name),
          allocation = tostring(properties.publicIPAllocationMethod), ip = tostring(properties.ipAddress)
"@
    foreach ($ip in $ips) {
        $billed = -not ($ip.sku -eq 'Basic' -and $ip.allocation -eq 'Dynamic')
        $c = & $costArgs $ip.id
        New-AuditFinding -Category 'Cost' -Severity ($billed ? 'Medium' : 'Low') -Rule 'COST-002' `
            -Title 'Unused public IP address' -ResourceName $ip.name -ResourceType 'Public IP' `
            -ResourceGroup $ip.resourceGroup -SubscriptionId $ip.subscriptionId -ResourceId $ip.id `
            -Detail "SKU $($ip.sku), $($ip.allocation) $($ip.ip). Not associated with a NIC, load balancer or NAT gateway." `
            -Recommendation 'Delete the public IP if it is not reserved for a planned use (check DNS records that point to it first).' `
            @c
    }

    # VMs stopped from the OS (still billed) or deallocated (disks still billed)
    $vms = Invoke-AuditGraphQuery -Subscription $Subscription -Query @"
resources
| where type =~ 'microsoft.compute/virtualmachines'
| extend powerState = tostring(properties.extended.instanceView.powerState.code)
| where powerState in~ ('PowerState/stopped', 'PowerState/deallocated')
| project id, name, resourceGroup, subscriptionId, location, powerState,
          vmSize = tostring(properties.hardwareProfile.vmSize)
"@
    if ($vms.Count -gt 0) {
        $attached = Invoke-AuditGraphQuery -Subscription $Subscription -Query @"
resources
| where type =~ 'microsoft.compute/disks' and isnotempty(managedBy)
| project id, vmId = tolower(tostring(managedBy))
"@
        $disksByVm = $attached | Group-Object vmId -AsHashTable -AsString
    }
    foreach ($vm in $vms) {
        if ($vm.powerState -ieq 'PowerState/stopped') {
            $c = & $costArgs $vm.id
            New-AuditFinding -Category 'Cost' -Severity 'High' -Rule 'COST-003' `
                -Title 'VM stopped but not deallocated' -ResourceName $vm.name -ResourceType 'Virtual machine' `
                -ResourceGroup $vm.resourceGroup -SubscriptionId $vm.subscriptionId -ResourceId $vm.id `
                -Detail "Size $($vm.vmSize). Shut down from inside the OS, so compute is still billed." `
                -Recommendation 'Stop the VM from the portal / Stop-AzVM (deallocate), or delete it if it is no longer needed. Consider an auto-shutdown schedule.' `
                @c
        } else {
            $diskCost = $null
            $vmDisks = if ($disksByVm) { $disksByVm[$vm.id.ToLowerInvariant()] } else { $null }
            foreach ($disk in @($vmDisks)) {
                $value = Get-ResourceMonthlyCost -CostIndex $CostIndex -ResourceId $disk.id
                if ($null -ne $value) { $diskCost = ($diskCost ?? 0) + $value }
            }
            New-AuditFinding -Category 'Cost' -Severity 'Low' -Rule 'COST-004' `
                -Title 'VM deallocated (disks still billed)' -ResourceName $vm.name -ResourceType 'Virtual machine' `
                -ResourceGroup $vm.resourceGroup -SubscriptionId $vm.subscriptionId -ResourceId $vm.id `
                -Detail "Size $($vm.vmSize). Compute is not billed, but its $(@($vmDisks).Count) disk(s) are." `
                -Recommendation 'If the VM is retired, delete it together with its disks and NIC. If it is kept, consider downgrading disks to Standard HDD.' `
                -MonthlyCost $diskCost -Currency $Currency
        }
    }

    # Old snapshots
    $snapshots = Invoke-AuditGraphQuery -Subscription $Subscription -Query @"
resources
| where type =~ 'microsoft.compute/snapshots'
| extend created = todatetime(properties.timeCreated)
| where created < ago($($SnapshotAgeDays)d)
| project id, name, resourceGroup, subscriptionId, location, created, sizeGb = toint(properties.diskSizeGB)
"@
    foreach ($s in $snapshots) {
        $age = [int]((Get-Date) - [datetime]$s.created).TotalDays
        $c = & $costArgs $s.id
        New-AuditFinding -Category 'Cost' -Severity 'Low' -Rule 'COST-005' `
            -Title "Snapshot older than $SnapshotAgeDays days" -ResourceName $s.name -ResourceType 'Snapshot' `
            -ResourceGroup $s.resourceGroup -SubscriptionId $s.subscriptionId -ResourceId $s.id `
            -Detail "$($s.sizeGb) GB, $age days old." `
            -Recommendation 'Delete it if it is not part of a retention policy. Use Azure Backup for scheduled restore points instead of manual snapshots.' `
            @c
    }

    # App Service Plans with no apps
    $plans = Invoke-AuditGraphQuery -Subscription $Subscription -Query @"
resources
| where type =~ 'microsoft.web/serverfarms'
| where toint(properties.numberOfSites) == 0
| where tostring(sku.tier) !in~ ('Free', 'Shared', 'Dynamic', 'FlexConsumption')
| project id, name, resourceGroup, subscriptionId, location, tier = tostring(sku.tier), skuName = tostring(sku.name)
"@
    foreach ($p in $plans) {
        $c = & $costArgs $p.id
        New-AuditFinding -Category 'Cost' -Severity 'Medium' -Rule 'COST-006' `
            -Title 'Empty App Service Plan' -ResourceName $p.name -ResourceType 'App Service Plan' `
            -ResourceGroup $p.resourceGroup -SubscriptionId $p.subscriptionId -ResourceId $p.id `
            -Detail "Tier $($p.tier) ($($p.skuName)) with no apps, billed for its instances anyway." `
            -Recommendation 'Delete the plan, or move apps from another plan into it and remove the other one.' `
            @c
    }
}
