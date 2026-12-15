# Smoke tests for the checks with Azure calls replaced by fake data (no Azure connection needed).
BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    foreach ($file in 'Helpers', 'Cost', 'Security', 'BestPractices', 'Report') { . (Join-Path $root "src/$file.ps1") }

    # Stubs so the tests run without the Az modules installed.
    function Search-AzGraph { param($Query, $Subscription, $First, $SkipToken) }
    function Invoke-AzRestMethod { param($Uri, $Method, $Payload) }
    function Get-AzContext { [pscustomobject]@{ Environment = [pscustomobject]@{ ResourceManagerUrl = 'https://management.azure.com/' } } }

    $script:sub = 'sub-1'
    $script:rgId = '/subscriptions/sub-1/resourceGroups/rg1/providers'
}

Describe 'Get-CostFindings' {
    BeforeAll {
        Mock Search-AzGraph {
            switch -Regex ($Query) {
                "diskState\) =~ 'Unattached'" { @([pscustomobject]@{ id = "$rgId/Microsoft.Compute/disks/d1"; name = 'd1'; resourceGroup = 'rg1'; subscriptionId = 'sub-1'; sku = 'Premium_LRS'; sizeGb = 128; timeCreated = '2025-01-01' }) }
                'publicipaddresses' { @([pscustomobject]@{ id = "$rgId/Microsoft.Network/publicIPAddresses/ip1"; name = 'ip1'; resourceGroup = 'rg1'; subscriptionId = 'sub-1'; sku = 'Standard'; allocation = 'Static'; ip = '1.2.3.4' }) }
                'powerState in~' {
                    @([pscustomobject]@{ id = "$rgId/Microsoft.Compute/virtualMachines/vmStopped"; name = 'vmStopped'; resourceGroup = 'rg1'; subscriptionId = 'sub-1'; powerState = 'PowerState/stopped'; vmSize = 'D2' },
                      [pscustomobject]@{ id = "$rgId/Microsoft.Compute/virtualMachines/vmDealloc"; name = 'vmDealloc'; resourceGroup = 'rg1'; subscriptionId = 'sub-1'; powerState = 'PowerState/deallocated'; vmSize = 'D2' })
                }
                'isnotempty\(managedBy\)' { @([pscustomobject]@{ id = "$rgId/Microsoft.Compute/disks/os2"; vmId = "$rgId/Microsoft.Compute/virtualMachines/vmDealloc".ToLower() }) }
                'snapshots' { @([pscustomobject]@{ id = "$rgId/Microsoft.Compute/snapshots/s1"; name = 's1'; resourceGroup = 'rg1'; subscriptionId = 'sub-1'; created = (Get-Date).AddDays(-200); sizeGb = 64 }) }
                'serverfarms' { @([pscustomobject]@{ id = "$rgId/Microsoft.Web/serverfarms/asp1"; name = 'asp1'; resourceGroup = 'rg1'; subscriptionId = 'sub-1'; tier = 'PremiumV3'; skuName = 'P1v3' }) }
            }
        }
        $index = @{
            "$rgId/Microsoft.Compute/disks/d1".ToLower() = 50.0
            "$rgId/Microsoft.Compute/virtualMachines/vmStopped".ToLower() = 300.0
            "$rgId/Microsoft.Compute/disks/os2".ToLower() = 20.0
        }
        $script:found = @(Get-CostFindings -Subscription 'sub-1' -CostIndex $index -Currency 'BRL')
    }
    It 'returns one finding per idle resource' { $found.Count | Should -Be 6 }
    It 'attaches 30-day cost to the disk' { ($found | Where-Object Rule -eq 'COST-001').MonthlyCost | Should -Be 50 }
    It 'flags the stopped VM as High with its cost' {
        $f = $found | Where-Object Rule -eq 'COST-003'
        $f.Severity | Should -Be 'High'; $f.MonthlyCost | Should -Be 300
    }
    It 'sums the disks of a deallocated VM' { ($found | Where-Object Rule -eq 'COST-004').MonthlyCost | Should -Be 20 }
    It 'leaves cost empty when unknown' { ($found | Where-Object Rule -eq 'COST-006').MonthlyCost | Should -BeNullOrEmpty }
}

Describe 'Get-SecurityFindings' {
    BeforeAll {
        Mock Search-AzGraph {
            switch -Regex ($Query) {
                'networksecuritygroups' {
                    @([pscustomobject]@{ id = "$rgId/Microsoft.Network/networkSecurityGroups/nsg1"; name = 'nsg1'; resourceGroup = 'rg1'; subscriptionId = 'sub-1'; attached = $true; ruleName = 'rdp'; priority = 100; protocol = 'TCP'; src = '*'; srcs = @(); port = '3389'; ports = @() },
                      [pscustomobject]@{ id = "$rgId/Microsoft.Network/networkSecurityGroups/nsg1"; name = 'nsg1'; resourceGroup = 'rg1'; subscriptionId = 'sub-1'; attached = $true; ruleName = 'web'; priority = 110; protocol = 'TCP'; src = 'Internet'; srcs = @(); port = ''; ports = @('80', '443') })
                }
                "microsoft.web/sites'" { @([pscustomobject]@{ id = "$rgId/Microsoft.Web/sites/app1"; name = 'app1'; resourceGroup = 'rg1'; subscriptionId = 'sub-1' }) }
                'storageaccounts' { @([pscustomobject]@{ id = "$rgId/Microsoft.Storage/storageAccounts/st1"; name = 'st1'; resourceGroup = 'rg1'; subscriptionId = 'sub-1'; publicBlob = 'true'; httpsOnly = 'false'; minTls = 'TLS1_0'; defaultAction = 'Allow'; publicNetwork = 'Enabled' }) }
                'keyvault' { @([pscustomobject]@{ id = "$rgId/Microsoft.KeyVault/vaults/kv1"; name = 'kv1'; resourceGroup = 'rg1'; subscriptionId = 'sub-1'; purge = ''; defaultAction = 'Deny'; publicNetwork = 'Enabled' }) }
            }
        }
        Mock Invoke-AzRestMethod {
            if ($Uri -match 'appsettings') {
                [pscustomobject]@{ StatusCode = 200; Content = '{"properties":{"DB_PASSWORD":"x","KV_REF":"@Microsoft.KeyVault(SecretUri=https://a)","WEBSITE_NODE_DEFAULT_VERSION":"18"}}' }
            } else {
                [pscustomobject]@{ StatusCode = 200; Content = '{"properties":{"Default":{"value":"Server=x;Password=y","type":"SQLAzure"}}}' }
            }
        }
        $script:found = @(Get-SecurityFindings -Subscription 'sub-1')
    }
    It 'flags RDP but not web ports' {
        @($found | Where-Object Rule -eq 'SEC-001').Count | Should -Be 1
        ($found | Where-Object Rule -eq 'SEC-001').Severity | Should -Be 'Critical'
    }
    It 'lists secret names without values' {
        $f = $found | Where-Object Rule -eq 'SEC-002'
        $f.Detail | Should -Match 'DB_PASSWORD'
        $f.Detail | Should -Match "connection string 'Default'"
        $f.Detail | Should -Not -Match 'KV_REF|Password=y'
    }
    It 'flags storage issues' { @($found | Where-Object Rule -in 'SEC-003', 'SEC-004', 'SEC-005', 'SEC-006').Count | Should -Be 4 }
    It 'flags Key Vault purge protection only' { @($found | Where-Object Rule -like 'SEC-00[78]').Rule | Should -Be @('SEC-007') }

    It 'reports missing permission once per subscription' {
        Mock Invoke-AzRestMethod { [pscustomobject]@{ StatusCode = 403; Content = '{}' } }
        $denied = @(Get-SecurityFindings -Subscription 'sub-1' | Where-Object Rule -eq 'SEC-000')
        $denied.Count | Should -Be 1
    }
}

Describe 'Get-BestPracticeFindings' {
    BeforeAll {
        Mock Search-AzGraph {
            switch -Regex ($Query) {
                '^resourcecontainers' { @([pscustomobject]@{ id = '/subscriptions/sub-1/resourceGroups/rg1'; name = 'rg1'; type = 'microsoft.resources/subscriptions/resourcegroups'; resourceGroup = 'rg1'; subscriptionId = 'sub-1'; tags = [pscustomobject]@{ client = 'a'; environment = 'p'; owner = 'x' } }) }
                'type !in~' { @([pscustomobject]@{ id = "$rgId/Microsoft.Compute/virtualMachines/vm1"; name = 'vm1'; type = 'microsoft.compute/virtualmachines'; resourceGroup = 'rg1'; subscriptionId = 'sub-1'; tags = $null }) }
                'advisorresources' { @([pscustomobject]@{ id = 'adv1'; subscriptionId = 'sub-1'; category = 'Cost'; impact = 'High'; problem = 'Right-size VM'; solution = 'Resize'; impactedType = 'Microsoft.Compute/virtualMachines'; impactedName = 'vm1'; resourceId = "$rgId/Microsoft.Compute/virtualMachines/vm1"; savings = 100; annualSavings = 1200; savingsCurrency = 'USD' }) }
                "virtualmachines'\s*\|\s*project" { @([pscustomobject]@{ id = "$rgId/Microsoft.Compute/virtualMachines/vm1"; name = 'vm1'; resourceGroup = 'rg1'; subscriptionId = 'sub-1' },
                                                     [pscustomobject]@{ id = "$rgId/Microsoft.Compute/virtualMachines/vm2"; name = 'vm2'; resourceGroup = 'rg1'; subscriptionId = 'sub-1' }) }
                'recoveryservicesresources' { @([pscustomobject]@{ vmId = "$rgId/Microsoft.Compute/virtualMachines/vm1".ToLower() }) }
                'networkinterfaces' { @() }
            }
        }
        $script:found = @(Get-BestPracticeFindings -Subscription 'sub-1' -RequiredTags 'client', 'environment', 'owner')
    }
    It 'flags only the untagged resource' { @($found | Where-Object Rule -eq 'BP-001').ResourceName | Should -Be @('vm1') }
    It 'maps Advisor cost recommendation with monthly savings' {
        $a = $found | Where-Object Rule -eq 'ADV-001'
        $a.Category | Should -Be 'Cost'; $a.Severity | Should -Be 'High'; $a.MonthlyCost | Should -Be 100; $a.Currency | Should -Be 'USD'
    }
    It 'flags only the VM without backup' { @($found | Where-Object Rule -eq 'BP-002').ResourceName | Should -Be @('vm2') }
}

Describe 'Get-AuditCostData' {
    BeforeAll {
        Mock Invoke-AzRestMethod {
            $body = $Payload | ConvertFrom-Json
            if ($body.dataset.grouping[0].name -eq 'ResourceGroupName') {
                [pscustomobject]@{ StatusCode = 200; Content = '{"properties":{"nextLink":null,"columns":[{"name":"PreTaxCost"},{"name":"ResourceGroupName"},{"name":"Currency"}],"rows":[[10.5,"rg-a","BRL"],[100.25,"rg-b","BRL"]]}}' }
            } else {
                [pscustomobject]@{ StatusCode = 200; Content = '{"properties":{"nextLink":null,"columns":[{"name":"PreTaxCost"},{"name":"ResourceId"},{"name":"Currency"}],"rows":[[7,"/subscriptions/sub-1/resourceGroups/RG-A/providers/Microsoft.Compute/disks/D1","BRL"]]}}' }
            }
        }
        $script:cost = Get-AuditCostData -SubscriptionId 'sub-1'
    }
    It 'totals month-to-date spend' { $cost.MonthToDate | Should -Be 110.75 }
    It 'sorts groups by spend' { $cost.ByGroup[0].ResourceGroup | Should -Be 'rg-b' }
    It 'indexes resource cost case-insensitively' { Get-ResourceMonthlyCost -CostIndex $cost.ByResource -ResourceId '/subscriptions/sub-1/resourceGroups/rg-a/providers/Microsoft.Compute/disks/d1' | Should -Be 7 }
    It 'reads the currency' { $cost.Currency | Should -Be 'BRL' }
    It 'throws a readable error on 401/403' {
        Mock Invoke-AzRestMethod { [pscustomobject]@{ StatusCode = 401; Content = '{"error":{"message":"not allowed"}}' } }
        { Get-AuditCostData -SubscriptionId 'sub-1' } | Should -Throw '*HTTP 401*not allowed*'
    }
}
