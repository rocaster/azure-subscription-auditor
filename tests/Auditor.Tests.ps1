# Unit tests for the pure rule functions. Run with: Invoke-Pester ./tests
BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    foreach ($file in 'Helpers', 'Security', 'BestPractices', 'Report') { . (Join-Path $root "src/$file.ps1") }
}

Describe 'Test-PortInRange' {
    It 'matches <range> / <port> = <expected>' -TestCases @(
        @{ range = '*'; port = 22; expected = $true }
        @{ range = '22'; port = 22; expected = $true }
        @{ range = '20-30'; port = 22; expected = $true }
        @{ range = '3380-3390'; port = 3389; expected = $true }
        @{ range = '443'; port = 22; expected = $false }
        @{ range = ''; port = 22; expected = $false }
    ) { Test-PortInRange -Range $range -Port $port | Should -Be $expected }
}

Describe 'Get-NsgRuleExposure' {
    It 'flags RDP from the internet as Critical' {
        (Get-NsgRuleExposure -Sources @('*') -PortRanges @('3389')).Severity | Should -Be 'Critical'
    }
    It 'flags any port from Internet as Critical' {
        (Get-NsgRuleExposure -Sources @('Internet') -PortRanges @('*')).Severity | Should -Be 'Critical'
    }
    It 'flags a range that contains SSH' {
        (Get-NsgRuleExposure -Sources @('0.0.0.0/0') -PortRanges @('20-25')).Exposed | Should -Match '22'
    }
    It 'flags WinRM as High' {
        (Get-NsgRuleExposure -Sources @('*') -PortRanges @('5986')).Severity | Should -Be 'High'
    }
    It 'flags other ports as Medium' {
        (Get-NsgRuleExposure -Sources @('*') -PortRanges @('8080')).Severity | Should -Be 'Medium'
    }
    It 'ignores web ports only' {
        Get-NsgRuleExposure -Sources @('*') -PortRanges @('80', '443') | Should -BeNullOrEmpty
    }
    It 'ignores private sources' {
        Get-NsgRuleExposure -Sources @('10.0.0.0/8', 'VirtualNetwork') -PortRanges @('22') | Should -BeNullOrEmpty
    }
}

Describe 'Test-SecretAppSetting' {
    It 'detects <name>' -TestCases @(
        @{ name = 'DB_PASSWORD'; value = 'hunter2' }
        @{ name = 'StripeApiKey'; value = 'sk_live_x' }
        @{ name = 'Storage'; value = 'DefaultEndpointsProtocol=https;AccountName=a;AccountKey=abc==' }
        @{ name = 'ClientSecret'; value = 'x' }
    ) { Test-SecretAppSetting -Name $name -Value $value | Should -BeTrue }

    It 'ignores <name>' -TestCases @(
        @{ name = 'DB_PASSWORD'; value = '@Microsoft.KeyVault(SecretUri=https://kv.vault.azure.net/secrets/db)' }
        @{ name = 'WEBSITE_RUN_FROM_PACKAGE'; value = '1' }
        @{ name = 'APPLICATIONINSIGHTS_CONNECTION_STRING'; value = 'InstrumentationKey=abc' }
        @{ name = 'ASPNETCORE_ENVIRONMENT'; value = 'Production' }
        @{ name = 'API_TOKEN'; value = '' }
    ) { Test-SecretAppSetting -Name $name -Value $value | Should -BeFalse }
}

Describe 'Get-MissingTags' {
    It 'is case-insensitive and ignores empty values' {
        $tags = [pscustomobject]@{ Client = 'acme'; ENVIRONMENT = 'prod'; owner = '' }
        Get-MissingTags -Tags $tags -RequiredTags @('client', 'environment', 'owner') | Should -Be @('owner')
    }
    It 'returns all when there are no tags' {
        (Get-MissingTags -Tags $null -RequiredTags @('a', 'b')).Count | Should -Be 2
    }
}

Describe 'Get-AuditSummary' {
    It 'sums savings of cost findings per currency' {
        $f = @(
            New-AuditFinding -Category Cost -Severity Medium -Rule X -Title t -Recommendation r -MonthlyCost 10 -Currency BRL
            New-AuditFinding -Category Cost -Severity Low -Rule X -Title t -Recommendation r -MonthlyCost 5.5 -Currency BRL
            New-AuditFinding -Category Security -Severity Critical -Rule X -Title t -Recommendation r
        )
        $s = Get-AuditSummary -Findings $f
        $s.PotentialMonthlySavings['BRL'] | Should -Be 15.5
        $s.BySeverity['Critical'] | Should -Be 1
        $s.TotalFindings | Should -Be 3
    }
    It 'counts a resource flagged by two rules only once, with the larger value' {
        $id = '/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1'
        $f = @(
            New-AuditFinding -Category Cost -Severity High -Rule COST-003 -Title t -Recommendation r -ResourceId $id -MonthlyCost 100 -Currency BRL
            New-AuditFinding -Category Cost -Severity Medium -Rule ADV-001 -Title t -Recommendation r -ResourceId $id.ToUpperInvariant() -MonthlyCost 40 -Currency BRL
            New-AuditFinding -Category Cost -Severity Medium -Rule ADV-001 -Title t -Recommendation r -ResourceId "$id-2" -MonthlyCost 30 -Currency BRL
            New-AuditFinding -Category Cost -Severity Low -Rule COST-005 -Title t -Recommendation r -MonthlyCost 5 -Currency BRL
        )
        (Get-AuditSummary -Findings $f).PotentialMonthlySavings['BRL'] | Should -Be 135
    }
    It 'keeps the larger value when it comes second' {
        $id = '/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/disks/d1'
        $f = @(
            New-AuditFinding -Category Cost -Severity Medium -Rule ADV-001 -Title t -Recommendation r -ResourceId $id -MonthlyCost 20 -Currency BRL
            New-AuditFinding -Category Cost -Severity Medium -Rule COST-001 -Title t -Recommendation r -ResourceId $id -MonthlyCost 50 -Currency BRL
        )
        (Get-AuditSummary -Findings $f).PotentialMonthlySavings['BRL'] | Should -Be 50
    }
}

Describe 'HTML report' {
    It 'encodes resource names' {
        $f = @(New-AuditFinding -Category Security -Severity High -Rule X -Title '<script>' -ResourceName '<b>x</b>' -Recommendation r)
        $html = New-AuditHtmlReport -Findings $f -Summary (Get-AuditSummary -Findings $f) -Subscriptions @([pscustomobject]@{ Id = '1'; Name = 's' })
        $html | Should -Not -Match '<script>alert|<b>x</b>'
        $html | Should -Match '&lt;b&gt;x&lt;/b&gt;'
    }
}

Describe 'Potential savings' {
    It 'shows zero in the spend currency when nothing is idle' {
        $cost = @([pscustomobject]@{ Currency = 'BRL'; MonthToDate = 18.59; ByGroup = @() })
        $s = Get-AuditSummary -Findings @() -CostData $cost
        $s.PotentialMonthlySavings['BRL'] | Should -Be 0
        Format-MoneyMap $s.PotentialMonthlySavings | Should -Be 'BRL 0.00'
    }
}
