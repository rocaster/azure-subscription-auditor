# Security checks: NSG rules open to the internet, secrets in App Settings, storage and Key Vault settings.

$script:InternetSources = @('*', '0.0.0.0', '0.0.0.0/0', 'internet', 'any', '::/0')

# Ports that must never be reachable from the internet, by severity.
$script:CriticalPorts = @{
    22    = 'SSH'
    3389  = 'RDP'
    1433  = 'SQL Server'
    3306  = 'MySQL'
    5432  = 'PostgreSQL'
    1521  = 'Oracle'
    27017 = 'MongoDB'
    6379  = 'Redis'
    9200  = 'Elasticsearch'
    445   = 'SMB'
}
$script:HighPorts = @{
    21   = 'FTP'
    23   = 'Telnet'
    135  = 'RPC'
    139  = 'NetBIOS'
    5985 = 'WinRM HTTP'
    5986 = 'WinRM HTTPS'
    5900 = 'VNC'
}
$script:WebPorts = @(80, 443)

function Test-PortInRange {
    <#
    .SYNOPSIS
        Returns $true when $Port is covered by an NSG port expression ('*', '22', '20-30').
    #>
    param([string]$Range, [int]$Port)
    if ([string]::IsNullOrWhiteSpace($Range)) { return $false }
    $Range = $Range.Trim()
    if ($Range -eq '*') { return $true }
    if ($Range -match '^(\d+)-(\d+)$') { return ($Port -ge [int]$Matches[1] -and $Port -le [int]$Matches[2]) }
    if ($Range -match '^\d+$') { return ([int]$Range -eq $Port) }
    return $false
}

function Get-NsgRuleExposure {
    <#
    .SYNOPSIS
        Classifies an inbound Allow rule. Returns $null when the source is not the internet
        or when only web ports (80/443) are exposed.
    #>
    param([string[]]$Sources, [string[]]$PortRanges)

    $sources = @($Sources | Where-Object { $_ } | ForEach-Object { $_.Trim().ToLowerInvariant() })
    if (-not ($sources | Where-Object { $_ -in $script:InternetSources })) { return $null }

    $ranges = @($PortRanges | Where-Object { $_ })
    if ($ranges.Count -eq 0) { return $null }

    if ($ranges -contains '*') {
        return [pscustomobject]@{ Severity = 'Critical'; Exposed = 'all ports' }
    }

    $critical = foreach ($p in $script:CriticalPorts.Keys) {
        if ($ranges | Where-Object { Test-PortInRange -Range $_ -Port $p }) { "$p ($($script:CriticalPorts[$p]))" }
    }
    if ($critical) { return [pscustomobject]@{ Severity = 'Critical'; Exposed = (($critical | Sort-Object) -join ', ') } }

    $high = foreach ($p in $script:HighPorts.Keys) {
        if ($ranges | Where-Object { Test-PortInRange -Range $_ -Port $p }) { "$p ($($script:HighPorts[$p]))" }
    }
    if ($high) { return [pscustomobject]@{ Severity = 'High'; Exposed = (($high | Sort-Object) -join ', ') } }

    $onlyWeb = -not ($ranges | Where-Object { $_ -notin ($script:WebPorts | ForEach-Object { "$_" }) })
    if ($onlyWeb) { return $null }

    return [pscustomobject]@{ Severity = 'Medium'; Exposed = ($ranges -join ', ') }
}

function Test-SecretAppSetting {
    <#
    .SYNOPSIS
        Returns $true when an App Setting looks like a secret stored in plain text
        (not a Key Vault reference). Only names are ever reported, never values.
    #>
    param([string]$Name, [string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    if ($Value.TrimStart() -match '^@Microsoft\.KeyVault\(') { return $false }

    # Settings managed by the platform or that are not secrets.
    $ignored = '^(WEBSITE_|APPINSIGHTS_INSTRUMENTATIONKEY$|APPLICATIONINSIGHTS_CONNECTION_STRING$|ApplicationInsightsAgent_|XDT_|DIAGNOSTICS_|SCM_|FUNCTIONS_)'
    if ($Name -match $ignored) { return $false }

    $namePattern = '(?i)(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|connection[_-]?string|connstr|\bsas\b|credential)'
    $valuePattern = '(?i)(password=|pwd=|accountkey=|sharedaccesskey=|sharedaccesssignature=|[?&]sig=|-----BEGIN [A-Z ]*PRIVATE KEY-----)'
    return ($Name -match $namePattern -or $Value -match $valuePattern)
}

function Get-SecurityFindings {
    param(
        [Parameter(Mandatory)][string[]]$Subscription,
        [switch]$SkipAppSettings
    )

    # --- NSG inbound rules open to the internet ---
    $rules = Invoke-AuditGraphQuery -Subscription $Subscription -Query @"
resources
| where type =~ 'microsoft.network/networksecuritygroups'
| extend attached = isnotnull(properties.networkInterfaces) or isnotnull(properties.subnets)
| mv-expand rule = properties.securityRules
| where tostring(rule.properties.direction) =~ 'Inbound' and tostring(rule.properties.access) =~ 'Allow'
| project id, name, resourceGroup, subscriptionId, location, attached,
          ruleName = tostring(rule.name), priority = toint(rule.properties.priority),
          protocol = tostring(rule.properties.protocol),
          src = tostring(rule.properties.sourceAddressPrefix), srcs = rule.properties.sourceAddressPrefixes,
          port = tostring(rule.properties.destinationPortRange), ports = rule.properties.destinationPortRanges
"@
    foreach ($r in $rules) {
        $sources = @($r.src) + @($r.srcs)
        $ports = @($r.port) + @($r.ports)
        $exposure = Get-NsgRuleExposure -Sources $sources -PortRanges $ports
        if (-not $exposure) { continue }
        $scope = if ($r.attached) { 'The NSG is attached to a subnet or NIC.' } else { 'The NSG is not attached to anything right now.' }
        New-AuditFinding -Category 'Security' -Severity $exposure.Severity -Rule 'SEC-001' `
            -Title "NSG allows $($exposure.Exposed) from the internet" -ResourceName "$($r.name) / $($r.ruleName)" `
            -ResourceType 'Network security group' -ResourceGroup $r.resourceGroup -SubscriptionId $r.subscriptionId -ResourceId $r.id `
            -Detail "Rule '$($r.ruleName)' (priority $($r.priority), protocol $($r.protocol)) allows inbound traffic from any source. $scope" `
            -Recommendation 'Restrict the source to known IPs, or remove the rule and use Azure Bastion, VPN or Just-in-time VM access for administration. Databases should only accept private endpoints or VNet traffic.'
    }

    # --- Secrets in App Settings / connection strings ---
    if (-not $SkipAppSettings) {
        $sites = Invoke-AuditGraphQuery -Subscription $Subscription -Query @"
resources
| where type =~ 'microsoft.web/sites'
| project id, name, resourceGroup, subscriptionId, kind
"@
        $base = Get-ArmBaseUrl
        $deniedSubs = @{}
        foreach ($site in $sites) {
            if ($deniedSubs.ContainsKey($site.subscriptionId)) { continue }

            $exposed = [System.Collections.Generic.List[string]]::new()
            $denied = $false
            foreach ($section in 'appsettings', 'connectionstrings') {
                $resp = Invoke-AuditArmRequest -Method POST -Uri "$base$($site.id)/config/$section/list?api-version=2023-12-01"
                $status = [int]$resp.StatusCode
                if ($status -eq 403) { $denied = $true; break }
                if ($status -ne 200) { Write-Warning "Could not read $section of $($site.name): HTTP $status"; continue }

                $props = ($resp.Content | ConvertFrom-Json).properties
                if (-not $props) { continue }
                foreach ($p in $props.PSObject.Properties) {
                    if ($section -eq 'appsettings') {
                        if (Test-SecretAppSetting -Name $p.Name -Value ([string]$p.Value)) { $exposed.Add("App Setting '$($p.Name)'") }
                    } else {
                        $value = [string]$p.Value.value
                        if ($value -and $value.TrimStart() -notmatch '^@Microsoft\.KeyVault\(') { $exposed.Add("connection string '$($p.Name)'") }
                    }
                }
            }

            if ($denied) {
                $deniedSubs[$site.subscriptionId] = $true
                New-AuditFinding -Category 'Security' -Severity 'Info' -Rule 'SEC-000' `
                    -Title 'App Settings could not be inspected' -SubscriptionId $site.subscriptionId `
                    -Detail 'The audit identity has no permission to list Web App configuration (Microsoft.Web/sites/config/list/action). The Reader role does not include it.' `
                    -Recommendation 'Assign the custom role in examples/auditor-role.json to the audit identity, or run with -SkipAppSettings.'
                continue
            }

            if ($exposed.Count -gt 0) {
                New-AuditFinding -Category 'Security' -Severity 'High' -Rule 'SEC-002' `
                    -Title 'Secrets stored in App Settings instead of Key Vault' -ResourceName $site.name `
                    -ResourceType 'App Service' -ResourceGroup $site.resourceGroup -SubscriptionId $site.subscriptionId -ResourceId $site.id `
                    -Detail "Plain-text values found in: $($exposed -join ', '). Values are not included in this report." `
                    -Recommendation 'Move each secret to Azure Key Vault, enable the app managed identity, grant it access to the vault and replace the value with @Microsoft.KeyVault(SecretUri=...). Rotate the exposed secrets.'
            }
        }
    }

    # --- Storage accounts ---
    $storage = Invoke-AuditGraphQuery -Subscription $Subscription -Query @"
resources
| where type =~ 'microsoft.storage/storageaccounts'
| project id, name, resourceGroup, subscriptionId, location,
          publicBlob = tostring(properties.allowBlobPublicAccess),
          httpsOnly = tostring(properties.supportsHttpsTrafficOnly),
          minTls = tostring(properties.minimumTlsVersion),
          defaultAction = tostring(properties.networkAcls.defaultAction),
          publicNetwork = tostring(properties.publicNetworkAccess)
"@
    foreach ($s in $storage) {
        $common = @{ ResourceName = $s.name; ResourceType = 'Storage account'; ResourceGroup = $s.resourceGroup; SubscriptionId = $s.subscriptionId; ResourceId = $s.id }
        if ($s.publicBlob -ieq 'true') {
            New-AuditFinding -Category 'Security' -Severity 'High' -Rule 'SEC-003' -Title 'Storage allows anonymous blob access' @common `
                -Detail 'allowBlobPublicAccess is enabled, so any container set to public can be read without authentication.' `
                -Recommendation 'Disable "Allow Blob anonymous access" and serve public files through a CDN / SAS tokens if needed.'
        } elseif ([string]::IsNullOrEmpty($s.publicBlob)) {
            New-AuditFinding -Category 'Security' -Severity 'Medium' -Rule 'SEC-003' -Title 'Storage anonymous access not explicitly disabled' @common `
                -Detail 'allowBlobPublicAccess is not set. Older accounts allow anonymous access by default.' `
                -Recommendation 'Set "Allow Blob anonymous access" to Disabled.'
        }
        if ($s.httpsOnly -ieq 'false') {
            New-AuditFinding -Category 'Security' -Severity 'High' -Rule 'SEC-004' -Title 'Storage accepts HTTP (unencrypted) traffic' @common `
                -Detail 'supportsHttpsTrafficOnly is disabled.' `
                -Recommendation 'Enable "Secure transfer required".'
        }
        if ($s.minTls -and $s.minTls -notin @('TLS1_2', 'TLS1_3')) {
            New-AuditFinding -Category 'Security' -Severity 'Medium' -Rule 'SEC-005' -Title 'Storage allows old TLS versions' @common `
                -Detail "Minimum TLS version is $($s.minTls)." `
                -Recommendation 'Set the minimum TLS version to 1.2.'
        }
        if ($s.defaultAction -ieq 'Allow' -and $s.publicNetwork -ine 'Disabled') {
            New-AuditFinding -Category 'Security' -Severity 'Low' -Rule 'SEC-006' -Title 'Storage reachable from all networks' @common `
                -Detail 'The storage firewall default action is Allow.' `
                -Recommendation 'Restrict access to selected VNets / IPs or use private endpoints.'
        }
    }

    # --- Key Vaults ---
    $vaults = Invoke-AuditGraphQuery -Subscription $Subscription -Query @"
resources
| where type =~ 'microsoft.keyvault/vaults'
| project id, name, resourceGroup, subscriptionId, location,
          purge = tostring(properties.enablePurgeProtection),
          defaultAction = tostring(properties.networkAcls.defaultAction),
          publicNetwork = tostring(properties.publicNetworkAccess)
"@
    foreach ($v in $vaults) {
        $common = @{ ResourceName = $v.name; ResourceType = 'Key Vault'; ResourceGroup = $v.resourceGroup; SubscriptionId = $v.subscriptionId; ResourceId = $v.id }
        if ($v.purge -ine 'true') {
            New-AuditFinding -Category 'Security' -Severity 'Medium' -Rule 'SEC-007' -Title 'Key Vault without purge protection' @common `
                -Detail 'Deleted secrets and keys can be purged permanently before the retention period ends.' `
                -Recommendation 'Enable purge protection (it cannot be turned off afterwards).'
        }
        if ($v.defaultAction -ine 'Deny' -and $v.publicNetwork -ine 'Disabled') {
            New-AuditFinding -Category 'Security' -Severity 'Low' -Rule 'SEC-008' -Title 'Key Vault reachable from all networks' @common `
                -Detail 'The Key Vault firewall allows public access from any network.' `
                -Recommendation 'Restrict access to selected networks or use a private endpoint.'
        }
    }
}
