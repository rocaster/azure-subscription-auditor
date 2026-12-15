# Shared helpers: finding model, Azure Resource Graph paging, ARM REST calls with retry.

$script:SeverityOrder = [ordered]@{
    'Critical' = 0
    'High'     = 1
    'Medium'   = 2
    'Low'      = 3
    'Info'     = 4
}

$script:Categories = @('Cost', 'Security', 'Best practices')

function New-AuditFinding {
    <#
    .SYNOPSIS
        Creates a normalized finding object used by every check and by the report.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('Cost', 'Security', 'Best practices')][string]$Category,
        [Parameter(Mandatory)][ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')][string]$Severity,
        [Parameter(Mandatory)][string]$Rule,
        [Parameter(Mandatory)][string]$Title,
        [string]$ResourceName,
        [string]$ResourceType,
        [string]$ResourceGroup,
        [string]$SubscriptionId,
        [string]$ResourceId,
        [string]$Detail,
        [Parameter(Mandatory)][string]$Recommendation,
        [Nullable[double]]$MonthlyCost,
        [string]$Currency
    )

    [pscustomobject][ordered]@{
        Category       = $Category
        Severity       = $Severity
        SeverityRank   = $script:SeverityOrder[$Severity]
        Rule           = $Rule
        Title          = $Title
        ResourceName   = $ResourceName
        ResourceType   = $ResourceType
        ResourceGroup  = $ResourceGroup
        SubscriptionId = $SubscriptionId
        ResourceId     = $ResourceId
        Detail         = $Detail
        Recommendation = $Recommendation
        MonthlyCost    = if ($null -ne $MonthlyCost) { [math]::Round([double]$MonthlyCost, 2) } else { $null }
        Currency       = $Currency
    }
}

function Invoke-AuditGraphQuery {
    <#
    .SYNOPSIS
        Runs an Azure Resource Graph query and follows skip tokens until all rows are returned.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Query,
        [Parameter(Mandatory)][string[]]$Subscription
    )

    $rows = [System.Collections.Generic.List[object]]::new()
    $skipToken = $null
    do {
        $params = @{ Query = $Query; Subscription = $Subscription; First = 1000 }
        if ($skipToken) { $params.SkipToken = $skipToken }
        $page = Search-AzGraph @params
        # Newer Az.ResourceGraph returns a response object with .Data and .SkipToken.
        $data = if ($page -and $page.PSObject.Properties['Data']) { $page.Data } else { $page }
        foreach ($row in @($data)) { if ($null -ne $row) { $rows.Add($row) } }
        $skipToken = if ($page -and $page.PSObject.Properties['SkipToken']) { $page.SkipToken } else { $null }
    } while ($skipToken)

    return , $rows
}

function Invoke-AuditArmRequest {
    <#
    .SYNOPSIS
        Calls the ARM REST API through Invoke-AzRestMethod, retrying on throttling (429) and 5xx.
        Returns the raw response so callers can inspect the status code (e.g. 403).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Uri,
        [ValidateSet('GET', 'POST')][string]$Method = 'GET',
        [object]$Body,
        [int]$MaxAttempts = 5
    )

    $params = @{ Uri = $Uri; Method = $Method }
    if ($null -ne $Body) { $params.Payload = ($Body | ConvertTo-Json -Depth 20 -Compress) }

    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        $response = Invoke-AzRestMethod @params
        $status = [int]$response.StatusCode
        if ($status -ne 429 -and $status -lt 500) { return $response }

        $wait = 10 * $attempt
        try {
            $retryAfter = $response.Headers.RetryAfter.Delta
            if ($retryAfter) { $wait = [math]::Ceiling($retryAfter.TotalSeconds) }
            foreach ($name in 'x-ms-ratelimit-microsoft.costmanagement-entity-retry-after',
                              'x-ms-ratelimit-microsoft.costmanagement-tenant-retry-after') {
                $values = $null
                if ($response.Headers.TryGetValues($name, [ref]$values)) { $wait = [int]($values | Select-Object -First 1) }
            }
        } catch { }
        Write-Verbose "HTTP $status on $Uri - retrying in $wait s (attempt $attempt/$MaxAttempts)"
        Start-Sleep -Seconds ([math]::Min([math]::Max($wait, 1), 120))
    }
    return $response
}

function Get-ArmBaseUrl {
    $url = (Get-AzContext).Environment.ResourceManagerUrl
    if (-not $url) { $url = 'https://management.azure.com/' }
    return $url.TrimEnd('/')
}

function Get-ResourceNameFromId {
    param([string]$ResourceId)
    if (-not $ResourceId) { return $null }
    return ($ResourceId.TrimEnd('/') -split '/')[-1]
}

function Get-ResourceGroupFromId {
    param([string]$ResourceId)
    if ($ResourceId -match '/resourceGroups/([^/]+)') { return $Matches[1] }
    return $null
}

function Format-AuditMoney {
    param([Nullable[double]]$Amount, [string]$Currency)
    if ($null -eq $Amount) { return '' }
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $text = ([double]$Amount).ToString('N2', $culture)
    if ($Currency) { return "$Currency $text" }
    return $text
}
