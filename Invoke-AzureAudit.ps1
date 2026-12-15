#Requires -Version 7.2
<#
.SYNOPSIS
    Read-only audit of one or more Azure subscriptions: cost waste, security exposure and best practices.

.DESCRIPTION
    Collects data through Azure Resource Graph, Cost Management and Azure Advisor and writes an
    HTML report, a CSV of findings, a CSV of spend per resource group and a JSON summary.
    Nothing is created, changed or deleted in the subscription.

    Sign in first with Connect-AzAccount using an identity that has Reader on the subscription.
    See README.md for the optional permission needed to inspect App Settings.

.PARAMETER SubscriptionId
    One or more subscription IDs. Defaults to the subscription of the current Az context.

.PARAMETER ClientName
    Name shown in the report title and used in the output folder name.

.PARAMETER OutputPath
    Folder where a timestamped report folder is created. Default: ./reports

.PARAMETER RequiredTags
    Tag names every resource group and resource must have. Default: client, environment, owner

.PARAMETER SnapshotAgeDays
    Snapshots older than this are reported. Default: 90

.PARAMETER PassThru
    Return an object with the output paths and the summary, for use in other scripts.

.EXAMPLE
    Connect-AzAccount -Tenant <tenant-id>
    ./Invoke-AzureAudit.ps1 -SubscriptionId 00000000-0000-0000-0000-000000000000 -ClientName "Contoso"
#>
[CmdletBinding()]
param(
    [string[]]$SubscriptionId,
    [string]$ClientName,
    [string]$OutputPath = (Join-Path $PWD 'reports'),
    [string[]]$RequiredTags = @('client', 'environment', 'owner'),
    [ValidateRange(1, 3650)][int]$SnapshotAgeDays = 90,
    [switch]$SkipCost,
    [switch]$SkipAppSettings,
    [switch]$SkipTags,
    [switch]$SkipAdvisor,
    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'

foreach ($module in 'Az.Accounts', 'Az.ResourceGraph') {
    if (-not (Get-Module -ListAvailable -Name $module)) {
        throw "Module $module is not installed. Run: Install-Module Az.Accounts, Az.ResourceGraph -Scope CurrentUser"
    }
    Import-Module $module -ErrorAction Stop
}

foreach ($file in 'Helpers', 'Cost', 'Security', 'BestPractices', 'Report') {
    . (Join-Path $PSScriptRoot "src/$file.ps1")
}

$context = Get-AzContext
if (-not $context) { throw 'No Azure session found. Run Connect-AzAccount first.' }

if (-not $SubscriptionId) { $SubscriptionId = @($context.Subscription.Id) }
$subscriptions = foreach ($id in $SubscriptionId) {
    $sub = Get-AzSubscription -SubscriptionId $id -TenantId $context.Tenant.Id -WarningAction SilentlyContinue
    [pscustomobject]@{ Id = $sub.Id; Name = $sub.Name }
}
$subIds = @($subscriptions.Id)

Write-Host "Auditing $($subIds.Count) subscription(s): $(($subscriptions | ForEach-Object Name) -join ', ')" -ForegroundColor Cyan

$findings = [System.Collections.Generic.List[object]]::new()
$notes = [System.Collections.Generic.List[string]]::new()

function Invoke-AuditStep {
    param([string]$Name, [scriptblock]$Action)
    Write-Host "  - $Name..." -NoNewline
    try {
        $result = & $Action
        $count = @($result | Where-Object { $_ -and $_.PSObject.Properties['Severity'] }).Count
        foreach ($item in @($result)) { if ($item -and $item.PSObject.Properties['Severity']) { $findings.Add($item) } }
        Write-Host " $count finding(s)" -ForegroundColor Green
        return $result
    } catch {
        Write-Host ' failed' -ForegroundColor Yellow
        Write-Warning "$Name failed: $($_.Exception.Message)"
        $notes.Add("$Name could not run: $($_.Exception.Message)")
        return $null
    }
}

# --- Cost data (per subscription) ---
$costData = [System.Collections.Generic.List[object]]::new()
$costIndex = @{}
$currency = $null
if ($SkipCost) {
    $notes.Add('Cost data was skipped (-SkipCost). Idle resources are listed without monthly cost.')
} else {
    foreach ($sub in $subscriptions) {
        Write-Host "  - Cost data for $($sub.Name)..." -NoNewline
        try {
            $data = Get-AuditCostData -SubscriptionId $sub.Id
            $costData.Add($data)
            foreach ($k in $data.ByResource.Keys) { $costIndex[$k] = $data.ByResource[$k] }
            if (-not $currency) { $currency = $data.Currency }
            Write-Host " $(Format-AuditMoney -Amount $data.MonthToDate -Currency $data.Currency) month to date" -ForegroundColor Green
        } catch {
            Write-Host ' failed' -ForegroundColor Yellow
            Write-Warning $_.Exception.Message
            $notes.Add("Cost data for $($sub.Name) is unavailable: $($_.Exception.Message) The identity needs Reader or Cost Management Reader, and some offers (e.g. sponsorships, CSP without Azure plan access) do not expose costs.")
        }
    }
}

# --- Checks ---
Invoke-AuditStep 'Idle resources (cost)' {
    Get-CostFindings -Subscription $subIds -CostIndex $costIndex -Currency $currency -SnapshotAgeDays $SnapshotAgeDays
} | Out-Null

Invoke-AuditStep 'Security' {
    Get-SecurityFindings -Subscription $subIds -SkipAppSettings:$SkipAppSettings
} | Out-Null
if ($SkipAppSettings) { $notes.Add('App Settings were not inspected (-SkipAppSettings).') }

Invoke-AuditStep 'Best practices and Advisor' {
    $bp = Get-BestPracticeFindings -Subscription $subIds -RequiredTags $RequiredTags -SkipTags:$SkipTags -Currency $currency
    if ($SkipAdvisor) { $bp | Where-Object Rule -ne 'ADV-001' } else { $bp }
} | Out-Null

# --- Report ---
$slug = if ($ClientName) { ($ClientName -replace '[^\w\-]+', '-').Trim('-').ToLowerInvariant() } else { 'azure' }
$folder = Join-Path $OutputPath ("audit-{0}-{1}" -f $slug, (Get-Date -Format 'yyyyMMdd-HHmm'))

$out = Export-AuditReport -Findings $findings.ToArray() -CostData $costData.ToArray() -Subscriptions @($subscriptions) `
    -OutputFolder $folder -ClientName $ClientName -Notes $notes.ToArray()

Write-Host ''
Write-Host 'Audit finished.' -ForegroundColor Cyan
Write-Host ("  Findings:           {0}  ({1})" -f $out.Summary.TotalFindings,
    (($out.Summary.BySeverity.GetEnumerator() | ForEach-Object { "$($_.Key) $($_.Value)" }) -join ', '))
Write-Host ("  Month-to-date spend: {0}" -f (Format-MoneyMap $out.Summary.MonthToDateSpend))
Write-Host ("  Potential savings:   {0} / month" -f (Format-MoneyMap $out.Summary.PotentialMonthlySavings))
Write-Host "  Report: $($out.Html)"
Write-Host "  CSV:    $($out.Csv)"

if ($PassThru) { $out }
