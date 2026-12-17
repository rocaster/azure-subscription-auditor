# Report generation: self-contained HTML, CSV and JSON.

function ConvertTo-HtmlText {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function Get-AuditSummary {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Findings,
        [AllowEmptyCollection()][object[]]$CostData = @()
    )

    $bySeverity = [ordered]@{}
    foreach ($sev in $script:SeverityOrder.Keys) { $bySeverity[$sev] = @($Findings | Where-Object Severity -eq $sev).Count }

    $byCategory = [ordered]@{}
    foreach ($cat in $script:Categories) { $byCategory[$cat] = @($Findings | Where-Object Category -eq $cat).Count }

    # Potential savings: monthly cost attached to cost findings, grouped by currency.
    # A resource can be flagged by a COST-* rule and by Advisor at the same time (e.g. a stopped VM
    # that Advisor also wants to shut down), so each resource counts once, with its largest value.
    $perResource = @{}
    $savings = [ordered]@{}
    foreach ($f in $Findings | Where-Object { $_.Category -eq 'Cost' -and $null -ne $_.MonthlyCost }) {
        $cur = if ($f.Currency) { $f.Currency } else { '?' }
        $value = [double]$f.MonthlyCost
        if ($f.ResourceId) {
            $key = '{0}|{1}' -f $f.ResourceId.ToLowerInvariant(), $cur
            if ($perResource.ContainsKey($key)) {
                if ($value -le $perResource[$key]) { continue }
                $value -= $perResource[$key]
                $perResource[$key] += $value
            } else {
                $perResource[$key] = $value
            }
        }
        $savings[$cur] = [math]::Round(($savings[$cur] ?? 0) + $value, 2)
    }

    $spend = [ordered]@{}
    foreach ($c in $CostData | Where-Object { $_ }) {
        $cur = if ($c.Currency) { $c.Currency } else { '?' }
        $spend[$cur] = [math]::Round(($spend[$cur] ?? 0) + [double]$c.MonthToDate, 2)
    }

    # With cost data but nothing idle, show an explicit zero instead of "n/a".
    foreach ($cur in $spend.Keys) { if (-not $savings.Contains($cur)) { $savings[$cur] = 0 } }

    [pscustomobject][ordered]@{
        TotalFindings            = $Findings.Count
        BySeverity               = $bySeverity
        ByCategory               = $byCategory
        MonthToDateSpend         = $spend
        PotentialMonthlySavings  = $savings
    }
}

function Format-MoneyMap {
    param([System.Collections.IDictionary]$Map)
    if (-not $Map -or $Map.Count -eq 0) { return 'n/a' }
    return (($Map.GetEnumerator() | ForEach-Object { Format-AuditMoney -Amount $_.Value -Currency $_.Key }) -join ' + ')
}

function New-AuditHtmlReport {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Findings,
        [AllowEmptyCollection()][object[]]$CostData = @(),
        [Parameter(Mandatory)]$Summary,
        [Parameter(Mandatory)][object[]]$Subscriptions,
        [string]$ClientName,
        [datetime]$GeneratedAt = (Get-Date),
        [string[]]$Notes = @()
    )

    $sb = [System.Text.StringBuilder]::new()
    $e = { param($v) ConvertTo-HtmlText $v }

    $subList = ($Subscriptions | ForEach-Object { "$(& $e $_.Name) <span class='muted'>($(& $e $_.Id))</span>" }) -join '<br>'
    $title = if ($ClientName) { "Azure audit - $ClientName" } else { 'Azure audit' }

    [void]$sb.Append(@"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>$(& $e $title)</title>
<style>
  :root { --bg:#f6f7f9; --card:#fff; --text:#1d2330; --muted:#6b7280; --line:#e5e7eb;
          --critical:#b42318; --high:#dc6803; --medium:#ca8a04; --low:#2563eb; --info:#6b7280; --accent:#0f6cbd; }
  * { box-sizing:border-box; }
  body { margin:0; font:14px/1.5 -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; background:var(--bg); color:var(--text); }
  header { background:#0b2540; color:#fff; padding:28px 40px; }
  header h1 { margin:0 0 4px; font-size:24px; font-weight:600; }
  header .meta { color:#c7d2e0; font-size:13px; }
  main { padding:24px 40px 60px; max-width:1400px; margin:0 auto; }
  h2 { font-size:18px; margin:36px 0 12px; }
  .muted { color:var(--muted); }
  .cards { display:grid; grid-template-columns:repeat(auto-fit, minmax(170px, 1fr)); gap:12px; }
  .card { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:14px 16px; }
  .card .label { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.04em; }
  .card .value { font-size:22px; font-weight:600; margin-top:4px; }
  .card.critical .value { color:var(--critical); } .card.high .value { color:var(--high); }
  .card.medium .value { color:var(--medium); } .card.low .value { color:var(--low); } .card.info .value { color:var(--info); }
  table { width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--line); border-radius:8px; overflow:hidden; }
  th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--line); vertical-align:top; }
  th { background:#f1f3f6; font-size:12px; text-transform:uppercase; letter-spacing:.03em; color:#4b5563; }
  tr:last-child td { border-bottom:none; }
  td.num, th.num { text-align:right; white-space:nowrap; }
  .badge { display:inline-block; padding:1px 8px; border-radius:10px; font-size:12px; font-weight:600; color:#fff; white-space:nowrap; }
  .badge.Critical { background:var(--critical); } .badge.High { background:var(--high); }
  .badge.Medium { background:var(--medium); } .badge.Low { background:var(--low); } .badge.Info { background:var(--info); }
  .bar { height:8px; background:var(--accent); border-radius:4px; min-width:2px; }
  .rule { white-space:nowrap; font-size:12px; }
  .resource { font-weight:600; } .rid { color:var(--muted); font-size:11px; word-break:break-all; }
  .toolbar { margin:8px 0 12px; display:flex; gap:8px; flex-wrap:wrap; }
  .toolbar input, .toolbar select { padding:6px 10px; border:1px solid var(--line); border-radius:6px; font:inherit; }
  .notes { background:#fffbeb; border:1px solid #fde68a; border-radius:8px; padding:10px 14px; }
  footer { color:var(--muted); font-size:12px; margin-top:40px; }
</style>
</head>
<body>
<header>
  <h1>$(& $e $title)</h1>
  <div class="meta">Generated $(& $e $GeneratedAt.ToString('yyyy-MM-dd HH:mm')) &middot; read-only audit</div>
  <div class="meta">$subList</div>
</header>
<main>
<h2>Summary</h2>
<div class="cards">
  <div class="card"><div class="label">Month-to-date spend</div><div class="value">$(& $e (Format-MoneyMap $Summary.MonthToDateSpend))</div></div>
  <div class="card"><div class="label">Potential monthly savings</div><div class="value">$(& $e (Format-MoneyMap $Summary.PotentialMonthlySavings))</div></div>
  <div class="card"><div class="label">Findings</div><div class="value">$($Summary.TotalFindings)</div></div>
"@)
    foreach ($sev in $Summary.BySeverity.Keys) {
        [void]$sb.Append("  <div class='card $($sev.ToLowerInvariant())'><div class='label'>$sev</div><div class='value'>$($Summary.BySeverity[$sev])</div></div>`n")
    }
    [void]$sb.Append("</div>`n")

    if ($Notes.Count -gt 0) {
        [void]$sb.Append("<h2>Audit notes</h2><div class='notes'><ul>")
        foreach ($n in $Notes) { [void]$sb.Append("<li>$(& $e $n)</li>") }
        [void]$sb.Append("</ul></div>`n")
    }

    # Cost by resource group
    $groups = @($CostData | Where-Object { $_ } | ForEach-Object { $_.ByGroup } | Where-Object { $_ } | Sort-Object MonthToDate -Descending)
    if ($groups.Count -gt 0) {
        $max = ($groups | Measure-Object MonthToDate -Maximum).Maximum
        [void]$sb.Append("<h2>Spend by resource group (month to date)</h2><table><thead><tr><th>Resource group</th><th>Subscription</th><th class='num'>Cost</th><th style='width:35%'></th></tr></thead><tbody>`n")
        foreach ($g in $groups) {
            $pct = if ($max -gt 0) { [math]::Round(100 * $g.MonthToDate / $max, 1) } else { 0 }
            [void]$sb.Append("<tr><td>$(& $e $g.ResourceGroup)</td><td class='muted'>$(& $e $g.SubscriptionId)</td><td class='num'>$(& $e (Format-AuditMoney -Amount $g.MonthToDate -Currency $g.Currency))</td><td><div class='bar' style='width:$pct%'></div></td></tr>`n")
        }
        [void]$sb.Append("</tbody></table>`n")
    }

    # Findings per category
    $sectionText = @{
        'Cost'           = 'Resources that are billed while idle, plus Azure Advisor cost recommendations. Monthly cost is the actual cost of the resource over the last 30 days.'
        'Security'       = 'Exposure to the internet, secrets outside Key Vault and weak storage settings.'
        'Best practices' = 'Governance, resilience and hygiene items.'
    }
    foreach ($cat in $script:Categories) {
        $items = @($Findings | Where-Object Category -eq $cat | Sort-Object SeverityRank, @{ Expression = { $_.MonthlyCost ?? 0 }; Descending = $true }, ResourceName)
        $id = 'sec-' + ($cat -replace '\W', '').ToLowerInvariant()
        [void]$sb.Append("<h2>$(& $e $cat) <span class='muted'>($($items.Count))</span></h2><p class='muted'>$(& $e $sectionText[$cat])</p>`n")
        if ($items.Count -eq 0) { [void]$sb.Append("<p>No findings.</p>`n"); continue }
        [void]$sb.Append(@"
<div class="toolbar"><input type="search" placeholder="Filter..." oninput="filterTable('$id', this.value)"></div>
<table id="$id"><thead><tr><th>Severity</th><th>Resource</th><th>Finding</th><th>Recommendation</th><th class='num'>Monthly cost</th></tr></thead><tbody>
"@)
        foreach ($f in $items) {
            $resource = if ($f.ResourceName) { "<div class='resource'>$(& $e $f.ResourceName)</div><div class='muted'>$(& $e $f.ResourceType)$(if ($f.ResourceGroup) { ' &middot; ' + (& $e $f.ResourceGroup) })</div>" } else { "<div class='muted'>Subscription $(& $e $f.SubscriptionId)</div>" }
            [void]$sb.Append("<tr><td><span class='badge $($f.Severity)'>$($f.Severity)</span><div class='muted rule'>$(& $e $f.Rule)</div></td><td>$resource</td><td><b>$(& $e $f.Title)</b><div>$(& $e $f.Detail)</div></td><td>$(& $e $f.Recommendation)</td><td class='num'>$(& $e (Format-AuditMoney -Amount $f.MonthlyCost -Currency $f.Currency))</td></tr>`n")
        }
        [void]$sb.Append("</tbody></table>`n")
    }

    [void]$sb.Append(@"
<footer>Generated by azure-subscription-auditor. The audit only reads data; nothing was changed in the subscription. Cost figures come from Azure Cost Management (actual cost, before tax) and Azure Advisor estimates.</footer>
</main>
<script>
function filterTable(id, text) {
  var q = text.toLowerCase();
  document.querySelectorAll('#' + id + ' tbody tr').forEach(function (tr) {
    tr.style.display = tr.textContent.toLowerCase().indexOf(q) >= 0 ? '' : 'none';
  });
}
</script>
</body>
</html>
"@)
    return $sb.ToString()
}

function Export-AuditReport {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Findings,
        [AllowEmptyCollection()][object[]]$CostData = @(),
        [Parameter(Mandatory)][object[]]$Subscriptions,
        [Parameter(Mandatory)][string]$OutputFolder,
        [string]$ClientName,
        [string[]]$Notes = @()
    )

    New-Item -ItemType Directory -Path $OutputFolder -Force | Out-Null
    $generatedAt = Get-Date
    $summary = Get-AuditSummary -Findings $Findings -CostData $CostData

    $html = New-AuditHtmlReport -Findings $Findings -CostData $CostData -Summary $summary `
        -Subscriptions $Subscriptions -ClientName $ClientName -GeneratedAt $generatedAt -Notes $Notes
    $htmlPath = Join-Path $OutputFolder 'report.html'
    Set-Content -Path $htmlPath -Value $html -Encoding utf8

    $csvPath = Join-Path $OutputFolder 'findings.csv'
    $Findings | Sort-Object Category, SeverityRank |
        Select-Object Category, Severity, Rule, Title, ResourceName, ResourceType, ResourceGroup, SubscriptionId, Detail, Recommendation, MonthlyCost, Currency, ResourceId |
        Export-Csv -Path $csvPath -Encoding utf8BOM

    $costCsvPath = Join-Path $OutputFolder 'cost-by-resource-group.csv'
    $groups = @($CostData | Where-Object { $_ } | ForEach-Object { $_.ByGroup } | Where-Object { $_ })
    if ($groups.Count -gt 0) {
        $groups | Export-Csv -Path $costCsvPath -Encoding utf8BOM
    }

    $jsonPath = Join-Path $OutputFolder 'summary.json'
    [ordered]@{
        clientName    = $ClientName
        generatedAt   = $generatedAt.ToString('o')
        subscriptions = @($Subscriptions | ForEach-Object { @{ id = $_.Id; name = $_.Name } })
        summary       = $summary
        notes         = $Notes
        topFindings   = @($Findings | Sort-Object SeverityRank, @{ Expression = { $_.MonthlyCost ?? 0 }; Descending = $true } |
                          Select-Object -First 10 Category, Severity, Title, ResourceName, MonthlyCost, Currency)
    } | ConvertTo-Json -Depth 6 | Set-Content -Path $jsonPath -Encoding utf8

    [pscustomobject]@{
        Html    = $htmlPath
        Csv     = $csvPath
        CostCsv = if ($groups.Count -gt 0) { $costCsvPath } else { $null }
        Json    = $jsonPath
        Summary = $summary
    }
}
