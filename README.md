# Azure Subscription Auditor

A read-only PowerShell audit for Azure subscriptions. It finds resources that cost money while doing nothing, security exposures and best-practice gaps, and produces a report you can hand to a client:

- `report.html`: self-contained report with a summary, spend per resource group and findings grouped by severity
- `findings.csv`: every finding, ready for Excel
- `cost-by-resource-group.csv`: month-to-date spend per resource group
- `summary.json`: totals and the top 10 findings, for automation (e-mail, WhatsApp, n8n, etc.)

The audit **never changes anything** in the subscription. It only reads through Azure Resource Graph, Cost Management and Azure Advisor.

## Screenshots

> All screenshots use **fictional sample data**. Run `./examples/New-SampleReport.ps1` to build the same report locally.

**Running the audit**

![Console output of a sample audit run](docs/images/console.png)

**Report summary and spend by resource group** (`report.html`)

![Report summary with spend, potential savings and findings by severity](docs/images/report-summary.png)

**Findings with severity, recommendation and monthly cost** (`report.html`)

![Cost and security findings in the HTML report](docs/images/report-findings.png)

**Exported findings opened in a spreadsheet** (`findings.csv`)

![findings.csv opened in a spreadsheet](docs/images/findings-csv.png)

## What it checks

### Cost

| Rule | Finding | Severity |
|------|---------|----------|
| COST-001 | Unattached managed disks | Medium |
| COST-002 | Public IPs not associated with anything | Medium (Low for Basic dynamic) |
| COST-003 | VMs stopped from the OS but not deallocated (compute still billed) | High |
| COST-004 | Deallocated VMs (their disks are still billed) | Low |
| COST-005 | Snapshots older than `-SnapshotAgeDays` (default 90) | Low |
| COST-006 | App Service Plans with no apps | Medium |
| ADV-001 | Azure Advisor cost recommendations (right-size, reservations, ...) | Advisor impact |

For idle resources, **Monthly cost** is the actual cost of that resource over the last 30 days, taken from Cost Management. The sum of these values is shown as **Potential monthly savings**. For Advisor recommendations, Advisor's own savings estimate is used.

### Security

| Rule | Finding | Severity |
|------|---------|----------|
| SEC-001 | NSG inbound rule open to the internet (`*`, `0.0.0.0/0`, `Internet`) | Critical for all ports, SSH, RDP, SMB and database ports; High for FTP, Telnet, WinRM, VNC, RPC; Medium for others. Rules that only open 80/443 are ignored. |
| SEC-002 | Passwords, keys, tokens or connection strings in App Settings / connection strings instead of Key Vault references | High |
| SEC-003 | Storage account allows anonymous blob access | High (Medium if not explicitly disabled) |
| SEC-004 | Storage account accepts HTTP | High |
| SEC-005 | Storage account minimum TLS below 1.2 | Medium |
| SEC-006 | Storage account reachable from all networks | Low |
| SEC-007 | Key Vault without purge protection | Medium |
| SEC-008 | Key Vault reachable from all networks | Low |
| ADV-001 | Azure Advisor security recommendations | Advisor impact |

Secret **values are never written** to the report, only the setting names.

### Best practices

| Rule | Finding | Severity |
|------|---------|----------|
| BP-001 | Resource groups and resources missing required tags (default `client`, `environment`, `owner`) | Low |
| BP-002 | VMs not protected by Azure Backup | Medium |
| BP-003 | Network interfaces not attached to anything | Low |
| ADV-001 | Azure Advisor reliability, performance and operational excellence recommendations | Advisor impact |

## Requirements

- PowerShell 7.2 or later (Windows, macOS or Linux)
- Modules `Az.Accounts` and `Az.ResourceGraph`

```powershell
Install-Module Az.Accounts, Az.ResourceGraph -Scope CurrentUser
```

## Permissions

| What | Role |
|------|------|
| Resources, NSGs, storage, Key Vault, Advisor, backup, cost | **Reader** on the subscription (Cost Management Reader also works for cost) |
| App Settings check (SEC-002) | Reader does **not** allow listing Web App configuration. Create the custom role in [`examples/auditor-role.json`](examples/auditor-role.json) and assign it next to Reader, or run with `-SkipAppSettings`. |

Create and assign the custom role (replace the subscription ID in the JSON first):

```powershell
New-AzRoleDefinition -InputFile ./examples/auditor-role.json
New-AzRoleAssignment -ObjectId <principal-object-id> -RoleDefinitionName 'Subscription Auditor (App Settings read)' -Scope /subscriptions/<subscription-id>
```

If the permission is missing, the audit continues and the report shows an Info note instead.

## Usage

```powershell
Connect-AzAccount -Tenant <client-tenant-id>

# Current subscription
./Invoke-AzureAudit.ps1 -ClientName "Contoso"

# Specific subscriptions, custom tags
./Invoke-AzureAudit.ps1 -SubscriptionId <sub-1>, <sub-2> -ClientName "Contoso" `
    -RequiredTags client, environment, owner, cost-center -SnapshotAgeDays 60
```

Reports are written to `./reports/audit-<client>-<yyyyMMdd-HHmm>/`.

| Parameter | Default | Description |
|-----------|---------|-------------|
| `-SubscriptionId` | current context | One or more subscription IDs |
| `-ClientName` | | Shown in the report title and folder name |
| `-OutputPath` | `./reports` | Where report folders are created |
| `-RequiredTags` | `client, environment, owner` | Tags checked by BP-001 |
| `-SnapshotAgeDays` | `90` | Age limit for COST-005 |
| `-SkipCost` | | Do not query Cost Management |
| `-SkipAppSettings` | | Do not inspect App Settings |
| `-SkipTags` | | Do not check tags |
| `-SkipAdvisor` | | Leave Advisor recommendations out |
| `-PassThru` | | Return the output paths and summary as an object |

### Preview the report without Azure

```powershell
./examples/New-SampleReport.ps1
```

This builds a report from fictional data so you can see the layout.

## Running monthly

[`examples/monthly-audit.yml`](examples/monthly-audit.yml) is a GitHub Actions workflow that signs in with OIDC (no stored secret), runs the audit on the 1st of each month and keeps the report as a workflow artifact. Copy it to `.github/workflows/` in a **private** repository. `summary.json` can then be sent to e-mail, Teams or WhatsApp by n8n or another step.

## Tests

The rule logic and the checks are covered by Pester tests that use fake data, so they run without Azure:

```powershell
Install-Module Pester -MinimumVersion 5.5 -Scope CurrentUser
Invoke-Pester ./tests
```

## Project layout

```
Invoke-AzureAudit.ps1     entry point
src/Helpers.ps1           finding model, Resource Graph paging, REST calls with retry
src/Cost.ps1              Cost Management queries and idle-resource checks
src/Security.ps1          NSG, App Settings, storage and Key Vault checks
src/BestPractices.ps1     tags, Advisor, backup, orphaned NICs
src/Report.ps1            HTML, CSV and JSON output
examples/                 custom role, GitHub Actions workflow, sample report
tests/                    Pester tests
```

## Limitations

- Cost data is not available for some offers (for example, sponsorships or CSP subscriptions without cost access). The audit still runs and lists idle resources without a monthly cost.
- App Service deployment slots are not inspected yet.
- SQL Server firewall rules and public endpoints of PaaS databases are not checked yet.
- Azure Resource Graph data can lag a few minutes behind recent changes.

## License

[MIT](LICENSE)
