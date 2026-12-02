<#
.SYNOPSIS
    One script: exports Intune devices, finds WHY non-compliant devices fail,
    and (optionally) builds the HTML report.

.DESCRIPTION
    1. Connects to Microsoft Graph once (read-only scopes).
    2. Exports all managed devices        -> intune_devices.json
    3. For each non-compliant device, gets the failing policies and the failing
       settings inside them               -> policy_failures.json (one row per failed setting)
    4. With -RunReport, calls compliance_report.py to build report.html + action_list.csv

    Requires:  Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
    Scopes:    DeviceManagementManagedDevices.Read.All, DeviceManagementConfiguration.Read.All

.PARAMETER UseDeviceCode
    Sign in with a device code instead of a browser window. Helps if the browser prompt loops.

.PARAMETER Disconnect
    Sign out at the end. By default the session is kept so the next run does not ask again.

.PARAMETER Limit
    Only check the first N non-compliant devices. Use this for a first test run.

.EXAMPLE
    .\Get-IntuneComplianceData.ps1 -Limit 3 -Verbose
    .\Get-IntuneComplianceData.ps1 -RunReport
#>
[CmdletBinding()]
param(
    [string]$DevicesPath  = ".\intune_devices.json",
    [string]$FailuresPath = ".\policy_failures.json",
    [string]$TenantId,
    [int]$Limit = 0,
    [int]$DelayMs = 300,
    [switch]$RunReport,
    [switch]$UseDeviceCode,
    [switch]$Disconnect,
    [string]$ReportScript = ".\compliance_report.py",
    [string]$OutDir = ".\output"
)

$ErrorActionPreference = "Stop"

# Only the Authentication module is needed. Devices are read with plain REST calls,
# which avoids version mismatches between Graph SDK modules (a common cause of repeated sign-ins).
if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    throw "Run: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser"
}
Import-Module Microsoft.Graph.Authentication

# ---------------------------------------------------------------- connect (once, reuse if possible)
$needed  = "DeviceManagementManagedDevices.Read.All", "DeviceManagementConfiguration.Read.All"
$context = Get-MgContext
$hasAll  = $context -and -not ($needed | Where-Object { $_ -notin $context.Scopes })

if ($hasAll -and (-not $TenantId -or $context.TenantId -eq $TenantId)) {
    Write-Host "Reusing existing Graph session for $($context.Account)"
}
else {
    $connect = @{ Scopes = $needed; NoWelcome = $true; ContextScope = "CurrentUser" }
    if ($TenantId)      { $connect.TenantId = $TenantId }
    if ($UseDeviceCode) { $connect.UseDeviceAuthentication = $true }   # works on old and new SDK versions
    Connect-MgGraph @connect
}

# ---------------------------------------------------------------- helpers
function Format-Date($value) {
    if ($null -eq $value) { return $null }
    return ([datetime]$value).ToUniversalTime().ToString("o")
}

# Graph call with exponential backoff on throttling / transient errors.
function Invoke-GraphRetry {
    param([string]$Method, [string]$Uri, [string]$Body, [int]$MaxRetries = 5)
    for ($try = 1; $try -le $MaxRetries; $try++) {
        try {
            $p = @{ Method = $Method; Uri = $Uri }
            if ($Body) { $p.Body = $Body; $p.ContentType = "application/json" }
            return Invoke-MgGraphRequest @p
        }
        catch {
            $status = $null
            if ($_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
            if (($status -in 429, 500, 502, 503, 504) -and $try -lt $MaxRetries) {
                $wait = [math]::Pow(2, $try) * 2
                Write-Warning "HTTP $status - retrying in $wait s (attempt $try of $MaxRetries)"
                Start-Sleep -Seconds $wait
            }
            else { throw }
        }
    }
}

function Save-Json($obj, $path) {
    ConvertTo-Json -InputObject @($obj) -Depth 5 | Set-Content -Path $path -Encoding UTF8
}

# ---------------------------------------------------------------- step 1: devices
Write-Host "[1/3] Reading managed devices from Intune..."
$properties = "id", "deviceName", "userPrincipalName", "operatingSystem", "osVersion",
              "complianceState", "isEncrypted", "manufacturer", "model",
              "managedDeviceOwnerType", "enrolledDateTime", "lastSyncDateTime"

$select = ($properties -join ",")
$uri    = "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?`$select=$select&`$top=500"
$raw    = [System.Collections.Generic.List[object]]::new()
while ($uri) {
    $page = Invoke-GraphRetry -Method GET -Uri $uri
    foreach ($item in $page.value) { $raw.Add($item) }
    $uri = $page.'@odata.nextLink'
}

$devices = foreach ($d in $raw) {
    [ordered]@{
        id                     = $d.id
        deviceName             = $d.deviceName
        userPrincipalName      = $d.userPrincipalName
        operatingSystem        = $d.operatingSystem
        osVersion              = $d.osVersion
        complianceState        = "$($d.complianceState)"
        isEncrypted            = $d.isEncrypted
        manufacturer           = $d.manufacturer
        model                  = $d.model
        managedDeviceOwnerType = "$($d.managedDeviceOwnerType)"
        enrolledDateTime       = Format-Date $d.enrolledDateTime
        lastSyncDateTime       = Format-Date $d.lastSyncDateTime
    }
}
Save-Json $devices $DevicesPath
Write-Host "      Exported $(@($devices).Count) devices to $DevicesPath"

# ---------------------------------------------------------------- step 2: failure reasons
$bad = @($devices | Where-Object { $_.complianceState -ne "compliant" })
if ($Limit -gt 0) { $bad = $bad | Select-Object -First $Limit }
Write-Host "[2/3] Finding failure reasons for $($bad.Count) non-compliant devices..."

$results   = [System.Collections.Generic.List[object]]::new()
$failedDev = 0
$i = 0

foreach ($device in $bad) {
    $i++
    Write-Progress -Activity "Checking non-compliant devices" `
        -Status "$i / $($bad.Count): $($device.deviceName)" -PercentComplete ($i / $bad.Count * 100)
    Write-Verbose "Device $($device.deviceName) ($($device.id))"

    try {
        $states = Invoke-GraphRetry -Method GET `
            -Uri "https://graph.microsoft.com/beta/deviceManagement/managedDevices/$($device.id)/deviceCompliancePolicyStates"

        foreach ($policy in $states.value) {
            if ($policy.state -notin "nonCompliant", "error", "conflict") { continue }
            Write-Verbose "  Policy: $($policy.displayName) [$($policy.state)]"

            # Page through the settings report (100 rows at a time).
            $skip = 0
            do {
                $body = @{
                    select  = @(); skip = $skip; top = 100; search = ""
                    filter  = "(DeviceId eq '$($device.id)') and (PolicyId eq '$($policy.id)') and (PolicyVersion eq '$($policy.version)')"
                    orderBy = @("SettingName asc")
                } | ConvertTo-Json -Depth 10

                $report = Invoke-GraphRetry -Method POST `
                    -Uri "https://graph.microsoft.com/beta/deviceManagement/reports/getDevicePolicySettingsComplianceReport" `
                    -Body $body

                $columns = @($report.Schema | ForEach-Object { $_.Column })
                $rows    = @($report.Values)

                foreach ($row in $rows) {
                    $obj = @{}
                    for ($c = 0; $c -lt $columns.Count; $c++) { $obj[$columns[$c]] = $row[$c] }
                    if ($obj.SettingStatus_loc -in "Compliant", "Not applicable") { continue }

                    $results.Add([PSCustomObject]@{
                        deviceId          = $device.id
                        deviceName        = $device.deviceName
                        userPrincipalName = $device.userPrincipalName
                        policyName        = $policy.displayName
                        policyState       = $policy.state
                        settingName       = $obj.SettingNm_loc
                        settingStatus     = $obj.SettingStatus_loc
                        details           = $obj.StateDetails_loc
                        errorCode         = $obj.ErrorCode
                    })
                }
                $skip += 100
            } while ($rows.Count -eq 100 -and $skip -lt [int]$report.TotalRowCount)
        }
    }
    catch {
        $failedDev++
        Write-Warning "Failed $($device.deviceName): $($_.Exception.Message)"
    }

    if ($i % 25 -eq 0) { Save-Json $results $FailuresPath }   # checkpoint
    Start-Sleep -Milliseconds $DelayMs
}

Save-Json $results $FailuresPath
Write-Host "      Saved $($results.Count) failed settings across $($bad.Count) devices to $FailuresPath"
if ($failedDev) { Write-Warning "$failedDev device(s) errored and have no detail. Re-run or check permissions." }

if ($Disconnect) { Disconnect-MgGraph | Out-Null }

# ---------------------------------------------------------------- step 3: report
if ($RunReport) {
    Write-Host "[3/3] Building report..."
    $py = Get-Command python -ErrorAction SilentlyContinue
    if (-not $py) { $py = Get-Command py -ErrorAction SilentlyContinue }
    if (-not $py) { throw "Python not found on PATH. Run manually: python compliance_report.py $DevicesPath --failures $FailuresPath" }
    & $py.Source $ReportScript $DevicesPath --failures $FailuresPath --out-dir $OutDir
    if ($LASTEXITCODE -eq 0) { Invoke-Item (Join-Path $OutDir "report.html") }
}
else {
    Write-Host "[3/3] Done. Build the report with:"
    Write-Host "      python compliance_report.py $DevicesPath --failures $FailuresPath"
}