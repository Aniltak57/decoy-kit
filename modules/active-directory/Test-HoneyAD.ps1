#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Makes a controlled test touch on each AD decoy so you can confirm the SIEM alert.

.DESCRIPTION
    - Service accounts: requests one Kerberos service ticket for the decoy SPN (event 4769).
    - Admins: attempts one LDAP bind with a wrong password (4771 / 4776 / 4625).
    - Computers: reads the LAPS password attribute (4662, if auditing is enabled).

    Run from a domain-joined host under a named test account, inside an approved
    change window, and tell the SOC first. Each touch must produce a P1 incident
    within 5 minutes; record the result in the decoy register.
#>
[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$StatePath)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'
Import-Module ActiveDirectory
$state = Get-Content -Raw -Path $StatePath | ConvertFrom-Json
$started = Get-Date

foreach ($svc in @($state.service_accounts)) {
    if (-not $svc) { continue }
    try {
        Add-Type -AssemblyName System.IdentityModel
        $null = New-Object System.IdentityModel.Tokens.KerberosRequestorSecurityToken -ArgumentList $svc.spn
        Write-Host "[test] $($svc.decoy_id) service ticket requested for $($svc.spn) -> expect 4769"
    } catch { Write-Warning "$($svc.decoy_id): ticket request failed: $_" }
}

foreach ($adm in @($state.admins)) {
    if (-not $adm) { continue }
    $domain = $state.domain
    try {
        $entry = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$domain", "$domain\$($adm.sam_account_name)", 'decoy-kit-test-wrong-password')
        $null = $entry.NativeObject
    } catch {
        Write-Host "[test] $($adm.decoy_id) failed bind as $($adm.sam_account_name) -> expect 4771/4776/4625"
    }
}

foreach ($c in @($state.laps_computers)) {
    if (-not $c) { continue }
    $props = @($c.audited_attributes | ForEach-Object { $_.name })
    if ($props.Count -eq 0) { Write-Warning "$($c.decoy_id): no audited attributes recorded"; continue }
    try {
        $null = Get-ADComputer -Filter "objectGUID -eq '$($c.object_guid)'" -Properties $props
        Write-Host "[test] $($c.decoy_id) LAPS attributes read on $($c.computer_name) -> expect 4662"
    } catch { Write-Warning "$($c.decoy_id): read failed: $_" }
}

Write-Host "`nTest touches finished at $(Get-Date -Format o) (started $($started.ToString('o')))."
Write-Host 'Confirm one incident per decoy in the SIEM within 5 minutes.'
