#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Retires decoy-kit Active Directory decoys listed in ad-deployed.json.

.DESCRIPTION
    Objects are matched by objectGUID from the deployed-state file, never by name,
    so a real account that happens to share a name is never touched. Keep the
    matching detection rules enabled for 90 days after retirement: harvested
    credentials and tickets are often used later.

.PARAMETER DecoyId
    Optional. Retire only these decoy IDs (e.g. D14). Default: all.

.EXAMPLE
    .\Remove-HoneyAD.ps1 -StatePath ..\..\build\infra\ad-deployed.json -DecoyId D14 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)][string]$StatePath,
    [string[]]$DecoyId
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$state = Get-Content -Raw -Path $StatePath | ConvertFrom-Json

function Test-Selected($entry) { -not $DecoyId -or $DecoyId -contains $entry.decoy_id }

foreach ($u in @($state.service_accounts) + @($state.admins)) {
    if (-not $u -or -not (Test-Selected $u)) { continue }
    $obj = Get-ADObject -Filter "objectGUID -eq '$($u.object_guid)'" -ErrorAction SilentlyContinue
    if (-not $obj) { Write-Warning "$($u.decoy_id): object $($u.object_guid) not found"; continue }
    if ($PSCmdlet.ShouldProcess($obj.DistinguishedName, "Remove honey account ($($u.decoy_id))")) {
        Remove-ADObject -Identity $obj -Confirm:$false
        Write-Host "[-] $($u.decoy_id) removed $($obj.DistinguishedName)"
    }
}

foreach ($a in @($state.admins)) {
    if (-not $a -or -not (Test-Selected $a) -or -not $a.group_guid) { continue }
    $g = Get-ADGroup -Filter "objectGUID -eq '$($a.group_guid)'" -ErrorAction SilentlyContinue
    if ($g -and -not (Get-ADGroupMember -Identity $g)) {
        if ($PSCmdlet.ShouldProcess($g.DistinguishedName, 'Remove empty honey group')) {
            Remove-ADGroup -Identity $g -Confirm:$false
            Write-Host "[-] removed empty group $($g.Name)"
        }
    }
}

foreach ($c in @($state.laps_computers)) {
    if (-not $c -or -not (Test-Selected $c)) { continue }
    $obj = Get-ADComputer -Filter "objectGUID -eq '$($c.object_guid)'" -ErrorAction SilentlyContinue
    if (-not $obj) { Write-Warning "$($c.decoy_id): computer $($c.object_guid) not found"; continue }
    if ($PSCmdlet.ShouldProcess($obj.DistinguishedName, "Remove honey computer ($($c.decoy_id))")) {
        Remove-ADComputer -Identity $obj -Confirm:$false
        Write-Host "[-] $($c.decoy_id) removed $($obj.DistinguishedName)"
    }
}

Write-Host 'Done. Update the decoy register and keep detections active for 90 days.'
