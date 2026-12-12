#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Creates decoy-kit Active Directory decoys: a Kerberoastable honey service
    account, a honey admin account and a honey computer with an audited LAPS
    password attribute.

.DESCRIPTION
    Reads build/infra/ad-decoys.json (written by `decoyctl generate`) and creates
    each decoy. Writes ad-deployed.json with the objects' GUIDs, which
    `decoyctl detections --ad-values` needs for the LAPS-read rule and which
    Remove-HoneyAD.ps1 uses to clean up.

    Decoys carry no marker attribute: nothing on the object says it is a decoy.
    The deployed-state file is the only record, so store it with the register.

    Run as a Domain Admin (or delegated rights on the target OUs) from a host with
    RSAT AD tools. Use -WhatIf to preview.

.PARAMETER ConfigPath
    Path to ad-decoys.json.

.PARAMETER StatePath
    Where to write ad-deployed.json. Defaults next to ConfigPath.

.EXAMPLE
    .\Deploy-HoneyAD.ps1 -ConfigPath ..\..\build\infra\ad-decoys.json -WhatIf
    .\Deploy-HoneyAD.ps1 -ConfigPath ..\..\build\infra\ad-decoys.json
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)][string]$ConfigPath,
    [string]$StatePath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

if (-not $StatePath) { $StatePath = Join-Path (Split-Path -Parent (Resolve-Path $ConfigPath)) 'ad-deployed.json' }
$config = Get-Content -Raw -Path $ConfigPath | ConvertFrom-Json

$script:PasswordAlphabet = [char[]]'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+'

function Get-RandomCharArray([int]$Length) {
    # Cryptographically random characters drawn from $script:PasswordAlphabet.
    # Returns a char[]; callers clear it once they have consumed it.
    #
    # Rejection sampling keeps the draw uniform. Taking $byte % $n directly would
    # favour the first (256 % $n) characters, because 256 is not a whole multiple
    # of $n: with 69 characters those first 49 come up 4 times per 256 bytes
    # against 3 for the other 20, a 33% bias. Bytes landing at or above the
    # largest whole multiple of $n are discarded and redrawn instead.
    $n = $script:PasswordAlphabet.Length
    if ($n -lt 2 -or $n -gt 256) { throw "PasswordAlphabet must hold 2-256 characters (it has $n)." }
    $limit = 256 - (256 % $n)

    $chars = New-Object char[] $Length
    $draw = New-Object byte[] 1
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        for ($i = 0; $i -lt $Length; $i++) {
            do { $rng.GetBytes($draw) } while ($draw[0] -ge $limit)
            $chars[$i] = $script:PasswordAlphabet[$draw[0] % $n]
        }
    } finally {
        [array]::Clear($draw, 0, $draw.Length)
        $rng.Dispose()
    }
    return ,$chars
}

function New-RandomPasswordSecureString([int]$Length = 64) {
    # Appends straight into a SecureString, so the account password is never
    # materialised as a plaintext System.String (which stays readable on the
    # managed heap until a GC pass, and is why PSScriptAnalyzer rejects the
    # plain-text-to-SecureString conversion). Nothing needs these passwords back:
    # the decoy accounts exist to be attacked, never signed into.
    $chars = Get-RandomCharArray -Length $Length
    try {
        $secure = New-Object System.Security.SecureString
        foreach ($c in $chars) { $secure.AppendChar($c) }
        $secure.MakeReadOnly()
        return $secure
    } finally {
        [array]::Clear($chars, 0, $chars.Length)
    }
}

function New-RandomLureString([int]$Length = 20) {
    # Only for ms-Mcs-AdmPwd, which legacy LAPS defines as a clear-text attribute,
    # so this value has to be a String. It is bait meant to be read by whoever is
    # enumerating LAPS, not a credential that opens anything.
    $chars = Get-RandomCharArray -Length $Length
    try { return (-join $chars) } finally { [array]::Clear($chars, 0, $chars.Length) }
}

function Get-SchemaGuid([string]$LdapDisplayName) {
    $schemaNC = (Get-ADRootDSE).schemaNamingContext
    $attr = Get-ADObject -SearchBase $schemaNC -LDAPFilter "(lDAPDisplayName=$LdapDisplayName)" -Properties schemaIDGUID
    if ($attr) { return [guid]$attr.schemaIDGUID }
    return $null
}

function Add-ReadAuditRule([string]$DistinguishedName, [guid]$AttributeGuid) {
    # Audit every successful read of one attribute by Everyone (generates event 4662 on DCs
    # when "Audit Directory Service Access" success auditing is enabled).
    $everyone = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
    $rule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule(
        $everyone,
        [System.DirectoryServices.ActiveDirectoryRights]::ReadProperty,
        [System.Security.AccessControl.AuditFlags]::Success,
        $AttributeGuid,
        [System.DirectoryServices.ActiveDirectorySecurityInheritance]::None)
    $acl = Get-Acl -Path "AD:\$DistinguishedName" -Audit
    $acl.AddAuditRule($rule)
    Set-Acl -Path "AD:\$DistinguishedName" -AclObject $acl
}

$state = [ordered]@{
    deployed_at       = (Get-Date).ToUniversalTime().ToString('o')
    domain            = (Get-ADDomain).DNSRoot
    service_accounts  = @()
    admins            = @()
    laps_computers    = @()
}

# --- Honey service accounts (Kerberoasting) -----------------------------------
foreach ($svc in $config.service_accounts) {
    $sam = $svc.sam_account_name
    if (Get-ADUser -Filter "SamAccountName -eq '$sam'" -ErrorAction SilentlyContinue) {
        Write-Warning "$($svc.decoy_id): user $sam already exists, skipping"
        continue
    }
    if ($PSCmdlet.ShouldProcess($sam, 'Create honey service account with SPN')) {
        $pw = New-RandomPasswordSecureString -Length 64
        New-ADUser -Name $svc.display_name -SamAccountName $sam -Path $svc.ou -AccountPassword $pw `
            -Enabled $true -PasswordNeverExpires $true -CannotChangePassword $true `
            -Description $svc.description
        Set-ADUser -Identity $sam -ServicePrincipalNames @{ Add = $svc.spn }
        $u = Get-ADUser -Identity $sam -Properties objectGUID
        $state.service_accounts += [ordered]@{
            decoy_id = $svc.decoy_id; sam_account_name = $sam; spn = $svc.spn
            object_guid = $u.objectGUID.ToString(); distinguished_name = $u.DistinguishedName
        }
        Write-Host "[+] $($svc.decoy_id) honey service account $sam with SPN $($svc.spn)"
    }
}

# --- Honey admins --------------------------------------------------------------
foreach ($adm in $config.admins) {
    $sam = $adm.sam_account_name
    if (Get-ADUser -Filter "SamAccountName -eq '$sam'" -ErrorAction SilentlyContinue) {
        Write-Warning "$($adm.decoy_id): user $sam already exists, skipping"
        continue
    }
    if ($PSCmdlet.ShouldProcess($sam, 'Create honey admin account')) {
        $pw = New-RandomPasswordSecureString -Length 64
        New-ADUser -Name $adm.display_name -SamAccountName $sam -DisplayName $adm.display_name -Path $adm.ou `
            -AccountPassword $pw -Enabled $true -PasswordNeverExpires $true -CannotChangePassword $true
        if ($adm.deny_all_logon_hours) {
            # 21 zero bytes = no permitted logon hours. Attempts still authenticate far enough to log events.
            Set-ADUser -Identity $sam -Replace @{ logonHours = [byte[]](New-Object byte[] 21) }
        }
        $groupGuid = $null
        if ($adm.group_name) {
            $g = Get-ADGroup -Filter "Name -eq '$($adm.group_name)'" -ErrorAction SilentlyContinue
            if (-not $g) {
                # A group that sounds privileged but is granted nothing anywhere.
                New-ADGroup -Name $adm.group_name -GroupScope Global -GroupCategory Security -Path $adm.ou
                $g = Get-ADGroup -Identity $adm.group_name
            }
            Add-ADGroupMember -Identity $g -Members $sam
            $groupGuid = $g.ObjectGUID.ToString()
        }
        $u = Get-ADUser -Identity $sam -Properties objectGUID
        $state.admins += [ordered]@{
            decoy_id = $adm.decoy_id; sam_account_name = $sam; object_guid = $u.objectGUID.ToString()
            distinguished_name = $u.DistinguishedName; group_name = $adm.group_name; group_guid = $groupGuid
        }
        Write-Host "[+] $($adm.decoy_id) honey admin $sam (group: $($adm.group_name))"
    }
}

# --- Honey computers with audited LAPS attribute ---------------------------------
$lapsAttrs = @('ms-Mcs-AdmPwd', 'msLAPS-Password', 'msLAPS-EncryptedPassword') |
    ForEach-Object { $g = Get-SchemaGuid $_; if ($g) { [pscustomobject]@{ Name = $_; Guid = $g } } }
if (-not $lapsAttrs -and $config.laps_computers.Count -gt 0) {
    Write-Warning 'No LAPS attributes found in the schema; honey computers will be created without a LAPS audit rule.'
}

foreach ($pc in $config.laps_computers) {
    $name = $pc.computer_name
    if (Get-ADComputer -Filter "Name -eq '$name'" -ErrorAction SilentlyContinue) {
        Write-Warning "$($pc.decoy_id): computer $name already exists, skipping"
        continue
    }
    if ($PSCmdlet.ShouldProcess($name, 'Create honey computer with LAPS read auditing')) {
        New-ADComputer -Name $name -SamAccountName "$name`$" -Path $pc.ou -Enabled $true -Description $pc.description
        $c = Get-ADComputer -Identity $name -Properties objectGUID
        $legacy = $lapsAttrs | Where-Object { $_.Name -eq 'ms-Mcs-AdmPwd' }
        if ($legacy) {
            # Legacy LAPS stores the password in clear text; give it a believable value and expiry.
            [long]$expiry = (Get-Date).AddDays(21).ToFileTimeUtc()
            Set-ADComputer -Identity $name -Replace @{ 'ms-Mcs-AdmPwd' = (New-RandomLureString -Length 20); 'ms-Mcs-AdmPwdExpirationTime' = $expiry }
        }
        foreach ($a in $lapsAttrs) { Add-ReadAuditRule -DistinguishedName $c.DistinguishedName -AttributeGuid $a.Guid }
        $state.laps_computers += [ordered]@{
            decoy_id = $pc.decoy_id; computer_name = $name; object_guid = $c.ObjectGUID.ToString()
            distinguished_name = $c.DistinguishedName
            audited_attributes = @($lapsAttrs | ForEach-Object { [ordered]@{ name = $_.Name; schema_guid = $_.Guid.ToString() } })
        }
        Write-Host "[+] $($pc.decoy_id) honey computer $name (audited: $((@($lapsAttrs).Name) -join ', '))"
    }
}

if (-not $WhatIfPreference) {
    $state | ConvertTo-Json -Depth 6 | Set-Content -Path $StatePath -Encoding UTF8
    Write-Host "`nState written to $StatePath"
    Write-Host 'Next: decoyctl detections --ad-values' $StatePath
    Write-Host 'Then check the audit policy on all DCs (see modules/active-directory/README.md).'
}
