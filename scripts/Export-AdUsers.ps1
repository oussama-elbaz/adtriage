<#
.SYNOPSIS
  Export the fields adtriage needs from Active Directory. Read-only.
.EXAMPLE
  .\Export-AdUsers.ps1 -Path users.csv
#>
param([string]$Path = "users.csv", [string]$SearchBase)

Import-Module ActiveDirectory
$params = @{
    Filter     = '*'
    Properties = 'LastLogonDate','PasswordLastSet','PasswordNeverExpires','Created',
                 'AccountExpirationDate','MemberOf','userAccountControl','Description','Enabled','ServicePrincipalNames','adminCount','SIDHistory','primaryGroupID'
}
if ($SearchBase) { $params.SearchBase = $SearchBase }

Get-ADUser @params | ForEach-Object {
    [pscustomobject]@{
        SamAccountName        = $_.SamAccountName
        Enabled               = $_.Enabled
        LastLogonDate         = if ($_.LastLogonDate) { $_.LastLogonDate.ToUniversalTime().ToString('o') }
        PasswordLastSet       = if ($_.PasswordLastSet) { $_.PasswordLastSet.ToUniversalTime().ToString('o') }
        PasswordNeverExpires  = $_.PasswordNeverExpires
        Created               = $_.Created.ToUniversalTime().ToString('o')
        AccountExpirationDate = if ($_.AccountExpirationDate) { $_.AccountExpirationDate.ToUniversalTime().ToString('o') }
        userAccountControl    = $_.userAccountControl
        MemberOf              = ($_.MemberOf -join ';')
        Description           = $_.Description
        ServicePrincipalNames = ($_.ServicePrincipalNames -join ';')
        adminCount            = $_.adminCount
        primaryGroupID        = $_.primaryGroupID
        SIDHistory            = ($_.SIDHistory -join ';')
    }
} | Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8
Write-Host "Wrote $Path"
