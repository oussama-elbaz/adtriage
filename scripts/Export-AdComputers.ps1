<#
.SYNOPSIS
  Export computer accounts for adtriage --computers. Read-only.
.EXAMPLE
  .\Export-AdComputers.ps1 -Path computers.csv
#>
param([string]$Path = "computers.csv", [string]$SearchBase)

Import-Module ActiveDirectory
$params = @{ Filter = '*'; Properties = 'LastLogonDate','PasswordLastSet','OperatingSystem','Enabled' }
if ($SearchBase) { $params.SearchBase = $SearchBase }

Get-ADComputer @params | ForEach-Object {
    [pscustomobject]@{
        Name            = $_.Name
        Enabled         = $_.Enabled
        LastLogonDate   = if ($_.LastLogonDate) { $_.LastLogonDate.ToUniversalTime().ToString('o') }
        PasswordLastSet = if ($_.PasswordLastSet) { $_.PasswordLastSet.ToUniversalTime().ToString('o') }
        OperatingSystem = $_.OperatingSystem
    }
} | Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8
Write-Host "Wrote $Path"
