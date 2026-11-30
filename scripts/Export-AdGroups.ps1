<#
.SYNOPSIS
  Export group nesting (Name, MemberOf) for adtriage --groups. Read-only.
.EXAMPLE
  .\Export-AdGroups.ps1 -Path groups.csv
#>
param([string]$Path = "groups.csv", [string]$SearchBase)

Import-Module ActiveDirectory
$params = @{ Filter = '*'; Properties = 'MemberOf' }
if ($SearchBase) { $params.SearchBase = $SearchBase }

Get-ADGroup @params | ForEach-Object {
    [pscustomobject]@{ Name = $_.Name; MemberOf = ($_.MemberOf -join ';') }
} | Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8
Write-Host "Wrote $Path"
