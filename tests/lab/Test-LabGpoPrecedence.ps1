<#
.SYNOPSIS
    LAB ONLY. Creates throw-away GPOs, links them in several ways, and checks that the "effective"
    value IDWolf computes from a snapshot is the one a domain controller really applies.

.DESCRIPTION
    Run it ON a domain controller, in an elevated PowerShell, as a Domain Admin of the lab domain.
    Needs the GroupPolicy and ActiveDirectory modules (RSAT, already there on a DC).

    It WRITES to the directory (GPOs, links on the Domain Controllers OU and on the domain root)
    and removes everything it made at the end, also when a step fails. Never run it on production.
    It is outside the safety review of the shipped scripts on purpose, like New-Lab*.ps1.

    Each scenario sets the same registry value (HKLM\Software\Policies\IDWolfLab\Winner) to a
    different number in several GPOs, so the number that wins says which GPO won:
      1  two plain links on the DC OU, link order 1 and 2              -> link order 1 wins
      2  plain link on the domain + plain link on the DC OU            -> the OU (closer) wins
      3  enforced on the DC OU + plain on the DC OU, order 1           -> the enforced one wins
      4  enforced on the domain root + enforced on the DC OU           -> the domain root wins
      5  enforced on the domain root + plain link on the DC OU         -> the domain root wins
    For each one it runs gpupdate, reads the real value from the registry, takes a snapshot with
    Collect-ADSnapshot.ps1 and asks IDWolf (Get-EffectiveGpoOrder) which value it thinks wins.
    It also prints the raw gPLink of the DC OU, to see which end of the string is "link order 1".

.EXAMPLE
    .\tests\lab\Test-LabGpoPrecedence.ps1
    .\tests\lab\Test-LabGpoPrecedence.ps1 -KeepSnapshots
#>
[CmdletBinding()]
Param(
    [switch]$KeepSnapshots
)

$ErrorActionPreference = 'Stop'
$root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
foreach ($f in 'Common', 'Checks', 'ChecksHost') { . (Join-Path $root "lib\$f.ps1") }
Import-Module GroupPolicy; Import-Module ActiveDirectory

$domainDn = (Get-ADDomain).DistinguishedName
$dcOu = "OU=Domain Controllers,$domainDn"
$regKey = 'HKLM\Software\Policies\IDWolfLab'
$regPs = 'HKLM:\Software\Policies\IDWolfLab'
$prefix = 'IDWolfLab-Prec-'
$work = Join-Path ([IO.Path]::GetTempPath()) ("idwolf_gpo_lab_" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $work | Out-Null

function New-LabGpo {
    param([string]$Name, [int]$Value)
    $g = New-GPO -Name "$prefix$Name"
    Set-GPRegistryValue -Guid $g.Id -Key $regKey -ValueName Winner -Type DWord -Value $Value | Out-Null
    return $g
}
function Remove-LabLinks {
    foreach ($t in @($dcOu, $domainDn)) {
        foreach ($l in @((Get-GPInheritance -Target $t).GpoLinks | Where-Object { $_.DisplayName -like "$prefix*" })) {
            Remove-GPLink -Guid $l.GpoId -Target $t | Out-Null
        }
    }
}
function Get-RealValue {
    & gpupdate.exe /target:computer /force 2>&1 | Out-Null
    Start-Sleep -Seconds 4
    $p = Get-ItemProperty -Path $regPs -Name Winner -ErrorAction SilentlyContinue
    if ($p) { return [int]$p.Winner } else { return $null }
}
function Get-IdwolfValue {
    param([string]$Tag)
    $out = Join-Path $work "$Tag.json"
    & (Join-Path $root 'Collect-ADSnapshot.ps1') -SkipAcl -SkipAdcs -SkipDns -SkipHealth -OutFile $out 2>&1 | Out-Null
    $snap = Get-Content -LiteralPath $out -Raw | ConvertFrom-Json
    if (-not $snap.gpo.collected) { return $null }
    $order = Get-EffectiveGpoOrder $snap.gpo
    foreach ($g in $order) {
        $rv = Get-Member2 $g 'registryValues'
        $k = @($rv.PSObject.Properties.Name | Where-Object { $_ -match 'IDWolfLab\\Winner$' })[0]
        if ($k) { return (Get-RegInt $rv.$k) }
    }
    return $null
}

$results = @()
try {
    $g1 = New-LabGpo 'G1' 1; $g2 = New-LabGpo 'G2' 2; $g3 = New-LabGpo 'G3' 3; $g4 = New-LabGpo 'G4' 4

    $scenarios = @(
        @{ Name = '1 two plain links on the DC OU (order 1 and 2)'; Expect = 1
            Links = @(@{ G = $g2; T = $dcOu; E = 'No'; O = 1 }, @{ G = $g1; T = $dcOu; E = 'No'; O = 1 }) }   # g1 added last at order 1; g2 becomes order 2
        @{ Name = '2 plain domain link + plain DC OU link'; Expect = 2
            Links = @(@{ G = $g1; T = $domainDn; E = 'No'; O = 1 }, @{ G = $g2; T = $dcOu; E = 'No'; O = 1 }) }
        @{ Name = '3 enforced + plain on the DC OU'; Expect = 3
            Links = @(@{ G = $g1; T = $dcOu; E = 'No'; O = 1 }, @{ G = $g3; T = $dcOu; E = 'Yes'; O = 2 }) }
        @{ Name = '4 enforced on the domain + enforced on the DC OU'; Expect = 4
            Links = @(@{ G = $g4; T = $domainDn; E = 'Yes'; O = 1 }, @{ G = $g3; T = $dcOu; E = 'Yes'; O = 1 }) }
        @{ Name = '5 enforced on the domain + plain on the DC OU'; Expect = 4
            Links = @(@{ G = $g4; T = $domainDn; E = 'Yes'; O = 1 }, @{ G = $g1; T = $dcOu; E = 'No'; O = 1 }) }
    )

    foreach ($s in $scenarios) {
        Write-Host "`n== $($s.Name)" -ForegroundColor Cyan
        Remove-LabLinks
        foreach ($l in $s.Links) {
            New-GPLink -Guid $l.G.Id -Target $l.T -LinkEnabled Yes -Enforced $l.E -Order $l.O | Out-Null
        }
        Write-Host "   gPLink on the DC OU: $((Get-ADObject $dcOu -Properties gPLink).gPLink)"
        $real = Get-RealValue
        $tag = ($s.Name -split ' ')[0]
        $mine = Get-IdwolfValue $tag
        $ok = ($null -ne $real -and $real -eq $mine -and $real -eq $s.Expect)
        Write-Host ("   expected {0}   real on this DC {1}   IDWolf {2}   {3}" -f $s.Expect, $real, $mine, $(if ($ok) { 'OK' } else { 'MISMATCH' })) -ForegroundColor $(if ($ok) { 'Green' } else { 'Red' })
        $results += [pscustomobject]@{ Scenario = $s.Name; Expected = $s.Expect; Real = $real; IDWolf = $mine; Ok = $ok }
    }
}
finally {
    Write-Host "`nCleaning up" -ForegroundColor DarkGray
    try { Remove-LabLinks } catch { Write-Warning "links: $($_.Exception.Message)" }
    foreach ($g in @(Get-GPO -All | Where-Object { $_.DisplayName -like "$prefix*" })) { try { Remove-GPO -Guid $g.Id } catch { Write-Warning "GPO $($g.DisplayName): $($_.Exception.Message)" } }
    if (-not $KeepSnapshots) { Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue } else { Write-Host "Snapshots kept in $work" }
}

Write-Host ''
$results | Format-Table -AutoSize
$bad = @($results | Where-Object { -not $_.Ok }).Count
if ($bad) { Write-Host "$bad scenario(s) differ: IDWolf and the DC disagree about which GPO wins." -ForegroundColor Red; exit 1 }
Write-Host 'All scenarios agree.' -ForegroundColor Green
