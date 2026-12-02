# Changelog

## 1.17 - 2026-12-02

Three detection fixes found in a review of the checks.

- **Entra: PIM-eligible admins are checked like active ones.** The admin hygiene checks (MFA,
  phishing-resistant method, inactivity, password age, guest, synced from on-premises, licences,
  non-admin app owner) only saw direct, active role members, so a tenant that keeps everyone
  eligible looked cleaner than one with standing admins. Eligible users now join them, and count
  towards the Global Administrator totals (one permanent plus three eligible is no longer too few).
  Admins who hold a role only through a group are still not expanded: the collector does not read
  group members yet.
- **GPO precedence.** An enforced GPO linked at the domain root now beats an enforced one on the
  Domain Controllers OU, and the last entry of a gPLink (link order 1) wins over the earlier ones.
  Both were the other way round, so the effective value of a setting could be the wrong one.
- **Out-of-support Windows.** Windows 10 (from 2025-10-14, LTSC/LTSB excluded) and Windows Server
  2016 (from 2027-01-12) are `obsolete_os` on computers, and a 2016 DC is Critical after that date.
  Dates are tested against the snapshot, not today.
- **Last AD backup was never read.** `repadmin /showbackup` prints the naming context on one line
  and the date on the line below, and the collector looked for both on the same line. So
  `lastBackupUtc` stayed empty on a real domain, `ad_backup_overdue` stayed silent, and nothing said
  the backup had not been read. The date is now taken from the row under the domain naming
  context, and when `repadmin` answers without one the check is listed as not evaluated
  (`health.backup`). The regression parses a real output of a lab DC.
- `tests/lab/Test-LabGpoPrecedence.ps1` (lab only, writes to AD): five link scenarios, comparing
  the value a DC really applies with the one IDWolf computes.
- Reference results: `demo` gives 252 findings (28/88/100/36), `-Deep` 257, `partial` 236.
## 1.16 - 2026-11-25

IDWolf on the PowerShell Gallery: `Install-PSResource -Name IDWolf`. No check changed and no
finding moved, so the counts, the score and the reports are the ones 1.15 produced.

- **A module manifest and nine commands, over the same scripts.** `IDWolf.psd1` and `IDWolf.psm1`
  are the whole addition. Each command (`Invoke-IDWolf`, `Start-IDWolf`, `Export-IDWolfADSnapshot`,
  `Export-IDWolfEntraSnapshot`, `Export-IDWolfPasswordQuality`, `Export-IDWolfBloodHound`,
  `Invoke-IDWolfScheduled`, `Test-IDWolfSafety`, `Get-IDWolfPath`) runs the script next to it and
  forwards every argument unchanged, so there is one implementation and one parameter list, and a
  clone keeps working exactly as before. Importing the module reads nothing and contacts nothing.
  `FunctionsToExport` in the manifest is the only export list; the module declares no
  `RequiredModules`, so the analyzer installs and runs on a host with no RSAT and no Graph SDK -
  including Linux PowerShell 7. `Test-IDWolfSafety` with no argument reviews the copy you
  installed, which is the point of shipping it inside the package.
- **Nothing is ever published from the repository root.** `output\` holds real snapshots and
  reports, and `threat-model\` is private review material. `packaging\Build-GalleryPackage.ps1`
  copies a closed list of files into a staging folder - never a wildcard over the root - and stops
  if a file it did not name turns up there, or if a name matches the real-data patterns from
  `.gitignore`. It then checks that `IDWolf.psd1` and `$script:IDWolfVersion` agree, runs
  `Test-ModuleManifest`, runs the staged `Test-IDWolfSafety.ps1` over the staged copy, and in a
  fresh process under both Windows PowerShell 5.1 and PowerShell 7 imports the module and analyzes
  the bundled synthetic snapshot. `-LocalTest` rehearses the whole publish against a throwaway
  local repository and installs from it, because a version published to the gallery can be unlisted
  but never replaced. Packing needs PSResourceGet, which Windows PowerShell 5.1 does not have, so
  those two steps run under PowerShell 7 and say so up front instead of failing at the end;
  staging and every check run on 5.1 as well, and the package is the same either way.
- **`tests\` is not packaged.** `tests\lab\New-Lab*.ps1` write to a directory, and nothing that
  writes to one belongs in something people install. The synthetic snapshots ship already
  generated under `examples\` instead, so `Invoke-IDWolf -Snapshot (Join-Path (Get-IDWolfPath)
  'examples\synthetic_demo.json') -SkipLLM` gives a full report with nothing collected.
- **Safety review and regression.** `Test-IDWolfSafety.ps1` reads `.psm1` files already, so the
  module surface is reviewed like the rest; it now skips `packaging\` the way it already skips
  `tests\` and `examples\`, and its help says which folders it skips and why. `packaging\` is the
  only place in the repository that copies files or talks to a package repository, and it is never
  part of the package it builds. The regression suite asserts that the manifest version matches
  `IDWolf.ps1`, that the manifest and the module name the same functions, that every wrapper points
  at a script that exists, and that every top-level script is on the package list - so a new script
  cannot quietly be left out of a release.

## 1.15 - 2026-11-19

22 new checks, from the gap between IDWolf and *Detecting and mitigating Active Directory
compromises* (ASD, CISA, NSA, CCCS, NCSC-NZ and NCSC-UK, September 2026 edition) plus the
PingCastle and Purple Knight indicator lists. The new `Federation` category is mapped to all four
compliance frameworks like every other one. `COVERAGE.md` now maps all 18 techniques of that
guidance technique by technique, and says plainly which of its mitigations are organisational and
stay out.

- **Shadow Credentials now covers computer objects, domain controllers included.**
  `shadow_credentials_present` only looked at Tier 0 *user* accounts, so a key credential planted
  on a DC computer object - the gravest form of the technique, and never legitimate - was not
  reported although the collector already had the data. It is now Critical on a domain controller,
  High on any other Tier 0 principal, and the detail says which of the two it is. New
  `key_admins_populated` reports members of Key Admins and Enterprise Key Admins, which are empty
  in a default domain and can write `msDS-KeyCredentialLink` on every computer in the domain
  (forest, for the second one). Write access to the attribute itself was already covered by
  `dangerous_ace_tier0` / `dangerous_ace_anywhere`.
- **AD FS, so Golden SAML is no longer a blind spot.** The collector reads the Distributed Key
  Manager container under `CN=Microsoft,CN=Program Data` - the security descriptors and the key
  count, never `thumbnailPhoto`, which is the key itself. `adfs_dkm_key_readable` (Critical) reports
  a broad principal, or a group with ordinary members, able to read the master key: that key plus
  the token-signing certificate forges a SAML token for any user, with the MFA claim included. The
  single account the farm grants read to is taken as the service account instead of being reported,
  and feeds `adfs_service_account_not_gmsa` and `adfs_service_account_password_old`. A domain with
  no AD FS reads as a clean result, not as a collection gap.
- **dSHeuristics, character by character.** Only character 7 (anonymous LDAP) was read. Six more
  checks cover the hardening characters: `dsheuristics_anonymous_nspi` (8), `dsheuristics_adminsdholder_exempt`
  (16, which takes operator groups out of SDProp and names each one),
  `dsheuristics_spn_uniqueness_off` (21, decoded bit by bit), `dsheuristics_ldap_add_unprotected`
  (28 and 29, the CVE-2021-42291 hardening, which ships disabled), `dsheuristics_confidential_cleartext`
  (31, confidential attributes such as LAPS passwords allowed over a plain LDAP connection) and
  `dsheuristics_list_object` (3). An unset attribute is the documented default, not a gap; a failed
  read is listed as not evaluated.
- **Tier 0 control points nobody was reading.** `dpapi_backup_key_readable` (the BCKUPKEY secret:
  read it once and every domain-key DPAPI blob decrypts offline, forever, security descriptor only),
  `adminsdholder_inheritance_enabled` (inheritance left on, so an ACE on a parent container is
  stamped onto every protected admin each hour by SDProp), `reanimate_tombstones_right` (restore a
  deleted admin with its SID, SID history and memberships), `cert_publishers_unexpected` (only the
  CA computer accounts belong there; without AD CS collected, only members that cannot be a CA at
  all are reported and the detail says so) and `ou_not_protected_from_deletion` (populated OUs only).
- **Machine and service account passwords.** `computer_password_old` reports an active member whose
  machine password stopped rotating, which keeps its Silver Ticket key valid indefinitely
  (`-ComputerPasswordMaxAgeDays`, default 90; Windows rotates every 30). `dc_refuse_password_change`
  is the DC side of it. `rodc_krbtgt_orphan` reports a `krbtgt_NNNNN` account no RODC links to
  through `msDS-KrbTgtLink`, left behind by a demoted RODC and never rotated. `duplicate_spn`
  reports an SPN held by more than one account. `gmsa_not_used` reports a domain with service
  accounts but no gMSA at all, the first mitigation the guidance names for both Kerberoasting and
  Silver Tickets.
- **Lockout and session enumeration.** `password_policy_lockout_weak` covers a lockout that exists
  but is too loose - more than five attempts, or shorter than 15 minutes - which the old
  "threshold is 0" check let through. `net_session_enum_open` reads `SrvsvcSessionInfo` on each DC
  over CIM and reports when any authenticated account may call `NetSessionEnum`, the call
  BloodHound uses to find which workstation an administrator is on. An unset value is the
  permissive built-in default, not a clean result.
- **Collector.** New read-only fields: `inheritanceProtected` on every security descriptor,
  `protectedFromDeletion` on every OU record, `msDS-KrbTgtLink` on the RODCs, the DPAPI backup key
  security descriptor, and the AD FS DKM container. Every one of them is listed as "not evaluated"
  on a snapshot from an older collector instead of reading as clean.
- Reference results: `demo` now gives 251 findings (28/88/99/36), `-Deep` 256, `partial` 235, and
  the suite runs 875 assertions.
- **Tests.** The README check tables are now asserted against the catalog instead of being kept in
  step by hand. The suite reads every `| check | severity | MITRE | title |` row and fails on a row
  that names a check which does not exist, a check the tables leave out, a check listed twice, or a
  severity, MITRE id or title that no longer matches the catalog entry. It also checks the totals
  the two documents advertise: the AD and Entra counts in `README.md` and the `(N AD, M Entra)`
  line in `COVERAGE.md`. Other tools' check counts in the comparison table are theirs and are
  deliberately not asserted.
- The published demo and the project page were regenerated for this release.
  `examples\synthetic_demo.json` and `examples\synthetic_partial.json` were regenerated too, which
  a release does not normally need: they predated the five new collector fields, so the AD FS,
  OU-protection, AdminSDHolder-inheritance, RODC-krbtgt and NetSessionEnum checks would have been
  published as "not evaluated". The synthetic reference date is hardcoded, so `collectedAtUtc` and
  every age are unchanged. The demo report shows 259 findings with the example password report, and
  the report GIF was rebuilt with a cap above the report's full height (26073 px here; the 20000
  used until 1.14 truncated the capture).

## 1.14 - 2026-11-18

- **The attack-path map no longer loses a chain inside a merged finding.** A principal with
  dangerous rights over several objects is one finding (type + object must stay unique), and only
  the first object survived in `ObjectDn`. The map read that one object, so a group with
  `GenericAll` over a harmless account and `WriteDacl` over an account that holds DCSync was drawn
  as a single dashed "leads nowhere known" arrow, and the chain - and everyone in the group behind
  it - disappeared. Merged findings now carry every object (`ObjectDns`, capped at 250), the map
  walks them all, and the arrow is labelled with the right held over *that* object instead of the
  first one. The CSV, the JSON Lines and the report columns are unchanged.
- **Nested groups are followed behind a source group.** The group that holds a right over Tier 0 is
  rarely the group the people are in. Membership is now expanded through groups inside groups, up
  to 3 levels and 120 boxes, so the staff two nestings behind an ACL show up on the map instead of
  stopping at the first group. A group inside a source group is always drawn; plain members are
  still collapsed into one box past five.
- **One arrow per source, technique and destination.** The same step could be drawn twice, solid
  and dashed, when the same right was held over a Tier 0 object and over a plain one. A shown step
  now wins over an assumed one, then the worst severity.
- **RBCD now names the attacker.** `msDS-AllowedToActOnBehalfOfOtherIdentity` on a DC was drawn as
  "that DC has a path to Tier 0", while the box that matters - the computer account someone already
  owns and that is allowed to act on it - was not on the map at all. The principals the check names
  are now drawn one hop behind the target ("Allowed to act on it (RBCD)").
- **New paths on the map**, all from checks that already existed: Zerologon (a DC that still
  accepts a weak Netlogon secure channel) and coercion relayed to LDAP for RBCD (spooler, WebClient
  or unfiltered RPC on a DC, plus no LDAP signing or channel binding, plus the machine account
  quota) as entry points that need no account at all; autologon passwords in a GPO and passwords in
  SYSVOL scripts, which anyone can read; a GPO that puts a broad group into local Administrators
  (solid on the Domain Controllers OU, dashed elsewhere); DSRM logon over the network on a DC; and
  an RODC allowed to cache Tier 0 passwords, which gives way to what it has already cached.
  Weak credentials on an account that *already* has a path (kerberoastable, AS-REP roastable, a
  password in the description or in a Unix attribute, reversible encryption, timeroastable, or a
  breached, empty or guessable password from the password-quality report) now draw an arrow out of
  the entry box into it, so the chain starts where the attacker starts.
- **The AI input marks an assumed step as assumed.** A line of the "Attack surface toward Tier 0"
  section whose step is an assumption (a GPP password, LAPS readers, SCCM, SYSVOL) now reads
  `-> Tier 0 (assumed)`, and the prompt tells the model to present it as an assumption instead of a
  fact. The same wording the map uses for a dashed arrow.

- **A project page, generated from the repository.** `docs/` is a single static page for GitHub
  Pages, with the synthetic AD and Entra reports published as they are, next to their findings CSV
  and JSON Lines, a captioned tour of the report and the walkthrough video. Every number on it -
  checks, categories, MITRE techniques, attacks seen in the wild, frameworks, version - is read
  from the shipped catalogs by the tool that writes it, so the page cannot advertise a check or a
  release the tool does not ship. No script, no external asset, no tracking, and only the
  synthetic reports are published.
- **The demo report carries the optional Gemini summary.** `examples/demo_report.html` was
  regenerated with `-SendToAI` on the synthetic domain, so the AI summary and its verdict on
  chaining the findings are visible in the sample, and `examples/demo_report_ai_prompt.txt` and
  `examples/demo_report_ai_response.json` show exactly what left the machine and came back, with
  every identifier replaced by a token. The findings, the CSV and the JSON Lines are unchanged.

## 1.13 - 2026-11-13

Hardening pass from a threat model of the repository. No check was added, removed or retuned: the
findings of a given snapshot are the same as in 1.12.

- **Values from the directory can no longer be formulas in the findings CSV.** `Object`, `ObjectDn`
  and `Detail` carry strings written by the principals IDWolf reports on (a name, a DN, a masked
  description), and a cell that starts with `=`, `+`, `-` or `@` is a formula to Excel, LibreOffice
  and Google Sheets. Those cells now get one leading apostrophe, so a spreadsheet shows them as
  text. The columns and their order are unchanged, the JSON Lines are untouched, and `-CompareTo`
  takes the apostrophe off again when it reads the previous CSV, so a finding doesn't look new on
  every run and the resolved list shows the original value.
- **`IDWOLF_GEMINI_BASEURL` is validated before the call.** It decides where the prompt *and the
  API key in the request header* go, and the safety review reads the code as written, so it cannot
  see what the variable holds. It now has to be an absolute `https://` URL with no credentials and
  no query string (plain `http://` only to a loopback address); anything else is refused, nothing
  is sent and the deterministic report stays as it is. A gateway that isn't Google's endpoint is
  named - host and port - before the request.
- **The scheduled runner deletes run folders, not names that look like them.** Anyone able to
  create entries in the output folder could leave a junction called `ad_20260101_000000`; past the
  `-KeepRuns` window, a recursive forced delete running as the scheduled identity would have
  followed it. Reparse points are now skipped and written to the run log, in retention and when
  picking the previous run for `-CompareTo`.
- **SYSVOL GPO XML is parsed with the permissive defaults off.** `ScheduledTasks.xml` and
  `Groups.xml` are written by whoever can edit the GPO: they are now loaded with DTDs prohibited
  and no external resolver, so a crafted file can neither pull an external entity nor expand one
  in the collector's memory. A file carrying a DTD is recorded as a `gpo.execution` collection gap
  instead of a GPO that appears to run nothing.
- **The collector no longer authenticates to any host name the directory hands it.** `dNSHostName`
  on an AD CS enrollment service is an attribute of an object writable by exactly the principals
  the ESC5 check is about, and the collector carries the operator's (often Tier 0) identity into
  that CIM session. A name is now contacted only when a collected computer object or one of the
  forest's DNS suffixes justifies it; otherwise it is skipped and reported as an `adcs.caRegistry`
  gap, never as a CA that was read and found clean.
- **Who can read the output is now part of the run.** IDWolf sets no permissions on anything it
  writes (no `Set-Acl`, `SetAccessControl` or `icacls` anywhere: a tool that rewrites filesystem
  security would be a different promise), so the collectors and the analyzer read the output
  folder's ACL and name the broad principals that already have access - Everyone, Anonymous,
  Authenticated Users, `BUILTIN\Users`, Guests, and any Domain Users / Computers / Guests group,
  matched by RID so a localized directory works too. Silent when nothing broad is granted or the
  folder cannot be read.
- **A snapshot from somewhere else says what it is**: the report header names the tool that wrote
  the snapshot when it isn't IDWolf (the old ADSheep / MooseAD names are still accepted), and a
  file over 512 MB is called out before it is read and parsed whole.
- **One version for the whole tool.** Both collectors kept their own copy of the number, and it
  had been stale since the first commit: snapshots made by 1.11 and 1.12 both recorded
  `meta.collectorVersion: 1.11`, as a run on a lab domain showed. The version now lives only in
  `IDWolf.ps1` (`$script:IDWolfVersion`) and the collectors read it from there, the way the
  launcher already did. A collector copied on its own, without `IDWolf.ps1` beside it, records
  `unknown` instead of a number that may be wrong.
- Regression: 773 assertions (+28) on PowerShell 7 and 5.1 - CSV neutralisation round-trip and
  column order, the endpoint rules, the DTD refusal with an entity canary, a refused CA host, the
  ACL notice, and the version written down once; the collector mock plants a junction in a
  scheduled output folder and checks that retention leaves it and its target alone, and asserts
  that a real collection records the analyzer's version.

## 1.12 - 2026-11-13

- **The findings CSV and the JSON Lines went missing on an elevated run** (regression from 1.11,
  found on a lab domain controller). 1.11 moved both writers to `[System.IO.File]::WriteAllText`
  for a BOM-free file on 5.1; .NET resolves a relative path against the *process* directory, which
  "Run as administrator" leaves in the Windows folder, while the HTML next to them was written to
  the session's own folder. The run announced `output\report_x.csv` and nothing was there. Every
  path handed to .NET now goes through `Resolve-OutputPath` (report, CSV, JSON Lines, AI prompt
  and reply, and a relative `-SiemFile` in `Invoke-IDWolfScheduled.ps1`), and the regression runs
  IDWolf with the session and the process directory deliberately apart.
- **No AD CS is not a collection gap**: on a forest that never had a CA, `CN=NTAuthCertificates`
  does not exist, and reading its ACL recorded an `adcs.pkiAcls` error that pushed `adcs_esc5` into
  "not evaluated" and told the user a section could not be collected. A missing object is now told
  apart from a failed read (exception type and category, never the localized message) and is
  silent. The other seven PKI containers exist with or without a CA and are unchanged.

- **Tier 0 unknown instead of a silent "not privileged"**: when the group read fails (or the
  snapshot holds no groups), `Get-PrivilegedMap` resolves nothing and `Test-IsPrivileged` used to
  answer "not privileged" for everyone, so a Tier 0 account was reported under the ordinary
  variant of a check at the lower severity. The map now carries `Tier0Unknown` and the reason,
  the report and the console say so, and the checks read it: `kerberoastable_user`,
  `password_never_expires`, `inactive_user`, `never_logged_on_user`, `password_not_required`,
  `asrep_roastable`, `altsecid_weak_mapping`, `gmsa_password_readable` and `dangerous_ace_tier0`
  carry the caveat in the finding, `orphaned_admincount` stays quiet instead of calling every
  protected account orphaned (14 invented findings on a demo snapshot without `groups`), and
  `auth_policy_silo_unused` and `shadow_credentials_present`, which walk the map, name `groups`
  in `Needs` so they are listed as not evaluated instead of passing for clean.

## 1.11 - 2026-11-12

CIS and DISA STIG items are now part of the report, and four GPO checks taken from them.

- **Benchmarks, item by item** (`$script:Benchmarks` in `lib/Compliance.ps1`): the CIS
  Microsoft 365 Foundations Benchmark v7.0.0 (65 items, 58 measured) in an Entra report and
  the DISA Active Directory Domain STIG V3R6 (36 items, 18 measured) in an AD one. Unlike the
  regulatory frameworks, which are matched by theme, this mapping is written out item by item,
  and every item IDWolf cannot see is listed with the reason (manual in the portal, procedural,
  or not visible in a directory snapshot). The version is pinned, because CIS renumbers between
  major releases and DISA reuses V-ids. Each check lists its items in the report, the CSV
  gained a `Benchmarks` column and the JSON Lines a `benchmarks` field, and each report has a
  table per benchmark. There is no benchmark score: with partial visibility the denominator
  would be a lie.
- `winrm_basic_auth` (High, Medium client-side only): a GPO lets the WinRM service or client
  use Basic authentication or send unencrypted traffic, so the credential travels readable.
- `machine_password_rotation_off` (Medium, Low on a long maximum age): a GPO stops machine
  account passwords from changing (`DisablePasswordChange`) or lets them live far past the
  30-day default. That password signs silver tickets for every service of the host.
- `ldap_client_signing_not_required` (Medium): `LDAPClientIntegrity = 0` set on purpose, so a
  client accepts an unsigned LDAP session that can be relayed. Unset is the safe default and is
  not reported.
- `machine_inactivity_limit_missing` (Low): no effective GPO locks the console
  (`InactivityTimeoutSecs` absent, 0 or above 900 seconds).
- New MITRE technique name: T1021.006. The synthetic domain triggers the first three and leaves
  the fourth unset. The synthetic totals move to demo 228 (26/82/86/34), partial 213,
  `-Deep` 233, Entra 95 (unchanged).

Fixes from a bug hunt on the rule that a collection gap must never look like an all-clear,
both ways round: a section that could not be read must neither invent findings nor pass for
clean.

- `fsmo_holder_invalid`: the holder is compared with every DC name the snapshot knows (the DC
  list and the computer objects together). A failed `Get-ADDomainController` used to turn all
  three (or five) FSMO roles into "holder is not a domain controller"; with neither of the two
  reads the check is now listed as not evaluated instead.
- `dhcp_on_dc`: the same DC name set, so a failed computer read no longer makes DHCP on a
  domain controller look clean. Both checks name the new `dcIdentity` gap.
- `privileged_foreign_member`: a Tier 0 member whose DN does not resolve is reported only when
  the users, service accounts, computers, groups and foreign principals were all read -
  otherwise it may simply be an account that was never collected (14 invented High findings on
  a demo snapshot without `users`). Those sections are now in its `Needs`.
- `gmsa_password_readable`: `Needs` names `serviceAccounts`, where the gMSAs live; a failed read
  there used to leave the check silently clean.
- `sccm_system_management_writable`: a SID that does not resolve cannot be told from a site
  server, so those ACEs are not reported when the principal reads failed (`Needs`: computers,
  groups).
- Entra: who counts as an admin comes from `directoryRoles` and PIM. Without those reads every
  group or app owner looked like a non-admin, so `entra_ca_excluded_group_weak`,
  `entra_privileged_group_owner`, `entra_privileged_app_owner` and
  `entra_catalog_role_privileged_group` stay quiet about that part, and they, together with
  `entra_access_package_grants_admin` and `entra_app_scoped_admin_privileged`, name the sections
  they really need.
- AI step: the address of a DHCP server is pseudonymized like any other identifier (`IP-1`). It
  used to reach the prompt in clear, and the leak check now covers it as well.
- The findings CSV is written through .NET: UTF-8 without a BOM on Windows PowerShell 5.1 too
  (`Export-Csv -Encoding UTF8` wrote one there), and the JSON Lines hold `<`, `>`, `&` and `'`
  as characters on both engines (5.1 wrote `\u003c` and friends). The same snapshot now gives a
  byte-identical CSV and JSONL whichever engine ran it. In the safety review `ConvertTo-Csv`
  replaces `Export-Csv` on the allowed list: it only formats rows in memory.
- `-CompareTo` with a path that is not there is refused before the analysis, naming the file,
  instead of an `Import-Csv` error after every check had run and no report written.
- A snapshot without a usable `domain` section is refused by `Import-ADSnapshot` with a clear
  message, and objects without a `distinguishedName` are ignored with a warning instead of
  stopping the indexing.

732 assertions on PowerShell 7 and 5.1, with a new "collection gaps" section that checks both
directions of the rule and a "benchmarks" one that keeps the mapping and COVERAGE.md in step.

## 1.10 - 2026-10-30

- Launcher: new menu layout. The options are grouped (collect and analyze, collect only,
  analyze and share, tools), the keys are highlighted and the hints are dimmed. A status line
  shows elevation, RSAT, the DC the next AD collection uses and whether default settings are
  set. The banner is redrawn without the `#` frame. Box-drawing characters are used only when
  the console code page can show them, with ASCII otherwise. Keys and prompts are unchanged.

## 1.9 - 2026-10-26

Six AD checks taken from a comparison with ADcheck (176 to 182 checks). The synthetic totals
move to demo 224 (26/81/84/33), partial 209, `-Deep` 229; Entra stays at 95.

- `uac_weakened` (High): a GPO turns UAC off (`EnableLUA = 0`), sets
  `LocalAccountTokenFilterPolicy = 1` (a local admin hash works over the network on every
  machine in scope) or lets admins elevate with no prompt (`ConsentPromptBehaviorAdmin = 0`,
  Medium on its own).
- `firewall_disabled_gpo` (Medium): a GPO sets `EnableFirewall = 0` on a Windows Defender
  Firewall profile. High when the domain profile is off.
- `rdp_session_timeout_missing` (Low): no GPO limits disconnected (`MaxDisconnectionTime`) or
  idle (`MaxIdleTime`) RDP sessions, on the machine or the user side. 0 counts as no limit.
- `gpo_trusted_root_added` (Medium): a GPO puts a certificate in the Trusted Root or
  Third-Party Root store that is not one of this forest's CA certificates. The collector now
  keeps the SHA-1 thumbprints of the certificates in Certification Authorities, AIA and NTAuth
  (`adcs.caThumbprints`). *Not evaluated* on older snapshots or when that read fails.
- `bitlocker_key_missing` (Low): an active Windows workstation has no
  `msFVE-RecoveryInformation` object under its computer account. When no computer has one,
  a single finding on the domain. The collector lists only the object names (new `bitlocker`
  section); the recovery password is never asked for. *Not evaluated* on older snapshots.
- `timeroast_computer_password` (Medium): an enabled computer account that never logged on
  and whose password dates from its creation: a pre-staged account with a hand-set password,
  crackable offline through MS-SNTP (Timeroasting). PASSWD_NOTREQD accounts stay with
  `precreated_computer_account`.
- New MITRE technique names: T1006, T1110.002, T1548.002, T1553.004, T1562.004, T1563.002.
  Compliance themes: `uac_` (privileged access), `firewall` (network), BitLocker and trusted
  roots (cryptography).

## 1.8 - 2026-10-25

Fixes from a full bug review, and the launcher's version check (committed after the 1.7 tag).
The synthetic totals don't change (demo 216, partial 205, `-Deep` 221, Entra 95).

- Launcher: version check at start. `Start-IDWolf.ps1` asks GitHub for the repository's tag
  list (one GET to `api.github.com`, no account, at most 3 seconds, silent offline) and, when a
  newer `vX.Y` is out, says which and how to get it: `git pull` on a clone, the release page
  otherwise. It never downloads or changes anything (the reviewed copy is the one that runs).
  Off with `-NoUpdateCheck` or `IDWOLF_NO_UPDATE_CHECK=1`; the analyzer, the collectors and
  `Invoke-IDWolfScheduled.ps1` never check. The safety review now allows `api.github.com`.
- One finding per check and object. Several checks could report the same Type + Object more
  than once, and `-CompareTo`, the exceptions and the SIEM `finding_id` all key on that pair:
  - Administrator in both Schema Admins and Enterprise Admins, as in most forest roots;
  - an owner of several Tier 0 objects;
  - a principal with rights on several targets;
  - a GPO with several bad ACEs;
  - a server with several failing replication partners;
  - several cpassword files in one GPO;
  - scripts with the same name.

  These are now merged into one finding with the worst severity and every detail, sorted
  (`Merge-DuplicateFindings`, in front of `Sort-FindingsStable` for AD and Entra).
  `schema_enterprise_admins_populated` and `operator_groups_populated` list every group the
  member is in.
- AI step: more names are pseudonymized: AD CS template names, the issuance policies linked to
  groups, OU names, DNS zones (zones outside the domain also count as domain suffixes), SCCM
  site codes and management points. Some of these used to reach the prompt in clear, and the
  leak check didn't know them.
  - Well-known names (`Domain Admins`...) are shielded, so an OU called `Admins` no longer turns
    them into `Domain OU-1`.
  - The leak check now looks past the tool's own text (check titles, technique labels, fixed
    sentences). An OU named after a common word no longer stops the AI step where a title uses
    the same word.
  - The leak check now looks for names of 3 characters or more, the same length the
    pseudonymizer starts tokenizing at.
- `tombstone_lifetime_low` is *not evaluated* when the Directory Service object could not be
  read, or when the snapshot comes from an older collector. Before, it was silently clean.
- Collector:
  - `Get-ADTrust` now asks for `whenChanged`, which is not in its default property set.
    Without it, `trust_inactive` could not fire on a real domain, and `trust_rc4` had no key age.
  - A failed schema probe is logged under its own section. A failed KeyCredentialLink probe used
    to mark the LAPS checks *not evaluated* and leave `shadow_credentials_present` silently
    clean. Now `schema.keyCredentialLink` and `schema.unixUserPassword` drive
    `shadow_credentials_present` and `unix_password_present`.
  - Password-in-description masking now catches more words and spellings: `Passwort`,
    `contraseña`, `wachtwoord`, `lösenord`, `hasło`, `passcode`, `P@ssw0rd`, `svc_password`,
    `Password1`. Ordinary words (`Passport`, `-PassThru`, `pwdLastSet`, `passaggio`) still don't
    match. The non-word `parola chiave` was dropped. The same pattern drives the SYSVOL script
    scan.
  - The Entra CA lists drop null entries.
- `sysvol_writable` counts only rights that change content: no more WriteAttributes /
  WriteExtendedAttributes. It reads the generic bits too (GENERIC_ALL / GENERIC_WRITE as a
  number), skips CREATOR OWNER, and keeps every ACE of a principal instead of the last one.
- AD CS: a template whose EKU list reads as null or `{}` (older 5.1 snapshots) is treated as a
  no-EKU template, so ESC2 now fires on it.
- Entra:
  - A role read without members counts 0 Global Administrators, not 1.
  - An MFA policy whose role list reads as `[null]` no longer counts as covering the admins.
- Wizard: an encrypted bundle's password is asked once, not twice.
- Report: the comparison and accepted tables HTML-encode the check ID and the severity they read
  back from an earlier CSV. The "Disabled users" slice is now "Disabled (users and MSAs)".
- Launcher version check: it follows the tag list's next pages (up to 5, same 3-second budget,
  `api.github.com` only), so a newer tag past the first 100 is still seen.
- Safety review:
  - It flags `&` / `.` on a command name built at run time, or on a variable the file never
    sets to its own code.
  - It flags `[scriptblock]::Create`, processes started from .NET, directory writes through .NET
    (`CommitChanges`, `SetInfo`, `ModifyRequest`...), HTTP writes other than the Gemini POST in
    `lib\AI.ps1`.
  - It leaves out only the `tests\` and `examples\` folders of IDWolf itself, so a copy kept
    under a folder named `tests` is still reviewed.

## 1.7 - 2026-10-23

- New AD checks (3): `dsrm_logon_behavior` (High) flags a DC where DsrmAdminLogonBehavior = 2, so
  the DSRM local administrator can log on while the DC runs normally (Tier 0 persistence; read
  over CIM, needs admin on the DCs); `tombstone_lifetime_low` (Low) flags a tombstone lifetime
  below 180 days (short recovery/backup window); `privileged_logon_unrestricted` (Medium) flags
  Tier 0 accounts that log on with a reusable password, i.e. not in Protected Users and not
  required to use a smart card. The collector records `domain.tombstoneLifetime` and per-DC
  `dsrmAdminLogonBehavior`.
- Report header: when the AI step ran, the top line also shows the model used and how long
  Gemini took (retries and the defensive fallback included), e.g. `... analysis 2.8s &middot; AI
  gemini-3.8-flash in 12.4s`. Nothing is added when no AI step ran.
- Collector: gentle pacing. `-Gentle` (or `-ThrottleMs <n>`) pauses between the heavy reads
  and every few hundred per-object reads, so a large, busy or closely-monitored domain is read
  more slowly and evenly: lighter on the DC and kinder to rate-based monitoring of a sanctioned
  scan. It only changes the pace (same objects, still read-only over ADWS) and is recorded in
  `meta.options` (`gentle`, `throttleMs`). The launcher offers it on an AD run and in the
  default settings.
- Four more AD checks: `azuread_sso_key_old` (Medium, High past a year) flags an Entra Seamless SSO
  computer account (`AZUREADSSOACC$`) whose Kerberos key hasn't been rolled over in 30 days
  (`SsoKeyMaxAgeDays`), the key behind a Silver Ticket for any synced user;
  `cloud_kerberos_trust_key_old` (Medium) flags a Windows Hello cloud Kerberos trust account
  (`krbtgt_AzureAD`) past the krbtgt rotation age; `kerberos_ticket_lifetime_long` (Low) flags a
  domain Kerberos policy with ticket, renewal or service-ticket lifetimes above the defaults
  (10 h, 7 days, 600 min) or unlimited; `ntlm_not_restricted` (Low) flags DCs where NTLM is
  neither audited nor restricted (the first step of any NTLM phase-out). The collector reads the
  `[Kerberos Policy]` section of each GPO's security template (`gpo.gpos[].kerberosPolicy`); an
  older snapshot without it lists the lifetime check as *not evaluated*.
- `AZUREADSSOACC$` is no longer reported as a stale computer: it never logs on by design.
- `dangerous_ace_tier0` on the domain head for Exchange Windows Permissions, Exchange Trusted
  Subsystem or Organization Management now says it is the PrivExchange path and how to remove it
  (Exchange's split-permissions setup, or the published fix).
- New Entra checks (2, snapshot schema 11): `entra_sync_hard_match_takeover` (Medium; Low when
  only soft match is open) flags a synced tenant where on-premises accounts can be matched onto
  existing cloud accounts (BlockCloudObjectTakeoverThroughHardMatch / BlockSoftMatch off, the
  SyncJacking precondition); `entra_tap_weak` (Low; Medium past 8 hours) flags a Temporary Access
  Pass policy that allows reusable passes or a long maximum lifetime. The Entra collector reads
  both from endpoints it already used (GET only). Schema 10 snapshots list them as *not
  evaluated*.
- AD attack-path map: a dark **Any domain user** entry box for what any account can start from
  (Kerberoasting / AS-REP roasting a Tier 0 account, enrolling a vulnerable template, coercion and
  relay to the CA, noPac with a machine account quota above zero, rights given to Authenticated
  Users / Domain Users / Everyone, a breached or empty Tier 0 password from the password report).
  Members of a source group are one step behind it, and a Tier 0 password shared with a normal
  account is a step from that account. New kinds on the map: AD CS on the CA (ESC6/7/8/10/11/16/17),
  weak certificate mappings on Tier 0, BadSuccessor, Golden gMSA (only when a gMSA is Tier 0),
  privileged SID history, SID filtering off, operator groups, DnsAdmins, RODC caches, GPO scripts
  from a share, GPP passwords, writable SYSVOL, LAPS readers and the SCCM container; the ones the
  finding alone doesn't prove are dashed.
- Entra report: a new attack-path map toward the admin roles (owners of privileged groups, apps
  and service principals, scoped application administrators, access packages any user can
  request, admins without MFA), drawn like the AD one.
- Not added: a check on partner (DAP / GDAP) relationships. Microsoft Graph exposes them only to
  the partner tenant, not to the customer, so a read-only customer-side collector can't see them.
- Password quality: two duplicate-password clusters of the same size no longer share one Object
  ("3 accounts"), which made `-CompareTo` and the SIEM `finding_id` mix them up. The Object now
  names the cluster's alphabetically first account, e.g. `3 accounts incl. svc_app`. Findings
  of this check get a new `finding_id` once, so the first comparison against a 1.6 run shows
  them as resolved and new.
- The demo now gives 216 findings (26/79/82/29; 221 deep, 205 partial, 224 with the example
  password report) and the Entra tenant 95.

## 1.6 - 2026-10-21

- AI step, reasoning: the model now works in three passes (as an intruder from every realistic
  starting point and across categories; as a reviewer trying to break each chain against the
  findings; as a defender planning from the chains that survived) and returns only the
  defensive result. Each chain in the compromise assessment lists its links, what each gives,
  whether a finding shows it or it is assumed (with the assumption), a confidence and the link
  whose fix breaks it; new `rejected_chains` and `verify_next` (what to check by hand). IDWolf
  checks what comes back: a link cannot be "shown" by a check that didn't fire, and a chain with
  assumed links cannot be high confidence. The report shows all of it.
- AI step, input: the checks that couldn't be evaluated are sent too (ids and titles only), so a
  collection gap is never read as a clean link. The instructions cover Entra as well as AD.
- If Gemini refuses the instructions on safety grounds (`SAFETY`, `PROHIBITED_CONTENT`...), one
  retry with a defensive-only variant, saved as `<report>_ai_prompt_defensive.txt` and noted in
  the report.
- The prompt file (`<report>_ai_prompt.txt`, `-AiDryRun`) is now one self-contained text, the
  instructions then the input, to paste whole into another model's chat; the answer is the same
  JSON. It replaces the `=== SYSTEM ===` / `=== USER ===` layout.
- No temperature is sent any more: Gemini 3 is tuned for its default (1.0), and Google warns that
  lower values can make it loop.
- Launcher: default settings, under the new `[S] Settings` menu. Set once (DC, deep, password
  quality, tenant, device-code sign-in, what to do after collecting, AI step, model, attempts)
  and kept apart from the remembered answers in `wizard.json`. Each collection asks whether to
  use them: yes skips the questions and opens the settings screen with them (a change there is
  for that run only), no asks as before. Repeating the last run doesn't ask. The analyzer
  wizard (option 6) offers their AI step, model and attempts in place of its AI question.
- Launcher: `[C] Forget remembered choices` moved to `[S]`, option 2. It now keeps the default
  settings.
- Fix: in the Entra report the AI text kept tokens such as `UPN-3`, `APP-2` or `CAPOLICY-1`
  instead of the real names; de-tokenization now covers every prefix the map knows.

## 1.5 - 2026-10-19

- Session log: the launcher, and the analyzer wizard on its own, write a transcript to
  `output\idwolf_<timestamp>.log` (`idwolf_analysis_...` for the wizard alone) with every
  question, the answer given and all the console output of the collector and the analyzer. Only
  at an interactive console; one log per session; hidden prompts leave nothing in it.
  `Start-Transcript` / `Stop-Transcript` join the safety review's list.
- Started from an elevated window (`C:\Windows\System32`), the launcher and the analyzer wizard
  work from the IDWolf folder, so snapshots and reports no longer land in
  `C:\Windows\System32\output`. `Set-Location` joins the safety review's list.
- Analyzer wizard: the snapshot list is newest first; the Gemini key prompt is hidden (it was
  echoed); switching AiMode to `send` on the review screen now asks the model, key and attempts,
  and the review shows the model / attempts only when they apply and refuses an unknown AiMode.
- Connection diagnostics (`lib\Connection.ps1`, no RSAT needed): the DNS servers of the
  collecting machine, the DNS lookup of the domain, the DC locator record
  (`_ldap._tcp.dc._msdcs.<domain>`), an LDAP bind with the DC and site that answered, the DC's
  address, and a TCP connect (closed at once, nothing sent) to the ports a collection uses, each
  with its time in ms. The launcher shows them before every AD collection, again when the DC is
  changed on the settings screen, and on its own under the new menu entry `[D]`. The collector
  prints one line when all is well and the full table when a port it needs is closed or the
  domain can't be reached, and records them in `meta.connection` together with the DC that
  served the AD cmdlets (`rootDSE.dnsHostName`) and its first ADWS answer time. The report shows
  them under Details, *Collection and connection*, and the DC in its header; older snapshots
  say they have only the server name. `Resolve-DnsName` joins the safety review's list.
- Choosing the domain controller: `Start-IDWolf.ps1 -Server` (alias `-DomainController`, as on
  the collector), and the AD collections ask for it with `L` listing every DC of the domain
  (one LDAP query of the Sites container: site, PDC / GC / RODC) with its ADWS connect time;
  the settings screen opens the same list. `Collect-ADSnapshot.ps1 -ListDomainControllers` prints
  it and exits, and its guided setup takes `L` too. `Export-PasswordQuality.ps1 -Server`
  replicates from that DC instead of the PDC; the launcher passes the chosen DC to it.
- LDAPS: the LDAP reads IDWolf makes itself (the diagnostics' bind, the DC list, the launcher's
  rights check) use 389 as before, and LDAPS on 636 when 389 does not answer and 636 does (a
  firewall that lets only LDAPS through), also when the serverless bind fails and the locator's
  DC answers only on 636. The console, `meta.connection.diagnostics.ldap` (`protocol`, `port`)
  and the report say which was used. The DC's certificate is checked by Windows; a refused one
  fails the bind with a hint, it is never ignored. With neither port answering, no bind is tried
  (no 20 s wait). New `Open-LdapRootDse` in `lib\Connection.ps1`. The collection itself still
  goes over ADWS.
- `Edit-RunSettings` (`lib\Wizard.ps1`) takes `-Pickers`: a setting edited through a scriptblock
  (the DC list) instead of a typed answer.

## 1.4 - 2026-10-16

- Launcher, AD collections (1 and 3): before the settings screen it shows what the collecting
  account (or `-Credential`) can do: elevated session, Domain Admins / Enterprise Admins (token
  groups), replication (DCSync) rights on the domain head, and the checks those rights will leave
  "not evaluated", named from the catalog's `Needs` and grouped by reason. Read-only LDAP through
  .NET (`Get-CollectorRights`, `lib\Wizard.ps1`), no RSAT needed; an unreachable domain is shown
  as "not read" with LDAP's own message. Admin groups that UAC keeps as deny-only in a window that
  is not elevated count as filtered, not as rights.
- Launcher, on start: on a domain controller in a window that is not elevated it says that even
  a Domain Admin collects like a standard user there, how to start it as administrator, and
  offers to quit (it never restarts itself: the safety review forbids starting processes). Not
  elevated without RSAT, it notes that an AD collection can't install RSAT from that window.
- New check `sccm_system_management_writable` (High; Critical for Authenticated Users, Domain
  Users or Domain Computers): a principal that is neither Tier 0 nor a site server (a computer
  account, or a group of computer accounts only) can write to the SCCM / MECM System Management
  container, so it can publish a rogue management point. The detail lists the site servers with
  rights there and the published management points. The collector reads that container's ACL
  and its management points (section `sccm`; no container means no SCCM, not a gap). It is its
  own read, so a failed domain head ACL no longer hides it; older snapshots list it as "not
  evaluated".
- New check `adcs_esc17` (High): a GPO points Windows Update at WSUS over HTTPS and a published
  template lets low-privileged users enroll with a supplied subject for server authentication
  (or any purpose), without approval: anyone can get a trusted certificate for the WSUS name.
  Read from data already collected (GPO templates, AD CS templates).
- The demo gives 195 findings (25 Critical, 77 High, 67 Medium, 26 Low), 203 with the example
  password report; `partial` 185, `-Deep` 200; 169 AD checks.
- New Entra check `entra_app_azure_ad_graph` (Low): an app registration that requests
  permissions on the retired Azure AD Graph, or a service principal granted some there
  (application permissions or delegated consents; Microsoft's own apps left out). One finding
  per app. The collector now reads `requiredResourceAccess` (counts only), the Azure AD Graph
  grants of each service principal and the resource of each delegated grant.
- New Entra check `entra_catalog_role_privileged_group` (High): a non-admin, guest or service
  principal who is catalog owner or access package manager of an entitlement catalog holding a
  group with an admin role, or its assignment manager while a package of the catalog already
  grants that group. The collector reads the catalogs (resources, packages) and the catalog role
  assignments (`EntitlementManagement.Read.All`, already requested). Catalog names are
  pseudonymized for the AI step.
- Entra snapshots move to schema 10; older ones list both checks as "not evaluated". The
  synthetic tenant gives 93 findings (4 Critical, 21 High, 27 Medium, 41 Low), 90 Entra checks.
- Launcher menu reordered: 1 full AD run, 2 full Entra run, then the single steps (3 AD
  collection, 4 password quality, 5 Entra collection, 6 analysis, 7 package). "Add AI summary"
  is gone: the analysis (6) already asks for the AI step and also opens encrypted `.idwolf`
  packages, which the old option refused. A remembered last run from before (5 or 8) is read
  as 1 or 2.
- Launcher, single collections (3 and 5): the same questions and settings screen as a full run
  (output path, deep collection / tenant, device code, the DC on a workgroup PC), with "Then"
  set to stop. The snapshot stays pending, so the next start offers to analyze or package it;
  "stop" in a full run now does the same. Before, option 3 started the collector's own setup
  and failed on a workgroup PC, where it never asked for a DC.
- Launcher, AI step on the settings screen: skip (`-SkipLLM`, so a long run never stops at the
  end on "send to Gemini?"), ask (the confirmation before sending) or dry-run (the prompt only,
  `<report>_ai_prompt.txt`). Model and attempts show only for ask.
- Launcher: clearing the DC with "-" on the settings screen of a workgroup PC cancels the run
  with a message; before, the old DC was still used.
- Password-quality reports from another domain: the launcher names reports
  `pwq_<domain>_<timestamp>.json`, and the wizard and the package option offer only reports of
  the snapshot's domain (read from the report, not its name), newest first. `IDWolf.ps1` refuses
  a report whose domain differs from the snapshot's (`-PasswordQualityFile` or inside a
  package); a report that does not know its domain is accepted with a warning.
- Analyzer wizard: when a snapshot newer than the last analyzed one is in the folder or in
  `.\output`, "same settings again?" offers that one instead.
- Launcher and analyzer wizard: answers are remembered between runs and offered as defaults,
  saved after each answer so a Ctrl+C half way loses nothing. On start the launcher offers to
  pick up a snapshot that was collected but never analyzed or packaged, or to repeat the last
  full run (option 1 or 2) with the same answers; `[C]` deletes what was remembered. The
  analyzer wizard offers the last snapshot with the same settings, and compares against the
  report of the last run. The file (`%LOCALAPPDATA%\IDWolf\wizard.json`, new `lib\Wizard.ps1`)
  takes keys from a fixed list only: never a password, an API key or directory data.
- Launcher, full runs (1 and 2): every question is asked up front, password quality and what to
  do after collecting included, then one settings screen lists all the answers. Change one by
  its number, Q cancels, Enter starts; nothing is collected before that. Repeating the last run
  goes straight to that screen.
- After an interactive analysis, the launcher and the wizard ask whether to open the report in
  the default browser. `Invoke-Item` joins the safety review's list, allowed in
  `lib\Wizard.ps1` only, which opens nothing but the `.html` the run has just written. Runs
  with `-Snapshot`, piped input and the scheduled script never ask.
- Report: the HTML opens on a **Dashboard** tab, and the per-check blocks and tables move to a
  **Details** tab. The dashboard has a score ring with the grade and the counts by severity, then
  the Gemini section and the attack-path map (both collapsible, open by default), one card per
  framework (NIS2, ISO 27001, DORA, GDPR) with the share of evaluated checks that came out clean
  and a bar per control, one tile per category, the six top risks (worst severity, then most
  objects, then catalog order) linked to their check, and the charts. Not-evaluated checks are
  counted apart on the cards, never as clean. Same layout for the Entra report, which now shares
  the AD report's scripts (`Get-IDWolfReportScript`). Printing, and a browser without scripts,
  show both tabs. The score formula moves under "How the score is computed".
- `tests\New-ReportGif.ps1` renders both tabs and has slides for the new dashboard cards.
- `examples\demo_report.html` re-rendered with the new layout (findings and CSV unchanged).
  `entra_report.html` and the lab report keep the 1.3 layout for now.

## 1.3 - 2026-10-15

- AI step: the reply text is now joined from every part Gemini returns (thinking models can split
  it over several parts, and only the first was read, so the JSON came out cut short). When the
  reply still isn't clean JSON, the error shows Gemini's `finishReason` and says what to do on
  `MAX_TOKENS` or an early stop.
- Report: each check's details have an "Attack it enables" line in place of the bare MITRE
  link: the ATT&CK technique with its name, and for the checks in the "Recent attacks" table
  the attack seen in public incidents (the same list the AI step gets, now kept in
  `Reporting.ps1`). The regression asserts that every MITRE ID in the catalogs has a name.
- Analyzer wizard: choosing `[G] send` no longer acts like `-SendToAI`. It skipped the step that
  shows the `_ai_prompt.txt` path and asks before sending; now the text can be checked first, as
  from the menu. `-SendToAI` on the command line still sends without asking.
- Launcher: the splash screen of `Start-IDWolf.ps1` shows the version next to the name. It is
  read from `$script:IDWolfVersion` in `IDWolf.ps1`, so there is still only one place to bump it.
- Banner: the box is closed on the right and shows the repository link.
- `examples\lab_report.html` and `lab_report.gif` rebuilt from a `-Deep` collection of the lab
  (BadSuccessor evaluated) with a fresh Gemini reply: the AI section shows the least access
  needed and the starting point of each chain. `demo_report.html` and `entra_report.html`
  re-rendered for the "Attack it enables" line (findings, CSV and JSON Lines unchanged).

## 1.2 - 2026-10-14

Checks: 167 AD (from 166) and 88 Entra (from 86). The Entra snapshot schema goes from 7 to 9;
snapshots from 1.1 still load, and the new checks are listed as "not evaluated" until you
re-collect.

- New AD check `badsuccessor_dmsa_create` (High, T1098): a non-Tier 0 principal can create
  delegated managed service accounts in an OU or container (CreateChild for all classes or for
  dMSAs, GenericAll, WriteDacl, WriteOwner, or ownership), the BadSuccessor technique. It is
  reported only when the domain has a Windows Server 2025 DC: High while one of them is older than
  build 26100.4946 (the August 2025 update, CVE-2025-53779) or its build could not be read,
  Critical for Authenticated Users / Everyone / Domain Users / Domain Computers, Medium once
  every 2025 DC is patched.
- AD collector: new `ouAcls` section, the security descriptors of every OU and of the
  containers just below the domain head, read without `-Deep` by a standard user. Only explicit
  Allow ACEs that grant create or control rights are kept, to keep the snapshot small.
- New Entra check `entra_intune_role_weak_group` (High, T1072): an Intune role that can push
  scripts, apps or configuration to devices, or change Intune roles, is given through a group
  that is not role-assignable or has a dynamic membership. **Not yet verified on a real tenant**:
  the powerful roles are matched by built-in name (Intune Role Administrator, Policy and Profile
  Manager, Application Manager, School Administrator) and, for custom roles, by action names
  taken from the documentation (`Microsoft.Intune_<DeviceConfigurations|MobileApps|
  DeviceManagementScripts|Remediations|Roles>_<Create|Update|Assign>`). Please report a false
  positive or a role it misses.
- New Entra check `entra_intune_no_multi_admin_approval` (High, T1485): no Intune Multi Admin
  Approval policy covers device wipes or scripts, so one compromised Intune admin can wipe or
  run code on every managed device (the attack reported at Stryker in March 2026). **Not yet
  verified on a real tenant**: the policy types are matched from the documentation.
- Entra collector: new `intuneRoles` section (`deviceManagement/roleDefinitions` and their
  assignments, GET only) and the `DeviceManagementRBAC.Read.All` read scope (schema 8), and new
  `intuneApprovalPolicies` section (`deviceManagement/operationApprovalPolicies`, beta, GET only,
  same scope; schema 9). Of the approval policies only the type, platform and number of approver
  groups are kept, not the name. A tenant without an Intune licence records a collection error
  and both checks show as "not evaluated". The groups the Intune roles are given to are read like
  the other gating groups (visibility, dynamic rule, role-assignable flag, owners).
- AI step: two new parts of the answer. `known_exploitation` lists the findings that match
  attack vectors used in publicly known attacks of the last few years; the prompt now carries
  IDWolf's own list of the fired checks tied to recent attacks (the README "Recent attacks"
  table), and the model is told not to invent incidents or CVE numbers. `compromise_assessment`
  says whether the findings can be chained into full compromise of the domain or the Entra
  tenant (likely / possible / unlikely), from what starting access, with up to four chains and
  the link that breaks each. Both are shown in the AI section of the report; items citing checks
  that didn't fire are dropped, as for the other parts.
- AI step: each chain of the compromise assessment has its own starting point, and the
  top-level one is the least access among the chains (it could say "any domain user" for a
  chain that starts from a specific account). An HTTP 503 now suggests a smaller model
  (`-Model gemini-3.5-flash-lite`); the README says so too.
- `examples\lab_report.html` and `lab_report.gif` rebuilt from a 1.2 run on the lab domain
  (populated with Vulnerable-AD and the `tests/lab/` scripts) with the Gemini summary; the GIF
  has two more slides, for the compromise verdict and the recent attack vectors. README: the lab
  testing is now stated next to the GIF and in Testing.
- Default outputs go to an `output` folder under the current directory: snapshots, reports,
  password-quality reports, BloodHound zips and packages, when you don't give a path. The menu
  and the analyzer wizard also offer the snapshots they find in `output`. Explicit paths work as
  before.
- `examples\`: synthetic snapshots and deterministic reports rebuilt (the demo with `-Deep` and
  password quality: 206 findings, since the demo has no Windows Server 2025 DC and the regression
  adds one for BadSuccessor; the Entra tenant: 89). The demo AI files still come
  from 1.0.
- README: the report GIF moved to the top, the comparison table has an ADScan column and a
  "Report" row, and a new "Recent attacks" table lists the vectors behind the main incidents and
  research of 2023-2026 with the checks for each.
- README: "Limitations" renamed "Known Limitations". The AD CS item now says ESC6/7/8/11/16
  are read on the CA host when the collector has admin rights there (manual check only for a
  CA that could not be read), and the CIS item explains why Manual and Out items aren't covered.
- COVERAGE: tool-by-tool comparisons with other repositories removed. Their useful rows moved
  into the attack-technique table, a generic DC health table and the Entra "Beyond CIS" table.
  New "Recent attacks, 2023-2026" section, with what isn't covered yet (SCCM, ESC17, apps on
  Azure AD Graph).
- Tests: 534 assertions. Reference results: demo 193, partial 183, `-Deep` 198, the Entra tenant 89.

## 1.1 - 2026-10-12

Checks: 166 AD (from 136) and 86 Entra (from 75). Snapshots from 1.0 still load: the checks that need
the new collector fields are listed as "not evaluated" until you re-collect. The Entra snapshot
schema goes from 5 to 7.

- New check `trust_inactive` (PingCastle `T-Inactive`): an external or forest trust whose
  object has not changed for 180 days (a live trust rotates its password every 30). The
  collector now records `whenChanged` on each trust; older snapshots list the check as
  "not evaluated".
- New check `schema_java_objects` (PingCastle `S-JavaSchema`): RFC 2713 Java classes present
  in the schema. The collector records which of them exist (`domain.javaSchemaClasses`);
  older snapshots list the check as "not evaluated".
- New check `dns_zone_create_child` (PingCastle `A-DnsZoneAUCreateChild`): Authenticated
  Users, Everyone, Anonymous, Domain Users or Domain Computers can create records in an
  AD-integrated zone (ADIDNS spoofing). The collector reads each zone's security descriptor
  (`createChildSids`) on both the RPC and the LDAP path; older snapshots list the check as
  "not evaluated".
- New check `smartcard_password_not_rotated` (PingCastle `A-SmartCardPwdRotation`): an
  enabled smart-card-only account whose NT hash is older than `-PasswordMaxAgeDays`. The
  collector records the domain setting `msDS-ExpirePasswordsOnSmartCardOnlyAccounts`
  (`domain.smartcardPwdRotation`), shown in the finding.
- New check `schema_class_poss_superior` (PingCastle `S-ADRegistrationSchema`): a schema
  class that inherits from container and has `user` or `computer` in possSuperiors, so any
  account can create a container and objects inside it (msExchStorageGroup,
  CVE-2021-34470). The collector records those classes (`domain.possSuperiorClasses`);
  older snapshots list the check as "not evaluated".
- `anonymous_sam_enum` now also reports null-session settings opened by a GPO:
  `RestrictAnonymous = 0`, `EveryoneIncludesAnonymous = 1`, `RestrictNullSessAccess = 0`,
  anonymous shares and anonymous pipes beyond the DC defaults (netlogon, samr, lsarpc).
- New check `mdns_enabled`: no GPO sets `Dnscache\Parameters\EnableMDNS` to 0 (mDNS
  poisoning, next to `llmnr_enabled`).
- New check `webclient_not_disabled`: no GPO disables the WebClient service (WebDAV
  coercion to HTTP and relay to LDAP). The collector now reads the GPO System Services
  settings (`[Service General Setting]`, `serviceStart` per GPO); `spooler_on_dc` uses them
  too. Older snapshots list `webclient_not_disabled` as "not evaluated".
- New check `kds_root_key_readable` (Golden gMSA, `-Deep`): a non-Tier 0 principal can
  read a KDS root key (GenericAll, GenericRead, ReadProperty, or WriteDacl / WriteOwner to
  grant itself the right) and so compute every gMSA password. The collector reads only the
  permissions of the root keys (`kdsRootKeyAcls`), never the key data.
- New check `webclient_on_dc`: the WebClient (WebDAV) service is installed and not disabled
  on a DC, read live over CIM next to the Print Spooler (High when running, Medium when
  only startable). Older snapshots list it as "not evaluated".
- New check `nbtns_enabled_dc`: NetBIOS over TCP/IP on (or left "from DHCP", which is on
  with a static address) on a DC network adapter, read live over CIM
  (`Win32_NetworkAdapterConfiguration`, `netbiosAdapters` per DC).
- When some DCs answer the CIM queries and others refuse them (access denied), the collector
  now names those DCs on screen, and `dc_low_disk`, `dc_service_stopped`, `webclient_on_dc`
  and `nbtns_enabled_dc` are listed as "only partly evaluated" with the DCs that were not
  read, instead of looking clean for them.
- New check `nopac_unpatched_dc` (CVE-2021-42278 / 42287): the DC build and update revision
  are older than the November 2021 cumulative update (Server 2016, 2019, 2022 and the
  2004/20H2 builds; later builds count as fixed). Critical when the machine account quota
  is above 0. The collector reads the build over CIM and the update revision (`UBR`) with
  one registry read through `StdRegProv`. DCs whose patch level the build can't prove
  (2012 R2 and older, or no update revision) are named in "not evaluated", never treated
  as patched.
- Safety review: `Invoke-CimMethod` is allowed only as a registry read
  (`-ClassName StdRegProv` with a literal Get*/Enum* method); the regression checks that a
  `SetDWORDValue` call fails the review.
- COVERAGE: the CVE-2021-42278/42287 row was labelled Certifried; Certifried is
  CVE-2022-26923. Both now have their own row.
- COVERAGE: new **Live** legend entry (read over CIM on the DCs or CA hosts at collection
  time) used for every check that reads live state; null sessions, mDNS, NetBIOS, WebClient
  and noPac added to the reference tables and the compliance themes; S-DC-NotUpdated is
  now Partial (noPac fix only).
- New checks `adcs_esc6`, `adcs_esc7`, `adcs_esc8`, `adcs_esc11`, `adcs_esc16`, read on the
  CA host over CIM: policy `EditFlags` (EDITF_ATTRIBUTESUBJECTALTNAME2), the CA security
  descriptor (Manage CA / Issue and Manage Certificates outside Tier 0; Critical for broad
  principals), Web Enrollment or CES installed (`Win32_ServerFeature`; HTTPS and EPA are not
  read), `InterfaceFlags` without IF_ENFORCEENCRYPTICERTREQUEST, and the SID extension in
  `DisableExtensionList`. Each CA gets `caRegistry` in the snapshot. `adcs_manual_checks`
  now appears only for CAs that could not be read, and those CAs are named in "not
  evaluated". Installed roles are trusted only with English role names; otherwise ESC8 is
  "not evaluated". The safety review also allows `GetBinaryValue` (the CA permissions).
- New check `coercion_unfiltered_dc` (PetitPotam, DFSCoerce, MS-EVEN): read live on each
  DC, without calling any RPC interface. The collector reads the state of the EFS, DFS
  Namespace and EventLog services and looks for the interface UUIDs in the persistent RPC
  filters (BFE filter store, `rpcFilterInterfaces`; `$null` when it can't be read, which is
  never taken as filtered). MS-EFSR always counts as open, since LSASS serves it over
  lsarpc. High when a relay target is open (LDAP signing or channel binding not enforced,
  ESC8 or ESC11 on a CA), Medium otherwise.
- Ten new GPO checks from the ADcheck gap analysis, looked for in every GPO template:
  `always_install_elevated` (Critical when the user side is set too), `gpo_autologon_password`
  (Winlogon DefaultPassword as a registry value or a Group Policy Preferences registry item),
  `wsus_http`, `rdp_nla_disabled`, `rdp_restricted_admin`, and the domain-wide
  `credential_guard_not_configured`, `app_control_missing` (no AppLocker rules or WDAC
  policy), `force_logoff_disabled`, `ipv6_dhcpv6_takeover` (mitm6; Medium when a relay
  target is open) and `wsh_enabled`.
- Collector: the user-side `User\registry.pol` of each GPO is read too (`USER\...` keys,
  `userPolicyRead`); a Winlogon DefaultPassword set by a GPO is stored masked; the SYSVOL scan
  records Group Policy Preferences `Registry.xml` files that write DefaultPassword (path only,
  `autologonFiles`). Older snapshots list `gpo_autologon_password` as "not evaluated".
- New check `altsecid_weak_mapping` (ESC14, data side): an account whose
  `altSecurityIdentities` holds a weak explicit certificate mapping (subject only, issuer +
  subject, or RFC822 e-mail). High on Tier 0 accounts or when StrongCertificateBindingEnforcement
  is relaxed by GPO, Critical with both. The collector now reads `altSecurityIdentities` and
  keeps only the mapping types (`altSecIdTypes`), never the issuer, subject or e-mail.
- Roadmap: MSSQL service accounts are covered by the Kerberoasting checks; no separate check.
- New check `sysvol_writable`: a non-Tier 0 principal can write to the NETLOGON scripts
  folder or the SYSVOL Policies folder (code execution on every computer in scope). The
  collector reads the NTFS permissions of those two folders (`folderAcls`, `Get-Acl`, added to
  the safety review's reviewed list); older snapshots list the check as "not evaluated".
- `trust_rc4` now shows how long ago the trust object (and its key) last changed.
- PrivExchange (Exchange groups with WriteDacl on the domain head) is confirmed as covered by
  `dangerous_ace_tier0`, with a regression assertion. The ADcheck / cheat sheet section of
  the roadmap is closed; what is left is listed under "Not planned" with the reason.
  Demo gives 192 findings, partial 182, `-Deep` 197.
- EntraFalcon gap analysis (comparison in `COVERAGE.md`). Four new Entra checks:
  `entra_ca_excluded_group_weak` (a group excluded from an enabled Conditional Access policy
  that is public, dynamic on a user-influenced attribute, or owned by non-admins),
  `entra_privileged_group_owner` (a group holding an admin role, active or eligible, owned by
  a non-admin, a guest or a service principal), `entra_connect_app_extra_credentials` (the
  ConnectSyncProvisioning app with more than one certificate or a secret) and
  `entra_sp_lookalike_name` (mixed scripts, full-width or invisible characters in a service
  principal name; the detail gives positions and code points, never a rewritten name, so the
  AI pseudonymizer still catches it).
- Entra collector, schema 6: reads the groups behind Conditional Access exclusions and
  inclusions and behind admin roles (visibility, dynamic rule, owners; never members), and
  the `includeGroups` of each policy. Group names are registered in the Entra pseudonymizer.
  Older snapshots list the two group checks as "not evaluated". The Entra tenant gives 79
  findings, now asserted by the regression (it was not before).
- Six more Entra checks from the EntraFalcon gap analysis: `entra_pim_role_settings_weak`
  (activation without MFA or authentication context, longer than 8 hours, permanent eligible
  or active assignments allowed; one finding listing the roles per issue),
  `entra_scoped_admin_outside_ca` (admins with an administrative-unit-scoped role while the
  admin MFA policies only target roles), `entra_privileged_app_sp_owner` (a service principal
  or managed identity owning a privileged app), `entra_privileged_app_inactive` (privileged app
  with no sign-in for 180 days), `entra_app_instance_lock_off` (multi-tenant app with
  credentials and no App instance property lock) and `entra_access_package_grants_admin`
  (self-request without approval granting a role-holding group or an Entra role).
  `entra_privileged_group_owner` now also counts PIM for Groups eligible owners.
- Entra collector, schema 7: PIM rules of the 14 privileged roles (`pimRules`), role
  assignments with their scope (`roleAssignments`, no P2 needed), owners by type for service
  principals in admin roles too, service principal sign-in activity (beta report,
  `spSignIns`), the sign-in audience and instance lock of each app, the resources each access
  package grants (`accessPackageGrants`) and PIM for Groups eligibility of role-holding groups.
  New read-only scope: PrivilegedEligibilitySchedule.Read.AzureADGroup (needs consent once;
  without it the group owner check is listed as partly evaluated). The Entra tenant gives 85.
- The default Gemini model is now `gemini-3.8-flash` (generally available; still overridable
  with `-Model` and in the launcher).
- Encrypted packages: the launcher asks for a password when it packages a collection (12
  characters or more, typed twice; Enter keeps a plain zip) and writes an `.idwolf` file: the
  zip encrypted with AES-256-CBC, key from PBKDF2 (SHA-256, 600,000 rounds, or SHA-1 with
  1,300,000 on .NET older than 4.7.2), HMAC-SHA256 over the whole file checked before
  decrypting. `IDWolf.ps1` recognizes it by its header, asks for the password or takes
  `-BundlePassword` (a SecureString, never plain text), and decrypts in memory. Plain zips
  still work as before.
- Internal identifiers renamed from MooseAD to IDWolf: `$script:IDWolfVersion`,
  `Show-IDWolfBanner`, `Get-IDWolfReportCss`, the report's `filterIDWolfTable` and the
  `idwolf_*` temp folders of the tests. Snapshots tagged `ADSheep` or `MooseAD` still load.
- New check `wpad_not_disabled`: no GPO sets WinHttp `DisableWpad = 1` or disables the
  WinHttpAutoProxySvc service (WPAD poisoning, next to the LLMNR / mDNS / NBT-NS checks).
- New Entra check `entra_app_scoped_admin_privileged`: Application or Cloud Application
  Administrator scoped to a single app that holds an admin role or a tenant-takeover
  permission. Demo gives 193 findings, partial 183, `-Deep` 198; the Entra tenant gives 86.
- New report look ("keycap" theme), the default for the AD and the Entra report: paper
  background, ink borders and hard shadows, severity counters and pills as coloured keys
  (red, coral, amber, beige), monospace labels, warm palette in the charts and the
  attack-path map. Both reports now share one stylesheet (`Get-IDWolfThemeCss` in
  `Reporting.ps1`). Still self-contained: system font stacks, no web fonts or CDN. Long
  chart legends wrap instead of running under the next chart.

## 1.0 - Initial release
