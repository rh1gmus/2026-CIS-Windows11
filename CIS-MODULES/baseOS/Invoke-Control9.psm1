<#
.SYNOPSIS
    CIS Controls 9.1.x, 9.2.x and 9.3.x - Windows Defender Firewall with Advanced Security
    (Domain, Private and Public profiles).

.DESCRIPTION
    Remediates the full section 9 Level 1 profile settings in a single module:

      Domain profile  (9.1.1 - 9.1.7)
      Private profile (9.2.1 - 9.2.7)
      Public profile  (9.3.1 - 9.3.9)

    All settings are written to the policy hive that CIS-CAT's OVAL definitions evaluate:

      HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\<Profile>Profile
      HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\<Profile>Profile\Logging

    Set-NetFirewallProfile / netsh advfirewall are deliberately NOT used. Those write to the
    local (PersistentStore) configuration, which is a different location from the policy keys
    the scanner reads, so a host remediated that way still scans as Fail.

    The module also creates the firewall log directory and the three log files, and grants the
    firewall service's virtual account (NT SERVICE\MpsSvc) Modify rights on them. Windows will
    not create a log file in a folder it cannot write to, and it fails silently when it cannot -
    the registry values show as configured while nothing is ever logged. Controls 9.1.4 / 9.2.4 /
    9.3.6 will still pass a registry-only scan in that state, so this is a "green but broken"
    condition worth closing at remediation time.

.PARAMETER Apply
    When $true, applies remediation without prompting. Passed by Invoke-Controls.ps1 -ApplyAll.

.PARAMETER RefreshPolicy
    When $true, runs 'gpupdate /force' after applying so the firewall service reloads policy
    immediately. Defaults to $false; the registry state the scanner reads is correct either way.

.EXAMPLE
    .\Invoke-Controls.ps1 -ControlIds 9

.EXAMPLE
    .\Invoke-Controls.ps1 -ControlIds 9 -ApplyAll

.NOTES
    Author: Rob Stark
    Date: 2025-09-18
    Project: CIS Compliance Automation for Windows Systems

    OPERATIONAL RISK - read before running on a remote host:
      * 9.3.4 / 9.3.5 (AllowLocalPolicyMerge / AllowLocalIPsecPolicyMerge = 0) cause the Public
        profile to ignore every locally defined firewall rule and connection security rule. Rules
        created by applications, by Windows features, or by hand are not deleted, they simply stop
        being evaluated while the adapter is classified Public.
      * Combined with DefaultInboundAction = Block, a machine whose active network is Public loses
        inbound RDP, WinRM and SMB the moment policy is refreshed.
      * On a standalone Win11 endpoint, verify the network is classified Private before applying,
        or plan for console/out-of-band access:
            Get-NetConnectionProfile | Select-Object InterfaceAlias, NetworkCategory
      * On domain-joined hosts, domain GPO overwrites these local policy values at the next
        refresh. Push section 9 through GPO there rather than relying on this module.
#>

# ---------------------------------------------------------------------------
# Firewall log directory. %SystemRoot% is written to the registry as a literal
# token (matching what the Group Policy editor produces) and expanded only for
# filesystem work.
# ---------------------------------------------------------------------------
$script:FwLogDirToken = '%SystemRoot%\System32\logfiles\firewall'

function Get-CisFirewallProfileSpec {
    <#  Ordered so that the index of each value matches its CIS sub-control number. #>
    param()

    $specs = @()

    foreach ($p in @(
        @{ Name = 'Domain';  Section = '9.1'; Key = 'DomainProfile';   Log = 'domainfw.log';  Public = $false }
        @{ Name = 'Private'; Section = '9.2'; Key = 'PrivateProfile';  Log = 'privatefw.log'; Public = $false }
        @{ Name = 'Public';  Section = '9.3'; Key = 'PublicProfile';   Log = 'publicfw.log';  Public = $true  }
    )) {
        $profileKey = "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$($p.Key)"
        $loggingKey = "$profileKey\Logging"
        $values     = @()

        $values += [pscustomobject]@{ Path = $profileKey; Name = 'EnableFirewall';        Value = 1; Type = 'DWord'; Compare = 'Equal'; Description = 'Firewall state = On' }
        $values += [pscustomobject]@{ Path = $profileKey; Name = 'DefaultInboundAction';  Value = 1; Type = 'DWord'; Compare = 'Equal'; Description = 'Inbound connections = Block' }
        $values += [pscustomobject]@{ Path = $profileKey; Name = 'DisableNotifications';  Value = 1; Type = 'DWord'; Compare = 'Equal'; Description = 'Display a notification = No' }

        if ($p.Public) {
            $values += [pscustomobject]@{ Path = $profileKey; Name = 'AllowLocalPolicyMerge';      Value = 0; Type = 'DWord'; Compare = 'Equal'; Description = 'Apply local firewall rules = No' }
            $values += [pscustomobject]@{ Path = $profileKey; Name = 'AllowLocalIPsecPolicyMerge'; Value = 0; Type = 'DWord'; Compare = 'Equal'; Description = 'Apply local connection security rules = No' }
        }

        $values += [pscustomobject]@{ Path = $loggingKey; Name = 'LogFilePath';              Value = "$script:FwLogDirToken\$($p.Log)"; Type = 'String'; Compare = 'Equal';   Description = "Logging name = $($p.Log)" }
        $values += [pscustomobject]@{ Path = $loggingKey; Name = 'LogFileSize';              Value = 16384; Type = 'DWord'; Compare = 'Minimum'; Description = 'Logging size limit = 16384 KB or greater' }
        $values += [pscustomobject]@{ Path = $loggingKey; Name = 'LogDroppedPackets';        Value = 1;     Type = 'DWord'; Compare = 'Equal';   Description = 'Log dropped packets = Yes' }
        $values += [pscustomobject]@{ Path = $loggingKey; Name = 'LogSuccessfulConnections'; Value = 1;     Type = 'DWord'; Compare = 'Equal';   Description = 'Log successful connections = Yes' }

        # Stamp each value with its CIS sub-control number based on position.
        for ($i = 0; $i -lt $values.Count; $i++) {
            $values[$i] | Add-Member -NotePropertyName Control -NotePropertyValue "$($p.Section).$($i + 1)"
        }

        $specs += [pscustomobject]@{
            Name    = $p.Name
            Section = $p.Section
            LogFile = $p.Log
            Values  = $values
        }
    }

    return $specs
}

function Test-CisFirewallValue {
    param(
        [Parameter(Mandatory)][pscustomobject]$Spec
    )

    if (-not (Test-Path -Path $Spec.Path)) { return $false }

    $item = Get-ItemProperty -Path $Spec.Path -Name $Spec.Name -ErrorAction SilentlyContinue
    if ($null -eq $item) { return $false }

    $current = $item.$($Spec.Name)
    if ($null -eq $current) { return $false }

    switch ($Spec.Compare) {
        'Minimum' { return ([int]$current -ge [int]$Spec.Value) }
        'Equal'   {
            if ($Spec.Type -eq 'String') { return ([string]$current -ieq [string]$Spec.Value) }
            return ([int]$current -eq [int]$Spec.Value)
        }
    }

    return $false
}

function Set-CisFirewallValue {
    param(
        [Parameter(Mandatory)][pscustomobject]$Spec
    )

    if (-not (Test-Path -Path $Spec.Path)) {
        New-Item -Path $Spec.Path -Force | Out-Null
    }

    New-ItemProperty -Path $Spec.Path -Name $Spec.Name -Value $Spec.Value `
                     -PropertyType $Spec.Type -Force | Out-Null
}

function Get-CisMpsSvcSid {
    <#  Virtual service account SID for the Windows Defender Firewall service. #>
    param()

    try {
        return ([System.Security.Principal.NTAccount]'NT SERVICE\MpsSvc').Translate(
            [System.Security.Principal.SecurityIdentifier])
    } catch {
        # Name translation can fail on some builds; sc.exe reports the SID directly.
        $scOutput = & "$env:SystemRoot\System32\sc.exe" showsid MpsSvc 2>$null
        $match    = [regex]::Match(($scOutput -join ' '), 'S-1-5-80-[\d\-]+')
        if ($match.Success) {
            return [System.Security.Principal.SecurityIdentifier]$match.Value
        }
        return $null
    }
}

function Test-CisMpsSvcAccess {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][System.Security.Principal.SecurityIdentifier]$Sid
    )

    try {
        $acl = Get-Acl -Path $Path -ErrorAction Stop
    } catch {
        return $false
    }

    $required = [System.Security.AccessControl.FileSystemRights]::Modify

    foreach ($ace in $acl.Access) {
        if ($ace.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }

        $aceSid = $ace.IdentityReference
        if ($aceSid -isnot [System.Security.Principal.SecurityIdentifier]) {
            try { $aceSid = $aceSid.Translate([System.Security.Principal.SecurityIdentifier]) } catch { continue }
        }

        if ($aceSid.Value -eq $Sid.Value -and (($ace.FileSystemRights -band $required) -eq $required)) {
            return $true
        }
    }

    return $false
}

function Grant-CisMpsSvcAccess {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][System.Security.Principal.SecurityIdentifier]$Sid,
        [switch]$Container
    )

    $acl = Get-Acl -Path $Path

    if ($Container) {
        $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
                   [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    } else {
        $inherit = [System.Security.AccessControl.InheritanceFlags]::None
    }

    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $Sid,
        [System.Security.AccessControl.FileSystemRights]::Modify,
        $inherit,
        [System.Security.AccessControl.PropagationFlags]::None,
        [System.Security.AccessControl.AccessControlType]::Allow
    )

    # AddAccessRule, not SetAccessRule - existing SYSTEM/Administrators ACEs and
    # inheritance from %SystemRoot%\System32 are left intact.
    $acl.AddAccessRule($rule)
    Set-Acl -Path $Path -AclObject $acl
}

function Invoke-Control9 {
    [CmdletBinding()]
    param(
        [bool]$Apply = $false,
        [bool]$RefreshPolicy = $false
    )

    Write-Host "`nControl ID 9.1 / 9.2 / 9.3: Windows Defender Firewall - Domain, Private and Public profiles"

    # -----------------------------------------------------------------------
    # Elevation check. Both the policy hive and the log ACLs require admin.
    # -----------------------------------------------------------------------
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
               ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    if (-not $isAdmin) {
        $msg = "FAIL - Control ID 9.1/9.2/9.3: PowerShell is not running elevated. No changes made."
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
        return
    }

    $profiles  = Get-CisFirewallProfileSpec
    $allValues = $profiles | ForEach-Object { $_.Values }
    $logDir    = [System.Environment]::ExpandEnvironmentVariables($script:FwLogDirToken)
    $mpsSid    = Get-CisMpsSvcSid

    # -----------------------------------------------------------------------
    # Pre-check: registry values, log directory, log files, MpsSvc rights.
    # -----------------------------------------------------------------------
    $nonCompliant = @($allValues | Where-Object { -not (Test-CisFirewallValue -Spec $_) })

    $logWorkNeeded = $false
    if (-not (Test-Path -Path $logDir)) {
        $logWorkNeeded = $true
    } else {
        if ($mpsSid -and -not (Test-CisMpsSvcAccess -Path $logDir -Sid $mpsSid)) { $logWorkNeeded = $true }
        foreach ($p in $profiles) {
            $file = Join-Path $logDir $p.LogFile
            if (-not (Test-Path -Path $file)) {
                $logWorkNeeded = $true
            } elseif ($mpsSid -and -not (Test-CisMpsSvcAccess -Path $file -Sid $mpsSid)) {
                $logWorkNeeded = $true
            }
        }
    }

    if ($nonCompliant.Count -eq 0 -and -not $logWorkNeeded) {
        $msg = "PASS - Control ID 9.1/9.2/9.3: all 23 firewall settings already compliant and log files present with MpsSvc write access. No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "  Settings requiring change: $($nonCompliant.Count) of $($allValues.Count)"
    foreach ($v in $nonCompliant) {
        Write-Host ("    {0}  {1}" -f $v.Control, $v.Description)
    }
    if ($logWorkNeeded) {
        Write-Host "    Log directory / log files / MpsSvc permissions require attention"
    }
    Write-Host "  WARNING: 9.3.4 and 9.3.5 stop the Public profile from honoring locally defined" -ForegroundColor Yellow
    Write-Host "           firewall rules. If this adapter is classified Public, inbound RDP/WinRM/SMB" -ForegroundColor Yellow
    Write-Host "           will be dropped once policy refreshes." -ForegroundColor Yellow

    Write-Log "Control ID 9.1/9.2/9.3: pre-check found $($nonCompliant.Count) of $($allValues.Count) values non-compliant; log maintenance needed = $logWorkNeeded"

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID 9.1/9.2/9.3"
            return
        }
    }

    Write-Log "User approved remediation for Control ID 9.1/9.2/9.3: Windows Defender Firewall profile settings"

    try {
        # -------------------------------------------------------------------
        # Step 1 - log directory, log files, and MpsSvc rights.
        #
        # Done before the registry writes so the service has somewhere valid to
        # write the moment it reloads policy.
        # -------------------------------------------------------------------
        if (-not (Test-Path -Path $logDir)) {
            New-Item -Path $logDir -ItemType Directory -Force | Out-Null
            $m = "Created firewall log directory: $logDir"
            Write-Host "  $m"
            Write-Log $m
        }

        if ($null -eq $mpsSid) {
            $m = "WARNING - Control ID 9.1/9.2/9.3: could not resolve the NT SERVICE\MpsSvc SID. Log file permissions not verified; logging may silently fail."
            Write-Host "  $m" -ForegroundColor Yellow
            Write-Log $m
        } else {
            if (-not (Test-CisMpsSvcAccess -Path $logDir -Sid $mpsSid)) {
                Grant-CisMpsSvcAccess -Path $logDir -Sid $mpsSid -Container
                $m = "Granted NT SERVICE\MpsSvc Modify (inherited) on $logDir"
                Write-Host "  $m"
                Write-Log $m
            }
        }

        foreach ($p in $profiles) {
            $file = Join-Path $logDir $p.LogFile

            if (-not (Test-Path -Path $file)) {
                New-Item -Path $file -ItemType File -Force | Out-Null
                $m = "Created firewall log file: $file"
                Write-Host "  $m"
                Write-Log $m
            }

            # Files that predate the directory ACE inherit the old DACL, so the
            # ACE is applied explicitly where it is missing.
            if ($mpsSid -and -not (Test-CisMpsSvcAccess -Path $file -Sid $mpsSid)) {
                Grant-CisMpsSvcAccess -Path $file -Sid $mpsSid
                $m = "Granted NT SERVICE\MpsSvc Modify on $file"
                Write-Host "  $m"
                Write-Log $m
            }
        }

        # -------------------------------------------------------------------
        # Step 2 - policy registry values.
        # -------------------------------------------------------------------
        foreach ($v in $allValues) {
            if (Test-CisFirewallValue -Spec $v) { continue }
            Set-CisFirewallValue -Spec $v
            $m = "Control ID $($v.Control): set $($v.Name) = $($v.Value) [$($v.Type)] - $($v.Description)"
            Write-Host "  $m"
            Write-Log $m
        }

        # -------------------------------------------------------------------
        # Step 3 - optional policy refresh so MpsSvc reloads immediately.
        # -------------------------------------------------------------------
        if ($RefreshPolicy) {
            Write-Host "  Running gpupdate /force ..."
            & "$env:SystemRoot\System32\gpupdate.exe" /force /target:computer | Out-Null
            Write-Log "Control ID 9.1/9.2/9.3: ran gpupdate /force to reload firewall policy"
        }

        # -------------------------------------------------------------------
        # Step 4 - verification against the same values the scanner reads.
        # -------------------------------------------------------------------
        $failed = @()
        foreach ($v in $allValues) {
            if (-not (Test-CisFirewallValue -Spec $v)) {
                $failed += $v
            }
        }

        if ($failed.Count -eq 0) {
            $msg = "PASS - Control ID 9.1/9.2/9.3: all $($allValues.Count) firewall policy values verified."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            foreach ($f in $failed) {
                $msg = "FAIL - Control ID $($f.Control): $($f.Name) under $($f.Path) did not verify after write."
                Write-Host $msg -ForegroundColor Red
                Write-Log $msg
            }
        }

        # Log file state is reported separately - it is not scanner-visible but
        # determines whether logging actually works.
        foreach ($p in $profiles) {
            $file = Join-Path $logDir $p.LogFile
            $ok   = (Test-Path -Path $file) -and ($mpsSid -and (Test-CisMpsSvcAccess -Path $file -Sid $mpsSid))
            if ($ok) {
                Write-Log "Control ID $($p.Section): log file $file present with MpsSvc Modify."
            } else {
                $msg = "WARNING - Control ID $($p.Section): log file $file is missing or MpsSvc lacks Modify. Registry will scan as compliant but no logs will be written."
                Write-Host $msg -ForegroundColor Yellow
                Write-Log $msg
            }
        }

        if (-not $RefreshPolicy) {
            Write-Host "  Note: run 'gpupdate /force' (or reboot) so the firewall service reloads these settings."
        }

    } catch {
        $msg = "ERROR applying remediation for Control ID 9.1/9.2/9.3: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}