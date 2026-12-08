<#
.SYNOPSIS
    CIS Control 2.3.1.3 - Configure 'Accounts: Rename administrator account'

.DESCRIPTION
    Renames the built-in local Administrator account (well-known RID 500) via the local
    security policy database (secedit -> [System Access] -> NewAdministratorName).

    The target account name is held in the script-scoped variable $script:NewAdministratorName
    below. It ships with the CIS-noncompliant default value of 'Administrator'. The control
    SELF-FAILS and makes no changes while that value is unchanged, so the module can be
    safely dropped into CIS-MODULES and picked up by the orchestrator without silently
    performing a no-op rename.

    ACTION REQUIRED: edit $script:NewAdministratorName before running this control, or pass
    -NewAdministratorName when calling the function directly.

.PARAMETER Apply
    Applies the remediation without prompting for confirmation.

.PARAMETER NewAdministratorName
    Overrides the script-scoped default for a single invocation. Note that Invoke-Controls.ps1
    only passes -Apply, so for orchestrated runs the script variable below must be edited.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Requires: elevated (Administrator) PowerShell session.

    Domain-joined caveat: if a GPO defines 'Accounts: Rename administrator account', the
    domain policy will overwrite this local setting at the next policy refresh.

    Manual follow-up: CIS also recommends changing the built-in account's default description
    via the Computer Management console. That is not automated here.
#>

# ---------------------------------------------------------------------------
# EDIT ME - target name for the built-in Administrator account.
# Leaving this at 'Administrator' causes control 2.3.1.3 to self-fail.
# Avoid names that imply elevated access (admin, root, sysadmin, etc.).
# ---------------------------------------------------------------------------
$script:NewAdministratorName = 'Administrator'

# Value that constitutes "unchanged / default" for the self-fail check.
$script:DefaultAdministratorName = 'Administrator'

function Invoke-Control2313 {
    [CmdletBinding()]
    param(
        [bool]$Apply = $false,
        [string]$NewAdministratorName = $script:NewAdministratorName
    )

    Write-Host "`nControl ID 2.3.1.3: Configure 'Accounts: Rename administrator account'"

    # -----------------------------------------------------------------------
    # Self-fail: refuse to run while the name variable is unset or default.
    # -----------------------------------------------------------------------
    if ([string]::IsNullOrWhiteSpace($NewAdministratorName)) {
        $msg = "FAIL - Control ID 2.3.1.3: NewAdministratorName is empty. Set `$script:NewAdministratorName in Invoke-Control2313.psm1 before running this control."
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
        return
    }

    if ($NewAdministratorName -ieq $script:DefaultAdministratorName) {
        $msg = "FAIL - Control ID 2.3.1.3: NewAdministratorName is still the default value ('$($script:DefaultAdministratorName)'). No changes made. Edit `$script:NewAdministratorName in Invoke-Control2313.psm1 to a site-specific name and re-run."
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
        return
    }

    # -----------------------------------------------------------------------
    # Validate the proposed name against Windows local account name rules.
    # -----------------------------------------------------------------------
    if ($NewAdministratorName.Length -gt 20) {
        $msg = "FAIL - Control ID 2.3.1.3: '$NewAdministratorName' exceeds the 20-character limit for local account names."
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
        return
    }

    if ($NewAdministratorName -match '["/\\\[\]:;|=,+\*\?<>@]' -or $NewAdministratorName.EndsWith('.')) {
        $msg = "FAIL - Control ID 2.3.1.3: '$NewAdministratorName' contains characters that are not permitted in a local account name."
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
        return
    }

    try {
        # -------------------------------------------------------------------
        # Locate the built-in administrator by well-known RID 500.
        # -------------------------------------------------------------------
        $builtInAdmin = Get-CimInstance -ClassName Win32_UserAccount -Filter "LocalAccount = True" -ErrorAction Stop |
                        Where-Object { $_.SID -match '-500$' }

        if (-not $builtInAdmin) {
            $msg = "ERROR - Control ID 2.3.1.3: Unable to locate the built-in administrator account (RID 500) on this system."
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
            return
        }

        $currentName = $builtInAdmin.Name
        Write-Host "Current built-in administrator account: $currentName ($($builtInAdmin.SID))"
        Write-Log "Control ID 2.3.1.3: Current RID 500 account name is '$currentName'."

        if ($currentName -ieq $NewAdministratorName) {
            $msg = "Control ID 2.3.1.3: Already compliant - RID 500 account is already named '$currentName'. No changes made."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
            return
        }

        # Refuse to collide with an existing local account.
        $collision = Get-CimInstance -ClassName Win32_UserAccount -Filter "LocalAccount = True" -ErrorAction Stop |
                     Where-Object { $_.Name -ieq $NewAdministratorName }

        if ($collision) {
            $msg = "FAIL - Control ID 2.3.1.3: A local account named '$NewAdministratorName' already exists (SID $($collision.SID)). Choose a different name."
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
            return
        }
    }
    catch {
        Write-Log "ERROR enumerating local accounts for Control ID 2.3.1.3: $_"
        Write-Host "ERROR enumerating local accounts for Control ID 2.3.1.3: $_" -ForegroundColor Red
        return
    }

    # -----------------------------------------------------------------------
    # Confirmation
    # -----------------------------------------------------------------------
    if (-not $Apply) {
        Write-Host "This will rename the built-in administrator account from '$currentName' to '$NewAdministratorName'."
        Write-Host "Anyone who uses this account must be told the new name before they next sign in." -ForegroundColor Yellow
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID 2.3.1.3"
            return
        }
    }

    Write-Log "User approved remediation for Control ID 2.3.1.3: rename '$currentName' to '$NewAdministratorName'"

    $tempDir = 'C:\Temp'
    $stamp   = Get-Date -Format 'yyyyMMddHHmmssfff'
    $cfgPath = Join-Path $tempDir "secpol_2313_$stamp.cfg"
    $dbPath  = Join-Path $tempDir "secedit_2313_$stamp.sdb"

    try {
        if (-not (Test-Path -Path $tempDir)) {
            New-Item -Path $tempDir -ItemType Directory -Force | Out-Null
        }

        # secedit writes UTF-16LE; every read/write below must use -Encoding Unicode.
        secedit /export /cfg $cfgPath /quiet
        if ($LASTEXITCODE -ne 0) {
            throw "secedit /export returned exit code $LASTEXITCODE"
        }

        $policy = Get-Content -Path $cfgPath -Encoding Unicode

        if ($policy -match '^\s*NewAdministratorName\s*=') {
            $policy = $policy -replace '^\s*NewAdministratorName\s*=.*$', "NewAdministratorName = `"$NewAdministratorName`""
            Write-Log "Control ID 2.3.1.3: Replaced existing NewAdministratorName entry in exported policy."
        }
        else {
            # The key is absent from the export; insert it under [System Access].
            $rebuilt  = New-Object System.Collections.Generic.List[string]
            $inserted = $false
            foreach ($line in $policy) {
                $rebuilt.Add($line)
                if (-not $inserted -and $line -match '^\s*\[System Access\]\s*$') {
                    $rebuilt.Add("NewAdministratorName = `"$NewAdministratorName`"")
                    $inserted = $true
                }
            }
            if (-not $inserted) {
                throw "Could not find a [System Access] section in the exported security policy."
            }
            $policy = $rebuilt.ToArray()
            Write-Log "Control ID 2.3.1.3: Inserted NewAdministratorName entry under [System Access]."
        }

        Set-Content -Path $cfgPath -Value $policy -Encoding Unicode

        secedit /configure /db $dbPath /cfg $cfgPath /areas SECURITYPOLICY /quiet
        if ($LASTEXITCODE -ne 0) {
            throw "secedit /configure returned exit code $LASTEXITCODE"
        }

        # -------------------------------------------------------------------
        # Verify against the live RID 500 account rather than trusting secedit.
        # -------------------------------------------------------------------
        $verify = Get-CimInstance -ClassName Win32_UserAccount -Filter "LocalAccount = True" -ErrorAction Stop |
                  Where-Object { $_.SID -match '-500$' }

        if ($verify -and $verify.Name -ieq $NewAdministratorName) {
            $cmdOutput = "Renamed built-in administrator account from '$currentName' to '$NewAdministratorName'."
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log $cmdOutput
            Write-Host "Reminder: update the account description in Computer Management, and notify anyone who uses this account." -ForegroundColor Yellow
            Write-Log "Control ID 2.3.1.3: Manual follow-up required - update built-in administrator account description."
        }
        else {
            $observed = if ($verify) { $verify.Name } else { '<not found>' }
            $msg = "FAIL - Control ID 2.3.1.3: Policy applied but RID 500 account is named '$observed', expected '$NewAdministratorName'. A domain GPO may be overriding the local setting."
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }
    }
    catch {
        Write-Log "ERROR applying remediation for Control ID 2.3.1.3: $_"
        Write-Host "ERROR applying remediation for Control ID 2.3.1.3: $_" -ForegroundColor Red
    }
    finally {
        foreach ($path in @($cfgPath, $dbPath, "$dbPath.jfm")) {
            if (Test-Path -Path $path) {
                Remove-Item -Path $path -Force -ErrorAction SilentlyContinue
            }
        }
    }
}