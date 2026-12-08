<#
.SYNOPSIS
    CIS Control 2.2.37 - Ensure 'Shut down the system' is set to 'Administrators, Users'.

.DESCRIPTION
    Sets the SeShutdownPrivilege user right assignment to exactly:
        Administrators (S-1-5-32-544)
        Users          (S-1-5-32-545)

    This is an EXACT-MATCH control. Unlike the deny-logon controls in this framework,
    the existing SID list is NOT merged - any additional trustee (commonly
    Backup Operators, S-1-5-32-551) is intentionally removed, because CIS scores this
    control as a failure if extra trustees are present.

.PARAMETER Apply
    When $true, applies the remediation without interactive confirmation.

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Requires: Elevated (Administrator) PowerShell session.
#>

function Invoke-Control2237 {
    [CmdletBinding()]
    param(
        [bool]$Apply = $false
    )

    $controlId   = '2.2.37'
    $controlDesc = "Ensure 'Shut down the system' is set to 'Administrators, Users'"
    $privilege   = 'SeShutdownPrivilege'

    # Desired trustees, in CIS-recommended order.
    $desiredSids = @(
        'S-1-5-32-544'   # Administrators
        'S-1-5-32-545'   # Users
    )
    $desiredValue = ($desiredSids | ForEach-Object { "*$_" }) -join ','

    Write-Host "`nControl ID $controlId`: $controlDesc"
    Write-Host "  This control is exact-match: any trustee other than Administrators and Users"
    Write-Host "  (e.g. Backup Operators) will be REMOVED from '$privilege'."
    Write-Host "  On domain-joined systems a GPO may re-apply the old value at the next policy refresh."

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }

    Write-Log "User approved remediation for Control ID $controlId`: $controlDesc"

    # Scoped temp file names so sequential control runs do not collide.
    $tempDir     = 'C:\Temp'
    $cfgPath     = Join-Path $tempDir 'secpol_2237.cfg'
    $verifyPath  = Join-Path $tempDir 'secpol_2237_verify.cfg'
    $dbPath      = Join-Path $tempDir 'secedit_2237.sdb'
    $logPath     = Join-Path $tempDir 'secedit_2237.log'

    try {
        if (-not (Test-Path -Path $tempDir)) {
            New-Item -Path $tempDir -ItemType Directory -Force | Out-Null
        }

        # --- Export current user rights -------------------------------------
        secedit /export /areas USER_RIGHTS /cfg $cfgPath /quiet
        if ($LASTEXITCODE -ne 0) {
            throw "secedit export failed with exit code $LASTEXITCODE"
        }
        if (-not (Test-Path -Path $cfgPath)) {
            throw "secedit reported success but '$cfgPath' was not created"
        }

        # secedit writes UTF-16LE; Get-Content honours the BOM on PS 5.1.
        $lines = @(Get-Content -Path $cfgPath)

        $index = -1
        for ($i = 0; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -match "^\s*$privilege\s*=") {
                $index = $i
                break
            }
        }

        if ($index -ge 0) {
            $currentValue = ($lines[$index] -split '=', 2)[1].Trim()
            Write-Host "  Current: $privilege = $currentValue"
            Write-Log  "Control ID $controlId current value: $privilege = $currentValue"

            $currentSids = @(
                $currentValue -split ',' |
                    ForEach-Object { $_.Trim().TrimStart('*') } |
                    Where-Object { $_ }
            )

            $removed = @($currentSids | Where-Object { $desiredSids -notcontains $_ })
            if ($removed.Count -gt 0) {
                $removedList = $removed -join ', '
                Write-Host "  Removing trustee SID(s): $removedList"
                Write-Log  "Control ID $controlId removing trustee SID(s) from ${privilege}: $removedList"
            }

            $lines[$index] = "$privilege = $desiredValue"
        }
        else {
            # Privilege line absent - insert it under [Privilege Rights].
            Write-Host "  '$privilege' not present in export; adding it."
            Write-Log  "Control ID $controlId`: '$privilege' not present in export; adding entry"

            $header = -1
            for ($i = 0; $i -lt $lines.Count; $i++) {
                if ($lines[$i] -match '^\s*\[Privilege Rights\]\s*$') {
                    $header = $i
                    break
                }
            }

            if ($header -ge 0) {
                $lines = @($lines[0..$header]) + @("$privilege = $desiredValue") +
                         @($lines[($header + 1)..($lines.Count - 1)])
            }
            else {
                $lines = @($lines) + @('[Privilege Rights]', "$privilege = $desiredValue")
            }
        }

        # -Encoding Unicode is required; ASCII/UTF8 corrupts the policy file on PS 5.1.
        Set-Content -Path $cfgPath -Value $lines -Encoding Unicode

        # --- Apply ----------------------------------------------------------
        secedit /configure /db $dbPath /cfg $cfgPath /areas USER_RIGHTS /log $logPath /quiet
        if ($LASTEXITCODE -ne 0) {
            throw "secedit configure failed with exit code $LASTEXITCODE (see $logPath)"
        }

        $cmdOutput = "Set '$privilege' (Shut down the system) to Administrators, Users"
        Write-Host $cmdOutput
        Write-Log  $cmdOutput

        # --- Verify ---------------------------------------------------------
        secedit /export /areas USER_RIGHTS /cfg $verifyPath /quiet
        if ($LASTEXITCODE -eq 0 -and (Test-Path -Path $verifyPath)) {
            $appliedLine = @(Get-Content -Path $verifyPath) |
                Where-Object { $_ -match "^\s*$privilege\s*=" } |
                Select-Object -First 1

            if ($appliedLine) {
                $appliedSids = @(
                    ($appliedLine -split '=', 2)[1] -split ',' |
                        ForEach-Object { $_.Trim().TrimStart('*') } |
                        Where-Object { $_ }
                )
                $diff = Compare-Object -ReferenceObject $desiredSids -DifferenceObject $appliedSids

                if (-not $diff) {
                    Write-Host "  VERIFIED: $privilege = $($appliedSids -join ', ')"
                    Write-Log  "Control ID $controlId verified: $privilege = $($appliedSids -join ', ')"
                }
                else {
                    $msg = "Control ID $controlId verification MISMATCH. Expected: $($desiredSids -join ', '). Found: $($appliedSids -join ', ')"
                    Write-Host "  WARNING: $msg"
                    Write-Log  "WARNING $msg"
                }
            }
            else {
                Write-Host "  WARNING: '$privilege' missing from verification export."
                Write-Log  "WARNING Control ID $controlId`: '$privilege' missing from verification export"
            }
        }
        else {
            Write-Host "  WARNING: verification export failed (exit code $LASTEXITCODE)."
            Write-Log  "WARNING Control ID $controlId`: verification export failed with exit code $LASTEXITCODE"
        }
    }
    catch {
        Write-Host "ERROR applying remediation for Control ID $controlId`: $_"
        Write-Log  "ERROR applying remediation for Control ID $controlId`: $_"
    }
    finally {
        foreach ($file in @($cfgPath, $verifyPath, $dbPath, $logPath)) {
            if (Test-Path -Path $file) {
                Remove-Item -Path $file -Force -ErrorAction SilentlyContinue
            }
        }
    }
}