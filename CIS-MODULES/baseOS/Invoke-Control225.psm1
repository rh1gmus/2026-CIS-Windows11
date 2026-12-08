<#
.SYNOPSIS
    CIS 2.2.5 - Ensure 'Allow log on locally' is set to 'Administrators, Users'.

.DESCRIPTION
    Sets the SeInteractiveLogonRight user right to exactly BUILTIN\Administrators (S-1-5-32-544)
    and BUILTIN\Users (S-1-5-32-545) via secedit (USER_RIGHTS area only).
    GP path: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\
             User Rights Assignment\Allow log on locally
    Short-circuits if already compliant. Verifies the assignment after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Any other principal currently holding this right (e.g. Backup Operators, Guest or
            custom guest accounts) will no longer be able to log on interactively at the console.
            Confirm delegated activities are not affected. Requires elevation.
#>

function Get-Control225LogonRightSids {
    # Exports local user rights and returns the SIDs assigned to SeInteractiveLogonRight.
    $tmpCfg = Join-Path $env:TEMP ("cis225_export_{0}.inf" -f ([guid]::NewGuid()))
    try {
        $null = & secedit.exe /export /cfg $tmpCfg /areas USER_RIGHTS 2>&1
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path $tmpCfg)) {
            throw "secedit /export failed (exit code $LASTEXITCODE)"
        }
        $line = Get-Content -Path $tmpCfg -Encoding Unicode |
            Where-Object { $_ -match '^\s*SeInteractiveLogonRight\s*=' } |
            Select-Object -First 1
        if (-not $line) { return @() }

        $entries = ($line -split '=', 2)[1].Split(',') |
            ForEach-Object { $_.Trim() } | Where-Object { $_ }

        $sids = foreach ($e in $entries) {
            if ($e.StartsWith('*')) {
                $e.Substring(1)
            } else {
                try {
                    (New-Object System.Security.Principal.NTAccount($e)).Translate(
                        [System.Security.Principal.SecurityIdentifier]).Value
                } catch {
                    $e  # unresolvable name; keep as-is so it is treated as non-compliant
                }
            }
        }
        return @($sids)
    } finally {
        Remove-Item -Path $tmpCfg -Force -ErrorAction SilentlyContinue
    }
}

function ConvertTo-Control225Display {
    param([string[]]$Sids)
    if (-not $Sids -or $Sids.Count -eq 0) { return '<none>' }
    ($Sids | ForEach-Object {
        try {
            (New-Object System.Security.Principal.SecurityIdentifier($_)).Translate(
                [System.Security.Principal.NTAccount]).Value
        } catch { $_ }
    }) -join ', '
}

function Invoke-Control225 {
    param([bool]$Apply = $false)

    $controlId  = '2.2.5'
    $title      = "Ensure 'Allow log on locally' is set to 'Administrators, Users'"
    $rightName  = 'SeInteractiveLogonRight'
    $targetSids = @('S-1-5-32-544', 'S-1-5-32-545')   # BUILTIN\Administrators, BUILTIN\Users

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Current state check / short-circuit ---
    try {
        $currentSids = @(Get-Control225LogonRightSids | Sort-Object -Unique)
    } catch {
        $msg = "ERROR reading current state for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
        return
    }

    $diff = Compare-Object -ReferenceObject $targetSids -DifferenceObject $currentSids
    $currentDisplay = ConvertTo-Control225Display -Sids $currentSids

    if (-not $diff) {
        $msg = "Control ID ${controlId}: Already compliant ($rightName = $currentDisplay). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    $toRemove = @($diff | Where-Object SideIndicator -eq '=>' | ForEach-Object InputObject)
    $toAdd    = @($diff | Where-Object SideIndicator -eq '<=' | ForEach-Object InputObject)

    Write-Host "Current: $rightName = $currentDisplay | Target: BUILTIN\Administrators, BUILTIN\Users"
    if ($toRemove.Count) { Write-Host "Will remove: $(ConvertTo-Control225Display -Sids $toRemove)" -ForegroundColor Yellow }
    if ($toAdd.Count)    { Write-Host "Will add:    $(ConvertTo-Control225Display -Sids $toAdd)" -ForegroundColor Yellow }
    Write-Log "Control ID ${controlId}: Non-compliant. Current $rightName = $currentDisplay"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
        Write-Log "User approved remediation for Control ID ${controlId}: $title"
    } else {
        Write-Log "Auto-applying remediation for Control ID ${controlId} (-Apply)"
    }

    # --- Apply ---
    $guid   = [guid]::NewGuid()
    $tmpInf = Join-Path $env:TEMP "cis225_apply_$guid.inf"
    $tmpDb  = Join-Path $env:TEMP "cis225_apply_$guid.sdb"
    $tmpLog = Join-Path $env:TEMP "cis225_apply_$guid.log"
    try {
        $value = ($targetSids | ForEach-Object { "*$_" }) -join ','
        $inf = @(
            '[Unicode]'
            'Unicode=yes'
            '[Version]'
            'signature="$CHICAGO$"'
            'Revision=1'
            '[Privilege Rights]'
            "$rightName = $value"
        )
        Set-Content -Path $tmpInf -Value $inf -Encoding Unicode -ErrorAction Stop

        $null = & secedit.exe /configure /db $tmpDb /cfg $tmpInf /areas USER_RIGHTS /log $tmpLog /quiet 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "secedit /configure failed (exit code $LASTEXITCODE). See $tmpLog"
        }

        # --- Verify ---
        $verifiedSids = @(Get-Control225LogonRightSids | Sort-Object -Unique)
        $verifyDiff   = Compare-Object -ReferenceObject $targetSids -DifferenceObject $verifiedSids
        $verifiedDisplay = ConvertTo-Control225Display -Sids $verifiedSids

        if (-not $verifyDiff) {
            $msg = "Control ID ${controlId}: Set $rightName = $verifiedDisplay. PASS"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: Verification FAILED. $rightName = $verifiedDisplay"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }

        Write-Host "Note: On domain-joined systems, a GPO may override this at the next Group Policy refresh." -ForegroundColor Yellow
    } catch {
        $msg = "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    } finally {
        Remove-Item -Path $tmpInf, $tmpDb -Force -ErrorAction SilentlyContinue
        if (Test-Path $tmpLog) {
            if ($LASTEXITCODE -eq 0) { Remove-Item -Path $tmpLog -Force -ErrorAction SilentlyContinue }
        }
        Remove-Item -Path ($tmpDb -replace '\.sdb$', '.jfm') -Force -ErrorAction SilentlyContinue
    }
}

Export-ModuleMember -Function Invoke-Control225
