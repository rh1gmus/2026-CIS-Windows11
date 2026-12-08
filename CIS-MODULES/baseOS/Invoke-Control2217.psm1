<#
.SYNOPSIS
    CIS Control 2.2.17 - Ensure 'Deny log on as a service' to include 'Guests'.

.DESCRIPTION
    Adds the built-in Guests group (S-1-5-32-546) to the SeDenyServiceLogonRight user
    right assignment. Existing SIDs already assigned to the right are preserved by
    merging rather than overwriting.

.PARAMETER Apply
    When $true, applies the remediation without prompting. When $false (default), the
    user is prompted for confirmation.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Requires: Elevation (administrator) for secedit export/configure.

    Impact: Assigning 'Deny log on as a service' can prevent services running under an
    affected account from starting. Guests is normally safe, but on a domain-joined
    system this local policy may be overwritten by GPO at the next policy refresh.
#>

function Invoke-Control2217 {
    [CmdletBinding()]
    param(
        [bool]$Apply = $false
    )

    $controlId   = '2.2.17'
    $controlName = "Ensure 'Deny log on as a service' to include 'Guests'"
    $rightName   = 'SeDenyServiceLogonRight'
    $guestsSid   = '*S-1-5-32-546'   # BUILTIN\Guests

    Write-Host "`nControl ID $controlId`: $controlName"

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }

    Write-Log "User approved remediation for Control ID $controlId`: $controlName"

    $exportCfg = Join-Path $env:TEMP 'cis-2217-secpol-export.cfg'
    $importInf = Join-Path $env:TEMP 'cis-2217-secpol-import.inf'
    $seceditDb = Join-Path $env:TEMP 'cis-2217-secedit.sdb'

    try {
        # --- Export the current USER_RIGHTS area so existing assignments can be merged ---
        secedit /export /areas USER_RIGHTS /cfg $exportCfg | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "secedit /export failed with exit code $LASTEXITCODE"
        }
        if (-not (Test-Path $exportCfg)) {
            throw "secedit /export did not produce '$exportCfg'"
        }

        # secedit writes UTF-16LE; read it as Unicode to avoid mangling the content
        $lines = Get-Content -Path $exportCfg -Encoding Unicode

        $existing = @()
        $currentLine = $lines | Where-Object { $_ -match "^\s*$rightName\s*=" } | Select-Object -First 1
        if ($currentLine) {
            $value = ($currentLine -split '=', 2)[1].Trim()
            if ($value) {
                $existing = $value -split ',' |
                    ForEach-Object { $_.Trim() } |
                    Where-Object { $_ }
            }
        }

        Write-Log "Control ID $controlId`: current $rightName = $(if ($existing) { $existing -join ',' } else { '<empty>' })"

        # --- Already compliant? ---
        if (($existing -contains $guestsSid) -or ($existing -contains 'Guests')) {
            $cmdOutput = "Control ID $controlId already compliant - Guests is already assigned to 'Deny log on as a service'. No change made."
            Write-Host $cmdOutput
            Write-Log $cmdOutput
            return
        }

        # --- Merge, do not overwrite ---
        $merged      = @($existing + $guestsSid) | Select-Object -Unique
        $mergedValue = $merged -join ','

        $inf = @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[Privilege Rights]
$rightName = $mergedValue
"@

        # -Encoding Unicode is required; secedit will not parse an ANSI/UTF-8 .inf correctly
        Set-Content -Path $importInf -Value $inf -Encoding Unicode

        secedit /configure /db $seceditDb /cfg $importInf /areas USER_RIGHTS /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "secedit /configure failed with exit code $LASTEXITCODE"
        }

        $cmdOutput = "Set 'Deny log on as a service' ($rightName) to: $mergedValue"
        Write-Host $cmdOutput
        Write-Log $cmdOutput

        # --- Verify the setting took effect ---
        Remove-Item -Path $exportCfg -Force -ErrorAction SilentlyContinue
        secedit /export /areas USER_RIGHTS /cfg $exportCfg | Out-Null
        if ($LASTEXITCODE -eq 0 -and (Test-Path $exportCfg)) {
            $verifyLine = Get-Content -Path $exportCfg -Encoding Unicode |
                Where-Object { $_ -match "^\s*$rightName\s*=" } |
                Select-Object -First 1

            if ($verifyLine -match [regex]::Escape('S-1-5-32-546')) {
                Write-Log "Control ID $controlId verified: Guests present in $rightName"
            } else {
                $warn = "WARNING: Control ID $controlId applied but verification did not find Guests in $rightName. A GPO may be overriding local policy."
                Write-Host $warn -ForegroundColor Yellow
                Write-Log $warn
            }
        }

        Write-Host "NOTE: This setting does not apply to the System, Local Service, or Network Service accounts." -ForegroundColor DarkGray
        Write-Host "NOTE: On domain-joined systems this local setting may be overwritten at the next Group Policy refresh." -ForegroundColor DarkGray
    }
    catch {
        Write-Log "ERROR applying remediation for Control ID $controlId`: $_"
        Write-Host "ERROR applying remediation for Control ID $controlId`: $_" -ForegroundColor Red
    }
    finally {
        foreach ($tmp in @($exportCfg, $importInf, $seceditDb, "$seceditDb.log")) {
            if (Test-Path $tmp) {
                Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue
            }
        }
    }
}