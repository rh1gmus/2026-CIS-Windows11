function Invoke-Control2216 {
    <#
    .SYNOPSIS
        CIS 2.2.16 - Ensure 'Deny log on as a batch job' to include 'Guests'.

    .DESCRIPTION
        Audits and (optionally) remediates the SeDenyBatchLogonRight user right so that
        the built-in Guests group (S-1-5-32-546) is included.

        User rights cannot be set with 'net accounts'; this control exports the current
        USER_RIGHTS area with secedit, appends the Guests SID to any existing assignees,
        and re-applies the privilege via a minimal INF template. Existing assignees are
        preserved because secedit /configure replaces the whole value of the privilege.

    .PARAMETER Apply
        When $true, applies the remediation without prompting.

    .NOTES
        Project: CIS Compliance Automation for Windows Systems
        Requires: elevated session (secedit). Local policy only - a domain GPO defining
                  this right will overwrite the local setting at the next refresh.
    #>
    param([bool]$Apply = $false)

    $controlId   = '2.2.16'
    $controlName = "Deny log on as a batch job"
    $privilege   = 'SeDenyBatchLogonRight'
    $guestsSid   = '*S-1-5-32-546'
    $workDir     = 'C:\Temp'
    $exportCfg   = Join-Path $workDir 'secpol_2216_export.cfg'
    $importCfg   = Join-Path $workDir 'secpol_2216_import.inf'
    $seceditDb   = Join-Path $workDir 'secedit_2216.sdb'

    Write-Host "`nControl ID $($controlId): Status of the '$controlName' setting"

    try {
        if (-not (Test-Path $workDir)) {
            New-Item -Path $workDir -ItemType Directory -Force | Out-Null
        }

        # --- Audit current state ---------------------------------------------
        secedit /export /areas USER_RIGHTS /cfg $exportCfg /quiet | Out-Null
        if (-not (Test-Path $exportCfg)) {
            throw "secedit failed to export USER_RIGHTS to $exportCfg (is the session elevated?)"
        }

        $cfgLines = Get-Content -Path $exportCfg -Encoding Unicode
        $current  = $cfgLines | Where-Object { $_ -match "^\s*$privilege\s*=" } | Select-Object -First 1

        $assignees = @()
        if ($current) {
            $assignees = ($current -split '=', 2)[1] -split ',' |
                          ForEach-Object { $_.Trim() } |
                          Where-Object   { $_ -ne '' }
        }

        # Well-known SID is what secedit emits, but tolerate a name-based entry too.
        $compliant = ($assignees -contains $guestsSid) -or
                     ($assignees | Where-Object { $_ -replace '^\*', '' -match '^(Guests|.+\\Guests)$' })

        if ($compliant) {
            $msg = "Control ID $($controlId): COMPLIANT - '$controlName' already includes Guests. Current: $($assignees -join ', ')"
            Write-Host $msg
            Write-Log  $msg
            return
        }

        $msg = "Control ID $($controlId): NON-COMPLIANT - '$controlName' does not include Guests. Current: $(if ($assignees) { $assignees -join ', ' } else { '<not assigned>' })"
        Write-Host $msg
        Write-Log  $msg

        # --- Confirmation ----------------------------------------------------
        if (-not $Apply) {
            $confirm = Read-Host "Apply this remediation? (y/n)"
            if ($confirm -ne "y") {
                Write-Log "User skipped remediation for Control ID $controlId"
                return
            }
        }
        Write-Log "User approved remediation for Control ID $($controlId): $controlName"

        # --- Remediate -------------------------------------------------------
        $newAssignees = @($assignees) + $guestsSid | Select-Object -Unique
        $newValue     = $newAssignees -join ','

        $inf = @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[Privilege Rights]
$privilege = $newValue
"@
        $inf | Out-File -FilePath $importCfg -Encoding Unicode -Force

        secedit /configure /db $seceditDb /cfg $importCfg /areas USER_RIGHTS /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "secedit /configure returned exit code $LASTEXITCODE. See $env:windir\security\logs\scesrv.log"
        }

        $cmdOutput = "Set '$controlName' ($privilege) to: $newValue"
        Write-Host $cmdOutput
        Write-Log  $cmdOutput

        # --- Verify ----------------------------------------------------------
        Remove-Item $exportCfg -Force -ErrorAction SilentlyContinue
        secedit /export /areas USER_RIGHTS /cfg $exportCfg /quiet | Out-Null
        $verify = Get-Content -Path $exportCfg -Encoding Unicode |
                  Where-Object { $_ -match "^\s*$privilege\s*=" } |
                  Select-Object -First 1

        if ($verify -and $verify -match [regex]::Escape('S-1-5-32-546')) {
            Write-Log "Control ID $($controlId): VERIFIED - $($verify.Trim())"
        } else {
            Write-Log "Control ID $($controlId): WARNING - post-remediation verification did not find Guests in $privilege. A domain GPO may be overriding local policy."
        }
    }
    catch {
        Write-Log "ERROR applying remediation for Control ID $($controlId): $_"
        Write-Host "ERROR applying remediation for Control ID $($controlId): $_"
    }
    finally {
        foreach ($tmp in @($exportCfg, $importCfg, $seceditDb)) {
            if (Test-Path $tmp) { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
        }
    }
}