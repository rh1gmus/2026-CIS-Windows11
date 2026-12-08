<#
.SYNOPSIS
    CIS 17.3.2 - Ensure 'Audit Process Creation' is set to include 'Success'.

.DESCRIPTION
    Enables Success auditing on the Advanced Audit Policy subcategory
    Detailed Tracking\Audit Process Creation (events 4688 / 4696).

    - Targets the subcategory by GUID so it works on non-English OS builds.
    - Reads state from 'auditpol /backup' (numeric Setting Value) rather than
      parsing localized 'auditpol /get' text.
    - Only enables Success; an existing Failure setting is left untouched
      ("include Success" semantics).
    - Short-circuits if Success is already included.
    - Verifies the effective setting after apply.

    Setting Value map: 0 = No Auditing, 1 = Success, 2 = Failure, 3 = Success and Failure

.NOTES
    Author: Rob Stark
    Date: 2026-10-19
    Control ID: 17.3.2 (CIS L1)
    Dependency: 2.3.2.1 'Audit: Force audit policy subcategory settings ... to override
                audit policy category settings' (SCENoApplyLegacyAuditPolicy = 1).
                Without it, legacy category-level audit policy can override this
                subcategory setting. This module warns but does not change it.
#>

$script:SubcategoryGuid = '{0CCE922B-69AE-11D9-BED3-505054503030}'
$script:SubcategoryName = 'Audit Process Creation'
$script:SettingLabels   = @{ 0 = 'No Auditing'; 1 = 'Success'; 2 = 'Failure'; 3 = 'Success and Failure' }

function Get-AuditSettingValue1732 {
    param([string]$Path)

    if (Test-Path $Path) { Remove-Item $Path -Force }

    $null = & auditpol.exe /backup /file:"$Path" 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "auditpol /backup failed with exit code $LASTEXITCODE"
    }

    $row = Import-Csv -Path $Path |
        Where-Object { $_.'Subcategory GUID' -eq $script:SubcategoryGuid } |
        Select-Object -First 1

    if (-not $row -or [string]::IsNullOrWhiteSpace($row.'Setting Value')) { return 0 }
    return [int]$row.'Setting Value'
}

function Invoke-Control1732 {
    param([bool]$Apply = $false)

    $tempCsv = 'C:\Temp\auditpol_1732.csv'

    Write-Host "`nControl ID 17.3.2: Ensure 'Audit Process Creation' is set to include 'Success'"

    try {
        New-Item -ItemType Directory -Path 'C:\Temp' -Force | Out-Null

        # Dependency check: 2.3.2.1 (subcategory override)
        $lsa = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'SCENoApplyLegacyAuditPolicy' -ErrorAction SilentlyContinue
        if (-not $lsa -or $lsa.SCENoApplyLegacyAuditPolicy -ne 1) {
            $warn = "WARNING: SCENoApplyLegacyAuditPolicy is not 1 (CIS 2.3.2.1). Legacy category audit policy may override this subcategory setting."
            Write-Host $warn -ForegroundColor Yellow
            Write-Log "Control ID 17.3.2: $warn"
        }

        # Current state
        $current = Get-AuditSettingValue1732 -Path $tempCsv
        $label   = $script:SettingLabels[$current]
        Write-Host "Current setting: $label"
        Write-Log "Control ID 17.3.2: current '$script:SubcategoryName' setting = $label ($current)"

        if ($current -band 1) {
            $msg = "Already compliant - '$script:SubcategoryName' includes Success. No change made."
            Write-Host $msg -ForegroundColor Green
            Write-Log "Control ID 17.3.2: COMPLIANT - $msg"
            return
        }

        if (-not $Apply) {
            $confirm = Read-Host "Apply this remediation? (y/n)"
            if ($confirm -ne "y") {
                Write-Log "User skipped remediation for Control ID 17.3.2"
                return
            }
        }
        Write-Log "User approved remediation for Control ID 17.3.2: Audit Process Creation (Success)"

        # Apply - only touches Success; Failure flag is preserved
        $setOutput = & auditpol.exe /set /subcategory:"$script:SubcategoryGuid" /success:enable 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /set failed with exit code $LASTEXITCODE. Output: $($setOutput -join ' ')"
        }

        # Verify
        $after      = Get-AuditSettingValue1732 -Path $tempCsv
        $afterLabel = $script:SettingLabels[$after]

        if ($after -band 1) {
            $cmdOutput = "PASS: '$script:SubcategoryName' set to $afterLabel (was $label)."
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log "Control ID 17.3.2: $cmdOutput"
        } else {
            $cmdOutput = "FAIL: auditpol reported success but verification shows '$afterLabel'."
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log "Control ID 17.3.2: $cmdOutput"
        }
    }
    catch {
        Write-Host "ERROR applying remediation for Control ID 17.3.2: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID 17.3.2: $_"
    }
    finally {
        if (Test-Path $tempCsv) { Remove-Item $tempCsv -Force -ErrorAction SilentlyContinue }
    }
}