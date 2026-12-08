<#
.SYNOPSIS
    CIS 18.10.29.3 - Ensure 'Turn off Data Execution Prevention for Explorer' is set to 'Disabled'

.DESCRIPTION
    Sets the policy value that keeps DEP enforced for File Explorer.
    GP path : Computer Configuration\Policies\Administrative Templates\Windows Components\
              File Explorer\Turn off Data Execution Prevention for Explorer = Disabled
    Registry: HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer
              NoDataExecutionPrevention (REG_DWORD) = 0

    Impact: None - this is the Windows default behavior. Legacy Explorer plug-ins that
    are not DEP-compatible may need a per-application exception.

.NOTES
    Author : Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: L1
#>

function Invoke-Control1810293 {
    param([bool]$Apply = $false)

    $controlId   = '18.10.29.3'
    $title       = "Ensure 'Turn off Data Execution Prevention for Explorer' is set to 'Disabled'"
    $regPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer'
    $valueName   = 'NoDataExecutionPrevention'
    $targetValue = 0

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Pre-check / short-circuit ---------------------------------------
    $current = $null
    try {
        $current = Get-ItemPropertyValue -Path $regPath -Name $valueName -ErrorAction Stop
    } catch {
        $current = $null   # key or value not present
    }

    $currentKind = $null
    if ($null -ne $current) {
        $currentKind = (Get-Item -Path $regPath).GetValueKind($valueName)
    }

    if ($current -eq $targetValue -and $currentKind -eq 'DWord') {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current [REG_DWORD]). No change required."
        Write-Host $msg
        Write-Log  $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { "$current [$currentKind]" }
    Write-Host "Current value: $valueName = $currentDisplay"
    Write-Log  "Control ID ${controlId}: Pre-check $valueName = $currentDisplay"

    # --- Confirmation ------------------------------------------------------
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne 'y') {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: $title"

    # --- Apply ---------------------------------------------------------------
    try {
        if (-not (Test-Path -Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        # Remove first if the existing value is the wrong type, so it is recreated as DWORD
        if ($null -ne $currentKind -and $currentKind -ne 'DWord') {
            Remove-ItemProperty -Path $regPath -Name $valueName -Force -ErrorAction Stop
            Write-Log "Control ID ${controlId}: Removed $valueName with incorrect type $currentKind"
        }

        New-ItemProperty -Path $regPath -Name $valueName -PropertyType DWord `
                         -Value $targetValue -Force -ErrorAction Stop | Out-Null

        # --- Post-apply verification ----------------------------------------
        $verify     = Get-ItemPropertyValue -Path $regPath -Name $valueName -ErrorAction Stop
        $verifyKind = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ($verify -eq $targetValue -and $verifyKind -eq 'DWord') {
            $cmdOutput = "Control ID ${controlId}: PASS - Set $valueName = $targetValue (REG_DWORD). DEP remains enabled for Explorer."
            Write-Host $cmdOutput
            Write-Log  $cmdOutput
        } else {
            $cmdOutput = "Control ID ${controlId}: FAIL - Verification mismatch ($valueName = $verify [$verifyKind])"
            Write-Host $cmdOutput -ForegroundColor Red
            Write-Log  $cmdOutput
        }

        # GPO awareness
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
        if ($cs -and $cs.PartOfDomain) {
            $note = "Control ID ${controlId}: NOTE - Host is domain-joined; a domain GPO may override this local setting at next Group Policy refresh."
            Write-Host $note -ForegroundColor Yellow
            Write-Log  $note
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}