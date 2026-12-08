<#
.SYNOPSIS
    CIS 18.10.43.1 - Ensure 'Allow auditing events in Microsoft Defender Application Guard' is set to 'Enabled'

.DESCRIPTION
    Sets the AppHVSI policy value AuditApplicationGuard = 1 (REG_DWORD), the registry equivalent of:
    Computer Configuration\Policies\Administrative Templates\Windows Components\
        Microsoft Defender Application Guard\Allow auditing events in Microsoft Defender Application Guard

    Registry: HKLM\SOFTWARE\Policies\Microsoft\AppHVSI
    Value:    AuditApplicationGuard (REG_DWORD) = 1

    Short-circuits if already compliant. Verifies after write.
    Setting the policy is safe on hardware/VMs without virtualization support or where MDAG is not
    installed; it only takes effect when Application Guard is present.

.NOTES
    Author: Rob Stark
    Profile: Windows 11 L1
    Domain-joined hosts: a GPO defining this setting will override the local value at next refresh.
#>

function Invoke-Control1810431 {
    param([bool]$Apply = $false)

    $controlId  = '18.10.43.1'
    $regPath    = 'HKLM:\SOFTWARE\Policies\Microsoft\AppHVSI'
    $valueName  = 'AuditApplicationGuard'
    $desired    = 1

    Write-Host "`nControl ID ${controlId}: Ensure 'Allow auditing events in Microsoft Defender Application Guard' is set to 'Enabled'"

    # --- Current state check / short-circuit ---
    $current = $null
    try {
        $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
    } catch {
        $current = $null
    }

    if ($null -ne $current -and [int]$current -eq $desired) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No changes made."
        Write-Host $msg
        Write-Log $msg
        return
    }

    $currentDisplay = if ($null -eq $current) { '<not set>' } else { $current }
    Write-Host "Current value: $valueName = $currentDisplay (desired: $desired)"
    Write-Log  "Control ID ${controlId}: Current $valueName = $currentDisplay (desired: $desired)"

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Allow auditing events in Microsoft Defender Application Guard"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force | Out-Null
            Write-Log "Control ID ${controlId}: Created key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desired -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $verify = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        $kind   = (Get-Item -Path $regPath).GetValueKind($valueName)

        if ([int]$verify -eq $desired -and $kind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $cmdOutput = "Control ID ${controlId}: PASS - Set $valueName = $verify (REG_DWORD) at $regPath"
            Write-Host $cmdOutput -ForegroundColor Green
            Write-Log  $cmdOutput

            if ((Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) {
                $gpoNote = "Control ID ${controlId}: Host is domain-joined - a conflicting GPO will override this value at next Group Policy refresh."
                Write-Host $gpoNote -ForegroundColor Yellow
                Write-Log  $gpoNote
            }
        } else {
            $fail = "Control ID ${controlId}: FAIL - Verification mismatch ($valueName = $verify, type = $kind)"
            Write-Host $fail -ForegroundColor Red
            Write-Log  $fail
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log  "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}