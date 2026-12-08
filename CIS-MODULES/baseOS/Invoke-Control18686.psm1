<#
.SYNOPSIS
    CIS 18.6.8.6 - Ensure 'Mandate the minimum version of SMB' is set to 'Enabled: 3.1.1'

.DESCRIPTION
    Sets the Lanman Workstation (SMB client) policy value MinSmb2Dialect to 785 (0x311 = SMB 3.1.1).
    GP path: Computer Configuration\Policies\Administrative Templates\Network\Lanman Workstation\
             Mandate the minimum version of SMB
    Registry: HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation : MinSmb2Dialect (REG_DWORD) = 785

    Writing the policy value directly does not require the 24H2 LanmanWorkstation.admx to be present.
    The client only honors the setting on Windows 11 24H2 (build 26100) or later.

    IMPACT: The SMB client will refuse to connect to servers/appliances that cannot negotiate SMB 3.1.1
    (Windows 8.1 / Server 2012 R2 and older, many NAS devices, scanners, older Samba builds).

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
#>

function Invoke-Control18686 {
    param([bool]$Apply = $false)

    $controlId     = '18.6.8.6'
    $regPath       = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation'
    $valueName     = 'MinSmb2Dialect'
    $expectedValue = 785   # 0x311 = SMB 3.1.1

    Write-Host "`nControl ID ${controlId}: Ensure 'Mandate the minimum version of SMB' is set to 'Enabled: 3.1.1'"

    # Short-circuit if already compliant
    $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction SilentlyContinue).$valueName
    if ($null -ne $current -and [int]$current -eq $expectedValue) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $current). No change made."
        Write-Host $msg
        Write-Log $msg
        return
    }
    Write-Log "Control ID ${controlId}: Current $valueName = $(if ($null -eq $current) { '<not set>' } else { $current })"

    # Warn on OS builds that will not enforce the setting
    $build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
    if ($build -lt 26100) {
        $warn = "Control ID ${controlId}: WARNING - OS build $build is below 24H2 (26100). Value will satisfy the scan but the SMB client will not enforce it."
        Write-Host $warn -ForegroundColor Yellow
        Write-Log $warn
    }

    # Conflict check: a maximum dialect lower than 3.1.1 would block all SMB connections
    $maxDialect = (Get-ItemProperty -Path $regPath -Name 'MaxSmb2Dialect' -ErrorAction SilentlyContinue).MaxSmb2Dialect
    if ($null -ne $maxDialect -and [int]$maxDialect -lt $expectedValue) {
        $err = "Control ID ${controlId}: FAIL - MaxSmb2Dialect is $maxDialect (< 785). Applying min 3.1.1 would block all SMB client connections. Resolve 'Mandate the maximum version of SMB' first."
        Write-Host $err -ForegroundColor Red
        Write-Log $err
        return
    }

    Write-Host "IMPACT: SMB connections to devices that do not support SMB 3.1.1 (legacy Windows, NAS, scanners) will fail." -ForegroundColor Yellow

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: Mandate minimum SMB version 3.1.1"

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -PropertyType DWord -Value $expectedValue -Force -ErrorAction Stop | Out-Null

        # Post-apply verification
        $verify = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        if ([int]$verify -eq $expectedValue) {
            $cmdOutput = "Control ID ${controlId}: Set $valueName to $expectedValue (SMB 3.1.1). Verified."
            Write-Host $cmdOutput
            Write-Log $cmdOutput
            Write-Log "Control ID ${controlId}: Note - on domain-joined systems a conflicting GPO may overwrite this at next refresh."
        }
        else {
            $err = "Control ID ${controlId}: FAIL - Verification mismatch. Expected $expectedValue, found $verify."
            Write-Host $err -ForegroundColor Red
            Write-Log $err
        }
    }
    catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}