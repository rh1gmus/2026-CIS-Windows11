<#
.SYNOPSIS
    CIS 18.10.13.1 - Ensure 'Turn off cloud consumer account state content' is set to 'Enabled'

.DESCRIPTION
    Sets the CloudContent policy value DisableConsumerAccountStateContent = 1 (REG_DWORD) under
    HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent.

    GP path: Computer Configuration\Policies\Administrative Templates\Windows Components\
             Cloud Content\Turn off cloud consumer account state content
    Requires: CloudContent.admx (Windows 11 21H2 or newer templates)

    Impact: Windows experiences fall back to default content instead of consumer (MSA) account
    state content.

.NOTES
    Author:  Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Level:   L1
#>

$script:ControlId   = '18.10.13.1'
$script:RegPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent'
$script:ValueName   = 'DisableConsumerAccountStateContent'
$script:TargetValue = 1

function Get-Control1810131State {
    try {
        $item = Get-ItemProperty -Path $script:RegPath -Name $script:ValueName -ErrorAction Stop
        $kind = (Get-Item -Path $script:RegPath).GetValueKind($script:ValueName)
        [pscustomobject]@{
            Value = $item.$($script:ValueName)
            Kind  = $kind
        }
    } catch {
        $null
    }
}

function Invoke-Control1810131 {
    param([bool]$Apply = $false)

    Write-Host "`nControl ID $($script:ControlId): Ensure 'Turn off cloud consumer account state content' is set to 'Enabled'"

    # Short-circuit if already compliant
    $current = Get-Control1810131State
    if ($current -and $current.Value -eq $script:TargetValue -and $current.Kind -eq 'DWord') {
        $msg = "Control ID $($script:ControlId): Already compliant ($($script:ValueName) = $($current.Value), REG_DWORD). No change made."
        Write-Host $msg
        Write-Log $msg
        return
    }

    $currentText = if ($current) { "$($current.Value) ($($current.Kind))" } else { 'not set' }
    Write-Host "Current value: $currentText"
    Write-Log  "Control ID $($script:ControlId): Current $($script:ValueName) = $currentText"

    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $($script:ControlId)"
            return
        }
    }

    Write-Log "User approved remediation for Control ID $($script:ControlId)"

    try {
        if (-not (Test-Path -Path $script:RegPath)) {
            New-Item -Path $script:RegPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID $($script:ControlId): Created key $($script:RegPath)"
        }

        # Remove first if the value exists with the wrong type, so it is recreated as DWORD
        if ($current -and $current.Kind -ne 'DWord') {
            Remove-ItemProperty -Path $script:RegPath -Name $script:ValueName -ErrorAction Stop
            Write-Log "Control ID $($script:ControlId): Removed existing value with wrong type ($($current.Kind))"
        }

        New-ItemProperty -Path $script:RegPath -Name $script:ValueName -PropertyType DWord `
            -Value $script:TargetValue -Force -ErrorAction Stop | Out-Null

        # Post-apply verification
        $verify = Get-Control1810131State
        if ($verify -and $verify.Value -eq $script:TargetValue -and $verify.Kind -eq 'DWord') {
            $cmdOutput = "Control ID $($script:ControlId): PASS - Set $($script:ValueName) = $($script:TargetValue) (REG_DWORD)"
        } else {
            $verifyText = if ($verify) { "$($verify.Value) ($($verify.Kind))" } else { 'not set' }
            $cmdOutput = "Control ID $($script:ControlId): FAIL - Verification read back $verifyText"
        }
        Write-Host $cmdOutput
        Write-Log  $cmdOutput

        $gpoNote = "Note: on domain-joined systems, a conflicting GPO will override this local setting at next Group Policy refresh."
        Write-Host $gpoNote
        Write-Log  "Control ID $($script:ControlId): $gpoNote"
    } catch {
        Write-Host "ERROR applying remediation for Control ID $($script:ControlId): $_"
        Write-Log  "ERROR applying remediation for Control ID $($script:ControlId): $_"
    }
}