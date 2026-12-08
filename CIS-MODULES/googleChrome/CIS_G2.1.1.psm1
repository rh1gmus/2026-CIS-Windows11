<#
.SYNOPSIS
    CIS 2.1.1 (Google Update) - Ensure 'Update policy override' is set to 'Enabled' with
    'Always allow updates (recommended)' or 'Automatic silent updates' specified.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Google\Update\Update{8A69D345-D564-463C-AFF1-A69D9E530F96} = 1 (REG_DWORD).
    GP path: Computer Configuration\Policies\Administrative Templates\Google\Google Update\
             Applications\Google Chrome\Update policy override
    Values: 0 = Updates disabled, 1 = Always allow updates, 2 = Manual updates only,
            3 = Automatic silent updates only.
    Compliant values: 1 or 3. Remediation sets 1 (Always allow updates - recommended).
    Test-CIS_G2_1_1 reports state only. Set-CIS_G2_1_1 logs before/after values,
    short-circuits if already compliant, supports -WhatIf, and verifies after applying.

.NOTES
    Author: Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Profile: Level 1
    Impact: Latest updates are automatically applied at least periodically.
    Note: Google Update honours this policy only on Active Directory domain-joined machines.
#>

$script:ControlId     = 'G2.1.1'
$script:Title         = "Ensure 'Update policy override' is set to 'Enabled' with 'Always allow updates (recommended)' or 'Automatic silent updates' specified"
$script:RegPath       = 'HKLM:\SOFTWARE\Policies\Google\Update'
$script:ValueName     = 'Update{8A69D345-D564-463C-AFF1-A69D9E530F96}'
$script:AllowedValues = @(1, 3)
$script:TargetValue   = 1

function Get-CIS_G2_1_1_CurrentValue {
    try {
        return (Get-ItemProperty -Path $script:RegPath -Name $script:ValueName -ErrorAction Stop).$($script:ValueName)
    } catch {
        return $null
    }
}

function Test-CIS_G2_1_1 {
    [CmdletBinding()]
    param()

    $current = Get-CIS_G2_1_1_CurrentValue
    $compliant = $false
    if ($null -ne $current) {
        try { $compliant = $script:AllowedValues -contains [int]$current } catch { $compliant = $false }
    }

    [pscustomobject]@{
        ControlId = $script:ControlId
        Title     = $script:Title
        RegPath   = $script:RegPath
        ValueName = $script:ValueName
        Current   = $current
        Target    = ($script:AllowedValues -join ' || ')
        Compliant = $compliant
    }
}

function Set-CIS_G2_1_1 {
    [CmdletBinding(SupportsShouldProcess)]
    param()

    $controlId = $script:ControlId
    $valueName = $script:ValueName
    $regPath   = $script:RegPath
    $target    = $script:TargetValue
    $allowed   = $script:AllowedValues -join ' || '

    Write-Host "`nControl ID ${controlId}: $($script:Title)"

    # --- Before state ---
    $state = Test-CIS_G2_1_1
    $beforeDisplay = if ($null -eq $state.Current) { '<not set>' } else { $state.Current }
    Write-Log "Control ID ${controlId}: BEFORE $regPath\$valueName = $beforeDisplay (Target: $allowed)"

    if ($state.Compliant) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $beforeDisplay). No changes made."
        Write-Host $msg -ForegroundColor Green
        Write-Log $msg
        return
    }

    Write-Host "Current: $valueName = $beforeDisplay | Target: $allowed (will set $target)"
    Write-Log "Control ID ${controlId}: Non-compliant. Current $valueName = $beforeDisplay"

    # --- Apply ---
    if (-not $PSCmdlet.ShouldProcess("$regPath\$valueName", "Set REG_DWORD value to $target (was $beforeDisplay)")) {
        Write-Log "Control ID ${controlId}: WhatIf - would set $regPath\$valueName from $beforeDisplay to $target (REG_DWORD)"
        return
    }

    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $target `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify / after state ---
        $item     = Get-Item -Path $regPath -ErrorAction Stop
        $verified = $item.GetValue($valueName)
        $kind     = $item.GetValueKind($valueName)

        if (($script:AllowedValues -contains [int]$verified) -and $kind -eq 'DWord') {
            $msg = "Control ID ${controlId}: AFTER $valueName = $verified (REG_DWORD). PASS"
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
        } else {
            $msg = "Control ID ${controlId}: AFTER $valueName = $verified ($kind). Verification FAIL"
            Write-Host $msg -ForegroundColor Red
            Write-Log $msg
        }

        Write-Host "Note: On domain-joined systems, a GPO may override this at the next Group Policy refresh." -ForegroundColor Yellow
    } catch {
        $msg = "Control ID ${controlId}: ERROR applying remediation: $_"
        Write-Host $msg -ForegroundColor Red
        Write-Log $msg
    }
}

Export-ModuleMember -Function Test-CIS_G2_1_1, Set-CIS_G2_1_1
