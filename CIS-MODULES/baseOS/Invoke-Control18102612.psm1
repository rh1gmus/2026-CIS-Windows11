<#
.SYNOPSIS
    CIS 18.10.26.1.2 - Ensure 'Application: Specify the maximum log file size (KB)' is set to 'Enabled: 32,768 or greater'

.DESCRIPTION
    Sets the policy-backed maximum size of the Application event log.
    GP path : Computer Configuration\Policies\Administrative Templates\Windows Components\
              Event Log Service\Application\Specify the maximum log file size (KB)
    Registry: HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application
              MaxSize (REG_DWORD) = 32768 or greater

    Short-circuits if MaxSize is already a DWORD >= 32768, so larger intentional
    values are preserved rather than reduced.

.NOTES
    Author : Rob Stark
    Project: CIS Compliance Automation for Windows Systems
    Level  : L1
    On domain-joined machines a conflicting GPO will override this at the next refresh.
#>

function Invoke-Control18102612 {
    param([bool]$Apply = $false)

    $controlId = '18.10.26.1.2'
    $title     = "Application: Specify the maximum log file size (KB) = Enabled: 32,768 or greater"
    $regPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application'
    $valueName = 'MaxSize'
    $minSizeKB = 32768

    Write-Host "`nControl ID ${controlId}: $title"

    # --- Read current state ---
    $currentValue = $null
    $currentKind  = $null
    if (Test-Path $regPath) {
        $key = Get-Item -Path $regPath
        if ($key.GetValueNames() -contains $valueName) {
            $currentValue = $key.GetValue($valueName)
            $currentKind  = $key.GetValueKind($valueName)
        }
    }

    if ($null -eq $currentValue) {
        Write-Log "Control ID ${controlId}: Current state - $valueName not set"
    } else {
        Write-Log "Control ID ${controlId}: Current state - $valueName = $currentValue ($currentKind)"
    }

    # --- Short-circuit if already compliant ---
    if ($currentKind -eq [Microsoft.Win32.RegistryValueKind]::DWord -and [int64]$currentValue -ge $minSizeKB) {
        $msg = "Control ID ${controlId}: Already compliant ($valueName = $currentValue KB). No change made."
        Write-Host $msg
        Write-Log $msg
        return
    }

    # --- Confirmation ---
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: $title"

    # --- Apply ---
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
            Write-Log "Control ID ${controlId}: Created key $regPath"
        }

        # -Force overwrites the value and corrects the type if it was not REG_DWORD
        New-ItemProperty -Path $regPath -Name $valueName -Value $minSizeKB -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        # --- Verify ---
        $key        = Get-Item -Path $regPath
        $newValue   = $key.GetValue($valueName)
        $newKind    = $key.GetValueKind($valueName)

        if ($newKind -eq [Microsoft.Win32.RegistryValueKind]::DWord -and [int64]$newValue -ge $minSizeKB) {
            $cmdOutput = "PASS: Control ID ${controlId} - Set $valueName to $newValue KB (REG_DWORD)"
        } else {
            $cmdOutput = "FAIL: Control ID ${controlId} - Verification mismatch ($valueName = $newValue, $newKind)"
        }
        Write-Host $cmdOutput
        Write-Log $cmdOutput

        # Informational: live log size as seen by the Event Log service
        try {
            $liveKB = [int64]((Get-WinEvent -ListLog Application -ErrorAction Stop).MaximumSizeInBytes / 1KB)
            Write-Log "Control ID ${controlId}: Live Application log max size currently reports $liveKB KB"
        } catch {
            Write-Log "Control ID ${controlId}: Could not query live Application log size: $_"
        }

        if ((Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) {
            $gpoNote = "NOTE: Control ID ${controlId} - Host is domain-joined; a conflicting GPO will override this at next refresh."
            Write-Host $gpoNote
            Write-Log $gpoNote
        }
    } catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_"
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}