<#
.SYNOPSIS
    CIS 18.10.43.6 - Ensure 'Turn on Microsoft Defender Application Guard in Managed Mode' is set to 'Enabled: 1'

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\AppHVSI\AllowAppHVSI_ProviderSet = 1 (REG_DWORD),
    which equals the GPO option "Enable Microsoft Defender Application Guard for Microsoft Edge ONLY".

    Pre-flight checks are informational only and never block the registry write:
      - Windows 11 24H2+ (build 26100+): MDAG has been removed from the OS. The policy value still
        satisfies the CIS-CAT/OVAL registry check, but provides no actual isolation.
      - Pre-24H2: reports whether the Windows-Defender-ApplicationGuard optional feature is installed.
        This module does NOT install the feature (requires a reboot and VT-x/AMD-V).
      - Reports whether a hypervisor is present.
      - Reports if the ICS (SharedAccess) service is Disabled, since MDAG depends on it.

    Short-circuits if the value is already compliant.

.NOTES
    Author: Rob Stark
    Script Version: 1.0
    Project: CIS Compliance Automation for Windows Systems
    Profile: Windows 11 L1
#>

function Invoke-Control1810436 {
    param([bool]$Apply = $false)

    $controlId = '18.10.43.6'
    $title     = "Turn on Microsoft Defender Application Guard in Managed Mode = Enabled: 1 (Edge only)"
    $regPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\AppHVSI'
    $valueName = 'AllowAppHVSI_ProviderSet'
    $desired   = 1

    Write-Host "`nControl ID ${controlId}: $title"

    # ---------------- Pre-flight (informational) ----------------
    try {
        $build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
    } catch {
        $build = 0
    }

    if ($build -ge 26100) {
        $msg = "WARN ${controlId}: Build $build (24H2+) - MDAG is removed from this OS. Policy value will satisfy the scan but provides no isolation."
        Write-Host $msg -ForegroundColor Yellow
        Write-Log $msg
    }
    elseif ($build -gt 0) {
        try {
            $feature = Get-WindowsOptionalFeature -Online -FeatureName 'Windows-Defender-ApplicationGuard' -ErrorAction Stop
            if ($feature.State -ne 'Enabled') {
                $msg = "WARN ${controlId}: Optional feature Windows-Defender-ApplicationGuard is '$($feature.State)'. Policy will be set, but MDAG will not run until the feature is installed (reboot required)."
                Write-Host $msg -ForegroundColor Yellow
                Write-Log $msg
            }
        } catch {
            Write-Log "WARN ${controlId}: Unable to query MDAG optional feature state: $_"
        }
    }

    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        if ($cs.Model -match 'Virtual|VMware|KVM|HVM|Xen') {
            $msg = "WARN ${controlId}: Host appears to be a VM ($($cs.Model)). MDAG requires nested virtualization exposed by the host; unsupported on Azure IaaS."
            Write-Host $msg -ForegroundColor Yellow
            Write-Log $msg
        }
    } catch {
        Write-Log "WARN ${controlId}: Unable to query Win32_ComputerSystem: $_"
    }

    $ics = Get-Service -Name 'SharedAccess' -ErrorAction SilentlyContinue
    if ($ics -and $ics.StartType -eq 'Disabled') {
        $msg = "WARN ${controlId}: ICS (SharedAccess) service is Disabled. MDAG depends on it - re-enable if MDAG must actually function."
        Write-Host $msg -ForegroundColor Yellow
        Write-Log $msg
    }

    # ---------------- Short-circuit if compliant ----------------
    $current = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction SilentlyContinue).$valueName
    if ($null -ne $current -and [int]$current -eq $desired) {
        $kind = (Get-Item -Path $regPath).GetValueKind($valueName)
        if ($kind -eq 'DWord') {
            $msg = "Control ID ${controlId}: Already compliant ($valueName = $current, $kind). No change made."
            Write-Host $msg -ForegroundColor Green
            Write-Log $msg
            return
        }
        Write-Log "Control ID ${controlId}: Value correct but wrong type ($kind). Will rewrite as DWord."
    }
    else {
        Write-Log "Control ID ${controlId}: Current value = '$current' (expected $desired)."
    }

    # ---------------- Confirmation ----------------
    if (-not $Apply) {
        $confirm = Read-Host "Apply this remediation? (y/n)"
        if ($confirm -ne "y") {
            Write-Log "User skipped remediation for Control ID $controlId"
            return
        }
    }
    Write-Log "User approved remediation for Control ID ${controlId}: $title"

    # ---------------- Apply + verify ----------------
    try {
        if (-not (Test-Path $regPath)) {
            New-Item -Path $regPath -Force | Out-Null
            Write-Log "Created registry key $regPath"
        }

        New-ItemProperty -Path $regPath -Name $valueName -Value $desired -PropertyType DWord -Force -ErrorAction Stop | Out-Null

        $verify = (Get-ItemProperty -Path $regPath -Name $valueName -ErrorAction Stop).$valueName
        $kind   = (Get-Item -Path $regPath).GetValueKind($valueName)
        if ([int]$verify -ne $desired -or $kind -ne 'DWord') {
            throw "Verification failed: $valueName = '$verify' ($kind), expected $desired (DWord)."
        }

        $cmdOutput = "PASS ${controlId}: Set $regPath\$valueName = $desired (DWord). MDAG Managed Mode enabled for Edge only."
        Write-Host $cmdOutput -ForegroundColor Green
        Write-Log $cmdOutput

        if ((Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue).PartOfDomain) {
            $gpoNote = "NOTE ${controlId}: Domain-joined host - a conflicting GPO will override this local value at next refresh."
            Write-Host $gpoNote -ForegroundColor Yellow
            Write-Log $gpoNote
        }
    }
    catch {
        Write-Host "ERROR applying remediation for Control ID ${controlId}: $_" -ForegroundColor Red
        Write-Log "ERROR applying remediation for Control ID ${controlId}: $_"
    }
}