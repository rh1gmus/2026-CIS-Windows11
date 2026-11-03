# CIS Compliance Automation for Windows 11

PowerShell remediation framework for CIS Microsoft Windows 11 benchmark controls. Each failed control
from a compliance scan gets its own small module that checks the current setting, asks before changing
anything, applies the fix, and verifies the result. A single runner script loads every module and runs
them in one pass, with all activity written to a log file.

## Repository layout

```
.
├── Invoke-Controls.ps1     Runner: imports every module in CIS-MODULES\ and executes it
├── Logger\
│   ├── Logger.psd1         Module manifest
│   └── Logger.psm1         Write-Log / Get-LogPath / Set-LogPath
└── CIS-MODULES\
    └── Invoke-Control<id>.psm1   One module per CIS control
```

`Invoke-Controls.ps1` and `Logger\` are generic and can be reused for other benchmarks; only
`CIS-MODULES\` is specific to this engagement.

## Requirements

- Windows 11 target host.
- An **elevated** PowerShell session. Most controls write to `HKLM`; some use `secedit`, `auditpol`
  or load other users' registry hives with `reg load`.
- Write access to `C:\Temp\CIS-Logging` (created automatically).

## Usage

Run from the repository root.

```powershell
# Check every control and prompt (y/n) before each remediation
.\Invoke-Controls.ps1

# Check and remediate every control without prompting
.\Invoke-Controls.ps1 -ApplyAll

# Run only selected controls (see "Control IDs" below)
.\Invoke-Controls.ps1 -ControlIds 1851,2375

# Use a different module folder
.\Invoke-Controls.ps1 -ModulesPath D:\cis\modules
```

| Parameter      | Description |
|----------------|-------------|
| `-ApplyAll`    | Apply every remediation without the per-control confirmation prompt. |
| `-ControlIds`  | Integer list of control IDs to run. All modules run when omitted. |
| `-ModulesPath` | Folder containing `Invoke-Control*.psm1`. Defaults to `.\CIS-MODULES`. |

A module can also be run on its own:

```powershell
Import-Module .\Logger\Logger.psd1
Import-Module .\CIS-MODULES\Invoke-Control1851.psm1
Invoke-Control1851              # prompts before changing
Invoke-Control1851 -Apply $true # applies without prompting
```

### Control IDs

Module and function names use the CIS control number with the dots removed:

| CIS control      | Module file                      | `-ControlIds` value |
|------------------|----------------------------------|---------------------|
| 2.3.7.5          | `Invoke-Control2375.psm1`        | `2375`              |
| 18.5.1           | `Invoke-Control1851.psm1`        | `1851`              |
| 18.10.57.3.9.4   | `Invoke-Control181057394.psm1`   | `181057394`         |

Because the dots are dropped, a number can look like more than one control (`23112` is 2.3.11.2, not
2.3.1.12). The authoritative dotted ID is in the module's comment header.

## Module contract

Every module in `CIS-MODULES\` exports exactly one function named `Invoke-Control<id>` with a single
`[bool]$Apply = $false` parameter, which is all the runner relies on. New modules should also follow
the structure of `templates\Invoke-Control18112.psm1` (some older modules predate it):

- Comment-based help with the CIS ID and title, the registry path / GP path being set, the CIS profile
  level, and the expected impact.
- **Check:** reads the current value and returns immediately if it is already compliant.
- **Confirm:** unless `-Apply $true`, prompts `Apply this remediation? (y/n)`; anything but `y` skips.
- **Apply:** creates missing registry keys and writes the value with the correct type
  (e.g. `REG_DWORD` vs `REG_SZ`), or uses `secedit` / `auditpol` for user rights and audit policy.
- **Verify:** re-reads the setting and reports `PASS` or `Verification FAILED`.
- Logs every step through `Write-Log` (the Logger module must be imported first, which the runner does).

Helper functions inside a module should be named so they do not match `Invoke-Control*`, otherwise the
runner will execute them as controls.

## Logging

`Logger.psm1` writes tab-separated, timestamped entries to

```
C:\Temp\CIS-Logging\<yyyyMMdd>_CIS-Remediation-Log_<random>.log
```

A new file is created per session. The runner prints the path at start-up; call `Set-LogPath` to
redirect it.

## Adding controls

The working folders below are used locally to produce new modules and are excluded from the repository
by `.gitignore`:

| Folder            | Purpose |
|-------------------|---------|
| `scan-export\`    | Tenable "Windows Compliance Checks" CSV export, plus `cis-per-file-control.ps1`. |
| `input\controls\` | One Markdown file per failed control (`CIS_<id>.md`) and `_index.csv`. |
| `templates\`      | Reference modules to copy the structure from (e.g. `Invoke-Control18112.psm1`). |
| `output\modules\` | Newly generated modules awaiting review. |

1. Split the scan export into per-control files:

   ```powershell
   .\scan-export\cis-per-file-control.ps1 -CsvPath .\scan-export\<export>.csv
   ```

   Each file lists the benchmark guidance and, per host, the scan's policy value vs. actual value.
   By default FAILED, ERROR and WARNING results are included (`-IncludeStatus` to change).
2. Write a module for each control that does not already have one in `CIS-MODULES\`, following a
   template in `templates\`. The `cis-remediator` agent in `.claude\agents\` does this one control at a
   time with Claude Code.
3. Review the module: confirm the registry path, value name and type against the CIS audit procedure,
   since the scan output usually gives only the Group Policy path.
4. Test on a non-production host, then move it into `CIS-MODULES\` and commit it as
   `cis control <id>`.

## Cautions

- **Group Policy:** on domain-joined hosts a domain GPO can revert these settings at the next refresh.
  Fix the GPO as well where one applies.
- **Disruptive controls:** some remediations change who can log on or how the machine boots, e.g.
  user-rights assignments (2.2.x), the logon banner (2.3.7.x, needs approved wording), and LSA
  protection with UEFI lock (18.9.27.2), which cannot be undone by policy alone. Read each module's
  header (its `Impact` note, where present) before using `-ApplyAll`.
- Run without `-ApplyAll` first to see what would change on a given host.
