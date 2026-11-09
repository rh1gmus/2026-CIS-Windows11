# CIS Compliance Automation for Windows 11

PowerShell remediation framework for CIS benchmark controls on Windows 11, covering the base OS,
Google Chrome and Microsoft Edge. Each failed control from a compliance scan gets its own small module
that checks the current setting, applies the fix only when asked, and verifies the result. A single
runner script loads every module and runs them in one pass, with all activity written to a log file.

## Repository layout

```
.
├── Invoke-Controls.ps1     Runner: imports every module under CIS-MODULES\ and executes it
├── Logger\
│   ├── Logger.psd1         Module manifest
│   └── Logger.psm1         Write-Log / Get-LogPath / Set-LogPath
└── CIS-MODULES\
    ├── baseOS\             Windows 11 controls: Invoke-Control<digits>.psm1 and CIS_<id>.psm1
    ├── googleChrome\       Google Chrome controls: CIS_G<id>.psm1
    └── msEdge\             Microsoft Edge controls: CIS_E<id>.psm1
```

`Invoke-Controls.ps1` and `Logger\` are generic and can be reused for other benchmarks; only
`CIS-MODULES\` is specific to this engagement. The runner looks in the three platform folders above, in
that order; files placed directly in `CIS-MODULES\` are ignored.

## Requirements

- Windows 11 target host.
- An **elevated** PowerShell session. Most controls write to `HKLM`; some use `secedit`, `auditpol`
  or load other users' registry hives with `reg load`.
- Write access to `C:\Temp\CIS-Logging` (created automatically).

## Usage

Run from the repository root.

```powershell
# Check every control. Legacy modules prompt (y/n) before each remediation;
# CIS_ modules run with -WhatIf and only report what would change.
.\Invoke-Controls.ps1

# Check and remediate every control without prompting
.\Invoke-Controls.ps1 -ApplyAll

# Run only selected controls (see "Control IDs" below)
.\Invoke-Controls.ps1 -ControlIds 1851,18.11.1,E1.10.1,G1.1.1

# Run everything except some controls, or a whole browser
.\Invoke-Controls.ps1 -ApplyAll -Exclude 1851,E1.10.1,G2.3.7
.\Invoke-Controls.ps1 -ApplyAll -Exclude 'E*'

# Use a different module root (must contain baseOS\, googleChrome\, msEdge\)
.\Invoke-Controls.ps1 -ModulesPath D:\cis\modules
```

| Parameter      | Description |
|----------------|-------------|
| `-ApplyAll`    | Apply every remediation without prompting (legacy) or `-WhatIf` (CIS_). |
| `-ControlIds`  | Control IDs to run. All modules run when omitted. |
| `-Exclude`     | Control IDs to skip. Applied after `-ControlIds`, so exclusion wins if an ID is in both. |
| `-ModulesPath` | Root folder holding `baseOS\`, `googleChrome\` and `msEdge\`. Defaults to `.\CIS-MODULES`. |

A module can also be run on its own:

```powershell
Import-Module .\Logger\Logger.psd1

# Legacy module
Import-Module .\CIS-MODULES\baseOS\Invoke-Control1851.psm1
Invoke-Control1851              # prompts before changing
Invoke-Control1851 -Apply $true # applies without prompting

# CIS_ module
Import-Module .\CIS-MODULES\msEdge\CIS_E1.10.1.psm1
Test-CIS_E1_10_1                # reports current vs. target, changes nothing
Set-CIS_E1_10_1 -WhatIf         # shows what would change
Set-CIS_E1_10_1                 # applies (add -Confirm to be prompted first)
```

### Control IDs

`-ControlIds` and `-Exclude` take the same values. The ID for each module comes from its file name:

| Platform | CIS control      | Module file                                   | ID value     |
|----------|------------------|-----------------------------------------------|--------------|
| Windows  | 18.5.1           | `baseOS\Invoke-Control1851.psm1`              | `1851`       |
| Windows  | 18.10.57.3.9.4   | `baseOS\Invoke-Control181057394.psm1`         | `181057394`  |
| Windows  | 18.11.1          | `baseOS\CIS_18.11.1.psm1`                     | `18.11.1`    |
| Edge     | 1.10.1           | `msEdge\CIS_E1.10.1.psm1`                     | `E1.10.1`    |
| Chrome   | 2.3.7            | `googleChrome\CIS_G2.3.7.psm1`                | `G2.3.7`     |

Matching rules:

- Case-insensitive, and an optional `CIS_` or `Invoke-Control` prefix is ignored (`CIS_E1.10.1` = `E1.10.1`).
- Wildcards select groups: `E*` (all Edge), `G2.8.*` (Chrome 2.8.x), `18*`.
- An ID that matches no loaded module is reported as a warning and otherwise ignored.
- Quote short dotted IDs that look like a decimal number, e.g. `-Exclude '1.10'`; unquoted, PowerShell
  reads it as the number `1.1`. IDs with a letter prefix or two or more dots are safe unquoted.

Legacy (`Invoke-Control<digits>`) IDs drop the dots, so a number can look like more than one control
(`23112` is 2.3.11.2, not 2.3.1.12), and it can differ from a `CIS_` module with similar digits
(`18111` is 18.1.1.1; `18.11.1` is a separate control). The authoritative dotted ID is in each
module's comment header.

## Module contracts

Two module styles are supported, in any of the platform folders.

### CIS_ modules (`CIS_<id>.psm1`)

Used for all Chrome and Edge controls and for newer Windows controls. Each module exports a
`Test-CIS_<id>` / `Set-CIS_<id>` pair, where `<id>` is the file's ID with dots replaced by underscores
(`CIS_E1.10.1.psm1` → `Test-CIS_E1_10_1`, `Set-CIS_E1_10_1`). The runner skips a module that does not
export both.

- `Test-` reads the current value and returns an object with `ControlId`, `ValueName`, `Current`,
  `Target` and `Compliant`; it never changes anything.
- `Set-` supports `-WhatIf` / `-Confirm`, logs the before value, short-circuits if already compliant,
  applies the change, then re-reads and logs the after value with PASS/FAIL.

The runner calls `Set-` (with `-WhatIf` unless `-ApplyAll`), then `Test-`, and logs a compliance summary
plus each non-compliant control at the end.

### Legacy modules (`Invoke-Control<digits>.psm1`)

Windows-only, in `baseOS\`. Each exports exactly one function named `Invoke-Control<id>` with a single
`[bool]$Apply = $false` parameter, which is all the runner relies on. These modules follow the structure
of `templates\Invoke-Control18112.psm1` (some older modules predate it):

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
2. Write a `CIS_<id>.psm1` module in `output\modules\` for each control that does not already have one
   under `CIS-MODULES\`. Prefix the ID with `G` for Google Chrome controls (`CIS_G<id>.psm1`) and `E`
   for Microsoft Edge controls (`CIS_E<id>.psm1`); Windows controls have no prefix. The
   `cis-remediator` agent in `.claude\agents\` does this one control at a time with Claude Code.
3. Review the module: confirm the registry path, value name and type against the CIS audit procedure,
   since the scan output usually gives only the Group Policy path.
4. Test on a non-production host, then move it into the matching platform folder (`baseOS\`,
   `googleChrome\` or `msEdge\`) and commit it as `cis control <id>`.

## Cautions

- **Group Policy:** on domain-joined hosts a domain GPO can revert these settings at the next refresh.
  Fix the GPO as well where one applies.
- **Disruptive controls:** some remediations change who can log on or how the machine boots, e.g.
  user-rights assignments (2.2.x), the logon banner (2.3.7.x, needs approved wording), and LSA
  protection with UEFI lock (18.9.27.2), which cannot be undone by policy alone. Read each module's
  header (its `Impact` note, where present) before using `-ApplyAll`.
- Run without `-ApplyAll` first to see what would change on a given host.
