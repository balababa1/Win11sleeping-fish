<#
.SYNOPSIS
    一键恢复 Windows 更新，回滚 Block-WindowsUpdate.ps1 的全部改动。

.DESCRIPTION
    从 Block-WindowsUpdate.ps1 生成的备份目录（WU-Block-Backup-yyyyMMdd-HHmmss）读回：
      1) 服务启动类型（wuauserv / UsoSvc / WaaSMedicSvc / BITS）
      2) 计划任务启用状态（只启用原本不是 Disabled 的项）
      3) 注册表值（原本存在的恢复原值，脚本新增的删除）
      4) 防火墙规则（删除 Marvis-WU-Block 组下全部规则）
      5) 原始的暂停设置（若备份里有，一并写回）

    未找到备份目录时，按 Windows 11 默认值兜底恢复（wuauserv=Manual、UsoSvc=Automatic 延迟、
    WaaSMedicSvc=Manual），并清空脚本写入的所有策略值。

.PARAMETER BackupDir
    指定备份目录。省略时自动选取脚本同级最新的 WU-Block-Backup-* 目录。

.PARAMETER ScanNow
    恢复完成后立即触发一次更新检测。

.PARAMETER AllowDefaults
    未找到备份目录时，允许按 Windows 11 默认值兜底恢复。
    不加此开关时，找不到备份会直接中止——因为没有备份就不知道原值，
    按默认值兜底会把现有定制策略（驱动排除、Microsoft Update 开关、最大暂停天数等）一并删掉。

.PARAMETER EnableExtraTasks
    一并启用基线清单之外、当前仍处于禁用状态的更新相关任务
    （例如 WindowsUpdate\RUXIM\PLUGScheduler）。
    默认不启用，只在报告里列出，避免把系统自身默认禁用的任务误认为
    本脚本造成的改动。

.EXAMPLE
    & 'C:\Program Files\PowerShell\7\pwsh.exe' -NoProfile -ExecutionPolicy Bypass -File .\Restore-WindowsUpdate.ps1

.EXAMPLE
    & 'C:\Program Files\PowerShell\7\pwsh.exe' -NoProfile -ExecutionPolicy Bypass -File .\Restore-WindowsUpdate.ps1 -ScanNow

.NOTES
    不重启也能生效；若更新页面仍显示异常，重启一次即可刷新。
#>

[CmdletBinding()]
param(
    [string]$BackupDir,
    [switch]$ScanNow,
    [switch]$AllowDefaults,
    [switch]$EnableExtraTasks
)

$ErrorActionPreference = 'Stop'

function Write-Step { param([string]$m) Write-Host ''; Write-Host ('==> ' + $m) -ForegroundColor Cyan }
function Write-Ok   { param([string]$m) Write-Host ('    [OK]   ' + $m) -ForegroundColor Green }
function Write-Note { param([string]$m) Write-Host ('    [WARN] ' + $m) -ForegroundColor Yellow }
function Write-Bad  { param([string]$m) Write-Host ('    [FAIL] ' + $m) -ForegroundColor Red }

function Remove-ServiceKeyGuard {
    # 移除 Block 脚本加入的拒绝写入 ACE。
    # 返回 @{ Status = 'removed'|'none'|'missing'|'failed'; Count = n; Error = '' }
    param([string]$ServiceName = 'wuauserv')

    $setValue = [System.Security.AccessControl.RegistryRights]::SetValue
    $sub      = "SYSTEM\CurrentControlSet\Services\$ServiceName"
    $key      = $null
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
            $sub,
            [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
            [System.Security.AccessControl.RegistryRights]::ReadPermissions)
        if ($null -eq $key) { return @{ Status = 'missing'; Count = 0; Error = '' } }

        $sec     = $key.GetAccessControl()
        $targets = @()
        foreach ($ace in $sec.Access) {
            if ($ace.AccessControlType -ne 'Deny') { continue }
            if ($ace.IsInherited) { continue }
            if (($ace.RegistryRights -band $setValue) -eq $setValue) { $targets += $ace }
        }
        if ($targets.Count -eq 0) { return @{ Status = 'none'; Count = 0; Error = '' } }

        foreach ($ace in $targets) { [void]$sec.RemoveAccessRuleSpecific($ace) }
        $key.SetAccessControl($sec)
        return @{ Status = 'removed'; Count = $targets.Count; Error = '' }
    } catch {
        return @{ Status = 'failed'; Count = 0; Error = $_.Exception.Message }
    } finally {
        if ($key) { $key.Close() }
    }
}

# ============================================================
# 0. 权限检查
# ============================================================
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Bad '需要管理员权限。请在"以管理员身份运行"的 pwsh 7 中执行本脚本。'
    exit 1
}

$KeyWU     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
$KeyAU     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
$KeyUX     = 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'
$KeyAutoAU = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update'

# 脚本可能写入过的全部值：备份里有就恢复，没有就删除
$KnownTargets = [ordered]@{
    $KeyWU     = @('DisableWindowsUpdateAccess', 'ExcludeWUDriversInQualityUpdate', 'DoNotConnectToWindowsUpdateInternetLocations')
    $KeyAU     = @('NoAutoUpdate', 'AUOptions', 'AutoInstallMinorUpdates', 'NoAutoRebootWithLoggedOnUsers')
    $KeyUX     = @('SetDisableUXWUAccess', 'AllowMUUpdateService',
                   'PauseUpdatesStartTime', 'PauseUpdatesExpiryTime',
                   'PauseFeatureUpdatesStartTime', 'PauseFeatureUpdatesEndTime',
                   'PauseQualityUpdatesStartTime', 'PauseQualityUpdatesEndTime',
                   'FlightSettingsMaxPauseDays')
    $KeyAutoAU = @('AllowMUUpdateService')
}

# ============================================================
# 1. 定位备份
# ============================================================
Write-Step '定位备份目录'
$base = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }

if (-not $BackupDir) {
    # 固定备份目录优先（新版 Block 只写这一份，反复运行不会新增目录）
    $fixed = Join-Path $base 'WU-Block-Backup'
    if (Test-Path -LiteralPath $fixed) {
        $BackupDir = $fixed
    } else {
        # 兼容旧版按时间戳命名的备份：取最早那份才是真实基线
        $cand = Get-ChildItem -LiteralPath $base -Directory -Filter 'WU-Block-Backup-*' -ErrorAction SilentlyContinue |
                Sort-Object Name | Select-Object -First 1
        if ($cand) {
            $BackupDir = $cand.FullName
            Write-Note "未找到固定备份目录，回退使用最早的旧备份：$($cand.Name)"
        }
    }
}

$hasBackup = $false
if ($BackupDir -and (Test-Path -LiteralPath $BackupDir)) {
    $hasBackup = $true
    Write-Ok "使用备份：$BackupDir"
} else {
    if (-not $AllowDefaults) {
        Write-Bad '未找到备份目录，已中止。'
        Write-Host '  本脚本只按备份里记录的原值精确回滚。没有备份就不知道原值，'
        Write-Host '  此时若按 Win11 默认值兜底，会删掉你现有的定制策略值（驱动排除、'
        Write-Host '  Microsoft Update 开关、最大暂停天数等），造成配置实际丢失。'
        Write-Host '  确认要按默认值兜底继续，请追加 -AllowDefaults 参数重跑。' -ForegroundColor Yellow
        exit 1
    }
    Write-Note '已按 -AllowDefaults 使用 Windows 11 默认值兜底恢复'
}

$svcBackup  = @()
$taskBackup = @()
$snapshot   = @{}
$svcReady   = $false
$taskReady  = $false
$snapReady  = $false

if ($hasBackup) {
    $f = Join-Path $BackupDir 'services.json'
    if (Test-Path -LiteralPath $f) {
        try {
            $svcBackup = @(Get-Content -LiteralPath $f -Raw | ConvertFrom-Json -ErrorAction Stop)
            if ($svcBackup.Count -gt 0) { $svcReady = $true }
        } catch { Write-Bad "services.json 解析失败: $($_.Exception.Message)" }
    }

    $f = Join-Path $BackupDir 'tasks.json'
    if (Test-Path -LiteralPath $f) {
        try {
            $taskBackup = @(Get-Content -LiteralPath $f -Raw | ConvertFrom-Json -ErrorAction Stop)
            if ($taskBackup.Count -gt 0) { $taskReady = $true }
        } catch { Write-Bad "tasks.json 解析失败: $($_.Exception.Message)" }
    }

    $f = Join-Path $BackupDir 'registry.json'
    if (Test-Path -LiteralPath $f) {
        try {
            $raw = Get-Content -LiteralPath $f -Raw | ConvertFrom-Json -AsHashtable -ErrorAction Stop
            if ($null -ne $raw -and $raw.Count -gt 0) {
                $snapshot  = $raw
                $snapReady = $true
            }
        } catch { Write-Bad "registry.json 解析失败: $($_.Exception.Message)" }
    }

    # 备份目录只要存在就必须完整：缺文件时不能静默降级，否则会误删策略值、反向启用本应禁用的任务
    $missing = @()
    if (-not $svcReady)  { $missing += 'services.json' }
    if (-not $taskReady) { $missing += 'tasks.json' }
    if (-not $snapReady) { $missing += 'registry.json' }

    if ($missing.Count -gt 0) {
        Write-Bad "备份目录不完整，缺失或无法解析：$($missing -join '、')"
        Write-Host '  不完整备份不能用来判断原值：缺 registry.json 会把 17 个目标策略值全部当成"本来不存在"删掉，'
        Write-Host '  缺 tasks.json 会把本该保持禁用的任务反向启用，两者都可能造成不可逆的配置丢失。'
        Write-Host '  已中止。请用 -BackupDir 指定完整的备份目录；确认风险仍要继续可追加 -AllowDefaults。' -ForegroundColor Yellow
        if (-not $AllowDefaults) { exit 1 }
        Write-Note '已按 -AllowDefaults 继续：只处理有备份记录的那一层，缺失的层整层跳过（不删除、不强制启用）'
    } else {
        Write-Ok '备份完整性检查通过（services / tasks / registry 三项齐全）'
    }
}

# ============================================================
# 1.5 服务键写保护解除
# ============================================================
Write-Step '解除 wuauserv 服务键写保护'
$guard = Remove-ServiceKeyGuard -ServiceName 'wuauserv'
switch ($guard.Status) {
    'removed' { Write-Ok "已移除 $($guard.Count) 条拒绝写入规则（原先会挡住 SCM 修改启动类型）" }
    'none'    { Write-Host '  未发现写保护规则，无需解除' -ForegroundColor Gray }
    'missing' { Write-Note 'wuauserv 服务键不存在，跳过' }
    default   { Write-Note "解除写保护失败：$($guard.Error)（服务层回写可能被拒绝，请手动检查该键 ACL）" }
}

# ============================================================
# 2. 服务层
# ============================================================
Write-Step '恢复服务启动类型'

if ($hasBackup -and $svcReady) {
    $svcRestored = 0
    $svcNoChange = 0
    foreach ($s in $svcBackup) {
        $sk = "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)"
        if (-not (Test-Path -LiteralPath $sk)) { Write-Note "$($s.Name) 不存在，跳过"; continue }

        # 已经是备份里的原值就不写、不记日志
        $cur      = Get-ItemProperty -LiteralPath $sk -ErrorAction SilentlyContinue
        $curStart = if ($null -ne $cur.Start) { [int]$cur.Start } else { $null }
        $curDelay = if ($null -ne $cur.DelayedAutoStart) { [int]$cur.DelayedAutoStart } else { $null }
        $wantDelay = if ($null -ne $s.DelayedAutoStart) { [int]$s.DelayedAutoStart } else { $null }
        if ($curStart -eq [int]$s.Start -and $curDelay -eq $wantDelay) { $svcNoChange++; continue }

        try {
            Set-ItemProperty -LiteralPath $sk -Name Start -Value ([int]$s.Start) -Type DWord -ErrorAction Stop
            if ($null -ne $s.DelayedAutoStart) {
                Set-ItemProperty -LiteralPath $sk -Name DelayedAutoStart -Value ([int]$s.DelayedAutoStart) -Type DWord -ErrorAction Stop
            } else {
                # 原系统该值本就不存在（并非 0），Block 禁用服务时可能写入 0，此处删除才与备份前逐字一致
                Remove-ItemProperty -LiteralPath $sk -Name DelayedAutoStart -ErrorAction SilentlyContinue
            }
            $svcRestored++
            Write-Ok "$($s.Name) -> Start=$($s.Start)"
        } catch {
            Write-Bad "$($s.Name) 恢复失败"
        }
    }
    if ($svcRestored -gt 0) { Write-Ok "服务层实际改动 $svcRestored 项" }
    if ($svcNoChange -gt 0) { Write-Host "  服务层：$svcNoChange 项已是原值，未改动" -ForegroundColor Gray }
} elseif (-not $hasBackup) {
    # 无备份时才允许按默认值兜底；有备份但不完整的情况在下方单独跳过
    $defaults = @(
        @{ Name = 'wuauserv';     Start = 3; Delayed = $null },
        @{ Name = 'UsoSvc';       Start = 2; Delayed = 1 },
        @{ Name = 'WaaSMedicSvc'; Start = 3; Delayed = $null },
        @{ Name = 'BITS';         Start = 2; Delayed = 1 }
    )
    foreach ($d in $defaults) {
        $sk = "HKLM:\SYSTEM\CurrentControlSet\Services\$($d.Name)"
        if (-not (Test-Path -LiteralPath $sk)) { continue }
        try {
            Set-ItemProperty -LiteralPath $sk -Name Start -Value ([int]$d.Start) -Type DWord -ErrorAction Stop
            if ($null -ne $d.Delayed) {
                Set-ItemProperty -LiteralPath $sk -Name DelayedAutoStart -Value ([int]$d.Delayed) -Type DWord -ErrorAction Stop
            } else {
                Remove-ItemProperty -LiteralPath $sk -Name DelayedAutoStart -ErrorAction SilentlyContinue
            }
            Write-Ok "$($d.Name) -> 默认值 Start=$($d.Start)"
        } catch { Write-Note "$($d.Name) 恢复失败" }
    }
} else {
    Write-Note '服务层跳过：备份中 services.json 缺失或不可解析，保持现状不改'
}

foreach ($svc in @('wuauserv', 'UsoSvc')) {
    try {
        Start-Service -Name $svc -ErrorAction Stop
        Write-Ok "$svc 已启动"
    } catch {
        Write-Note "$svc 启动失败（可能已被其它依赖拉起）"
    }
}

# ============================================================
# 3. 计划任务层
# ============================================================
Write-Step '恢复计划任务'
if ($hasBackup -and $taskReady) {
    $n = 0
    foreach ($t in $taskBackup) {
        if ([string]$t.State -eq 'Disabled') { continue }
        try {
            Enable-ScheduledTask -TaskPath $t.TaskPath -TaskName $t.TaskName -ErrorAction Stop | Out-Null
            $n++
        } catch {
            & schtasks.exe /Change /TN ($t.TaskPath + $t.TaskName) /ENABLE 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) { $n++ }
        }
    }
    if ($n -gt 0) { Write-Ok "本次实际启用 $n 项计划任务" }
    else { Write-Host '  计划任务层：目标项均已处于启用态，未改动' -ForegroundColor Gray }
} elseif (-not $hasBackup) {
    $paths = @(
        '\Microsoft\Windows\UpdateOrchestrator\',
        '\Microsoft\Windows\WindowsUpdate\',
        '\Microsoft\Windows\InstallService\',
        '\Microsoft\Windows\WaaSMedic\'
    )
    $n = 0
    foreach ($tp in $paths) {
        $ts = Get-ScheduledTask -TaskPath $tp -ErrorAction SilentlyContinue
        foreach ($t in @($ts)) {
            if (-not $t) { continue }
            try {
                Enable-ScheduledTask -TaskPath $t.TaskPath -TaskName $t.TaskName -ErrorAction Stop | Out-Null
                $n++
            } catch { }
        }
    }
    if ($n -gt 0) { Write-Ok "本次实际启用 $n 项计划任务（兜底模式）" }
    else { Write-Host '  计划任务层：目标项均已处于启用态，未改动（兜底模式）' -ForegroundColor Gray }
} else {
    Write-Note '计划任务层跳过：备份中 tasks.json 缺失或不可解析，保持现状不改（避免反向启用本应禁用的任务）'
}

# 3.1 基线清单外仍被禁用的更新相关任务
$extraScanPaths = @(
    '\Microsoft\Windows\UpdateOrchestrator\',
    '\Microsoft\Windows\WindowsUpdate\',
    '\Microsoft\Windows\WindowsUpdate\RUXIM\',
    '\Microsoft\Windows\InstallService\',
    '\Microsoft\Windows\WaaSMedic\'
)
$baseStates = @{}
if ($taskReady) {
    foreach ($b in $taskBackup) { $baseStates[($b.TaskPath + $b.TaskName)] = [string]$b.State }
}
$extraDisabled = @()
foreach ($tp in $extraScanPaths) {
    foreach ($et in @(Get-ScheduledTask -TaskPath $tp -ErrorAction SilentlyContinue)) {
        if (-not $et) { continue }
        if ([string]$et.State -ne 'Disabled') { continue }
        $full = $et.TaskPath + $et.TaskName
        # 基线本就禁用的：不是本次改动造成，不动
        if ($baseStates.ContainsKey($full) -and $baseStates[$full] -eq 'Disabled') { continue }
        if ($extraDisabled -notcontains $full) { $extraDisabled += $full }
    }
}
if ($extraDisabled.Count -gt 0) {
    if ($EnableExtraTasks) {
        $en = 0
        foreach ($full in $extraDisabled) {
            $i  = $full.LastIndexOf('\')
            $tp = $full.Substring(0, $i + 1)
            $tn = $full.Substring($i + 1)
            try {
                Enable-ScheduledTask -TaskPath $tp -TaskName $tn -ErrorAction Stop | Out-Null
                $en++
            } catch {
                & schtasks.exe /Change /TN $full /ENABLE 2>$null | Out-Null
                if ($LASTEXITCODE -eq 0) { $en++ }
            }
        }
        Write-Ok "已按 -EnableExtraTasks 额外启用 $en 项（基线清单外）"
    } else {
        Write-Note "基线清单外仍有 $($extraDisabled.Count) 项处于禁用：$($extraDisabled -join '、')"
        Write-Host '  这些项不在本次阻断的备份记录里（系统自身也可能默认禁用），未擅自启用；' -ForegroundColor Gray
        Write-Host '  确需一并启用请追加 -EnableExtraTasks 重跑。' -ForegroundColor Gray
    }
}

# ============================================================
# 4. 注册表策略层
# ============================================================
Write-Step '回滚注册表策略值'
$regSkip = ($hasBackup -and -not $snapReady)
if ($regSkip) {
    Write-Note '注册表层跳过：备份中 registry.json 缺失或不可解析。此时继续执行会把目标值全部当成"本来不存在"删除，连原有定制策略（驱动排除、Microsoft Update 开关、最大暂停天数等）也会一并丢失，故整层不动。'
}
if (-not $regSkip) {
$regChanged = 0
foreach ($key in $KnownTargets.Keys) {
    $names = $KnownTargets[$key]
    $snapKey = $null
    if ($null -ne $snapshot -and $snapshot.ContainsKey($key)) { $snapKey = $snapshot[$key] }

    foreach ($name in $names) {
        if (-not (Test-Path -LiteralPath $key)) { continue }
        $orig = $null
        if ($null -ne $snapKey -and $snapKey.ContainsKey($name)) { $orig = $snapKey[$name] }

        if ($null -ne $orig) {
            # 原本存在，恢复原值
            $val  = $orig
            $type = 'DWord'
            if ($orig -is [System.Collections.IDictionary]) {
                if ($orig.ContainsKey('Type') -and $orig['Type']) { $type = [string]$orig['Type'] }
                if (-not $orig.ContainsKey('Value')) {
                    # 备份记录只有类型没有值（真实样本：LaunchProtected），无法还原原值；写 $null 反而破坏现有配置
                    Write-Note "$name 备份记录缺 Value 字段，已跳过（保留当前值）"
                    continue
                }
                $val = $orig['Value']
            }
            if ($null -eq $val) {
                Write-Note "$name 备份记录 Value 为空，已跳过（保留当前值）"
                continue
            }
            try {
                $nowVal = (Get-ItemProperty -LiteralPath $key -Name $name -ErrorAction SilentlyContinue).$name
                if ("$nowVal" -ne "$val") {
                    New-ItemProperty -Path $key -Name $name -Value $val -PropertyType $type -Force -ErrorAction Stop | Out-Null
                    $regChanged++
                    Write-Ok "写回 $name = $val"
                }
            } catch {
                Write-Note "恢复 $name 失败（类型不匹配）"
            }
        } else {
            # 原本不存在：只在当前确实存在时才删，不存在即未改动、不记日志
            $nowVal = (Get-ItemProperty -LiteralPath $key -Name $name -ErrorAction SilentlyContinue).$name
            if ($null -ne $nowVal) {
                Remove-ItemProperty -LiteralPath $key -Name $name -ErrorAction SilentlyContinue
                if ($null -eq (Get-ItemProperty -LiteralPath $key -Name $name -ErrorAction SilentlyContinue).$name) {
                    $regChanged++
                    Write-Ok "删除 $name（备份中原本不存在）"
                }
            }
        }
    }
}
if ($regChanged -gt 0) { Write-Ok "策略层实际改动 $regChanged 项" }
else { Write-Host '  策略层：全部已是备份里的原值，未改动' -ForegroundColor Gray }

# 清空后仍为空的策略键直接移除，避免残留空键
foreach ($key in @($KeyAU, $KeyWU)) {
    if (-not (Test-Path -LiteralPath $key)) { continue }
    $item = Get-ItemProperty -LiteralPath $key
    $vals = @($item.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })
    if ($vals.Count -eq 0) {
        Remove-Item -LiteralPath $key -Force -ErrorAction SilentlyContinue
        Write-Ok "已移除空策略键 $key"
    }
}
}

# ============================================================
# 5. 防火墙层
# ============================================================
Write-Step '移除防火墙阻断规则'
try {
    Import-Module NetSecurity -ErrorAction Stop
} catch { }

if (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue) {
    $rules = @(Get-NetFirewallRule -Group 'Marvis-WU-Block' -ErrorAction SilentlyContinue)
    if ($rules.Count -gt 0) {
        foreach ($r in $rules) {
            try {
                Remove-NetFirewallRule -Name $r.Name -ErrorAction Stop
                Write-Ok "已移除规则 $($r.DisplayName)"
            } catch {
                Write-Note "移除规则失败：$($r.DisplayName)"
            }
        }
    } else {
        Write-Ok '没有需要移除的规则'
    }
}

# ============================================================
# 6. 可选：立即检测
# ============================================================
Write-Step '收尾'
if ($ScanNow) {
    try {
        (New-Object -ComObject Microsoft.Update.AutoUpdate).DetectNow()
        Write-Ok '已触发一次更新检测'
    } catch {
        Write-Note '检测触发失败，可手动打开设置页检查'
    }
}

Write-Host ''
$guardText = switch ($guard.Status) {
    'removed' { "已解除（移除 $($guard.Count) 条拒绝规则）" }
    'none'    { '本机未启用，无需解除' }
    'missing' { '服务键不存在' }
    default   { '解除失败，需手动检查该键 ACL' }
}
Write-Host "  服务键写保护：$guardText" -ForegroundColor Gray
Write-Host '  恢复完成。Windows 更新回到正常运行状态。' -ForegroundColor Gray
Write-Host '  若"设置 - Windows 更新"页面仍显示受管理或异常，重启一次即可刷新。' -ForegroundColor Gray
Write-Host ''
