<#
.SYNOPSIS
    完全阻断 Windows 更新（服务 + 计划任务 + 策略 + 进程级防火墙），不使用 hosts / DNS 拦截。

.DESCRIPTION
    只切断"更新通道"本身，不拦截 microsoft.com / windowsupdate.com 等域名，
    因此 Windows 激活、Microsoft Store 安装与更新应用、微软账户登录、Office 在线服务、
    Xbox 等其它微软功能不受影响。

    四层阻断：
      1) 服务层    wuauserv / UsoSvc / WaaSMedicSvc 全部禁用
                   （WaaSMedicSvc 是自愈服务，必须一起禁，否则服务会被它改回来）
      2) 任务层    UpdateOrchestrator / WindowsUpdate / InstallService / WaaSMedic 下计划任务全部禁用
                   （只禁用，不删除）
      3) 策略层    NoAutoUpdate、AUOptions、DisableWindowsUpdateAccess、驱动排除、
                   关闭"接收其他 Microsoft 产品更新"（这条正是 PowerShell 7.6.10 被推下来的通道）
      4) 防火墙层  仅针对 WU 专属进程（UsoClient / MoUsoCoreWorker / MusNotification 等）做出站阻断
                   不拦 IP、不拦域名、不拦 svchost，避免误伤

.PARAMETER Strict
    额外写入 DoNotConnectToWindowsUpdateInternetLocations=1。
    副作用：Windows 也无法再从 Windows Update 在线获取驱动程序。

.PARAMETER KeepUI
    不隐藏"设置 - Windows 更新"页面（默认会写受管理状态，页面显示"你的组织已管理更新"）。

.PARAMETER NoFirewall
    跳过进程级防火墙规则。

.PARAMETER NoKeyProtect
    跳过 wuauserv 服务键写保护。
    默认会对该注册表键添加针对 SYSTEM / TrustedInstaller 的拒绝写入规则，
    防止 SCM 或自愈组件把服务启动类型从"已禁用"改回"按需启动"。
    Restore 脚本会自动移除这条规则。

.EXAMPLE
    & 'C:\Program Files\PowerShell\7\pwsh.exe' -NoProfile -ExecutionPolicy Bypass -File .\Block-WindowsUpdate.ps1

.EXAMPLE
    & 'C:\Program Files\PowerShell\7\pwsh.exe' -NoProfile -ExecutionPolicy Bypass -File .\Block-WindowsUpdate.ps1 -Strict

.NOTES
    执行前会自动备份到脚本同级目录 WU-Block-Backup-yyyyMMdd-HHmmss。
    回滚请运行同目录的 Restore-WindowsUpdate.ps1。
    本脚本不删除任何文件、不删除任何计划任务、不修改 hosts。
#>

[CmdletBinding()]
param(
    [switch]$Strict,
    [switch]$KeepUI,
    [switch]$NoFirewall,
    [switch]$NoKeyProtect
)

$ErrorActionPreference = 'Stop'

function Write-Step { param([string]$m) Write-Host ''; Write-Host ('==> ' + $m) -ForegroundColor Cyan }
function Write-Ok   { param([string]$m) Write-Host ('    [OK]   ' + $m) -ForegroundColor Green }
function Write-Note { param([string]$m) Write-Host ('    [WARN] ' + $m) -ForegroundColor Yellow }
function Write-Bad  { param([string]$m) Write-Host ('    [FAIL] ' + $m) -ForegroundColor Red }

# ============================================================
# 0. 权限检查
# ============================================================
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Bad '需要管理员权限。请在"以管理员身份运行"的 pwsh 7 中执行本脚本。'
    exit 1
}

# ============================================================
# 1. 路径与常量
# ============================================================
$KeyWU      = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
$KeyAU      = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
$KeyUX      = 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'
$KeyAutoAU  = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update'

$TargetKeys = @($KeyWU, $KeyAU, $KeyUX, $KeyAutoAU,
                'HKLM:\SYSTEM\CurrentControlSet\Services\wuauserv',
                'HKLM:\SYSTEM\CurrentControlSet\Services\UsoSvc',
                'HKLM:\SYSTEM\CurrentControlSet\Services\WaaSMedicSvc')

$ServiceKeys = @('wuauserv', 'UsoSvc', 'WaaSMedicSvc', 'BITS')

$TaskPaths = @(
    '\Microsoft\Windows\UpdateOrchestrator\',
    '\Microsoft\Windows\WindowsUpdate\',
    '\Microsoft\Windows\InstallService\',
    '\Microsoft\Windows\WaaSMedic\'
)

$PauseValueNames = @(
    'PauseUpdatesStartTime', 'PauseUpdatesExpiryTime',
    'PauseFeatureUpdatesStartTime', 'PauseFeatureUpdatesEndTime',
    'PauseQualityUpdatesStartTime', 'PauseQualityUpdatesEndTime',
    'FlightSettingsMaxPauseDays'
)

$FirewallExes = @(
    'UsoClient.exe', 'MoUsoCoreWorker.exe', 'MusNotification.exe',
    'MusNotificationUx.exe', 'UpdateNotificationMgr.exe'
)
$FirewallGroup = 'Marvis-WU-Block'

function Get-RegTypeName {
    # 注意：不能用 -Wildcard / -like，因为类型名含 [] （如 Byte[]），会被当成非法字符集通配符。
    param($typeName)
    $t = [string]$typeName
    if ($t.Contains('Byte[]'))       { return 'Binary' }
    if ($t.Contains('String[]'))     { return 'MultiString' }
    if ($t.Contains('MultiString'))  { return 'MultiString' }
    if ($t.Contains('Int64'))        { return 'QWord' }
    if ($t.Contains('QWord'))        { return 'QWord' }
    if ($t.Contains('Int32'))        { return 'DWord' }
    if ($t.Contains('DWord'))        { return 'DWord' }
    if ($t.Contains('ExpandString')) { return 'ExpandString' }
    if ($t.Contains('String'))       { return 'String' }
    return 'String'
}

function Protect-ServiceKey {
    # 对服务注册表键加入拒绝写入 ACE，阻断 SCM / 自愈组件修改启动类型。
    # 返回 @{ Status = 'added'|'exists'|'missing'|'failed'; Error = '' }
    param([string]$ServiceName)

    $denySids = @(
        'S-1-5-18',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    )
    $rights = [System.Security.AccessControl.RegistryRights]::SetValue -bor [System.Security.AccessControl.RegistryRights]::CreateSubKey -bor [System.Security.AccessControl.RegistryRights]::Delete
    $sub    = "SYSTEM\CurrentControlSet\Services\$ServiceName"
    $key    = $null
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
            $sub,
            [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
            [System.Security.AccessControl.RegistryRights]::ReadPermissions)
        if ($null -eq $key) { return @{ Status = 'missing'; Error = '' } }

        $sec   = $key.GetAccessControl()
        $added = 0
        foreach ($sid in $denySids) {
            $exists = $false
            foreach ($ace in $sec.Access) {
                if ($ace.AccessControlType -ne 'Deny') { continue }
                $aceSid = ''
                try { $aceSid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { }
                if ($aceSid -eq $sid -and (($ace.RegistryRights -band $rights) -eq $rights)) { $exists = $true; break }
            }
            if ($exists) { continue }
            $rule = New-Object System.Security.AccessControl.RegistryAccessRule(
                (New-Object System.Security.Principal.SecurityIdentifier($sid)),
                $rights,
                [System.Security.AccessControl.InheritanceFlags]::None,
                [System.Security.AccessControl.PropagationFlags]::None,
                [System.Security.AccessControl.AccessControlType]::Deny)
            [void]$sec.AddAccessRule($rule)
            $added++
        }
        if ($added -eq 0) { return @{ Status = 'exists'; Error = '' } }
        $key.SetAccessControl($sec)
        return @{ Status = 'added'; Error = '' }
    } catch {
        return @{ Status = 'failed'; Error = $_.Exception.Message }
    } finally {
        if ($key) { $key.Close() }
    }
}

# ============================================================
# 2. 备份（服务状态 / 任务状态 / 注册表快照 / reg 导出）
# ============================================================
Write-Step '创建 / 复用基线备份'
$base   = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$backup = Join-Path $base 'WU-Block-Backup'

# 旧版按时间戳存备份的兼容：把最早那份改名为固定目录，避免拿"当前已阻断态"当基线
if (-not (Test-Path -LiteralPath $backup)) {
    $legacy = @(Get-ChildItem -LiteralPath $base -Directory -Filter 'WU-Block-Backup-*' -ErrorAction SilentlyContinue | Sort-Object Name)
    if ($legacy.Count -gt 0) {
        $first = $legacy[0]
        try {
            Rename-Item -LiteralPath $first.FullName -NewName 'WU-Block-Backup' -ErrorAction Stop
            Write-Ok "已将最早的旧备份 $($first.Name) 固化为固定目录 WU-Block-Backup"
            if ($legacy.Count -gt 1) {
                $rest = ($legacy | Select-Object -Skip 1 | ForEach-Object { $_.Name }) -join '、'
                Write-Note "另有 $($legacy.Count - 1) 份旧时间戳备份未动（$rest），确认无用后可手动清理"
            }
        } catch {
            Write-Bad "旧备份改名失败：$($_.Exception.Message)；将新建 WU-Block-Backup，旧目录保持原样"
        }
    }
}

if (Test-Path -LiteralPath $backup) {
    Write-Ok "复用固定基线目录：$backup"
    Write-Note '目录内已有快照一律不重写：只有首次运行采到的才是真实原始态，重复运行不会污染基线'
} else {
    New-Item -Path $backup -ItemType Directory -Force | Out-Null
    Write-Ok "已创建固定基线目录：$backup"
}

# 2.1 服务启动类型
if (-not (Test-Path -LiteralPath (Join-Path $backup 'services.json'))) {
    $svcBackup = foreach ($n in $ServiceKeys) {
        $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$n"
        if (Test-Path -LiteralPath $k) {
            $p = Get-ItemProperty -LiteralPath $k
            [pscustomobject]@{
                Name             = $n
                Start            = [int]$p.Start
                DelayedAutoStart = if ($null -ne $p.DelayedAutoStart) { [int]$p.DelayedAutoStart } else { $null }
            }
        }
    }
    $svcBackup | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $backup 'services.json') -Encoding UTF8
    Write-Ok '服务启动类型已备份'
} else {
    Write-Note 'services.json 已存在，保留首次基线（未改动）'
}

# 2.2 计划任务状态
$allTasks = @()
foreach ($tp in $TaskPaths) {
    $got = Get-ScheduledTask -TaskPath $tp -ErrorAction SilentlyContinue
    if ($got) { $allTasks += $got }
}
if (-not (Test-Path -LiteralPath (Join-Path $backup 'tasks.json'))) {
    $taskBackup = @($allTasks | ForEach-Object {
        [pscustomobject]@{ TaskPath = $_.TaskPath; TaskName = $_.TaskName; State = [string]$_.State }
    })
    $taskBackup | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $backup 'tasks.json') -Encoding UTF8
    Write-Ok ("计划任务状态已备份，共 {0} 项" -f $taskBackup.Count)
} else {
    Write-Note 'tasks.json 已存在，保留首次基线（未改动）'
}

# 2.3 注册表值快照
if (-not (Test-Path -LiteralPath (Join-Path $backup 'registry.json'))) {
    $snapshot = @{}
    foreach ($k in $TargetKeys) {
        if (Test-Path -LiteralPath $k) {
            $entry = @{}
            $item  = Get-ItemProperty -LiteralPath $k
            foreach ($p in $item.PSObject.Properties) {
                if ($p.Name -like 'PS*') { continue }
                $t = Get-RegTypeName $p.TypeNameOfValue
                if ($t -eq 'Binary') { continue }
                $entry[$p.Name] = @{ Type = $t; Value = $p.Value }
            }
            $snapshot[$k] = $entry
        }
    }
    $snapshot | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $backup 'registry.json') -Encoding UTF8
    Write-Ok '注册表值快照已备份'
} else {
    Write-Note 'registry.json 已存在，保留首次基线（未改动）'
}

# 2.4 reg 导出（双保险）
foreach ($k in $TargetKeys) {
    $regPath = $k -replace '^HKLM:\\', 'HKLM\'
    $file = Join-Path $backup (($k -replace '[:\\]', '_') + '.reg')
    if (Test-Path -LiteralPath $file) { continue }
    & reg.exe export $regPath $file /y 2>$null | Out-Null
}
Write-Ok 'reg 导出已确认（缺失的补齐，已存在的保留）'

# 2.5 服务键 ACL 指纹（仅记录，用于事后核对是否残留拒绝规则）
$aclFile = Join-Path $backup 'wuauserv-acl.txt'
if (-not (Test-Path -LiteralPath $aclFile)) {
    try {
        $sddl = (Get-Acl -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\wuauserv').Sddl
        "SDDL=$sddl" | Set-Content -LiteralPath $aclFile -Encoding UTF8
        Write-Ok '服务键 ACL 指纹已备份'
    } catch {
        Write-Note "ACL 指纹备份失败：$($_.Exception.Message)"
    }
} else {
    Write-Note 'wuauserv-acl.txt 已存在，保留首次基线（未改动）'
}

# ============================================================
# 3. 服务层
# ============================================================
Write-Step '禁用 Windows 更新相关服务'
$svcChanged = 0
$svcSkip    = 0
foreach ($svc in @('wuauserv', 'UsoSvc', 'WaaSMedicSvc')) {
    $sk = "HKLM:\SYSTEM\CurrentControlSet\Services\$svc"
    if (-not (Test-Path -LiteralPath $sk)) { Write-Note "$svc 不存在，跳过"; continue }

    # 已是目标状态就不动、也不写日志，避免重复运行刷出虚假的"已禁用"
    $curStart = (Get-ItemProperty -LiteralPath $sk -ErrorAction SilentlyContinue).Start
    $curSvc   = Get-Service -Name $svc -ErrorAction SilentlyContinue
    if ($null -ne $curStart -and [int]$curStart -eq 4 -and ($null -eq $curSvc -or $curSvc.Status -ne 'Running')) {
        $svcSkip++
        Write-Note "$svc 已是 Disabled 且未运行（未改动）"
        continue
    }

    try { Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue } catch { }

    $done = $false
    try {
        Set-Service -Name $svc -StartupType Disabled -ErrorAction Stop
        $done = $true
    } catch { }

    if (-not $done) {
        try {
            Set-ItemProperty -LiteralPath $sk -Name Start -Value 4 -Type DWord -ErrorAction Stop
            $done = $true
        } catch { }
    }

    if ($done) { $svcChanged++; Write-Ok "$svc -> Disabled（已改动）" }
    else { Write-Bad "$svc 禁用失败（受保护服务，需 SYSTEM 权限）；策略层与任务层仍会生效" }
}
if ($svcChanged -eq 0) { Write-Host '  服务层：全部已是目标状态，本次未改动' -ForegroundColor Gray }

# ============================================================
# 3.5 服务键写保护（防止服务启动类型被改回）
# ============================================================
$keyGuard = @{ Status = 'skipped'; Error = '' }
if (-not $NoKeyProtect) {
    Write-Step '为 wuauserv 服务键加写保护'
    $keyGuard = Protect-ServiceKey -ServiceName 'wuauserv'
    switch ($keyGuard.Status) {
        'added'   { Write-Ok '已加拒绝写入规则（SYSTEM / TrustedInstaller：SetValue + CreateSubKey + Delete）' }
        'exists'  { Write-Host '  写保护：已存在，本次未改动' -ForegroundColor Gray }
        'missing' { Write-Note 'wuauserv 服务键不存在，跳过写保护' }
        default   { Write-Note "写保护失败：$($keyGuard.Error)（不影响其它层）" }
    }
} else {
    Write-Note '已按 -NoKeyProtect 跳过服务键写保护'
}

# ============================================================
# 4. 计划任务层
# ============================================================
Write-Step '禁用更新相关计划任务'
$taskFail    = 0
$taskChanged = 0
foreach ($t in $allTasks) {
    $full = $t.TaskPath + $t.TaskName
    if ([string]$t.State -eq 'Disabled') { continue }
    $ok = $false
    try {
        Disable-ScheduledTask -TaskPath $t.TaskPath -TaskName $t.TaskName -ErrorAction Stop | Out-Null
        $ok = $true
    } catch {
        & schtasks.exe /Change /TN $full /DISABLE 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { $ok = $true }
    }
    if ($ok) { $taskChanged++ }
    else { $taskFail++; Write-Note "无法禁用 $full（受保护）" }
}
if ($taskChanged -gt 0) { Write-Ok "本次新禁用 $taskChanged 项计划任务" }
else { Write-Host '  计划任务层：目标项均已是 Disabled，本次未改动' -ForegroundColor Gray }
if ($taskFail -gt 0) { Write-Note "共 $taskFail 项任务禁用失败（多为受 SYSTEM 保护的项），不影响整体效果" }

# ============================================================
# 5. 策略层
# ============================================================
Write-Step '写入更新策略'
function Set-RegDword {
    param([string]$Key, [string]$Name, [int]$Value)
    $cur = $null
    if (Test-Path -LiteralPath $Key) {
        $cur = (Get-ItemProperty -LiteralPath $Key -Name $Name -ErrorAction SilentlyContinue).$Name
    }
    # 已是目标值：不写、不计入改动清单
    if ($null -ne $cur -and [int]$cur -eq $Value) { return $false }
    if (-not (Test-Path -LiteralPath $Key)) { New-Item -Path $Key -Force | Out-Null }
    New-ItemProperty -Path $Key -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
    return $true
}

$regChanged = @()
if (Set-RegDword -Key $KeyAU -Name 'NoAutoUpdate'                  -Value 1) { $regChanged += 'NoAutoUpdate=1' }
if (Set-RegDword -Key $KeyAU -Name 'AUOptions'                     -Value 2) { $regChanged += 'AUOptions=2' }
if (Set-RegDword -Key $KeyAU -Name 'AutoInstallMinorUpdates'       -Value 0) { $regChanged += 'AutoInstallMinorUpdates=0' }
if (Set-RegDword -Key $KeyAU -Name 'NoAutoRebootWithLoggedOnUsers' -Value 1) { $regChanged += 'NoAutoRebootWithLoggedOnUsers=1' }
if (Set-RegDword -Key $KeyWU -Name 'ExcludeWUDriversInQualityUpdate' -Value 1) { $regChanged += 'ExcludeWUDriversInQualityUpdate=1' }

# 关闭 "接收其他 Microsoft 产品更新"（PowerShell 7 之类应用更新走这条）
if (Set-RegDword -Key $KeyUX     -Name 'AllowMUUpdateService' -Value 0) { $regChanged += 'UX\AllowMUUpdateService=0' }
if (Set-RegDword -Key $KeyAutoAU -Name 'AllowMUUpdateService' -Value 0) { $regChanged += 'AutoUpdate\AllowMUUpdateService=0' }

if (-not $KeepUI) {
    if (Set-RegDword -Key $KeyWU -Name 'DisableWindowsUpdateAccess' -Value 1) { $regChanged += 'DisableWindowsUpdateAccess=1' }
    if (Set-RegDword -Key $KeyUX -Name 'SetDisableUXWUAccess'       -Value 1) { $regChanged += 'SetDisableUXWUAccess=1' }
} else {
    Write-Note '已按 -KeepUI 保留更新页面外观'
}

if ($Strict) {
    if (Set-RegDword -Key $KeyWU -Name 'DoNotConnectToWindowsUpdateInternetLocations' -Value 1) { $regChanged += 'DoNotConnectToWindowsUpdateInternetLocations=1（Strict）' }
}

if ($regChanged.Count -gt 0) { Write-Ok ("本次写入/改动的策略值 {0} 项：{1}" -f $regChanged.Count, ($regChanged -join '、')) }
else { Write-Host '  策略层：全部已是目标值，本次未改动' -ForegroundColor Gray }

# 清理伪造的 2042 暂停值（避免设置页继续显示误导性状态）
$pauseRemoved = @()
foreach ($n in $PauseValueNames) {
    if (Test-Path -LiteralPath $KeyUX) {
        $has = (Get-ItemProperty -LiteralPath $KeyUX -Name $n -ErrorAction SilentlyContinue).$n
        if ($null -ne $has) {
            Remove-ItemProperty -LiteralPath $KeyUX -Name $n -ErrorAction SilentlyContinue
            if (-not (Get-ItemProperty -LiteralPath $KeyUX -Name $n -ErrorAction SilentlyContinue).$n) { $pauseRemoved += $n }
        }
    }
}
if ($pauseRemoved.Count -gt 0) { Write-Ok ("已清理伪暂停值：{0}（原值已备份，可回滚）" -f ($pauseRemoved -join '、')) }

# ============================================================
# 6. 防火墙层（进程级，不拦域名）
# ============================================================
if (-not $NoFirewall) {
    Write-Step '创建进程级出站阻断规则'
    try {
        Import-Module NetSecurity -ErrorAction Stop
    } catch { Write-Note 'NetSecurity 模块不可用，跳过防火墙层' }

    if (Get-Command New-NetFirewallRule -ErrorAction SilentlyContinue) {
        $fwAdded = 0
        $fwMissing = @()
        foreach ($exe in $FirewallExes) {
            $path = Join-Path $env:SystemRoot "System32\$exe"
            if (-not (Test-Path -LiteralPath $path)) { $fwMissing += $exe; continue }
            $dn = "$FirewallGroup-$exe"
            try {
                $rule = Get-NetFirewallRule -DisplayName $dn -ErrorAction SilentlyContinue
                if ($rule) {
                    if ([string]$rule.Enabled -eq 'True') { continue }
                    Enable-NetFirewallRule -DisplayName $dn -ErrorAction SilentlyContinue | Out-Null
                    $fwAdded++
                    Write-Ok "已重新启用 $exe 阻断规则（原被停用）"
                    continue
                }
                New-NetFirewallRule -DisplayName $dn -Direction Outbound -Program $path `
                    -Action Block -Profile Any -Group $FirewallGroup `
                    -Description '阻断 Windows 更新组件出站（Marvis 脚本创建，可用 Restore 脚本移除）' | Out-Null
                $fwAdded++
                Write-Ok "已阻断 $exe 出站（新增规则）"
            } catch {
                Write-Note "规则创建失败：$exe"
            }
        }
        if ($fwAdded -eq 0) { Write-Host '  防火墙层：规则均已存在且启用，本次未改动' -ForegroundColor Gray }
        if ($fwMissing.Count -gt 0) { Write-Host ("  防火墙层：本机无这些组件，不建规则：{0}" -f ($fwMissing -join '、')) -ForegroundColor Gray }
    }
} else {
    Write-Note '已按 -NoFirewall 跳过防火墙层'
}

# ============================================================
# 7. 汇总
# ============================================================
Write-Step '完成'
if (-not (Test-Path variable:fwAdded)) { $fwAdded = 0 }
$fwResolvable = @($FirewallExes | Where-Object { Test-Path -LiteralPath (Join-Path $env:SystemRoot "System32\$_") }).Count
Write-Host ''
Write-Host '  阻断目标：服务 3 项 / 计划任务 ' -NoNewline
Write-Host ("{0}" -f $allTasks.Count) -NoNewline
Write-Host ' 项 / 策略 9 项 / 进程规则 ' -NoNewline
Write-Host $(if ($NoFirewall) { '0' } else { $fwResolvable }) -NoNewline
Write-Host ' 条（本机实际存在并可拦的组件数）'
Write-Host ('  本次实改：服务 {0} / 计划任务 {1} / 策略 {2} / 防火墙 {3}' -f $svcChanged, $taskChanged, $regChanged.Count, $fwAdded) -ForegroundColor Gray
if (($svcChanged + $taskChanged + $regChanged.Count + $fwAdded) -eq 0) {
    Write-Host '  系统已处于完全阻断状态，本次运行未做任何改动' -ForegroundColor Gray
}
Write-Host ''
$guardText = switch ($keyGuard.Status) {
    'added'   { '已启用（本次新增）' }
    'exists'  { '已启用（此前已存在）' }
    'skipped' { '未启用（-NoKeyProtect）' }
    default   { '未启用（失败）' }
}
Write-Host "  服务键写保护：$guardText" -ForegroundColor Gray
Write-Host "  备份：$backup（固定目录，仅首次运行写入基线）" -ForegroundColor Gray
Write-Host '  回滚：Restore-WindowsUpdate.ps1' -ForegroundColor Gray
Write-Host '  提示：建议重启一次让服务与任务状态完全落地' -ForegroundColor Gray
Write-Host ''
