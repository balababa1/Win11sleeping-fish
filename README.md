# Win11 更新封印 · 小肥鱼版

一个只切断「更新通道」本身、不碰系统的 Windows 11 更新禁用工具。服务、计划任务、策略三层一起封，原值先备份，随时可无损回退。

**不删文件、不改 hosts、不拦 IP、不禁用 Defender。** Windows 激活、Microsoft Store、微软账户登录、Office 在线服务全部照常。

## 主界面

![主界面](docs/img/main.png)

## 禁用成功

![禁用成功](docs/img/success.png)

## 为什么不是「一键关服务」

把 `wuauserv` 手动改成禁用，过几小时系统会自己转回来。原因是有三个东西在互相兜底，只按一个没用：

- **WaaSMedicSvc** 是「自愈服务」，专门把被改过的更新相关服务还原；
- **UpdateOrchestrator** 下的计划任务会定时把策略拉回去；
- **策略键** 没写，设置页面的开关会重新亮起来。

所以本工具是三层同时下手，任一层被绕过，另外两层还在。

## 三层阻断

| 层 | 处理内容 | 方式 |
| --- | --- | --- |
| 服务层 | wuauserv、UsoSvc、WaaSMedicSvc | 启动类型改为禁用并停止 |
| 任务层 | UpdateOrchestrator / WindowsUpdate / InstallService / WaaSMedic 下的计划任务 | 只禁用，不删除 |
| 策略层 | NoAutoUpdate、AUOptions、DisableWindowsUpdateAccess、驱动排除、关闭「接收其他 Microsoft 产品更新」 | 写入注册表策略键 |

脚本版另有**第四层**：进程级防火墙出站阻断，仅针对 `UsoClient`、`MoUsoCoreWorker`、`MusNotification` 等 WU 专属进程，不拦 IP、不拦域名、不拦 svchost，避免误伤其它联网程序。

## 怎么用

### 图形版（推荐给不想碰命令行的）

1. 到 [Releases](https://github.com/balababa1/Win11sleeping-fish/releases/latest) 下载 `Win11sleeping-fish.exe`，右键 → 以管理员身份运行（必须，否则写不进 HKLM 和 SCM）；
2. 界面会先自检，显示服务的当前状态；
3. 点「禁用更新」，等提示弹出即完成；
4. 想解封，用 `scripts\Restore-WindowsUpdate.ps1` 回退。

程序是单文件 .NET Framework 4.8 WinForms，免安装绿色运行，不写开机启动、不留后台进程。

### 脚本版（能力最全）

需要 PowerShell 7，管理员身份运行：

```powershell
& 'C:\Program Files\PowerShell\7\pwsh.exe' -NoProfile -ExecutionPolicy Bypass -File .\scripts\Block-WindowsUpdate.ps1
```

常用开关：

- `-Strict` 额外切断 Windows Update 在线获取驱动（写 `DoNotConnectToWindowsUpdateInternetLocations=1`）；
- `-KeepUI` 不把「设置 - Windows 更新」页面写成已受管理状态；
- `-NoFirewall` 跳过进程级防火墙规则；
- `-NoKeyProtect` 跳过 `wuauserv` 服务键的写保护（默认会给该键加 SYSTEM / TrustedInstaller 拒绝写入，防止 SCM 把启动类型改回去）。

## 回退

运行 `scripts\Restore-WindowsUpdate.ps1`（管理员）。它读取禁用时自动生成的 `WU-Block-Backup-<时间戳>` 目录，把服务启动类型、计划任务状态、注册表原值、防火墙规则、键的 ACL 逐项还原，然后删掉自己加的写保护。

备份目录里同时存了 `.reg` 文件和 `registry.json` / `services.json` / `tasks.json`，即使备份目录丢了，也能按 `.reg` 手动恢复。

全程不还原任何用户数据，也不重装任何组件，改动面仅限上面三层。

## 兼容性

- Windows 11 22H2 及以上（含 24H2 / 25H2 / 26H2），Windows 10 21H2 及以上理论上可用；
- 需要管理员权限；
- 建议执行前先建一个系统还原点，双保险。

## 注意事项

- exe 未做数字签名，SmartScreen 与部分杀软会报「未知发布者」或直接拦。这是写注册表服务键和计划任务触发的启发式，属正常现象，需自行判断是否信任。
- 本工具**不会**让系统永远不更新。有些累积更新会经由其它通道推进，重装系统或大版本升级后需重新执行。
- 命名里的「小肥鱼」只是作者自用代号，不代表与任何组织有关。

## 文件说明

```
Win11sleeping-fish.exe     图形版，单文件绿色运行（从 Releases 下载，不入库）
scripts/Block-WindowsUpdate.ps1     禁用脚本（四层阻断，含备份）
scripts/Restore-WindowsUpdate.ps1   回退脚本
docs/img/main.png            主界面截图
docs/img/success.png         禁用成功提示截图
```

## 免责

改注册表、服务、计划任务属系统级操作，请在理解上述原理后自行承担风险。作者不对因使用本工具导致的系统异常、更新缺失、安全补丁滞后等后果负责。生产环境、有合规更新要求的设备请勿使用。
