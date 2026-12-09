# Phase 0 架构

审计始终在当前 Windows 环境运行。选择安装包后，程序计算 SHA-256、记录 Authenticode 状态并采集前快照。采集完成后通过 Windows Shell 打开安装包，使用者完成安装，再通过界面或控制台确认采集后快照。工具和报告目录默认位于程序旁边，也可以由使用者指定。

两次采集均执行 `Autorunsc64.exe -accepteula -nobanner -a * -c -h -s -m`。`-accepteula` 接受 Sysinternals 许可，`-m` 启用微软条目过滤。stdout 按原始字节保留，stderr 分开记录，每次采集上限为五分钟。非零退出码或 CSV 解析失败会终止本次报告生成。安装包自己的退出码独立记入报告，用户可在错误或取消安装后继续采集。报告和原始快照齐备后，程序把临时输出目录改名为结果目录。

## Autorunsc 14.3 实测

在 Windows x64 上，用微软签名的 14.3 原版运行固定参数，退出码为 0。输出为带 BOM 的 UTF-16 LE，首行是标题，后续 95 行都包含 18 列。其中 62 行是 `Entry` 为空的位置行，33 行为实际条目。以下是实测前三行，时间和本机配置标识已删节。

```csv
Time,Entry Location,Entry,Enabled,Category,Profile,Description,Signer,Company,Image Path,Version,Launch String,MD5,SHA-1,PESHA-1,PESHA-256,SHA-256,IMP
[time],HKLM\System\CurrentControlSet\Control\Terminal Server\Wds\rdpwd\StartupPrograms,,,Logon,[profile],,,,,,,,,,,,
[time],HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run,,,Logon,[profile],,,,,,,,,,,,
```

| 字段 | 从零开始的列索引 |
| --- | ---: |
| Entry Location | 1 |
| Entry | 2 |
| Category | 4 |
| Signer | 7 |
| Image Path | 9 |
| Launch String | 11 |
| SHA-256 | 16 |

程序优先使用 CSV 标题映射列。无标题时采用实测的 18 列布局，原始行保留在 JSON 的 `raw`。编码异常时保留原始 CSV，列宽或内容异常会在诊断日志中记录该行。

使用不区分大小写的 `Entry Location` 和 `Entry` 作为组合键，同名项在不同位置各自比较。同一个键出现多个记录时先抵消证据一致的记录，再比较剩余记录。持久化差异比较映像路径、启动命令、签名，以及 CSV 提供时的启用状态和目标 SHA-256。Markdown 把路径、签名和启动命令写成字面代码片段。

## 文件、应用和网络

文件快照扫描 Program Files、ProgramData、当前及公共用户目录、选定的系统和驱动路径、系统盘自定义位置，以及安装程序的工作目录。它跳过重解析点，记录不可读路径，并按大小和修改时间判断同一路径的文件变化。目录变化可在清单查看，概览数字仅统计文件。注册表补充比较应用卸载键的显示名、发布者、版本和安装位置。

安装期间按秒采样非回环 TCP 对端和临时目录，同时调用 `ReadDirectoryChangesW` 记录该临时目录的文件创建和移除。可取得的启动进程 ID 和采样时匹配的安装包映像路径用于识别安装进程树。临时文件列表将事件与快照合并，注明缓冲区溢出和读取失败。目录通知没有进程身份，TCP 对端信息没有传输方向、HTTP URL 或下载成功信号。

Windows 服务和驱动配置通过 `HKLM\SYSTEM\CurrentControlSet\Services` 独立取前后快照，按服务名比较 `Type`、`Start`、`DelayedAutoStart`、`ImagePath`、`ObjectName`、显示名称和可读取的 `Parameters\ServiceDll`。对新增和修改的条目用 SCM 只读查询后快照时的运行状态。访问受限的条目会注明，且无法读取时避免判断为删除。驱动文件落盘、驱动注册和实际运行是不同的证据。

登录启动项直接读取 `Run`、`RunOnce`、策略定义的 `Run` 和 Winlogon 的 `Shell`、`Userinit`。任务计划程序通过 COM 读取已注册任务和 Hidden 任务的定义，显示启用状态、执行目标、触发类型和运行账户，并用 XML 哈希判断配置变化。受限位置不会被推断为删除。

报告按选中的安装包文件名和启动时间归档。Autorunsc 是补充来源。缺失、签名未通过或快照失败时，主报告仍能由原生结果生成。采集后快照前会核对 Autorunsc 自身的哈希，防止调用在安装期间被替换的文件。
