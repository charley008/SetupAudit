# SetupAudit

[English](README.en.md)

SetupAudit 是 Windows 安装行为审计工具。它记录安装程序运行前后的变化，帮助你看清软件放了什么文件、改了哪些系统设置，以及是否添加了后台服务、驱动或自动启动项。

它主要用于审计来源或行为不确定的安装包。推荐先在 **Windows Sandbox 或隔离的虚拟机**里运行 SetupAudit 和待审计的安装包。SetupAudit 负责记录活动，隔离由运行环境提供。日常安装可信软件时，可照常安装。

## 系统要求

- 发布包为 Windows x64。建议使用 Windows 11。Windows 10 自带 ETW 和命令行 `wpr.exe`，可尝试 ETW 模式。本项目尚未在 Windows 10 实机验证完整流程。 [Microsoft WPR 说明](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/introduction-to-wpr)
- SetupAudit 请求管理员权限进行采集。程序在当前 Windows 环境运行，可在实体机、虚拟机或 Windows Sandbox 中使用。
- Procmon 模式需要将微软签名的 `Procmon64.exe` 放到 `tools` 目录。微软当前列出的最新版 Procmon 客户端要求为 Windows 11 或更新版本。 [微软官方下载](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- 界面支持简体中文和英文，默认使用简体中文。可从侧栏切换，重启后生效。报告正文目前使用简体中文。

## 快速开始

1. 从 [Releases](https://github.com/charley008/SetupAudit/releases) 下载并解压 Windows x64 ZIP，运行 `SetupAudit.exe`。
2. 选择 `.exe` 或 `.msi`，勾选 ETW、Procmon 或两者，然后点击「采集快照并安装」。
3. 前快照完成后程序会自动打开安装包。确认安装和后续安装窗口都已结束，再点击「安装结束，生成报告」。
4. 在左侧展开本轮审计，选择一种采集报告。报告保存在同目录的 `reports` 下。

## 能看到什么

| 采集方式 | 主要证据 |
| --- | --- |
| ETW / WPR | 进程、文件、注册表操作和连接时间线，便于追踪先下载再安装的程序。 |
| Procmon | 注册表写入值、进程与文件操作，区分安装关联和同期未归属。 |
| 前后快照 | 应用卸载项、启动项、计划任务、服务、驱动、右键菜单、文件关联、防火墙、证书和重启队列的变化。 |

报告目录含 `report.md`、`details.md`、`findings.json` 和该采集方式的原始证据。安装期间可能还有 Windows 或其他程序的活动。报告会标注无法读取的范围、未确认归属和需要核实的结果。网络证据通常是连接端点，可能无法确定下载 URL。

### AI 分析

在侧栏「AI 设置」配置服务商、API 地址、模型和 API Key。支持 DeepSeek、OpenAI 及兼容 Chat Completions 的服务。可选代理只用于 AI 请求。

选中报告并点击「AI 分析」时，程序向所配置的服务发送该报告的 `report.md` 和 `findings.json`。安装包、ETL、PML 和原始 CSV 保存在本地。AI 解读保存为 `ai-report.md`，重点说明装了什么、影响谁和哪些地方需要留意。

## 构建与发布

用 Go 1.27.3 或更新版本在 Windows 上构建：

```powershell
go test -tags setupaudit,mygo_nodownload,mygo_noinspector ./...
./scripts/Build-SetupAudit.ps1
```

输出目录为 `dist/SetupAudit`。如需在本地构建时配置 Procmon，可传入 `-ProcmonPath` 指定官方二进制文件。使用 `tools/SetupAudit-etl.exe` 可重读已有 ETL。

源码按职责放置，测试与对应源码放在一起。

| 目录 | 内容 |
| --- | --- |
| `cmd/setupaudit/` | 界面与命令行入口 |
| `internal/ai/` | AI 设置、模型查询和报告分析 |
| `internal/tool/` | Procmon、ETW / WPR 和旧版 Autorunsc 调用 |
| `internal/audit/` | 安装流程、系统快照、风险判断和报告生成 |
| `internal/text/`、`internal/winutil/` | 界面翻译、Markdown 格式及 Windows 公用函数 |
| `scripts/`、`docs/` | 构建脚本和技术文档 |

GitHub Actions 在推送 `v1.0.0` 或 `v1.0.0-rc.1` 这类版本标签时执行测试、构建 Windows x64 ZIP、生成 SHA-256 校验文件并上传至对应的 GitHub Release。Procmon 需要从微软单独获取。 [Sysinternals 授权说明](https://learn.microsoft.com/en-us/sysinternals/license-faq)
