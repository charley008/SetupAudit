# SetupAudit

[简体中文](README.md)

SetupAudit audits Windows installers. It compares the system before and after installation and traces what happened in between, with an emphasis on services, drivers, startup entries, scheduled tasks, and changes to Windows settings.

Use it to investigate installers whose origin or behavior is uncertain. Run SetupAudit and the installer together in **Windows Sandbox or an isolated virtual machine**. SetupAudit observes activity; the environment provides isolation. Install trusted applications as usual.

## Requirements

- The release build targets Windows x64. Windows 11 is recommended. Windows 10 includes ETW and the `wpr.exe` command-line recorder, so you can try ETW mode without installing the Windows ADK. SetupAudit has not been tested end to end on Windows 10. [Microsoft WPR documentation](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/introduction-to-wpr)
- SetupAudit requests administrator privileges for capture. It runs in the current Windows environment, including virtual machines and Windows Sandbox.
- Procmon mode requires the Microsoft-signed `Procmon64.exe` in the `tools` directory. Microsoft currently lists Windows 11 or later as the client requirement for the latest Procmon. [Official Procmon download](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- The interface supports Simplified Chinese and English. Simplified Chinese is the default. Change the language in the sidebar and restart. Report text is currently in Simplified Chinese.

## Quick start

1. Download the Windows x64 ZIP from [Releases](https://github.com/charley008/SetupAudit/releases), extract it, and run `SetupAudit.exe`.
2. Select an `.exe` or `.msi`, choose ETW, Procmon, or both, and start the audit.
3. SetupAudit opens the installer once the initial snapshot is ready. Finish the installation, including any follow-up windows, then click **Finish installation and generate report**.
4. Select a capture report in the sidebar. Reports are saved in the local `reports` directory.

| Source | What it covers |
| --- | --- |
| ETW / WPR | Process, file, registry, and network timelines, including multi-stage installers. |
| Procmon | Registry write values and process or file operations. The report distinguishes installation-related events from events with unknown attribution. |
| Before-and-after snapshots | Uninstall entries, startup settings, scheduled tasks, services, drivers, context menus, file associations, firewall rules, certificate stores, and pending reboot operations. |

Each report contains `report.md`, `details.md`, `findings.json`, and capture-specific evidence. The report highlights collection gaps and events with uncertain attribution. Network endpoints do not always identify the full download URL.

### Optional AI analysis

Configure DeepSeek, OpenAI, or a Chat Completions-compatible endpoint in **AI settings**. The optional proxy applies to AI requests only.

When you select a report and start AI analysis, SetupAudit submits its `report.md` and `findings.json` to the configured service. Installers and raw ETL, PML, and CSV files stay local. The resulting `ai-report.md` explains what changed, who is affected, and which changes deserve attention.

## Build and release

Build on Windows with Go 1.27.3 or later:

```powershell
go test -tags setupaudit,mygo_nodownload,mygo_noinspector ./...
./scripts/Build-SetupAudit.ps1
```

The portable build goes to `dist/SetupAudit`. For a local build, the optional `-ProcmonPath` argument accepts the official Procmon binary. To replay a saved ETL, use `tools/SetupAudit-etl.exe`.

Tests live alongside the code they cover.

| Directory | Contents |
| --- | --- |
| `cmd/setupaudit/` | App UI and command-line entry points |
| `internal/ai/` | AI settings, model discovery, and report analysis |
| `internal/tool/` | Procmon, ETW / WPR, and legacy Autorunsc integrations |
| `internal/audit/` | Installer workflow, system snapshots, risk assessment, and report generation |
| `internal/text/`, `internal/winutil/` | Translations, Markdown formatting, and shared Windows functions |
| `scripts/`, `docs/` | Build scripts and technical documentation |

GitHub Actions runs tests, builds the Windows x64 ZIP, generates a SHA-256 checksum, and uploads both files to a GitHub Release when a version tag such as `v1.0.0` or `v1.0.0-rc.1` is pushed. Procmon is a separate download from Microsoft. [Sysinternals licensing FAQ](https://learn.microsoft.com/en-us/sysinternals/license-faq)
