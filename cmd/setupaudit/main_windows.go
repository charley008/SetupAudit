package main

import (
	"bufio"
	"context"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/egoist/mygo"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"golang.org/x/sys/windows"

	"setup-audit/internal/ai"
	"setup-audit/internal/audit"
	uitext "setup-audit/internal/text"
)

//go:embed assets/icon.png
var appIcon []byte
var appVersion = "dev"

func main() {
	if etlTool {
		runETLTool()
		return
	}
	console := flag.String("cli", "", "audit a manually run installer from the console")
	version := flag.Bool("version", false, "show program version")
	language := flag.String("language", "", "interface language: zh or en")
	input := flag.String("input-dir", "", "default directory for the installer picker")
	tools := flag.String("tools-dir", "", "directory for portable audit tools")
	reports := flag.String("reports-dir", "", "directory for audit reports")
	collectorHelp := "comma-separated collectors: etw,procmon"
	if !audit.IsSetupAudit {
		collectorHelp = "comma-separated collectors: autorunsc,etw,procmon"
	}
	collectors := flag.String("collectors", "", collectorHelp)
	flag.Parse()
	uitext.English = uitext.LoadLanguage(*language)
	if *version {
		fmt.Println(audit.AppName + " " + appVersion)
		return
	}
	if audit.IsSetupAudit && !windows.GetCurrentProcessToken().IsElevated() {
		if *console != "" {
			fmt.Fprintln(os.Stderr, uitext.Display("请在管理员终端运行 SetupAudit --cli。"))
			os.Exit(1)
		}
		requestSetupAuditElevation()
		return
	}
	paths, layoutErr := audit.LocatePortable(audit.PortablePaths{Input: *input, Tools: *tools, Reports: *reports})
	if *console != "" {
		if layoutErr != nil {
			fmt.Fprintln(os.Stderr, layoutErr)
			os.Exit(1)
		}
		methods, err := audit.ParseCaptureMethods(*collectors)
		if err == nil {
			err = runConsole(paths, *console, methods)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	mygo.App.WhenReady(func() {
		var window *mygo.Window
		title := audit.AppName
		if appVersion != "dev" {
			title += " " + appVersion
		}
		window = mygo.NewWindow(mygo.WindowOptions{
			Title: title + uitext.Display(" · 安装行为审计"),
			Width: 905, Height: 640, MinWidth: 780, MinHeight: 570,
			Content: ui.View(func() { buildUI(window, paths, layoutErr) }),
		})
		_ = window.SetIcon(appIcon)
	})
	if err := mygo.App.Run(); err != nil {
		if f, logErr := os.CreateTemp("", "SetupInspector-ui-*.log"); logErr == nil {
			fmt.Fprintln(f, err)
			f.Close()
		}
		os.Exit(1)
	}
}

func requestSetupAuditElevation() {
	path, err := os.Executable()
	if err == nil {
		workingDir, _ := os.Getwd()
		args := make([]string, 0, len(os.Args)-1)
		for _, arg := range os.Args[1:] {
			args = append(args, syscall.EscapeArg(arg))
		}
		process, launchErr := audit.LaunchShell(path, strings.Join(args, " "), workingDir, "runas")
		if process != 0 {
			windows.CloseHandle(process)
		}
		err = launchErr
	}
	if err != nil && !errors.Is(err, windows.ERROR_CANCELLED) {
		message, _ := windows.UTF16PtrFromString(uitext.Display("无法以管理员身份启动 SetupAudit。\n") + err.Error())
		title, _ := windows.UTF16PtrFromString("SetupAudit")
		_, _ = windows.MessageBox(0, message, title, windows.MB_OK|windows.MB_ICONERROR)
	}
}

func runConsole(paths audit.PortablePaths, path string, methods audit.CaptureMethods) error {
	reader := bufio.NewReader(os.Stdin)
	findings, report, err := audit.Run(paths, path, methods, func() {
		fmt.Println(uitext.Display("安装前快照已完成，正在自动打开安装包。"))
	}, func(code *int) error {
		fmt.Println(installationConfirmation(code))
		fmt.Println(uitext.Display("确认安装已结束后，按 Enter 生成报告。"))
		_, err := reader.ReadString('\n')
		return err
	}, func(message string) { fmt.Println(message) })
	if err != nil {
		return err
	}
	fmt.Printf(uitext.Display("文件新增 %d · 修改 %d · 删除 %d，驱动文件变化 %d 项，TCP 端点 %d 个\n%s\n"), findings.Files.Added, findings.Files.Modified, findings.Files.Removed, len(findings.Files.Drivers), len(findings.Network.Connections), report)
	return nil
}

func installationConfirmation(code *int) string {
	if code == nil {
		return uitext.Display("已打开安装包，正在采集。完成安装后，点击「安装结束，生成报告」。")
	}
	return fmt.Sprintf(uitext.Display("安装主进程已退出（退出码 %d）。确认所有安装窗口都已结束后，点击「安装结束，生成报告」。"), *code)
}

func buildUI(window *mygo.Window, layout audit.PortablePaths, layoutErr error) {
	ctx := ui.Current()
	sourceDir, toolsDir, reportsDir := layout.Input, layout.Tools, layout.Reports
	phase := ui.NewSignal(uitext.Display("等待选择"))
	status := ui.NewSignal(uitext.Display("选择安装包后，程序会先采集前快照，再打开它。"))
	selected := ui.NewSignal("")
	fileName := ui.NewSignal(uitext.Display("尚未选择安装包"))
	busy := ui.NewSignal(false)
	choosing := ui.NewSignal(false)
	useETW, useProcmon := ui.NewSignal(audit.IsSetupAudit), ui.NewSignal(false)
	awaiting := ui.NewSignal(false)
	report := ui.NewSignal("")
	result := ui.NewSignal([4]overviewCard{})
	history := ui.NewSignal(new([]audit.ReportHistoryEntry))
	openReportGroup := ui.NewSignal("")
	settingsPath, settingsErr := ai.ConfigPath()
	initialAI := ai.Preset(ai.DeepSeek)
	if audit.IsSetupAudit && settingsErr == nil {
		initialAI, settingsErr = ai.LoadConfig(settingsPath)
	}
	aiSettings := ui.NewSignal(initialAI)
	settingsOpen := ui.NewSignal(false)
	settingsIssue := ""
	if settingsErr != nil {
		settingsIssue = settingsErr.Error()
	}
	aiBusy := ui.NewSignal(false)
	aiStatus := ui.NewSignal("")
	aiPath := ui.NewSignal("")
	aiPartialPath := ui.NewSignal("")
	var cancelAI context.CancelFunc
	var advance chan struct{}
	if audit.IsSetupAudit {
		window.OnClose(func(e *mygo.CloseEvent) {
			if busy.Get() {
				e.PreventDefault()
				status.Set(uitext.Display("等本轮审计结束后再关闭窗口。"))
			}
			if aiBusy.Get() {
				e.PreventDefault()
				aiStatus.Set(uitext.Display("可先取消正在进行的 AI 分析。"))
			}
		})
	}

	if layoutErr != nil {
		status.Set(uitext.Display("无法识别便携目录：") + layoutErr.Error())
	}

	openFolder := func(path string) {
		go func() {
			if err := mygo.Shell.OpenPath(path); err != nil {
				ctx.Post(func() { status.Set(uitext.Display("无法打开目录：") + err.Error()) })
			}
		}()
	}
	refreshHistory := func() {
		go func() {
			entries := audit.ReportHistory(reportsDir)
			if layout.LegacyReports != "" {
				entries = append(entries, audit.ReportHistory(layout.LegacyReports)...)
			}
			ctx.Post(func() { history.Set(&entries) })
		}()
	}
	if audit.IsSetupAudit && layoutErr == nil {
		refreshHistory()
	}
	showReport := func(path string, findings audit.Findings) {
		result.Set(reportOverview(findings))
		report.Set(path)
		aiPath.Set("")
		if audit.ReportInputExists(path, ai.ReportName) {
			aiPath.Set(filepath.Join(filepath.Dir(path), ai.ReportName))
		}
		aiPartialPath.Set("")
		if audit.ReportInputExists(path, ai.PartialReportName) {
			aiPartialPath.Set(filepath.Join(filepath.Dir(path), ai.PartialReportName))
		}
		aiStatus.Set("")
		settingsOpen.Set(false)
	}
	readReport := func(path string) {
		findings, err := audit.LoadReport(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && strings.EqualFold(filepath.Base(path), "report.md") && audit.ReportInputExists(path, filepath.Base(path)) {
				showReport(path, audit.Findings{})
				result.Set([4]overviewCard{})
				phase.Set(uitext.Display("已打开 Markdown 报告"))
				status.Set(uitext.Display("可直接使用 AI 分析。结构化报告概览需要同目录的 findings.json。"))
				return
			}
			status.Set(uitext.Display("无法读取审计报告：") + err.Error())
			return
		}
		showReport(path, findings)
		phase.Set(uitext.Display("历史报告 · ") + findings.Package.Name)
		status.Set(filepath.Base(filepath.Dir(path)) + " · " + audit.ArchivedCaptureMethods(path))
	}
	pickReport := func() {
		choosing.Set(true)
		go func() {
			paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
				Parent: window, Title: uitext.Display("选择审计报告 report.md"), DefaultPath: reportsDir,
				Filters: []mygo.FileFilter{{Name: uitext.Display("Markdown 报告"), Extensions: []string{"md"}}},
			})
			ctx.Post(func() {
				choosing.Set(false)
				if err != nil {
					status.Set(err.Error())
				} else if len(paths) != 0 {
					readReport(paths[0])
				}
			})
		}()
	}
	analyze := func() {
		path := report.Get()
		client, err := aiSettings.Get().NewClient()
		if err != nil {
			aiStatus.Set(err.Error())
			return
		}
		request, cancel := context.WithCancel(context.Background())
		cancelAI = cancel
		aiBusy.Set(true)
		aiStatus.Set(uitext.Display("正在读取报告"))
		go func() {
			defer cancel()
			output, err := client.Generate(request, path, func(message string) {
				ctx.Post(func() { aiStatus.Set(message) })
			})
			canceled := request.Err() != nil
			ctx.Post(func() {
				aiBusy.Set(false)
				if canceled && err != nil {
					aiStatus.Set(uitext.Display("AI 分析已取消"))
					return
				}
				if err != nil {
					if output != "" {
						aiPartialPath.Set(output)
					}
					aiStatus.Set(err.Error())
					return
				}
				aiPath.Set(output)
				aiStatus.Set(uitext.Display("AI 分析报告已保存"))
			})
		}()
	}
	selectFile := func() {
		choosing.Set(true)
		go func() {
			paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
				Parent: window, Title: uitext.Display("选择安装包"), DefaultPath: sourceDir,
				Filters: []mygo.FileFilter{{Name: uitext.Display("Windows 安装包"), Extensions: []string{"exe", "msi"}}},
			})
			ctx.Post(func() {
				choosing.Set(false)
				if err != nil {
					status.Set(uitext.Display("无法打开文件选择器：") + err.Error())
					return
				}
				if len(paths) == 0 {
					return
				}
				selected.Set(paths[0])
				settingsOpen.Set(false)
				fileName.Set(filepath.Base(paths[0]))
				report.Set("")
				phase.Set(uitext.Display("准备就绪"))
				status.Set(uitext.Display("点击开始后，会在当前 Windows 环境采集前快照并打开安装包。"))
			})
		}()
	}
	startAudit := func() {
		path := selected.Get()
		methods := audit.CaptureMethods{Autorunsc: !audit.IsSetupAudit, ETW: useETW.Get(), Procmon: useProcmon.Get()}
		busy.Set(true)
		report.Set("")
		phase.Set(uitext.Display("正在采集前快照"))
		advance = make(chan struct{})
		confirmation := advance
		go func() {
			findings, path, err := audit.Run(layout, path, methods, func() {
				ctx.Post(func() {
					phase.Set(uitext.Display("安装前快照已完成"))
					status.Set(uitext.Display("正在自动打开安装包。请在安装窗口中操作。"))
				})
			}, func(code *int) error {
				ctx.Post(func() {
					status.Set(installationConfirmation(code))
					awaiting.Set(true)
				})
				<-confirmation
				return nil
			}, func(message string) {
				ctx.Post(func() { status.Set(message) })
			})
			ctx.Post(func() {
				busy.Set(false)
				awaiting.Set(false)
				if err != nil {
					phase.Set(uitext.Display("审计中止"))
					status.Set(err.Error())
					return
				}
				if audit.IsSetupAudit {
					report.Set("")
					openReportGroup.Set("")
					refreshHistory()
				} else {
					showReport(path, findings)
				}
				phase.Set(uitext.Display("审计完成"))
				status.Set(uitext.Display("Markdown 报告与原始数据已保存。"))
				if audit.IsSetupAudit {
					status.Set(uitext.Display("请在侧栏展开本轮审计，再选择一种采集报告。"))
				}
				if findings.AutorunscIssue != "" || (findings.Trace != nil && findings.Trace.Issue != "") ||
					(findings.Procmon != nil && findings.Procmon.Issue != "") {
					status.Set(uitext.Display("Markdown 报告已保存。部分采集有缺失，详见报告。"))
				}
			})
		}()
	}

	indigo := s.LightDark(s.Hex("#3E51BC"), s.Hex("#99ACFF"))
	ink := s.LightDark(s.Hex("#182343"), s.Hex("#E7ECFF"))
	mutedInk := s.LightDark(s.Hex("#53627B"), s.Hex("#ADB9D2"))
	surface := s.LightDark(s.Hex("#FFFFFF"), s.Hex("#161E35"))
	line := s.LightDark(s.Hex("#DEE6F4"), s.Hex("#2B3857"))
	page := s.LightDark(s.Hex("#F3F6FC"), s.Hex("#101829"))
	hero := s.LightDark(s.Hex("#E9EEFF"), s.Hex("#243153"))
	panel := s.Of(s.Width(s.Fill), s.Background(surface), s.BorderColor(line), s.BorderWidth(1), s.Radius(14), s.Padding(16), s.Gap(10), s.NoShrink(true))
	muted := s.Of(s.FontSize(13), s.TextColor(mutedInk))
	label := s.Of(s.FontSize(13), s.FontWeight(s.Semibold), s.TextColor(indigo))
	icon, _ := ui.DecodeBitmap(appIcon)

	ui.Row().Style(s.Width(s.Fill), s.Height(s.Fill), s.Background(page)).Children(func() {
		ui.Column().Style(s.Width(210), s.Height(s.Fill), s.NoShrink(true), s.Padding(20), s.Gap(16), s.Background(surface), s.BorderColor(line), s.BorderWidth(0, 1, 0, 0)).Children(func() {
			ui.Row().Style(s.Align(s.Center), s.Gap(9)).Children(func() {
				if icon != nil {
					ui.Image(icon).Style(s.Width(37), s.Height(37))
				}
				ui.Text(audit.AppName).Style(s.FontSize(15), s.FontWeight(s.Bold), s.TextColor(ink))
			})
			ui.Divider()
			if audit.IsSetupAudit {
				ui.PrimaryButton(uitext.Display("新建审计")).Style(s.Width(s.Fill)).Disabled(func() bool {
					return busy.Get() || choosing.Get() || aiBusy.Get() || layoutErr != nil
				}).OnClick(selectFile)
				ui.Text(uitext.Display("审计历史")).Style(label)
				ui.ScrollView().Style(s.Grow(1), s.MinHeight(0), s.Width(s.Fill)).Children(func() {
					ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
						ui.Dynamic(func() {
							entries := *history.Get()
							if len(entries) == 0 {
								ui.Text(uitext.Display("暂无本地报告")).Style(muted)
							}
							grouped := make(map[string][]audit.ReportHistoryEntry)
							for _, entry := range entries {
								grouped[entry.Group] = append(grouped[entry.Group], entry)
							}
							displayed := make(map[string]bool)
							for _, entry := range entries {
								if displayed[entry.Group] {
									continue
								}
								displayed[entry.Group] = true
								ui.Text(entry.Package).Style(s.Width(s.Fill), label)
								ui.Button(entry.Time).Style(s.Width(s.Fill)).Disabled(func() bool {
									return busy.Get() || choosing.Get() || aiBusy.Get()
								}).OnClick(func() {
									report.Set("")
									settingsOpen.Set(false)
									phase.Set(uitext.Display("选择采集报告"))
									status.Set(entry.Package + " · " + entry.Time)
									if openReportGroup.Get() == entry.Group {
										openReportGroup.Set("")
									} else {
										openReportGroup.Set(entry.Group)
									}
								})
								ui.Show(func() bool { return openReportGroup.Get() == entry.Group }, func() {
									for _, item := range grouped[entry.Group] {
										ui.Button(item.Methods).Style(s.Width(s.Fill)).Disabled(func() bool {
											return busy.Get() || choosing.Get() || aiBusy.Get() || report.Get() == item.Path
										}).OnClick(func() { readReport(item.Path) })
									}
								})
							}
						})
					})
				})
				ui.Button(uitext.Display("打开已有报告")).Style(s.Width(s.Fill)).Disabled(func() bool {
					return busy.Get() || choosing.Get() || aiBusy.Get()
				}).OnClick(pickReport)
				ui.Button(uitext.Display("报告目录")).Style(s.Width(s.Fill)).OnClick(func() { openFolder(reportsDir) })
				ui.Button(uitext.Display("工具目录")).Style(s.Width(s.Fill)).OnClick(func() { openFolder(toolsDir) })
				ui.Button(uitext.Display("AI 设置")).Style(s.Width(s.Fill)).Disabled(func() bool {
					return busy.Get() || choosing.Get() || aiBusy.Get() || settingsOpen.Get()
				}).OnClick(func() { settingsOpen.Set(true) })
				languageLabel, nextLanguage := "English", "en"
				if uitext.English {
					languageLabel, nextLanguage = "简体中文", "zh"
				}
				ui.Button(languageLabel).Style(s.Width(s.Fill)).Disabled(func() bool {
					return busy.Get() || choosing.Get() || aiBusy.Get()
				}).OnClick(func() {
					if err := uitext.SaveLanguage(nextLanguage); err != nil {
						status.Set(err.Error())
						return
					}
					status.Set("已保存语言设置，重启 SetupAudit 后生效。 / Restart SetupAudit to apply the language setting.")
				})
				return
			}
			ui.Text(uitext.Display("快捷入口")).Style(label)
			for _, folder := range []struct{ name, path string }{
				{uitext.Display("安装包目录"), sourceDir},
				{uitext.Display("工具目录"), toolsDir},
				{uitext.Display("报告目录"), reportsDir},
			} {
				ui.Button(folder.name).Style(s.Width(s.Fill)).OnClick(func() { openFolder(folder.path) })
			}
		})

		ui.ScrollView().Style(s.Grow(1), s.MinWidth(0), s.Height(s.Fill)).Children(func() {
			ui.Column().Style(s.Width(s.Fill), s.Padding(22), s.Gap(13)).Children(func() {
				ui.Show(settingsOpen, func() {
					ai.SettingsView(aiSettings.Peek(), settingsIssue, panel, func(config ai.Config) error {
						normalized, err := config.Normalize()
						if err != nil {
							return err
						}
						if settingsPath == "" {
							return settingsErr
						}
						if err := ai.SaveConfig(settingsPath, normalized); err != nil {
							return err
						}
						aiSettings.Set(normalized)
						settingsIssue = ""
						aiStatus.Set("")
						return nil
					}, func() { settingsOpen.Set(false) })
				}, func() {
					ui.Column().Style(panel, s.Background(hero), s.Padding(18), s.Gap(5)).Children(func() {
						ui.Text(uitext.Display("安装行为审计")).Style(s.FontSize(28), s.FontWeight(s.Bold), s.TextColor(ink))
						if audit.IsSetupAudit {
							ui.Text(uitext.Display("可用 ETW 或 Procmon 记录安装过程，两种方式都需要管理员权限。")).Style(muted)
						} else {
							ui.Text(uitext.Display("查看安装前后的文件、驱动、应用和联网活动。")).Style(muted)
						}
					})

					ui.Column().Style(panel).Children(func() {
						ui.Text(uitext.Display("选择安装包")).Style(label)
						ui.Text(fileName).Style(s.Width(s.Fill), s.FontSize(16), s.FontWeight(s.Bold), s.TextColor(ink))
						if audit.IsSetupAudit {
							ui.Text(uitext.Display("采集方式（可多选）")).Style(label)
							for _, choice := range []struct {
								check        *ui.Signal[bool]
								name, detail string
							}{
								{useETW, "ETW / WPR", uitext.Display("追踪二阶段安装、文件写入和联网。注册表记录操作与键值名称，解码耗时通常较长。")},
								{useProcmon, "Procmon", uitext.Display("核对注册表写入值及操作进程。完整文件与进程事件可打开 PML 查看。")},
							} {
								ui.Row().Style(s.Gap(10), s.Align(s.Center)).Children(func() {
									ui.Checkbox(choice.check, choice.name).Style(s.Width(135), s.NoShrink(true)).Disabled(busy)
									ui.Show(choice.check, func() {
										ui.Text(choice.detail).Style(s.Width(s.Fill), s.MinWidth(0), s.Grow(1), muted)
									})
								})
							}
						}
						ui.Row().Style(s.Gap(9), s.Align(s.Center), s.Wrap(true)).Children(func() {
							ui.Button(uitext.Display("浏览文件")).Disabled(func() bool { return busy.Get() || choosing.Get() || aiBusy.Get() }).OnClick(selectFile)
							ui.PrimaryButton(uitext.Display("采集快照并安装")).Disabled(func() bool {
								return busy.Get() || choosing.Get() || aiBusy.Get() || selected.Get() == "" || layoutErr != nil ||
									(audit.IsSetupAudit && !useETW.Get() && !useProcmon.Get())
							}).OnClick(startAudit)
						})
					})

					ui.Column().Style(panel).Children(func() {
						ui.Text(phase).Style(s.FontSize(16), s.FontWeight(s.Bold), s.TextColor(ink))
						ui.Text(status).Style(s.Width(s.Fill), muted).Role(ui.RoleStatus)
						ui.Row().Style(s.Gap(9), s.Wrap(true)).Children(func() {
							ui.PrimaryButton(uitext.Display("安装结束，生成报告")).Disabled(func() bool { return !awaiting.Get() }).OnClick(func() {
								awaiting.Set(false)
								phase.Set(uitext.Display("正在停止采集并生成报告"))
								status.Set(uitext.Display("正在保存采集结果并对比安装前后的变化。"))
								close(advance)
							})
							ui.Button(uitext.Display("打开 Markdown 报告")).Disabled(func() bool { return report.Get() == "" }).OnClick(func() {
								path := report.Get()
								go func() {
									if err := mygo.Shell.OpenPath(path); err != nil {
										mygo.Shell.ShowItemInFolder(path)
									}
								}()
							})
							if audit.IsSetupAudit {
								ui.Show(func() bool { return report.Get() != "" }, func() {
									ui.Button(uitext.Display("AI 分析")).Disabled(func() bool {
										return busy.Get() || choosing.Get() || aiBusy.Get()
									}).OnClick(analyze)
								})
								ui.Show(func() bool { return report.Get() != "" && aiPath.Get() != "" }, func() {
									ui.Button(uitext.Display("打开 AI 报告")).OnClick(func() { openFolder(aiPath.Get()) })
								})
								ui.Show(func() bool { return report.Get() != "" && aiPartialPath.Get() != "" }, func() {
									ui.Button(uitext.Display("打开未完成报告")).OnClick(func() { openFolder(aiPartialPath.Get()) })
								})
								ui.Show(aiBusy, func() {
									ui.Button(uitext.Display("取消分析")).OnClick(func() { cancelAI() })
								})
							}
						})
						if audit.IsSetupAudit {
							ui.Show(func() bool { return report.Get() != "" }, func() {
								ui.Text(func() string {
									config := aiSettings.Get()
									return config.Provider + " · " + config.Model + uitext.Display(" · 提交 Markdown 与 JSON 报告")
								}).Style(s.Width(s.Fill), muted)
								ui.Show(func() bool { return aiStatus.Get() != "" }, func() {
									ui.Text(aiStatus).Style(s.Width(s.Fill), muted).Role(ui.RoleStatus)
								})
							})
						}
					})

					ui.Text(uitext.Display("报告概览")).Style(label)
					ui.Row().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
						for index, name := range []string{uitext.Display("文件"), uitext.Display("注册表"), uitext.Display("服务"), uitext.Display("驱动")} {
							ui.Column().Style(panel, s.Width(0), s.Grow(1), s.MinWidth(95), s.Padding(11), s.Gap(4)).Children(func() {
								ui.Text(name).Style(muted)
								ui.Text(func() string {
									if report.Get() == "" {
										return "—"
									}
									return result.Get()[index].number
								}).Style(s.Width(s.Fill), s.FontSize(22), s.FontWeight(s.Bold), s.TextColor(ink))
								for row := range 2 {
									ui.Text(func() string {
										if report.Get() == "" {
											return ""
										}
										return result.Get()[index].details[row]
									}).Style(s.Width(s.Fill), s.FontSize(11), s.TextColor(mutedInk))
								}
							})
						}
					})
				})
			})
		})
	})
}

type overviewCard struct {
	number  string
	details [2]string
}

func reportOverview(f audit.Findings) [4]overviewCard {
	total := func(c audit.Counts) int { return c.Added + c.Modified + c.Removed }
	changes := func(c audit.Counts) string {
		return fmt.Sprintf(uitext.Display("新增 %d · 修改 %d · 删除 %d"), c.Added, c.Modified, c.Removed)
	}
	file := overviewCard{fmt.Sprintf(uitext.Display("%d 项"), total(f.Files.Counts)), [2]string{changes(f.Files.Counts)}}
	snapshotTotal := len(f.Applications)
	snapshotLabel := fmt.Sprintf(uitext.Display("快照 · 卸载项 %d"), len(f.Applications))
	if f.StartupConfig != nil {
		startup := total(f.StartupConfig.Registry)
		snapshotTotal += startup
		snapshotLabel += fmt.Sprintf(uitext.Display(" · 登录启动 %d"), startup)
	}
	if f.ShellConfig != nil {
		menus, associations := total(f.ShellConfig.Menus), total(f.ShellConfig.Associations)
		snapshotTotal += menus + associations
		if menus+associations > 0 {
			snapshotLabel += fmt.Sprintf(uitext.Display(" · 右键 %d · 关联 %d"), menus, associations)
		}
	}
	registry := overviewCard{fmt.Sprintf(uitext.Display("%d 项快照差异"), snapshotTotal), [2]string{snapshotLabel}}
	hasETW := f.Trace != nil && f.Trace.Timeline && (len(f.Trace.Providers) != 0 || len(f.Trace.Counts) != 0)
	if hasETW {
		registry.number = fmt.Sprintf(uitext.Display("%d 次操作"), f.Trace.RegistryOperations())
		registry.details = [2]string{uitext.Display("ETW 时间线 · 含同期未归属"), snapshotLabel}
	}
	if f.Procmon != nil && f.Procmon.RegistryCSV {
		registry.number = fmt.Sprintf(uitext.Display("%d 次操作"), f.Procmon.Related+f.Procmon.Unattributed)
		registry.details = [2]string{fmt.Sprintf(uitext.Display("安装关联 %d · 未归属 %d"), f.Procmon.Related, f.Procmon.Unattributed), snapshotLabel}
		if hasETW {
			registry.details[1] += fmt.Sprintf(uitext.Display(" · ETW %d 次"), f.Trace.RegistryOperations())
		}
	}
	service := overviewCard{number: "—", details: [2]string{uitext.Display("服务快照不可用")}}
	driver := overviewCard{number: "—", details: [2]string{uitext.Display("驱动注册快照不可用"), fmt.Sprintf(uitext.Display("驱动文件变化 %d 项"), len(f.Files.Drivers))}}
	if f.ServiceRegistry != nil {
		service.number = fmt.Sprintf(uitext.Display("%d 项"), total(f.ServiceRegistry.Services))
		service.details[0] = changes(f.ServiceRegistry.Services)
		driver.number = fmt.Sprintf(uitext.Display("%d 项"), total(f.ServiceRegistry.Drivers))
		driver.details[0] = uitext.Display("注册 · ") + changes(f.ServiceRegistry.Drivers)
		if f.ServiceRegistry.Incomplete {
			service.details[1] = uitext.Display("部分注册项无法读取")
		}
	}
	return [4]overviewCard{file, registry, service, driver}
}
