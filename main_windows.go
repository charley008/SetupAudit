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
	if !setupAudit {
		collectorHelp = "comma-separated collectors: autorunsc,etw,procmon"
	}
	collectors := flag.String("collectors", "", collectorHelp)
	flag.Parse()
	displayEnglish = loadDisplayLanguage(*language)
	if *version {
		fmt.Println(auditAppName + " " + appVersion)
		return
	}
	if setupAudit && !windows.GetCurrentProcessToken().IsElevated() {
		if *console != "" {
			fmt.Fprintln(os.Stderr, displayText("请在管理员终端运行 SetupAudit --cli。"))
			os.Exit(1)
		}
		requestSetupAuditElevation()
		return
	}
	paths, layoutErr := locatePortable(portablePaths{input: *input, tools: *tools, reports: *reports})
	if *console != "" {
		if layoutErr != nil {
			fmt.Fprintln(os.Stderr, layoutErr)
			os.Exit(1)
		}
		methods, err := parseCaptureMethods(*collectors)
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
		title := auditAppName
		if appVersion != "dev" {
			title += " " + appVersion
		}
		window = mygo.NewWindow(mygo.WindowOptions{
			Title: title + displayText(" · 安装行为审计"),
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
		process, launchErr := launchShell(path, strings.Join(args, " "), workingDir, "runas")
		if process != 0 {
			windows.CloseHandle(process)
		}
		err = launchErr
	}
	if err != nil && !errors.Is(err, windows.ERROR_CANCELLED) {
		message, _ := windows.UTF16PtrFromString(displayText("无法以管理员身份启动 SetupAudit。\n") + err.Error())
		title, _ := windows.UTF16PtrFromString("SetupAudit")
		_, _ = windows.MessageBox(0, message, title, windows.MB_OK|windows.MB_ICONERROR)
	}
}

func parseCaptureMethods(value string) (captureMethods, error) {
	if value == "" {
		return captureMethods{Autorunsc: !setupAudit, ETW: setupAudit}, nil
	}
	var methods captureMethods
	for _, name := range strings.Split(value, ",") {
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "autorunsc":
			if setupAudit {
				return captureMethods{}, errors.New(displayText("SetupAudit 支持的采集方式为 etw、procmon"))
			}
			methods.Autorunsc = true
		case "etw":
			methods.ETW = true
		case "procmon":
			methods.Procmon = true
		default:
			return captureMethods{}, fmt.Errorf(displayText("未知的采集方式 %q"), name)
		}
	}
	return methods, nil
}

func runConsole(paths portablePaths, path string, methods captureMethods) error {
	reader := bufio.NewReader(os.Stdin)
	findings, report, err := audit(paths, path, methods, func() {
		fmt.Println(displayText("安装前快照已完成，正在自动打开安装包。"))
	}, func(code *int) error {
		fmt.Println(installationConfirmation(code))
		fmt.Println(displayText("确认安装已结束后，按 Enter 生成报告。"))
		_, err := reader.ReadString('\n')
		return err
	}, func(message string) { fmt.Println(message) })
	if err != nil {
		return err
	}
	fmt.Printf(displayText("文件新增 %d · 修改 %d · 删除 %d，驱动文件变化 %d 项，TCP 端点 %d 个\n%s\n"), findings.Files.Added, findings.Files.Modified, findings.Files.Removed, len(findings.Files.Drivers), len(findings.Network.Connections), report)
	return nil
}

func installationConfirmation(code *int) string {
	if code == nil {
		return displayText("已打开安装包，正在采集。完成安装后，点击「安装结束，生成报告」。")
	}
	return fmt.Sprintf(displayText("安装主进程已退出（退出码 %d）。确认所有安装窗口都已结束后，点击「安装结束，生成报告」。"), *code)
}

func buildUI(window *mygo.Window, layout portablePaths, layoutErr error) {
	ctx := ui.Current()
	sourceDir, toolsDir, reportsDir := layout.input, layout.tools, layout.reports
	phase := ui.NewSignal(displayText("等待选择"))
	status := ui.NewSignal(displayText("选择安装包后，程序会先采集前快照，再打开它。"))
	selected := ui.NewSignal("")
	fileName := ui.NewSignal(displayText("尚未选择安装包"))
	busy := ui.NewSignal(false)
	choosing := ui.NewSignal(false)
	useETW, useProcmon := ui.NewSignal(setupAudit), ui.NewSignal(false)
	awaiting := ui.NewSignal(false)
	report := ui.NewSignal("")
	result := ui.NewSignal([4]overviewCard{})
	history := ui.NewSignal(new([]reportHistoryEntry))
	openReportGroup := ui.NewSignal("")
	settingsPath, settingsErr := aiConfigPath()
	initialAI := aiPreset(aiDeepSeek)
	if setupAudit && settingsErr == nil {
		initialAI, settingsErr = loadAIConfig(settingsPath)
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
	if setupAudit {
		window.OnClose(func(e *mygo.CloseEvent) {
			if busy.Get() {
				e.PreventDefault()
				status.Set(displayText("等本轮审计结束后再关闭窗口。"))
			}
			if aiBusy.Get() {
				e.PreventDefault()
				aiStatus.Set(displayText("可先取消正在进行的 AI 分析。"))
			}
		})
	}

	if layoutErr != nil {
		status.Set(displayText("无法识别便携目录：") + layoutErr.Error())
	}

	openFolder := func(path string) {
		go func() {
			if err := mygo.Shell.OpenPath(path); err != nil {
				ctx.Post(func() { status.Set(displayText("无法打开目录：") + err.Error()) })
			}
		}()
	}
	refreshHistory := func() {
		go func() {
			entries := reportHistory(reportsDir)
			if layout.legacyReports != "" {
				entries = append(entries, reportHistory(layout.legacyReports)...)
			}
			ctx.Post(func() { history.Set(&entries) })
		}()
	}
	if setupAudit && layoutErr == nil {
		refreshHistory()
	}
	showReport := func(path string, findings Findings) {
		result.Set(reportOverview(findings))
		report.Set(path)
		aiPath.Set("")
		if reportInputExists(path, aiReportName) {
			aiPath.Set(filepath.Join(filepath.Dir(path), aiReportName))
		}
		aiPartialPath.Set("")
		if reportInputExists(path, aiPartialReportName) {
			aiPartialPath.Set(filepath.Join(filepath.Dir(path), aiPartialReportName))
		}
		aiStatus.Set("")
		settingsOpen.Set(false)
	}
	readReport := func(path string) {
		findings, err := loadReport(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && strings.EqualFold(filepath.Base(path), "report.md") && reportInputExists(path, filepath.Base(path)) {
				showReport(path, Findings{})
				result.Set([4]overviewCard{})
				phase.Set(displayText("已打开 Markdown 报告"))
				status.Set(displayText("可直接使用 AI 分析。结构化报告概览需要同目录的 findings.json。"))
				return
			}
			status.Set(displayText("无法读取审计报告：") + err.Error())
			return
		}
		showReport(path, findings)
		phase.Set(displayText("历史报告 · ") + findings.Package.Name)
		status.Set(filepath.Base(filepath.Dir(path)) + " · " + archivedCaptureMethods(path))
	}
	pickReport := func() {
		choosing.Set(true)
		go func() {
			paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
				Parent: window, Title: displayText("选择审计报告 report.md"), DefaultPath: reportsDir,
				Filters: []mygo.FileFilter{{Name: displayText("Markdown 报告"), Extensions: []string{"md"}}},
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
		client, err := aiSettings.Get().client()
		if err != nil {
			aiStatus.Set(err.Error())
			return
		}
		request, cancel := context.WithCancel(context.Background())
		cancelAI = cancel
		aiBusy.Set(true)
		aiStatus.Set(displayText("正在读取报告"))
		go func() {
			defer cancel()
			output, err := client.generate(request, path, func(message string) {
				ctx.Post(func() { aiStatus.Set(message) })
			})
			canceled := request.Err() != nil
			ctx.Post(func() {
				aiBusy.Set(false)
				if canceled && err != nil {
					aiStatus.Set(displayText("AI 分析已取消"))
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
				aiStatus.Set(displayText("AI 分析报告已保存"))
			})
		}()
	}
	selectFile := func() {
		choosing.Set(true)
		go func() {
			paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
				Parent: window, Title: displayText("选择安装包"), DefaultPath: sourceDir,
				Filters: []mygo.FileFilter{{Name: displayText("Windows 安装包"), Extensions: []string{"exe", "msi"}}},
			})
			ctx.Post(func() {
				choosing.Set(false)
				if err != nil {
					status.Set(displayText("无法打开文件选择器：") + err.Error())
					return
				}
				if len(paths) == 0 {
					return
				}
				selected.Set(paths[0])
				settingsOpen.Set(false)
				fileName.Set(filepath.Base(paths[0]))
				report.Set("")
				phase.Set(displayText("准备就绪"))
				status.Set(displayText("点击开始后，会在当前 Windows 环境采集前快照并打开安装包。"))
			})
		}()
	}
	startAudit := func() {
		path := selected.Get()
		methods := captureMethods{Autorunsc: !setupAudit, ETW: useETW.Get(), Procmon: useProcmon.Get()}
		busy.Set(true)
		report.Set("")
		phase.Set(displayText("正在采集前快照"))
		advance = make(chan struct{})
		confirmation := advance
		go func() {
			findings, path, err := audit(layout, path, methods, func() {
				ctx.Post(func() {
					phase.Set(displayText("安装前快照已完成"))
					status.Set(displayText("正在自动打开安装包。请在安装窗口中操作。"))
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
					phase.Set(displayText("审计中止"))
					status.Set(err.Error())
					return
				}
				if setupAudit {
					report.Set("")
					openReportGroup.Set("")
					refreshHistory()
				} else {
					showReport(path, findings)
				}
				phase.Set(displayText("审计完成"))
				status.Set(displayText("Markdown 报告与原始数据已保存。"))
				if setupAudit {
					status.Set(displayText("请在侧栏展开本轮审计，再选择一种采集报告。"))
				}
				if findings.AutorunscIssue != "" || (findings.Trace != nil && findings.Trace.Issue != "") ||
					(findings.Procmon != nil && findings.Procmon.Issue != "") {
					status.Set(displayText("Markdown 报告已保存。部分采集有缺失，详见报告。"))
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
				ui.Text(auditAppName).Style(s.FontSize(15), s.FontWeight(s.Bold), s.TextColor(ink))
			})
			ui.Divider()
			if setupAudit {
				ui.PrimaryButton(displayText("新建审计")).Style(s.Width(s.Fill)).Disabled(func() bool {
					return busy.Get() || choosing.Get() || aiBusy.Get() || layoutErr != nil
				}).OnClick(selectFile)
				ui.Text(displayText("审计历史")).Style(label)
				ui.ScrollView().Style(s.Grow(1), s.MinHeight(0), s.Width(s.Fill)).Children(func() {
					ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
						ui.Dynamic(func() {
							entries := *history.Get()
							if len(entries) == 0 {
								ui.Text(displayText("暂无本地报告")).Style(muted)
							}
							grouped := make(map[string][]reportHistoryEntry)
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
									phase.Set(displayText("选择采集报告"))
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
				ui.Button(displayText("打开已有报告")).Style(s.Width(s.Fill)).Disabled(func() bool {
					return busy.Get() || choosing.Get() || aiBusy.Get()
				}).OnClick(pickReport)
				ui.Button(displayText("报告目录")).Style(s.Width(s.Fill)).OnClick(func() { openFolder(reportsDir) })
				ui.Button(displayText("工具目录")).Style(s.Width(s.Fill)).OnClick(func() { openFolder(toolsDir) })
				ui.Button(displayText("AI 设置")).Style(s.Width(s.Fill)).Disabled(func() bool {
					return busy.Get() || choosing.Get() || aiBusy.Get() || settingsOpen.Get()
				}).OnClick(func() { settingsOpen.Set(true) })
				languageLabel, nextLanguage := "English", "en"
				if displayEnglish {
					languageLabel, nextLanguage = "简体中文", "zh"
				}
				ui.Button(languageLabel).Style(s.Width(s.Fill)).Disabled(func() bool {
					return busy.Get() || choosing.Get() || aiBusy.Get()
				}).OnClick(func() {
					if err := saveDisplayLanguage(nextLanguage); err != nil {
						status.Set(err.Error())
						return
					}
					status.Set("已保存语言设置，重启 SetupAudit 后生效。 / Restart SetupAudit to apply the language setting.")
				})
				return
			}
			ui.Text(displayText("快捷入口")).Style(label)
			for _, folder := range []struct{ name, path string }{
				{displayText("安装包目录"), sourceDir},
				{displayText("工具目录"), toolsDir},
				{displayText("报告目录"), reportsDir},
			} {
				ui.Button(folder.name).Style(s.Width(s.Fill)).OnClick(func() { openFolder(folder.path) })
			}
		})

		ui.ScrollView().Style(s.Grow(1), s.MinWidth(0), s.Height(s.Fill)).Children(func() {
			ui.Column().Style(s.Width(s.Fill), s.Padding(22), s.Gap(13)).Children(func() {
				ui.Show(settingsOpen, func() {
					aiSettingsView(aiSettings.Peek(), settingsIssue, panel, func(config aiConfig) error {
						normalized, err := config.normalize()
						if err != nil {
							return err
						}
						if settingsPath == "" {
							return settingsErr
						}
						if err := saveAIConfig(settingsPath, normalized); err != nil {
							return err
						}
						aiSettings.Set(normalized)
						settingsIssue = ""
						aiStatus.Set("")
						return nil
					}, func() { settingsOpen.Set(false) })
				}, func() {
					ui.Column().Style(panel, s.Background(hero), s.Padding(18), s.Gap(5)).Children(func() {
						ui.Text(displayText("安装行为审计")).Style(s.FontSize(28), s.FontWeight(s.Bold), s.TextColor(ink))
						if setupAudit {
							ui.Text(displayText("可用 ETW 或 Procmon 记录安装过程，两种方式都需要管理员权限。")).Style(muted)
						} else {
							ui.Text(displayText("查看安装前后的文件、驱动、应用和联网活动。")).Style(muted)
						}
					})

					ui.Column().Style(panel).Children(func() {
						ui.Text(displayText("选择安装包")).Style(label)
						ui.Text(fileName).Style(s.Width(s.Fill), s.FontSize(16), s.FontWeight(s.Bold), s.TextColor(ink))
						if setupAudit {
							ui.Text(displayText("采集方式（可多选）")).Style(label)
							for _, choice := range []struct {
								check        *ui.Signal[bool]
								name, detail string
							}{
								{useETW, "ETW / WPR", displayText("追踪二阶段安装、文件写入和联网。注册表记录操作与键值名称，解码耗时通常较长。")},
								{useProcmon, "Procmon", displayText("核对注册表写入值及操作进程。完整文件与进程事件可打开 PML 查看。")},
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
							ui.Button(displayText("浏览文件")).Disabled(func() bool { return busy.Get() || choosing.Get() || aiBusy.Get() }).OnClick(selectFile)
							ui.PrimaryButton(displayText("采集快照并安装")).Disabled(func() bool {
								return busy.Get() || choosing.Get() || aiBusy.Get() || selected.Get() == "" || layoutErr != nil ||
									(setupAudit && !useETW.Get() && !useProcmon.Get())
							}).OnClick(startAudit)
						})
					})

					ui.Column().Style(panel).Children(func() {
						ui.Text(phase).Style(s.FontSize(16), s.FontWeight(s.Bold), s.TextColor(ink))
						ui.Text(status).Style(s.Width(s.Fill), muted).Role(ui.RoleStatus)
						ui.Row().Style(s.Gap(9), s.Wrap(true)).Children(func() {
							ui.PrimaryButton(displayText("安装结束，生成报告")).Disabled(func() bool { return !awaiting.Get() }).OnClick(func() {
								awaiting.Set(false)
								phase.Set(displayText("正在停止采集并生成报告"))
								status.Set(displayText("正在保存采集结果并对比安装前后的变化。"))
								close(advance)
							})
							ui.Button(displayText("打开 Markdown 报告")).Disabled(func() bool { return report.Get() == "" }).OnClick(func() {
								path := report.Get()
								go func() {
									if err := mygo.Shell.OpenPath(path); err != nil {
										mygo.Shell.ShowItemInFolder(path)
									}
								}()
							})
							if setupAudit {
								ui.Show(func() bool { return report.Get() != "" }, func() {
									ui.Button(displayText("AI 分析")).Disabled(func() bool {
										return busy.Get() || choosing.Get() || aiBusy.Get()
									}).OnClick(analyze)
								})
								ui.Show(func() bool { return report.Get() != "" && aiPath.Get() != "" }, func() {
									ui.Button(displayText("打开 AI 报告")).OnClick(func() { openFolder(aiPath.Get()) })
								})
								ui.Show(func() bool { return report.Get() != "" && aiPartialPath.Get() != "" }, func() {
									ui.Button(displayText("打开未完成报告")).OnClick(func() { openFolder(aiPartialPath.Get()) })
								})
								ui.Show(aiBusy, func() {
									ui.Button(displayText("取消分析")).OnClick(func() { cancelAI() })
								})
							}
						})
						if setupAudit {
							ui.Show(func() bool { return report.Get() != "" }, func() {
								ui.Text(func() string {
									config := aiSettings.Get()
									return config.Provider + " · " + config.Model + displayText(" · 提交 Markdown 与 JSON 报告")
								}).Style(s.Width(s.Fill), muted)
								ui.Show(func() bool { return aiStatus.Get() != "" }, func() {
									ui.Text(aiStatus).Style(s.Width(s.Fill), muted).Role(ui.RoleStatus)
								})
							})
						}
					})

					ui.Text(displayText("报告概览")).Style(label)
					ui.Row().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
						for index, name := range []string{displayText("文件"), displayText("注册表"), displayText("服务"), displayText("驱动")} {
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

func reportOverview(f Findings) [4]overviewCard {
	total := func(c Counts) int { return c.Added + c.Modified + c.Removed }
	changes := func(c Counts) string {
		return fmt.Sprintf(displayText("新增 %d · 修改 %d · 删除 %d"), c.Added, c.Modified, c.Removed)
	}
	file := overviewCard{fmt.Sprintf(displayText("%d 项"), total(f.Files.Counts)), [2]string{changes(f.Files.Counts)}}
	snapshotTotal := len(f.Applications)
	snapshotLabel := fmt.Sprintf(displayText("快照 · 卸载项 %d"), len(f.Applications))
	if f.StartupConfig != nil {
		startup := total(f.StartupConfig.Registry)
		snapshotTotal += startup
		snapshotLabel += fmt.Sprintf(displayText(" · 登录启动 %d"), startup)
	}
	if f.ShellConfig != nil {
		menus, associations := total(f.ShellConfig.Menus), total(f.ShellConfig.Associations)
		snapshotTotal += menus + associations
		if menus+associations > 0 {
			snapshotLabel += fmt.Sprintf(displayText(" · 右键 %d · 关联 %d"), menus, associations)
		}
	}
	registry := overviewCard{fmt.Sprintf(displayText("%d 项快照差异"), snapshotTotal), [2]string{snapshotLabel}}
	hasETW := f.Trace != nil && f.Trace.Timeline && (len(f.Trace.Providers) != 0 || len(f.Trace.Counts) != 0)
	if hasETW {
		registry.number = fmt.Sprintf(displayText("%d 次操作"), f.Trace.registryOperations())
		registry.details = [2]string{displayText("ETW 时间线 · 含同期未归属"), snapshotLabel}
	}
	if f.Procmon != nil && f.Procmon.RegistryCSV {
		registry.number = fmt.Sprintf(displayText("%d 次操作"), f.Procmon.Related+f.Procmon.Unattributed)
		registry.details = [2]string{fmt.Sprintf(displayText("安装关联 %d · 未归属 %d"), f.Procmon.Related, f.Procmon.Unattributed), snapshotLabel}
		if hasETW {
			registry.details[1] += fmt.Sprintf(displayText(" · ETW %d 次"), f.Trace.registryOperations())
		}
	}
	service := overviewCard{number: "—", details: [2]string{displayText("服务快照不可用")}}
	driver := overviewCard{number: "—", details: [2]string{displayText("驱动注册快照不可用"), fmt.Sprintf(displayText("驱动文件变化 %d 项"), len(f.Files.Drivers))}}
	if f.ServiceRegistry != nil {
		service.number = fmt.Sprintf(displayText("%d 项"), total(f.ServiceRegistry.Services))
		service.details[0] = changes(f.ServiceRegistry.Services)
		driver.number = fmt.Sprintf(displayText("%d 项"), total(f.ServiceRegistry.Drivers))
		driver.details[0] = displayText("注册 · ") + changes(f.ServiceRegistry.Drivers)
		if f.ServiceRegistry.Incomplete {
			service.details[1] = displayText("部分注册项无法读取")
		}
	}
	return [4]overviewCard{file, registry, service, driver}
}
