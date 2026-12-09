//go:build etltool

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func runETLTool() {
	version := flag.Bool("version", false, "show program version")
	path := flag.String("etl", "", "ETL path")
	installer := flag.String("installer", "", "installer full path or image filename")
	pid := flag.Uint64("pid", 0, "installer process ID in the original recording")
	flag.Parse()
	if *version {
		fmt.Println(auditAppName + " ETL " + appVersion)
		return
	}
	reader := bufio.NewReader(os.Stdin)
	interactive := *path == "" && flag.NArg() == 0
	if interactive {
		fmt.Print("输入或拖入 ETL 文件路径，然后按 Enter：")
		input, _ := reader.ReadString('\n')
		*path = strings.Trim(strings.TrimSpace(input), "\"")
	} else if *path == "" {
		*path = flag.Arg(0)
	}
	err := replayETL(*path, *installer, *pid)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	if interactive {
		fmt.Print("按 Enter 关闭窗口。")
		_, _ = reader.ReadString('\n')
	}
	if err != nil {
		os.Exit(1)
	}
}

func replayETL(path, installer string, pid uint64) error {
	if !strings.EqualFold(filepath.Ext(path), ".etl") || pid > math.MaxUint32 {
		return errors.New("请指定 .etl 文件和有效的 PID。")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); err != nil {
		return err
	}
	parent := filepath.Dir(path)
	var selection traceSelection
	if metadata, err := os.ReadFile(filepath.Join(parent, "etw-selection.json")); err == nil {
		var previous traceSelection
		if json.Unmarshal(metadata, &previous) == nil {
			selection = previous
		}
	}
	if installer != "" {
		selection.Installer, selection.PID = installer, 0
	}
	if pid != 0 {
		selection.PID = uint32(pid)
	}
	if selection.Installer == "" && selection.PID == 0 {
		name := filepath.Base(filepath.Dir(parent))
		if strings.EqualFold(filepath.Ext(name), ".exe") {
			selection.Installer = name
		}
	}
	if selection.Installer == "" && selection.PID == 0 {
		return errors.New("无法推断安装进程。请用 --installer 指定原安装包路径，或用 --pid 指定原安装进程 ID。")
	}
	if selection.Reports == "" {
		selection.Reports = parent
	}
	dir, err := os.MkdirTemp(parent, "etl-replay-"+time.Now().Format("2006-01-02_15-04-05")+"-")
	if err != nil {
		return err
	}
	started := time.Now()
	var finding traceFindings
	decodeTraceFile(path, dir, selection, &finding, func(count int) {
		fmt.Printf("已读取 %d 条事件\n", count)
	})
	var report strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&report, format+"\n", args...) }
	line("# SetupAudit ETL 重读报告")
	line("\n- 原始记录 %s", literal(path))
	line("- 重读耗时 %s", time.Since(started).Round(time.Millisecond))
	if selection.PID == 0 && selection.Installer != "" && filepath.Base(selection.Installer) == selection.Installer {
		line("- 以首个相同文件名的进程为起点。同名进程可能影响关联结果。")
	}
	writeTraceSummary(line, &finding)
	reportPath := filepath.Join(dir, "report.md")
	if err := os.WriteFile(reportPath, []byte(report.String()), 0600); err != nil {
		return err
	}
	fmt.Println(reportPath)
	if finding.Issue != "" {
		return errors.New(finding.Issue)
	}
	return nil
}
