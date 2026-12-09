//go:build etltool

package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"strings"

	"setup-audit/internal/audit"
)

func runETLTool() {
	version := flag.Bool("version", false, "show program version")
	path := flag.String("etl", "", "ETL path")
	installer := flag.String("installer", "", "installer full path or image filename")
	pid := flag.Uint64("pid", 0, "installer process ID in the original recording")
	flag.Parse()
	if *version {
		fmt.Println(audit.AppName + " ETL " + appVersion)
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
	err := audit.ReplayETL(*path, *installer, *pid)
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
