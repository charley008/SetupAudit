package audit

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	uitext "setup-audit/internal/text"
)

type ReportHistoryEntry struct {
	Package, Time, Path, Methods string
	Group                        string
}

func ReportHistory(root string) []ReportHistoryEntry {
	var history []ReportHistoryEntry
	packages, _ := os.ReadDir(root)
	for _, pkg := range packages {
		if pkg.IsDir() {
			path := filepath.Join(root, pkg.Name(), "report.md")
			if archive := readReportArchive(path); archive != nil && ReportInputExists(path, "report.md") {
				history = append(history, ReportHistoryEntry{archive.Package, archive.Group, path, ArchivedCaptureMethods(path), filepath.Join(root, archive.Group)})
				continue
			}
		}
		if !pkg.IsDir() || (!strings.EqualFold(filepath.Ext(pkg.Name()), ".exe") && !strings.EqualFold(filepath.Ext(pkg.Name()), ".msi")) {
			continue
		}
		runs, _ := os.ReadDir(filepath.Join(root, pkg.Name()))
		for _, run := range slices.Backward(runs) {
			if !run.IsDir() || strings.HasPrefix(run.Name(), "pending-") || strings.HasSuffix(run.Name(), "-failed") {
				continue
			}
			path := filepath.Join(root, pkg.Name(), run.Name(), "report.md")
			if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
				history = append(history, ReportHistoryEntry{pkg.Name(), run.Name(), path, ArchivedCaptureMethods(path), filepath.Dir(path)})
			}
		}
	}
	slices.SortStableFunc(history, func(a, b ReportHistoryEntry) int { return strings.Compare(b.Time, a.Time) })
	return history
}

func readReportArchive(report string) *reportArchive {
	file, err := os.Open(filepath.Join(filepath.Dir(report), "findings.json"))
	if err != nil {
		return nil
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	if header, err := decoder.Token(); err == nil && header == json.Delim('{') {
		if key, err := decoder.Token(); err == nil && key == "archive" {
			var archive reportArchive
			if decoder.Decode(&archive) == nil && archive.Group != "" && archive.Collector != "" {
				return &archive
			}
		}
	}
	return nil
}

func ArchivedCaptureMethods(report string) string {
	if archive := readReportArchive(report); archive != nil {
		for _, method := range methodArchives {
			if method.id == archive.Collector {
				return method.label
			}
		}
	}
	// Current reports put the selected methods first. Read that one field
	// without loading the potentially large file details of each run.
	if file, err := os.Open(filepath.Join(filepath.Dir(report), "findings.json")); err == nil {
		defer file.Close()
		decoder := json.NewDecoder(file)
		if header, err := decoder.Token(); err == nil && header == json.Delim('{') {
			if key, err := decoder.Token(); err == nil && key == "methods" {
				var methods CaptureMethods
				if decoder.Decode(&methods) == nil && len(methods.names()) > 0 {
					return strings.Join(methods.names(), " · ")
				}
			}
		}
	}
	historical := CaptureMethods{
		Autorunsc: ReportInputExists(report, "before.csv"),
		ETW:       ReportInputExists(report, "installation.etl"),
		Procmon:   ReportInputExists(report, "procmon.pml"),
	}
	if names := historical.names(); len(names) != 0 {
		return strings.Join(names, " · ")
	}
	return uitext.Display("原生快照")
}

func LoadReport(path string) (Findings, error) {
	var report Findings
	if !strings.EqualFold(filepath.Base(path), "report.md") {
		return report, errors.New("请选择审计目录中的 report.md")
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(path), "findings.json"))
	if err != nil {
		return report, err
	}
	return report, json.Unmarshal(data, &report)
}

func ReportInputExists(report, name string) bool {
	info, err := os.Stat(filepath.Join(filepath.Dir(report), name))
	return err == nil && info.Mode().IsRegular()
}
