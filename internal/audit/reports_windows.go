package audit

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type reportArchive struct {
	Group      string        `json:"group"`
	Package    string        `json:"package"`
	Collector  string        `json:"collector"`
	Processing time.Duration `json:"processing_ns"`
}

var methodArchives = []struct {
	id, label string
	files     []string
}{
	{"autorunsc", "Autorunsc", []string{"before.csv", "after.csv", "before.stderr.txt", "after.stderr.txt"}},
	{"etw", "ETW / WPR", []string{"installation.etl", "etw-timeline.csv", "etw-selection.json", "SetupAudit.wprp", "wpr-start.log", "wpr-stop.log", "wpr-cancel.log", "etw-decode.log"}},
	{"procmon", "Procmon", []string{"procmon.pml", "procmon-registry.csv", "procmon-capture.pmc", "procmon-export.tmp.csv"}},
}

func archiveCaptureReports(staging, hour string, findings Findings, elapsed map[string]time.Duration) (string, error) {
	root := filepath.Dir(staging)
	var group, suffix string
	for number := 1; ; number++ {
		suffix = ""
		if number > 1 {
			suffix = fmt.Sprintf("_%02d", number)
		}
		group = hour + suffix
		lock := filepath.Join(root, ".archiving-"+group)
		if err := os.Mkdir(lock, 0700); errors.Is(err, os.ErrExist) {
			continue
		} else if err != nil {
			return "", err
		}
		available := true
		for _, method := range methodArchives {
			path := filepath.Join(root, hour+"_"+method.id+suffix)
			if _, err := os.Lstat(path); err == nil {
				available = false
				break
			} else if !errors.Is(err, os.ErrNotExist) {
				_ = os.Remove(lock)
				return "", err
			}
		}
		if available {
			defer os.Remove(lock)
			break
		}
		_ = os.Remove(lock)
	}

	var staged, published []string
	for _, method := range methodArchives {
		m := CaptureMethods{
			Autorunsc: method.id == "autorunsc" && findings.Methods.Autorunsc,
			ETW:       method.id == "etw" && findings.Methods.ETW,
			Procmon:   method.id == "procmon" && findings.Methods.Procmon,
		}
		if len(m.names()) == 0 {
			continue
		}
		f := findings
		f.Methods = &m
		f.Archive = &reportArchive{group, f.Package.Name, method.id, elapsed[method.id]}
		if !m.Autorunsc {
			f.Version, f.AutorunscIssue, f.Diff, f.RiskSignals = "", "", Diff{}, nil
		}
		if !m.ETW {
			f.Trace = nil
		}
		if !m.Procmon {
			f.Procmon = nil
		}
		name := hour + "_" + method.id + suffix
		dir := filepath.Join(staging, name)
		if err := os.Mkdir(dir, 0700); err != nil {
			return "", err
		}
		for _, file := range method.files {
			source := filepath.Join(staging, file)
			if _, err := os.Stat(source); errors.Is(err, os.ErrNotExist) {
				continue
			} else if err != nil {
				return "", err
			}
			if err := os.Rename(source, filepath.Join(dir, file)); err != nil {
				return "", err
			}
		}
		if err := writeReport(dir, f); err != nil {
			return "", err
		}
		staged = append(staged, name)
	}
	if len(staged) == 0 {
		return "", errors.New("没有可归档的采集报告")
	}
	for _, name := range staged {
		if err := os.Rename(filepath.Join(staging, name), filepath.Join(root, name)); err != nil {
			for _, moved := range published {
				err = errors.Join(err, os.Rename(filepath.Join(root, moved), filepath.Join(staging, moved)))
			}
			return "", err
		}
		published = append(published, name)
	}
	_ = os.Remove(staging)
	return filepath.Join(root, published[0], "report.md"), nil
}

func prepareReportRun(root, packageName string, started time.Time) (pending, stamp string, err error) {
	parent := filepath.Join(root, packageName)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return "", "", err
	}
	pending, err = os.MkdirTemp(parent, "pending-")
	return pending, started.Format("2006-01-02_15-04-05"), err
}

// Keep the final path readable and avoid overwriting another run in the same second.
func finishReportRun(pending, stamp string, failed bool) (string, error) {
	for attempt := 1; ; attempt++ {
		name := stamp
		if attempt > 1 {
			name += fmt.Sprintf("-%02d", attempt)
		}
		if failed {
			name += "-failed"
		}
		destination := filepath.Join(filepath.Dir(pending), name)
		if err := os.Rename(pending, destination); err != nil {
			if _, statErr := os.Stat(destination); statErr == nil {
				continue
			}
			return "", err
		}
		return destination, nil
	}
}
