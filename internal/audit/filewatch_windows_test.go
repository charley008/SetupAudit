package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileWatcherFindsImmediatelyDeletedFile(t *testing.T) {
	root := t.TempDir()
	stop := watchTempFiles(root, "")
	file := filepath.Join(root, "短暂 文件.txt")
	if err := os.WriteFile(file, []byte("test"), 0600); err != nil {
		stop()
		t.Fatal(err)
	}
	if err := os.Remove(file); err != nil {
		stop()
		t.Fatal(err)
	}
	result := stop()
	if result.issue != nil {
		t.Fatal(result.issue)
	}
	if result.vanished[strings.ToLower(file)] != file {
		t.Fatalf("expected create and remove notifications for %s, got %v", file, result.vanished)
	}
}
