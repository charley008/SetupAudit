package text

import "testing"

func TestDisplayLanguagePreference(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	if LoadLanguage("") {
		t.Fatal("the default language should be Chinese")
	}
	if err := SaveLanguage("en"); err != nil {
		t.Fatal(err)
	}
	if !LoadLanguage("") || LoadLanguage("zh") {
		t.Fatal("the command-line choice should override the stored language")
	}
	original := English
	t.Cleanup(func() { English = original })
	English = true
	if got := Display("安装结束，生成报告"); got != "Finish installation and generate report" {
		t.Fatalf("unexpected English text: %q", got)
	}
}
