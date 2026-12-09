package main

import "testing"

func TestDisplayLanguagePreference(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	if loadDisplayLanguage("") {
		t.Fatal("the default language should be Chinese")
	}
	if err := saveDisplayLanguage("en"); err != nil {
		t.Fatal(err)
	}
	if !loadDisplayLanguage("") || loadDisplayLanguage("zh") {
		t.Fatal("the command-line choice should override the stored language")
	}
	original := displayEnglish
	t.Cleanup(func() { displayEnglish = original })
	displayEnglish = true
	if got := displayText("安装结束，生成报告"); got != "Finish installation and generate report" {
		t.Fatalf("unexpected English text: %q", got)
	}
}
