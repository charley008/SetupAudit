package text

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

var English bool

func Display(text string) string {
	if English {
		if translation, ok := englishUI[text]; ok {
			return translation
		}
	}
	return text
}

func displayLanguagePath() (string, error) {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		return "", errors.New("LOCALAPPDATA is unavailable")
	}
	return filepath.Join(base, "SetupAudit", "language.txt"), nil
}

func LoadLanguage(override string) bool {
	if override != "" {
		return strings.EqualFold(override, "en")
	}
	path, err := displayLanguagePath()
	if err != nil {
		return false
	}
	data, err := os.ReadFile(path)
	return err == nil && strings.EqualFold(strings.TrimSpace(string(data)), "en")
}

func SaveLanguage(language string) error {
	path, err := displayLanguagePath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(language+"\n"), 0600)
}
