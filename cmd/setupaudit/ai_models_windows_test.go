package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

func TestAIModelDiscoveryUsesConfiguredEndpointAndKey(t *testing.T) {
	for _, test := range []struct{ path, expected string }{
		{"", "/models"}, {"/v1", "/v1/models"}, {"/compatible/v1/chat/completions?api-version=example", "/compatible/v1/models?api-version=example"},
	} {
		t.Run(test.expected, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RequestURI() != test.expected || r.Header.Get("Authorization") != "Bearer test-key" {
					t.Errorf("unexpected model request: %s %s", r.Method, r.URL.RequestURI())
				}
				fmt.Fprint(w, `{"data":[{"id":"second"},{"id":"first","context_window":1048576,"input_modalities":["text","image"],"output_modalities":["text"]},{"id":"second"},{"id":"image","output_modalities":["image"]}]}`)
			}))
			defer server.Close()
			config := aiConfig{Provider: aiDeepSeek, Key: "test-key", Endpoint: server.URL + test.path}
			models, err := config.listModels(context.Background())
			if err != nil || !reflect.DeepEqual(models, []aiModel{{"first", 1048576}, {"second", 0}}) {
				t.Fatalf("models=%+v err=%v", models, err)
			}
		})
	}
}

func TestAIModelDiscoveryAllowsKeylessCompatibleServices(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("unexpected credentials")
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	config := aiConfig{Provider: aiCompatible, Endpoint: server.URL}
	if _, err := config.listModels(context.Background()); err == nil || err.Error() != "无法读取模型列表（HTTP 404）" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestAISettingsShowsDiscoveredModelsAndAppliesContext(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"data":[{"id":"alpha","context_window":1048576},{"id":"beta","context_window":32000}]}`)
	}))
	defer server.Close()
	config := aiPreset(aiCompatible)
	config.Endpoint, config.Model = server.URL, "alpha"
	var saved aiConfig
	view := ui.NewTester(func() {
		aiSettingsView(config, "", s.Of(s.Width(s.Fill), s.Gap(6)), func(value aiConfig) error {
			saved = value
			return nil
		}, func() {})
	}, 860, 850)
	modelsLoaded := false
	for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); {
		view.Frame()
		if _, modelsLoaded = view.Find("接口公布的上下文 1048576 Token"); modelsLoaded {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !modelsLoaded {
		t.Fatal("the settings did not load the model list automatically")
	}
	for _, label := range []string{"模型", "beta", "保存设置"} {
		if err := view.Click(label); err != nil {
			t.Fatal(err)
		}
		view.Frame()
	}
	if saved.Model != "beta" || saved.ContextTokens != 32000 {
		t.Fatalf("saved model=%q context=%d", saved.Model, saved.ContextTokens)
	}
	for _, label := range []string{"模型", "自定义模型…", "保存设置"} {
		if err := view.Click(label); err != nil {
			t.Fatal(err)
		}
		view.Frame()
	}
	if saved.Model != "alpha" {
		t.Fatalf("saved custom model=%q", saved.Model)
	}
}
