package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestAIRequestsRespectManualBatchesAndAutomaticFallback(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		manual, wantCalls, wantBatches int
		rejectFirst, wantError         bool
	}{
		{"small automatic", 0, 1, 1, false, false},
		{"manual two", 2, 2, 2, false, false},
		{"manual three", 3, 3, 3, false, false},
		{"manual single over limit", 1, 1, 0, true, true},
		{"automatic fallback", 0, 3, 2, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 1 && tc.rejectFirst {
					w.WriteHeader(http.StatusBadRequest)
					fmt.Fprint(w, "{\"error\":{\"code\":\"context_length_exceeded\"}}")
					return
				}
				var request map[string]json.RawMessage
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Error(err)
				}
				if string(request["model"]) != "\"custom-model\"" || request["thinking"] != nil || request["max_completion_tokens"] == nil {
					t.Errorf("unexpected provider request: %s", request["model"])
				}
				fmt.Fprint(w, "{\"choices\":[{\"finish_reason\":\"stop\",\"message\":{\"content\":\"## 风险判断\"}}]}")
			}))
			defer server.Close()
			client := reportAI{client: server.Client(), endpoint: server.URL, provider: aiOpenAI, model: "custom-model", contextTokens: 1000000, requestedBatches: tc.manual}
			_, count, err := client.analyzeEvidence(context.Background(), []string{"a", "b", "c", "d", "e", "f"}, func(string) {})
			if (err != nil) != tc.wantError || int(calls.Load()) != tc.wantCalls || count != tc.wantBatches {
				t.Fatalf("calls=%d batches=%d err=%v", calls.Load(), count, err)
			}
		})
	}
}

func TestAIConfigUsesEncryptedCredentialsAndExplicitProxy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ai-settings.json")
	config := aiPreset(aiDeepSeek)
	config.Key, config.ProxyURL = "test-key-secret", "socks5://testuser:testpassword@127.0.0.1:1080"
	config.Batches = 3
	if err := saveAIConfig(path, config); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(contents), config.Key) || strings.Contains(string(contents), "testpassword") {
		t.Fatalf("settings did not protect credentials: %v", err)
	}
	loaded, err := loadAIConfig(path)
	if err != nil || loaded.Key != config.Key || loaded.ProxyURL != config.ProxyURL || loaded.Batches != 3 || loaded.Endpoint != config.Endpoint+"/chat/completions" {
		t.Fatalf("settings did not round trip: %v", err)
	}
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:12345")
	for _, useProxy := range []bool{false, true} {
		loaded.ProxyEnabled = useProxy
		client, err := loaded.client()
		if err != nil {
			t.Fatal(err)
		}
		transport := client.client.Transport.(*http.Transport)
		if (transport.Proxy != nil) != useProxy {
			t.Fatalf("proxy mode = %v, expected %v", transport.Proxy != nil, useProxy)
		}
		if useProxy {
			request, _ := http.NewRequest(http.MethodPost, client.endpoint, nil)
			got, err := transport.Proxy(request)
			if err != nil || got.String() != config.ProxyURL {
				t.Fatal("configured proxy did not reach HTTP transport")
			}
		}
	}
}

func TestAIGenerateSubmitsOnlyTheTwoReportsAndPreservesExistingResults(t *testing.T) {
	dir := t.TempDir()
	reportPath := filepath.Join(dir, "report.md")
	const markdown = "## 服务与驱动注册表\n- ReportService\n"
	const structured = `{"startup_config":{"fixture":"JSON_ONLY_STARTUP"}}`
	for file, data := range map[string]string{
		"report.md":            markdown,
		"findings.json":        structured,
		"details.md":           "LOCAL_DETAILS",
		"etw-timeline.csv":     "LOCAL_ETW_CSV",
		"procmon-registry.csv": "LOCAL_PROCMON_CSV",
		"installation.etl":     "LOCAL_ETL",
		"procmon.pml":          "LOCAL_PML",
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var scenario atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch scenario.Load() {
		case 1:
			w.WriteHeader(http.StatusUnauthorized)
			return
		case 2:
			fmt.Fprint(w, `{"choices":[{"finish_reason":"length","message":{"content":"## 截断的报告"}}],"usage":{"prompt_tokens":100,"completion_tokens":4500}}`)
			return
		}
		var request struct{ Messages []struct{ Content string } }
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil || len(request.Messages) != 2 {
			t.Error("missing completion input")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		payload := request.Messages[1].Content
		if payload != "# 输入文件 report.md\n"+markdown+"\n\n# 输入文件 findings.json\n"+structured {
			t.Error("request data must match report.md and findings.json")
		}
		for _, topic := range []string{"计划任务", "安装范围", "AppData\\Local\\Programs", "HKLM 下的 Run 项", "实际运行",
			"避免复述", "| 装了什么 | 对我有什么影响 | 要不要留意 |", "表格省略完整路径",
			"这个 Windows 账号的设置", "整台电脑的设置", "默认打开方式"} {
			if !strings.Contains(request.Messages[0].Content, topic) {
				t.Errorf("risk-analysis prompt missing %q", topic)
			}
		}
		fmt.Fprint(w, "{\"choices\":[{\"finish_reason\":\"stop\",\"message\":{\"content\":\"## 风险判断\"}}]}")
	}))
	defer server.Close()
	client := reportAI{client: server.Client(), endpoint: server.URL, provider: aiDeepSeek, model: deepSeekModel, contextTokens: 1000000}
	path, err := client.generate(context.Background(), reportPath, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(before), "[findings.json](findings.json)") || !strings.Contains(string(before), "提交 1 批") {
		t.Fatalf("unexpected report: %v", err)
	}
	scenario.Store(1)
	if _, err := client.generate(context.Background(), reportPath, func(string) {}); err == nil {
		t.Fatal("expected failed generation")
	}
	after, err := os.ReadFile(path)
	if err != nil || string(before) != string(after) {
		t.Fatal("failed generation replaced the existing report")
	}
	scenario.Store(2)
	client.requestedBatches = 1
	partial, err := client.generate(context.Background(), reportPath, func(string) {})
	if err == nil || filepath.Base(partial) != aiPartialReportName || !strings.Contains(err.Error(), "输出 4500 Token") {
		t.Fatalf("partial=%q err=%v", partial, err)
	}
	contents, err := os.ReadFile(partial)
	if err != nil || !strings.Contains(string(contents), "截断的报告") || !strings.Contains(string(contents), "尚未完成") {
		t.Fatalf("partial report did not retain the model output: %v", err)
	}
	after, err = os.ReadFile(path)
	if err != nil || string(before) != string(after) {
		t.Fatal("truncated generation replaced the existing report")
	}
}

func TestAICompletionContinuesAfterOutputLength(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Messages  []aiMessage
			MaxTokens int `json:"max_tokens"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		if request.MaxTokens != 4500 {
			t.Errorf("output limit=%d", request.MaxTokens)
		}
		switch calls.Add(1) {
		case 1:
			fmt.Fprint(w, `{"choices":[{"finish_reason":"length","message":{"content":"## 安装链路\n第一段"}}],"usage":{"prompt_tokens":40000,"completion_tokens":4500}}`)
		case 2:
			if len(request.Messages) != 4 || request.Messages[2].Role != "assistant" || !strings.Contains(request.Messages[2].Content, "第一段") {
				t.Error("continuation did not carry the partial answer")
			}
			fmt.Fprint(w, `{"choices":[{"finish_reason":"stop","message":{"content":"\n## 结论\n第二段"}}]}`)
		default:
			t.Error("unexpected extra request")
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	client := reportAI{client: server.Client(), endpoint: server.URL, provider: aiDeepSeek, model: deepSeekModel, contextTokens: 1000000}
	text, count, err := client.analyzeEvidence(context.Background(), []string{"fixture evidence"}, func(string) {})
	if err != nil || count != 1 || text != "## 安装链路\n第一段\n## 结论\n第二段" || calls.Load() != 2 {
		t.Fatalf("text=%q count=%d calls=%d err=%v", text, count, calls.Load(), err)
	}
}

func TestAIGenerateSupportsStandaloneMarkdown(t *testing.T) {
	dir := t.TempDir()
	report := filepath.Join(dir, "report.md")
	const source = "## 服务与驱动注册表\n- StandaloneService\n"
	if err := os.WriteFile(report, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct{ Messages []aiMessage }
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil || len(request.Messages) != 2 {
			t.Error("invalid request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if request.Messages[1].Content != "# 输入文件 report.md\n"+source {
			t.Error("the standalone request should contain only its Markdown")
		}
		fmt.Fprint(w, `{"choices":[{"finish_reason":"stop","message":{"content":"## 风险判断"}}]}`)
	}))
	defer server.Close()
	client := reportAI{client: server.Client(), endpoint: server.URL, provider: aiDeepSeek, model: deepSeekModel, contextTokens: 1000000}
	path, err := client.generate(context.Background(), report, func(string) {})
	if err != nil || filepath.Base(path) != aiReportName {
		t.Fatalf("report=%q err=%v", path, err)
	}
}
