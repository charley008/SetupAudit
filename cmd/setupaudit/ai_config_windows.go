package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	aiDeepSeek   = "DeepSeek"
	aiOpenAI     = "OpenAI"
	aiCompatible = "OpenAI 兼容服务"
)

type aiConfig struct {
	Provider      string `json:"provider"`
	Endpoint      string `json:"endpoint"`
	Model         string `json:"model"`
	ContextTokens int    `json:"context_tokens"`
	Batches       int    `json:"batches"`
	ProxyEnabled  bool   `json:"proxy_enabled"`
	Key           string `json:"-"`
	ProxyURL      string `json:"-"`
}

func aiPreset(provider string) aiConfig {
	switch provider {
	case aiOpenAI:
		return aiConfig{Provider: provider, Endpoint: "https://api.openai.com/v1", Model: "gpt-4.1-mini", ContextTokens: 1000000}
	case aiCompatible:
		return aiConfig{Provider: provider, ContextTokens: 128000}
	default:
		return aiConfig{Provider: aiDeepSeek, Endpoint: "https://api.deepseek.com", Model: deepSeekModel, ContextTokens: 1000000}
	}
}

func (config aiConfig) normalize() (aiConfig, error) {
	config, err := config.normalizeConnection()
	if err != nil {
		return config, err
	}
	config.Model = strings.TrimSpace(config.Model)
	if config.Model == "" || strings.ContainsAny(config.Model, "\r\n") {
		return config, errors.New("请选择模型或填写自定义模型 ID")
	}
	if config.ContextTokens < 8192 || config.ContextTokens > 10000000 {
		return config, errors.New("上下文请填写 8192 至 10000000 Token")
	}
	if config.Batches < 0 || config.Batches > 1000 {
		return config, errors.New("分析批次请填写 0 至 1000，0 为自动")
	}
	return config, nil
}

func (config aiConfig) normalizeConnection() (aiConfig, error) {
	switch config.Provider {
	case aiDeepSeek, aiOpenAI, aiCompatible:
	default:
		return config, errors.New("请选择 AI 服务商")
	}
	config.Key = strings.TrimSpace(config.Key)
	config.ProxyURL = strings.TrimSpace(config.ProxyURL)
	address, err := url.Parse(strings.TrimSpace(config.Endpoint))
	if err != nil || address.Hostname() == "" || (address.Scheme != "https" && address.Scheme != "http") || address.User != nil || address.Fragment != "" {
		return config, errors.New("请填写有效的 HTTP 或 HTTPS API 地址")
	}
	address.Path = strings.TrimRight(address.Path, "/")
	if !strings.HasSuffix(address.Path, "/chat/completions") {
		address.Path += "/chat/completions"
	}
	config.Endpoint = address.String()
	if config.ProxyEnabled {
		parsed, err := url.Parse(config.ProxyURL)
		if err != nil || parsed.Hostname() == "" || (parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.Fragment != "" {
			return config, errors.New("请填写有效的代理地址")
		}
		switch parsed.Scheme {
		case "http", "https", "socks5", "socks5h":
		default:
			return config, errors.New("代理类型支持 HTTP、HTTPS 和 SOCKS5")
		}
	}
	return config, nil
}

func (config aiConfig) client() (reportAI, error) {
	config, err := config.normalize()
	if err != nil {
		return reportAI{}, err
	}
	if config.Key == "" && config.Provider != aiCompatible {
		return reportAI{}, errors.New("请先在「AI 设置」填写 API Key 并保存")
	}
	return reportAI{
		client:   config.httpClient(4 * time.Minute),
		endpoint: config.Endpoint, key: config.Key, provider: config.Provider, model: config.Model, contextTokens: config.ContextTokens, requestedBatches: config.Batches,
	}, nil
}

func (config aiConfig) httpClient(timeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	if config.ProxyEnabled {
		proxy, _ := url.Parse(config.ProxyURL)
		transport.Proxy = http.ProxyURL(proxy)
	}
	return &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

type aiConfigFile struct {
	aiConfig
	Credentials []byte `json:"credentials,omitempty"`
}

func aiConfigPath() (string, error) {
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		return "", errors.New("无法定位 Windows 本地应用设置目录")
	}
	path := filepath.Join(local, "SetupAudit", "ai-settings.json")
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		legacy := filepath.Join(local, "reviewsetup", "ai-settings.json")
		if info, err := os.Stat(legacy); err == nil && info.Mode().IsRegular() {
			return legacy, nil
		}
	}
	return path, nil
}

func loadAIConfig(path string) (aiConfig, error) {
	preset := aiPreset(aiDeepSeek)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		preset.Key = os.Getenv("DEEPSEEK_API_KEY")
		return preset, nil
	}
	if err != nil {
		return preset, err
	}
	var file aiConfigFile
	if err := json.Unmarshal(data, &file); err != nil {
		return preset, err
	}
	if len(file.Credentials) != 0 {
		raw, err := cryptAISettings(file.Credentials, false)
		if err != nil {
			return file.aiConfig, fmt.Errorf("无法解密本地 AI 凭据：%w", err)
		}
		defer clear(raw)
		var secrets struct{ Key, ProxyURL string }
		if err := json.Unmarshal(raw, &secrets); err != nil {
			return file.aiConfig, err
		}
		file.Key, file.ProxyURL = secrets.Key, secrets.ProxyURL
	}
	return file.aiConfig.normalize()
}

func saveAIConfig(path string, config aiConfig) error {
	record := aiConfigFile{aiConfig: config}
	if config.Key != "" || config.ProxyURL != "" {
		raw, err := json.Marshal(struct{ Key, ProxyURL string }{config.Key, config.ProxyURL})
		if err != nil {
			return err
		}
		defer clear(raw)
		record.Credentials, err = cryptAISettings(raw, true)
		if err != nil {
			return fmt.Errorf("无法加密本地 AI 凭据：%w", err)
		}
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, "settings-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := errors.Join(json.NewEncoder(file).Encode(record), file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func cryptAISettings(data []byte, protect bool) ([]byte, error) {
	from := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var to windows.DataBlob
	var err error
	if protect {
		err = windows.CryptProtectData(&from, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &to)
	} else {
		err = windows.CryptUnprotectData(&from, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &to)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(uintptr(unsafe.Pointer(to.Data))))
	result := unsafe.Slice(to.Data, to.Size)
	defer clear(result)
	return append([]byte(nil), result...), nil
}
