package ai

import (
	"context"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	uitext "setup-audit/internal/text"
)

const unselectedAIModel = "请选择模型"
const customAIModel = "自定义模型…"

func SettingsView(config Config, loadIssue string, style s.Attr, save func(Config) error, closeView func()) {
	ctx := ui.Current()
	noModelLabel, customModelLabel := uitext.Display(unselectedAIModel), uitext.Display(customAIModel)
	provider := ui.NewSignal(config.Provider)
	endpoint := ui.NewSignal(config.Endpoint)
	model := ui.NewSignal(config.Model)
	if config.Model == "" {
		model.Set(noModelLabel)
	}
	custom := ui.NewSignal(config.Model)
	models := ui.NewSignal(new([]Model))
	modelStatus := ui.NewSignal("")
	key := ui.NewSignal(config.Key)
	contextSize := ui.NewSignal(strconv.Itoa(config.ContextTokens))
	batches := ui.NewSignal(strconv.Itoa(config.Batches))
	proxy := ui.NewSignal(config.ProxyEnabled)
	proxyURL := ui.NewSignal(config.ProxyURL)
	status := ui.NewSignal(loadIssue)
	connection := func() Config {
		return Config{Provider: provider.Get(), Endpoint: strings.TrimSpace(endpoint.Get()), Key: strings.TrimSpace(key.Get()),
			ProxyEnabled: proxy.Get(), ProxyURL: strings.TrimSpace(proxyURL.Get())}
	}
	var cancelModels context.CancelFunc
	ui.OnCleanup(func() {
		if cancelModels != nil {
			cancelModels()
		}
	})
	accepted, _ := config.NormalizeConnection()
	refreshModels := func(draft Config, manual bool) {
		if cancelModels != nil {
			cancelModels()
		}
		models.Set(new([]Model))
		if draft.Endpoint == "" {
			modelStatus.Set(uitext.Display("填写 API 地址后可读取模型列表"))
			return
		}
		if draft.Key == "" && draft.Provider != Compatible {
			modelStatus.Set(uitext.Display("填写 API Key 后会读取模型列表"))
			return
		}
		draft, err := draft.NormalizeConnection()
		if err != nil {
			modelStatus.Set(err.Error())
			return
		}
		preset, _ := Preset(draft.Provider).NormalizeConnection()
		savedConnection := draft.Provider == accepted.Provider && draft.Endpoint == accepted.Endpoint &&
			draft.ProxyEnabled == accepted.ProxyEnabled && (!draft.ProxyEnabled || draft.ProxyURL == accepted.ProxyURL)
		presetWithNewKey := draft.Endpoint == preset.Endpoint && !draft.ProxyEnabled && draft.Key != config.Key
		if manual {
			accepted = draft
		} else if !savedConnection && !presetWithNewKey {
			modelStatus.Set(uitext.Display("地址或代理已更改，点击「刷新模型」读取列表"))
			return
		}
		request, cancel := context.WithCancel(context.Background())
		cancelModels = cancel
		modelStatus.Set(uitext.Display("正在读取模型列表…"))
		go func() {
			if !manual {
				timer := time.NewTimer(650 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-request.Done():
					return
				case <-timer.C:
				}
			}
			entries, err := draft.ListModels(request)
			ctx.Post(func() {
				if request.Err() != nil {
					return
				}
				cancel()
				if err != nil {
					modelStatus.Set(err.Error())
					return
				}
				models.Set(&entries)
				modelStatus.Set("")
				picked := model.Peek()
				if picked == customModelLabel {
					return
				}
				for _, entry := range entries {
					if entry.ID == picked {
						return
					}
				}
				if picked != noModelLabel {
					custom.Set(picked)
					model.Set(customModelLabel)
					return
				}
				for _, entry := range entries {
					if entry.ID == preset.Model {
						model.Set(entry.ID)
						return
					}
				}
				model.Set(entries[0].ID)
			})
		}()
	}
	ui.Watch(connection, func(draft, _ Config) { refreshModels(draft, false) })
	ui.Watch(model.Get, func(picked, previous string) {
		if previous == "" || picked == customModelLabel {
			return
		}
		for _, entry := range *models.Peek() {
			if entry.ID == picked && entry.ContextWindow >= 8192 && entry.ContextWindow <= 10000000 {
				contextSize.Set(strconv.Itoa(entry.ContextWindow))
				return
			}
		}
	})
	ui.Column().Style(style).Children(func() {
		ui.Text(uitext.Display("AI 设置")).Style(s.FontSize(23), s.FontWeight(s.Bold))
		ui.Text(uitext.Display("服务商"))
		ui.Row().Style(s.Gap(8), s.Wrap(true)).Children(func() {
			for _, name := range []string{DeepSeek, OpenAI, Compatible} {
				ui.Button(uitext.Display(name)).Disabled(func() bool { return name == provider.Get() }).OnClick(func() {
					preset := Preset(name)
					provider.Set(name)
					endpoint.Set(preset.Endpoint)
					model.Set(noModelLabel)
					custom.Set("")
					contextSize.Set(strconv.Itoa(preset.ContextTokens))
					key.Set("")
				})
			}
		})
		ui.Text(uitext.Display("API 地址"))
		ui.TextInput(endpoint).Placeholder(uitext.Display("基础地址或完整 Chat Completions 地址")).Label(uitext.Display("API 地址")).Style(s.Width(s.Fill))
		ui.Text("API Key")
		ui.TextInput(key).Password(true).Label("API Key").Style(s.Width(s.Fill))
		ui.Text(uitext.Display("模型"))
		ui.Row().Style(s.Gap(8), s.Wrap(true)).Children(func() {
			ui.Select(model, func() []string {
				entries := *models.Get()
				options := make([]string, 0, len(entries)+2)
				selected := model.Get()
				if selected != customModelLabel && selected != noModelLabel && len(entries) == 0 {
					options = append(options, selected)
				}
				for _, entry := range entries {
					options = append(options, entry.ID)
				}
				return append(options, customModelLabel)
			}).Label(uitext.Display("模型")).Style(s.Grow(1))
			ui.Button(uitext.Display("刷新模型")).OnClick(func() { refreshModels(connection(), true) })
		})
		ui.Show(func() bool { return model.Get() == customModelLabel }, func() {
			ui.TextInput(custom).Placeholder(uitext.Display("输入接口接受的模型 ID")).Label(uitext.Display("自定义模型 ID")).Style(s.Width(s.Fill))
		})
		ui.Show(func() bool { return modelStatus.Get() != "" }, func() {
			ui.Text(modelStatus).Style(s.Width(s.Fill), s.FontSize(12)).Role(ui.RoleStatus)
		})
		ui.Text(uitext.Display("上下文长度（Token）"))
		ui.Show(func() bool {
			for _, entry := range *models.Get() {
				if model.Get() == entry.ID && entry.ContextWindow > 0 {
					return true
				}
			}
			return false
		}, func() {
			ui.Text(func() string {
				for _, entry := range *models.Get() {
					if model.Get() == entry.ID {
						return uitext.Display("接口公布的上下文 ") + strconv.Itoa(entry.ContextWindow) + " Token"
					}
				}
				return ""
			}).Style(s.FontSize(12))
		})
		ui.Row().Style(s.Gap(8), s.Wrap(true)).Children(func() {
			ui.TextInput(contextSize).Label(uitext.Display("上下文长度")).Style(s.Width(130))
			for _, preset := range []struct{ title, size string }{{"32K", "32000"}, {"128K", "128000"}, {"1M", "1000000"}} {
				ui.Button(preset.title).OnClick(func() { contextSize.Set(preset.size) })
			}
		})
		ui.Text(uitext.Display("分析批次"))
		ui.TextInput(batches).Label(uitext.Display("分析批次")).Style(s.Width(130))
		ui.Text(uitext.Display("0 自动。设为 1 只请求一次。多批分析会在最后一批生成报告。")).Style(s.Width(s.Fill), s.FontSize(12))
		ui.Switch(proxy, uitext.Display("使用代理"))
		ui.Show(proxy, func() {
			ui.TextInput(proxyURL).Password(true).Placeholder(uitext.Display("http://127.0.0.1:7890 或 socks5://127.0.0.1:1080")).Label(uitext.Display("代理地址")).Style(s.Width(s.Fill))
		})
		ui.Text(status).Style(s.Width(s.Fill)).Role(ui.RoleStatus)
		ui.Row().Style(s.Gap(8)).Children(func() {
			ui.PrimaryButton(uitext.Display("保存设置")).OnClick(func() {
				contextTokens, contextErr := strconv.Atoi(strings.TrimSpace(contextSize.Get()))
				count, batchErr := strconv.Atoi(strings.TrimSpace(batches.Get()))
				if contextErr != nil || batchErr != nil {
					status.Set(uitext.Display("上下文长度和分析批次请填写整数"))
					return
				}
				id := model.Get()
				if id == noModelLabel {
					status.Set(uitext.Display("请选择模型或填写自定义模型 ID"))
					return
				}
				if id == customModelLabel {
					id = strings.TrimSpace(custom.Get())
					if id == "" {
						status.Set(uitext.Display("请填写自定义模型 ID"))
						return
					}
				}
				err := save(Config{
					Provider: provider.Get(), Endpoint: endpoint.Get(), Model: id, Key: key.Get(),
					ContextTokens: contextTokens, Batches: count, ProxyEnabled: proxy.Get(), ProxyURL: proxyURL.Get(),
				})
				if err != nil {
					status.Set(err.Error())
					return
				}
				closeView()
			})
			ui.Button(uitext.Display("返回")).OnClick(closeView)
		})
	})
}
