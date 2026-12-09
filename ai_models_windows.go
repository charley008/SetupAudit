package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

type aiModel struct {
	ID            string `json:"id"`
	ContextWindow int    `json:"context_window"`
}

func (config aiConfig) listModels(ctx context.Context) ([]aiModel, error) {
	config, err := config.normalizeConnection()
	if err != nil {
		return nil, err
	}
	if config.Key == "" && config.Provider != aiCompatible {
		return nil, errors.New("填写 API Key 后可读取模型列表")
	}
	endpoint, err := url.Parse(config.Endpoint)
	if err != nil {
		return nil, err
	}
	endpoint.Path = strings.TrimSuffix(endpoint.Path, "/chat/completions") + "/models"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, err
	}
	if config.Key != "" {
		req.Header.Set("Authorization", "Bearer "+config.Key)
	}
	client := config.httpClient(15 * time.Second)
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("无法连接模型列表接口，请检查 API 地址和代理")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("无法读取模型列表（HTTP %d）", resp.StatusCode)
	}
	var list struct {
		Data []struct {
			aiModel
			InputModalities  []string `json:"input_modalities"`
			OutputModalities []string `json:"output_modalities"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&list); err != nil {
		return nil, errors.New("模型列表响应格式无效")
	}
	seen := make(map[string]bool)
	var models []aiModel
	for _, entry := range list.Data {
		id := strings.TrimSpace(entry.ID)
		if id == "" || strings.ContainsAny(id, "\r\n") || seen[id] {
			continue
		}
		if (len(entry.InputModalities) > 0 && !slices.Contains(entry.InputModalities, "text")) ||
			(len(entry.OutputModalities) > 0 && !slices.Contains(entry.OutputModalities, "text")) {
			continue
		}
		seen[id] = true
		models = append(models, aiModel{id, entry.ContextWindow})
	}
	slices.SortFunc(models, func(a, b aiModel) int { return strings.Compare(a.ID, b.ID) })
	if len(models) == 0 {
		return nil, errors.New("接口未返回可供选择的文本模型")
	}
	return models, nil
}
