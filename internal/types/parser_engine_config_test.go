package types

import (
	"encoding/json"
	"testing"
)

func TestParserEngineConfigResolveChatParserEngine(t *testing.T) {
	config := &ParserEngineConfig{ChatParserEngineRules: []ParserEngineRule{
		{FileTypes: []string{"pdf", ".docx"}, Engine: "mineru"},
		{FileTypes: []string{"xlsx"}, Engine: "markitdown"},
	}}
	for input, expected := range map[string]string{
		"PDF": "mineru", ".docx": "mineru", "xlsx": "markitdown",
		"txt": "", "pptx": "markitdown", ".PPT": "markitdown",
	} {
		if actual := config.ResolveChatParserEngine(input); actual != expected {
			t.Fatalf("ResolveChatParserEngine(%q) = %q, want %q", input, actual, expected)
		}
	}
	var nilConfig *ParserEngineConfig
	if actual := nilConfig.ResolveChatParserEngine("pdf"); actual != "" {
		t.Fatalf("nil config resolved %q", actual)
	}
	if actual := nilConfig.ResolveChatParserEngine("pptx"); actual != "markitdown" {
		t.Fatalf("nil config pptx resolved %q, want markitdown", actual)
	}
}

func TestParserEngineConfigPaddleOCRVLCloudBaseURL(t *testing.T) {
	raw := `{"paddleocr_vl_cloud_base_url":"http://127.0.0.1:43210/api/v2/ocr/jobs","paddleocr_vl_cloud_token":"tok","paddleocr_vl_cloud_model":"PaddleOCR-VL-1.6"}`
	var cfg ParserEngineConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if cfg.PaddleOCRVLCloudBaseURL != "http://127.0.0.1:43210/api/v2/ocr/jobs" {
		t.Fatalf("unexpected base url: %q", cfg.PaddleOCRVLCloudBaseURL)
	}
	overrides := cfg.ToOverridesMap()
	if overrides["paddleocr_vl_cloud_base_url"] != "http://127.0.0.1:43210/api/v2/ocr/jobs" {
		t.Fatalf("missing paddleocr_vl_cloud_base_url override: %v", overrides)
	}
	if overrides["paddleocr_vl_cloud_token"] != "tok" || overrides["paddleocr_vl_cloud_model"] != "PaddleOCR-VL-1.6" {
		t.Fatalf("unexpected overrides: %v", overrides)
	}
}
