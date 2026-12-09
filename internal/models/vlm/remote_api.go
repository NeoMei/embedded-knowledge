package vlm

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"image"
	"image/color"
	_ "image/gif"
	"image/jpeg"
	"image/png"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Tencent/WeKnora/internal/logger"
	"github.com/Tencent/WeKnora/internal/models/chat"
	"github.com/Tencent/WeKnora/internal/models/imageprep"
	"github.com/Tencent/WeKnora/internal/types"
	_ "golang.org/x/image/bmp"
	xdraw "golang.org/x/image/draw"
	_ "golang.org/x/image/tiff"
	_ "golang.org/x/image/webp"
)

const (
	// defaultTimeout is the fallback HTTP timeout for a single VLM request.
	// Dense scanned-PDF OCR (full-page text + layout extraction) can take well
	// over a minute on slow endpoints, so this is intentionally generous and
	// can be raised further via VLM_HTTP_TIMEOUT_SECONDS.
	defaultTimeout = 180 * time.Second
	// defaultMaxToks is the fallback completion budget for a single VLM
	// request. Reasoning vision models spend part of it on hidden thinking
	// tokens, so a dense scanned page can stop at finish_reason=length; raise
	// it via VLM_MAX_TOKENS.
	defaultMaxToks = 5000
	defaultTemp = 0.1

	// Gateway-compatible vision image bounds (PNG/JPEG/GIF, 64..2048px, <=4MP).
	vlmMinDimension = 64
	vlmMaxDimension = 2048
	vlmMaxPixels    = 4_000_000
)

// vlmHTTPTimeout returns the HTTP client timeout for VLM requests, read from
// the VLM_HTTP_TIMEOUT_SECONDS env var when set (and positive), falling back to
// defaultTimeout otherwise. Shared by all OpenAI-compatible VLM backends.
func vlmHTTPTimeout() time.Duration {
	if v := strings.TrimSpace(os.Getenv("VLM_HTTP_TIMEOUT_SECONDS")); v != "" {
		if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
			return time.Duration(secs) * time.Second
		}
	}
	return defaultTimeout
}

// vlmMaxTokens returns the completion budget for a single VLM request, read
// from the VLM_MAX_TOKENS env var when set (and positive), falling back to
// defaultMaxToks otherwise. The budget covers thinking tokens as well, so a
// reasoning vision model can exhaust the default on a dense page and fail OCR
// with finish_reason=length; this makes the cap adjustable without a rebuild.
func vlmMaxTokens() int {
	if v := strings.TrimSpace(os.Getenv("VLM_MAX_TOKENS")); v != "" {
		if tokens, err := strconv.Atoi(v); err == nil && tokens > 0 {
			return tokens
		}
	}
	return defaultMaxToks
}

// RemoteAPIVLM implements VLM on top of the catalog-driven chat client: a
// vision call is a chat call whose user turn carries images, so the vendor
// dialect (max_tokens field, sampling restrictions, protocol) is resolved
// exactly like it is for chat models.
type RemoteAPIVLM struct {
	modelName   string
	modelID     string
	chat        chat.Chat
	temperature float64
}

// NewRemoteAPIVLM creates a remote-API backed VLM instance.
func NewRemoteAPIVLM(config *Config) (*RemoteAPIVLM, error) {
	if err := validateVLMBaseURL(config.BaseURL); err != nil {
		return nil, err
	}

	temp := float64(defaultTemp)
	extra := make(map[string]string, len(config.Extra))
	for k, v := range config.Extra {
		if s, ok := v.(string); ok {
			extra[k] = s
		}
	}
	if raw, ok := extra["temperature"]; ok {
		if f, err := strconv.ParseFloat(raw, 64); err == nil {
			temp = f
		}
	}

	client, err := chat.NewRemoteChat(&chat.ChatConfig{
		Source:        types.ModelSourceRemote,
		ModelType:     types.ModelTypeVLLM,
		BaseURL:       config.BaseURL,
		ModelName:     config.ModelName,
		APIKey:        config.APIKey,
		ModelID:       config.ModelID,
		Provider:      config.Provider,
		ExtraConfig:   extra,
		CustomHeaders: config.CustomHeaders,
		AppID:         config.AppID,
		AppSecret:     config.AppSecret,
		Spec:          config.Spec,
	})
	if err != nil {
		return nil, err
	}
	return &RemoteAPIVLM{
		modelName:   config.ModelName,
		modelID:     config.ModelID,
		chat:        client,
		temperature: temp,
	}, nil
}

// Predict sends images with a text prompt through the chat client.
func (v *RemoteAPIVLM) Predict(ctx context.Context, imgBytesList [][]byte, prompt string) (string, error) {
	return v.PredictWithOptions(ctx, imgBytesList, prompt, nil)
}

// PredictWithOptions sends the same request, carrying a per-call thinking
// switch into the chat client. The switch rides on Options.Thinking, which the
// protocol layer turns into whatever key this vendor uses, so a model that only
// understands chat_template_kwargs still gets that spelling rather than a
// bare enable_thinking the server would ignore.
func (v *RemoteAPIVLM) PredictWithOptions(
	ctx context.Context, imgBytesList [][]byte, prompt string, opts *PredictOptions,
) (string, error) {
	parts := []chat.MessageContentPart{{Type: "text", Text: prompt}}
	totalImageSize := 0
	for _, imgBytes := range imgBytesList {
		if len(imgBytes) == 0 {
			continue
		}
		// A grayscale, palette or CMYK image goes as RGB: a vision processor
		// that takes three channels fails on anything else (#5528).
		if img, err := imageprep.Prepare(imgBytes, imageprep.Limits{}); err == nil {
			imgBytes = img.Data
		}
		normalized, mimeType := normalizeImageForVLM(imgBytes)
		totalImageSize += len(normalized)
		dataURI := fmt.Sprintf("data:%s;base64,%s",
			mimeType, base64.StdEncoding.EncodeToString(normalized))
		parts = append(parts, chat.MessageContentPart{
			Type: "image_url", ImageURL: &chat.ImageURL{URL: dataURI},
		})
	}
	logger.Infof(ctx, "[VLM] Calling chat protocol, model=%s, numImages=%d, totalImageSize=%d",
		v.modelName, len(imgBytesList), totalImageSize)

	maxTokens := vlmMaxTokens()
	chatOpts := &chat.ChatOptions{
		Temperature: v.temperature,
		MaxTokens:   maxTokens,
	}
	// Only an explicit preference is forwarded. The protocol layer skips the
	// thinking fields entirely when nobody asked for a level, which is what
	// leaves an always-on reasoning model running as its vendor intends.
	if opts != nil && opts.Thinking != nil {
		chatOpts.Thinking = opts.Thinking
	}

	ctx, cancel := context.WithTimeout(ctx, vlmHTTPTimeout())
	defer cancel()
	resp, err := v.chat.Chat(ctx, []chat.Message{{Role: "user", MultiContent: parts}}, chatOpts)
	if err != nil {
		return "", fmt.Errorf("VLM request: %w", err)
	}
	content := resp.Content
	if resp.FinishReason == "length" {
		// Non-empty partial output is still incomplete and must not be indexed
		// as successful OCR. Returning an error also marks the model trace failed.
		return "", fmt.Errorf("%w at %d tokens (finish_reason=length)", ErrTruncatedCompletion, maxTokens)
	}
	if opts != nil && opts.RejectTruncated && resp.FinishReason == types.FinishReasonIncomplete {
		return "", fmt.Errorf("%w (finish_reason=%s)", ErrTruncatedCompletion, resp.FinishReason)
	}
	logger.Infof(ctx, "[VLM] response received, len=%d", len(content))
	return content, nil
}

func (v *RemoteAPIVLM) GetModelName() string { return v.modelName }
func (v *RemoteAPIVLM) GetModelID() string   { return v.modelID }

// detectImageMIME returns the MIME type for the given image bytes.
func detectImageMIME(data []byte) string {
	ct := http.DetectContentType(data)
	if strings.HasPrefix(ct, "image/") {
		return ct
	}
	return "image/png"
}

// normalizeImageForVLM ensures outbound VLM images use a widely supported
// format (PNG/JPEG/GIF) and stay within gateway vision bounds (64..2048px,
// <=4MP). Unrecognized or synthetic byte slices are returned untouched.
func normalizeImageForVLM(raw []byte) ([]byte, string) {
	cfg, format, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
		return raw, detectImageMIME(raw)
	}
	supportedFormat := format == "png" || format == "jpeg" || format == "gif"
	withinBounds := cfg.Width >= vlmMinDimension && cfg.Height >= vlmMinDimension &&
		cfg.Width <= vlmMaxDimension && cfg.Height <= vlmMaxDimension &&
		cfg.Width*cfg.Height <= vlmMaxPixels
	if supportedFormat && withinBounds {
		return raw, "image/" + format
	}

	src, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return raw, detectImageMIME(raw)
	}
	bounds := src.Bounds()
	srcW, srcH := bounds.Dx(), bounds.Dy()
	if srcW <= 0 || srcH <= 0 {
		return raw, detectImageMIME(raw)
	}

	scale := 1.0
	if srcW > vlmMaxDimension {
		scale = math.Min(scale, float64(vlmMaxDimension)/float64(srcW))
	}
	if srcH > vlmMaxDimension {
		scale = math.Min(scale, float64(vlmMaxDimension)/float64(srcH))
	}
	if float64(srcW)*scale*float64(srcH)*scale > float64(vlmMaxPixels) {
		scale = math.Min(scale, math.Sqrt(float64(vlmMaxPixels)/(float64(srcW)*float64(srcH))))
	}

	dstW := max(1, int(math.Floor(float64(srcW)*scale)))
	dstH := max(1, int(math.Floor(float64(srcH)*scale)))
	canvasW := max(dstW, vlmMinDimension)
	canvasH := max(dstH, vlmMinDimension)

	// Re-check total pixel budget after padding extreme aspect ratios.
	if canvasW*canvasH > vlmMaxPixels {
		if canvasW > canvasH {
			canvasW = vlmMaxPixels / canvasH
			dstW = min(dstW, canvasW)
		} else {
			canvasH = vlmMaxPixels / canvasW
			dstH = min(dstH, canvasH)
		}
	}

	canvas := image.NewRGBA(image.Rect(0, 0, canvasW, canvasH))
	xdraw.Draw(canvas, canvas.Bounds(), &image.Uniform{C: color.White}, image.Point{}, xdraw.Src)
	offsetX := (canvasW - dstW) / 2
	offsetY := (canvasH - dstH) / 2
	dstRect := image.Rect(offsetX, offsetY, offsetX+dstW, offsetY+dstH)
	if dstW == srcW && dstH == srcH {
		xdraw.Draw(canvas, dstRect, src, bounds.Min, xdraw.Over)
	} else {
		xdraw.BiLinear.Scale(canvas, dstRect, src, bounds, xdraw.Over, nil)
	}

	var buf bytes.Buffer
	if canvasW*canvasH > 512*512 {
		if err := jpeg.Encode(&buf, canvas, &jpeg.Options{Quality: 88}); err == nil {
			return buf.Bytes(), "image/jpeg"
		}
	}
	buf.Reset()
	if err := png.Encode(&buf, canvas); err == nil {
		return buf.Bytes(), "image/png"
	}
	return raw, detectImageMIME(raw)
}
