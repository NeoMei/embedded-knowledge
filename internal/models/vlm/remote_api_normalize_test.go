package vlm

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/image/bmp"
)

func encodePNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, color.RGBA{R: 120, G: 180, B: 220, A: 255})
		}
	}
	var buf bytes.Buffer
	require.NoError(t, png.Encode(&buf, img))
	return buf.Bytes()
}

func TestNormalizeImageForVLM(t *testing.T) {
	t.Run("passes valid PNG through untouched", func(t *testing.T) {
		raw := encodePNG(t, 128, 128)
		out, mime := normalizeImageForVLM(raw)
		require.Equal(t, "image/png", mime)
		require.Equal(t, raw, out)
	})

	t.Run("pads tiny icons to at least 64x64", func(t *testing.T) {
		raw := encodePNG(t, 16, 24)
		out, mime := normalizeImageForVLM(raw)
		require.Equal(t, "image/png", mime)
		cfg, _, err := image.DecodeConfig(bytes.NewReader(out))
		require.NoError(t, err)
		require.GreaterOrEqual(t, cfg.Width, 64)
		require.GreaterOrEqual(t, cfg.Height, 64)
	})

	t.Run("downscales oversized images within 2048px and 4MP", func(t *testing.T) {
		raw := encodePNG(t, 3000, 2400)
		out, mime := normalizeImageForVLM(raw)
		require.Contains(t, []string{"image/jpeg", "image/png"}, mime)
		cfg, _, err := image.DecodeConfig(bytes.NewReader(out))
		require.NoError(t, err)
		require.LessOrEqual(t, cfg.Width, 2048)
		require.LessOrEqual(t, cfg.Height, 2048)
		require.LessOrEqual(t, cfg.Width*cfg.Height, 4_000_000)
	})

	t.Run("converts BMP to PNG", func(t *testing.T) {
		img := image.NewRGBA(image.Rect(0, 0, 100, 100))
		var buf bytes.Buffer
		require.NoError(t, bmp.Encode(&buf, img))
		out, mime := normalizeImageForVLM(buf.Bytes())
		require.Equal(t, "image/png", mime)
		cfg, format, err := image.DecodeConfig(bytes.NewReader(out))
		require.NoError(t, err)
		require.Equal(t, "png", format)
		require.Equal(t, 100, cfg.Width)
		require.Equal(t, 100, cfg.Height)
	})
}
