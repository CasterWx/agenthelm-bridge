package crypto

import (
	"image"
	"image/color"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestEncodeAndRenderTerminalQR(t *testing.T) {
	uri := "agenthelm://pair?v=1&hid=11111111-2222-4333-8444-555555555555&name=MacStudio&pk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&tok=BBBBBBBBBBBBBBBBBBBBBB&ep=192.168.18.122:7890"
	mat, err := EncodeQR([]byte(uri))
	if err != nil {
		t.Fatalf("EncodeQR failed: %v", err)
	}
	if len(mat) < 33 || len(mat) != len(mat[0]) {
		t.Fatalf("unexpected QR dimensions: %dx%d", len(mat), len(mat[0]))
	}
	if !mat[3][3] || mat[1][1] || !mat[0][0] {
		t.Fatalf("finder pattern sanity check failed")
	}

	rendered, err := RenderTerminalQR(uri)
	if err != nil {
		t.Fatalf("RenderTerminalQR failed: %v", err)
	}
	if !strings.Contains(rendered, "█") || !strings.Contains(rendered, "▀") {
		t.Fatalf("expected Unicode half-block rendering")
	}

	// On macOS, verify our generated QR PNG is 100% decodable by Apple's own Vision framework
	// (exact same barcode engine used by iPhone 15 AVCaptureMetadataOutput).
	if runtime.GOOS == "darwin" {
		if _, err := exec.LookPath("swift"); err == nil {
			verifyWithAppleVision(t, uri)
			// Also test Version 6 (short) and Version 8 (multi-endpoint)
			verifyWithAppleVision(t, "agenthelm://pair?v=1&hid=11111111&name=Mac&pk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&tok=BBBBBBBBBBBBBBBBBBBBBB&ep=192.168.18.122:7890")
			verifyWithAppleVision(t, uri+",100.91.42.10:7890")
		}
	}
}

func verifyWithAppleVision(t *testing.T, payload string) {
	t.Helper()
	mat, err := EncodeQR([]byte(payload))
	if err != nil {
		t.Fatalf("EncodeQR(%d bytes): %v", len(payload), err)
	}
	quiet := 4
	scale := 8
	n := len(mat)
	imgSize := (n + quiet*2) * scale
	img := image.NewGray(image.Rect(0, 0, imgSize, imgSize))
	for y := 0; y < imgSize; y++ {
		for x := 0; x < imgSize; x++ {
			mr := y/scale - quiet
			mc := x/scale - quiet
			dark := mr >= 0 && mc >= 0 && mr < n && mc < n && mat[mr][mc]
			if dark {
				img.SetGray(x, y, color.Gray{Y: 0})
			} else {
				img.SetGray(x, y, color.Gray{Y: 255})
			}
		}
	}

	pngPath := filepath.Join(t.TempDir(), "qr.png")
	f, err := os.Create(pngPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := png.Encode(f, img); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	swiftSrc := `
import Vision
import Foundation
let url = URL(fileURLWithPath: CommandLine.arguments[1])
let req = VNDetectBarcodesRequest()
let handler = VNImageRequestHandler(url: url, options: [:])
try handler.perform([req])
if let first = req.results?.first, let s = first.payloadStringValue {
    print(s, terminator: "")
}
`
	cmd := exec.Command("swift", "-", pngPath)
	cmd.Stdin = strings.NewReader(swiftSrc)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Apple Vision swift runner failed: %v\n%s", err, out)
	}
	got := string(out)
	if got != payload {
		t.Fatalf("Apple Vision QR decode mismatch (matrix %dx%d, len=%d):\ngot:  %q\nwant: %q", n, n, len(payload), got, payload)
	}
}
