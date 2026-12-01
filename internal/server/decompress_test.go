package server

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
)

func gz(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// A compressed body reaches the handler decompressed; one that inflates past
// the limit (a gzip bomb) is refused before any handler reads it; an
// encoding we don't decode, or a corrupt body, is refused too.
func TestDecodeBody(t *testing.T) {
	app := fiber.New()
	app.Use(decodeBody(1024))
	app.Post("/", func(c *fiber.Ctx) error {
		if c.Get(fiber.HeaderContentEncoding) != "" {
			return fiber.NewError(fiber.StatusTeapot, "encoding header left in place")
		}
		return c.Send(c.Body())
	})
	send := func(enc string, body []byte) (int, string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
		if enc != "" {
			req.Header.Set("Content-Encoding", enc)
		}
		resp, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	if code, body := send("", []byte(`{"a":1}`)); code != 200 || body != `{"a":1}` {
		t.Errorf("plain = %d %q", code, body)
	}
	if code, body := send("gzip", gz(t, []byte(`{"a":1}`))); code != 200 || body != `{"a":1}` {
		t.Errorf("gzip = %d %q", code, body)
	}
	bomb := gz(t, bytes.Repeat([]byte{'0'}, 1<<20)) // 1 MB of zeros, ~1 KB compressed
	if code, _ := send("gzip", bomb); code != http.StatusRequestEntityTooLarge {
		t.Errorf("a body inflating past the limit = %d, want 413", code)
	}
	if code, _ := send("compress", []byte("x")); code != http.StatusUnsupportedMediaType {
		t.Errorf("unknown encoding = %d, want 415", code)
	}
	if code, body := send("gzip", []byte("not gzip")); code != http.StatusBadRequest || strings.Contains(body, "not gzip") {
		t.Errorf("corrupt gzip = %d %q, want 400", code, body)
	}
}
