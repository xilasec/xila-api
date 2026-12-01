package server

import (
	"errors"
	"strings"

	"github.com/gofiber/fiber/v2"
	"github.com/valyala/fasthttp"
)

// decodeBody decompresses a request body sent with Content-Encoding (gzip,
// deflate, br or zstd) up front, capped at limit decompressed bytes, and
// hands the handlers the plain body with the header removed. Without it
// Fiber's c.Body() decompresses on demand with no limit at all: a small
// "gzip bomb" to any route that reads a body (sign-in included) would
// inflate gigabytes into memory. It also lets CI compress large reports: a
// 60 MB Trivy image report is a few MB gzipped, well under HTTP_BODY_LIMIT_MB.
func decodeBody(limit int) fiber.Handler {
	return func(c *fiber.Ctx) error {
		enc := strings.ToLower(strings.TrimSpace(c.Get(fiber.HeaderContentEncoding)))
		if enc == "" || enc == "identity" {
			return c.Next()
		}
		req := c.Request()
		var (
			body []byte
			err  error
		)
		switch enc {
		case "gzip", "x-gzip":
			body, err = req.BodyGunzipWithLimit(limit)
		case "deflate":
			body, err = req.BodyInflateWithLimit(limit)
		case "br":
			body, err = req.BodyUnbrotliWithLimit(limit)
		case "zstd":
			body, err = req.BodyUnzstdWithLimit(limit)
		default:
			return fiber.NewError(fiber.StatusUnsupportedMediaType, "unsupported Content-Encoding (send gzip, deflate, br or zstd, one at a time)")
		}
		switch {
		case errors.Is(err, fasthttp.ErrBodyTooLarge):
			return fiber.NewError(fiber.StatusRequestEntityTooLarge, "decompressed request body is too large (HTTP_DECOMPRESSED_BODY_LIMIT_MB)")
		case err != nil:
			return fiber.NewError(fiber.StatusBadRequest, "request body is not valid "+enc)
		}
		req.SetBodyRaw(body)
		req.Header.Del(fiber.HeaderContentEncoding)
		return c.Next()
	}
}
