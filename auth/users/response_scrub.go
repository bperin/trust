package users

import (
	"bytes"
	"encoding/json/v2"
	"log/slog"
	"net/http"
	"strings"
)

// ScrubErrorResponses wraps next so that 400 and 422 JSON error bodies redact
// password values before they reach the client. Huma echoes the parsed request
// body in validation error details (errors[].value); the auth and user endpoints
// accept passwords, so those details must not carry the plaintext credential.
// Status codes, error messages, and locations are preserved, and every other
// response passes through untouched. Password values become "[redacted]".
func (*Auth) ScrubErrorResponses(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		writer := &errorBodyWriter{ResponseWriter: w}
		next.ServeHTTP(writer, r)
		writer.flush()
	})
}

// errorBodyWriter buffers a 400 or 422 response so its body can be scrubbed
// before any bytes reach the client. All other statuses stream through.
type errorBodyWriter struct {
	http.ResponseWriter
	status    int
	flushed   bool
	buffering bool
	body      bytes.Buffer
}

func (w *errorBodyWriter) WriteHeader(status int) {
	if w.flushed || w.status != 0 {
		return
	}
	w.status = status
	if status == http.StatusBadRequest || status == http.StatusUnprocessableEntity {
		w.buffering = true
		return
	}
	w.ResponseWriter.WriteHeader(status)
	w.flushed = true
}

func (w *errorBodyWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.buffering {
		return w.body.Write(data)
	}
	return w.ResponseWriter.Write(data)
}

func (w *errorBodyWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *errorBodyWriter) Flush() {
	if w.buffering {
		return
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *errorBodyWriter) flush() {
	if !w.buffering {
		return
	}
	w.buffering = false
	w.flushed = true
	body := w.body.Bytes()
	if scrubbed, changed := scrubPasswordBody(body); changed {
		body = scrubbed
	}
	w.ResponseWriter.WriteHeader(w.status)
	if len(body) == 0 {
		return
	}
	if _, err := w.ResponseWriter.Write(body); err != nil {
		slog.Warn("users: write scrubbed error response", "error", err)
	}
}

// scrubPasswordBody redacts password entries from an error body. It returns the
// original bytes unchanged when the body carries no password material.
func scrubPasswordBody(body []byte) ([]byte, bool) {
	var document any
	if err := json.Unmarshal(body, &document); err == nil {
		cleaned, changed := scrubPasswordValue(document)
		if !changed {
			return body, false
		}
		if encoded, err := json.Marshal(cleaned); err == nil {
			return encoded, true
		}
	}
	original := string(body)
	cleaned := scrubPasswordText(original)
	if cleaned == original {
		return body, false
	}
	return []byte(cleaned), true
}

// scrubPasswordValue walks a decoded JSON document, redacting any password
// property and any string that embeds JSON-shaped text containing one.
func scrubPasswordValue(value any) (any, bool) {
	switch typed := value.(type) {
	case map[string]any:
		changed := false
		for key, child := range typed {
			if strings.EqualFold(key, "password") {
				typed[key] = "[redacted]"
				changed = true
				continue
			}
			cleaned, childChanged := scrubPasswordValue(child)
			if childChanged {
				typed[key] = cleaned
				changed = true
			}
		}
		return typed, changed
	case []any:
		changed := false
		for i, child := range typed {
			cleaned, childChanged := scrubPasswordValue(child)
			if childChanged {
				typed[i] = cleaned
				changed = true
			}
		}
		return typed, changed
	case string:
		cleaned := scrubPasswordText(typed)
		if cleaned != typed {
			return cleaned, true
		}
	}
	return value, false
}

// scrubPasswordText scans JSON-shaped text for "password" keys and replaces
// their values with the redaction marker. It tolerates incomplete JSON and
// escaped quotes or keys inside string tokens.
func scrubPasswordText(raw string) string {
	var out strings.Builder
	out.Grow(len(raw))
	for i := 0; i < len(raw); {
		if raw[i] != '"' {
			out.WriteByte(raw[i])
			i++
			continue
		}
		end := jsonStringEnd(raw, i)
		if end < 0 {
			out.WriteString(raw[i:])
			break
		}
		colon := skipJSONSpace(raw, end)
		if colon < len(raw) && raw[colon] == ':' && isPasswordKey(raw[i:end]) {
			out.WriteString(raw[i : colon+1])
			valueStart := skipJSONSpace(raw, colon+1)
			out.WriteString(`"[redacted]"`)
			i = skipJSONValue(raw, valueStart)
			continue
		}
		out.WriteString(raw[i:end])
		i = end
	}
	return out.String()
}

// jsonStringEnd returns the index just past the closing quote of the JSON
// string starting at start, or -1 when the string is unterminated.
func jsonStringEnd(raw string, start int) int {
	for i := start + 1; i < len(raw); i++ {
		switch raw[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return -1
}

func isPasswordKey(token string) bool {
	var key string
	if err := json.Unmarshal([]byte(token), &key); err != nil {
		return false
	}
	return strings.EqualFold(key, "password")
}

func skipJSONSpace(raw string, start int) int {
	for start < len(raw) {
		switch raw[start] {
		case ' ', '\t', '\r', '\n':
			start++
		default:
			return start
		}
	}
	return start
}

// skipJSONValue returns the index just past the JSON value starting at start;
// an incomplete value consumes the rest of raw.
func skipJSONValue(raw string, start int) int {
	if start >= len(raw) {
		return len(raw)
	}
	switch raw[start] {
	case '"':
		if end := jsonStringEnd(raw, start); end >= 0 {
			return end
		}
		return len(raw)
	case '{', '[':
		return skipJSONComposite(raw, start)
	default:
		i := start
		for i < len(raw) && !strings.ContainsRune(" \t\r\n,}]", rune(raw[i])) {
			i++
		}
		return i
	}
}

// skipJSONComposite returns the index just past the balanced object or array
// starting at start, or len(raw) when it is incomplete.
func skipJSONComposite(raw string, start int) int {
	depth := 0
	for i := start; i < len(raw); {
		switch raw[i] {
		case '"':
			end := jsonStringEnd(raw, i)
			if end < 0 {
				return len(raw)
			}
			i = end
		case '{', '[':
			depth++
			i++
		case '}', ']':
			depth--
			i++
			if depth == 0 {
				return i
			}
		default:
			i++
		}
	}
	return len(raw)
}
