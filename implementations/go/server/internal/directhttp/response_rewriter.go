package directhttp

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"html"
	"net/url"
	"regexp"
	"strings"
)

var rewritableContentTypes = map[string]struct{}{
	"text/html":                {},
	"text/css":                 {},
	"text/javascript":          {},
	"application/javascript":   {},
	"application/x-javascript": {},
	"application/ecmascript":   {},
	"text/ecmascript":          {},
}

var (
	htmlPathDoublePattern = regexp.MustCompile(`(?i)(href|src|action|data-href|data-src|poster|background|formaction|cite|longdesc|usemap)(\s*=\s*)"(/[^"]*)"`)
	htmlPathSinglePattern = regexp.MustCompile(`(?i)(href|src|action|data-href|data-src|poster|background|formaction|cite|longdesc|usemap)(\s*=\s*)'(/[^']*)'`)
	htmlSrcsetDouble      = regexp.MustCompile(`(?i)(srcset)(\s*=\s*)"([^"]*)"`)
	htmlSrcsetSingle      = regexp.MustCompile(`(?i)(srcset)(\s*=\s*)'([^']*)'`)
	cssURLPattern         = regexp.MustCompile(`(?i)url\(\s*(['"]?)(/[^'")\s]+)['"]?\s*\)`)
	cssImportPattern      = regexp.MustCompile(`(?i)(@import\s+)(['"])(/[^'"]*)['"]`)
	headTagPattern        = regexp.MustCompile(`(?i)<head\b[^>]*>`)
	htmlTagPattern        = regexp.MustCompile(`(?i)<html\b[^>]*>`)
)

type responseRewriter struct {
	maxBodyBytes int
}

func newResponseRewriter(maxBodyBytes int) responseRewriter {
	if maxBodyBytes < 0 {
		maxBodyBytes = 0
	}
	return responseRewriter{maxBodyBytes: maxBodyBytes}
}

func (rw responseRewriter) rewrite(body []byte, clientName, route string, headers []string) ([]byte, bool) {
	return rw.rewriteWithPrefix(body, routePrefix(clientName, route), headers)
}

// routePrefix is the public entry of a route.
func routePrefix(clientName, route string) string {
	return "/http/" + url.PathEscape(clientName) + "/" + url.PathEscape(route)
}

// rewriteWithPrefix rewrites root-relative paths in the body under prefix: the route entry
// /http/{clientName}/{route}, or /http-share/{shareId} for a share.
func (rw responseRewriter) rewriteWithPrefix(body []byte, prefix string, headers []string) ([]byte, bool) {
	if len(body) == 0 || rw.maxBodyBytes == 0 || len(body) > rw.maxBodyBytes {
		return nil, false
	}
	contentType := contentType(headers)
	if _, ok := rewritableContentTypes[contentType]; !ok {
		return nil, false
	}
	plain, ok := decompressIfNeeded(body, headers)
	if !ok {
		return nil, false
	}
	text := string(plain)
	rewritten := text
	if contentType == "text/html" {
		rewritten = rewriteQuotedPaths(rewritten, prefix, htmlPathDoublePattern, '"')
		rewritten = rewriteQuotedPaths(rewritten, prefix, htmlPathSinglePattern, '\'')
		rewritten = rewriteSrcset(rewritten, prefix, htmlSrcsetDouble, '"')
		rewritten = rewriteSrcset(rewritten, prefix, htmlSrcsetSingle, '\'')
		rewritten = injectRuntimePolyfill(rewritten, prefix)
	}
	if contentType == "text/css" {
		rewritten = rewriteCSSURLs(rewritten, prefix)
		rewritten = rewriteCSSImports(rewritten, prefix)
	}
	if rewritten == text {
		return nil, false
	}
	return []byte(rewritten), true
}

func rewriteQuotedPaths(input, prefix string, pattern *regexp.Regexp, quote byte) string {
	matches := pattern.FindAllStringSubmatchIndex(input, -1)
	if len(matches) == 0 {
		return input
	}
	var out strings.Builder
	out.Grow(len(input) + 128)
	last := 0
	for _, m := range matches {
		path := input[m[6]:m[7]]
		if !shouldRewritePath(path, prefix) {
			continue
		}
		out.WriteString(input[last:m[0]])
		out.WriteString(input[m[2]:m[3]])
		out.WriteString(input[m[4]:m[5]])
		out.WriteByte(quote)
		out.WriteString(prefix)
		out.WriteString(path)
		out.WriteByte(quote)
		last = m[1]
	}
	if last == 0 {
		return input
	}
	out.WriteString(input[last:])
	return out.String()
}

func rewriteSrcset(input, prefix string, pattern *regexp.Regexp, quote byte) string {
	matches := pattern.FindAllStringSubmatchIndex(input, -1)
	if len(matches) == 0 {
		return input
	}
	var out strings.Builder
	out.Grow(len(input) + 128)
	last := 0
	for _, m := range matches {
		value := input[m[6]:m[7]]
		rewritten := rewriteSrcsetValue(value, prefix)
		if rewritten == value {
			continue
		}
		out.WriteString(input[last:m[0]])
		out.WriteString(input[m[2]:m[3]])
		out.WriteString(input[m[4]:m[5]])
		out.WriteByte(quote)
		out.WriteString(rewritten)
		out.WriteByte(quote)
		last = m[1]
	}
	if last == 0 {
		return input
	}
	out.WriteString(input[last:])
	return out.String()
}

func rewriteSrcsetValue(value, prefix string) string {
	parts := strings.Split(value, ",")
	changed := false
	for i, part := range parts {
		left := len(part) - len(strings.TrimLeft(part, " \t\r\n"))
		if left < len(part) {
			tokenEnd := left
			for tokenEnd < len(part) && !isSpace(part[tokenEnd]) {
				tokenEnd++
			}
			token := part[left:tokenEnd]
			if shouldRewritePath(token, prefix) {
				parts[i] = part[:left] + prefix + part[left:]
				changed = true
			}
		}
	}
	if !changed {
		return value
	}
	return strings.Join(parts, ",")
}

func rewriteCSSURLs(input, prefix string) string {
	matches := cssURLPattern.FindAllStringSubmatchIndex(input, -1)
	if len(matches) == 0 {
		return input
	}
	var out strings.Builder
	out.Grow(len(input) + 128)
	last := 0
	for _, m := range matches {
		path := input[m[4]:m[5]]
		if !shouldRewritePath(path, prefix) {
			continue
		}
		quote := input[m[2]:m[3]]
		out.WriteString(input[last:m[0]])
		out.WriteString("url(")
		out.WriteString(quote)
		out.WriteString(prefix)
		out.WriteString(path)
		out.WriteString(quote)
		out.WriteString(")")
		last = m[1]
	}
	if last == 0 {
		return input
	}
	out.WriteString(input[last:])
	return out.String()
}

func rewriteCSSImports(input, prefix string) string {
	matches := cssImportPattern.FindAllStringSubmatchIndex(input, -1)
	if len(matches) == 0 {
		return input
	}
	var out strings.Builder
	out.Grow(len(input) + 128)
	last := 0
	for _, m := range matches {
		path := input[m[6]:m[7]]
		if !shouldRewritePath(path, prefix) {
			continue
		}
		quote := input[m[4]:m[5]]
		out.WriteString(input[last:m[0]])
		out.WriteString(input[m[2]:m[3]])
		out.WriteString(quote)
		out.WriteString(prefix)
		out.WriteString(path)
		out.WriteString(quote)
		last = m[1]
	}
	if last == 0 {
		return input
	}
	out.WriteString(input[last:])
	return out.String()
}

func shouldRewritePath(path, prefix string) bool {
	return strings.HasPrefix(path, "/") &&
		!strings.HasPrefix(path, "//") &&
		path != prefix &&
		!strings.HasPrefix(path, prefix+"/")
}

func injectRuntimePolyfill(html, prefix string) string {
	script := buildPolyfillScript(prefix)
	if loc := headTagPattern.FindStringIndex(html); loc != nil {
		return html[:loc[1]] + script + html[loc[1]:]
	}
	if loc := htmlTagPattern.FindStringIndex(html); loc != nil {
		return html[:loc[1]] + script + html[loc[1]:]
	}
	return script + html
}

func buildPolyfillScript(prefix string) string {
	return `<script src="/specus-http-route-runtime.js?v=5" data-specus-prefix="` + html.EscapeString(prefix) + `"></script>`
}

func contentType(headers []string) string {
	raw := headerValue(headers, "content-type")
	if raw == "" {
		return ""
	}
	if i := strings.IndexByte(raw, ';'); i >= 0 {
		raw = raw[:i]
	}
	return strings.ToLower(strings.TrimSpace(raw))
}

func headerValue(headers []string, name string) string {
	for _, header := range headers {
		separator := strings.IndexByte(header, ':')
		if separator <= 0 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(header[:separator]), name) {
			return strings.TrimSpace(header[separator+1:])
		}
	}
	return ""
}

func decompressIfNeeded(body []byte, headers []string) ([]byte, bool) {
	switch strings.ToLower(headerValue(headers, "content-encoding")) {
	case "", "identity":
		return body, true
	case "gzip", "x-gzip":
		reader, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, false
		}
		defer reader.Close()
		plain, err := readDecompressedLimited(reader, len(body))
		return plain, err == nil
	case "deflate":
		if plain, ok := readZlib(body); ok {
			return plain, true
		}
		reader := flate.NewReader(bytes.NewReader(body))
		defer reader.Close()
		plain, err := readDecompressedLimited(reader, len(body))
		return plain, err == nil
	default:
		return body, true
	}
}

func readZlib(body []byte) ([]byte, bool) {
	reader, err := zlib.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, false
	}
	defer reader.Close()
	plain, err := readDecompressedLimited(reader, len(body))
	return plain, err == nil
}

func isSpace(ch byte) bool {
	return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n'
}
