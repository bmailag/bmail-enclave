// Package proxypolicy holds the rules shared by the gateway and backend
// image proxies: which upstream addresses may be fetched, which response
// types may be served back, and the headers that keep a proxied response
// from running as a page on the bmail origin (BMA-45).
//
// It depends on the standard library only, so the gateway enclave can link
// it without growing its measured code much.
package proxypolicy

import (
	"io"
	"mime"
	"net"
	"net/http"
)

// imageTypes are the raster image types the proxies serve. SVG is left out
// on purpose: an SVG document can run script. Everything else (HTML,
// JavaScript, a missing Content-Type) is refused.
var imageTypes = map[string]bool{
	"image/png":                true,
	"image/jpeg":               true,
	"image/gif":                true,
	"image/webp":               true,
	"image/avif":               true,
	"image/bmp":                true,
	"image/x-icon":             true,
	"image/vnd.microsoft.icon": true,
	// Common non-standard aliases sent by real mail servers.
	"image/jpg":   true,
	"image/pjpeg": true,
	"image/x-png": true,
}

// untypedTypes are upstream Content-Types that say nothing about the
// content. Buckets and CDNs often send them for images; ServedImageType then
// decides from the bytes.
var untypedTypes = map[string]bool{
	"":                         true,
	"application/octet-stream": true,
	"binary/octet-stream":      true,
}

// AllowedImageType reports whether an upstream Content-Type may be served
// back to the client.
func AllowedImageType(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	return imageTypes[mediaType] // ParseMediaType lower-cases the type
}

// ServedImageType returns the Content-Type to serve for an upstream response,
// or "" if it must be refused. An allowed declared type is kept. A missing or
// generic type (octet-stream) is replaced by the type sniffed from the first
// bytes, if that is an allowed raster type. http.DetectContentType never
// reports SVG or HTML as an image, so those stay refused.
func ServedImageType(declared string, head []byte) string {
	if AllowedImageType(declared) {
		return declared
	}
	mediaType := ""
	if declared != "" {
		mt, _, err := mime.ParseMediaType(declared)
		if err != nil {
			return ""
		}
		mediaType = mt
	}
	if !untypedTypes[mediaType] {
		return ""
	}
	if sniffed := http.DetectContentType(head); AllowedImageType(sniffed) {
		return sniffed
	}
	return ""
}

// SniffLen is how many leading bytes ServedImageType needs.
const SniffLen = 512

// ReadHead reads up to SniffLen bytes from an upstream body. A body shorter
// than that is fine when it ends cleanly (io.EOF); any other error, such as a
// connection cut before the promised length (io.ErrUnexpectedEOF from
// net/http) or a reset, is returned so the proxy answers 502 instead of
// serving, and caching, a truncated image. io.ReadFull cannot tell these
// apart: it reports a clean short body as io.ErrUnexpectedEOF too.
func ReadHead(r io.Reader) ([]byte, error) {
	buf := make([]byte, SniffLen)
	n, empty := 0, 0
	for n < len(buf) {
		m, err := r.Read(buf[n:])
		n += m
		if err == io.EOF {
			break
		}
		if err != nil {
			return buf[:n], err
		}
		if m == 0 {
			// Same guard as bufio: a reader that never makes progress.
			if empty++; empty >= 100 {
				return buf[:n], io.ErrNoProgress
			}
		} else {
			empty = 0
		}
	}
	return buf[:n], nil
}

// SetImageResponseHeaders sets the headers for a proxied image. The CSP
// sandbox and nosniff stop the response from being used as a document or a
// script even if a browser ignores the Content-Type; CORP keeps other sites
// from embedding it.
func SetImageResponseHeaders(h http.Header) {
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
}

// blockedNets are reserved ranges the net.IP helpers do not cover.
var blockedNets = mustCIDRs(
	"0.0.0.0/8",      // "this network"
	"100.64.0.0/10",  // carrier-grade NAT (RFC 6598)
	"192.0.0.0/24",   // IETF protocol assignments
	"198.18.0.0/15",  // benchmarking, often used internally
	"240.0.0.0/4",    // reserved, incl. broadcast
	"64:ff9b::/96",   // NAT64: can map to any IPv4, including private ones
	"64:ff9b:1::/48", // local-use NAT64
	"2002::/16",      // 6to4: embeds an IPv4 address
)

func mustCIDRs(cidrs ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic("proxypolicy: bad CIDR " + c)
		}
		out = append(out, n)
	}
	return out
}

// BlockedIP reports whether the proxies must refuse to connect to ip:
// loopback, private, link-local, multicast, unspecified and the reserved
// ranges above.
func BlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, n := range blockedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}
