package payload

import (
	"net"
	"strconv"
	"strings"
)

// DefaultTLSPort is used when a TLS host has no ":port".
const DefaultTLSPort = 443

// ParseTLSHost splits an entry of the owner's certificate list: a host name
// or IP address with an optional ":port" (1-65535). IPv6 addresses may be
// written bare ("::1") or in brackets with a port ("[::1]:8443").
func ParseTLSHost(s string) (host string, port int, ok bool) {
	if s == "" || len(s) > 260 || strings.ContainsAny(s, " \t\r\n/\\@?#%\x00") {
		return "", 0, false
	}
	port = DefaultTLSPort
	switch {
	case strings.HasPrefix(s, "["):
		h, p, err := net.SplitHostPort(s)
		if err != nil {
			// "[::1]" without a port
			if !strings.HasSuffix(s, "]") {
				return "", 0, false
			}
			h = s[1 : len(s)-1]
		} else if port, ok = parsePort(p); !ok {
			return "", 0, false
		}
		ip := net.ParseIP(h)
		if ip == nil || ip.To4() != nil {
			return "", 0, false
		}
		return h, port, true
	case strings.Count(s, ":") == 1:
		i := strings.IndexByte(s, ':')
		var pok bool
		if port, pok = parsePort(s[i+1:]); !pok {
			return "", 0, false
		}
		host = s[:i]
	default:
		host = s
		if strings.Contains(s, ":") { // bare IPv6
			if ip := net.ParseIP(s); ip == nil {
				return "", 0, false
			}
			return s, port, true
		}
	}
	if !validHostName(host) {
		return "", 0, false
	}
	return host, port, true
}

func parsePort(p string) (int, bool) {
	if p == "" || len(p) > 5 {
		return 0, false
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p {
		return 0, false
	}
	return n, true
}

// validHostName accepts an IPv4 address or a DNS name (letters, digits and
// hyphens in labels of at most 63 characters).
func validHostName(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if net.ParseIP(h) != nil {
		return true
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
