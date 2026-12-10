// Package detect finds what is installed on the machine so the app can
// suggest what to monitor: Docker, well-known services and TLS ports. It
// only reads (systemctl list-unit-files) and connects to 127.0.0.1.
package detect

import (
	"context"
	"crypto/tls"
	"net"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// KnownServices are the systemd units that are looked for (without ".service").
var KnownServices = []string{"nginx", "apache2", "httpd", "postgresql", "mysql", "mariadb", "redis-server", "redis"}

// Limits.
const (
	// MaxTLSProbes is how many listening ports are tried per run.
	MaxTLSProbes = 10
	// ProbeTimeout bounds each handshake.
	ProbeTimeout = 2 * time.Second
)

// ParseUnitFiles reads `systemctl list-unit-files --type=service --no-legend
// --plain --no-pager` (UNIT STATE ...) and returns the known services found.
// Templates (nginx@.service) and aliases do not count.
func ParseUnitFiles(out string) []string {
	known := make(map[string]bool, len(KnownServices))
	for _, n := range KnownServices {
		known[n] = true
	}
	found := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		name, ok := strings.CutSuffix(f[0], ".service")
		if !ok || !known[name] {
			continue
		}
		if len(f) > 1 && (f[1] == "masked" || f[1] == "masked-runtime" || f[1] == "alias") {
			continue
		}
		found[name] = true
	}
	var res []string
	for _, n := range KnownServices { // stable, documented order
		if found[n] {
			res = append(res, n)
		}
	}
	return res
}

// Services lists the known units present on this machine (Linux with systemd).
func Services(ctx context.Context) []string {
	if runtime.GOOS != "linux" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "list-unit-files", "--type=service", "--no-legend", "--plain", "--no-pager").Output()
	if err != nil {
		return nil
	}
	return ParseUnitFiles(string(out))
}

// ProbePorts picks the TCP ports worth trying from the listening-ports list:
// 443 and 8443 first, then the rest by number, at most MaxTLSProbes. Only
// ports that are really listening are ever candidates.
func ProbePorts(ports []payload.Port) []int {
	seen := map[int]bool{}
	var all []int
	for _, p := range ports {
		if (p.Proto != "tcp" && p.Proto != "tcp6") || p.Port == 0 || seen[int(p.Port)] {
			continue
		}
		seen[int(p.Port)] = true
		all = append(all, int(p.Port))
	}
	rank := func(p int) int {
		switch p {
		case 443:
			return 0
		case 8443:
			return 1
		}
		return 2
	}
	sort.Slice(all, func(i, j int) bool {
		if ri, rj := rank(all[i]), rank(all[j]); ri != rj {
			return ri < rj
		}
		return all[i] < all[j]
	})
	if len(all) > MaxTLSProbes {
		all = all[:MaxTLSProbes]
	}
	return all
}

// TLSPorts tries a TLS handshake on 127.0.0.1 for each candidate and returns
// the ports that complete it, sorted.
func TLSPorts(ctx context.Context, ports []payload.Port) []int {
	return tlsPorts(ctx, ports, "127.0.0.1")
}

func tlsPorts(ctx context.Context, ports []payload.Port, ip string) []int {
	var out []int
	for _, p := range ProbePorts(ports) {
		if ctx.Err() != nil {
			break
		}
		if handshakes(ctx, net.JoinHostPort(ip, strconv.Itoa(p))) {
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

func handshakes(ctx context.Context, addr string) bool {
	ctx, cancel := context.WithTimeout(ctx, ProbeTimeout)
	defer cancel()
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: ProbeTimeout},
		Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}} // only asks whether TLS answers
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}
