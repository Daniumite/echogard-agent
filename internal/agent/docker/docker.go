// Package docker reads containers from the read-only Docker socket proxy
// that install.sh --docker sets up. It only ever issues three GET calls
// (list, inspect, stats), never forwards a container's environment, and
// never talks to the Docker socket itself unless the owner points
// MONAGENT_DOCKER at it.
package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// Limits and timeouts.
const (
	// Parallel is the most requests in flight at once.
	Parallel = 4
	// RequestTimeout bounds each call to the proxy.
	RequestTimeout = 5 * time.Second
	// TotalTimeout bounds one whole collection.
	TotalTimeout = 45 * time.Second

	maxList    = 4 << 20
	maxInspect = 2 << 20
	maxStats   = 1 << 20
)

var idRE = regexp.MustCompile(`^[0-9a-f]{12,64}$`)

// Client talks to the proxy.
type Client struct {
	base string
	hc   *http.Client

	mu   sync.Mutex
	prev map[string]cpuSample // previous CPU readings by container id
}

type cpuSample struct{ total, system uint64 }

// New parses MONAGENT_DOCKER: "tcp://host:port", "unix:///path" or a bare
// absolute socket path. An empty value returns (nil, nil): Docker is off.
func New(addr string) (*Client, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil, nil
	}
	c := &Client{prev: map[string]cpuSample{}}
	switch {
	case strings.HasPrefix(addr, "tcp://"):
		u, err := url.Parse(addr)
		if err != nil || u.Host == "" || u.Port() == "" || (u.Path != "" && u.Path != "/") {
			return nil, fmt.Errorf("docker: bad address %q (want tcp://host:port)", addr)
		}
		c.base = "http://" + u.Host
		c.hc = &http.Client{Timeout: RequestTimeout}
	case strings.HasPrefix(addr, "unix://"), strings.HasPrefix(addr, "/"):
		path := strings.TrimPrefix(addr, "unix://")
		if !strings.HasPrefix(path, "/") || strings.ContainsRune(path, 0) {
			return nil, fmt.Errorf("docker: bad socket path %q", addr)
		}
		c.base = "http://docker"
		c.hc = &http.Client{Timeout: RequestTimeout, Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", path)
			},
			DisableKeepAlives: true,
		}}
	default:
		return nil, fmt.Errorf("docker: bad address %q (want tcp://host:port or a socket path)", addr)
	}
	return c, nil
}

// get fetches path and decodes at most limit bytes of JSON into v.
func (c *Client) get(ctx context.Context, path string, limit int64, v any) error {
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("docker: %s %s", path, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, limit)).Decode(v)
}

// Ping reports whether the proxy answers the list call.
func (c *Client) Ping(ctx context.Context) bool {
	var v []json.RawMessage
	return c.get(ctx, "/containers/json?limit=1", maxList, &v) == nil
}

type listItem struct {
	ID     string   `json:"Id"`
	Names  []string `json:"Names"`
	Image  string   `json:"Image"`
	State  string   `json:"State"`
	Status string   `json:"Status"`
}

// inspect keeps only what is needed. Config.Env is deliberately not decoded.
type inspect struct {
	RestartCount int `json:"RestartCount"`
	State        struct {
		Health *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
}

type stats struct {
	CPU    cpuStats `json:"cpu_stats"`
	PreCPU cpuStats `json:"precpu_stats"`
	Memory struct {
		Usage uint64            `json:"usage"`
		Limit uint64            `json:"limit"`
		Stats map[string]uint64 `json:"stats"`
	} `json:"memory_stats"`
}

type cpuStats struct {
	Usage struct {
		Total  uint64   `json:"total_usage"`
		PerCPU []uint64 `json:"percpu_usage"`
	} `json:"cpu_usage"`
	System uint64 `json:"system_cpu_usage"`
	Online uint32 `json:"online_cpus"`
}

// Containers lists up to payload.MaxContainers containers with state,
// health, restarts and (for running ones) CPU and memory. A container whose
// details cannot be read is still listed from the list call alone.
func (c *Client) Containers(ctx context.Context) ([]payload.Container, error) {
	ctx, cancel := context.WithTimeout(ctx, TotalTimeout)
	defer cancel()
	var list []listItem
	if err := c.get(ctx, "/containers/json?all=1", maxList, &list); err != nil {
		return nil, err
	}
	out := make([]payload.Container, 0, min(len(list), payload.MaxContainers))
	var fulls []string // full ids for the follow-up calls
	for _, it := range list {
		if len(out) >= payload.MaxContainers {
			break
		}
		id := strings.ToLower(it.ID)
		if !idRE.MatchString(id) {
			continue
		}
		name := ""
		if len(it.Names) > 0 {
			name = strings.TrimPrefix(it.Names[0], "/")
		}
		if name == "" {
			name = id[:12]
		}
		out = append(out, payload.Container{ID: id[:12], Name: clip(name, 128), Image: clip(it.Image, 256),
			State: clip(strings.ToLower(it.State), 32), Status: clip(it.Status, 128)})
		fulls = append(fulls, id)
	}

	sem := make(chan struct{}, Parallel)
	var wg sync.WaitGroup
	statsRes := make([]*stats, len(out))
	for i := range out {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var in inspect
			sem <- struct{}{}
			err := c.get(ctx, "/containers/"+fulls[i]+"/json", maxInspect, &in)
			<-sem
			if err == nil {
				out[i].Restarts = in.RestartCount
				if in.State.Health != nil {
					out[i].Health = clip(strings.ToLower(in.State.Health.Status), 32)
				}
			}
			if out[i].State != "running" {
				return
			}
			var st stats
			sem <- struct{}{}
			err = c.get(ctx, "/containers/"+fulls[i]+"/stats?stream=false&one-shot=true", maxStats, &st)
			<-sem
			if err == nil {
				statsRes[i] = &st
			}
		}(i)
	}
	wg.Wait()

	c.mu.Lock()
	defer c.mu.Unlock()
	next := make(map[string]cpuSample, len(out))
	for i, st := range statsRes {
		if st == nil {
			continue
		}
		cur := cpuSample{st.CPU.Usage.Total, st.CPU.System}
		next[fulls[i]] = cur
		out[i].CPU = c.cpuPercent(fulls[i], st, cur)
		out[i].Mem = memUsage(st)
		if st.Memory.Limit > 0 && st.Memory.Limit < 1<<60 {
			out[i].MemLimit = st.Memory.Limit
		}
	}
	c.prev = next
	return out, nil
}

// cpuPercent is the container's CPU time over the system's, as percent of
// one core. one-shot stats carry no previous reading, so the one from the
// last collection is used; the first collection reports 0.
func (c *Client) cpuPercent(id string, st *stats, cur cpuSample) float64 {
	prev := cpuSample{st.PreCPU.Usage.Total, st.PreCPU.System}
	if prev.system == 0 {
		prev = c.prev[id]
	}
	if prev.system == 0 || cur.system <= prev.system || cur.total < prev.total {
		return 0
	}
	cpus := float64(st.CPU.Online)
	if cpus == 0 {
		cpus = float64(len(st.CPU.Usage.PerCPU))
	}
	if cpus == 0 {
		cpus = 1
	}
	v := float64(cur.total-prev.total) / float64(cur.system-prev.system) * cpus * 100
	return float64(int(v*100+0.5)) / 100
}

// memUsage is usage minus reclaimable page cache, as `docker stats` shows it.
func memUsage(st *stats) uint64 {
	u := st.Memory.Usage
	cache := st.Memory.Stats["inactive_file"] // cgroup v2
	if cache == 0 {
		cache = st.Memory.Stats["total_inactive_file"] // cgroup v1
	}
	if cache > 0 && cache < u {
		return u - cache
	}
	return u
}

func clip(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	if len(s) <= n {
		return s
	}
	return s[:n]
}
