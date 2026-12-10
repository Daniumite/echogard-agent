// Package depth runs the slower, optional collectors (Docker once a minute;
// local certificates and auto-detection once an hour) in the background and
// hands their latest result to the next sample, so sampling never waits for
// a slow proxy or a handshake.
package depth

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/Daniumite/echogard-agent/internal/agent/detect"
	"github.com/Daniumite/echogard-agent/internal/agent/docker"
	"github.com/Daniumite/echogard-agent/internal/agent/tlscheck"
	"github.com/Daniumite/echogard-agent/internal/payload"
)

// Intervals.
const (
	DockerEvery = time.Minute
	HourlyEvery = time.Hour
)

// Runner collects containers, certificates and detections.
type Runner struct {
	// Docker is nil when MONAGENT_DOCKER is unset: no Docker calls at all.
	Docker  *docker.Client
	Checker *tlscheck.Checker
	// Ports returns the current listening ports; auto-detection only probes
	// ports from this list.
	Ports func() []payload.Port
	Logf  func(format string, args ...any)

	mu       sync.Mutex
	hosts    []string
	hostsSet bool
	wake     chan struct{}

	pendContainers []payload.Container
	hasContainers  bool
	pendCerts      []payload.Cert
	hasCerts       bool
	pendDetected   *payload.Detected
}

func (r *Runner) logf(format string, args ...any) {
	if r.Logf != nil {
		r.Logf(format, args...)
	}
}

func (r *Runner) init() {
	if r.wake == nil {
		r.wake = make(chan struct{}, 1)
	}
	if r.Checker == nil {
		r.Checker = &tlscheck.Checker{}
	}
}

// SetTLSHosts replaces the certificate hosts. It returns true (and wakes the
// checker) when the list changed. Invalid entries are dropped and the list is
// capped at payload.MaxCerts.
func (r *Runner) SetTLSHosts(hosts []string) bool {
	clean := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if _, _, ok := payload.ParseTLSHost(h); ok && !slices.Contains(clean, h) && len(clean) < payload.MaxCerts {
			clean = append(clean, h)
		}
	}
	r.mu.Lock()
	r.init()
	changed := !r.hostsSet || !slices.Equal(clean, r.hosts)
	r.hosts, r.hostsSet = clean, true
	r.mu.Unlock()
	if changed {
		select {
		case r.wake <- struct{}{}:
		default:
		}
	}
	return changed
}

// TLSHosts returns the hosts currently checked.
func (r *Runner) TLSHosts() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.hosts)
}

// RefreshContainers reads Docker once. Without Docker it does nothing; on
// error the previous result is simply not repeated.
func (r *Runner) RefreshContainers(ctx context.Context) {
	if r.Docker == nil {
		return
	}
	list, err := r.Docker.Containers(ctx)
	if err != nil {
		r.logf("docker: %v", err)
		return
	}
	r.mu.Lock()
	r.pendContainers, r.hasContainers = list, true
	r.mu.Unlock()
}

// RefreshCerts checks every listed host once.
func (r *Runner) RefreshCerts(ctx context.Context) {
	r.mu.Lock()
	r.init()
	hosts := slices.Clone(r.hosts)
	checker := r.Checker
	r.mu.Unlock()
	if len(hosts) == 0 {
		return
	}
	certs := checker.CheckAll(ctx, hosts)
	r.mu.Lock()
	// the list may have changed while checking: drop results for hosts that went away
	certs = slices.DeleteFunc(certs, func(c payload.Cert) bool { return !slices.Contains(r.hosts, c.Host) })
	r.pendCerts, r.hasCerts = certs, true
	r.mu.Unlock()
}

// RefreshDetected runs auto-detection once.
func (r *Runner) RefreshDetected(ctx context.Context) {
	d := &payload.Detected{}
	if r.Docker != nil {
		d.Docker = r.Docker.Ping(ctx)
	}
	d.Services = detect.Services(ctx)
	if r.Ports != nil {
		d.TLSPorts = detect.TLSPorts(ctx, r.Ports())
	}
	r.mu.Lock()
	r.pendDetected = d
	r.mu.Unlock()
}

// Attach puts whatever finished since the last call into s, once.
func (r *Runner) Attach(s *payload.Sample) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.hasContainers {
		s.Containers, r.pendContainers, r.hasContainers = r.pendContainers, nil, false
	}
	if r.hasCerts {
		s.Certs, r.pendCerts, r.hasCerts = r.pendCerts, nil, false
	}
	if r.pendDetected != nil {
		s.Detected, r.pendDetected = r.pendDetected, nil
	}
}

// Start runs the collectors until ctx ends: Docker now and every minute,
// detection now and every hour, certificates whenever the host list changes
// and every hour. It returns immediately.
func (r *Runner) Start(ctx context.Context) {
	r.mu.Lock()
	r.init()
	r.mu.Unlock()
	go func() {
		r.RefreshDetected(ctx)
		r.RefreshContainers(ctx)
		dockerT := time.NewTicker(DockerEvery)
		hourT := time.NewTicker(HourlyEvery)
		defer dockerT.Stop()
		defer hourT.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-dockerT.C:
				r.RefreshContainers(ctx)
			case <-hourT.C:
				r.RefreshDetected(ctx)
				r.RefreshCerts(ctx)
			case <-r.wake:
				r.RefreshCerts(ctx)
			}
		}
	}()
}
