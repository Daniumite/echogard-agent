// Package payload is the wire format between monagent and monhub.
// Changes must be additive: new fields only, never renamed or removed.
package payload

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Version is the current payload version sent by agents.
const Version = 1

// ErrVersion is returned when a batch has an unsupported version.
var ErrVersion = errors.New("payload: unsupported version")

// ErrTooLarge is returned when the decompressed batch exceeds the limit.
var ErrTooLarge = errors.New("payload: too large")

// Metric keys used in Sample.M.
const (
	KeyCPU          = "cpu"
	KeyMem          = "mem"
	KeySwap         = "swap"
	KeyLoad1        = "load1"
	KeyLoad5        = "load5"
	KeyLoad15       = "load15"
	KeyNetRxBps     = "net_rx_bps"
	KeyNetTxBps     = "net_tx_bps"
	KeyDiskReadBps  = "disk_read_bps"
	KeyDiskWriteBps = "disk_write_bps"
	KeyUptime       = "uptime"
)

// Disk is the usage of one mounted filesystem.
type Disk struct {
	Mount   string  `json:"mount"`
	UsedPct float64 `json:"used_pct"`
	Total   uint64  `json:"total"`
	Used    uint64  `json:"used"`
}

// Sample is one collection of metrics at one moment (Unix seconds).
// Procs, Ports and Services are filled about once a minute, not every sample.
type Sample struct {
	TS       int64              `json:"ts"`
	M        map[string]float64 `json:"m"`
	Disks    []Disk             `json:"disks,omitempty"`
	Procs    []Proc             `json:"procs,omitempty"`
	Ports    []Port             `json:"ports,omitempty"`
	Services []Service          `json:"services,omitempty"`
	// Containers is filled about once a minute when Docker is enabled; Certs
	// and Detected about once an hour.
	Containers []Container `json:"containers,omitempty"`
	Certs      []Cert      `json:"certs,omitempty"`
	Detected   *Detected   `json:"detected,omitempty"`
}

// Container is one Docker container. The environment is never sent.
type Container struct {
	ID       string  `json:"id"`   // first 12 hex characters
	Name     string  `json:"name"` // without the leading "/"
	Image    string  `json:"image"`
	State    string  `json:"state"`            // running, exited, restarting, paused, created, dead
	Status   string  `json:"status"`           // Docker's text, e.g. "Up 3 hours"
	Health   string  `json:"health,omitempty"` // healthy, unhealthy, starting, "" (no healthcheck)
	CPU      float64 `json:"cpu"`              // percent of one core
	Mem      uint64  `json:"mem"`              // bytes
	MemLimit uint64  `json:"mem_limit,omitempty"`
	Restarts int     `json:"restarts"`
}

// MaxContainers is the most containers one sample may carry.
const MaxContainers = 100

// Cert is the local TLS certificate of one host the owner listed.
type Cert struct {
	Host     string   `json:"host"`                // "example.com" or "example.com:8443"
	Subject  string   `json:"subject"`             // leaf CN
	Issuer   string   `json:"issuer"`              // issuer CN or O
	DNSNames []string `json:"dns_names,omitempty"` // at most MaxCertDNSNames
	NotAfter int64    `json:"not_after"`           // unix seconds, 0 when no certificate was read
	Error    string   `json:"error,omitempty"`     // "expired", "hostname mismatch", "unknown authority", "connect: ..."
}

// MaxCerts is the most certificates one sample may carry (and hosts the owner may list).
const MaxCerts = 20

// MaxCertDNSNames is the most DNS names kept per certificate.
const MaxCertDNSNames = 10

// Detected is what the agent found on the machine.
type Detected struct {
	Docker   bool     `json:"docker"`              // the Docker proxy (or socket) answers
	Services []string `json:"services,omitempty"`  // systemd units found: nginx, apache2, httpd, postgresql, mysql, mariadb, redis-server, redis
	TLSPorts []int    `json:"tls_ports,omitempty"` // listening ports that complete a TLS handshake on 127.0.0.1
}

// Proc is one of the top processes by CPU or memory. Only the executable
// name is sent, never the command line (it can hold secrets).
type Proc struct {
	PID    int32   `json:"pid"`
	Name   string  `json:"name"`
	CPU    float64 `json:"cpu"`     // percent of one core
	MemPct float64 `json:"mem_pct"` // percent of total RAM
	RSS    uint64  `json:"rss"`     // bytes
}

// Port is a listening socket.
type Port struct {
	Proto string `json:"proto"` // tcp, tcp6, udp, udp6
	Addr  string `json:"addr"`  // bound address, e.g. 0.0.0.0 or 127.0.0.1
	Port  uint16 `json:"port"`
}

// Service is the state of a system service (systemd unit or Windows service).
// Agents send every failed service plus the ones the owner watches.
type Service struct {
	Name   string `json:"name"`
	Active string `json:"active"` // systemd ActiveState: active, failed, inactive, ...
	Sub    string `json:"sub,omitempty"`
}

// Limits the hub enforces on Procs, Ports and Services per sample.
const (
	MaxProcs    = 20
	MaxPorts    = 256
	MaxServices = 128
)

// Event is a state change sent immediately (service down, login, ...).
type Event struct {
	TS      int64  `json:"ts"`
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
	Detail  string `json:"detail,omitempty"`
	// Security events (milestone 3), all optional:
	From   string `json:"from,omitempty"`   // remote IP, for logins
	Method string `json:"method,omitempty"` // publickey, password, keyboard-interactive, rdp, network
	Count  int    `json:"count,omitempty"`  // for login_failed: failures summed over the batch
}

// Host describes the machine the agent runs on.
type Host struct {
	Hostname        string `json:"hostname"`
	OS              string `json:"os"`
	Platform        string `json:"platform,omitempty"`
	PlatformVersion string `json:"platform_version,omitempty"`
	Kernel          string `json:"kernel,omitempty"`
	Arch            string `json:"arch"`
	BootTime        int64  `json:"boot_time,omitempty"`
	// Legacy is set by the agent built for Windows Server 2008 R2 and 2012:
	// same metrics, no Runbooks.
	Legacy bool `json:"legacy,omitempty"`
	// MachineID is a hash of the system's machine id: a reinstall on the
	// same computer reconnects its server instead of adding a second one.
	MachineID string `json:"machine_id,omitempty"`
}

// Batch is the body of POST /v1/ingest (gzip JSON).
type Batch struct {
	V            int      `json:"v"`
	AgentVersion string   `json:"agent_version"`
	Host         Host     `json:"host"`
	Samples      []Sample `json:"samples"`
	Events       []Event  `json:"events,omitempty"`
	// Security is sent at start, every 6 hours and when it changes.
	Security *Security `json:"security,omitempty"`
	// Actions is the Runbooks catalog (milestone 5): sent at start, every 5
	// minutes when it changed, and after a hub request (NeedActions).
	Actions *ActionCatalog `json:"actions,omitempty"`
}

// IngestResponse is returned by POST /v1/ingest.
type IngestResponse struct {
	ConfigVersion int `json:"config_version"`
	Accepted      int `json:"accepted"`
	// IntervalSec is how often the hub wants samples (0 = keep the current
	// interval). Added in v1 responses; older agents ignore it.
	IntervalSec int `json:"interval_s,omitempty"`
	// WatchServices lists services the owner wants reported even when they
	// are healthy (and alerted on when they stop).
	WatchServices []string `json:"watch_services,omitempty"`
	// Tripwires replaces the agent's tripwires when present (nil = unchanged).
	Tripwires *[]Tripwire `json:"tripwires,omitempty"`
	// GuardSites replaces the Website Guard folders the agent watches when
	// present (nil = unchanged).
	GuardSites *[]GuardSite `json:"guard_sites,omitempty"`
	// TLSHosts replaces the hosts whose local certificates the agent checks
	// when present (nil = unchanged).
	TLSHosts *[]string `json:"tls_hosts,omitempty"`
	// NeedPackages asks for the full package list in the next Security send
	// (first report, hub restarted with an empty store, or hash mismatch).
	NeedPackages bool `json:"need_packages,omitempty"`
	// UpdateNow asks the agent to start its updater (the owner pressed
	// "Update now"); the updater asks the hub and verifies the release itself.
	UpdateNow bool `json:"update_now,omitempty"`
	// Runs are queued Runbook runs, delivered on every ingest reply (the agent
	// also long-polls GET /v1/agent/runs).
	Runs []RunDelivery `json:"runs,omitempty"`
	// NeedActions asks for the action catalog in the next batch (the hub has
	// none stored for this server).
	NeedActions bool `json:"need_actions,omitempty"`
}

// Tripwire is a log pattern the owner set in the app (paid plans). The
// agent sends only matching lines, cut to 500 characters.
type Tripwire struct {
	ID      string `json:"id"`
	Path    string `json:"path"`
	Pattern string `json:"pattern"`
	Plain   bool   `json:"plain,omitempty"`
}

// Event kinds sent by agents.
const (
	EventTripwire           = "tripwire"            // Subject: tripwire ID, Detail: the line
	EventTripwireSuppressed = "tripwire_suppressed" // Subject: tripwire ID, Detail: how many more matched
	EventTripwireError      = "tripwire_error"      // Subject: tripwire ID, Detail: why it cannot run
)

// MaxEventsPerBatch is the most events one batch may carry.
const MaxEventsPerBatch = 100

// EnrollRequest is the body of POST /v1/enroll.
type EnrollRequest struct {
	Code         string `json:"code"`
	Host         Host   `json:"host"`
	AgentVersion string `json:"agent_version"`
}

// EnrollResponse is returned by POST /v1/enroll.
type EnrollResponse struct {
	ServerID string `json:"server_id"`
	Token    string `json:"token"`
	// Reused is set when this computer was already in the account: the agent
	// was reconnected to that server (Name) instead of adding a new one.
	Reused bool   `json:"reused,omitempty"`
	Name   string `json:"name,omitempty"`
}

// Encode writes b as gzip-compressed JSON.
func Encode(w io.Writer, b *Batch) error {
	zw := gzip.NewWriter(w)
	if err := json.NewEncoder(zw).Encode(b); err != nil {
		zw.Close()
		return err
	}
	return zw.Close()
}

// Decode reads gzip-compressed JSON into b. Unknown fields are ignored.
func Decode(r io.Reader, b *Batch) error { return DecodeLimit(r, b, 0) }

// DecodeLimit is Decode with a cap on the decompressed size (0 = no cap),
// which protects the hub against gzip bombs.
func DecodeLimit(r io.Reader, b *Batch, max int64) error {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("payload: gzip: %w", err)
	}
	defer zr.Close()
	var src io.Reader = zr
	var lim *io.LimitedReader
	if max > 0 {
		lim = &io.LimitedReader{R: zr, N: max + 1}
		src = lim
	}
	if err := json.NewDecoder(src).Decode(b); err != nil {
		if lim != nil && lim.N <= 0 {
			return ErrTooLarge
		}
		return fmt.Errorf("payload: json: %w", err)
	}
	if b.V < 1 || b.V > Version {
		return fmt.Errorf("%w: %d", ErrVersion, b.V)
	}
	return nil
}
