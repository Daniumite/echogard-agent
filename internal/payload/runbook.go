package payload

// Runbooks and Quick Fix (milestone 5). Contract: docs/m5-runbooks-api.md.
// Actions are scripts the server admin placed on the server; runs are
// requests signed by a paired iPhone. The command path never leaves the
// server.

// ActionCatalog is what the agent reports about its actions. Sent at start,
// every 5 minutes when it changed, and after a hub request.
type ActionCatalog struct {
	Enabled bool           `json:"enabled"` // install.sh --actions was run
	Actions []ActionInfo   `json:"actions"`
	Devices []PairedDevice `json:"devices"`
	Errors  []string       `json:"errors,omitempty"` // "restart-nginx.yml: command is group-writable"
	Hash    string         `json:"hash"`             // SHA-256 of the canonical catalog, to skip unchanged sends
	// Install says the agent understands version-2 install requests
	// (docs/m5-runbooks-api.md section 7): Linux agents from this version on.
	Install bool `json:"install,omitempty"`
}

// InstallSpec is the action a version-2 request asks the root runner to
// install: the fields of an action file plus the script itself.
type InstallSpec struct {
	Name        string      `json:"name"`
	Title       string      `json:"title"`
	Description string      `json:"description"`
	Mode        string      `json:"mode"`
	Timeout     int         `json:"timeout"`
	Args        []ActionArg `json:"args"`
	Script      string      `json:"script"`
	Replace     bool        `json:"replace"`
}

// MaxInstallScript is the largest script an install request may carry.
const MaxInstallScript = 16 << 10

// ActionInfo is one action as the app shows it.
type ActionInfo struct {
	Name        string      `json:"name"`
	Title       string      `json:"title"`
	Description string      `json:"description,omitempty"`
	Mode        string      `json:"mode"`    // read | write
	Timeout     int         `json:"timeout"` // seconds
	Args        []ActionArg `json:"args,omitempty"`
}

// ActionArg is one allowed argument with the values it may take.
type ActionArg struct {
	Name   string   `json:"name"`
	Values []string `json:"values"`
}

// PairedDevice is an iPhone key paired on the server.
type PairedDevice struct {
	Fingerprint string `json:"fingerprint"`
	Name        string `json:"name"`
	PairedAt    int64  `json:"paired_at"`
}

// Limits on the catalog the hub accepts.
const (
	MaxActions       = 50
	MaxActionArgs    = 4
	MaxActionValues  = 20
	MaxDevices       = 10
	MaxCatalogErrors = 20
	MaxCatalogErrLen = 200
)

// Action modes.
const (
	ModeRead  = "read"  // runs as monagent
	ModeWrite = "write" // runs as root through monagent-actions.socket
)

// RunDelivery is a queued run handed to the agent: the exact bytes the
// iPhone signed and its DER signature, both standard base64.
type RunDelivery struct {
	ID        string `json:"id"`
	Request   string `json:"request"`
	Signature string `json:"signature"`
}

// RunsResponse is returned by GET /v1/agent/runs (the long poll).
type RunsResponse struct {
	Runs []RunDelivery `json:"runs"`
}

// Run statuses.
const (
	RunQueued   = "queued"
	RunSent     = "sent"
	RunRunning  = "running"
	RunOK       = "ok"
	RunFailed   = "failed"
	RunTimeout  = "timeout"
	RunRejected = "rejected"
	RunExpired  = "expired"
)

// Rejection reasons.
const (
	ReasonBadSignature    = "bad signature"
	ReasonUnknownDevice   = "unknown device"
	ReasonExpired         = "expired"
	ReasonReplayed        = "replayed"
	ReasonWrongServer     = "wrong server"
	ReasonUnknownAction   = "unknown action"
	ReasonBadArgs         = "bad args"
	ReasonActionsDisabled = "actions disabled"
	ReasonExists          = "exists"
	ReasonBadAction       = "bad action"
	ReasonNoInstall       = "install not supported"
)

// MaxRunOutput is how many bytes of output a run result carries.
const MaxRunOutput = 4096

// RunResult is the body of POST /v1/agent/runs/{id}/result.
type RunResult struct {
	Status     string `json:"status"` // ok | failed | timeout | rejected
	ExitCode   int    `json:"exit_code"`
	DurationMs int64  `json:"duration_ms"`
	Output     string `json:"output"`
	Truncated  bool   `json:"truncated"`
	Reason     string `json:"reason"`
}
