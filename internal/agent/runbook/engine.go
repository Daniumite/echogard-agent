package runbook

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"path/filepath"
	"sync"
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// Limits on a signed request, from the contract.
const (
	MaxRequestBytes   = 2048
	MaxSignatureBytes = 200
	MaxLifetime       = 120 // seconds between issued_at and expires_at
	ClockSlack        = 30  // seconds
	NonceExtra        = 60  // a nonce is kept until expires_at + this
)

// Request is the JSON the iPhone signs. Nobody re-serialises it: the agent
// verifies the bytes it received and then parses them.
type Request struct {
	V         int               `json:"v"`
	ServerID  string            `json:"server_id"`
	Action    string            `json:"action"`
	Args      map[string]string `json:"args"`
	Nonce     string            `json:"nonce"`
	IssuedAt  int64             `json:"issued_at"`
	ExpiresAt int64             `json:"expires_at"`
	Key       string            `json:"key"`
}

// VerifySignature checks an ECDSA P-256 / SHA-256 DER signature over the
// exact request bytes.
func VerifySignature(pub *ecdsa.PublicKey, request, sig []byte) bool {
	h := sha256.Sum256(request)
	return ecdsa.VerifyASN1(pub, h[:], sig)
}

// Role says who is running the engine.
type Role int

const (
	// RoleAgent runs read actions itself and forwards write actions.
	RoleAgent Role = iota
	// RoleRunner is the root service: it runs write actions only.
	RoleRunner
)

// Forwarder hands a verified write request to the root runner.
type Forwarder func(ctx context.Context, request, sig []byte, timeout time.Duration) (payload.RunResult, error)

// Engine verifies a signed request from scratch and runs it. The agent and
// the root runner each have their own, with their own nonce store.
type Engine struct {
	Dir      string // config dir with actions.d and devices.d (/etc/monagent)
	ServerID string
	Trust    Trust // default RootOwned
	Nonces   *NonceStore
	Now      func() time.Time // default time.Now
	Role     Role
	// Forward is used by the agent for write actions; nil means write
	// actions are refused ("actions disabled").
	Forward Forwarder
	// OnStart is called when a verified request is about to run.
	OnStart func(Request)
	// Limit bounds concurrent runs (default: 2 at once, 1 per action).
	Limit *Limiter
	// ScriptsDir is where install requests put scripts (default
	// DefaultScriptsDir).
	ScriptsDir string

	once sync.Once
}

// Outcome is the result of one request plus what was parsed from it, for
// the audit log. Req is filled as far as the bytes could be read.
type Outcome struct {
	Result payload.RunResult
	Req    Request
	Action Action
}

func (e *Engine) init() {
	e.once.Do(func() {
		if e.Trust == nil {
			e.Trust = RootOwned
		}
		if e.Now == nil {
			e.Now = time.Now
		}
		if e.Limit == nil {
			e.Limit = NewLimiter(2)
		}
	})
}

func reject(reason string) payload.RunResult {
	return payload.RunResult{Status: payload.RunRejected, Reason: reason}
}

// Run verifies and runs one request. It never panics on bad input.
func (e *Engine) Run(ctx context.Context, request, sig []byte) Outcome {
	return e.RunWith(ctx, request, sig, e.OnStart)
}

// RunWith is Run with its own start callback (the agent posts "started" for
// one particular run).
func (e *Engine) RunWith(ctx context.Context, request, sig []byte, onStart func(Request)) Outcome {
	e.init()
	var out Outcome
	fail := func(reason string) Outcome { out.Result = reject(reason); return out }

	if !Enabled(e.Dir) {
		return fail(payload.ReasonActionsDisabled)
	}
	if len(request) == 0 || len(request) > MaxInstallRequestBytes || len(sig) == 0 || len(sig) > MaxSignatureBytes {
		return fail(payload.ReasonBadSignature)
	}
	// Only the key and the version are read before the signature is checked.
	var head struct {
		Key string `json:"key"`
		V   int    `json:"v"`
	}
	if json.Unmarshal(request, &head) != nil || (head.V != 2 && len(request) > MaxRequestBytes) {
		return fail(payload.ReasonBadSignature)
	}
	out.Req.Key = head.Key
	if !ValidFingerprint(head.Key) {
		return fail(payload.ReasonUnknownDevice)
	}
	devs := LoadDevices(filepath.Join(e.Dir, DevicesDir), e.Trust)
	dev, ok := devs.Find(head.Key)
	if !ok {
		return fail(payload.ReasonUnknownDevice)
	}
	if !VerifySignature(dev.Key, request, sig) {
		return fail(payload.ReasonBadSignature)
	}
	// Signed by a paired device: now the rest may be read.
	if head.V == 2 {
		return e.runInstall(ctx, request, sig, onStart, out)
	}
	var req Request
	if err := json.Unmarshal(request, &req); err != nil || req.V != 1 || !ValidNonce(req.Nonce) {
		return fail(payload.ReasonBadSignature)
	}
	out.Req = req
	if req.ServerID != e.ServerID {
		return fail(payload.ReasonWrongServer)
	}
	now := e.Now().Unix()
	if now < req.IssuedAt-ClockSlack || now > req.ExpiresAt+ClockSlack || req.ExpiresAt-req.IssuedAt > MaxLifetime || req.ExpiresAt < req.IssuedAt {
		return fail(payload.ReasonExpired)
	}
	fresh, err := e.Nonces.Use(req.Nonce, req.ExpiresAt+NonceExtra, now)
	if err != nil {
		return fail(payload.ReasonReplayed) // fails closed when the store cannot record
	}
	if !fresh {
		return fail(payload.ReasonReplayed)
	}
	acts := LoadActions(filepath.Join(e.Dir, ActionsDir), e.Trust)
	act, ok := acts.Find(req.Action)
	if !ok {
		return fail(payload.ReasonUnknownAction)
	}
	out.Action = act
	argv, ok := orderArgs(act, req.Args)
	if !ok {
		return fail(payload.ReasonBadArgs)
	}
	switch {
	case e.Role == RoleRunner && act.Mode != payload.ModeWrite:
		return fail(payload.ReasonUnknownAction) // the root runner never runs read actions
	case e.Role == RoleAgent && act.Mode == payload.ModeWrite && e.Forward == nil:
		return fail(payload.ReasonActionsDisabled)
	}

	release, err := e.Limit.Acquire(ctx, act.Name)
	if err != nil {
		out.Result = payload.RunResult{Status: payload.RunFailed, ExitCode: -1, Reason: "canceled"}
		return out
	}
	defer release()
	if e.Now().Unix() > req.ExpiresAt+ClockSlack { // waited behind an earlier run of the same action
		return fail(payload.ReasonExpired)
	}
	if onStart != nil {
		onStart(req)
	}
	if e.Role == RoleAgent && act.Mode == payload.ModeWrite {
		wait := time.Duration(act.Timeout)*time.Second + 15*time.Second
		res, err := e.Forward(ctx, request, sig, wait)
		if err != nil {
			res = payload.RunResult{Status: payload.RunFailed, ExitCode: -1, Reason: "the root runner did not answer: " + truncRunes(err.Error(), 100)}
		}
		out.Result = CleanResult(res)
		return out
	}
	out.Result = Execute(ctx, act, argv)
	return out
}

// runInstall handles a version-2 request whose signature was verified: the
// agent hands it to the root runner, which installs the action.
func (e *Engine) runInstall(ctx context.Context, request, sig []byte, onStart func(Request), out Outcome) Outcome {
	fail := func(reason string) Outcome { out.Result = reject(reason); return out }
	var req installRequest
	if err := json.Unmarshal(request, &req); err != nil || req.V != 2 || req.Op != OpInstall || !ValidNonce(req.Nonce) {
		return fail(payload.ReasonBadSignature)
	}
	out.Req = Request{V: 2, ServerID: req.ServerID, Action: "install:" + req.Install.Name, Nonce: req.Nonce,
		IssuedAt: req.IssuedAt, ExpiresAt: req.ExpiresAt, Key: req.Key}
	if req.ServerID != e.ServerID {
		return fail(payload.ReasonWrongServer)
	}
	now := e.Now().Unix()
	if now < req.IssuedAt-ClockSlack || now > req.ExpiresAt+ClockSlack || req.ExpiresAt-req.IssuedAt > MaxLifetime || req.ExpiresAt < req.IssuedAt {
		return fail(payload.ReasonExpired)
	}
	if !InstallSupported() {
		return fail(payload.ReasonNoInstall)
	}
	if e.Role == RoleAgent && e.Forward == nil {
		return fail(payload.ReasonActionsDisabled)
	}
	fresh, err := e.Nonces.Use(req.Nonce, req.ExpiresAt+NonceExtra, now)
	if err != nil || !fresh {
		return fail(payload.ReasonReplayed)
	}
	// Checked here too, so the agent rejects a bad action without waking
	// the runner; the runner checks again before writing.
	if _, _, err := InstallFiles(req.Install, scriptsDirFor(e.ScriptsDir)); err != nil {
		return fail(payload.ReasonBadAction + ": " + truncRunes(err.Error(), 120))
	}
	release, err := e.Limit.Acquire(ctx, out.Req.Action)
	if err != nil {
		out.Result = payload.RunResult{Status: payload.RunFailed, ExitCode: -1, Reason: "canceled"}
		return out
	}
	defer release()
	if onStart != nil {
		onStart(out.Req)
	}
	if e.Role == RoleAgent {
		res, err := e.Forward(ctx, request, sig, 45*time.Second)
		if err != nil {
			res = payload.RunResult{Status: payload.RunFailed, ExitCode: -1, Reason: "the root runner did not answer: " + truncRunes(err.Error(), 100)}
		}
		out.Result = CleanResult(res)
		return out
	}
	out.Result = e.install(req.Install)
	return out
}

// orderArgs returns the argument values in the order the action file lists
// them. Every declared arg must be present with an allowed value and nothing
// else may be given.
func orderArgs(a Action, given map[string]string) ([]string, bool) {
	if len(given) != len(a.Args) {
		return nil, false
	}
	argv := make([]string, 0, len(a.Args))
	for _, d := range a.Args {
		v, ok := given[d.Name]
		if !ok {
			return nil, false
		}
		found := false
		for _, allowed := range d.Values {
			if v == allowed {
				found = true
				break
			}
		}
		if !found {
			return nil, false
		}
		argv = append(argv, v)
	}
	return argv, true
}

// Limiter allows one run per action and at most N runs at once.
type Limiter struct {
	sem chan struct{}
	mu  sync.Mutex
	per map[string]chan struct{}
}

// NewLimiter returns a limiter for n concurrent runs.
func NewLimiter(n int) *Limiter {
	return &Limiter{sem: make(chan struct{}, n), per: map[string]chan struct{}{}}
}

// Acquire waits for the action's turn and a free slot. Call the returned
// function when the run is over.
func (l *Limiter) Acquire(ctx context.Context, action string) (func(), error) {
	l.mu.Lock()
	ch := l.per[action]
	if ch == nil {
		ch = make(chan struct{}, 1)
		l.per[action] = ch
	}
	l.mu.Unlock()
	select {
	case ch <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case l.sem <- struct{}{}:
	case <-ctx.Done():
		<-ch
		return nil, ctx.Err()
	}
	return func() { <-l.sem; <-ch }, nil
}
