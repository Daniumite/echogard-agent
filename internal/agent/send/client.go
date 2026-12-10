// Package send talks to monhub over HTTPS. Outbound only.
package send

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// ErrUnauthorized means the hub rejected the token (revoked or deleted).
var ErrUnauthorized = errors.New("send: unauthorized (token revoked?)")

// ErrPlanLimit means the account already has as many servers as its plan
// allows (a fleet code cannot add another one).
var ErrPlanLimit = errors.New("server limit reached for this plan")

// RetryAfterError means the hub asked the agent to slow down.
type RetryAfterError struct{ After time.Duration }

func (e *RetryAfterError) Error() string {
	return fmt.Sprintf("send: rate limited, retry after %v", e.After)
}

// Client sends enrollments and batches to the hub.
type Client struct {
	BaseURL      string
	Token        string
	AgentVersion string
	HTTP         *http.Client
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 20 * time.Second}
}

func (c *Client) url(path string) string { return strings.TrimRight(c.BaseURL, "/") + path }

// Enroll exchanges a one-time code for a server id and token.
func (c *Client) Enroll(ctx context.Context, req payload.EnrollRequest) (payload.EnrollResponse, error) {
	var out payload.EnrollResponse
	body, _ := json.Marshal(req)
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url("/v1/enroll"), bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	r.Header.Set("Content-Type", "application/json")
	resp, err := c.http().Do(r)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusPaymentRequired {
		return out, ErrPlanLimit
	}
	if resp.StatusCode != http.StatusOK {
		return out, httpError(resp)
	}
	err = json.NewDecoder(resp.Body).Decode(&out)
	return out, err
}

// Ingest sends one batch.
func (c *Client) Ingest(ctx context.Context, b *payload.Batch) (payload.IngestResponse, error) {
	var out payload.IngestResponse
	var buf bytes.Buffer
	if err := payload.Encode(&buf, b); err != nil {
		return out, err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url("/v1/ingest"), &buf)
	if err != nil {
		return out, err
	}
	r.Header.Set("Authorization", "Bearer "+c.Token)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Content-Encoding", "gzip")
	r.Header.Set("User-Agent", "monagent/"+c.AgentVersion)
	resp, err := c.http().Do(r)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		err = json.NewDecoder(resp.Body).Decode(&out)
		return out, err
	case http.StatusUnauthorized:
		return out, ErrUnauthorized
	case http.StatusTooManyRequests:
		secs, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		if secs <= 0 {
			secs = 30
		}
		return out, &RetryAfterError{After: time.Duration(secs) * time.Second}
	default:
		return out, httpError(resp)
	}
}

// StatusError is an HTTP status the caller may want to act on (404, 409...).
type StatusError struct {
	Code int
	Msg  string
}

func (e *StatusError) Error() string { return e.Msg }

// HTTPStatus returns the status code.
func (e *StatusError) HTTPStatus() int { return e.Code }

// HTTPStatus returns 429.
func (e *RetryAfterError) HTTPStatus() int { return http.StatusTooManyRequests }

// GuardReport sends one Website Guard report (agent token, site_id set).
// Reports can be large and slow to upload, so the default timeout is longer
// than for samples.
func (c *Client) GuardReport(ctx context.Context, rep *payload.GuardReport) (payload.GuardResponse, error) {
	var out payload.GuardResponse
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(zw).Encode(rep); err != nil {
		return out, err
	}
	if err := zw.Close(); err != nil {
		return out, err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url("/v1/guard/report"), &buf)
	if err != nil {
		return out, err
	}
	r.Header.Set("Authorization", "Bearer "+c.Token)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Content-Encoding", "gzip")
	r.Header.Set("User-Agent", "monagent/"+c.AgentVersion)
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 3 * time.Minute}
	}
	resp, err := hc.Do(r)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		err = json.NewDecoder(resp.Body).Decode(&out)
		return out, err
	case http.StatusUnauthorized:
		return out, ErrUnauthorized
	case http.StatusTooManyRequests:
		secs, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		if secs <= 0 {
			secs = 60
		}
		return out, &RetryAfterError{After: time.Duration(secs) * time.Second}
	default:
		return out, &StatusError{Code: resp.StatusCode, Msg: httpError(resp).Error()}
	}
}

func httpError(resp *http.Response) error {
	var e struct {
		Error string `json:"error"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if json.Unmarshal(b, &e) == nil && e.Error != "" {
		return fmt.Errorf("send: %s: %s", resp.Status, e.Error)
	}
	return fmt.Errorf("send: %s", resp.Status)
}
