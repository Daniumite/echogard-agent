package send

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// PollWait is how long the hub holds GET /v1/agent/runs open when nothing
// is queued; the client waits a little longer than that.
const PollWait = 25 * time.Second

// PollRuns asks the hub for queued runs (long poll: the hub answers at once
// when something is queued, else after about 25 seconds with no runs).
func (c *Client) PollRuns(ctx context.Context) ([]payload.RunDelivery, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url("/v1/agent/runs"), nil)
	if err != nil {
		return nil, err
	}
	r.Header.Set("Authorization", "Bearer "+c.Token)
	r.Header.Set("User-Agent", "monagent/"+c.AgentVersion)
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: PollWait + 15*time.Second}
	}
	resp, err := hc.Do(r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		var out payload.RunsResponse
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			return nil, err
		}
		return out.Runs, nil
	case http.StatusUnauthorized:
		return nil, ErrUnauthorized
	case http.StatusTooManyRequests:
		secs, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		if secs <= 0 {
			secs = 30
		}
		return nil, &RetryAfterError{After: time.Duration(secs) * time.Second}
	default:
		return nil, &StatusError{Code: resp.StatusCode, Msg: httpError(resp).Error()}
	}
}

// RunStarted tells the hub a run began.
func (c *Client) RunStarted(ctx context.Context, id string) error {
	return c.postRun(ctx, id, "started", nil)
}

// RunResult sends the outcome of a run (accepted or rejected).
func (c *Client) RunResult(ctx context.Context, id string, res payload.RunResult) error {
	b, err := json.Marshal(res)
	if err != nil {
		return err
	}
	return c.postRun(ctx, id, "result", b)
}

func (c *Client) postRun(ctx context.Context, id, what string, body []byte) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url("/v1/agent/runs/"+url.PathEscape(id)+"/"+what), bytes.NewReader(body))
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", "Bearer "+c.Token)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "monagent/"+c.AgentVersion)
	resp, err := c.http().Do(r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent, http.StatusOK:
		return nil
	case http.StatusUnauthorized:
		return ErrUnauthorized
	default:
		return &StatusError{Code: resp.StatusCode, Msg: httpError(resp).Error()}
	}
}
