package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

// AwaitInterval is how often Await asks the agent whether a job has finished.
var AwaitInterval = time.Second

// Await runs a long operation and waits for its job to finish, then decodes the job's result
// into result, which may be nil. A failed job comes back as *api.Error. Leaving early, when
// ctx ends, does not stop the job.
func (c *Client) Await(ctx context.Context, op string, actor *api.Actor, adminTOTP string, args, result any) error {
	var job api.JobResult
	if err := c.Call(ctx, op, actor, adminTOTP, args, &job); err != nil {
		return err
	}
	tick := time.NewTicker(AwaitInterval)
	defer tick.Stop()
	for {
		var v JobView
		if err := c.Call(ctx, "job.get", actor, "", map[string]string{"job_id": job.JobID}, &v); err != nil {
			return err
		}
		switch v.Status {
		case state.JobFailed:
			if v.Error == nil {
				return api.Errorf(api.CodeInternal, "job %s failed", job.JobID)
			}
			return v.Error
		case state.JobSucceeded:
			if result == nil || len(v.Result) == 0 {
				return nil
			}
			if err := json.Unmarshal(v.Result, result); err != nil {
				return fmt.Errorf("decode result of job %s: %w", job.JobID, err)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("job %s still runs: %w", job.JobID, ctx.Err())
		case <-tick.C:
		}
	}
}
