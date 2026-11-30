package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
)

func TestCronScheduleFromTheForm(t *testing.T) {
	for want, form := range map[string]url.Values{
		"every 1m":               {"every": {"every:1"}},
		"every 15m":              {"every": {"every:15"}, "at": {"03:00"}},
		"hourly at :20":          {"every": {"hourly"}, "at": {"07:20"}},
		"daily at 03:30":         {"every": {"daily"}, "at": {"03:30"}},
		"weekly on Sun at 23:05": {"every": {"weekly"}, "at": {"23:05"}, "day": {"Sun"}},
		"daily at 00:00":         {"every": {"daily"}},
	} {
		r := &http.Request{Method: http.MethodPost, PostForm: form, Form: form}
		if got := cronSchedule(r); got != want {
			t.Errorf("cronSchedule(%v) = %q, want %q", form, got, want)
		}
	}
}

func TestCronSection(t *testing.T) {
	h, b := vhostBrowser(t)
	last := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	jobs := []ops.CronJobView{
		{ID: 1, Schedule: "every 5m", Script: "public/wp-cron.php", Args: []string{}, Enabled: true, LastRun: last, NextRun: last.Add(5 * time.Minute), LastResult: "success"},
		{ID: 2, Schedule: "daily at 03:30", Script: "artisan", Args: []string{"schedule:run", "--quiet"}, Enabled: false, LastRun: last, LastResult: "exit-code", ExitStatus: 255},
	}
	h.agent.on("cron.list", func(*api.Actor, string, json.RawMessage) (any, error) { return jobs, nil })
	body := b.do("GET", "/vhosts/v00006", nil).Body.String()
	for _, want := range []string{
		`<h2>Cron jobs</h2>`,
		`<code>public/wp-cron.php</code>`,
		`<code>artisan schedule:run --quiet</code> <span class="badge suspended">paused</span>`,
		`2026-11-30 10:00 UTC <span class="badge active">ok</span>`,
		`every 5m<br><small class="muted">next 2026-11-30 10:05 UTC</small>`,
		`<span class="badge failed">exit 255</span>`,
		`action="/vhosts/v00006/cron/1/run"`,
		`action="/vhosts/v00006/cron/1/pause"`,
		`action="/vhosts/v00006/cron/2/resume"`,
		`action="/vhosts/v00006/cron/2/delete" class="inline" data-confirm="Delete the cron job running artisan?"`,
		`href="/vhosts/v00006/cron/2/log"`,
		`<option value="every:5" selected>every 5 minutes</option>`,
		`<option value="every:1">every minute</option>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("vhost page lacks %q", want)
		}
	}

	var calls []struct {
		op   string
		args ops.CronJobArgs
	}
	for _, op := range []string{"cron.create", "cron.update"} {
		h.agent.on(op, func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
			var a ops.CronJobArgs
			err := json.Unmarshal(raw, &a)
			calls = append(calls, struct {
				op   string
				args ops.CronJobArgs
			}{op, a})
			return nil, err
		})
	}
	var refs []string
	for _, op := range []string{"cron.run", "cron.delete"} {
		h.agent.on(op, func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
			refs = append(refs, op+" "+string(raw))
			return nil, nil
		})
	}
	for path, form := range map[string]url.Values{
		"/vhosts/v00006/cron":          {"script": {" artisan "}, "args": {"schedule:run  --quiet"}, "every": {"every:1"}},
		"/vhosts/v00006/cron/2/resume": {},
		"/vhosts/v00006/cron/1/run":    {},
		"/vhosts/v00006/cron/1/delete": {},
	} {
		if rec := b.do("POST", path, form); rec.Code != http.StatusSeeOther {
			t.Errorf("POST %s = %d", path, rec.Code)
		}
	}
	created := ops.CronJobArgs{VhostID: "v00006", Schedule: "every 1m", Script: "artisan", Args: []string{"schedule:run", "--quiet"}, Enabled: true}
	resumed := ops.CronJobArgs{VhostID: "v00006", JobID: 2, Schedule: "daily at 03:30", Script: "artisan", Args: []string{"schedule:run", "--quiet"}, Enabled: true}
	if len(calls) != 2 || !cronArgsEqual(calls[0].args, created) && !cronArgsEqual(calls[1].args, created) ||
		!cronArgsEqual(calls[0].args, resumed) && !cronArgsEqual(calls[1].args, resumed) {
		t.Errorf("agent calls = %+v", calls)
	}
	slices.Sort(refs)
	if !slices.Equal(refs, []string{`cron.delete {"vhost_id":"v00006","job_id":1}`, `cron.run {"vhost_id":"v00006","job_id":1}`}) {
		t.Errorf("run and delete called %q", refs)
	}
	if rec := b.do("POST", "/vhosts/v00006/cron/x/run", url.Values{}); rec.Code != http.StatusNotFound {
		t.Errorf("a job ID that is not a number = %d", rec.Code)
	}
	if rec := b.do("POST", "/vhosts/v00006/cron/9/pause", url.Values{}); rec.Code != http.StatusNotFound {
		t.Errorf("pausing a missing job = %d", rec.Code)
	}
}

func cronArgsEqual(a, b ops.CronJobArgs) bool {
	return a.VhostID == b.VhostID && a.JobID == b.JobID && a.Schedule == b.Schedule && a.Script == b.Script &&
		slices.Equal(a.Args, b.Args) && a.Enabled == b.Enabled
}

func TestCronLogPage(t *testing.T) {
	h, b := vhostBrowser(t)
	h.agent.on("cron.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.CronJobView{{ID: 3, Schedule: "every 5m", Script: "public/wp-cron.php", Args: []string{}}}, nil
	})
	h.agent.on("cron.log", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.CronLogView{Lines: []string{"2026-11-30T10:00:00+0000 web2 paddock-cron-v00006-3[42]: <b>done</b>"}}, nil
	})
	body := b.do("GET", "/vhosts/v00006/cron/3/log", nil).Body.String()
	for _, want := range []string{`<h1>Cron log</h1>`, `<code>public/wp-cron.php</code> · every 5m`, `&lt;b&gt;done&lt;/b&gt;`} {
		if !strings.Contains(body, want) {
			t.Errorf("cron log page lacks %q", want)
		}
	}
}
