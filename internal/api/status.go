package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/radowitz/meridian/internal/apply"
	"github.com/radowitz/meridian/internal/compile"
	"github.com/radowitz/meridian/internal/hostexec"
	"github.com/radowitz/meridian/internal/mesh"
	"github.com/radowitz/meridian/internal/validate"
)

// GET /api/status: the panel's cheap, read-only summary for the top bar.
// It answers four questions without side effects and without heavy
// payloads (no Mesh plan, no probe catalog, no job items):
//
//   - is the host agent reachable right now (one health call, short timeout);
//   - does the stored topology compile, and do the gateway's files equal
//     what is INSTALLED on the gateway (compared with the installed
//     manifest's file hashes, not with the applied snapshot: an apply
//     without install updates the snapshot but not the host, and remote
//     nodes are not part of the gateway's install);
//   - every managed node's own install state (nodes, node_state.go): each
//     remote node against what was last installed on it, so installing one
//     remote node on its own does not make the others, or the gateway,
//     look pending;
//   - is a host transaction unfinished;
//   - the running / last state of the lists job, the unlock probe job and
//     the Mesh deployment.
//
// install.state:
//
//	in_sync        the gateway's files compile to exactly the installed ones
//	changed        compiles, the gateway's files differ from the installed ones
//	not_installed  nothing of Meridian is installed on this host
//	invalid        the stored topology does not compile (draft with errors)
//	unknown        installed, but the manifest carries no canonical hash
//	               (adopted legacy install): cannot compare
//
// applied_matches says whether the stored topology equals the last applied
// snapshot; "changed" with applied_matches=true is "applied but not installed".

const statusAgentTimeout = 3 * time.Second

type statusAgent struct {
	Configured bool   `json:"configured"`
	OK         bool   `json:"ok"`
	Error      string `json:"error,omitempty"`
}

// statusPrevious is the snapshot a rollback restores.
type statusPrevious struct {
	Version   int64  `json:"version"`
	CreatedAt string `json:"created_at,omitempty"`
}

type statusInstall struct {
	State            string           `json:"state"`
	InstalledVersion *int64           `json:"installed_version"`
	InstalledAt      string           `json:"installed_at,omitempty"`
	Origin           string           `json:"origin,omitempty"`
	AppliedMatches   bool             `json:"applied_matches"`
	Applied          bool             `json:"applied"`
	Error            string           `json:"error,omitempty"`
	Issues           []validate.Issue `json:"issues,omitempty"`
}

type statusJob struct {
	// none | running | done | failed | cancelled | timeout | interrupted |
	// published | compensating | compensation_failed | withdrawn …
	State      string `json:"state"`
	Running    bool   `json:"running"`
	ID         string `json:"id,omitempty"`
	StartedAt  string `json:"started_at,omitempty"`
	FinishedAt string `json:"finished_at,omitempty"`
	Error      string `json:"error,omitempty"`
}

type statusView struct {
	Carrying       *carryingView `json:"carrying,omitempty"`
	Agent          statusAgent   `json:"agent"`
	ListsAvailable bool          `json:"lists_available"`
	ProbeAvailable bool          `json:"probe_available"`
	// ProbeReason says why ProbeAvailable is false: "not_configured" (the
	// panel was started without a probe channel) or "agent_unreachable"
	// (the channel is configured but meridian-host did not answer the
	// health call). Empty when a probe could run now.
	ProbeReason string `json:"probe_reason,omitempty"`
	// ProbeError is the agent's health error for "agent_unreachable".
	ProbeError string        `json:"probe_error,omitempty"`
	Install    statusInstall `json:"install"`
	// PreviousAvailable: a previous snapshot exists, so a rollback has
	// something to go back to.
	PreviousAvailable bool `json:"previous_available"`
	// Previous: what a rollback goes back to (absent when unknown).
	Previous *statusPrevious    `json:"previous,omitempty"`
	Pending  *apply.PendingView `json:"pending"`
	// Nodes is every managed node's install state; PendingNodes counts the
	// rows with pending true.
	Nodes        []nodeInstallState `json:"nodes"`
	PendingNodes int                `json:"pending_nodes"`
	// DeployRun is the open run of the ordered deployment guide (active or
	// stopped), absent when none.
	DeployRun *deployStatus `json:"deploy_run,omitempty"`
	// EndpointAccess is the gateway's handling of LAN traffic to tunnel
	// endpoints, from the stored topology's compile: domestic endpoints
	// direct, foreign ones through the default group, unsafe ones dropped
	// (validate.EndpointAccess). Absent when the topology does not compile.
	EndpointAccess *endpointAccessView `json:"endpoint_access,omitempty"`
	Jobs           struct {
		Lists  statusJob       `json:"lists"`
		Unlock statusUnlockJob `json:"unlock"`
		Mesh   statusJob       `json:"mesh"`
	} `json:"jobs"`
}

func (s *Server) getStatus(w http.ResponseWriter, r *http.Request) {
	var v statusView
	v.Agent = s.agentStatus(r.Context())
	v.ListsAvailable = s.Lists != nil && v.Agent.OK
	v.ProbeAvailable, v.ProbeReason, v.ProbeError = probeState(s.Prober != nil, v.Agent)

	ap := s.applier(true)
	pending, err := ap.Pending()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	v.Pending = pending
	inst, err := ap.Installed()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	t, err := s.topology()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	v.PreviousAvailable = ap.PreviousAvailable()
	if ver, at, ok := ap.PreviousSnapshot(); ok {
		v.Previous = &statusPrevious{Version: ver, CreatedAt: at}
	}
	// All projections of this response must see the same compilation,
	// including its validation error on an incomplete draft.
	built, buildErr := s.compileStatus(t)
	v.Install = built.installState(ap, inst, buildErr)
	v.Nodes = s.nodeStatesFor(t, built.nodes, v.Install)
	if v.Nodes == nil {
		v.Nodes = []nodeInstallState{}
	}
	for _, n := range v.Nodes {
		if n.Pending {
			v.PendingNodes++
		}
	}
	v.DeployRun = s.deployStatusOf()
	if buildErr == nil {
		v.EndpointAccess = newEndpointAccessView(slices.Clone(built.endpoints))
	}

	v.Jobs.Lists = statusJob{State: "none"}
	if j := s.currentListsJob(); j != nil {
		v.Jobs.Lists = statusJob{State: j.State, Running: j.State == "running", ID: j.ID, StartedAt: j.StartedAt.Format(time.RFC3339), Error: j.Error}
		if j.FinishedAt != nil {
			v.Jobs.Lists.FinishedAt = j.FinishedAt.Format(time.RFC3339)
		}
	}

	v.Jobs.Unlock = s.unlockJobStatus()

	v.Jobs.Mesh = statusJob{State: "none"}
	if j, err := (&mesh.Deployer{Dir: s.meshDir()}).Load(); err != nil {
		v.Jobs.Mesh = statusJob{State: "error", Error: err.Error()}
	} else if j != nil {
		v.Jobs.Mesh = statusJob{
			State: j.State, ID: j.RunID, StartedAt: j.Started, Error: j.Error,
			Running: j.State == mesh.StateRunning || j.State == mesh.StateCompensating,
		}
		if !v.Jobs.Mesh.Running {
			v.Jobs.Mesh.FinishedAt = j.Updated
		}
	}
	// Opt in only for the shell. Limit the extra agent wait and omit the
	// field on timeout so the independent upstream read remains available.
	if r.URL.Query().Get("carrying") == "1" {
		ctx, cancel := context.WithTimeout(r.Context(), 500*time.Millisecond)
		c := s.carryingHub(ctx, t)
		if ctx.Err() == nil {
			v.Carrying = &c
		}
		cancel()
	}
	writeJSON(w, http.StatusOK, v)
}

// probeState decides whether an unlock probe can run now. A configured
// probe channel is not enough: the probe is executed by meridian-host, so
// an unreachable agent makes it unavailable, and the reason says which.
func probeState(configured bool, agent statusAgent) (ok bool, reason, detail string) {
	switch {
	case !configured:
		return false, "not_configured", ""
	case !agent.OK:
		return false, "agent_unreachable", agent.Error
	default:
		return true, "", ""
	}
}

// agentStatus asks the host agent for its health once, with a short timeout.
func (s *Server) agentStatus(ctx context.Context) statusAgent {
	switch {
	case s.Host != nil:
		ctx, cancel := context.WithTimeout(ctx, statusAgentTimeout)
		defer cancel()
		_, err := s.Host.Do(ctx, hostexec.Request{Action: hostexec.ActionHealth, RequestID: "status-" + randHex(4)})
		if err != nil {
			return statusAgent{Configured: true, Error: err.Error()}
		}
		return statusAgent{Configured: true, OK: true}
	case s.Activate != nil:
		return statusAgent{Configured: true, OK: true, Error: "test shim"}
	default:
		return statusAgent{Error: apply.ErrNoHostExec.Error()}
	}
}

func (s *Server) installState(ap apply.Applier, inst apply.Manifest, build func() (*compile.Bundle, error)) statusInstall {
	b, err := build()
	return compareInstall(ap, inst, err, func(applied string) bool { return applied == b.Canonical() }, func() bool {
		d, err := ap.InstalledDiff(b)
		return err == nil && d != nil && d.Empty()
	})
}

func compareInstall(ap apply.Applier, inst apply.Manifest, err error, matches func(string) bool, inSync func() bool) statusInstall {
	var out statusInstall
	if !inst.Empty() {
		v := inst.Version
		out.InstalledVersion = &v
		out.InstalledAt = inst.CreatedAt
		out.Origin = inst.Origin
	}
	if err != nil {
		out.State = "invalid"
		out.Error = err.Error()
		var ve *compile.ValidationError
		if errors.As(err, &ve) {
			for _, iss := range ve.Result.Issues {
				if iss.Severity == validate.SeverityError {
					out.Issues = append(out.Issues, iss)
				}
			}
		}
		return out
	}
	if applied, ok, err := ap.AppliedCanonical(); err == nil && ok {
		out.Applied = true
		out.AppliedMatches = matches(applied)
	}
	switch {
	case inst.Empty():
		out.State = "not_installed"
	case inst.Withdrawn():
		// Down to the LAN guard (POST /api/host/withdraw).
		out.State = "withdrawn"
	case inst.Canonical == "":
		out.State = "unknown"
	default:
		// The gateway's own files against its installed manifest (hashes of
		// the redacted bodies on both sides). Only the gateway's files: a
		// remote node provisioned on its own changes the canonical text of
		// the whole topology, never the gateway's install.
		if inSync() {
			out.State = "in_sync"
		} else {
			out.State = "changed"
		}
	}
	return out
}

// endpointAccessView: counts per class (direct, tunnel, blocked) and every
// endpoint with its class and reason. The panel's one-line status
// ("局域网到隧道端点：国内直连 / 境外经默认出口") reads the counts; blocked
// rows say why they stay dropped.
type endpointAccessView struct {
	Direct  int                       `json:"direct"`
	Tunnel  int                       `json:"tunnel"`
	Blocked int                       `json:"blocked"`
	Items   []validate.EndpointAccess `json:"items"`
}

func newEndpointAccessView(items []validate.EndpointAccess) *endpointAccessView {
	v := &endpointAccessView{Items: items}
	if v.Items == nil {
		v.Items = []validate.EndpointAccess{}
	}
	for _, e := range items {
		switch e.Class {
		case validate.EndpointDirect:
			v.Direct++
		case validate.EndpointTunnel:
			v.Tunnel++
		default:
			v.Blocked++
		}
	}
	return v
}
