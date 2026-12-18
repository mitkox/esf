package factory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/sandbox/cube"
)

// OrderProgram names an operator-installed executable in the pinned Cube.
// Content is delivered in a file and cannot affect command selection.
type OrderProgram struct{ Path, Digest string }
type OrderRuntime struct {
	Template, PolicyDigest, ControlURL, SocketPath string
	UID, TimeoutSeconds                            int
	AllowOut                                       []string
	// TrialSplitEgress is set only when the trial contract explicitly
	// configured the four split guest-class allowlists. Otherwise trial guests
	// keep the relay-only legacy boundary regardless of AllowOut.
	TrialSplitEgress                                          bool
	ObserverKey                                               []byte
	Planner, Builder, Installer, Verifier                     OrderProgram
	Model, Harness, HarnessDigest, PromptVersion, AgentDigest string
	// SampleProbe renders a checkpoint sample from a confirmed producer tree.
	// It is a separate pinned program; a sample is never a code patch.
	SampleProbe OrderProgram
}

// V2TrialGuestSpec builds the disposable browser guest for one trial. Legacy
// profiles and profile-less callers keep the relay-only egress boundary. Only
// when TrialSplitEgress is explicitly set does the guest receive AllowOut
// (which must include the relay); public internet is explicitly denied in
// both cases. The specification carries no gateway credential or coordinator
// key; the guest receives its one-time channel ticket separately.
//
// The production launch path is V2Desk.LaunchOrderV2Trial (order_trial.go),
// which verifies the sealed candidate, instructions and assignment before it
// creates this guest. The helper only describes the guest boundary so the
// transport tests can prove it without creating a guest.
func (r OrderRuntime) V2TrialGuestSpec(relay, orderID, effectID string) (sandbox.Spec, error) {
	var spec sandbox.Spec
	if r.Template == "" || r.TimeoutSeconds <= 0 || r.TimeoutSeconds > 7200 {
		return spec, errors.New("invalid trial execution settings")
	}
	if !orderName.MatchString(orderID) || !v2EffectIDShape.MatchString(effectID) {
		return spec, errors.New("invalid trial order or effect")
	}
	var network sandbox.Network
	if !r.TrialSplitEgress {
		// Legacy profiles and runtime-only callers keep the relay-only trial
		// boundary even if trial.allow_out carries broader destinations.
		var err error
		network, err = cube.RelayNetwork(relay)
		if err != nil {
			return spec, err
		}
	} else {
		if len(r.AllowOut) == 0 {
			return spec, errors.New("split trial egress requires an allowlist")
		}
		// The profile trial allowlist includes the relay plus only the approved
		// candidate, identity and slice database endpoints. Internet remains
		// explicitly denied and every entry is validated at host granularity.
		relayHost, err := cube.AllowOutHost(relay)
		if err != nil {
			return spec, err
		}
		allowed := false
		for _, entry := range r.AllowOut {
			host, hostErr := cube.AllowOutHost(entry)
			if hostErr != nil {
				return spec, hostErr
			}
			if host == relayHost {
				allowed = true
			}
		}
		if !allowed {
			return spec, errors.New("trial relay is not in the configured trial allowlist")
		}
		network, err = cube.GuestNetwork(r.AllowOut)
		if err != nil {
			return spec, err
		}
	}
	return sandbox.Spec{
		Template:    r.Template,
		IdleTimeout: time.Duration(r.TimeoutSeconds) * time.Second,
		Metadata: map[string]string{
			v2MetadataOrigin:  v2OriginV2,
			v2MetadataOrder:   orderID,
			v2MetadataEffect:  effectID,
			v2MetadataPurpose: V2PhaseTrial,
		},
		Network: network,
	}, nil
}

func (p OrderProgram) verify(ctx context.Context, sb sandbox.Sandbox) error {
	if !strings.HasPrefix(p.Path, "/opt/") || filepath.Clean(p.Path) != p.Path || !evidenceDigestShapePattern.MatchString(p.Digest) {
		return errors.New("invalid or unpinned work order tool")
	}
	ex, err := sb.Execute(ctx, sandbox.Command{Argv: []string{"sha256sum", "--", p.Path}})
	if err != nil || !ex.Succeeded() || strings.TrimSpace(ex.Stdout) != strings.TrimPrefix(p.Digest, "sha256:")+"  "+p.Path {
		return errors.New("order tool integrity check failed")
	}
	return nil
}
func (p OrderProgram) run(ctx context.Context, sb sandbox.Sandbox, input any) (string, error) {
	if err := p.verify(ctx, sb); err != nil {
		return "", err
	}
	raw, err := json.Marshal(input)
	if err != nil {
		return "", err
	}
	const file = "/workspace/.esf-input.json"
	if err = sb.WriteFile(ctx, file, raw); err != nil {
		return "", err
	}
	ex, err := sb.Execute(ctx, sandbox.Command{Argv: []string{p.Path}, StdinPath: file, Dir: "/workspace"})
	if err != nil || !ex.Succeeded() {
		return "", errors.New("trusted order tool failed")
	}
	return ex.Stdout, nil
}

func (d *OrderDesk) privateDir(id, sub string) (string, error) {
	if !orderName.MatchString(id) || !orderName.MatchString(sub) {
		return "", errors.New("invalid order reference")
	}
	dir := filepath.Join(d.cfg.Orders.Root, d.policy.Project, sub, id)
	return dir, os.MkdirAll(dir, 0700)
}

func (d *OrderDesk) withCube(ctx context.Context, provider sandbox.Provider, id, purpose string, run func(context.Context, sandbox.Sandbox) error) (result error) {
	r := d.policy.Runtime
	if r.Template == "" || r.TimeoutSeconds <= 0 || r.TimeoutSeconds > 7200 || len(r.AllowOut) == 0 || !orderName.MatchString(id) {
		return errors.New("invalid protected execution settings")
	}
	timeout := time.Duration(r.TimeoutSeconds) * time.Second
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	internet := false
	sb, err := provider.Create(ctx, sandbox.Spec{Template: r.Template, IdleTimeout: timeout, Metadata: map[string]string{"origin": "factory", "order_id": id, "purpose": purpose}, Network: sandbox.Network{AllowInternet: &internet, AllowOut: r.AllowOut}})
	if err != nil {
		return err
	}
	destroyed := false
	destroy := func() error {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer stop()
		destroyErr := provider.Destroy(cleanup, sb.ID())
		live, listErr := provider.List(cleanup)
		cleanupErr := errors.Join(destroyErr, listErr)
		for _, info := range live {
			if info.ID == sb.ID() {
				cleanupErr = errors.Join(cleanupErr, errors.New("order sandbox cleanup unverified"))
			}
		}
		destroyed = cleanupErr == nil
		return cleanupErr
	}
	defer func() {
		if !destroyed {
			result = errors.Join(result, destroy())
		}
	}()
	if sb.Template() != r.Template {
		return errors.New("wrong work order template")
	}
	g := OrderIsolation{Hardening: d.cfg.Hardening, UID: r.UID, ControlURL: r.ControlURL, PublicKey: r.ObserverKey, SocketPath: r.SocketPath}
	record, err := g.Measure(ctx, sb, r.PolicyDigest)
	if err != nil {
		return err
	}
	dir, err := d.privateDir(id, "isolation")
	if err != nil {
		return err
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if err = orderPublish(dir, fmt.Sprintf("%s.json", record.Report.Attempt), raw); err != nil {
		return err
	}
	if d.attempt == nil {
		if purpose == "planning" {
			return errors.New("missing planning reservation")
		}
		return run(ctx, sb)
	}
	a := d.attempt
	limit := d.limitFor(purpose)
	if purpose == "planning" {
		limit = d.policy.PlanningMicros
	}
	active := func() error {
		if purpose == "planning" {
			return d.planningActive(id)
		}
		_, _, err := d.resolve(a.Job)
		return err
	}
	if err = active(); err != nil {
		return err
	}
	usage, err := r.Meter(ctx, sb.ID(), a.Job.Token+"/"+purpose, r.Model, limit, func(ctx context.Context) error {
		if err := active(); err != nil {
			return err
		}
		workErr := run(ctx, sb)
		// A target continues serving after installer exit. Keep the reservation
		// open until its entire guest is gone, including any background services.
		if purpose == "target" {
			return errors.Join(workErr, destroy())
		}
		return workErr
	})
	if len(usage.Reservation.Signature) != 0 {
		if saveErr := orderPublish(dir, record.Report.Attempt+".usage.json", orderJSON(usage)); saveErr != nil {
			return errors.Join(err, saveErr)
		}
	}
	if err != nil {
		return err
	}
	a.Observations[purpose] = orderObservation{record, usage}
	return nil
}
