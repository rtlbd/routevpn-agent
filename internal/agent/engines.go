package agent

// Core-managed engine settings (the Core's ADR-0035): EnsureEngine,
// ExportEngineKey, and restoring the last applied settings when the
// inbound no longer runs them. The Agent never generates a server key or
// a parameter for an engine; it applies what the Core sent.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/config"
	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/sealing"
	"github.com/rtlbd/routevpn-agent/internal/store"
)

// CapEngineSettings is advertised with a sealing key: the Core then
// manages the engines' server keys and parameters.
const CapEngineSettings = "engine_settings.v1"

// restoreRetry is how long a failed restore waits before the next try.
const restoreRetry = 5 * time.Minute

func engineIDOf(id string) string {
	if id == "" {
		return engine.DefaultID
	}
	return id
}

// precheckEngine validates an engine command without reading the panel.
func precheckEngine(cmd *agentv1.ConnectResponse) error {
	switch c := cmd.GetCommand().(type) {
	case *agentv1.ConnectResponse_EnsureEngine:
		e := c.EnsureEngine
		if !config.EngineIDPattern.MatchString(engineIDOf(e.GetEngineId())) {
			return fmt.Errorf("%w: engine_id %q is not a valid engine ID", engine.ErrInvalid, e.GetEngineId())
		}
		if len(e.GetSealedPrivateKey()) != sealing.SealedSize {
			return fmt.Errorf("%w: sealed_private_key must be %d bytes, got %d", engine.ErrInvalid, sealing.SealedSize, len(e.GetSealedPrivateKey()))
		}
		if e.GetSettingsGeneration() == 0 {
			return fmt.Errorf("%w: settings_generation must be at least 1", engine.ErrInvalid)
		}
		if _, err := engine.CheckParams(e.GetParams()); err != nil {
			return fmt.Errorf("%w: params: %w", engine.ErrInvalid, err)
		}
	case *agentv1.ConnectResponse_ExportEngineKey:
		e := c.ExportEngineKey
		if !config.EngineIDPattern.MatchString(engineIDOf(e.GetEngineId())) {
			return fmt.Errorf("%w: engine_id %q is not a valid engine ID", engine.ErrInvalid, e.GetEngineId())
		}
		if len(e.GetRecipientPublicKey()) != 32 {
			return fmt.Errorf("%w: recipient_public_key must be 32 bytes", engine.ErrInvalid)
		}
	}
	return nil
}

func (p *processor) sealingReady() error {
	if p.seal == nil || p.nodeID == "" {
		return fmt.Errorf("%w: this Agent has no sealing key", engine.ErrPrecondition)
	}
	return nil
}

func usableEngine(view *engine.View, id string) (*engine.Info, error) {
	e := view.Engines[id]
	if e == nil {
		return nil, fmt.Errorf("%w: engine %q is not usable on this node (see the heartbeat message)", engine.ErrPrecondition, id)
	}
	return e, nil
}

// ensureEngine applies EnsureEngine: the inbound gets the Core's key and
// exactly its parameters, unless it runs them already. A generation below
// the one applied last is answered with that one and changes nothing.
func (p *processor) ensureEngine(ctx context.Context, id string, view *engine.View, c *agentv1.EnsureEngine, now time.Time) *agentv1.CommandResult {
	if err := p.sealingReady(); err != nil {
		return failure(id, err)
	}
	engineID := engineIDOf(c.GetEngineId())
	gen := c.GetSettingsGeneration()
	ok := func(g uint64) *agentv1.CommandResult {
		return &agentv1.CommandResult{CommandId: id, Status: agentv1.CommandStatus_COMMAND_STATUS_OK,
			Result: &agentv1.CommandResult_EnsureEngine{EnsureEngine: &agentv1.EnsureEngineResult{SettingsGeneration: g}}}
	}
	prev, err := p.st.EngineSettings(engineID)
	if err != nil {
		return failure(id, err)
	}
	if prev != nil && gen < prev.Generation {
		p.log.Info("EnsureEngine below the applied generation ignored", slog.String("engine", engineID),
			slog.Uint64("generation", gen), slog.Uint64("applied", prev.Generation))
		return ok(prev.Generation)
	}
	params, err := engine.CheckParams(c.GetParams())
	if err != nil {
		return failure(id, fmt.Errorf("%w: params: %w", engine.ErrInvalid, err))
	}
	e, err := usableEngine(view, engineID)
	if err != nil {
		return failure(id, err)
	}
	private, err := p.seal.Open(c.GetSealedPrivateKey(), p.nodeID, engineID)
	if err != nil {
		// Sealed to an older sealing key: the Core seals again to the one
		// the next heartbeat reports.
		return failure(id, fmt.Errorf("%w: %w", engine.ErrPrecondition, err))
	}
	defer clear(private)
	public, err := engine.PublicKey(private)
	if err != nil {
		return failure(id, err)
	}
	changed := !engine.Runs(e, public, params)
	if changed {
		if err := p.eng.SetEngine(ctx, e, private, params); err != nil {
			p.log.Warn("EnsureEngine failed", slog.String("engine", engineID), slog.Uint64("generation", gen), slog.String("error", err.Error()))
			return failure(id, err)
		}
	}
	rec := store.EngineSettings{Generation: gen, SealedKey: append([]byte(nil), c.GetSealedPrivateKey()...), Params: params, At: now}
	if err := p.st.SetEngineSettings(engineID, rec); err != nil {
		return failure(id, err)
	}
	if changed {
		p.engineChanged(ctx)
	}
	p.log.Info("engine settings applied", slog.String("engine", engineID), slog.Uint64("generation", gen), slog.Bool("changed", changed))
	return ok(gen)
}

// exportEngineKey seals the engine's current server private key to the
// Core's export key, so that the Core can adopt it. The key never leaves
// the node in clear.
func (p *processor) exportEngineKey(ctx context.Context, id string, view *engine.View, c *agentv1.ExportEngineKey) *agentv1.CommandResult {
	engineID := engineIDOf(c.GetEngineId())
	if p.nodeID == "" {
		return failure(id, fmt.Errorf("%w: this Agent does not know its node ID", engine.ErrPrecondition))
	}
	e, err := usableEngine(view, engineID)
	if err != nil {
		return failure(id, err)
	}
	private, err := p.eng.PrivateKey(ctx, e)
	if err != nil {
		return failure(id, err)
	}
	sealed, err := sealing.SealToCore(c.GetRecipientPublicKey(), p.nodeID, engineID, private)
	clear(private)
	if err != nil {
		if errors.Is(err, sealing.ErrRecipient) {
			err = fmt.Errorf("%w: %w", engine.ErrInvalid, err)
		}
		return failure(id, err)
	}
	p.log.Info("engine key exported, sealed to the Core", slog.String("engine", engineID))
	return &agentv1.CommandResult{CommandId: id, Status: agentv1.CommandStatus_COMMAND_STATUS_OK,
		Result: &agentv1.CommandResult_ExportEngineKey{ExportEngineKey: &agentv1.ExportEngineKeyResult{SealedPrivateKey: sealed}}}
}

func (p *processor) engineChanged(ctx context.Context) {
	if p.onEngineChange != nil {
		p.onEngineChange(ctx)
	}
}

// restoreEngines puts the settings last applied back on every engine that
// no longer runs them (changed by hand, or 3x-ui restored from a backup),
// without waiting for the Core: the Core holds the same settings, and its
// customers' configurations are built from them. hint is a fresh view
// (the monitor's): when every engine in it runs its settings, nothing more
// is read. Otherwise the panel is read again under the command lock, so a
// command applied meanwhile is never undone. A failed restore waits
// restoreRetry before the next try.
func (p *processor) restoreEngines(ctx context.Context, hint *engine.View) {
	if p.seal == nil || p.nodeID == "" {
		return
	}
	all, err := p.st.AllEngineSettings()
	if err != nil {
		p.log.Warn("engine settings unreadable", slog.String("error", err.Error()))
		return
	}
	if len(all) == 0 || (hint != nil && !p.anyDiffers(hint, all)) {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if all, err = p.st.AllEngineSettings(); err != nil {
		return
	}
	now := p.now()
	if p.restoreFailed == nil {
		p.restoreFailed = map[string]time.Time{}
	}
	var view *engine.View
	changed := false
	for _, engineID := range sortedKeys(all) {
		if t, failed := p.restoreFailed[engineID]; failed && now.Sub(t) < restoreRetry {
			continue
		}
		if view == nil {
			if view, err = p.eng.Inspect(ctx); err != nil || view == nil || view.Fatal != "" {
				return
			}
		}
		e := view.Engines[engineID]
		if e == nil {
			continue // not usable now: the heartbeat says why
		}
		rec := all[engineID]
		restored, err := p.restoreOne(ctx, e, rec)
		if err != nil {
			p.restoreFailed[engineID] = now
			p.log.Warn("engine settings could not be restored", slog.String("engine", engineID),
				slog.Uint64("generation", rec.Generation), slog.String("error", err.Error()))
			continue
		}
		delete(p.restoreFailed, engineID)
		changed = changed || restored
	}
	if changed {
		p.engineChanged(ctx)
	}
}

// anyDiffers reports whether an engine in v does not run the settings last
// applied to it (or they cannot be opened, which restoreOne reports).
func (p *processor) anyDiffers(v *engine.View, all map[string]store.EngineSettings) bool {
	for id, rec := range all {
		e := v.Engines[id]
		if e == nil {
			continue
		}
		private, err := p.seal.Open(rec.SealedKey, p.nodeID, id)
		if err != nil {
			return true
		}
		public, err := engine.PublicKey(private)
		clear(private)
		params, perr := engine.CheckParams(rec.Params)
		if err != nil || perr != nil || !engine.Runs(e, public, params) {
			return true
		}
	}
	return false
}

// restoreOne restores one engine and tells whether it changed anything.
// p.mu must be held.
func (p *processor) restoreOne(ctx context.Context, e *engine.Info, rec store.EngineSettings) (bool, error) {
	private, err := p.seal.Open(rec.SealedKey, p.nodeID, e.ID)
	if err != nil {
		return false, err
	}
	defer clear(private)
	public, err := engine.PublicKey(private)
	if err != nil {
		return false, err
	}
	params, err := engine.CheckParams(rec.Params)
	if err != nil {
		return false, err
	}
	if engine.Runs(e, public, params) {
		return false, nil
	}
	p.log.Warn("engine no longer runs the settings the Core sent; restoring them", slog.String("engine", e.ID),
		slog.Uint64("generation", rec.Generation))
	if err := p.eng.SetEngine(ctx, e, private, params); err != nil {
		return false, err
	}
	p.log.Info("engine settings restored", slog.String("engine", e.ID), slog.Uint64("generation", rec.Generation))
	return true, nil
}

func sortedKeys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }
