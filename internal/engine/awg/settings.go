package awg

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"maps"
	"strconv"

	"github.com/rtlbd/routevpn-agent/internal/engine"
)

// normalParams is the form paramsFromDevice reports for canonical
// parameters: the engine cannot tell a parameter at its default from an
// absent one, so defaults are left out (Hn = n, S3/S4 = 0,
// ContentPaddingAddition = 0).
func normalParams(params map[string]string) map[string]string {
	out := maps.Clone(params)
	for i, kv := range headerKeys {
		if out[kv[1]] == strconv.Itoa(i+1) {
			delete(out, kv[1])
		}
	}
	for _, k := range []string{"S3", "S4", "ContentPaddingAddition"} {
		if out[k] == "0" {
			delete(out, k)
		}
	}
	return out
}

// SetEngine gives the engine a server private key and exactly the given
// parameters (canonical, engine.CheckParams) in one device-only set, then
// reads the engine back: it must run the key's public half and these
// parameters. Peers are not touched; a new key does end every session
// (the engine expires all keypairs, device/device.go:270-330). When the
// engine already runs exactly this, nothing is written.
//
// The set carries private_key first and header_protection_key second, the
// only secrets, and no peer (U9): after a failing line the engine reads
// the rest of the stream as an operation and logs it raw
// (device/uapi.go:743-770), so no secret may follow a line that can fail
// at run time (listen_port can: EADDRINUSE). The buffer is wiped after
// writing.
func (e *Engine) SetEngine(ctx context.Context, info *engine.Info, private []byte, params map[string]string) error {
	if info == nil {
		return invalid("no engine given")
	}
	ec, err := e.config(info.ID)
	if err != nil {
		return err
	}
	if len(private) != 32 {
		return invalid("the server private key must be 32 bytes")
	}
	public, err := engine.PublicKey(private)
	if err != nil {
		return err
	}
	canonical, err := engine.CheckParams(params)
	if err != nil {
		return invalid("params: %v", err)
	}
	hpk, ok := headerProtectionKey(canonical)
	if !ok {
		return invalid("params: HeaderProtectionKey is not a base64 32-byte key")
	}
	defer clear(hpk[:])
	want := normalParams(canonical)

	e.wmu.Lock()
	defer e.wmu.Unlock()
	st, _, err := e.fresh(ctx, ec)
	if err != nil {
		return err
	}
	port := e.port(ec, st)
	if st.hasKey && bytes.Equal(st.public[:], public) && port == ec.ListenPort {
		if got, err := paramsFromDevice(st.params); err == nil && maps.Equal(got, want) {
			return nil
		}
	}
	if st.peer([32]byte(public)) != nil {
		// The engine would drop that peer silently (device/device.go:289-298).
		return precondition("engine %q: a peer has the new server key's public half", ec.ID)
	}
	var key secretKey
	key.set(private)
	defer key.wipe()
	w := &encoder{}
	w.privateKey(&key)
	w.hexKey("header_protection_key", hpk)
	if port != ec.ListenPort {
		w.uint("listen_port", uint64(ec.ListenPort)) //nolint:gosec // a checked port number
	}
	encodeParams(w, canonical)
	payload, err := w.bytes()
	if err != nil {
		return invalid("engine %q: %v", ec.ID, err)
	}
	_, err = e.set(ctx, ec, payload)
	clear(payload)
	e.invalidate(ec.ID)
	var oe *opError
	switch {
	case errors.As(err, &oe) && oe.errno == errnoPortInUse:
		return precondition("engine %q: UDP port %d is in use", ec.ID, ec.ListenPort)
	case errors.As(err, &oe) && oe.errno == errnoInvalid:
		return precondition("engine %q refused the settings (errno=%d)", ec.ID, oe.errno)
	case err != nil:
		return err
	}
	st, _, err = e.fresh(ctx, ec)
	if err != nil {
		return err
	}
	got, problem := buildInfo(ec, st, e.port(ec, st))
	switch {
	case problem != "":
		return precondition("engine %q: after the change: %s", ec.ID, problem)
	case !bytes.Equal(got.PublicKey, public) || !maps.Equal(got.Params, want):
		return precondition("engine %q did not store the settings as sent", ec.ID)
	}
	e.o.Log.Info("AmneziaWG engine settings written", slog.String("engine", ec.ID), slog.String("interface", ec.Interface))
	return nil
}

// PrivateKey reads the engine's server private key, checked against the
// public key the engine is known by; the caller clears it.
func (e *Engine) PrivateKey(ctx context.Context, info *engine.Info) ([]byte, error) {
	if info == nil {
		return nil, invalid("no engine given")
	}
	ec, err := e.config(info.ID)
	if err != nil {
		return nil, err
	}
	st, _, err := e.get(ctx, ec, parseOpts{keepPrivate: true})
	if err != nil {
		return nil, err
	}
	if st.private == nil {
		return nil, precondition("engine %q has no server key", ec.ID)
	}
	defer st.private.wipe()
	if !bytes.Equal(st.public[:], info.PublicKey) {
		return nil, precondition("engine %q: its private key does not match its public key", ec.ID)
	}
	return st.private.bytes(), nil
}

// Wipe removes every peer of an engine: the only use of replace_peers
// (device/uapi.go:344-353), for a lost or refused node (L2, L5). The engine
// is read back and must hold no peer. An engine that is down holds none.
func (e *Engine) Wipe(ctx context.Context, engineID string) error {
	ec, err := e.config(engineID)
	if err != nil {
		return err
	}
	e.wmu.Lock()
	defer e.wmu.Unlock()
	w := &encoder{wipe: true}
	w.line(replacePeers, "true")
	payload, err := w.bytes()
	if err != nil {
		return invalid("%v", err)
	}
	_, err = e.set(ctx, ec, payload)
	e.invalidate(ec.ID)
	var oe *opError
	switch {
	case errors.As(err, &oe) && oe.dial && isDown(oe.err):
		e.forgetEngine(ec.ID)
		return nil
	case err != nil:
		return err
	}
	st, _, err := e.fresh(ctx, ec)
	switch {
	case isDown(err):
	case err != nil:
		return err
	case len(st.peers) != 0:
		return unavailable("engine %q still holds %d peers after the wipe", ec.ID, len(st.peers))
	}
	e.forgetEngine(ec.ID)
	e.o.Log.Warn("AmneziaWG engine wiped", slog.String("engine", ec.ID), slog.String("interface", ec.Interface))
	return nil
}

func (e *Engine) forgetEngine(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for peer, l := range e.learned {
		if l.engine == id {
			delete(e.learned, peer)
		}
	}
}
