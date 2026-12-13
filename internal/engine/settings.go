package engine

// Core-managed engine settings (the Core's ADR-0035). The Core holds every
// engine's server private key and client parameters; the Agent writes
// them into the AmneziaWG inbound (EnsureEngine) and, once, hands the
// Core an existing key (ExportEngineKey). Nothing here generates a key or
// a parameter.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strconv"

	"github.com/rtlbd/routevpn-agent/internal/xui"
)

// PublicKey derives the X25519 public key of a 32-byte private key.
func PublicKey(private []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, invalid("the server private key is not a 32-byte X25519 key")
	}
	return k.PublicKey().Bytes(), nil
}

// Runs reports whether the engine runs exactly this public key and these
// (canonical) parameters.
func Runs(e *Info, public []byte, params map[string]string) bool {
	return bytes.Equal(e.PublicKey, public) && maps.Equal(e.Params, params)
}

// PrivateKey reads the engine's server private key from its inbound. It is
// checked against the public key the engine reports, so a key that does
// not belong to the engine is never handed out. The caller clears it.
func (x *XUI) PrivateKey(ctx context.Context, e *Info) ([]byte, error) {
	_, _, server, err := x.inbound(ctx, e)
	if err != nil {
		return nil, err
	}
	var s string
	if raw, ok := server["privateKey"]; !ok || json.Unmarshal(raw, &s) != nil {
		return nil, precondition("engine %q: the inbound has no readable private key", e.ID)
	}
	private, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(private) != 32 {
		clear(private)
		return nil, precondition("engine %q: the inbound's private key is not a 32-byte base64 key", e.ID)
	}
	public, err := PublicKey(private)
	if err != nil || !bytes.Equal(public, e.PublicKey) {
		clear(private)
		return nil, precondition("engine %q: the inbound's private key does not match its public key", e.ID)
	}
	return private, nil
}

// inbound reads e's inbound as the panel stores it: the whole object, its
// settings and their server block, each with unknown fields kept.
func (x *XUI) inbound(ctx context.Context, e *Info) (obj, settings, server map[string]json.RawMessage, err error) {
	raw, err := x.c.InboundRaw(ctx, e.InboundID)
	if err != nil {
		return nil, nil, nil, classify(err)
	}
	bad := func(what string) error {
		return fmt.Errorf("%w: engine %q: inbound %d: %s", ErrUnavailable, e.ID, e.InboundID, what)
	}
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return nil, nil, nil, bad("not a JSON object")
	}
	var probe struct {
		ID       int    `json:"id"`
		Port     int    `json:"port"`
		Protocol string `json:"protocol"`
	}
	if json.Unmarshal(raw, &probe) != nil || probe.ID != e.InboundID || probe.Port != e.ListenPort || probe.Protocol != Kind {
		// Changed since the view was taken: the next view will tell.
		return nil, nil, nil, bad("it is no longer the AmneziaWG inbound on port " + strconv.Itoa(e.ListenPort))
	}
	sraw := obj["settings"]
	var str string
	if json.Unmarshal(sraw, &str) == nil {
		sraw = json.RawMessage(str) // older builds send settings as a string
	}
	if err := json.Unmarshal(sraw, &settings); err != nil || settings == nil {
		return nil, nil, nil, bad("unreadable settings")
	}
	if err := json.Unmarshal(settings["server"], &server); err != nil || server == nil {
		return nil, nil, nil, bad("no server settings")
	}
	return obj, settings, server, nil
}

// serverFields are the inbound's server fields for a key and a parameter
// set. Every parameter field is written: an absent parameter is blank, 0
// or off, so the inbound holds exactly the given set.
func serverFields(private []byte, public []byte, params map[string]string) (map[string]any, error) {
	f := map[string]any{
		"privateKey": base64.StdEncoding.EncodeToString(private),
		"publicKey":  base64.StdEncoding.EncodeToString(public),
	}
	for _, k := range []string{"Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4"} {
		n := uint64(0)
		if v, ok := params[k]; ok {
			var err error
			if n, err = strconv.ParseUint(v, 10, 32); err != nil {
				return nil, invalid("parameter %s is not an integer", k)
			}
		}
		f[jsonName(k)] = n
	}
	for _, k := range []string{"H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4", "I5",
		"HeaderProtectionKey", "ContentPaddingAddition", "RekeyAfterTime", "RekeyTimeout",
		"RejectAfterTime", "KeepaliveTimeout", "MaxHandshakeAttempts"} {
		f[jsonName(k)] = params[k]
	}
	for _, k := range switchParams {
		f[jsonName(k)] = params[k] == "on"
	}
	return f, nil
}

// jsonName is a parameter's field name in 3x-ui's server settings
// ("Jc" -> "jc", "HeaderProtectionKey" -> "headerProtectionKey").
func jsonName(k string) string { return string(k[0]|0x20) + k[1:] }

// SetEngine writes a server private key and exactly the given parameters
// (canonical, CheckParams) to the engine's inbound, then reads the inbound
// back: it must report the key's public half and these parameters. The
// inbound's other fields, its clients included, are sent back unchanged.
// 3x-ui then restarts the engine's device, which drops every session of
// it once; the Agent calls this only when something differs.
func (x *XUI) SetEngine(ctx context.Context, e *Info, private []byte, params map[string]string) error {
	public, err := PublicKey(private)
	if err != nil {
		return err
	}
	obj, settings, server, err := x.inbound(ctx, e)
	if err != nil {
		return err
	}
	fields, err := serverFields(private, public, params)
	if err != nil {
		return err
	}
	for k, v := range fields {
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		server[k] = raw
	}
	encode := func(v any) (json.RawMessage, error) { return json.Marshal(v) }
	if settings["server"], err = encode(server); err != nil {
		return err
	}
	if obj["settings"], err = encode(settings); err != nil {
		return err
	}
	body, err := encode(obj)
	if err != nil {
		return err
	}
	// The body holds the private key: it goes to the panel on loopback
	// only and is never logged; neither are 3x-ui's answers to it.
	err = x.c.UpdateInboundRaw(ctx, e.InboundID, body)
	clear(body)
	var apiErr *xui.APIError
	switch {
	case errors.As(err, &apiErr):
		return precondition("engine %q: 3x-ui refused the settings: %s", e.ID, apiErr.Msg)
	case err != nil:
		return classify(err)
	}
	inbounds, err := x.c.Inbounds(ctx)
	if err != nil {
		return fmt.Errorf("the settings were sent, but the inbound could not be read back: %w", classify(err))
	}
	for _, in := range inbounds {
		if in.ID != e.InboundID {
			continue
		}
		got, problem := buildInfo(e.ID, in)
		switch {
		case problem != "":
			return fmt.Errorf("engine %q: after the change the inbound is not usable: %s", e.ID, problem)
		case !Runs(got, public, params):
			return fmt.Errorf("engine %q: 3x-ui did not store the settings as sent", e.ID)
		}
		return nil
	}
	return fmt.Errorf("%w: engine %q: inbound %d is gone after the change", ErrUnavailable, e.ID, e.InboundID)
}
