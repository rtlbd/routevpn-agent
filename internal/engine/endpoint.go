package engine

import (
	"fmt"
	"io"
	"log/slog"
	"net/netip"
)

const endpointRedacted = "[address]"

// EndpointIP is the address a customer's device connects from (the Core's
// ADR-0058): address only, never the port. The zero value means unknown.
//
// It is personal data that only the Core may receive: it never prints, logs
// or marshals, and only Reveal gives it out, for PeerHandshake.
type EndpointIP struct{ addr netip.Addr }

// NewEndpointIP returns a as the Core takes it: IPv4-mapped IPv6 becomes
// IPv4, and an address with a zone, which means something on this node only,
// is unknown.
func NewEndpointIP(a netip.Addr) EndpointIP {
	if a.Zone() != "" {
		return EndpointIP{}
	}
	return EndpointIP{a.Unmap()}
}

// Known reports whether there is an address.
func (e EndpointIP) Known() bool { return e.addr.IsValid() }

// Reveal returns the address in text form, or "" when it is unknown. Its
// only use is the PeerHandshake sent to the Core.
func (e EndpointIP) Reveal() string {
	if !e.Known() {
		return ""
	}
	return e.addr.String()
}

func (EndpointIP) String() string               { return endpointRedacted }
func (EndpointIP) GoString() string             { return endpointRedacted }
func (EndpointIP) LogValue() slog.Value         { return slog.StringValue(endpointRedacted) }
func (EndpointIP) MarshalText() ([]byte, error) { return []byte(endpointRedacted), nil }
func (EndpointIP) Format(f fmt.State, _ rune)   { _, _ = io.WriteString(f, endpointRedacted) }
