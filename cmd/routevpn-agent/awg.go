package main

// Composition of the direct AmneziaWG engine (ENGINE_BACKEND=awg).

import (
	"fmt"
	"log/slog"
	"net/netip"
	"os/user"
	"strconv"
	"time"

	"github.com/rtlbd/routevpn-agent/internal/agent"
	"github.com/rtlbd/routevpn-agent/internal/config"
	"github.com/rtlbd/routevpn-agent/internal/engine/awg"
)

// The awg engine serves both roles the agent needs.
var (
	_ agent.Engine      = (*awg.Engine)(nil)
	_ agent.LocalEngine = (*awg.Engine)(nil)
)

// awgEngineConfig mirrors awg.EngineConfig (phase 1 contract, frozen).
type awgEngineConfig struct {
	ID         string
	Interface  string
	InboundID  int
	ListenPort int
	IPv4, IPv6 netip.Prefix
}

// awgOptions is everything awg.Options needs, resolved from the
// configuration (field for field the frozen awg.Options; StateTTL and Now
// keep awg's defaults).
type awgOptions struct {
	Engines   []awgEngineConfig
	SocketDir string
	EngineUID uint32
	UAPIGID   uint32
	BatchSize int
	Timeout   time.Duration
	Directory *agent.Directory
	Log       *slog.Logger
}

// newAWGEngine builds the direct AmneziaWG engine.
func newAWGEngine(o awgOptions) (agent.Engine, agent.LocalEngine, error) {
	engines := make([]awg.EngineConfig, len(o.Engines))
	for i, e := range o.Engines {
		engines[i] = awg.EngineConfig{ID: e.ID, Interface: e.Interface, InboundID: e.InboundID,
			ListenPort: e.ListenPort, IPv4: e.IPv4, IPv6: e.IPv6}
	}
	opts := awg.Options{Engines: engines, SocketDir: o.SocketDir, EngineUID: o.EngineUID,
		UAPIGID: o.UAPIGID, BatchSize: o.BatchSize, Timeout: o.Timeout, Log: o.Log}
	if o.Directory != nil {
		opts.Directory = o.Directory
	}
	e, err := awg.New(opts)
	if err != nil {
		return nil, nil, err
	}
	return e, e, nil
}

// awgOptionsFrom resolves the engine user and group and maps the loaded
// configuration (config.LoadAWGEngines must have run).
func awgOptionsFrom(cfg *config.Config, dir *agent.Directory, log *slog.Logger, lookup idLookup) (awgOptions, error) {
	uid, gid, err := resolveAWGIDs(cfg.AWG.EngineUser, cfg.AWG.UAPIGroup, lookup)
	if err != nil {
		return awgOptions{}, err
	}
	o := awgOptions{SocketDir: cfg.AWG.SocketDir, EngineUID: uid, UAPIGID: gid, BatchSize: cfg.AWG.BatchSize,
		Timeout: cfg.AWG.UAPITimeout, Directory: dir, Log: log}
	for _, e := range cfg.AWG.Engines {
		o.Engines = append(o.Engines, awgEngineConfig{ID: e.ID, Interface: e.Interface, InboundID: e.InboundID,
			ListenPort: e.ListenPort, IPv4: e.IPv4, IPv6: e.IPv6})
	}
	return o, nil
}

// idLookup resolves a user name to its uid and a group name to its gid.
type idLookup struct {
	user  func(name string) (string, error)
	group func(name string) (string, error)
}

// systemIDs reads /etc/passwd and /etc/group (os/user, no cgo).
func systemIDs() idLookup {
	return idLookup{
		user: func(n string) (string, error) {
			u, err := user.Lookup(n)
			if err != nil {
				return "", err
			}
			return u.Uid, nil
		},
		group: func(n string) (string, error) {
			g, err := user.LookupGroup(n)
			if err != nil {
				return "", err
			}
			return g.Gid, nil
		},
	}
}

// resolveAWGIDs returns the engine user's uid (never 0: the socket's peer
// credentials are checked against it) and the UAPI group's gid.
func resolveAWGIDs(userName, groupName string, l idLookup) (uint32, uint32, error) {
	us, err := l.user(userName)
	if err != nil {
		return 0, 0, fmt.Errorf("AWG_ENGINE_USER %q: %w (install.sh --engine awg creates it)", userName, err)
	}
	uid, err := strconv.ParseUint(us, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("AWG_ENGINE_USER %q: uid %q is not a number", userName, us)
	}
	if uid == 0 {
		return 0, 0, fmt.Errorf("AWG_ENGINE_USER %q is root: the engine must run as its own user", userName)
	}
	gs, err := l.group(groupName)
	if err != nil {
		return 0, 0, fmt.Errorf("AWG_UAPI_GROUP %q: %w (install.sh --engine awg creates it)", groupName, err)
	}
	gid, err := strconv.ParseUint(gs, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("AWG_UAPI_GROUP %q: gid %q is not a number", groupName, gs)
	}
	if gid == 0 {
		return 0, 0, fmt.Errorf("AWG_UAPI_GROUP %q is root's group", groupName)
	}
	return uint32(uid), uint32(gid), nil
}

// xuiOnly refuses a 3x-ui command on an awg node.
func xuiOnly(cfg *config.Config, cmd string) error {
	if cfg.EngineBackend == config.BackendAWG {
		return fmt.Errorf("%s is for 3x-ui nodes; this node runs ENGINE_BACKEND=awg", cmd)
	}
	return nil
}
