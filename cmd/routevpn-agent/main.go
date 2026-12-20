// Command routevpn-agent runs on a VPN node next to 3x-ui and connects it
// to the RouteVPN Core.
//
//	routevpn-agent enroll    enrol this node with a one-time token
//	routevpn-agent check     check the configuration, 3x-ui and the Core connection
//	routevpn-agent create-inbound --port N --subnet CIDR
//	                         create the node's AmneziaWG inbound in 3x-ui (once)
//	routevpn-agent run       run the Agent (systemd runs this)
//	routevpn-agent status    show the node's identity and engines
//	routevpn-agent version   print the version
//
// Docs: README.md, docs/install.md.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/term"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/agent"
	"github.com/rtlbd/routevpn-agent/internal/config"
	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/gateway"
	"github.com/rtlbd/routevpn-agent/internal/identity"
	"github.com/rtlbd/routevpn-agent/internal/sealing"
	"github.com/rtlbd/routevpn-agent/internal/store"
	"github.com/rtlbd/routevpn-agent/internal/sysinfo"
	"github.com/rtlbd/routevpn-agent/internal/xui"
)

// version is set at build time (-ldflags "-X main.version=..."). The Core
// rejects Agents below its minimum version (0.1.0 by default).
var version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "enroll", "enrol":
		err = enroll(args)
	case "check":
		err = check(args)
	case "secure-panel":
		err = securePanel(args)
	case "create-inbound":
		err = createInbound(args)
	case "run":
		err = run(args)
	case "status":
		err = statusCmd(args)
	case "version", "--version", "-v":
		fmt.Println(version)
	case "help", "-h", "--help":
		usage(os.Stdout)
	default:
		fmt.Fprintf(os.Stderr, "routevpn-agent: unknown command %q\n\n", cmd)
		usage(os.Stderr)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "routevpn-agent:", err)
		os.Exit(1)
	}
}

func usage(w io.Writer) {
	_, _ = fmt.Fprint(w, `usage: routevpn-agent <command> [--config FILE]

  enroll   enrol this node with a one-time token from the Core
           (--token-file FILE, or the token on standard input)
  check    check the configuration, 3x-ui and the connection to the Core
  secure-panel
           bind the 3x-ui panel to 127.0.0.1 and turn a public
           subscription server off (restart 3x-ui afterwards)
  create-inbound --port N --subnet CIDR
           create the node's AmneziaWG inbound in 3x-ui with fresh
           obfuscation parameters; does nothing if it exists, refuses a
           taken port or an overlapping subnet
  run      run the Agent (systemd runs this)
  status   show the node's identity and engines
  version  print the version

The configuration file defaults to `+config.DefaultPath+`.
`)
}

func flags(name string, args []string) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	path := fs.String("config", config.DefaultPath, "configuration file")
	return fs, path
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level))
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}

func panelClient(cfg *config.Config) (*xui.Client, error) {
	token, err := config.ReadSecretFile(cfg.XUITokenFile)
	if err != nil {
		return nil, fmt.Errorf("3x-ui API token: %w", err)
	}
	var opts []xui.Option
	if cfg.XUIServerName != "" || cfg.XUICAFile != "" {
		var roots *x509.CertPool
		if cfg.XUICAFile != "" {
			if roots, err = identity.LoadRoots(cfg.XUICAFile); err != nil {
				return nil, fmt.Errorf("XUI_CA_FILE: %w", err)
			}
		}
		opts = append(opts, xui.WithServerName(cfg.XUIServerName, roots))
	}
	return xui.New(cfg.XUIURL, token, cfg.XUITimeout, opts...)
}

// clean makes text from the panel or the Core safe for a terminal: control
// characters (escape sequences) and invalid UTF-8 become spaces.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return ' '
		}
		return r
	}, s)
}

// readToken reads the enrolment token from a file or standard input; it is
// never taken from the command line (where `ps` shows it).
func readToken(file string) (string, error) {
	var raw []byte
	var err error
	if file != "" {
		raw, err = os.ReadFile(file) //nolint:gosec // the token file the operator named
	} else if fd := int(os.Stdin.Fd()); term.IsTerminal(fd) {
		// Typed by a person: do not echo it.
		fmt.Fprint(os.Stderr, "Enrolment token (input hidden): ")
		raw, err = term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
	} else {
		raw, err = bufio.NewReader(os.Stdin).ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			err = nil
		}
	}
	if err != nil {
		return "", err
	}
	t := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(t, "rvn_enrol_") {
		return "", errors.New("that is not an enrolment token (they start with rvn_enrol_)")
	}
	return t, nil
}

// securePanel changes the two panel settings the Agent refuses (a panel
// or subscription server reachable from the network) and nothing else.
func securePanel(args []string) error {
	fs, path := flags("secure-panel", args)
	_ = fs.Parse(args)
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	if err := xuiOnly(cfg, "secure-panel"); err != nil {
		return err
	}
	c, err := panelClient(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*cfg.XUITimeout)
	defer cancel()
	changed, err := c.Secure(ctx)
	if err != nil {
		return fmt.Errorf("3x-ui: %w", err)
	}
	if len(changed) == 0 {
		fmt.Println("The 3x-ui panel settings are already safe.")
		return nil
	}
	for _, s := range changed {
		fmt.Println("Changed:", s)
	}
	fmt.Println("Restart 3x-ui to apply: systemctl restart x-ui")
	return nil
}

// createInbound creates the AmneziaWG inbound the Core assigned to this
// node (port and subnet), once. It changes nothing else in 3x-ui.
func createInbound(args []string) error {
	fs, path := flags("create-inbound", args)
	port := fs.Int("port", 0, "UDP port of the inbound (1-65535)")
	subnetArg := fs.String("subnet", "", "IPv4 subnet of the inbound, e.g. 10.70.0.0/16 (/16 to /29, private)")
	_ = fs.Parse(args)
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if !engine.ValidPort(*port) {
		return errors.New("--port must be 1-65535")
	}
	subnet, err := engine.ParseSubnet(*subnetArg)
	if err != nil {
		return fmt.Errorf("--subnet: %w", err)
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	if err := xuiOnly(cfg, "create-inbound"); err != nil {
		return err
	}
	c, err := panelClient(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*cfg.XUITimeout)
	defer cancel()
	res, err := engine.NewXUI(c, cfg.Engines).CreateInbound(ctx, *port, subnet, rand.Reader)
	if err != nil {
		return err
	}
	e := res.Engine
	if res.Created {
		fmt.Printf("Created the AmneziaWG inbound %d: UDP port %d, subnet %s, public key %s.\n", e.InboundID, e.ListenPort, e.IPv4, engine.KeyString(e.PublicKey))
	} else {
		fmt.Printf("The AmneziaWG inbound %d (UDP port %d, subnet %s) exists; nothing changed.\n", e.InboundID, e.ListenPort, e.IPv4)
	}
	if hint := enginesHint(cfg, *path, *port, res.AWGInbounds); hint != "" {
		fmt.Println(hint)
	}
	return nil
}

// enginesHint says how to make the inbound on port an engine when the
// configuration does not already: with ENGINES unset only a panel's single
// AmneziaWG inbound is one (engine "default").
func enginesHint(cfg *config.Config, path string, port, awgInbounds int) string {
	if cfg.Engines == nil {
		if awgInbounds > 1 {
			return fmt.Sprintf("Note: 3x-ui has %d AmneziaWG inbounds: list the RouteVPN ones in ENGINES in %s (for example ENGINES=default=%d).", awgInbounds, path, port)
		}
		return ""
	}
	for _, p := range cfg.Engines {
		if p == port {
			return ""
		}
	}
	return fmt.Sprintf("Note: ENGINES in %s does not list port %d (%s): add it, or the Agent leaves this inbound alone.", path, port, config.FormatEngines(cfg.Engines))
}

func enroll(args []string) error {
	fs, path := flags("enroll", args)
	tokenFile := fs.String("token-file", "", "file holding the enrolment token (default: read it from standard input)")
	force := fs.Bool("force", false, "enrol again although this node is enrolled (re-enrolment)")
	_ = fs.Parse(args)
	if fs.NArg() > 0 {
		return errors.New("the enrolment token is never taken from the command line, where other users can see it: use --token-file FILE or standard input")
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	if _, err := identity.LoadNode(cfg.StateDir); err == nil && !*force {
		return errors.New("this node is already enrolled (use --force to enrol it again with a new token)")
	}
	token, err := readToken(*tokenFile)
	if err != nil {
		return err
	}
	roots, err := identity.LoadRoots(cfg.CoreCAFile)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return err
	}
	key, err := identity.NewKey()
	if err != nil {
		return err
	}
	csr, err := identity.CSR(key)
	if err != nil {
		return err
	}
	conn, err := gateway.Dial(cfg.CoreAddr, identity.TLSConfig(roots, cfg.CoreServerName, nil))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	resp, err := conn.Register(context.Background(), &agentv1.RegisterNodeRequest{
		EnrolmentToken: token, CsrDer: csr, AgentVersion: version, Capabilities: []string{agent.CapPeers},
	})
	if err != nil {
		return fmt.Errorf("enrolment refused by the Core: %w", err)
	}
	if !engine.ValidPeerID(resp.GetNodeId()) { // node IDs are UUIDs, like peer IDs
		return errors.New("the Core returned an invalid node ID")
	}
	ic := resp.GetCertificate()
	cert, err := identity.Build(key, ic.GetCertificateDer(), ic.GetChainDer())
	if err != nil {
		return err
	}
	if err := identity.Save(cfg.StateDir, cert); err != nil {
		return err
	}
	if err := identity.SaveNode(cfg.StateDir, identity.Node{NodeID: resp.GetNodeId(), CoreAddr: cfg.CoreAddr, EnrolledAt: time.Now().UTC()}); err != nil {
		return err
	}
	fmt.Printf("Enrolled as node %s. The certificate is valid until %s.\n", resp.GetNodeId(), cert.Leaf.NotAfter.UTC().Format(time.RFC3339))
	return nil
}

type checker struct {
	failed bool
}

func (c *checker) ok(format string, a ...any) {
	fmt.Println("  ok    " + clean(fmt.Sprintf(format, a...)))
}
func (c *checker) warn(format string, a ...any) {
	fmt.Println("  WARN  " + clean(fmt.Sprintf(format, a...)))
}
func (c *checker) fail(format string, a ...any) {
	c.failed = true
	fmt.Println("  FAIL  " + clean(fmt.Sprintf(format, a...)))
}

func check(args []string) error {
	fs, path := flags("check", args)
	_ = fs.Parse(args)
	c := &checker{}
	fmt.Println("Configuration")
	cfg, err := config.Load(*path)
	if err != nil {
		c.fail("%v", err)
		return errors.New("checks failed")
	}
	c.ok("%s", *path)

	if cfg.EngineBackend == config.BackendAWG {
		checkAWG(c, cfg)
	} else {
		checkXUI(c, cfg)
	}

	fmt.Println("Core")
	roots, err := identity.LoadRoots(cfg.CoreCAFile)
	if err != nil {
		c.fail("%v", err)
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		d := &tls.Dialer{NetDialer: &net.Dialer{}, Config: identity.TLSConfig(roots, cfg.CoreServerName, nil)}
		nc, err := d.DialContext(ctx, "tcp", cfg.CoreAddr)
		cancel()
		if err != nil {
			c.fail("TLS to the node gateway %s: %v", cfg.CoreAddr, err)
		} else {
			_ = nc.Close()
			c.ok("node gateway %s: TLS 1.3, certificate valid for %q", cfg.CoreAddr, cfg.CoreServerName)
		}
	}
	if n, err := identity.LoadNode(cfg.StateDir); err != nil {
		c.warn("not enrolled yet: run routevpn-agent enroll")
	} else if cert, err := identity.Load(cfg.StateDir); err != nil {
		c.fail("enrolled as %s, but the identity is unreadable: %v", n.NodeID, err)
	} else {
		c.ok("enrolled as node %s; certificate valid until %s", n.NodeID, cert.Leaf.NotAfter.UTC().Format(time.RFC3339))
		if time.Until(cert.Leaf.NotAfter) < 0 {
			c.fail("the certificate expired: enrol again with a new token (routevpn-agent enroll --force)")
		}
	}
	if c.failed {
		return errors.New("checks failed")
	}
	fmt.Println("All checks passed.")
	return nil
}

// checkAWG checks the direct engine's configuration, its users and its
// sockets. It does not speak to the engines: that needs agent.db, which
// the running Agent holds locked.
func checkAWG(c *checker, cfg *config.Config) {
	fmt.Println("AmneziaWG engines")
	if err := config.LoadAWGEngines(cfg); err != nil {
		c.fail("%v", err)
		return
	}
	uid, gid, err := resolveAWGIDs(cfg.AWG.EngineUser, cfg.AWG.UAPIGroup, systemIDs())
	if err != nil {
		c.fail("%v", err)
	} else {
		c.ok("engine user %s (uid %d), UAPI group %s (gid %d)", cfg.AWG.EngineUser, uid, cfg.AWG.UAPIGroup, gid)
	}
	for _, e := range cfg.AWG.Engines {
		v6 := "no IPv6"
		if e.IPv6.IsValid() {
			v6 = e.IPv6.String()
		}
		c.ok("engine %q: %s, UDP port %d, %s, %s, MTU %d", e.ID, e.Interface, e.ListenPort, e.IPv4, v6, e.MTU)
		sock := filepath.Join(cfg.AWG.SocketDir, e.Interface+".sock")
		if fi, err := os.Lstat(sock); err != nil {
			c.fail("engine %q: no UAPI socket %s (is routevpn-awg@%s running?)", e.ID, sock, e.Interface)
		} else if fi.Mode().Type() != os.ModeSocket {
			c.fail("engine %q: %s is not a socket", e.ID, sock)
		}
	}
}

// checkXUI checks the 3x-ui panel and its engines.
func checkXUI(c *checker, cfg *config.Config) {
	fmt.Println("3x-ui")
	if client, err := panelClient(cfg); err != nil {
		c.fail("%v", err)
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		v, err := engine.NewXUI(client, cfg.Engines).Inspect(ctx)
		cancel()
		switch {
		case err != nil:
			c.fail("%v", err)
		case v.Fatal != "":
			c.fail("%s", v.Fatal)
		default:
			c.ok("panel %s reachable, version %s, settings safe", cfg.XUIURL, xui.SupportedVersion)
			for _, e := range v.EngineList() {
				v6 := "no IPv6"
				if e.HasIPv6() {
					v6 = e.IPv6.String()
				}
				c.ok("engine %q: inbound port %d, %s, %s", e.ID, e.ListenPort, e.IPv4, v6)
			}
			for _, p := range v.Problems {
				c.warn("%s", p)
			}
			if len(v.Engines) == 0 {
				c.fail("no usable engine")
			}
		}
	}
}

func statusCmd(args []string) error {
	fs, path := flags("status", args)
	_ = fs.Parse(args)
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	n, err := identity.LoadNode(cfg.StateDir)
	if err != nil {
		fmt.Println("Not enrolled.")
		return nil
	}
	fmt.Printf("Node:        %s\nCore:        %s\nEnrolled:    %s\n", clean(n.NodeID), clean(n.CoreAddr), n.EnrolledAt.Format(time.RFC3339))
	if cert, err := identity.Load(cfg.StateDir); err == nil {
		fmt.Printf("Certificate: valid until %s\n", cert.Leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	// Only whether the file exists: the key itself is never shown.
	if _, err := os.Stat(filepath.Join(cfg.StateDir, sealing.File)); err == nil {
		fmt.Println("Sealing key: present (the Core manages the engines' keys and settings)")
	} else {
		fmt.Println("Sealing key: none yet (created when the Agent runs)")
	}
	if cfg.EngineBackend == config.BackendAWG {
		if err := config.LoadAWGEngines(cfg); err != nil {
			return err
		}
		for _, e := range cfg.AWG.Engines {
			fmt.Printf("Engine:      %s (%s, port %d, %s)\n", e.ID, e.Interface, e.ListenPort, e.IPv4)
		}
		return nil
	}
	if client, err := panelClient(cfg); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if v, err := engine.NewXUI(client, cfg.Engines).Inspect(ctx); err == nil && v.Fatal == "" {
			for _, e := range v.EngineList() {
				fmt.Printf("Engine:      %s (port %d, %s)\n", clean(e.ID), e.ListenPort, e.IPv4)
			}
		}
	}
	return nil
}

func run(args []string) error {
	fs, path := flags("run", args)
	_ = fs.Parse(args)
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	log := newLogger(cfg.LogLevel)
	node, err := identity.LoadNode(cfg.StateDir)
	if err != nil {
		return fmt.Errorf("not enrolled (run routevpn-agent enroll first): %w", err)
	}
	cert, err := identity.Load(cfg.StateDir)
	if err != nil {
		return err
	}
	id := &identity.Identity{}
	id.Set(cert)
	roots, err := identity.LoadRoots(cfg.CoreCAFile)
	if err != nil {
		return err
	}
	awg := cfg.EngineBackend == config.BackendAWG
	var client *xui.Client
	if awg {
		if err := config.LoadAWGEngines(cfg); err != nil {
			return err
		}
	} else if client, err = panelClient(cfg); err != nil {
		return err
	}
	st, err := store.Open(cfg.StateDir+"/agent.db", 5*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	var eng agent.Engine
	var local agent.LocalEngine
	if awg {
		o, err := awgOptionsFrom(cfg, agent.NewDirectory(st), log, systemIDs())
		if err != nil {
			return err
		}
		if eng, local, err = newAWGEngine(o); err != nil {
			return err
		}
	} else {
		eng = engine.NewXUI(client, cfg.Engines)
	}
	// After the store: its lock keeps a second Agent from creating
	// another sealing key at the same time.
	seal, created, err := sealing.LoadOrCreate(cfg.StateDir)
	if err != nil {
		return err
	}
	if created {
		log.Info("sealing key created", slog.String("file", cfg.StateDir+"/"+sealing.File))
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if awg {
		log.Info("routevpn-agent starting", slog.String("version", version), slog.String("node_id", node.NodeID),
			slog.String("core", cfg.CoreAddr), slog.String("engine", "amneziawg"), slog.Int("engines", len(cfg.AWG.Engines)))
	} else {
		log.Info("routevpn-agent starting", slog.String("version", version), slog.String("node_id", node.NodeID),
			slog.String("core", cfg.CoreAddr), slog.String("panel", cfg.XUIURL))
	}
	a := agent.New(agent.Options{
		Config: cfg, Node: node, Identity: id, Roots: roots, Store: st, Sealing: seal,
		Engine: eng, Local: local, Sampler: sysinfo.New(), Log: log, Version: version,
		Dial: func() (*gateway.Conn, error) {
			return gateway.Dial(cfg.CoreAddr, identity.TLSConfig(roots, cfg.CoreServerName, id))
		},
	})
	err = a.Run(ctx)
	log.Info("routevpn-agent stopped")
	return err
}
