// Package identity holds the node's key and certificate: generated and
// kept on the node only (the private key never leaves it), stored in one
// file so that a renewal replaces key and certificate together.
package identity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// File names in STATE_DIR.
const (
	identityFile = "identity.pem"
	nodeFile     = "node.json"
)

// Node is what enrolment returned.
type Node struct {
	NodeID     string    `json:"node_id"`
	CoreAddr   string    `json:"core_addr"`
	EnrolledAt time.Time `json:"enrolled_at"`
}

// Identity is the node's current key and certificate chain. It is safe for
// concurrent use; Set replaces it (after a renewal).
type Identity struct {
	mu   sync.RWMutex
	cert *tls.Certificate
	leaf *x509.Certificate
}

// NewKey generates the node's key pair (ECDSA P-256, accepted by the Core).
func NewKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// CSR returns a PKCS#10 request for key. The Core ignores everything but
// the public key.
func CSR(key crypto.Signer) ([]byte, error) {
	return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "routevpn-agent"},
	}, key)
}

// Build combines a key with the issued certificate and its chain.
func Build(key *ecdsa.PrivateKey, leafDER []byte, chainDER [][]byte) (*tls.Certificate, error) {
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, fmt.Errorf("identity: issued certificate: %w", err)
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(key.Public()) {
		return nil, errors.New("identity: the issued certificate is not for this key")
	}
	c := &tls.Certificate{Certificate: append([][]byte{leafDER}, chainDER...), PrivateKey: key, Leaf: leaf}
	return c, nil
}

// Set replaces the current certificate.
func (id *Identity) Set(c *tls.Certificate) {
	id.mu.Lock()
	defer id.mu.Unlock()
	id.cert, id.leaf = c, c.Leaf
}

// Certificate returns the current certificate, or nil.
func (id *Identity) Certificate() *tls.Certificate {
	id.mu.RLock()
	defer id.mu.RUnlock()
	return id.cert
}

// Leaf returns the current leaf certificate, or nil.
func (id *Identity) Leaf() *x509.Certificate {
	id.mu.RLock()
	defer id.mu.RUnlock()
	return id.leaf
}

// Save writes the key and chain to dir/identity.pem atomically (mode 600).
func Save(dir string, c *tls.Certificate) error {
	key, ok := c.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return errors.New("identity: unsupported key type")
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	var b strings.Builder
	_ = pem.Encode(&b, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
	for _, cert := range c.Certificate {
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: cert})
	}
	return WriteFileAtomic(filepath.Join(dir, identityFile), []byte(b.String()), 0o600)
}

// Load reads dir/identity.pem.
func Load(dir string) (*tls.Certificate, error) {
	raw, err := os.ReadFile(filepath.Join(dir, identityFile)) //nolint:gosec // the state directory from the configuration
	if err != nil {
		return nil, err
	}
	var key *ecdsa.PrivateKey
	var chain [][]byte
	for {
		var blk *pem.Block
		blk, raw = pem.Decode(raw)
		if blk == nil {
			break
		}
		switch blk.Type {
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
			if err != nil {
				return nil, fmt.Errorf("identity: key: %w", err)
			}
			ek, ok := k.(*ecdsa.PrivateKey)
			if !ok {
				return nil, errors.New("identity: unsupported key type")
			}
			key = ek
		case "CERTIFICATE":
			chain = append(chain, blk.Bytes)
		}
	}
	if key == nil || len(chain) == 0 {
		return nil, errors.New("identity: incomplete identity file")
	}
	return Build(key, chain[0], chain[1:])
}

// SaveNode writes dir/node.json.
func SaveNode(dir string, n Node) error {
	raw, err := json.MarshalIndent(n, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(filepath.Join(dir, nodeFile), append(raw, '\n'), 0o600)
}

// LoadNode reads dir/node.json; os.ErrNotExist means not enrolled.
func LoadNode(dir string) (*Node, error) {
	raw, err := os.ReadFile(filepath.Join(dir, nodeFile)) //nolint:gosec // the state directory from the configuration
	if err != nil {
		return nil, err
	}
	var n Node
	if err := json.Unmarshal(raw, &n); err != nil {
		return nil, fmt.Errorf("identity: %s: %w", nodeFile, err)
	}
	if n.NodeID == "" {
		return nil, fmt.Errorf("identity: %s has no node_id", nodeFile)
	}
	return &n, nil
}

// LoadRoots reads the RouteVPN root CA bundle (PEM).
func LoadRoots(path string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // the CA file named by the configuration
	if err != nil {
		return nil, fmt.Errorf("core CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("core CA %s: no PEM certificates", path)
	}
	return pool, nil
}

// TLSConfig is the Agent's client TLS configuration: TLS 1.3 only, only the
// RouteVPN roots, the gateway's name checked. id may be nil (enrolment,
// without a client certificate).
func TLSConfig(roots *x509.CertPool, serverName string, id *Identity) *tls.Config {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    roots,
		ServerName: serverName,
	}
	if id != nil {
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if c := id.Certificate(); c != nil {
				return c, nil
			}
			return &tls.Certificate{}, nil
		}
	}
	return cfg
}

// WriteFileAtomic writes to a temporary file in the same directory, syncs
// it and renames it over path, so a crash leaves the old or the new file.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil { //nolint:gosec // the directory just written to
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
