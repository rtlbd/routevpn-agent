package agent

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// maxAWGVersionFile caps the version file: install.sh writes one line of
// about 55 bytes ("<tag> <commit>\n").
const maxAWGVersionFile = 512

var (
	awgTagPattern    = regexp.MustCompile(`^v[0-9]+(\.[0-9]+)*([-+][0-9A-Za-z.-]+)?$`)
	awgCommitPattern = regexp.MustCompile(`^[0-9a-f]{7,64}$`)
)

// awgVersionFile reports the pinned amneziawg-go release from the file
// install.sh writes beside the engine binary (AWG_VERSION_FILE). The file
// is read again only when its size or modification time changes, so a
// reinstalled engine is reported without restarting the Agent. A problem
// is logged once per process; the heartbeat then carries an empty
// awg_version and is never failed for it.
type awgVersionFile struct {
	path string
	log  *slog.Logger

	mu     sync.Mutex
	cached bool // value, size and mod belong to the file as last read
	size   int64
	mod    time.Time
	value  string
	warned bool
}

// get returns the release without the leading "v" ("3.1.20261116"), or
// "" when the file is missing, unreadable or malformed.
func (f *awgVersionFile) get() string {
	if f == nil || f.path == "" {
		return ""
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	fi, err := os.Stat(f.path)
	if err != nil {
		f.cached, f.value = false, ""
		f.warn(err)
		return ""
	}
	if f.cached && fi.Size() == f.size && fi.ModTime().Equal(f.mod) {
		return f.value
	}
	v, err := readAWGVersion(f.path, fi)
	f.cached, f.size, f.mod, f.value = true, fi.Size(), fi.ModTime(), v
	if err != nil {
		f.warn(err)
	}
	return v
}

func (f *awgVersionFile) warn(err error) {
	if f.warned || f.log == nil {
		return
	}
	f.warned = true
	f.log.Warn("AmneziaWG engine version unknown; heartbeats report none (logged once)",
		slog.String("file", f.path), slog.String("error", err.Error()))
}

// readAWGVersion reads and parses the version file fi describes.
func readAWGVersion(path string, fi os.FileInfo) (string, error) {
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s: not a regular file", path)
	}
	if fi.Size() > maxAWGVersionFile {
		return "", fmt.Errorf("%s: larger than %d bytes", path, maxAWGVersionFile)
	}
	file, err := os.Open(path) //nolint:gosec // AWG_VERSION_FILE, a root-owned file named by the configuration
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, maxAWGVersionFile+1))
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	if len(raw) > maxAWGVersionFile {
		return "", fmt.Errorf("%s: larger than %d bytes", path, maxAWGVersionFile)
	}
	v, err := parseAWGVersion(string(raw))
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	return v, nil
}

// parseAWGVersion reads install.sh's one line "<tag> <commit>\n" and
// returns the tag without its leading "v"; the commit is checked, never
// returned.
func parseAWGVersion(s string) (string, error) {
	line, rest, _ := strings.Cut(s, "\n")
	if strings.TrimSpace(rest) != "" {
		return "", errors.New(`more than one line; expected "<tag> <commit>"`)
	}
	f := strings.Fields(line)
	if len(f) != 2 || len(f[0]) > 64 || !awgTagPattern.MatchString(f[0]) || !awgCommitPattern.MatchString(f[1]) {
		return "", errors.New(`expected "<tag> <commit>", such as "v3.1.20261116 08fe3d33bbb116be09a6183d02609311b8b0c9e8"`)
	}
	return strings.TrimPrefix(f[0], "v"), nil
}
