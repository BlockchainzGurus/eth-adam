package main

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"eth-adam/services/pkg/validate"
)

const (
	configFile       = ".eth-adam.json"
	maxConfigBytes   = 4 << 10
	maxEntrypointLen = 256
)

// defaultEntrypoints are searched in this order at the root of the repository.
var defaultEntrypoints = []string{"app.py", "main.py", "wsgi.py", "asgi.py"}

var identifierRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// startError carries a reason that may be shown to the developer.
type startError struct{ reason string }

func (e *startError) Error() string { return e.reason }

func notStartable(reason string) error { return &startError{reason: reason} }

// entrypoint is a Python file of the repository and, optionally, the name of the application object in it.
type entrypoint struct{ file, object string }

func (e entrypoint) String() string {
	if e.object == "" {
		return e.file
	}
	return e.file + ":" + e.object
}

// discover applies the order of the contract: explicit entrypoint, .eth-adam.json, well known names. An explicit
// choice that is not valid is an error, never a reason to try the next one.
func discover(root, explicit string) (entrypoint, error) {
	if !hasManifest(root) {
		return entrypoint{}, notStartable("Manca requirements.txt o pyproject.toml nella radice del repository.")
	}
	if explicit != "" {
		return parseEntrypoint(root, explicit)
	}
	configured, err := readConfig(root)
	if err != nil {
		return entrypoint{}, err
	}
	if configured != "" {
		return parseEntrypoint(root, configured)
	}
	for _, name := range defaultEntrypoints {
		if isRegular(root, name) {
			return entrypoint{file: name}, nil
		}
	}
	return entrypoint{}, notStartable("Nessun entrypoint: serve " + strings.Join(defaultEntrypoints, ", ") + " o " + configFile + ".")
}

func isRegular(root, rel string) bool {
	info, err := os.Lstat(filepath.Join(root, rel))
	return err == nil && info.Mode().IsRegular()
}

func hasManifest(root string) bool {
	return isRegular(root, "requirements.txt") || isRegular(root, "pyproject.toml")
}

// readConfig returns the entrypoint of .eth-adam.json, or "" when the file does not exist.
func readConfig(root string) (string, error) {
	f, err := os.Open(filepath.Join(root, configFile)) // #nosec G304 -- constant name below the private copy
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	var cfg struct {
		Entrypoint string `json:"entrypoint"`
	}
	dec := json.NewDecoder(io.LimitReader(f, maxConfigBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil || cfg.Entrypoint == "" {
		return "", notStartable(configFile + ` non valido: è ammesso solo {"entrypoint": "percorso.py:oggetto"}.`)
	}
	return cfg.Entrypoint, nil
}

// parseEntrypoint accepts "relative/path.py" or "relative/path.py:object". The value never reaches a shell.
func parseEntrypoint(root, raw string) (entrypoint, error) {
	invalid := notStartable("Entrypoint non valido: serve un file .py del repository, nella forma percorso.py o percorso.py:oggetto.")
	file, object, hasObject := strings.Cut(raw, ":")
	switch {
	case len(raw) > maxEntrypointLen || validate.SafeString(raw) != nil || strings.ContainsAny(raw, "\t\r\n\\"):
		return entrypoint{}, invalid
	case hasObject && !identifierRe.MatchString(object):
		return entrypoint{}, invalid
	case !filepath.IsLocal(file) || filepath.Ext(file) != ".py" || !isRegular(root, file):
		return entrypoint{}, invalid
	}
	return entrypoint{file: filepath.Clean(file), object: object}, nil
}
