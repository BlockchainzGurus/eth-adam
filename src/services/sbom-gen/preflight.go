package main

import (
	"cmp"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"eth-adam/services/pkg/schema"
)

// Pre-flight of MC-CLU-SBOM-01: every declared dependency must be exact or locked. It only reads the
// files: nothing of the repository (setup.py included) is ever executed.

const (
	ecosystemPyPI = "pypi"
	ecosystemNPM  = "npm"
	ecosystemGo   = "golang"

	maxManifestBytes = 10 << 20
	maxProblems      = 100
	// maxUnpinned keeps the response small: beyond it one last entry says that the list is cut.
	maxUnpinned = 1000
)

var (
	// credentialsRe finds the user and password of a URL, which must never reach a response or a log.
	credentialsRe = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)[^/@\s"']+@`)
	pinNameRe     = regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9._/~@-]{0,213}$`)
	pinVersionRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+!_-]{0,127}$`)
)

func redact(text string) string { return credentialsRe.ReplaceAllString(text, "${1}") }

// pin is an exactly versioned dependency.
type pin struct{ ecosystem, name, version, manifest string }

type preflightResult struct {
	unpinned  []schema.UnpinnedDependency
	pins      []pin
	problems  []string // any of them makes the verdict ERROR
	manifests []string // manifests and lockfiles found
}

type scanner struct {
	root     string
	files    []string           // relative, slash separated, in lexical order
	present  map[string]bool    // every file and directory
	declared map[string]bool    // Python distribution names of any manifest or lockfile
	locks    map[string]lockSet // lockfiles already read
	seenReq  map[string]bool    // requirements files already parsed
	reported map[string]bool    // unpinned entries already listed
	vendored map[string]bool    // exact copies of known libraries: their imports are not the project's
	result   preflightResult
}

// unsupportedNames are manifests of ecosystems this service cannot verify: a PASS would be a lie.
var unsupportedNames = []string{
	"Cargo.toml", "Cargo.lock", "pom.xml", "build.gradle", "build.gradle.kts", "Gemfile", "Gemfile.lock",
	"composer.json", "composer.lock", "packages.config", "environment.yml", "environment.yaml", "pnpm-lock.yaml",
	"bun.lock", "bun.lockb", "deno.lock", "Package.swift", "pubspec.yaml", "mix.exs", "conanfile.txt", "conanfile.py",
	"vcpkg.json",
}

// unsupportedExtensions are project files and packaged artifacts (a committed .jar or .whl holds libraries
// that no manifest names and that this service cannot look into).
var unsupportedExtensions = []string{".csproj", ".fsproj", ".vbproj", ".gemspec", ".jar", ".war", ".ear", ".whl", ".egg",
	".gem", ".nupkg", ".deb", ".rpm", ".apk"}

func runPreflight(root string, vendored []schema.VendoredMatch) (preflightResult, error) {
	s := &scanner{root: root, vendored: map[string]bool{}, present: map[string]bool{}, declared: map[string]bool{}, locks: map[string]lockSet{},
		seenReq: map[string]bool{}, reported: map[string]bool{}}
	for _, m := range vendored {
		s.vendored[m.FilePath] = true
	}
	err := filepath.WalkDir(root, func(file string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || file == root {
			return walkErr
		}
		rel, err := filepath.Rel(root, file)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		s.present[rel] = true
		if !d.IsDir() {
			s.files = append(s.files, rel)
		}
		return nil
	})
	if err != nil {
		return preflightResult{}, fmt.Errorf("walk snapshot: %w", err)
	}
	for _, file := range s.files {
		s.manifest(file)
	}
	s.checkImports() // after the manifests: it needs every declared name
	slices.SortFunc(s.result.unpinned, func(a, b schema.UnpinnedDependency) int {
		return cmp.Or(cmp.Compare(a.ManifestPath, b.ManifestPath), cmp.Compare(a.Package, b.Package),
			cmp.Compare(a.Specifier, b.Specifier))
	})
	return s.result, nil
}

func inNodeModules(file string) bool {
	return slices.Contains(strings.Split(path.Dir(file), "/"), "node_modules")
}

func isUnsupported(name string) bool {
	return slices.Contains(unsupportedNames, name) || slices.Contains(unsupportedExtensions, path.Ext(name))
}

// manifest dispatches one file to its parser.
func (s *scanner) manifest(file string) {
	name := path.Base(file)
	if inNodeModules(file) {
		// An installed package is scanned as it is: its own manifest does not declare project dependencies.
		if name == "package.json" {
			s.installedPackage(file)
		}
		return
	}
	var parse func(string)
	switch {
	case isUnsupported(name):
		s.problem("%s: unsupported dependency ecosystem", file)
	case isRequirements(file):
		parse = s.requirements
	case strings.HasSuffix(name, ".in") && strings.Contains(strings.ToLower(name), "requirements"):
		parse = s.requirementsIn
	default:
		parse = s.parserFor(name)
	}
	if parse != nil {
		s.result.manifests = append(s.result.manifests, file)
		parse(file)
	}
}

func (s *scanner) parserFor(name string) func(string) {
	switch name {
	case "pyproject.toml":
		return s.pyproject
	case "Pipfile":
		return s.pipfile
	case "setup.py", "setup.cfg":
		return s.setupScript
	case "poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock":
		return s.pythonLock
	case "package.json":
		return s.packageJSON
	case "package-lock.json", "npm-shrinkwrap.json", "yarn.lock":
		return s.npmLock
	case "go.mod":
		return s.goMod
	}
	return nil
}

func isRequirements(file string) bool {
	name := strings.ToLower(path.Base(file))
	return strings.HasSuffix(name, ".txt") &&
		(strings.Contains(name, "requirements") || path.Base(path.Dir(file)) == "requirements")
}

func (s *scanner) read(file string) ([]byte, bool) {
	// #nosec G304 -- file comes from walking the private copy, which holds only regular files
	f, err := os.Open(filepath.Join(s.root, filepath.FromSlash(file)))
	if err != nil {
		s.problem("%s: unreadable", file)
		return nil, false
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil || len(data) > maxManifestBytes {
		s.problem("%s: unreadable or larger than %d bytes", file, maxManifestBytes)
		return nil, false
	}
	return data, true
}

func (s *scanner) problem(format string, args ...any) {
	if len(s.result.problems) < maxProblems {
		s.result.problems = append(s.result.problems, redact(fmt.Sprintf(format, args...)))
	}
}

func (s *scanner) unpinned(manifest, pkg, specifier string) {
	pkg, specifier = redact(pkg), redact(specifier)
	key := manifest + "\x00" + pkg + "\x00" + specifier
	switch {
	case s.reported[key]:
	case len(s.result.unpinned) > maxUnpinned:
	case len(s.result.unpinned) == maxUnpinned:
		s.result.unpinned = append(s.result.unpinned, schema.UnpinnedDependency{ManifestPath: "*", Package: "*",
			Specifier: fmt.Sprintf("more than %d unpinned dependencies: the list is cut", maxUnpinned)})
	default:
		s.reported[key] = true
		s.result.unpinned = append(s.result.unpinned,
			schema.UnpinnedDependency{ManifestPath: manifest, Package: pkg, Specifier: specifier})
	}
}

// pin keeps an exactly versioned dependency. Names and versions end up in a package URL: anything
// that is not plainly a name or a version could make Trivy look up a different package.
func (s *scanner) pin(ecosystem, name, version, manifest string) {
	if !pinNameRe.MatchString(name) || !pinVersionRe.MatchString(version) {
		s.problem("%s: %q %q is not a valid package name and version", manifest, name, version)
		return
	}
	s.result.pins = append(s.result.pins, pin{ecosystem, name, version, manifest})
}

// sibling is the path of name in the directory of file.
func sibling(file, name string) string { return path.Join(path.Dir(file), name) }

// inside reports whether the reference ref, relative to the directory of file, exists within the snapshot.
func (s *scanner) inside(file, ref string) bool {
	ref, _, _ = strings.Cut(ref, "#")
	ref, _, _ = strings.Cut(ref, "[")
	if ref == "" || path.IsAbs(ref) {
		return false
	}
	target := path.Join(path.Dir(file), ref)
	return target == "." || s.present[target]
}
