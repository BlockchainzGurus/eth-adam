package main

import (
	"encoding/json"
	"errors"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
)

// maxNesting bounds the brackets nested in a TOML file: the decoder recurses without a limit and a
// few megabytes of "[" would exhaust the stack, which is a fatal error that kills the whole service.
const maxNesting = 64

func decodeTOML(data []byte, v any) error {
	depth := 0
	for _, c := range data {
		switch c {
		case '[', '{':
			if depth++; depth > maxNesting {
				return errors.New("nesting too deep")
			}
		case ']', '}':
			depth = max(depth-1, 0)
		}
	}
	_, err := toml.Decode(string(data), v)
	return err
}

// lockSet holds the names locked by the lockfiles of one directory (normalised).
type lockSet map[string]bool

var pythonLockNames = []string{"poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock"}

type tomlLock struct {
	Package []struct {
		Name    string
		Version string
		Source  map[string]any
	}
}

type pipfileLockEntry struct {
	Version string
	Ref     string
	Path    string
	Hashes  []string
	File    string
}

// pythonLock records every locked package: they are declared and belong in the SBOM.
func (s *scanner) pythonLock(file string) {
	s.locks[file] = lockSet{}
	data, ok := s.read(file)
	if !ok {
		return
	}
	if path.Base(file) == "Pipfile.lock" {
		s.pipfileLock(file, data)
		return
	}
	var lock tomlLock
	if err := decodeTOML(data, &lock); err != nil {
		s.problem("%s: not valid TOML", file)
		return
	}
	for _, p := range lock.Package {
		s.declare(p.Name)
		s.locks[file][pypiName(p.Name)] = true
		// uv writes the project itself among the packages.
		if p.Source["virtual"] == nil && p.Source["editable"] == nil && p.Name != "" && p.Version != "" {
			s.pin(ecosystemPyPI, p.Name, p.Version, file)
		}
	}
}

func (s *scanner) pipfileLock(file string, data []byte) {
	var lock map[string]json.RawMessage
	if err := json.Unmarshal(data, &lock); err != nil {
		s.problem("%s: not valid JSON", file)
		return
	}
	delete(lock, "_meta")
	for _, section := range slices.Sorted(maps.Keys(lock)) {
		var entries map[string]pipfileLockEntry
		if err := json.Unmarshal(lock[section], &entries); err != nil {
			s.problem("%s: section %q not understood", file, section)
			continue
		}
		for _, name := range slices.Sorted(maps.Keys(entries)) {
			s.pipfileLockPackage(file, name, entries[name])
		}
	}
}

func (s *scanner) pipfileLockPackage(file, name string, e pipfileLockEntry) {
	s.declare(name)
	s.locks[file][pypiName(name)] = true
	version := exactRe.FindStringSubmatch(e.Version)
	switch {
	case version != nil:
		s.pin(ecosystemPyPI, name, version[1], file)
	case commitRe.MatchString("@" + e.Ref), e.Path != "" && s.inside(file, e.Path), e.File != "" && len(e.Hashes) > 0:
	default:
		s.unpinned(file, name, "no exact version in the lockfile")
	}
}

// locked returns the names locked next to file, reading the lockfiles on first use.
func (s *scanner) locked(file string) lockSet {
	all := lockSet{}
	for _, name := range pythonLockNames {
		lock := sibling(file, name)
		if !s.present[lock] {
			continue
		}
		if _, read := s.locks[lock]; !read {
			s.pythonLock(lock)
		}
		maps.Copy(all, s.locks[lock])
	}
	return all
}

type pyproject struct {
	Project struct {
		Name                 string
		Dependencies         []string
		OptionalDependencies map[string][]string `toml:"optional-dependencies"`
		Dynamic              []string
	}
	DependencyGroups map[string][]any `toml:"dependency-groups"`
	Tool             struct {
		Poetry struct {
			Dependencies    map[string]any
			DevDependencies map[string]any `toml:"dev-dependencies"`
			Group           map[string]struct{ Dependencies map[string]any }
		}
		UV struct {
			DevDependencies []string `toml:"dev-dependencies"`
		}
	}
}

// pep508List gathers the requirement strings of every PEP 621 and PEP 735 table.
func (p pyproject) pep508List() []string {
	list := slices.Concat(p.Project.Dependencies, p.Tool.UV.DevDependencies)
	for _, group := range slices.Sorted(maps.Keys(p.Project.OptionalDependencies)) {
		list = append(list, p.Project.OptionalDependencies[group]...)
	}
	for _, group := range slices.Sorted(maps.Keys(p.DependencyGroups)) {
		for _, entry := range p.DependencyGroups[group] {
			if line, ok := entry.(string); ok { // {include-group = "..."} repeats another group
				list = append(list, line)
			}
		}
	}
	return list
}

func (s *scanner) pyproject(file string) {
	data, ok := s.read(file)
	if !ok {
		return
	}
	var p pyproject
	if err := decodeTOML(data, &p); err != nil {
		s.problem("%s: not valid TOML", file)
		return
	}
	lock := s.locked(file)
	self := pypiName(p.Project.Name)
	for _, line := range p.pep508List() {
		r, ok := s.parseRequirement(file, line)
		if !ok {
			s.problem("%s: requirement not understood: %q", file, line)
		} else if r.name == "" || pypiName(r.name) != self {
			s.declaredDependency(file, r, lock)
		}
	}
	poetry := p.Tool.Poetry
	s.table(file, poetry.Dependencies, lock)
	s.table(file, poetry.DevDependencies, lock)
	for _, group := range slices.Sorted(maps.Keys(poetry.Group)) {
		s.table(file, poetry.Group[group].Dependencies, lock)
	}
	if slices.Contains(p.Project.Dynamic, "dependencies") && len(lock) == 0 && !s.hasRequirements(file) {
		s.unpinned(file, "*", "dynamic dependencies without a lockfile")
	}
}

func (s *scanner) declaredDependency(file string, r requirement, lock lockSet) {
	s.declare(r.name)
	if r.name != "" && lock[pypiName(r.name)] {
		return
	}
	s.record(file, r)
}

// table reads a Poetry or Pipfile dependency table.
func (s *scanner) table(file string, deps map[string]any, lock lockSet) {
	for _, name := range slices.Sorted(maps.Keys(deps)) {
		if strings.EqualFold(name, "python") {
			continue
		}
		for _, r := range s.tableEntry(file, name, deps[name]) {
			s.declaredDependency(file, r, lock)
		}
	}
}

var bareVersionRe = regexp.MustCompile(`^\d+(\.\d+)*([abrc.+-][A-Za-z0-9.]+)?$`)

// tableEntry understands a constraint string, a table and a list of tables. In these formats a bare
// version such as "1.2.3" is exact.
func (s *scanner) tableEntry(file, name string, value any) []requirement {
	switch v := value.(type) {
	case string:
		r := requirement{name: name, spec: v}
		if m := exactRe.FindStringSubmatch(v); m != nil {
			r.version, r.pinned = m[1], true
		} else if bareVersionRe.MatchString(v) {
			r.version, r.pinned = v, true
		}
		return []requirement{r}
	case map[string]any:
		return []requirement{s.tableReference(file, name, v)}
	case []map[string]any:
		var all []requirement
		for _, entry := range v {
			all = append(all, s.tableReference(file, name, entry))
		}
		return all
	case []any:
		var all []requirement
		for _, entry := range v {
			all = append(all, s.tableEntry(file, name, entry)...)
		}
		return all
	}
	return []requirement{{name: name, spec: "unknown constraint"}}
}

func (s *scanner) tableReference(file, name string, v map[string]any) requirement {
	text := func(key string) string { value, _ := v[key].(string); return value }
	switch {
	case text("git") != "":
		ref := text("rev") + text("ref")
		return requirement{name: name, spec: "git " + text("git"), pinned: commitRe.MatchString("@" + ref)}
	case text("path") != "":
		return requirement{name: name, spec: "path " + text("path"), pinned: s.inside(file, text("path"))}
	case text("url") != "" || text("file") != "":
		url := text("url") + text("file")
		return requirement{name: name, spec: url, pinned: hashURLRe.MatchString(url)}
	case text("version") != "":
		return s.tableEntry(file, name, text("version"))[0]
	}
	return requirement{name: name, spec: "no version"}
}

func (s *scanner) pipfile(file string) {
	data, ok := s.read(file)
	if !ok {
		return
	}
	var sections map[string]any
	if err := decodeTOML(data, &sections); err != nil {
		s.problem("%s: not valid TOML", file)
		return
	}
	lock := s.locked(file)
	for _, section := range slices.Sorted(maps.Keys(sections)) {
		if section == "source" || section == "requires" || section == "scripts" || section == "pipenv" {
			continue
		}
		if deps, ok := sections[section].(map[string]any); ok {
			s.table(file, deps, lock)
		}
	}
}

var setupRequiresRe = regexp.MustCompile(`\b(install_requires|extras_require)\b`)

func (s *scanner) hasRequirements(file string) bool {
	return slices.ContainsFunc(s.files, func(f string) bool { return path.Dir(f) == path.Dir(file) && isRequirements(f) })
}

// setupScript never runs setup.py: its dependencies count as pinned only if a lockfile or a
// requirements file sits next to it.
func (s *scanner) setupScript(file string) {
	data, ok := s.read(file)
	if ok && setupRequiresRe.Match(data) && len(s.locked(file)) == 0 && !s.hasRequirements(file) {
		s.unpinned(file, "*", "install_requires without a lockfile")
	}
}
