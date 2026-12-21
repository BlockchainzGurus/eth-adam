package main

import (
	"encoding/json"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

var (
	npmExactRe  = regexp.MustCompile(`^=?v?(\d+\.\d+\.\d+(-[A-Za-z0-9.-]+)?(\+[A-Za-z0-9.-]+)?)$`)
	npmCommitRe = regexp.MustCompile(`#[0-9a-f]{40}$`)
)

var npmLockNames = []string{"package-lock.json", "npm-shrinkwrap.json", "yarn.lock"}

type packageJSON struct {
	Name                 string
	Version              string
	Dependencies         map[string]string
	DevDependencies      map[string]string
	OptionalDependencies map[string]string
	PeerDependencies     map[string]string
	Workspaces           json.RawMessage
}

func (s *scanner) decodePackage(file string) (packageJSON, bool) {
	var p packageJSON
	data, ok := s.read(file)
	if !ok {
		return p, false
	}
	if err := json.Unmarshal(data, &p); err != nil {
		s.problem("%s: not a valid package.json", file)
		return p, false
	}
	return p, true
}

func (s *scanner) installedPackage(file string) {
	if p, ok := s.decodePackage(file); ok && p.Name != "" && p.Version != "" {
		s.pin(ecosystemNPM, p.Name, p.Version, file)
	}
}

// npmLockFor returns the names locked for a package.json: by the lockfiles next to it or, in a
// workspace, by those of the root that declares "workspaces".
func (s *scanner) npmLockFor(file string) (lockSet, bool) {
	for dir := path.Dir(file); ; dir = path.Dir(dir) {
		manifest := path.Join(dir, "package.json")
		if dir == path.Dir(file) || s.isWorkspaceRoot(manifest) {
			all, found := lockSet{}, false
			for _, name := range npmLockNames {
				lock := path.Join(dir, name)
				if !s.present[lock] {
					continue
				}
				if _, read := s.locks[lock]; !read {
					s.npmLock(lock)
				}
				maps.Copy(all, s.locks[lock])
				found = true
			}
			if found {
				return all, true
			}
		}
		if dir == "." {
			return nil, false
		}
	}
}

func (s *scanner) isWorkspaceRoot(manifest string) bool {
	if !s.present[manifest] {
		return false
	}
	p, ok := s.decodePackage(manifest)
	return ok && len(p.Workspaces) > 0
}

func (s *scanner) packageJSON(file string) {
	p, ok := s.decodePackage(file)
	if !ok {
		return
	}
	lock, hasLock := s.npmLockFor(file)
	for _, deps := range []map[string]string{p.Dependencies, p.DevDependencies, p.OptionalDependencies, p.PeerDependencies} {
		for _, name := range slices.Sorted(maps.Keys(deps)) {
			s.npmDependency(file, name, deps[name], lock, hasLock)
		}
	}
}

func (s *scanner) npmDependency(file, name, spec string, lock lockSet, hasLock bool) {
	for _, prefix := range []string{"file:", "link:"} {
		if local, ok := strings.CutPrefix(spec, prefix); ok {
			if !s.inside(file, local) {
				s.unpinned(file, name, spec)
			}
			return
		}
	}
	switch exact := npmExactRe.FindStringSubmatch(spec); {
	case strings.HasPrefix(spec, "workspace:"), lock[name]:
	case hasLock: // a lockfile that does not list the package is out of date
		s.unpinned(file, name, spec)
	case exact != nil:
		s.pin(ecosystemNPM, name, exact[1], file)
	case !npmCommitRe.MatchString(spec):
		s.unpinned(file, name, spec)
	}
}

// lockedNPM records one locked package. Git and file references have no registry version: they cannot
// be looked up in the vulnerability database.
func (s *scanner) lockedNPM(file, key, name, version string) {
	s.locks[file][key] = true
	if name == "" {
		name = key
	}
	if version != "" && !strings.ContainsAny(version, ":/#") {
		s.pin(ecosystemNPM, name, version, file)
	}
}

type npmLockDependency struct {
	Version      string
	Dependencies map[string]npmLockDependency
}

type npmLockFile struct {
	LockfileVersion int
	Packages        map[string]struct {
		Name    string
		Version string
		Link    bool
	}
	Dependencies map[string]npmLockDependency
}

func (s *scanner) npmLock(file string) {
	s.locks[file] = lockSet{}
	data, ok := s.read(file)
	if !ok {
		return
	}
	if path.Base(file) == "yarn.lock" {
		s.yarnLock(file, string(data))
		return
	}
	var lock npmLockFile
	if err := json.Unmarshal(data, &lock); err != nil || lock.LockfileVersion < 1 {
		s.problem("%s: not a valid npm lockfile", file)
		return
	}
	if lock.Packages == nil {
		s.npmLockV1(file, lock.Dependencies)
		return
	}
	for _, key := range slices.Sorted(maps.Keys(lock.Packages)) {
		p := lock.Packages[key]
		i := strings.LastIndex(key, "node_modules/")
		if i < 0 {
			continue // the project and its workspaces
		}
		name := key[i+len("node_modules/"):]
		if p.Link {
			s.locks[file][name] = true
			continue
		}
		s.lockedNPM(file, name, p.Name, p.Version)
	}
}

func (s *scanner) npmLockV1(file string, deps map[string]npmLockDependency) {
	for _, name := range slices.Sorted(maps.Keys(deps)) {
		s.lockedNPM(file, name, "", deps[name].Version)
		s.npmLockV1(file, deps[name].Dependencies)
	}
}

// yarnName is the package name of a specifier such as "@scope/a@^1" or "a@npm:^3".
func yarnName(spec string) string {
	spec = strings.Trim(strings.TrimSpace(spec), `"`)
	if spec == "" {
		return ""
	}
	if i := strings.Index(spec[1:], "@"); i >= 0 {
		return spec[:i+1]
	}
	return ""
}

var yarnVersionRe = regexp.MustCompile(`^  version:? "?([^"\s]+)"?\s*$`)

// yarnLock reads both the classic format and the Berry (YAML-like) one, line by line.
func (s *scanner) yarnLock(file, data string) {
	var names []string
	var workspace bool
	for _, line := range strings.Split(strings.ReplaceAll(data, "\r\n", "\n"), "\n") {
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case !strings.HasPrefix(line, " "):
			header, ok := strings.CutSuffix(line, ":")
			if !ok {
				s.problem("%s: not a valid yarn.lock", file)
				return
			}
			names, workspace = nil, strings.Contains(header, "@workspace:")
			for _, spec := range strings.Split(header, ",") {
				if name := yarnName(spec); name != "" {
					names = append(names, name)
				}
			}
		default:
			if m := yarnVersionRe.FindStringSubmatch(line); m != nil && len(names) > 0 && !workspace {
				for _, name := range names {
					s.locks[file][name] = true
				}
				s.lockedNPM(file, names[0], "", m[1])
				names = nil
			}
		}
	}
}
