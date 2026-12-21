package main

import (
	"path"
	"regexp"
	"strings"
)

var (
	pep508Re  = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(.*)$`)
	exactRe   = regexp.MustCompile(`^===?\s*v?([A-Za-z0-9][A-Za-z0-9.+!_-]*)$`)
	vcsRe     = regexp.MustCompile(`^(git|hg|svn|bzr)\+`)
	commitRe  = regexp.MustCompile(`@[0-9a-f]{40}(#.*)?$`)
	hashURLRe = regexp.MustCompile(`#(.*&)?sha(256|384|512)=[0-9a-f]{64,}`)
	eggRe     = regexp.MustCompile(`#(?:.*&)?egg=([A-Za-z0-9._-]+)`)
)

// ignoredOptions are pip options that declare no dependency.
var ignoredOptions = map[string]bool{
	"-i": true, "--index-url": true, "--extra-index-url": true, "--trusted-host": true, "-f": true,
	"--find-links": true, "--no-binary": true, "--only-binary": true, "--prefer-binary": true,
	"--require-hashes": true, "--pre": true, "--no-index": true, "--use-feature": true,
}

// requirement is one PEP 508 requirement or direct reference.
type requirement struct {
	name    string // may be empty for a bare URL or path
	spec    string // version specifier or reference, without marker and options
	version string // exact version, if any
	pinned  bool
}

// logicalLines joins the continuation lines and removes the comments of a requirements file.
func logicalLines(data string) []string {
	data = strings.ReplaceAll(strings.ReplaceAll(strings.TrimPrefix(data, "\ufeff"), "\r\n", "\n"), "\r", "\n")
	var lines []string
	var pending strings.Builder
	for _, line := range strings.Split(data, "\n") {
		if head, ok := strings.CutSuffix(line, `\`); ok && !strings.HasPrefix(strings.TrimSpace(line), "#") {
			pending.WriteString(head + " ")
			continue
		}
		pending.WriteString(line)
		whole := pending.String()
		pending.Reset()
		if i := strings.Index(whole, " #"); i >= 0 {
			whole = whole[:i]
		}
		if whole = strings.TrimSpace(whole); whole != "" && !strings.HasPrefix(whole, "#") {
			lines = append(lines, whole)
		}
	}
	if rest := strings.TrimSpace(pending.String()); rest != "" {
		lines = append(lines, rest)
	}
	return lines
}

// parseRequirement reads a requirement; file is the manifest, used to resolve local references.
func (s *scanner) parseRequirement(file, line string) (requirement, bool) {
	for _, option := range []string{" --hash", " --config-settings", " --global-option", " --install-option"} {
		if i := strings.Index(line, option); i >= 0 {
			if option == " --hash" && isReference(line[:i]) {
				r := reference("", strings.TrimSpace(line[:i]))
				r.pinned = true
				return r, true
			}
			line = line[:i]
		}
	}
	line = strings.TrimSpace(line)
	if isReference(line) {
		return s.localOr(file, reference("", line)), true
	}
	m := pep508Re.FindStringSubmatch(line)
	if m == nil {
		return requirement{}, false
	}
	name, rest := m[1], strings.TrimSpace(m[2])
	if url, ok := strings.CutPrefix(rest, "@"); ok {
		url, _, _ = strings.Cut(strings.TrimSpace(url), " ;")
		return s.localOr(file, reference(name, url)), true
	}
	rest, _, _ = strings.Cut(rest, ";")
	rest = strings.Trim(strings.TrimSpace(rest), "()")
	if rest != "" && !strings.ContainsAny(rest[:1], "=<>!~") {
		return requirement{}, false
	}
	r := requirement{name: name, spec: rest}
	for _, clause := range strings.Split(rest, ",") {
		if v := exactRe.FindStringSubmatch(strings.TrimSpace(clause)); v != nil {
			r.version, r.pinned = v[1], true
		}
	}
	return r, true
}

// isReference reports whether the line is a URL or a path rather than a distribution name.
func isReference(line string) bool {
	first, _, _ := strings.Cut(line, " ")
	return strings.HasPrefix(line, ".") || strings.HasPrefix(line, "/") || vcsRe.MatchString(line) ||
		strings.Contains(first, "://") || (strings.Contains(first, "/") && !strings.Contains(first, "@"))
}

func reference(name, url string) requirement {
	url = strings.TrimSpace(url)
	if egg := eggRe.FindStringSubmatch(url); name == "" && egg != nil {
		name = egg[1]
	}
	pinned := hashURLRe.MatchString(url)
	if vcsRe.MatchString(url) {
		pinned = commitRe.MatchString(url)
	}
	return requirement{name: name, spec: url, pinned: pinned}
}

// localOr accepts a path inside the snapshot: its code is analysed with the rest.
func (s *scanner) localOr(file string, r requirement) requirement {
	local, _ := strings.CutPrefix(r.spec, "file:")
	if !strings.Contains(local, "://") && !vcsRe.MatchString(local) && s.inside(file, local) {
		r.pinned = true
	}
	return r
}

func (s *scanner) requirements(file string) { s.parseRequirementsFile(file, nil) }

// parseRequirementsFile follows -r and -c; stack holds the files being included.
func (s *scanner) parseRequirementsFile(file string, stack []string) {
	for _, parent := range stack {
		if parent == file {
			s.problem("%s: circular include", file)
			return
		}
	}
	if s.seenReq[file] {
		return
	}
	s.seenReq[file] = true
	data, ok := s.read(file)
	if !ok {
		return
	}
	stack = append(stack, file)
	lines := logicalLines(string(data))
	constraints := s.constraints(file, lines)
	for _, line := range lines {
		if strings.HasPrefix(line, "-") {
			s.option(file, line, stack)
			continue
		}
		s.requirementLine(file, line, constraints)
	}
}

func (s *scanner) requirementLine(file, line string, constraints map[string]string) {
	if strings.Contains(line, "${") {
		s.unpinned(file, line, "environment variable")
		return
	}
	r, ok := s.parseRequirement(file, line)
	if !ok {
		s.problem("%s: line not understood: %q", file, line)
		return
	}
	s.declare(r.name)
	if !r.pinned && constraints[pypiName(r.name)] != "" && r.name != "" {
		r.version, r.pinned = constraints[pypiName(r.name)], true
	}
	s.record(file, r)
}

func (s *scanner) declare(name string) {
	if name != "" {
		s.declared[pypiName(name)] = true
	}
}

// record lists an unpinned requirement or keeps its exact version.
func (s *scanner) record(file string, r requirement) {
	switch {
	case !r.pinned:
		name := r.name
		if name == "" {
			name = r.spec
		}
		s.unpinned(file, name, r.spec)
	case r.version != "" && r.name != "":
		s.pin(ecosystemPyPI, r.name, r.version, file)
	}
}

// splitOption separates "-r file", "-rfile" and "--requirement=file".
func splitOption(line string) (string, string) {
	if !strings.HasPrefix(line, "--") && len(line) > 2 && line[2] != ' ' {
		return line[:2], strings.TrimSpace(line[2:])
	}
	i := strings.IndexAny(line, " =")
	if i < 0 {
		return line, ""
	}
	return line[:i], strings.TrimSpace(line[i+1:])
}

func (s *scanner) option(file, line string, stack []string) {
	option, value := splitOption(line)
	switch option {
	case "-r", "--requirement", "-c", "--constraint":
		if !s.inside(file, value) {
			s.problem("%s: %q is not a file of the snapshot", file, value)
			return
		}
		s.parseRequirementsFile(path.Join(path.Dir(file), value), stack)
	case "-e", "--editable":
		s.requirementLine(file, value, nil)
	default:
		if !ignoredOptions[option] {
			s.problem("%s: option not understood: %q", file, option)
		}
	}
}

// exactPins returns the exact versions written in a requirements file, without reporting anything.
func (s *scanner) exactPins(file string, lines []string) map[string]string {
	pins := map[string]string{}
	for _, line := range lines {
		if r, ok := s.parseRequirement(file, line); ok && r.version != "" && !strings.HasPrefix(line, "-") {
			pins[pypiName(r.name)] = r.version
		}
	}
	return pins
}

// constraints collects the exact versions of the -c files of a requirements file.
func (s *scanner) constraints(file string, lines []string) map[string]string {
	all, done := map[string]string{}, map[string]bool{}
	for _, line := range lines {
		option, value := splitOption(line)
		if (option == "-c" || option == "--constraint") && s.inside(file, value) {
			target := path.Join(path.Dir(file), value)
			if done[target] {
				continue // a file repeating the same -c line must not be read again and again
			}
			done[target] = true
			if data, ok := s.read(target); ok {
				for name, version := range s.exactPins(target, logicalLines(string(data))) {
					all[name] = version
				}
			}
		}
	}
	return all
}

// requirementsIn treats a pip-tools input like a declaration locked by the .txt next to it.
func (s *scanner) requirementsIn(file string) {
	data, ok := s.read(file)
	if !ok {
		return
	}
	lock := map[string]string{}
	for _, name := range []string{strings.TrimSuffix(path.Base(file), ".in") + ".txt", "requirements.txt"} {
		target := sibling(file, name)
		if !s.present[target] {
			continue
		}
		if compiled, ok := s.read(target); ok {
			for dep, version := range s.exactPins(target, logicalLines(string(compiled))) {
				lock[dep] = version
			}
		}
	}
	for _, line := range logicalLines(string(data)) {
		if !strings.HasPrefix(line, "-") {
			s.requirementLine(file, line, lock)
		}
	}
}
