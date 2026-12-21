package main

import (
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Third-party Python imports that no manifest declares are unpinned dependencies: without this check a
// repository without manifest would have an empty SBOM and PASS. The sources are only read, never run.

var (
	importRe     = regexp.MustCompile(`^\s*import\s+(.+)$`)
	fromImportRe = regexp.MustCompile(`^\s*from\s+([\p{L}_][\p{L}\p{N}_.]*)\s*\bimport\b`)
)

var errUnterminated = errors.New("unterminated string or bracket")

// lexer splits Python code into statements, replacing strings and comments.
type lexer struct {
	code       string
	pos, depth int
	current    strings.Builder
	statements []string
}

func (l *lexer) flush() {
	l.statements = append(l.statements, l.current.String())
	l.current.Reset()
}

// skipString consumes a string literal starting at pos.
func (l *lexer) skipString() error {
	quote := l.code[l.pos : l.pos+1]
	if strings.HasPrefix(l.code[l.pos:], strings.Repeat(quote, 3)) {
		quote = strings.Repeat(quote, 3)
	}
	for i := l.pos + len(quote); i < len(l.code); i++ {
		switch {
		case l.code[i] == '\\':
			i++
		case strings.HasPrefix(l.code[i:], quote):
			l.pos = i + len(quote)
			l.current.WriteString(" '' ")
			return nil
		case l.code[i] == '\n' && len(quote) == 1:
			return errUnterminated
		}
	}
	return errUnterminated
}

func (l *lexer) step() error {
	c := l.code[l.pos]
	switch c {
	case '"', '\'':
		return l.skipString()
	case '#':
		if end := strings.IndexByte(l.code[l.pos:], '\n'); end >= 0 {
			l.pos += end
		} else {
			l.pos = len(l.code)
		}
		return nil
	case '\\':
		if strings.HasPrefix(l.code[l.pos:], "\\\n") {
			l.current.WriteByte(' ')
			l.pos += 2
			return nil
		}
	}
	l.pos++
	l.punctuation(c)
	return nil
}

// punctuation tracks the brackets; a statement ends at a newline, ";" or ":" outside of them.
func (l *lexer) punctuation(c byte) {
	switch c {
	case '(', '[', '{':
		l.depth++
		l.current.WriteByte(' ')
	case ')', ']', '}':
		l.depth = max(l.depth-1, 0)
		l.current.WriteByte(' ')
	case '\n', ';', ':':
		if l.depth == 0 {
			l.flush()
		} else {
			l.current.WriteByte(' ')
		}
	default:
		l.current.WriteByte(c)
	}
}

// importsOf returns the absolute modules (dotted) imported by the code.
func importsOf(code string) ([]string, error) {
	l := &lexer{code: strings.ReplaceAll(strings.ReplaceAll(strings.TrimPrefix(code, "\ufeff"), "\r\n", "\n"), "\r", "\n")}
	for l.pos < len(l.code) {
		if err := l.step(); err != nil {
			return nil, err
		}
	}
	if l.depth != 0 {
		return nil, errUnterminated
	}
	l.flush()
	var modules []string
	for _, statement := range l.statements {
		if m := fromImportRe.FindStringSubmatch(statement); m != nil {
			modules = append(modules, m[1])
		} else if m := importRe.FindStringSubmatch(statement); m != nil {
			for _, item := range strings.Split(m[1], ",") {
				if fields := strings.Fields(item); len(fields) > 0 {
					modules = append(modules, fields[0])
				}
			}
		}
	}
	return modules, nil
}

// notebookCode returns the code cells of a notebook, without IPython magics and shell escapes.
func notebookCode(data []byte) ([]string, error) {
	var nb struct {
		Cells []struct {
			CellType string          `json:"cell_type"`
			Source   json.RawMessage `json:"source"`
		} `json:"cells"`
	}
	if err := json.Unmarshal(data, &nb); err != nil {
		return nil, err
	}
	var cells []string
	for _, cell := range nb.Cells {
		if cell.CellType != "code" {
			continue
		}
		var lines []string
		var text string
		if err := json.Unmarshal(cell.Source, &lines); err != nil {
			if err := json.Unmarshal(cell.Source, &text); err != nil {
				return nil, err
			}
		} else {
			text = strings.Join(lines, "")
		}
		var kept []string
		for _, line := range strings.Split(text, "\n") {
			if trimmed := strings.TrimSpace(line); !strings.HasPrefix(trimmed, "%") && !strings.HasPrefix(trimmed, "!") {
				kept = append(kept, line)
			}
		}
		cells = append(cells, strings.Join(kept, "\n"))
	}
	return cells, nil
}

func (s *scanner) sources(file string) []string {
	ext := strings.ToLower(path.Ext(file))
	if ext != ".py" && ext != ".pyw" && ext != ".ipynb" {
		return nil
	}
	data, ok := s.read(file)
	if !ok {
		return nil
	}
	if ext != ".ipynb" {
		return []string{string(data)}
	}
	cells, err := notebookCode(data)
	if err != nil {
		s.problem("%s: notebook not understood", file)
	}
	return cells
}

// localModules holds "dir/name" for every module or package of the snapshot.
func (s *scanner) localModules() map[string]bool {
	local := map[string]bool{}
	for _, file := range s.files {
		ext := path.Ext(file)
		if ext != ".py" && ext != ".pyx" && ext != ".pyi" {
			continue
		}
		local[strings.TrimSuffix(file, ext)] = true
		for dir := path.Dir(file); dir != "."; dir = path.Dir(dir) {
			local[dir] = true
		}
	}
	return local
}

// isLocal looks for the module where sys.path would: the directory of the file, its ancestors and
// their "src" directory.
func isLocal(local map[string]bool, file, module string) bool {
	for dir := path.Dir(file); ; dir = path.Dir(dir) {
		if local[path.Join(dir, module)] || local[path.Join(dir, "src", module)] {
			return true
		}
		if dir == "." {
			return false
		}
	}
}

// isDeclared matches an import against the declared distributions, whose names often differ.
func (s *scanner) isDeclared(dotted string) bool {
	parts := strings.Split(dotted, ".")
	top := pypiName(parts[0])
	candidates := append([]string{top, "python-" + top, "py" + top}, importAliases[parts[0]]...)
	for i := 2; i <= len(parts); i++ {
		candidates = append(candidates, pypiName(strings.Join(parts[:i], "-")))
	}
	if slices.ContainsFunc(candidates, func(name string) bool { return s.declared[name] }) {
		return true
	}
	if !slices.Contains(namespacePackages, parts[0]) {
		return false
	}
	for name := range s.declared {
		if strings.HasPrefix(name, top+"-") {
			return true
		}
	}
	return false
}

func (s *scanner) checkImports() {
	local := s.localModules()
	reported := map[string]bool{}
	for _, file := range s.files {
		if inNodeModules(file) || s.vendored[file] {
			continue
		}
		for _, code := range s.sources(file) {
			modules, err := importsOf(code)
			if err != nil {
				s.problem("%s: cannot extract the imports: %v", file, err)
			}
			for _, module := range modules {
				top, _, _ := strings.Cut(module, ".")
				if top == "" || reported[top] || stdlibModules[top] || isLocal(local, file, top) || s.isDeclared(module) {
					continue
				}
				reported[top] = true
				s.unpinned(file, top, "import not declared in any manifest")
			}
		}
	}
}
