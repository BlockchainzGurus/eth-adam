package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// maxNotebookCells bounds the files generated from the notebooks of a snapshot.
const maxNotebookCells = 5000

// cellHeader pins the encoding: Jupyter runs cells as text, so a "coding:" comment inside a cell must
// not change how the scanners read it.
const cellHeader = "# -*- coding: utf-8 -*-\n"

// origin locates in the repository a source generated in the working copy.
type origin struct {
	path string
	cell int // 1-based notebook cell, 0 for a renamed source
}

func (o origin) apply(f *finding) {
	f.FilePath = o.path
	if o.cell > 0 {
		// The first line of the generated file is cellHeader.
		f.Line = max(f.Line-1, 1)
		f.Message = fmt.Sprintf("cell %d: %s", o.cell, f.Message)
	}
}

// normalised describes the sources generated in the working copy before the scan.
type normalised struct {
	origins   map[string]origin // generated path -> repository location
	extracted map[string]bool   // notebooks whose code cells were all extracted
	problems  []string
	cells     int
}

// normaliseSources makes code readable by the language rules: a covered extension written with a
// different case (app.PY) is lowercased, a script without extension gets the one of its interpreter
// (.py, .js, or .sh only if the image has bash rules) and every code cell of a Python notebook is
// written to its own file, so that one broken cell cannot turn the following ones into a string
// literal. What cannot be normalised is left for coverageProblems to report.
func normaliseSources(root string, bashRules bool) (*normalised, error) {
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr == nil && !d.IsDir() {
			rel, err := filepath.Rel(root, path)
			files = append(files, filepath.ToSlash(rel))
			return err
		}
		return walkErr
	})
	if err != nil {
		return nil, err
	}
	n := &normalised{origins: map[string]origin{}, extracted: map[string]bool{}}
	for _, rel := range files {
		if filepath.Ext(rel) == ".ipynb" {
			n.extractNotebook(root, rel)
			continue
		}
		ext, err := correctExtension(root, rel, bashRules)
		if err != nil {
			return nil, err
		}
		if ext != "" {
			n.rename(root, rel, ext)
		}
	}
	return n, nil
}

var pythonInterpreterRe = regexp.MustCompile(`^python[0-9.]*$`)

// correctExtension returns the extension rel must have to be read by the language rules, "" to keep it.
func correctExtension(root, rel string, bashRules bool) (string, error) {
	if ext := filepath.Ext(rel); ext != "" {
		lower := strings.ToLower(ext)
		// The "import" lines of a .pth file are run by Python at startup.
		if lower == ".pth" {
			return ".py", nil
		}
		// ".C" is C++ by convention: it has no rules and must not be read as C.
		if ext != lower && ext != ".C" && slices.Contains(coveredExtensions, lower) {
			return lower, nil
		}
		return "", nil
	}
	head, err := header(filepath.Join(root, rel))
	if err != nil {
		return "", err
	}
	switch name := interpreter(head); {
	case pythonInterpreterRe.MatchString(name):
		return ".py", nil
	case name == "node" || name == "nodejs":
		return ".js", nil
	case bashRules && (name == "sh" || name == "bash"):
		return ".sh", nil
	}
	return "", nil
}

// rename gives rel the extension ext without ever overwriting another file, which would hide its code.
func (n *normalised) rename(root, rel, ext string) {
	stem := strings.TrimSuffix(rel, filepath.Ext(rel))
	renamed := stem + ext
	for {
		_, err := os.Lstat(filepath.Join(root, renamed))
		if errors.Is(err, fs.ErrNotExist) {
			break
		}
		if err != nil {
			n.problems = append(n.problems, fmt.Sprintf("source not analysable: %s: %v", rel, err))
			return
		}
		stem += "_"
		renamed = stem + ext
	}
	if err := os.Rename(filepath.Join(root, rel), filepath.Join(root, renamed)); err != nil {
		n.problems = append(n.problems, fmt.Sprintf("source not analysable: %s: %v", rel, err))
		return
	}
	n.origins[renamed] = origin{path: rel}
}

func (n *normalised) extractNotebook(root, rel string) {
	cells, err := notebookCells(filepath.Join(root, rel))
	if err == nil {
		err = n.writeCells(root, rel, cells)
	}
	if err != nil {
		n.problems = append(n.problems, fmt.Sprintf("notebook not analysable: %s: %v", rel, err))
		return
	}
	n.extracted[rel] = true
}

func (n *normalised) writeCells(root, rel string, cells map[int]string) error {
	for number, code := range cells {
		if n.cells++; n.cells > maxNotebookCells {
			return errors.New("too many notebook cells")
		}
		name := fmt.Sprintf("%s.cell-%d.py", rel, number)
		// #nosec G304 -- rel comes from walking the private work directory; O_EXCL never overwrites
		f, err := os.OpenFile(filepath.Join(root, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, err = f.WriteString(cellHeader + code + "\n")
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
		n.origins[name] = origin{path: rel, cell: number}
	}
	return nil
}

// notebookCells returns the non-empty code cells of an nbformat 4 Python notebook by their position.
// Keys are matched exactly, as Jupyter does: encoding/json would also accept "Source" for "source",
// letting a notebook show the scanners a different code from the one it runs.
func notebookCells(path string) (map[int]string, error) {
	// #nosec G304 -- path comes from walking the private work directory
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc map[string]json.RawMessage
	var cells []map[string]json.RawMessage
	var format int
	if json.Unmarshal(raw, &doc) != nil || json.Unmarshal(doc["nbformat"], &format) != nil || format != 4 ||
		json.Unmarshal(doc["cells"], &cells) != nil {
		return nil, errors.New("not an nbformat 4 notebook")
	}
	if language := notebookLanguage(doc["metadata"]); language != "" && !strings.HasPrefix(language, "python") {
		return nil, fmt.Errorf("kernel language %q", language)
	}
	out := map[int]string{}
	for i, cell := range cells {
		var kind string
		if json.Unmarshal(cell["cell_type"], &kind) != nil {
			return nil, fmt.Errorf("cell %d without type", i+1)
		}
		if kind != "code" {
			continue
		}
		code, err := cellSource(cell["source"])
		if err != nil {
			return nil, fmt.Errorf("cell %d: %w", i+1, err)
		}
		if strings.TrimSpace(code) != "" {
			out[i+1] = code
		}
	}
	return out, nil
}

// cellSource decodes the source of a cell: a string or a list of lines.
func cellSource(raw json.RawMessage) (string, error) {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text, nil
	}
	var lines []string
	if json.Unmarshal(raw, &lines) != nil {
		return "", errors.New("unreadable source")
	}
	return strings.Join(lines, ""), nil
}

func notebookLanguage(metadata json.RawMessage) string {
	var sections map[string]map[string]any
	// A partially typed metadata still fills the sections that are objects.
	_ = json.Unmarshal(metadata, &sections)
	for _, key := range [][2]string{{"language_info", "name"}, {"kernelspec", "language"}} {
		if v, ok := sections[key[0]][key[1]].(string); ok && v != "" {
			return strings.ToLower(v)
		}
	}
	return ""
}
