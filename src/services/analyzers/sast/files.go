package main

import (
	"path/filepath"
	"slices"
	"strings"
)

// analysedFile binds one file of the repository to the signed report. SHA256 is the digest of the original bytes,
// before any normalisation, and Source tells whether the file holds code in a covered language: llm-analyzer uses the
// list to check that the code it receives is the code of the snapshot, and that no source is missing.
type analysedFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Source bool   `json:"source"`
}

// markSources sets Source on files, which it sorts by path. Besides the covered extensions, sources are the files
// that normaliseSources renamed (scripts without extension, .pth, upper-case extensions) and the notebooks.
func markSources(files []analysedFile, sources *normalised) []analysedFile {
	generated := map[string]bool{}
	for _, from := range sources.origins {
		generated[from.path] = true
	}
	for i := range files {
		p := files[i].Path
		files[i].Source = isCovered(p) || generated[p] || strings.EqualFold(filepath.Ext(p), ".ipynb")
	}
	slices.SortFunc(files, func(a, b analysedFile) int { return strings.Compare(a.Path, b.Path) })
	return files
}
