package main

import (
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// coveredExtensions are the source extensions for which the image ships language rules.
// Every such file must be analysed by at least one scanner.
var coveredExtensions = []string{
	".bash", ".c", ".cjs", ".cs", ".cts", ".go", ".h", ".java", ".js", ".jsx", ".kt", ".kts", ".mjs",
	".mts", ".php", ".phtml", ".py", ".pyi", ".pyw", ".rb", ".rs", ".scala", ".sh", ".sol", ".tf",
	".ts", ".tsx",
}

func isCovered(path string) bool {
	return slices.Contains(coveredExtensions, filepath.Ext(path))
}

// binaryExtensions are executable artifacts whose code no scanner can read.
var binaryExtensions = []string{
	".a", ".class", ".dll", ".dylib", ".egg", ".exe", ".jar", ".node", ".o", ".pyc", ".pyd", ".pyo", ".pyz", ".so",
	".war", ".wasm", ".whl",
}

// binaryMagics recognise executables whatever their name: ELF, WebAssembly, Java class and Mach-O.
var binaryMagics = []string{
	"\x7fELF", "\x00asm", "\xca\xfe\xba\xbe", "\xfe\xed\xfa\xce", "\xfe\xed\xfa\xcf", "\xce\xfa\xed\xfe", "\xcf\xfa\xed\xfe",
}

// headerBytes is how much of a file is read to classify it.
const headerBytes = 64 << 10

// header returns the first bytes of a file of the private work directory.
func header(path string) (string, error) {
	// #nosec G304 -- path comes from walking the private work directory
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, headerBytes))
	return string(raw), err
}

// interpreter returns the program named by the shebang line of head, "" without a shebang.
func interpreter(head string) string {
	line, _, _ := strings.Cut(strings.TrimPrefix(head, bom), "\n")
	rest, ok := strings.CutPrefix(line, "#!")
	fields := strings.Fields(rest)
	if !ok || len(fields) == 0 || !strings.HasPrefix(fields[0], "/") {
		return ""
	}
	name := path.Base(fields[0])
	for _, arg := range fields[1:] {
		if name != "env" {
			break
		}
		if !strings.HasPrefix(arg, "-") && !strings.Contains(arg, "=") {
			name = path.Base(arg)
		}
	}
	return name
}

// rejection says why a file makes the analysis incomplete, "" if it does not. source tells whether
// the file is in a covered language; analysed whether a scanner read it.
func rejection(path, rel string, source, analysed bool) string {
	head, err := header(path)
	switch {
	case err != nil:
		return "unreadable file"
	case source && !analysed:
		return "file not analysed"
	case source:
		return encodingReason(head)
	case slices.Contains(binaryExtensions, strings.ToLower(filepath.Ext(rel))) ||
		slices.ContainsFunc(binaryMagics, func(m string) bool { return strings.HasPrefix(head, m) }):
		return "executable binary"
	case interpreter(head) != "":
		return "script outside the rules coverage"
	case !isAdmitted(rel):
		return "file type not admitted"
	}
	return ""
}

// coverage is what coverageProblems found: the reasons why the analysis is incomplete and the
// repository files responsible for them.
type coverage struct {
	problems []string
	rejected []string
}

// coverageProblems compares the files of root with the files the scanners analysed.
// Coverage is the union of the two scanners: a repository without Python is not an error for Bandit,
// while a repository without any covered source file is (zero coverage is not a PASS).
// Extracted notebooks are analysed through the sources generated from them, and generated sources are
// reported under their repository path (see normalise.go).
func coverageProblems(root string, analysed map[string]bool, sources *normalised) (coverage, error) {
	out := coverage{rejected: []string{}}
	covered := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if sources.extracted[rel] {
			return nil
		}
		source := isCovered(rel)
		if source {
			covered++
		}
		if reason := rejection(path, rel, source, analysed[rel]); reason != "" {
			if from, ok := sources.origins[rel]; ok {
				rel = from.path
			}
			out.problems = append(out.problems, reason+": "+rel)
			out.rejected = append(out.rejected, rel)
		}
		return nil
	})
	if covered == 0 {
		out.problems = append(out.problems, "no source file in a covered language")
	}
	slices.Sort(out.rejected)
	out.rejected = slices.Compact(out.rejected)
	return out, err
}
