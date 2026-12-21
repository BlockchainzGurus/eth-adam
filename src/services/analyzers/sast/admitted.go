package main

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// The policy on files is fail-safe: a snapshot may contain only the sources of the covered languages
// (coveredExtensions) and the data and documentation files listed here. Anything else is ERROR, so that
// a language or a format nobody thought of is never a silent PASS.

// admittedExtensions are data, documentation and asset formats, compared in lower case.
var admittedExtensions = []string{
	// documentation and markup
	".adoc", ".css", ".htm", ".html", ".less", ".markdown", ".md", ".pdf", ".rst", ".sass", ".scss", ".svg", ".txt",
	// data, configuration and schemas
	".cfg", ".conf", ".csv", ".env", ".graphql", ".ini", ".json", ".json5", ".jsonc", ".lock", ".map", ".mod",
	".properties", ".proto", ".sql", ".sum", ".toml", ".tsv", ".xml", ".yaml", ".yml",
	// certificates and translations
	".cer", ".crt", ".key", ".mo", ".pem", ".po", ".pot", ".pub",
	// images, fonts and Dockerfiles
	".bmp", ".dockerfile", ".eot", ".gif", ".ico", ".jpeg", ".jpg", ".otf", ".png", ".ttf", ".webp", ".woff", ".woff2",
}

// admittedNames are well known files without a telling extension, compared exactly.
var admittedNames = []string{
	".babelrc", ".bandit", ".browserslistrc", ".coveragerc", ".dockerignore", ".editorconfig", ".env.example",
	".eslintignore", ".eslintrc", ".flake8", ".gitattributes", ".gitignore", ".gitkeep", ".gitmodules",
	".helmignore", ".keep", ".mailmap", ".npmignore", ".npmrc", ".nvmrc", ".prettierignore", ".prettierrc",
	".pylintrc", ".python-version", ".semgrepignore", ".stylelintrc", ".yamllint",
	"AUTHORS", "CHANGELOG", "CHANGES", "CODEOWNERS", "CONTRIBUTORS", "COPYING", "Containerfile", "Dockerfile",
	"Dockerfile.ci", "Dockerfile.dev", "Dockerfile.prod", "Dockerfile.test", "LICENCE", "LICENSE", "LICENSE-APACHE",
	"LICENSE-MIT", "MANIFEST.in", "NOTICE", "Pipfile", "Procfile", "README", "VERSION", "py.typed",
}

func isAdmitted(file string) bool {
	return slices.Contains(admittedNames, filepath.Base(file)) ||
		slices.Contains(admittedExtensions, strings.ToLower(filepath.Ext(file)))
}

// admittedEncodings are the names Python accepts for UTF-8 and ASCII, in lower case with "-" for "_".
var admittedEncodings = []string{
	"utf-8", "utf8", "u8", "utf", "cp65001", "utf-8-sig", "utf8-ucs2", "utf8-ucs4", "utf-8-unix",
	"ascii", "us-ascii", "us", "646", "ansi-x3.4-1968", "ansi-x3-4-1968", "ansi-x3.4-1986", "cp367",
	"csascii", "ibm367", "iso646-us", "iso-646.irv-1991", "iso-ir-6",
}

// cookieRe is the source encoding declaration of PEP 263 (Ruby magic comments have the same shape).
var cookieRe = regexp.MustCompile(`^[ \t\f]*#.*?coding[:=][ \t]*([-_.a-zA-Z0-9]+)`)

const bom = "\ufeff"

// encodingReason rejects a source that declares an encoding other than UTF-8 or ASCII: the scanners
// would read a text different from the one the interpreter runs (with utf-7, code hidden in a comment).
// head holds the beginning of the file, up to headerBytes.
func encodingReason(head string) string {
	if strings.HasPrefix(head, "\xff\xfe") || strings.HasPrefix(head, "\xfe\xff") || strings.HasPrefix(head, "\x00\x00\xfe\xff") {
		return "UTF-16 or UTF-32 source"
	}
	text := strings.ReplaceAll(strings.ReplaceAll(strings.TrimPrefix(head, bom), "\r\n", "\n"), "\r", "\n")
	lines := strings.SplitN(text, "\n", 3)
	for i, line := range lines[:min(len(lines), 2)] {
		if m := cookieRe.FindStringSubmatch(line); m != nil {
			if slices.Contains(admittedEncodings, strings.ReplaceAll(strings.ToLower(m[1]), "_", "-")) {
				return ""
			}
			return "declared source encoding " + m[1]
		}
		code := strings.TrimLeft(line, " \t\f")
		if code != "" && code[0] != '#' {
			return "" // Python looks for the declaration on line 2 only after a blank or comment line.
		}
		// A comment line longer than what was read could end with a declaration.
		if len(head) == headerBytes && i == len(lines)-1 {
			return "encoding declaration unreadable"
		}
	}
	return ""
}
