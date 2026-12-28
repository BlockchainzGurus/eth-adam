package main

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	ts "github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars/bash"
	"github.com/odvcencio/gotreesitter/grammars/javascript"
	"github.com/odvcencio/gotreesitter/grammars/python"
	"github.com/odvcencio/gotreesitter/grammars/tsx"
	"github.com/odvcencio/gotreesitter/grammars/typescript"
)

// parserVersion is part of rulesetHash: keep it equal to the version in go.mod (checked by a test).
const parserVersion = "gotreesitter-v0.59.0"

const (
	parseTimeout      = 5 * time.Second
	parseMemoryBudget = 256 << 20
	// maxDepth bounds the recursion on the syntax tree: a Go stack overflow cannot be recovered.
	maxDepth = 2000
)

// errStrip marks a source that cannot be stripped with certainty: the analysis is ERROR.
var errStrip = errors.New("source not strippable")

// languageRules tells which nodes of a grammar carry free text written by the author of the repository.
type languageRules struct {
	grammar func() *ts.Language
	// comments are removed; opaque nodes are replaced as a whole.
	comments, opaque []string
	// containers hold literal text around embedded code: the code children are kept (and stripped in turn),
	// the delimiters are kept, everything else is replaced, including text that no node covers.
	containers, code, delimiters []string
	// newline replaces a line break inside a literal: escaped where a plain one would end the string.
	newline string
}

var ecmaRules = languageRules{
	comments:   []string{"comment", "html_comment", "hash_bang_line"},
	opaque:     []string{"jsx_text", "html_character_reference"},
	containers: []string{"string", "template_string", "template_literal_type", "regex"},
	code:       []string{"template_substitution", "template_type"},
	delimiters: []string{`"`, "'", "`", "/", "regex_flags"},
	newline:    "\\\n",
}

func ecma(grammar func() *ts.Language) languageRules {
	rules := ecmaRules
	rules.grammar = grammar
	return rules
}

var languages = map[string]languageRules{
	"python": {
		grammar:    python.Language,
		comments:   []string{"comment"},
		containers: []string{"string", "format_specifier"},
		code:       []string{"interpolation", "format_expression"},
		delimiters: []string{"string_start", "string_end", ":"},
		newline:    "\\\n",
	},
	"javascript": ecma(javascript.Language),
	"typescript": ecma(typescript.Language),
	"tsx":        ecma(tsx.Language),
	"bash": {
		grammar:    bash.Language,
		comments:   []string{"comment"},
		opaque:     []string{"raw_string", "ansi_c_string", "regex", "extglob_pattern"},
		containers: []string{"string", "heredoc_body"},
		code: []string{"simple_expansion", "expansion", "command_substitution", "arithmetic_expansion",
			"process_substitution"},
		delimiters: []string{`"`},
		newline:    "\n",
	},
}

var extensionLanguage = map[string]string{
	".py": "python", ".pyw": "python", ".pyi": "python",
	".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
	".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "tsx",
	".sh": "bash", ".bash": "bash",
}

var shebangRe = regexp.MustCompile(`^#!\s*/\S*?(?:/env\s+(?:-S\s+)?)?/?(python[0-9.]*|node|nodejs|sh|bash)(?:\s|$)`)

// languageOf derives the language from the path, or from the shebang of a script without extension. The language
// declared in the request is not used. It returns "" when the language is not supported.
func languageOf(file, content string) string {
	if ext := path.Ext(file); ext != "" {
		return extensionLanguage[strings.ToLower(ext)]
	}
	m := shebangRe.FindStringSubmatch(content)
	switch {
	case m == nil:
		return ""
	case strings.HasPrefix(m[1], "python"):
		return "python"
	case strings.HasPrefix(m[1], "node"):
		return "javascript"
	default:
		return "bash"
	}
}

// stripper replaces the literals of all the files of one job: equal texts get the same placeholder.
type stripper struct {
	ids map[string]int
}

func newStripper() *stripper { return &stripper{ids: map[string]int{}} }

func (s *stripper) placeholder(text string) string {
	id, ok := s.ids[text]
	if !ok {
		id = len(s.ids) + 1
		s.ids[text] = id
	}
	return "S" + strconv.Itoa(id)
}

// strip returns src without comments and with every literal text replaced by a placeholder (AC-INT-CODE-01).
// Line numbers do not change. Whatever is not understood with certainty is an error, never copied as it is.
func (s *stripper) strip(ctx context.Context, language, src string) (out string, err error) {
	defer func() {
		if p := recover(); p != nil {
			out, err = "", fmt.Errorf("%w: parser panic", errStrip)
		}
	}()
	rules, ok := languages[language]
	if !ok {
		return "", fmt.Errorf("%w: language not supported", errStrip)
	}
	w := &walker{rules: rules, src: src, literal: s.placeholder}
	if err := w.run(ctx); err != nil {
		return "", err
	}
	out = w.out.String()
	// Second pass: the result must parse and must not contain any comment or original text.
	check := &walker{rules: rules, src: out, literal: verifyPlaceholder, noComments: true}
	if err := check.run(ctx); err != nil {
		return "", fmt.Errorf("second pass: %w", err)
	}
	if strings.Count(out, "\n") != strings.Count(src, "\n") {
		return "", fmt.Errorf("%w: line numbers changed", errStrip)
	}
	return out, nil
}

var placeholderRe = regexp.MustCompile(`^(?:S[0-9]+|[\\\s])*$`)

func verifyPlaceholder(text string) string {
	if !placeholderRe.MatchString(text) {
		panic(errStrip)
	}
	return text
}

// walker rebuilds a source from its syntax tree.
type walker struct {
	rules      languageRules
	src        string
	literal    func(string) string
	noComments bool

	lang *ts.Language
	out  strings.Builder
	pos  uint32 // everything before it has been written
}

func (w *walker) run(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	timeout := parseTimeout
	if deadline, ok := ctx.Deadline(); ok {
		timeout = min(timeout, max(time.Until(deadline), time.Millisecond))
	}
	w.lang = w.rules.grammar()
	parser := ts.NewParser(w.lang)
	parser.SetTimeoutMicros(uint64(timeout.Microseconds())) // #nosec G115 -- positive, at most parseTimeout
	parser.SetMemoryBudgetBytes(parseMemoryBudget)
	tree, err := parser.ParseStrict([]byte(w.src))
	if err != nil {
		return fmt.Errorf("%w: parsing stopped early", errStrip)
	}
	defer tree.Release()
	root := tree.RootNode()
	if root == nil || root.HasErrorOrMissing() || tree.RetryStopReason() == ts.ParseStopTimeout {
		return fmt.Errorf("%w: syntax error", errStrip)
	}
	if err := w.node(root, 0); err != nil {
		return err
	}
	return w.gap(uint32(len(w.src))) // #nosec G115 -- sources are at most maxSourceBytes
}

// gap writes the text up to end that belongs to no node: only blanks and line continuations are allowed.
func (w *walker) gap(end uint32) error {
	if end < w.pos {
		return fmt.Errorf("%w: overlapping nodes", errStrip)
	}
	text := w.src[w.pos:end]
	for _, r := range text {
		if !unicode.IsSpace(r) && r != '\\' && r != '\ufeff' {
			return fmt.Errorf("%w: text outside the syntax tree", errStrip)
		}
	}
	w.out.WriteString(text)
	w.pos = end
	return nil
}

func (w *walker) node(n *ts.Node, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("%w: nesting too deep", errStrip)
	}
	if err := w.gap(n.StartByte()); err != nil {
		return err
	}
	kind := n.Type(w.lang)
	text := w.src[n.StartByte():n.EndByte()]
	switch {
	case slices.Contains(w.rules.comments, kind):
		return w.comment(text, n.EndByte())
	case slices.Contains(w.rules.containers, kind):
		return w.container(n, depth)
	case slices.Contains(w.rules.opaque, kind):
		w.opaque(kind, text)
		w.pos = n.EndByte()
		return nil
	case kind == "heredoc_start" || kind == "heredoc_end":
		if !heredocWordRe.MatchString(text) {
			return fmt.Errorf("%w: heredoc delimiter", errStrip)
		}
	case kind == "word" && !plainWordRe.MatchString(text):
		w.quoted(text)
		w.pos = n.EndByte()
		return nil
	}
	if n.ChildCount() == 0 {
		if !isToken(text) {
			return fmt.Errorf("%w: unexpected token %s", errStrip, kind)
		}
		w.out.WriteString(text)
		w.pos = n.EndByte()
		return nil
	}
	for _, c := range n.Children() {
		if err := w.node(c, depth+1); err != nil {
			return err
		}
	}
	return w.gap(n.EndByte())
}

var (
	heredocWordRe = regexp.MustCompile(`^['"\\]?[A-Za-z0-9_]{1,16}['"]?$`)
	// plainWordRe matches the shell words that are kept: names, options, paths. A word with escapes or other
	// characters can hold a whole sentence.
	plainWordRe = regexp.MustCompile(`^[\w./:=@%+,~*?\[\]!-]{1,128}$`)
)

// delimiterRe matches the end of a string prefix with its quotes, a bare delimiter or the flags of a regex.
var delimiterRe = regexp.MustCompile("^[A-Za-z]{0,8}(?:\"\"\"|'''|[\"'`/:])$|(?:\"\"\"|'''|[\"'])$|^[a-z]{1,8}$")

// maxTokenBytes also bounds the identifiers, which can spell out a sentence.
const maxTokenBytes = 128

// isToken tells whether a leaf can be copied: one word or operator, never a text the grammar hid in a token.
func isToken(text string) bool {
	text = strings.TrimSpace(text)
	if text == "`" || heredocWordRe.MatchString(text) { // Bash command substitution and heredoc delimiter
		return true
	}
	return len(text) <= maxTokenBytes && !strings.ContainsAny(text, "\"'`") && len(strings.Fields(text)) <= 2
}

func (w *walker) comment(text string, end uint32) error {
	if w.noComments {
		return fmt.Errorf("%w: comment left", errStrip)
	}
	w.out.WriteString(" " + newlines(text, "\n"))
	w.pos = end
	return nil
}

func newlines(text, newline string) string {
	return strings.Repeat(newline, strings.Count(text, "\n"))
}

// opaque replaces a node that is entirely literal text.
func (w *walker) opaque(kind, text string) {
	switch kind {
	case "raw_string", "ansi_c_string":
		open := strings.IndexByte(text, '\'') + 1
		w.out.WriteString(text[:open])
		w.literalText(text[open:len(text)-1], "\n")
		w.out.WriteString("'")
	case "jsx_text":
		w.literalText(text, "\n")
	default:
		w.literalText(text, w.rules.newline)
	}
}

// quoted replaces a shell word with a quoted placeholder.
func (w *walker) quoted(text string) {
	w.out.WriteString("'")
	w.literalText(text, "\n")
	w.out.WriteString("'")
}

func (w *walker) literalText(text, newline string) {
	if strings.TrimSpace(text) == "" {
		w.out.WriteString(text) // blanks carry no text
		return
	}
	if w.noComments { // second pass: only check
		w.out.WriteString(w.literal(text))
		return
	}
	w.out.WriteString(w.literal(text) + newlines(text, newline))
}

// container replaces the literal parts of a node and keeps its delimiters and its embedded code.
func (w *walker) container(n *ts.Node, depth int) error {
	newline := w.rules.newline
	for _, c := range n.Children() {
		kind := c.Type(w.lang)
		isCode := slices.Contains(w.rules.code, kind)
		if !isCode && !slices.Contains(w.rules.delimiters, kind) {
			continue
		}
		start := c.StartByte()
		if !isCode {
			// The Python grammar puts trailing backslashes into string_end and the Bash one puts the preceding
			// blanks into the token: only the delimiter itself is kept as it is.
			token := strings.TrimLeftFunc(w.src[start:c.EndByte()], unicode.IsSpace)
			delimiter := delimiterRe.FindString(token)
			if delimiter == "" || (kind != "string_end" && delimiter != token) {
				return fmt.Errorf("%w: unexpected delimiter", errStrip)
			}
			start = c.EndByte() - uint32(len(delimiter)) // #nosec G115 -- shorter than the node
		}
		if start < w.pos {
			return fmt.Errorf("%w: overlapping nodes", errStrip)
		}
		w.literalText(w.src[w.pos:start], newline)
		w.pos = start
		if isCode {
			if err := w.node(c, depth+1); err != nil {
				return err
			}
			continue
		}
		w.out.WriteString(w.src[start:c.EndByte()])
		w.pos = c.EndByte()
	}
	w.literalText(w.src[w.pos:n.EndByte()], newline)
	w.pos = n.EndByte()
	return nil
}
