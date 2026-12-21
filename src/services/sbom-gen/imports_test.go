package main

import (
	"slices"
	"testing"
)

func TestImportsOf(t *testing.T) {
	tests := []struct {
		name, code string
		want       []string
		wantErr    bool
	}{
		{name: "plain", code: "import a, b.c as d\nfrom e.f import g\n", want: []string{"a", "b.c", "e.f"}},
		{name: "parenthesised", code: "from a import (\n    b,\n    c,\n)\nimport x\n", want: []string{"a", "x"}},
		{name: "backslash", code: "import a, \\\n    b\n", want: []string{"a", "b"}},
		{name: "relative is skipped", code: "from . import a\nfrom .b import c\n", want: nil},
		{name: "raise from is not an import", code: "raise X from y\nyield from z\n", want: nil},
		{name: "strings and comments", code: "x = '''\nimport a\n'''  # import b\ny = \"import c\"\n", want: nil},
		{name: "escaped quote", code: "x = 'it\\'s'\nimport a\n", want: []string{"a"}},
		{name: "inside a block", code: "if x:\n    import a\nelse:\n    import b\n", want: []string{"a", "b"}},
		{name: "after a semicolon", code: "x = 1; import a\n", want: []string{"a"}},
		{name: "crlf and bom", code: "\ufeffimport a\r\nimport b\r\n", want: []string{"a", "b"}},
		{name: "unterminated string", code: "x = 'abc\nimport a\n", wantErr: true},
		{name: "unterminated triple string", code: "x = '''abc\nimport a\n", wantErr: true},
		{name: "unclosed bracket", code: "x = (1,\nimport a\n", wantErr: true},
		{name: "import in a lambda or dict is not a statement", code: "d = {'a': 1}\nf = lambda: 0\n", want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := importsOf(tt.code)
			if (err != nil) != tt.wantErr {
				t.Fatalf("error %v, want error %v", err, tt.wantErr)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNotebookCode(t *testing.T) {
	cells, err := notebookCode([]byte(`{"cells":[{"cell_type":"code","source":"!pip install x\nimport a\n"},{"cell_type":"raw","source":"import b"}]}`))
	if err != nil || len(cells) != 1 {
		t.Fatalf("%v %v", cells, err)
	}
	if mods, _ := importsOf(cells[0]); !slices.Equal(mods, []string{"a"}) {
		t.Errorf("imports %v", mods)
	}
	if _, err := notebookCode([]byte("{")); err == nil {
		t.Error("expected an error")
	}
}

func TestStdlibList(t *testing.T) {
	for _, name := range []string{"os", "sys", "json", "tomllib", "__future__", "asyncio"} {
		if !stdlibModules[name] {
			t.Errorf("%s missing from the standard library list", name)
		}
	}
	for _, name := range []string{"requests", "setuptools", "yaml", "distutils", "imp"} {
		if stdlibModules[name] {
			t.Errorf("%s is not part of Python 3.12", name)
		}
	}
}
