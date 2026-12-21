package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"eth-adam/services/pkg/crypto"
)

func TestLoadVendoredIndex(t *testing.T) {
	path := filepath.Join(t.TempDir(), "index.tsv")
	good := strings.Repeat("a", 64) + "\tpypi:six@1.16.0\n" + strings.Repeat("b", 64) + "\tnpm:lodash@4.17.15,4.17.21\n"
	_ = os.WriteFile(path, []byte(good), 0o644)
	index, hash, err := loadVendoredIndex(path)
	if err != nil || len(index) != 2 || hash != crypto.SHA256Hex([]byte(good)) {
		t.Fatalf("%v %v %q", index, err, hash)
	}
	for name, content := range map[string]string{"empty": "", "short digest": "abc\tlib\n", "no tab": strings.Repeat("a", 64) + " lib\n"} {
		_ = os.WriteFile(path, []byte(content), 0o644)
		if _, _, err := loadVendoredIndex(path); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, _, err := loadVendoredIndex(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing index was accepted")
	}
}

func TestVendoredScan(t *testing.T) {
	lib := "# library\n" + strings.Repeat("def f(): pass\n", 60)
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"vendor/lib.py":     lib,
		"crlf/lib.py":       strings.ReplaceAll(lib, "\n", "\r\n"),
		"edited/lib.py":     lib + "# changed\n",
		"small.py":          "x = 1\n",
		"copy.txt":          lib, // not a source extension
		"static/lib.min.js": lib,
	})
	index := vendoredIndex{crypto.SHA256Hex([]byte(lib)): "pypi:lib@1.0", crypto.SHA256Hex([]byte("x = 1\n")): "pypi:tiny@1"}
	matches, err := index.scan(root)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, m := range matches {
		paths = append(paths, m.FilePath)
		if m.MatchedLibrary != "pypi:lib@1.0" || len(m.FileSHA256) != 64 {
			t.Errorf("%+v", m)
		}
	}
	if strings.Join(paths, ",") != "crlf/lib.py,static/lib.min.js,vendor/lib.py" {
		t.Errorf("matches %v", paths)
	}
}
