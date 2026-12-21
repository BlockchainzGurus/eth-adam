package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"eth-adam/services/pkg/schema"
)

func preflight(t *testing.T, files map[string]string) preflightResult {
	t.Helper()
	root := t.TempDir()
	writeFiles(t, root, files)
	res, err := runPreflight(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func unpinnedNames(res preflightResult) []string {
	var names []string
	for _, u := range res.unpinned {
		names = append(names, u.ManifestPath+":"+u.Package)
	}
	return names
}

func hasPin(res preflightResult, ecosystem, name, version string) bool {
	return slices.ContainsFunc(res.pins, func(p pin) bool {
		return p.ecosystem == ecosystem && strings.EqualFold(p.name, name) && p.version == version
	})
}

func TestPreflightPython(t *testing.T) {
	tests := []struct {
		name     string
		files    map[string]string
		unpinned []string
		pins     [][3]string
		problems int
	}{
		{name: "exact pins", files: map[string]string{"requirements.txt": "requests==2.19.0\nsix == 1.16.0 # c\n"},
			pins: [][3]string{{"pypi", "requests", "2.19.0"}, {"pypi", "six", "1.16.0"}}},
		{name: "ranges", files: map[string]string{"requirements.txt": "flask>=1.0\nrequests\ndjango~=3.2\nx==1.*\n"},
			unpinned: []string{"requirements.txt:django", "requirements.txt:flask", "requirements.txt:requests", "requirements.txt:x"}},
		{name: "extras hashes markers continuation", files: map[string]string{"requirements.txt": "requests[security]==2.19.0 \\\n --hash=sha256:aa \\\n --hash=sha256:bb ; python_version>'3'\n--index-url https://pypi.org/simple\n"},
			pins: [][3]string{{"pypi", "requests", "2.19.0"}}},
		{name: "vcs on a commit is pinned, on a branch is not", files: map[string]string{
			"requirements.txt": "git+https://github.com/a/b@0123456789012345678901234567890123456789#egg=b\ngit+https://github.com/a/c@main#egg=c\n"},
			unpinned: []string{"requirements.txt:c"}},
		{name: "archive url needs a hash", files: map[string]string{
			"requirements.txt": "pkg @ https://example.com/p.tar.gz\nok @ https://example.com/o.tar.gz#sha256=" + strings.Repeat("a", 64) + "\n"},
			unpinned: []string{"requirements.txt:pkg"}},
		{name: "include and constraints", files: map[string]string{
			"requirements.txt": "-r base/base.txt\n-c constraints.txt\nflask\n", "base/base.txt": "six==1.16.0\n",
			"constraints.txt": "flask==2.0.0\n"},
			pins: [][3]string{{"pypi", "six", "1.16.0"}, {"pypi", "flask", "2.0.0"}}},
		{name: "include outside the snapshot", files: map[string]string{"requirements.txt": "-r ../other.txt\n"}, problems: 1},
		{name: "circular include", files: map[string]string{"a-requirements.txt": "-r b-requirements.txt\n", "b-requirements.txt": "-r a-requirements.txt\n"}, problems: 1},
		{name: "unknown option", files: map[string]string{"requirements.txt": "--weird x\n"}, problems: 1},
		{name: "environment variable", files: map[string]string{"requirements.txt": "pkg==${V}\n"}, unpinned: []string{"requirements.txt:pkg==${V}"}},
		{name: "directory requirements", files: map[string]string{"requirements/base.txt": "pytz==2018.1\n"}, pins: [][3]string{{"pypi", "pytz", "2018.1"}}},
		{name: "local path inside", files: map[string]string{"requirements.txt": "./lib\n", "lib/setup.py": "x = 1\n"}},
		{name: "local path missing", files: map[string]string{"requirements.txt": "./nowhere\n"}, unpinned: []string{"requirements.txt:./nowhere"}},
		{name: "pip-tools input locked by the compiled file", files: map[string]string{
			"requirements.in": "flask\nrequests\n", "requirements.txt": "flask==2.0.0\n"},
			unpinned: []string{"requirements.in:requests"}, pins: [][3]string{{"pypi", "flask", "2.0.0"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := preflight(t, tt.files)
			if got := unpinnedNames(res); !slices.Equal(got, tt.unpinned) {
				t.Errorf("unpinned %v, want %v", got, tt.unpinned)
			}
			for _, p := range tt.pins {
				if !hasPin(res, p[0], p[1], p[2]) {
					t.Errorf("missing pin %v in %+v", p, res.pins)
				}
			}
			if len(res.problems) != tt.problems {
				t.Errorf("problems %v, want %d", res.problems, tt.problems)
			}
		})
	}
}

func TestPreflightPyproject(t *testing.T) {
	const header = "[project]\nname = \"demo\"\n"
	tests := []struct {
		name     string
		files    map[string]string
		unpinned []string
		problems int
	}{
		{name: "range", files: map[string]string{"pyproject.toml": header + "dependencies = [\"requests>=2\", \"six==1.16.0\"]\n"},
			unpinned: []string{"pyproject.toml:requests"}},
		{name: "locked by poetry.lock", files: map[string]string{
			"pyproject.toml": header + "dependencies = [\"requests>=2\"]\n",
			"poetry.lock":    "[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\n"}},
		{name: "optional and groups", files: map[string]string{"pyproject.toml": header +
			"[project.optional-dependencies]\nx = [\"a>1\"]\n[dependency-groups]\ndev = [\"b>1\", {include-group = \"x\"}]\n"},
			unpinned: []string{"pyproject.toml:a", "pyproject.toml:b"}},
		{name: "poetry", files: map[string]string{"pyproject.toml": "[tool.poetry.dependencies]\npython = \"^3.12\"\nflask = \"^2.0\"\nsix = \"1.16.0\"\n" +
			"git = { git = \"https://x/y\", rev = \"main\" }\n[tool.poetry.group.dev.dependencies]\npytest = \">=7\"\n"},
			unpinned: []string{"pyproject.toml:flask", "pyproject.toml:git", "pyproject.toml:pytest"}},
		{name: "dynamic without a lock", files: map[string]string{"pyproject.toml": "[project]\nname = \"d\"\ndynamic = [\"dependencies\"]\n"},
			unpinned: []string{"pyproject.toml:*"}},
		{name: "build requirements are not dependencies", files: map[string]string{"pyproject.toml": header + "[build-system]\nrequires = [\"setuptools>=61\"]\n"}},
		{name: "invalid toml", files: map[string]string{"pyproject.toml": "[project\n"}, problems: 1},
		{name: "self reference", files: map[string]string{"pyproject.toml": header + "[project.optional-dependencies]\nall = [\"demo[a]\"]\n"}},
		{name: "pipfile", files: map[string]string{
			"Pipfile":      "[packages]\nrequests = \"*\"\nsix = \"==1.16.0\"\n[dev-packages]\npytest = \"*\"\n",
			"Pipfile.lock": `{"_meta":{},"default":{"requests":{"version":"==2.31.0"}},"develop":{}}`},
			unpinned: []string{"Pipfile:pytest"}},
		{name: "pipfile lock entry without version", files: map[string]string{"Pipfile.lock": `{"default":{"x":{}},"develop":{}}`},
			unpinned: []string{"Pipfile.lock:x"}},
		{name: "setup.py without a lock", files: map[string]string{"setup.py": "setup(install_requires=['a'])\n"},
			unpinned: []string{"setup.py:*"}},
		{name: "setup.py with requirements", files: map[string]string{"setup.py": "setup(install_requires=['a'])\n", "requirements.txt": "a==1.0\n"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := preflight(t, tt.files)
			if got := unpinnedNames(res); !slices.Equal(got, tt.unpinned) {
				t.Errorf("unpinned %v, want %v", got, tt.unpinned)
			}
			if len(res.problems) != tt.problems {
				t.Errorf("problems %v, want %d", res.problems, tt.problems)
			}
		})
	}
}

func TestPreflightNPM(t *testing.T) {
	lockV3 := `{"lockfileVersion":3,"packages":{"":{"name":"w"},"node_modules/lodash":{"version":"4.17.15"},"node_modules/@a/b":{"version":"1.0.0"}}}`
	tests := []struct {
		name     string
		files    map[string]string
		unpinned []string
		pins     [][3]string
		problems int
	}{
		{name: "range without a lock", files: map[string]string{"package.json": `{"dependencies":{"lodash":"^4.17.0","left-pad":"1.1.3"}}`},
			unpinned: []string{"package.json:lodash"}, pins: [][3]string{{"npm", "left-pad", "1.1.3"}}},
		{name: "range with a lock", files: map[string]string{"package.json": `{"dependencies":{"lodash":"^4.17.0"},"devDependencies":{"@a/b":"*"}}`, "package-lock.json": lockV3},
			pins: [][3]string{{"npm", "lodash", "4.17.15"}, {"npm", "@a/b", "1.0.0"}}},
		{name: "lock missing a package", files: map[string]string{"package.json": `{"dependencies":{"lodash":"^4","other":"^1"}}`, "package-lock.json": lockV3},
			unpinned: []string{"package.json:other"}},
		{name: "git commit and local", files: map[string]string{"package.json": `{"dependencies":{"a":"github:x/y#0123456789012345678901234567890123456789","b":"file:./lib","c":"github:x/y#main"}}`, "lib/index.js": "1\n"},
			unpinned: []string{"package.json:c"}},
		{name: "lockfile v1", files: map[string]string{"package.json": `{"dependencies":{"ms":"^0.7"}}`, "npm-shrinkwrap.json": `{"lockfileVersion":1,"dependencies":{"ms":{"version":"0.7.0","dev":true}}}`},
			pins: [][3]string{{"npm", "ms", "0.7.0"}}},
		{name: "yarn classic", files: map[string]string{"package.json": `{"dependencies":{"left-pad":"^1.1.0"}}`,
			"yarn.lock": "# yarn lockfile v1\n\nleft-pad@^1.1.0:\n  version \"1.1.3\"\n  resolved \"x\"\n"}, pins: [][3]string{{"npm", "left-pad", "1.1.3"}}},
		{name: "yarn berry", files: map[string]string{"package.json": `{"dependencies":{"is-odd":"^3.0.0"}}`,
			"yarn.lock": "__metadata:\n  version: 6\n\n\"is-odd@npm:^3.0.0\":\n  version: 3.0.1\n  resolution: \"is-odd@npm:3.0.1\"\n"},
			pins: [][3]string{{"npm", "is-odd", "3.0.1"}}},
		{name: "workspace uses the root lock", files: map[string]string{"package.json": `{"workspaces":["pkg/*"]}`, "package-lock.json": lockV3,
			"pkg/a/package.json": `{"dependencies":{"lodash":"^4"}}`}},
		{name: "node_modules only pins", files: map[string]string{"node_modules/x/package.json": `{"name":"x","version":"1.2.3","dependencies":{"y":"^1"}}`},
			pins: [][3]string{{"npm", "x", "1.2.3"}}},
		{name: "invalid json", files: map[string]string{"package.json": "{"}, problems: 1},
		{name: "pnpm is unsupported", files: map[string]string{"package.json": `{}`, "pnpm-lock.yaml": "lockfileVersion: 9\n"}, problems: 1},
		{name: "go.mod", files: map[string]string{"go.mod": "module x\n\nrequire (\n\tgolang.org/x/text v0.3.0 // indirect\n)\nrequire a/b v1.0.0\n"},
			pins: [][3]string{{"golang", "golang.org/x/text", "v0.3.0"}, {"golang", "a/b", "v1.0.0"}}},
		{name: "other ecosystems are refused", files: map[string]string{"Cargo.toml": "[package]\n", "app.csproj": "<x/>"}, problems: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := preflight(t, tt.files)
			if got := unpinnedNames(res); !slices.Equal(got, tt.unpinned) {
				t.Errorf("unpinned %v, want %v", got, tt.unpinned)
			}
			for _, p := range tt.pins {
				if !hasPin(res, p[0], p[1], p[2]) {
					t.Errorf("missing pin %v in %+v", p, res.pins)
				}
			}
			if len(res.problems) != tt.problems {
				t.Errorf("problems %v, want %d", res.problems, tt.problems)
			}
		})
	}
}

func TestPreflightImports(t *testing.T) {
	tests := []struct {
		name     string
		files    map[string]string
		unpinned []string
	}{
		{name: "no manifest and no third-party import", files: map[string]string{"app.py": "import os, sys\nfrom json import loads\n"}},
		{name: "undeclared import", files: map[string]string{"app.py": "import requests\n"}, unpinned: []string{"app.py:requests"}},
		{name: "declared with a different name", files: map[string]string{"app.py": "import yaml\nfrom PIL import Image\nimport bs4\n",
			"requirements.txt": "PyYAML==5.3\nPillow==10.0.0\nbeautifulsoup4==4.12.3\n"}},
		{name: "locked packages are declared", files: map[string]string{"app.py": "import attr\n", "poetry.lock": "[[package]]\nname = \"attrs\"\nversion = \"23.2.0\"\n"}},
		{name: "local module and package", files: map[string]string{"app.py": "import helpers\nfrom pkg import x\n", "helpers.py": "x = 1\n", "pkg/__init__.py": "", "pkg/x.py": "y = 1\n"}},
		{name: "src layout", files: map[string]string{"tests/test_a.py": "import mylib\n", "src/mylib/__init__.py": "x = 1\n"}},
		{name: "same name in an unrelated directory does not count", files: map[string]string{"app.py": "import requests\n", "docs/other/requests.py": "x = 1\n"},
			unpinned: []string{"app.py:requests"}},
		{name: "relative imports", files: map[string]string{"pkg/a.py": "from . import b\nfrom .b import c\nfrom .. import d\n"}},
		{name: "namespace package", files: map[string]string{"app.py": "from google.cloud import storage\n", "requirements.txt": "google-cloud-storage==2.0.0\n"}},
		{name: "import in a string or comment", files: map[string]string{"app.py": "# import evil\ns = 'import evil2'\nt = \"\"\"\nimport evil3\n\"\"\"\n"}},
		{name: "import after a colon and semicolon", files: map[string]string{"app.py": "try: import evil\nexcept ImportError: pass\nx = 1; import evil2\n"},
			unpinned: []string{"app.py:evil", "app.py:evil2"}},
		{name: "notebook", files: map[string]string{"n.ipynb": `{"cells":[{"cell_type":"code","source":["%matplotlib inline\n","import evil\n"]},{"cell_type":"markdown","source":["import md"]}]}`},
			unpinned: []string{"n.ipynb:evil"}},
		{name: "node_modules is not analysed", files: map[string]string{"node_modules/x/gen.py": "import evil\n"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := preflight(t, tt.files)
			if got := unpinnedNames(res); !slices.Equal(got, tt.unpinned) {
				t.Errorf("unpinned %v, want %v (problems %v)", got, tt.unpinned, res.problems)
			}
		})
	}
}

func TestPreflightVendoredFilesAreNotTheProjects(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"vendor/lib.py": "import something_else\n", "app.py": "import os\n"})
	res, err := runPreflight(root, []schema.VendoredMatch{{FilePath: "vendor/lib.py"}})
	if err != nil || len(res.unpinned) != 0 {
		t.Fatalf("%v %+v", err, res.unpinned)
	}
}

func TestPreflightSkipsNothingSilently(t *testing.T) {
	// A manifest that cannot be read must not become a silent PASS.
	res := preflight(t, map[string]string{"requirements.txt": strings.Repeat("a", maxManifestBytes+1)})
	if len(res.problems) == 0 {
		t.Fatal("expected a problem for an oversized manifest")
	}
}

func TestPreflightHostileFiles(t *testing.T) {
	deep := strings.Repeat("[", 2_000_000) + strings.Repeat("]", 2_000_000)
	tests := map[string]map[string]string{
		"deeply nested toml":     {"pyproject.toml": "a = " + deep},
		"deeply nested lockfile": {"poetry.lock": "a = " + deep},
		"deeply nested Pipfile":  {"Pipfile": "a = " + deep},
		"packaged artifact":      {"libs/x.jar": "PK", "dist/y.whl": "PK"},
		"name that is a purl":    {"poetry.lock": "[[package]]\nname = \"requests@99.0?x=y\"\nversion = \"2.0\"\n"},
		"version that is a purl": {"poetry.lock": "[[package]]\nname = \"requests\"\nversion = \"2.0#frag\"\n"},
	}
	for name, files := range tests {
		t.Run(name, func(t *testing.T) {
			res := preflight(t, files) // it must return instead of crashing the process
			if len(res.problems) == 0 {
				t.Errorf("no problem reported: %+v", res)
			}
			for _, p := range res.pins {
				if strings.ContainsAny(p.name+p.version, "?#") {
					t.Errorf("unsafe pin %+v", p)
				}
			}
		})
	}
}

func TestPreflightRepeatedConstraintsAreReadOnce(t *testing.T) {
	constraints := strings.Repeat("a==1.0\n", 1000)
	lines := strings.Repeat("-c constraints.txt\n", 200000)
	res := preflight(t, map[string]string{"requirements.txt": lines + "a\n", "constraints.txt": constraints})
	if len(res.unpinned) != 0 || !hasPin(res, "pypi", "a", "1.0") {
		t.Errorf("%+v", res)
	}
}

func TestPreflightHidesCredentials(t *testing.T) {
	res := preflight(t, map[string]string{"requirements.txt": "git+https://user:token123@github.com/org/private@main#egg=private\n--weird https://u:p@host/x\n"})
	all := strings.Join(unpinnedNames(res), " ") + strings.Join(res.problems, " ")
	for _, u := range res.unpinned {
		all += u.Specifier
	}
	if strings.Contains(all, "token123") || strings.Contains(all, "u:p@") || len(res.unpinned) != 1 {
		t.Errorf("credentials leaked: %s", all)
	}
}

func TestPreflightCapsTheUnpinnedList(t *testing.T) {
	var b strings.Builder
	for i := 0; i < maxUnpinned+500; i++ {
		fmt.Fprintf(&b, "package%d>=1\n", i)
	}
	res := preflight(t, map[string]string{"requirements.txt": b.String()})
	if len(res.unpinned) != maxUnpinned+1 {
		t.Fatalf("%d entries", len(res.unpinned))
	}
	if verdictFor(res.unpinned, nil, nil) != schema.VerdictFail {
		t.Error("a cut list must still fail")
	}
}

// Git and URL dependencies of an npm lockfile have no registry version: they are not looked up (documented limit).
func TestPreflightNPMNonRegistryVersionsAreNotPins(t *testing.T) {
	res := preflight(t, map[string]string{"package-lock.json": `{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"git+ssh://x/y.git#0123"},"node_modules/b":{"version":"1.0.0/../x?y"}}}`})
	if len(res.pins) != 0 || len(res.problems) != 0 {
		t.Errorf("%+v", res)
	}
}
