package main

import "strings"

// goMod records the required modules: go.mod versions are exact by design.
func (s *scanner) goMod(file string) {
	data, ok := s.read(file)
	if !ok {
		return
	}
	block := false
	for _, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, "//")
		fields := strings.Fields(line)
		switch {
		case len(fields) == 0:
		case block && fields[0] == ")":
			block = false
		case block && len(fields) == 2:
			s.pin(ecosystemGo, fields[0], fields[1], file)
		case fields[0] == "require" && len(fields) == 2 && fields[1] == "(":
			block = true
		case fields[0] == "require" && len(fields) == 3:
			s.pin(ecosystemGo, fields[1], fields[2], file)
		case block || fields[0] == "require":
			s.problem("%s: require directive not understood", file)
		}
	}
}
