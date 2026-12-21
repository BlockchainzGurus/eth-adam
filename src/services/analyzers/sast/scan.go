package main

// scanResult is the normalised outcome of one scanner.
type scanResult struct {
	raw      []byte    // report as printed by the scanner, nil when it is not valid JSON
	findings []finding // normalised findings
	analysed []string  // slash-separated paths relative to the snapshot root
	problems []string  // anything that makes the analysis incomplete (verdict ERROR)
}
