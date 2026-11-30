package logscrub

import (
	"regexp"
	"strings"
)

// Text patterns for lines that arrive as plain text, such as a storage
// plugin's stderr (Plan 45a §7.3). Key names use SensitiveKey; values
// that look like credentials whatever their key (bearer credentials,
// JWTs) are hidden as well. Go's regexp is linear-time, so hostile lines
// cannot stall the scrubber.
var (
	bearerValue = regexp.MustCompile(`(?i)\b(bearer|basic)(\s+)[A-Za-z0-9._~+/=\-]+`)
	jwtValue    = regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]*`)
	quotedPair  = regexp.MustCompile(`("[^"\\]{1,128}"|[A-Za-z0-9_.\-]{1,128})(\s*[=:]\s*)"((?:[^"\\]|\\.)*)"`)
	// keySep finds every key=/key: position; the bare value after a
	// sensitive one is cut by hand, so "failed: password=x" cannot hide
	// the inner pair inside the outer pair's value.
	keySep = regexp.MustCompile(`([A-Za-z0-9_.\-]{1,128})\s*[=:]\s*`)
)

// ScrubLine hides secret values in one log line. A line that is a JSON
// object is first scrubbed as a document (key names, as ScrubValue);
// then key=value, key: value and "key":"value" pairs with a sensitive key,
// bearer and basic credentials, and JWTs are replaced with Marker in what
// remains, including inside JSON string values such as a message.
// ScrubLine(ScrubLine(s)) == ScrubLine(s).
func ScrubLine(line string) string {
	if trimmed := strings.TrimSpace(line); strings.HasPrefix(trimmed, "{") {
		if doc, err := Scrub([]byte(trimmed)); err == nil {
			line = string(doc)
		}
	}
	line = bearerValue.ReplaceAllString(line, "${1}${2}"+Marker)
	line = jwtValue.ReplaceAllString(line, Marker)
	line = quotedPair.ReplaceAllStringFunc(line, func(m string) string {
		sub := quotedPair.FindStringSubmatch(m)
		if !SensitiveKey(strings.Trim(sub[1], `"`)) || sub[3] == Marker {
			return m
		}
		return sub[1] + sub[2] + `"` + Marker + `"`
	})
	var b strings.Builder
	last := 0
	for _, m := range keySep.FindAllStringSubmatchIndex(line, -1) {
		if m[0] < last || !SensitiveKey(line[m[2]:m[3]]) {
			continue
		}
		end := m[1]
		for end < len(line) && !strings.ContainsRune(" \t\r\n\"',;&}[]", rune(line[end])) {
			end++
		}
		if end == m[1] {
			continue // quoted (handled above), empty or already a marker
		}
		b.WriteString(line[last:m[1]])
		b.WriteString(Marker)
		last = end
	}
	b.WriteString(line[last:])
	return b.String()
}
