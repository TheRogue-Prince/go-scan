package toml

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// Document represents a parsed TOML document.
type Document map[string]any

// Parse parses a TOML document string into a Document map.
// It supports key-value pairs, comments, strings, integers, booleans,
// single-line and multi-line arrays, [table] headers, and [[array_of_tables]] headers.
func Parse(input string) (Document, error) {
	root := make(Document)
	current := map[string]any(root)

	lines := splitLogicalLines(input)
	for idx, raw := range lines {
		line := strings.TrimSpace(stripComment(raw))
		if line == "" {
			continue
		}

		if strings.HasPrefix(line, "[[") && strings.HasSuffix(line, "]]") {
			path := splitPath(strings.TrimSpace(line[2 : len(line)-2]))
			if len(path) == 0 {
				return nil, fmt.Errorf("line %d: empty array-of-tables header", idx+1)
			}
			tbl, err := ensureArrayTable(root, path)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", idx+1, err)
			}
			current = tbl
			continue
		}

		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			path := splitPath(strings.TrimSpace(line[1 : len(line)-1]))
			if len(path) == 0 {
				return nil, fmt.Errorf("line %d: empty table header", idx+1)
			}
			tbl, err := ensureTable(root, path)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", idx+1, err)
			}
			current = tbl
			continue
		}

		eq := findEquals(line)
		if eq < 0 {
			return nil, fmt.Errorf("line %d: expected key = value, got %q", idx+1, line)
		}

		key := unquoteKey(strings.TrimSpace(line[:eq]))
		if key == "" {
			return nil, fmt.Errorf("line %d: empty key", idx+1)
		}
		valStr := strings.TrimSpace(line[eq+1:])
		val, err := parseValue(valStr)
		if err != nil {
			return nil, fmt.Errorf("line %d (%s): %w", idx+1, key, err)
		}
		current[key] = val
	}

	return root, nil
}

// splitLogicalLines joins multi-line array values into single logical lines.
func splitLogicalLines(input string) []string {
	rawLines := strings.Split(strings.ReplaceAll(input, "\r\n", "\n"), "\n")
	var out []string
	var buf strings.Builder
	bracketDepth := 0

	for _, raw := range rawLines {
		cleaned := stripComment(raw)
		if bracketDepth > 0 {
			buf.WriteByte(' ')
			buf.WriteString(strings.TrimSpace(cleaned))
		} else {
			buf.Reset()
			buf.WriteString(cleaned)
		}

		bracketDepth += netBracketDelta(cleaned)
		if bracketDepth <= 0 {
			bracketDepth = 0
			out = append(out, buf.String())
			buf.Reset()
		}
	}
	if buf.Len() > 0 {
		out = append(out, buf.String())
	}
	return out
}

func netBracketDelta(s string) int {
	delta := 0
	inDouble := false
	inSingle := false
	escaped := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '[':
			delta++
		case ']':
			delta--
		}
	}
	return delta
}

func stripComment(s string) string {
	inDouble := false
	inSingle := false
	escaped := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if c == '"' {
			inDouble = true
		} else if c == '\'' {
			inSingle = true
		} else if c == '#' {
			return s[:i]
		}
	}
	return s
}

func findEquals(s string) int {
	inDouble := false
	inSingle := false
	escaped := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if c == '"' {
			inDouble = true
		} else if c == '\'' {
			inSingle = true
		} else if c == '=' {
			return i
		}
	}
	return -1
}

func splitPath(s string) []string {
	var parts []string
	var cur strings.Builder
	inQuote := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == '.' {
			parts = append(parts, strings.TrimSpace(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		parts = append(parts, strings.TrimSpace(cur.String()))
	}
	return parts
}

func unquoteKey(k string) string {
	if len(k) >= 2 && ((k[0] == '"' && k[len(k)-1] == '"') || (k[0] == '\'' && k[len(k)-1] == '\'')) {
		return k[1 : len(k)-1]
	}
	return k
}

func ensureTable(root Document, path []string) (map[string]any, error) {
	cur := map[string]any(root)
	for _, seg := range path {
		next, ok := cur[seg]
		if !ok {
			m := make(map[string]any)
			cur[seg] = m
			cur = m
			continue
		}
		m, ok := next.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("key %q is not a table", seg)
		}
		cur = m
	}
	return cur, nil
}

func ensureArrayTable(root Document, path []string) (map[string]any, error) {
	cur := map[string]any(root)
	for i := 0; i < len(path)-1; i++ {
		seg := path[i]
		next, ok := cur[seg]
		if !ok {
			m := make(map[string]any)
			cur[seg] = m
			cur = m
			continue
		}
		m, ok := next.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("key %q is not a table", seg)
		}
		cur = m
	}
	last := path[len(path)-1]
	entry := make(map[string]any)
	existing, ok := cur[last]
	if !ok {
		cur[last] = []map[string]any{entry}
		return entry, nil
	}
	arr, ok := existing.([]map[string]any)
	if !ok {
		return nil, fmt.Errorf("key %q is not an array of tables", last)
	}
	cur[last] = append(arr, entry)
	return entry, nil
}

func parseValue(s string) (any, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("empty value")
	}
	if strings.HasPrefix(s, "\"") {
		return parseDoubleQuoted(s)
	}
	if strings.HasPrefix(s, "'") {
		if len(s) < 2 || !strings.HasSuffix(s, "'") {
			return nil, fmt.Errorf("unterminated literal string")
		}
		return s[1 : len(s)-1], nil
	}
	if strings.HasPrefix(s, "[") {
		return parseArray(s)
	}
	if strings.HasPrefix(s, "{") {
		return parseInlineTable(s)
	}
	if s == "true" {
		return true, nil
	}
	if s == "false" {
		return false, nil
	}
	cleaned := strings.ReplaceAll(s, "_", "")
	if n, err := strconv.ParseInt(cleaned, 10, 64); err == nil {
		return int(n), nil
	}
	return nil, fmt.Errorf("unsupported value %q", s)
}

func parseDoubleQuoted(s string) (string, error) {
	if len(s) < 2 || !strings.HasSuffix(s, "\"") {
		return "", fmt.Errorf("unterminated string %q", s)
	}
	unquoted, err := strconv.Unquote(s)
	if err != nil {
		return "", fmt.Errorf("invalid string %q: %w", s, err)
	}
	return unquoted, nil
}

func parseArray(s string) ([]any, error) {
	if len(s) < 2 || s[0] != '[' || s[len(s)-1] != ']' {
		return nil, fmt.Errorf("invalid array %q", s)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return []any{}, nil
	}

	var items []any
	var cur strings.Builder
	inDouble := false
	inSingle := false
	escaped := false
	nested := 0

	flush := func() error {
		part := strings.TrimSpace(cur.String())
		cur.Reset()
		if part == "" {
			return nil
		}
		val, err := parseValue(part)
		if err != nil {
			return err
		}
		items = append(items, val)
		return nil
	}

	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if inDouble {
			cur.WriteByte(c)
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			cur.WriteByte(c)
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
			cur.WriteByte(c)
		case '\'':
			inSingle = true
			cur.WriteByte(c)
		case '[':
			nested++
			cur.WriteByte(c)
		case ']':
			nested--
			cur.WriteByte(c)
		case ',':
			if nested == 0 {
				if err := flush(); err != nil {
					return nil, err
				}
				continue
			}
			cur.WriteByte(c)
		default:
			if unicode.IsSpace(rune(c)) && cur.Len() == 0 {
				continue
			}
			cur.WriteByte(c)
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return items, nil
}

func parseInlineTable(s string) (map[string]any, error) {
	if len(s) < 2 || s[0] != '{' || s[len(s)-1] != '}' {
		return nil, fmt.Errorf("invalid inline table %q", s)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	out := make(map[string]any)
	if inner == "" {
		return out, nil
	}

	var cur strings.Builder
	inDouble := false
	inSingle := false
	escaped := false
	nested := 0

	flush := func() error {
		part := strings.TrimSpace(cur.String())
		cur.Reset()
		if part == "" {
			return nil
		}
		eq := findEquals(part)
		if eq < 0 {
			return fmt.Errorf("expected key = value in inline table, got %q", part)
		}
		k := unquoteKey(strings.TrimSpace(part[:eq]))
		v, err := parseValue(strings.TrimSpace(part[eq+1:]))
		if err != nil {
			return err
		}
		out[k] = v
		return nil
	}

	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if inDouble {
			cur.WriteByte(c)
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			cur.WriteByte(c)
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
			cur.WriteByte(c)
		case '\'':
			inSingle = true
			cur.WriteByte(c)
		case '[', '{':
			nested++
			cur.WriteByte(c)
		case ']', '}':
			nested--
			cur.WriteByte(c)
		case ',':
			if nested == 0 {
				if err := flush(); err != nil {
					return nil, err
				}
				continue
			}
			cur.WriteByte(c)
		default:
			cur.WriteByte(c)
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return out, nil
}

// GetString returns a string field from the document if present.
func (d Document) GetString(key string) (string, bool) {
	v, ok := d[key]
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

// GetBool returns a bool field from the document if present.
func (d Document) GetBool(key string) (bool, bool) {
	v, ok := d[key]
	if !ok {
		return false, false
	}
	b, ok := v.(bool)
	return b, ok
}

// GetInt returns an int field from the document if present.
func (d Document) GetInt(key string) (int, bool) {
	v, ok := d[key]
	if !ok {
		return 0, false
	}
	n, ok := v.(int)
	return n, ok
}

// GetStringSlice returns a string slice field from the document if present.
func (d Document) GetStringSlice(key string) ([]string, bool) {
	v, ok := d[key]
	if !ok {
		return nil, false
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		s, ok := item.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// GetIntSlice returns an int slice field from the document if present.
func (d Document) GetIntSlice(key string) ([]int, bool) {
	v, ok := d[key]
	if !ok {
		return nil, false
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]int, 0, len(arr))
	for _, item := range arr {
		n, ok := item.(int)
		if !ok {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

// GetTable returns a nested table if present.
func (d Document) GetTable(key string) (Document, bool) {
	v, ok := d[key]
	if !ok {
		return nil, false
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	return Document(m), true
}

// GetTableArray returns an array of tables if present.
func (d Document) GetTableArray(key string) ([]Document, bool) {
	v, ok := d[key]
	if !ok {
		return nil, false
	}
	arr, ok := v.([]map[string]any)
	if !ok {
		return nil, false
	}
	out := make([]Document, len(arr))
	for i, m := range arr {
		out[i] = Document(m)
	}
	return out, true
}
