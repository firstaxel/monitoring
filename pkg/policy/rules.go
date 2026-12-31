package policy

import (
	"encoding/json"
	"fmt"
	"path"
	"strings"
)

// builtinRules defines the fallback pattern table evaluated after user rules
// and SQL verb inspection, before applying DefaultClassification.
var builtinRules = []Rule{
	// Irreversible patterns checked first (fail-closed).
	{Pattern: "send_email", Classification: Irreversible, Reason: "built-in rule: sending email is irreversible"},
	{Pattern: "drop_*", Classification: Irreversible, Reason: "built-in rule: drop operations are irreversible"},
	{Pattern: "truncate_*", Classification: Irreversible, Reason: "built-in rule: truncate operations are irreversible"},
	{Pattern: "charge_*", Classification: Irreversible, Reason: "built-in rule: billing charges are irreversible"},
	{Pattern: "exec_*", Classification: Irreversible, Reason: "built-in rule: arbitrary execution is irreversible"},

	// Read-only patterns.
	{Pattern: "get_*", Classification: ReadOnly, Reason: "built-in rule: get operations are read-only"},
	{Pattern: "list_*", Classification: ReadOnly, Reason: "built-in rule: list operations are read-only"},
	{Pattern: "read_*", Classification: ReadOnly, Reason: "built-in rule: read operations are read-only"},

	// Reversible patterns.
	{Pattern: "create_*", Classification: Reversible, Reason: "built-in rule: create operations are reversible"},
	{Pattern: "update_*", Classification: Reversible, Reason: "built-in rule: update operations are reversible"},
	{Pattern: "patch_*", Classification: Reversible, Reason: "built-in rule: patch operations are reversible"},
	{Pattern: "delete_*", Classification: Reversible, Reason: "built-in rule: delete operations are reversible"},
	{Pattern: "write_file", Classification: Reversible, Reason: "built-in rule: file writes are reversible"},
	{Pattern: "edit_file", Classification: Reversible, Reason: "built-in rule: file edits are reversible"},
	{Pattern: "delete_file", Classification: Reversible, Reason: "built-in rule: file deletes are reversible"},
	{Pattern: "move_file", Classification: Reversible, Reason: "built-in rule: file moves are reversible"},
}

// Classify evaluates toolName and its JSON arguments in deterministic order:
//  1. User-configured rules (first matching pattern wins)
//  2. SQL verb inspection when args contains a string "sql", "query", or "statement" field
//  3. Built-in default patterns
//  4. Fail-closed DefaultClassification
func (e *Engine) Classify(toolName string, args json.RawMessage) Decision {
	// 1. User-configured rules.
	for _, rule := range e.cfg.Rules {
		if matched, err := path.Match(rule.Pattern, toolName); err == nil && matched {
			reason := rule.Reason
			if reason == "" {
				reason = fmt.Sprintf("matched policy rule %q", rule.Pattern)
			}
			return Decision{
				Classification: rule.Classification,
				Reason:         reason,
				MatchedRule:    rule.Pattern,
			}
		}
	}

	// 2. SQL verb inspection when args carries a "sql", "query", or "statement" string.
	if sqlText, ok := extractSQL(args); ok {
		return classifySQL(sqlText)
	}

	// 3. Built-in default patterns.
	for _, rule := range builtinRules {
		if matched, err := path.Match(rule.Pattern, toolName); err == nil && matched {
			return Decision{
				Classification: rule.Classification,
				Reason:         rule.Reason,
				MatchedRule:    "builtin:" + rule.Pattern,
			}
		}
	}

	// 4. Fail-closed default classification.
	def := e.cfg.DefaultClassification
	if !def.Valid() {
		def = Irreversible
	}
	return Decision{
		Classification: def,
		Reason:         fmt.Sprintf("tool %q did not match any rule; applying default classification", toolName),
		MatchedRule:    "default",
	}
}

// extractSQL looks for a non-empty string "sql", "query", or "statement" field
// in a JSON object payload.
func extractSQL(args json.RawMessage) (string, bool) {
	if len(args) == 0 {
		return "", false
	}

	var obj map[string]any
	if err := json.Unmarshal(args, &obj); err != nil {
		return "", false
	}

	for _, key := range []string{"sql", "query", "statement"} {
		if raw, exists := obj[key]; exists {
			if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
				return s, true
			}
		}
	}

	return "", false
}

// classifySQL inspects a SQL string after stripping leading whitespace and
// comments, rejecting multi-statement SQL and classifying by leading verb.
func classifySQL(sqlText string) Decision {
	stripped, ok := stripLeadingCommentsAndSpace(sqlText)
	if !ok {
		return Decision{
			Classification: Irreversible,
			Reason:         "unclosed SQL block comment",
			MatchedRule:    "sql:invalid",
		}
	}
	if stripped == "" {
		return Decision{
			Classification: Irreversible,
			Reason:         "empty SQL statement defaults to irreversible",
			MatchedRule:    "sql:empty",
		}
	}

	multi, valid := hasMultiStatement(stripped)
	if !valid {
		return Decision{
			Classification: Irreversible,
			Reason:         "unterminated SQL string or comment",
			MatchedRule:    "sql:invalid",
		}
	}
	if multi {
		return Decision{
			Classification: Irreversible,
			Reason:         "multi-statement SQL is not allowed",
			MatchedRule:    "sql:multi-statement",
		}
	}

	verb := leadingSQLVerb(stripped)
	switch verb {
	case "SELECT", "SHOW", "DESCRIBE":
		return Decision{
			Classification: ReadOnly,
			Reason:         fmt.Sprintf("SQL %s statement is read-only", verb),
			MatchedRule:    "sql:" + verb,
		}
	case "EXPLAIN":
		if explainHasAnalyze(stripped[len(verb):]) {
			return Decision{
				Classification: Irreversible,
				Reason:         "SQL EXPLAIN ANALYZE executes the underlying statement and is irreversible",
				MatchedRule:    "sql:EXPLAIN_ANALYZE",
			}
		}
		return Decision{
			Classification: ReadOnly,
			Reason:         "SQL EXPLAIN statement is read-only",
			MatchedRule:    "sql:EXPLAIN",
		}
	case "INSERT", "UPDATE", "DELETE":
		return Decision{
			Classification: Reversible,
			Reason:         fmt.Sprintf("SQL %s statement is reversible", verb),
			MatchedRule:    "sql:" + verb,
		}
	case "DROP", "TRUNCATE", "ALTER", "GRANT", "REVOKE":
		return Decision{
			Classification: Irreversible,
			Reason:         fmt.Sprintf("SQL %s statement is irreversible", verb),
			MatchedRule:    "sql:" + verb,
		}
	default:
		return Decision{
			Classification: Irreversible,
			Reason:         fmt.Sprintf("unrecognized SQL verb %q defaults to irreversible", verb),
			MatchedRule:    "sql:unknown",
		}
	}
}

// explainHasAnalyze reports whether the options following an EXPLAIN keyword
// include ANALYZE or ANALYSE (either bare or inside parenthesized options).
// It fails closed (returning true) on unterminated comments, quotes, or parens.
func explainHasAnalyze(rest string) bool {
	s := rest
	for {
		var ok bool
		s, ok = stripLeadingCommentsAndSpace(s)
		if !ok {
			return true
		}
		if s == "" {
			return false
		}

		if s[0] == '(' {
			hasAnalyze, next, ok := scanExplainOptionList(s)
			if !ok || hasAnalyze {
				return true
			}
			s = next
			continue
		}

		token := leadingSQLVerb(s)
		if token == "" {
			return false
		}
		switch token {
		case "ANALYZE", "ANALYSE":
			return true
		case "VERBOSE":
			s = s[len(token):]
			continue
		default:
			return false
		}
	}
}

// scanExplainOptionList scans a parenthesized EXPLAIN (...) option list
// starting at s[0] == '(', returning whether ANALYZE/ANALYSE appears as an
// unquoted keyword token, the remaining slice after ')', and whether syntax
// was well-formed.
func scanExplainOptionList(s string) (hasAnalyze bool, rest string, ok bool) {
	depth := 1
	i := 1
	for i < len(s) && depth > 0 {
		switch {
		case isASCIIWhitespace(s[i]):
			i++
		case i+1 < len(s) && s[i] == '-' && s[i+1] == '-':
			i += 2
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case i+1 < len(s) && s[i] == '/' && s[i+1] == '*':
			next, valid := skipBlockComment(s, i)
			if !valid {
				return false, "", false
			}
			i = next
		case isEscapeStringStart(s, i):
			next, valid := skipEscapeQuoted(s, i+1)
			if !valid {
				return false, "", false
			}
			i = next
		case s[i] == '\'':
			next, valid := skipQuoted(s, i, '\'')
			if !valid {
				return false, "", false
			}
			i = next
		case s[i] == '"':
			next, valid := skipQuoted(s, i, '"')
			if !valid {
				return false, "", false
			}
			i = next
		case s[i] == '(':
			depth++
			i++
		case s[i] == ')':
			depth--
			i++
		case isASCIIIdentStart(s[i]):
			j := i + 1
			for j < len(s) && isSQLIdentCont(s[j]) {
				j++
			}
			word := strings.ToUpper(s[i:j])
			if word == "ANALYZE" || word == "ANALYSE" {
				hasAnalyze = true
			}
			i = j
		default:
			i++
		}
	}
	if depth != 0 {
		return false, "", false
	}
	return hasAnalyze, s[i:], true
}

// stripLeadingCommentsAndSpace removes leading whitespace, -- line comments,
// and nested /* ... */ block comments. It returns ok=false on an unclosed
// block comment.
func stripLeadingCommentsAndSpace(s string) (string, bool) {
	i := 0
	for i < len(s) {
		switch {
		case isASCIIWhitespace(s[i]):
			i++
		case i+1 < len(s) && s[i] == '-' && s[i+1] == '-':
			i += 2
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case i+1 < len(s) && s[i] == '/' && s[i+1] == '*':
			next, ok := skipBlockComment(s, i)
			if !ok {
				return "", false
			}
			i = next
		default:
			return s[i:], true
		}
	}
	return "", true
}

// hasMultiStatement reports whether s contains an unquoted semicolon followed
// by any non-whitespace, non-comment token. It returns valid=false if a quoted
// literal or block comment is unterminated.
func hasMultiStatement(s string) (multi bool, valid bool) {
	i := 0
	for i < len(s) {
		switch {
		case isEscapeStringStart(s, i):
			next, ok := skipEscapeQuoted(s, i+1)
			if !ok {
				return false, false
			}
			i = next
		case s[i] == '\'':
			next, ok := skipQuoted(s, i, '\'')
			if !ok {
				return false, false
			}
			i = next
		case s[i] == '"':
			next, ok := skipQuoted(s, i, '"')
			if !ok {
				return false, false
			}
			i = next
		case s[i] == '$':
			if tag, ok := parseDollarQuoteTag(s[i:]); ok {
				end := strings.Index(s[i+len(tag):], tag)
				if end < 0 {
					return false, false
				}
				i += len(tag) + end + len(tag)
			} else {
				i++
			}
		case i+1 < len(s) && s[i] == '-' && s[i+1] == '-':
			i += 2
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case i+1 < len(s) && s[i] == '/' && s[i+1] == '*':
			next, ok := skipBlockComment(s, i)
			if !ok {
				return false, false
			}
			i = next
		case s[i] == ';':
			rest, ok := stripLeadingCommentsAndSpace(s[i+1:])
			if !ok {
				return false, false
			}
			if rest != "" {
				return true, true
			}
			return false, true
		default:
			i++
		}
	}
	return false, true
}

// skipBlockComment advances past a SQL block comment starting at start
// (where s[start:start+2] == "/*"), tracking PostgreSQL nested /* ... */
// depth. It returns ok=false if the block comment is unterminated.
func skipBlockComment(s string, start int) (int, bool) {
	depth := 1
	i := start + 2
	for i < len(s) && depth > 0 {
		switch {
		case i+1 < len(s) && s[i] == '/' && s[i+1] == '*':
			depth++
			i += 2
		case i+1 < len(s) && s[i] == '*' && s[i+1] == '/':
			depth--
			i += 2
		default:
			i++
		}
	}
	if depth != 0 {
		return 0, false
	}
	return i, true
}

// isEscapeStringStart reports whether s[i:] begins a PostgreSQL E'...' or
// e'...' escape string literal (not preceded by an identifier character).
func isEscapeStringStart(s string, i int) bool {
	if i+1 >= len(s) || (s[i] != 'E' && s[i] != 'e') || s[i+1] != '\'' {
		return false
	}
	if i > 0 && isSQLIdentCont(s[i-1]) {
		return false
	}
	return true
}

// skipEscapeQuoted advances past a PostgreSQL E'...' escape string literal
// whose opening single quote is at start, handling both backslash and doubled
// single-quote escapes. It returns ok=false if unterminated.
func skipEscapeQuoted(s string, start int) (int, bool) {
	i := start + 1
	for i < len(s) {
		switch s[i] {
		case '\\':
			if i+1 >= len(s) {
				return 0, false
			}
			i += 2
		case '\'':
			if i+1 < len(s) && s[i+1] == '\'' {
				i += 2
				continue
			}
			return i + 1, true
		default:
			i++
		}
	}
	return 0, false
}

// skipQuoted advances past a single- or double-quoted SQL literal starting at
// start, handling doubled-quote escapes.
func skipQuoted(s string, start int, quote byte) (int, bool) {
	i := start + 1
	for i < len(s) {
		if s[i] == quote {
			if i+1 < len(s) && s[i+1] == quote {
				i += 2
				continue
			}
			return i + 1, true
		}
		i++
	}
	return 0, false
}

// parseDollarQuoteTag parses a PostgreSQL dollar-quote delimiter ($$ or $tag$)
// at the start of s. Per PostgreSQL lexical rules, a non-empty tag must begin
// with an identifier-start character (not a digit, distinguishing $1 params).
func parseDollarQuoteTag(s string) (string, bool) {
	if len(s) < 2 || s[0] != '$' {
		return "", false
	}
	if s[1] == '$' {
		return "$$", true
	}
	if !isASCIIIdentStart(s[1]) {
		return "", false
	}
	for i := 2; i < len(s); i++ {
		c := s[i]
		if c == '$' {
			return s[:i+1], true
		}
		if !isASCIIIdentChar(c) {
			return "", false
		}
	}
	return "", false
}

// leadingSQLVerb extracts and uppercases the leading SQL identifier token of s.
func leadingSQLVerb(s string) string {
	if len(s) == 0 || !isASCIIIdentStart(s[0]) {
		return ""
	}
	i := 1
	for i < len(s) && isSQLIdentCont(s[i]) {
		i++
	}
	return strings.ToUpper(s[:i])
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == '\v'
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isASCIIIdentStart(b byte) bool {
	return isASCIIAlpha(b) || b == '_'
}

func isASCIIIdentChar(b byte) bool {
	return isASCIIIdentStart(b) || (b >= '0' && b <= '9')
}

func isSQLIdentCont(b byte) bool {
	return isASCIIIdentChar(b) || b == '$'
}
