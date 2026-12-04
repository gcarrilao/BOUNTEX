package apiop

import (
	"sort"
	"strings"
)

// token is a GraphQL lexical token: a name or one punctuator. String values
// and comments are dropped, the "..." spread is one token.
type token struct {
	name  string // set for names
	punct byte   // set for punctuators ('.' stands for "...")
}

func lex(doc string) []token {
	var out []token
	for i := 0; i < len(doc); {
		c := doc[i]
		switch {
		case c == '#':
			for i < len(doc) && doc[i] != '\n' {
				i++
			}
		case strings.HasPrefix(doc[i:], `"""`):
			end := strings.Index(doc[i+3:], `"""`)
			if end < 0 {
				return out
			}
			i += 3 + end + 3
		case c == '"':
			i++
			for i < len(doc) && doc[i] != '"' {
				if doc[i] == '\\' {
					i++
				}
				i++
			}
			i++
		case strings.HasPrefix(doc[i:], "..."):
			out = append(out, token{punct: '.'})
			i += 3
		case c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			j := i
			for j < len(doc) && isNameByte(doc[j]) {
				j++
			}
			out = append(out, token{name: doc[i:j]})
			i = j
		case strings.IndexByte("{}()[]:@$=!|&", c) >= 0:
			out = append(out, token{punct: c})
			i++
		default:
			i++
		}
	}
	return out
}

func isNameByte(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// graphQLOps returns the operations a GraphQL document defines. When the
// request names one (operationName) and the document defines it, only that
// one runs, so only that one is returned.
func graphQLOps(doc, operationName string) []Op {
	toks := lex(doc)
	var ops []Op
	for i := 0; i < len(toks); {
		t := toks[i]
		switch {
		case t.punct == '{': // shorthand query
			fields, next := rootFields(toks, i)
			ops = append(ops, graphQLOp("query", "", fields))
			i = next
		case t.name == "query" || t.name == "mutation" || t.name == "subscription":
			kind, name := t.name, ""
			j := i + 1
			if j < len(toks) && toks[j].name != "" {
				name = toks[j].name
			}
			start := j
			for j < len(toks) && toks[j].punct != '{' {
				j++
			}
			fields, next := rootFields(toks, j)
			op := graphQLOp(kind, name, fields)
			op.Params = append(variableDefs(toks[start:j]), op.Params...)
			ops = append(ops, op)
			i = next
		case t.name == "fragment":
			j := i + 1
			for j < len(toks) && toks[j].punct != '{' {
				j++
			}
			_, i = rootFields(toks, j)
		default:
			i++
		}
	}
	if operationName != "" {
		for _, o := range ops {
			if strings.HasSuffix(o.Name, " "+operationName) {
				return []Op{o}
			}
		}
	}
	return ops
}

func graphQLOp(kind, name string, fields []string) Op {
	label := name
	if label == "" {
		label = "{" + strings.Join(fields, ",") + "}"
		label = clip(label, 120)
	}
	var ps []map[string]any
	for _, f := range fields {
		ps = append(ps, param("field", f, ""))
	}
	return Op{Kind: KindGraphQL, Type: kind, Name: "graphql:" + kind + " " + label, Fields: fields, Params: ps}
}

// variableDefs reads the variable definitions of an operation header
// ("($id: ID!, $first: Int = 10)") as variables params with their type.
func variableDefs(toks []token) []map[string]any {
	var out []map[string]any
	for i := 0; i < len(toks); i++ {
		if toks[i].punct != '$' || i+2 >= len(toks) || toks[i+1].name == "" || toks[i+2].punct != ':' {
			continue
		}
		name := toks[i+1].name
		var typ strings.Builder
		j := i + 3
		for ; j < len(toks); j++ {
			t := toks[j]
			if t.punct == '$' || t.punct == ')' || t.punct == '=' || t.punct == '@' {
				break
			}
			if t.name != "" {
				typ.WriteString(t.name)
			} else {
				typ.WriteByte(t.punct)
			}
		}
		out = append(out, param("variables", name, typ.String()))
		i = j - 1
	}
	return out
}

// rootFields reads the selection set opening at toks[open] (a '{') and returns
// its top-level field names (sorted, unique; an alias counts as the field it
// aliases) and the index after its closing '}'.
func rootFields(toks []token, open int) ([]string, int) {
	if open >= len(toks) || toks[open].punct != '{' {
		return nil, open + 1
	}
	seen := map[string]bool{}
	brace, paren := 0, 0
	i := open
	for ; i < len(toks); i++ {
		t := toks[i]
		switch t.punct {
		case '{':
			brace++
			continue
		case '}':
			brace--
			if brace == 0 {
				i++
				goto done
			}
			continue
		case '(':
			paren++
			continue
		case ')':
			paren--
			continue
		}
		if t.name == "" || brace != 1 || paren != 0 {
			continue
		}
		prev := token{}
		if i > 0 {
			prev = toks[i-1]
		}
		if prev.punct == '@' || prev.punct == '.' || prev.punct == '$' || (prev.name == "on" && i > 1 && toks[i-2].punct == '.') {
			continue // directive, fragment spread, variable, inline fragment type
		}
		if t.name == "on" && prev.punct == '.' {
			continue
		}
		if i+1 < len(toks) && toks[i+1].punct == ':' {
			continue // alias: the field is the next name
		}
		seen[t.name] = true
	}
done:
	out := make([]string, 0, len(seen))
	for f := range seen {
		out = append(out, f)
	}
	sort.Strings(out)
	return out, i
}
