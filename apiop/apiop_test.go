package apiop

import (
	"net/http"
	"net/url"
	"reflect"
	"testing"
)

func names(ops []Op) []string {
	var out []string
	for _, o := range ops {
		out = append(out, o.Name)
	}
	return out
}

func TestExtract(t *testing.T) {
	jsonCT := http.Header{"Content-Type": {"application/json"}}
	cases := []struct {
		label  string
		method string
		url    string
		header http.Header
		body   string
		want   []string
	}{
		{"named query", "POST", "https://x/graphql", jsonCT,
			`{"operationName":"GetUserInfo","query":"query GetUserInfo {\n me { id email }\n}","variables":{}}`,
			[]string{"graphql:query GetUserInfo"}},
		{"anonymous query, alias and args", "POST", "https://x/graphql", jsonCT,
			`{"query":"{ me { id } files: recentFiles(first: 3) { totalCount } }"}`,
			[]string{"graphql:query {me,recentFiles}"}},
		{"mutation with variables and directive", "POST", "https://x/graphql", jsonCT,
			`{"query":"mutation AddFolder($n: String!) { addFolder(name: $n) @include(if: true) { id } }"}`,
			[]string{"graphql:mutation AddFolder"}},
		{"operationName picks one of many", "POST", "https://x/graphql", jsonCT,
			`{"operationName":"B","query":"query A { a } mutation B { b }"}`,
			[]string{"graphql:mutation B"}},
		{"batch", "POST", "https://x/graphql", jsonCT,
			`[{"query":"query A { a }"},{"query":"mutation B { b }"}]`,
			[]string{"graphql:query A", "graphql:mutation B"}},
		{"fragments and inline fragments", "POST", "https://x/graphql", jsonCT,
			`{"query":"query Q { node(id: \"1\") { ...F ... on User { name } } } fragment F on Node { id }"}`,
			[]string{"graphql:query Q"}},
		{"persisted query", "POST", "https://x/graphql", jsonCT,
			`{"operationName":"GetUser","extensions":{"persistedQuery":{"version":1,"sha256Hash":"abc123"}}}`,
			[]string{"graphql:persisted GetUser"}},
		{"GET query param", "GET", "https://x/graphql?query=%7B%20__typename%20%7D", http.Header{}, "",
			[]string{"graphql:query {__typename}"}},
		{"application/graphql", "POST", "https://x/gql", http.Header{"Content-Type": {"application/graphql"}},
			`subscription OnNew { event { id } }`, []string{"graphql:subscription OnNew"}},
		{"strings and comments do not confuse", "POST", "https://x/graphql", jsonCT,
			`{"query":"# mutation X { y }\nquery S { search(q: \"mutation { z }\") { id } }"}`,
			[]string{"graphql:query S"}},
		{"json-rpc", "POST", "https://x/rpc", jsonCT,
			`{"jsonrpc":"2.0","method":"user.get","params":[1],"id":1}`, []string{"jsonrpc:user.get"}},
		{"json-rpc 1.0 batch", "POST", "https://x/rpc", jsonCT,
			`[{"method":"a.b","params":[],"id":1},{"method":"c","params":{},"id":2}]`, []string{"jsonrpc:a.b", "jsonrpc:c"}},
		{"plain json with method is not rpc", "POST", "https://x/pay", jsonCT,
			`{"method":"card","amount":3}`, nil},
		{"soap action header", "POST", "https://x/svc", http.Header{"Soapaction": {`"http://tempuri.org/IService/GetQuote"`}, "Content-Type": {"text/xml"}},
			`<s:Envelope/>`, []string{"soap:GetQuote"}},
		{"soap 1.2 body element", "POST", "https://x/svc", http.Header{"Content-Type": {"application/soap+xml"}},
			`<?xml version="1.0"?><soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"><soap:Header><a/></soap:Header><soap:Body><m:GetPrice xmlns:m="urn:x"><m:Item>1</m:Item></m:GetPrice></soap:Body></soap:Envelope>`,
			[]string{"soap:GetPrice"}},
		{"dispatcher query param", "GET", "https://x/index.php?action=deleteUser&id=3", http.Header{}, "",
			[]string{"param:action=deleteUser"}},
		{"dispatcher form param", "POST", "https://x/ajax.php", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
			"cmd=export&format=csv", []string{"param:cmd=export"}},
		{"search query is not graphql nor dispatcher", "GET", "https://x/search?query=shoes&method=a+b", http.Header{}, "", nil},
	}
	for _, c := range cases {
		u, _ := url.Parse(c.url)
		got := names(Extract(c.method, u, c.header, []byte(c.body)))
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.label, got, c.want)
		}
	}
}

func TestExtractParamOpsAreCandidates(t *testing.T) {
	u, _ := url.Parse("https://x/a?action=list")
	ops := Extract("GET", u, http.Header{}, nil)
	if len(ops) != 1 || !ops[0].Candidate || ops[0].Param != "action" {
		t.Fatalf("got %+v", ops)
	}
}
