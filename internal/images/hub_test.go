package images

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

type hubTransport func(*http.Request) (*http.Response, error)

func (f hubTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestHubPaginationAndTags(t *testing.T) {
	pages := 0
	mock := hubTransport(func(req *http.Request) (*http.Response, error) {
		pages++
		if req.URL.Host != "hub.docker.com" || req.URL.Scheme != "https" || req.Header.Get("Authorization") != "" || req.Header.Get("Cookie") != "" || req.Method != "GET" || req.URL.Query().Get("page_size") != "100" {
			t.Fatalf("unexpected metadata request %s", req.URL)
		}
		var body string
		switch req.URL.Path + "?" + req.URL.Query().Get("page") {
		case "/v2/namespaces/kthse/repositories?1":
			body = `{"results":[{"name":"webtex","namespace":"kthse"}],"next":"https://other.invalid/private"}`
		case "/v2/namespaces/kthse/repositories?2":
			body = `{"results":[{"name":"kth-nodejs-api","namespace":"kthse"},{"name":"private","namespace":"kthse","is_private":true}]}`
		case "/v2/namespaces/kthse/repositories/kth-nodejs-api/tags?1":
			body = `{"results":[{"name":"2.3","last_updated":"2022-01-02T03:04:05Z"}],"next":"page2"}`
		case "/v2/namespaces/kthse/repositories/kth-nodejs-api/tags?2":
			body = `{"results":[{"name":"2.4","tag_last_pushed":"2024-01-02T03:04:05Z"},{"name":"latest","tag_last_pushed":"2021-01-02T03:04:05Z","last_updated":"2026-01-02T03:04:05Z"}]}`
		default:
			t.Fatal(req.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	names, err := hubList(t.Context(), mock, "kthse", "")
	if err != nil || strings.Join(names, ",") != "kthse/webtex,kthse/kth-nodejs-api" {
		t.Fatal(names, err)
	}
	tags, err := hubList(t.Context(), mock, "kthse", names[1])
	if err != nil || strings.Join(tags, ",") != "2.4,2.3,latest" || pages != 4 {
		t.Fatal(tags, err, pages)
	}
}

func TestHubListingFailures(t *testing.T) {
	for _, test := range []struct {
		code int
		body string
	}{
		{429, "sensitive response"}, {401, "sensitive response"}, {500, "sensitive response"},
		{200, `{"results":[{"namespace":"other","name":"wrong"}]}`}, {200, `{"results":[{"namespace":"kthse","name":"../escape"}]}`},
		{200, `{"unexpected":"sensitive response"}`},
	} {
		_, err := hubList(t.Context(), hubTransport(func(req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: test.code, Body: io.NopCloser(strings.NewReader(test.body))}, nil
		}), "kthse", "")
		if err == nil || strings.Contains(err.Error(), "sensitive") {
			t.Fatal("invalid response accepted or leaked")
		}
	}
	mock := hubTransport(func(r *http.Request) (*http.Response, error) {
		t.Fatal("called network with malformed path")
		return nil, nil
	})
	for _, path := range []string{"../test", "kthse/other/extra", "repo?args", ""} {
		if _, err := hubList(context.Background(), mock, "", path); err == nil {
			t.Fatal(path)
		}
	}
}

func TestRegistryProfileScopes(t *testing.T) {
	for _, tc := range []struct {
		raw             string
		valid, discover bool
	}{
		{`{"host":"https://hub.docker.com/u/kthse/"}`, true, true},
		{`{"host":"docker.io","prefix":"kthse"}`, true, true},
		{`{"host":"registry.example.com"}`, true, true},
		{`{"host":"registry.example.com","images":["team/api"]}`, true, false},
		{`{"host":"registry.example.com","discover":false}`, false, false},
		{`{"host":"registry.example.com","strategy":"newest"}`, false, false},
		{`{"host":"docker.io"}`, false, false},
		{`{"host":"https://hub.docker.com/u/kthse?token=bad"}`, false, false},
		{`{"host":"https://hub.docker.com/u/kthse","prefix":"other"}`, false, false},
		{`{"host":"https://hub.docker.com.evil.example/u/kthse"}`, false, false},
		{`{"host":"https://hub.docker.com/u/kthse","password":"bad"}`, false, false},
	} {
		var p Profile
		err := json.Unmarshal([]byte(tc.raw), &p)
		p.Name = "demo"
		if err == nil {
			err = p.Validate()
		}
		if (err == nil) != tc.valid || tc.valid && p.Discover != tc.discover {
			t.Errorf("%s unexpected result: %v, %v", tc.raw, p.Discover, err)
		}
	}
}
