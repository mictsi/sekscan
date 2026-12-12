package images

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Docker Hub lists public repositories by namespace, not through /v2/_catalog.
// Use an isolated client for public metadata. Credentials remain scoped to
// crane. Do not follow redirect or pagination URLs supplied by a response.
func HubList(ctx context.Context, namespace, repo string) ([]string, error) {
	return hubList(ctx, http.DefaultTransport, namespace, repo)
}

type hubItem struct {
	Namespace string    `json:"namespace"`
	Name      string    `json:"name"`
	Private   bool      `json:"is_private"`
	Pushed    time.Time `json:"tag_last_pushed"`
	Updated   time.Time `json:"last_updated"`
}

type hubPage struct {
	Results []hubItem `json:"results"`
	Next    string    `json:"next"`
}

func hubList(ctx context.Context, transport http.RoundTripper, namespace, repo string) ([]string, error) {
	var name string
	if repo != "" {
		namespace, name, _ = strings.Cut(repo, "/")
		if !pathPart.MatchString(name) {
			return nil, fmt.Errorf("Docker Hub images require namespace/repository")
		}
	}
	if !pathPart.MatchString(namespace) {
		return nil, fmt.Errorf("invalid Docker Hub namespace")
	}
	endpoint := "https://hub.docker.com/v2/namespaces/" + namespace + "/repositories"
	if name != "" {
		endpoint += "/" + name + "/tags"
	}
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var items []hubItem
	for page := 1; ; page++ {
		if page > 100 {
			return nil, fmt.Errorf("Docker Hub listing exceeds 100 pages; use specific image tags")
		}
		url := fmt.Sprintf("%s?page_size=100&page=%d", endpoint, page)
		result, err := hubPageAt(ctx, client, url)
		if err != nil {
			return nil, err
		}
		for _, item := range result.Results {
			if item.Private {
				continue
			}
			if name == "" {
				if item.Namespace != namespace || !pathPart.MatchString(item.Name) {
					return nil, fmt.Errorf("invalid repository in Docker Hub listing")
				}
				item.Name = namespace + "/" + item.Name
			} else {
				if !tagName.MatchString(item.Name) {
					return nil, fmt.Errorf("invalid tag in Docker Hub listing")
				}
				if item.Pushed.IsZero() {
					item.Pushed = item.Updated
				}
			}
			items = append(items, item)
		}
		if result.Next == "" {
			break
		}
	}
	if name != "" {
		sort.SliceStable(items, func(i, j int) bool { return items[i].Pushed.After(items[j].Pushed) })
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, item.Name)
	}
	return out, nil
}

func hubPageAt(ctx context.Context, client *http.Client, url string) (hubPage, error) {
	var page hubPage
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return page, err
	}
	req.Header.Set("Accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return page, ctx.Err()
		}
		return page, fmt.Errorf("cannot reach Docker Hub")
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusUnauthorized, http.StatusForbidden:
		return page, fmt.Errorf("Docker Hub namespace or repository is not public or does not exist (HTTP %d)", res.StatusCode)
	case http.StatusTooManyRequests:
		return page, fmt.Errorf("Docker Hub rate limit reached; try again later")
	default:
		return page, fmt.Errorf("Docker Hub listing failed (HTTP %d)", res.StatusCode)
	}
	const maxBytes = 8 << 20
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBytes+1))
	if err != nil || len(body) > maxBytes || json.Unmarshal(body, &page) != nil || page.Results == nil || len(page.Results) > 100 {
		return page, fmt.Errorf("invalid or oversized Docker Hub listing")
	}
	return page, nil
}
