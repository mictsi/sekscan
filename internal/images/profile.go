package images

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// Profile describes a trusted registry and its selection rules. Credentials
// selects a host-bound group of environment variables, never a secret value.
type Profile struct {
	Name        string   `json:"name"`
	Host        string   `json:"host"`
	Auth        string   `json:"auth,omitempty"`
	Credentials string   `json:"credentials,omitempty"`
	Platform    string   `json:"platform,omitempty"`
	Strategy    string   `json:"strategy,omitempty"`
	Discover    bool     `json:"discover,omitempty"`
	Prefix      string   `json:"prefix,omitempty"`
	Images      []string `json:"images,omitempty"`
}

// A host without an image list selects the registry catalog. An explicit
// false still requires at least one named image.
func (p *Profile) UnmarshalJSON(data []byte) error {
	type plain Profile
	var input struct {
		plain
		Discover *bool `json:"discover"`
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&input); err != nil {
		return err
	}
	*p = Profile(input.plain)
	p.Discover = len(p.Images) == 0
	if input.Discover != nil {
		p.Discover = *input.Discover
	}
	return nil
}

var (
	profileName   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	credentialKey = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,47}$`)
	releaseTag    = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
)

func (p Profile) Mode() string {
	if p.Auth == "" {
		return "anonymous"
	}
	return p.Auth
}

// Normalize accepts Docker Hub user pages as shorthand for a public
// namespace. Only the exact Hub URL shape can supply a registry prefix.
func (p Profile) Normalize() (Profile, error) {
	switch p.Host {
	case "hub.docker.com", "index.docker.io", "registry-1.docker.io":
		p.Host = "docker.io"
	default:
		if suffix, ok := strings.CutPrefix(p.Host, "https://hub.docker.com/u/"); ok {
			namespace := strings.TrimSuffix(suffix, "/")
			if !pathPart.MatchString(namespace) || (p.Prefix != "" && p.Prefix != namespace) {
				return p, fmt.Errorf("invalid Docker Hub user URL or conflicting namespace")
			}
			p.Host, p.Prefix = "docker.io", namespace
		}
	}
	if p.Host == "docker.io" {
		if p.Discover && p.Prefix == "" {
			return p, fmt.Errorf("Docker Hub discovery requires a user or organization namespace")
		}
		if p.Prefix != "" && !pathPart.MatchString(p.Prefix) {
			return p, fmt.Errorf("use a single Docker Hub namespace, such as kthse")
		}
		if p.Strategy == "" && p.Prefix != "" && p.Mode() == "anonymous" {
			p.Strategy = "newest"
		}
	}
	return p, nil
}

func (p Profile) Qualify(ref string) string {
	if p.Host == "docker.io" && !strings.Contains(ref, "/") && ref != "" {
		if p.Prefix != "" {
			return p.Prefix + "/" + ref
		}
		return "library/" + ref
	}
	return ref
}

func (p Profile) Validate() error {
	p, err := p.Normalize()
	if err != nil {
		return err
	}
	if !profileName.MatchString(p.Name) {
		return fmt.Errorf("name must be 1..63 lowercase letters, digits, underscores or hyphens, starting with a letter or digit")
	}
	// Ensure the image parser and the registry client agree on the host.
	if !validHost(p.Host) || !strings.ContainsAny(p.Host, ".:") || p.Host != strings.ToLower(p.Host) || len(p.Host) > 240 {
		return fmt.Errorf("use a lowercase host such as registry.example.org or localhost:5000 without a scheme, path or credentials")
	}
	if !ValidAuth(p.Auth) {
		return fmt.Errorf("invalid auth mode")
	}
	if p.Credentials != "" && (!credentialKey.MatchString(p.Credentials) || (p.Auth != "env" && p.Auth != "auto")) {
		return fmt.Errorf("credentials requires an uppercase key and auth env or auto")
	}
	if p.Platform != "" && !ValidPlatform(p.Platform) {
		return fmt.Errorf("invalid platform")
	}
	if p.Strategy == "newest" {
		if p.Host != "docker.io" || p.Mode() != "anonymous" {
			return fmt.Errorf("newest requires anonymous Docker Hub access")
		}
	} else if p.Strategy != "" && p.Strategy != "stable" && p.Strategy != "latest" && p.Strategy != "all" {
		return fmt.Errorf("strategy must be stable, latest, newest or all")
	}
	if p.Prefix != "" && ((!p.Discover && p.Host != "docker.io") || !validRepository(p.Prefix)) {
		return fmt.Errorf("prefix requires discovery and a repository path without a trailing slash")
	}
	if !p.Discover && len(p.Images) == 0 {
		return fmt.Errorf("add an image or enable catalog discovery")
	}
	seen := map[string]bool{}
	for i, ref := range p.Images {
		repo, _, err := p.Split(p.Qualify(ref))
		if err != nil {
			return fmt.Errorf("images[%d]: %w", i, err)
		}
		if seen[repo] {
			return fmt.Errorf("images[%d]: use one reference per repository in each profile", i)
		}
		seen[repo] = true
	}
	return nil
}

func validRepository(repo string) bool {
	for _, part := range strings.Split(repo, "/") {
		if !pathPart.MatchString(part) {
			return false
		}
	}
	return true
}

// Split accepts relative references only. The profile always supplies the host.
func (p Profile) Split(ref string) (repo string, pinned bool, err error) {
	repo, _, pinned = strings.Cut(ref, "@")
	if i := strings.LastIndexByte(repo, ':'); i >= 0 {
		if pinned {
			return "", false, fmt.Errorf("choose either a tag or a digest")
		}
		repo, pinned = repo[:i], true
	}
	host, e := Registry(p.Host + "/" + ref)
	if e != nil || host != p.Host || !validRepository(repo) || len(p.Name)+1+len(repo) > 256 {
		return "", false, fmt.Errorf("use a relative repository path with an optional tag or sha256 digest")
	}
	return repo, pinned, nil
}

// SelectTag compares stable numeric releases independently of listing order.
// Numeric components may exceed machine integer size. Prefer the bare tag on ties.
func SelectTag(tags []string) (string, error) {
	var best string
	var parts []string
	latest := false
	for _, tag := range tags {
		if tag == "latest" {
			latest = true
		}
		if !tagName.MatchString(tag) {
			continue
		}
		m := releaseTag.FindStringSubmatch(tag)
		if m == nil {
			continue
		}
		newer := parts == nil
		if parts != nil {
			newer = tag < best
			for i := 1; i <= 3; i++ {
				if m[i] != parts[i] {
					newer = len(m[i]) > len(parts[i]) || len(m[i]) == len(parts[i]) && m[i] > parts[i]
					break
				}
			}
		}
		if newer {
			best, parts = tag, m
		}
	}
	if best != "" {
		return best, nil
	}
	if latest {
		return "latest", nil
	}
	return "", fmt.Errorf("no stable X.Y.Z, vX.Y.Z or latest tag found; specify a tag or digest")
}
