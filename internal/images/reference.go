// Package images validates container sources before they can appear in logs,
// manifests, reports or external commands.
package images

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var (
	localID      = regexp.MustCompile(`^[a-f0-9]{12,64}$`)
	pathPart     = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`)
	hostLabel    = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$`)
	tagName      = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$`)
	digestName   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	platformName = regexp.MustCompile(`^[a-z0-9]+/[a-z0-9_]+(/[a-z0-9._-]+)?$`)
)

func ValidPlatform(s string) bool { return len(s) <= 64 && platformName.MatchString(s) }

func validHost(host string) bool {
	if strings.HasPrefix(host, "[") {
		if a, err := netip.ParseAddrPort(host); err == nil {
			return a.Addr().Is6() && a.Addr().Zone() == "" && a.Port() > 0
		}
		if !strings.HasSuffix(host, "]") {
			return false
		}
		a, err := netip.ParseAddr(host[1 : len(host)-1])
		return err == nil && a.Is6() && a.Zone() == ""
	}
	name, port, hasPort := strings.Cut(host, ":")
	if hasPort {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return false
		}
	}
	for _, part := range strings.Split(name, ".") {
		if len(part) > 63 || !hostLabel.MatchString(part) {
			return false
		}
	}
	return true
}

// Registry returns the authority used for credential selection. Reject URL
// userinfo, arbitrary transport prefixes, query strings and malformed digests.
// Never quote an invalid image reference in an error.
func Registry(ref string) (string, error) {
	invalid := fmt.Errorf("invalid image reference: use [registry[:port]/]repository[:tag] or repository@sha256:DIGEST without URLs or credentials")
	if len(ref) > 512 {
		return "", invalid
	}
	name, digest, pinned := strings.Cut(ref, "@")
	if pinned && !digestName.MatchString(digest) {
		return "", invalid
	}
	if i := strings.LastIndexByte(name, ':'); i > strings.LastIndexByte(name, '/') {
		if !tagName.MatchString(name[i+1:]) {
			return "", invalid
		}
		name = name[:i]
	}
	if len(name) > 255 {
		return "", invalid
	}
	host := "docker.io"
	if first, path, ok := strings.Cut(name, "/"); ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		if !validHost(first) {
			return "", invalid
		}
		host, name = strings.ToLower(first), path
	}
	for _, part := range strings.Split(name, "/") {
		if !pathPart.MatchString(part) {
			return "", invalid
		}
	}
	return host, nil
}

// Docker save exports every tag when given only a repository name.
// Select the usual default tag explicitly, preserving IDs and digests.
func DockerReference(ref string) string {
	if !strings.Contains(ref, "@") && !localID.MatchString(ref) && strings.LastIndexByte(ref, ':') <= strings.LastIndexByte(ref, '/') {
		return ref + ":latest"
	}
	return ref
}
