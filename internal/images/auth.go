package images

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func ValidAuth(mode string) bool {
	switch mode {
	case "", "auto", "anonymous", "env", "docker":
		return true
	}
	return false
}

// Only the acquisition process gets access to the selected credential source.
// In particular an anonymous pull must not discover credentials in a user's
// Docker/Podman files, PATH helpers or cloud environment.
func commandEnv(keys ...string) []string {
	env := []string{}
	for _, k := range keys {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func DockerEnv() []string {
	return commandEnv("PATH", "HOME", "USERPROFILE", "XDG_RUNTIME_DIR", "DOCKER_CONFIG", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "DOCKER_API_VERSION", "SSH_AUTH_SOCK")
}

// RegistryEnv creates a short-lived Docker config in a caller-owned private
// directory. Do not copy this directory into reports, logs or workspace caches.
func RegistryEnv(dir, ref, mode string) ([]string, error) {
	return ProfileEnv(dir, ref, mode, "")
}

func ProfileEnv(dir, ref, mode, key string) ([]string, error) {
	prefix := "SEKSCAN_REGISTRY_"
	if key != "" {
		if !credentialKey.MatchString(key) || (mode != "env" && mode != "auto") {
			return nil, fmt.Errorf("invalid registry credential group")
		}
		prefix += key + "_"
	}
	host, err := Registry(ref)
	if err != nil {
		return nil, err
	}
	if mode == "" {
		mode = os.Getenv("SEKSCAN_REGISTRY_AUTH")
	}
	if !ValidAuth(mode) {
		return nil, fmt.Errorf("registry auth must be auto, anonymous, env or docker")
	}
	env := commandEnv("SSL_CERT_FILE", "SSL_CERT_DIR", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy")
	if mode == "docker" {
		return append(env, commandEnv("PATH", "HOME", "USERPROFILE", "DOCKER_CONFIG", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "GNUPGHOME", "PASSWORD_STORE_DIR")...), nil
	}
	auths := map[string]map[string]string{}
	if mode != "anonymous" {
		configured := strings.ToLower(os.Getenv(prefix + "HOST"))
		username := os.Getenv(prefix + "USERNAME")
		password, token := os.Getenv(prefix+"PASSWORD"), os.Getenv(prefix+"TOKEN")
		hasCredentials := username != "" || password != "" || token != ""
		if (configured == "" && hasCredentials) || (configured != "" && !validHost(configured)) {
			return nil, fmt.Errorf("set %sHOST to the registry hostname and optional port, without a scheme or path", prefix)
		}
		if configured != host && mode == "env" {
			return nil, fmt.Errorf("registry does not match %sHOST", prefix)
		}
		if configured == host {
			if username == "" || strings.ContainsAny(username, ":\r\n") || (password == "") == (token == "") {
				return nil, fmt.Errorf("set %[1]sUSERNAME and exactly one of %[1]sPASSWORD or %[1]sTOKEN", prefix)
			}
			if token != "" {
				password = token
			}
			if host == "docker.io" || host == "index.docker.io" {
				host = "https://index.docker.io/v1/"
			}
			auths[host] = map[string]string{"auth": base64.StdEncoding.EncodeToString([]byte(username + ":" + password))}
		}
	}
	cfg := filepath.Join(dir, ".docker")
	if err := os.Mkdir(cfg, 0700); err != nil {
		return nil, err
	}
	b, err := json.Marshal(map[string]any{"auths": auths})
	if err != nil {
		return nil, err
	}
	if err = os.WriteFile(filepath.Join(cfg, "config.json"), b, 0600); err != nil {
		return nil, fmt.Errorf("cannot write temporary registry configuration")
	}
	return append(env, "HOME="+dir, "DOCKER_CONFIG="+cfg, "PATH="+dir), nil
}
