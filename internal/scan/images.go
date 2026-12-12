package scan

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"time"

	"sekscan/internal/images"
	"sekscan/internal/model"
	"sekscan/internal/runner"
)

// ResolveImageOptions is shared by direct CLI scans and batch entries. Keep
// Kind=image in history, including when a source fails before inspection.
func ResolveImageOptions(t *model.Target, source, platform, auth string, offline bool) error {
	if t.Kind != "image" {
		if source != "" || platform != "" || auth != "" {
			return fmt.Errorf("image options require an image target")
		}
		return nil
	}
	if _, err := images.Registry(t.Value); err != nil {
		return err
	}
	if source != "" {
		if source != "docker" && source != "registry" {
			return fmt.Errorf("image source must be docker or registry")
		}
		if t.ImageSource != "" && t.ImageSource != source {
			return fmt.Errorf("conflicting image sources")
		}
		t.ImageSource = source
	}
	if !images.ValidAuth(auth) {
		return fmt.Errorf("registry auth must be auto, anonymous, env or docker")
	}
	if t.ImageSource != "registry" && auth != "" {
		return fmt.Errorf("--registry-auth requires a registry target")
	}
	if offline && t.ImageSource != "docker" {
		return fmt.Errorf("offline image scans require docker: or a saved image archive")
	}
	if t.ImageSource == "" && platform != "" {
		return fmt.Errorf("--platform requires docker: or registry:")
	}
	if platform == "" && t.ImageSource == "registry" {
		platform = os.Getenv("SEKSCAN_IMAGE_PLATFORM")
		if platform == "" {
			platform = "linux/" + runtime.GOARCH
		}
	}
	if platform != "" && !images.ValidPlatform(platform) {
		return fmt.Errorf("image platform must be os/architecture or os/architecture/variant")
	}
	t.Platform = platform
	return nil
}

// Export once so every scanner sees the same image, including when a tag
// moves during the scan. No image is started or imported into the daemon.
func (s *Scanner) acquireImage(ctx context.Context, o Options, archive string, timeout time.Duration, engine *model.EngineRun) error {
	t := o.Target
	// Delete credential material before any scanner runs, including extensions.
	dir, err := os.MkdirTemp("", "sekscan-image-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	q := runner.Request{Dir: dir, Timeout: timeout, MaxOutput: 1 << 20}
	switch t.ImageSource {
	case "docker":
		engine.Name = "docker"
		q.Executable, err = exec.LookPath("docker")
		if err != nil {
			return fmt.Errorf("local Docker image export requires the Docker CLI on PATH")
		}
		q.Env = images.DockerEnv()
		q.Args = []string{"image", "save", "--output", archive}
		if t.Platform != "" {
			q.Args = append(q.Args, "--platform", t.Platform)
		}
		q.Args = append(q.Args, "--", images.DockerReference(t.Value))
	case "registry":
		engine.Name = "crane"
		tool := s.Config.Tools["crane"]
		status := s.Deps.Inspect(ctx, "crane", tool)
		if status.Error != "" {
			return fmt.Errorf("registry image download requires crane: %s", status.Error)
		}
		engine.Version, engine.ExecutableSHA256 = status.Version, status.SHA256
		q.Executable = status.Path
		q.Env, err = images.ProfileEnv(dir, t.Value, o.RegistryAuth, o.RegistryCredentials)
		if err != nil {
			return err
		}
		q.Args = s.Deps.CommandArgs("crane", tool, []string{"pull", "--format=tarball", "--platform", t.Platform, "--", t.Value, archive})
	default:
		return fmt.Errorf("unknown image source")
	}
	q.Env = runner.Without(q.Env, append([]string{s.Config.Storage.DSNEnv}, o.DenyEnv...)...)
	engine.Executable = q.Executable
	// Neither raw stderr nor external errors are safe to record for a pull.
	result, err := s.Executor.Run(ctx, q)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if t.ImageSource == "docker" {
			return fmt.Errorf("local Docker export failed: check daemon access, image name and platform. No registry pull was attempted")
		}
		return fmt.Errorf("registry pull failed: check image, platform and credentials (%s)", runner.FailureHint(result.Stderr))
	}
	st, err := os.Lstat(archive)
	if err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
		return fmt.Errorf("image export produced no usable archive")
	}
	return nil
}
