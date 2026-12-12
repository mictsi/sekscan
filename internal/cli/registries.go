package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"sekscan/internal/batch"
	"sekscan/internal/config"
	"sekscan/internal/deps"
	"sekscan/internal/images"
	"sekscan/internal/runner"
)

type registryList func(context.Context, images.Profile, string) ([]string, error)

// Use the same binary and isolated login scope for metadata as for the pull.
// An empty repository requests the registry catalog.
func craneList(c config.Config) registryList {
	d := deps.NewConfigured(c.Paths.Bin, c)
	tool := c.Tools["crane"]
	var status deps.Status
	return func(ctx context.Context, p images.Profile, repo string) ([]string, error) {
		if status.Path == "" && status.Error == "" {
			status = d.Inspect(ctx, "crane", tool)
		}
		if status.Error != "" {
			return nil, fmt.Errorf("registry discovery requires crane; run deps install crane --yes")
		}
		dir, err := os.MkdirTemp("", "sekscan-catalog-")
		if err != nil {
			return nil, fmt.Errorf("cannot create private registry workspace")
		}
		defer os.RemoveAll(dir)
		env, err := images.ProfileEnv(dir, p.Host+"/catalog", p.Mode(), p.Credentials)
		if err != nil {
			return nil, err
		}
		verb, target := "catalog", p.Host
		if repo != "" {
			verb, target = "ls", p.Host+"/"+repo
		}
		timeout, _ := time.ParseDuration(c.Timeout)
		result, err := (runner.OSExecutor{}).Run(ctx, runner.Request{
			Dir: dir, Executable: status.Path, Env: runner.Without(env, c.Storage.DSNEnv),
			Args: d.CommandArgs("crane", tool, []string{verb, "--", target}), Timeout: timeout, MaxOutput: 4 << 20,
		})
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if repo == "" {
				return nil, fmt.Errorf("catalog unavailable; check permissions or disable discovery and add specific images")
			}
			return nil, fmt.Errorf("cannot list tags; check permissions or specify a tag or digest")
		}
		return strings.Split(strings.TrimSpace(string(result.Stdout)), "\n"), nil
	}
}

type registryRequest struct {
	Name          string `json:"name"`
	Image         string `json:"image"`
	Plan          bool   `json:"plan"`
	InventoryOnly bool   `json:"inventory_only"`
}

func registryJobs(ctx context.Context, profiles []images.Profile, req registryRequest, list registryList) ([]batch.Job, error) {
	if req.Image != "" && req.Name == "" {
		return nil, fmt.Errorf("select one registry profile for a specific image")
	}
	var jobs []batch.Job
	for _, p := range profiles {
		if req.Name != "" && p.Name != req.Name {
			continue
		}
		entries := p.Images
		if req.Image != "" {
			entries = []string{req.Image}
		}
		refs := map[string]string{}
		for _, ref := range entries {
			repo, _, err := p.Split(ref)
			if err != nil {
				return nil, err
			}
			refs[repo] = ref
		}
		if p.Discover && req.Image == "" {
			catalog, err := list(ctx, p, "")
			if err == nil {
				for _, repo := range catalog {
					if repo == "" {
						continue
					}
					if p.Prefix != "" && repo != p.Prefix && !strings.HasPrefix(repo, p.Prefix+"/") {
						continue
					}
					if _, pinned, e := p.Split(repo); e != nil || pinned {
						err = fmt.Errorf("catalog contained an invalid repository name")
						continue
					}
					if _, exists := refs[repo]; !exists {
						refs[repo] = repo
					}
				}
			}
			if err == nil && len(refs) == 0 {
				err = fmt.Errorf("no matching repositories in catalog")
			}
			if err != nil {
				jobs = append(jobs, batch.Job{Project: p.Name, Kind: "image", ImageSource: "registry", Image: p.Host, PlanError: err.Error()})
			}
		}
		if len(jobs)+len(refs) > batch.MaxProjects {
			return nil, fmt.Errorf("more than %d registry targets; narrow the catalog prefix or select one profile", batch.MaxProjects)
		}
		repos := make([]string, 0, len(refs))
		for repo := range refs {
			repos = append(repos, repo)
		}
		sort.Strings(repos)
		for _, repo := range repos {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			ref := refs[repo]
			job := batch.Job{Kind: "image", ImageSource: "registry", Project: p.Name + "/" + repo, Platform: p.Platform, RegistryAuth: p.Mode(), RegistryCredentials: p.Credentials, Settings: batch.Settings{InventoryOnly: &req.InventoryOnly}}
			if ref == repo {
				tag := "latest"
				if p.Strategy != "latest" {
					tags, err := list(ctx, p, repo)
					if err == nil {
						tag, err = images.SelectTag(tags)
					}
					if err != nil {
						job.PlanError = err.Error()
					}
				}
				if job.PlanError == "" {
					ref += ":" + tag
				}
			}
			job.Image = p.Host + "/" + ref
			jobs = append(jobs, job)
		}
	}
	if len(jobs) == 0 {
		return nil, fmt.Errorf("no matching registries; add a registry profile in Settings or check the profile name")
	}
	return jobs, nil
}

func registriesCommand(ctx context.Context, args []string, out, errOut io.Writer) (int, error) {
	f := set("registries", errOut)
	common := addCommon(f)
	var req registryRequest
	f.Func("image", "one relative image reference in the selected profile, bypassing catalog discovery", func(ref string) error {
		if ref == "" {
			return fmt.Errorf("a relative image reference is required")
		}
		req.Image = ref
		return nil
	})
	f.BoolVar(&req.InventoryOnly, "inventory-only", false, "generate only inventory and SBOMs")
	f.BoolVar(&req.Plan, "plan", false, "query catalogs and tags and print the plan without pulling images")
	dest := f.String("out", "registry-reports", "report root")
	asJSON := f.Bool("json", false, "write the batch result as JSON")
	if err := parse(f, args); err != nil {
		return 0, err
	}
	if f.NArg() == 1 && f.Arg(0) == "" {
		return 0, fmt.Errorf("empty registry profile name")
	}
	if f.NArg() > 1 {
		return 0, fmt.Errorf("registries accepts at most one profile name")
	}
	req.Name = f.Arg(0)
	c, err := loadCommon(ctx, common)
	if err != nil {
		return 0, err
	}
	jobs, err := registryJobs(ctx, c.Registries, req, craneList(c))
	if err != nil {
		return 0, err
	}
	if req.Plan {
		code := 0
		for _, j := range jobs {
			if j.PlanError != "" {
				code = 2
			}
		}
		return code, json.NewEncoder(out).Encode(map[string]any{"projects": jobs, "exit_code": code})
	}
	return executeBatch(ctx, c, common, jobs, *dest, "GITHUB_TOKEN", true, *asJSON, out, errOut, nil)
}
