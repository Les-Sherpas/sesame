package admin

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"time"
)

const (
	// DefaultKubeContext is the context `gcloud container clusters get-credentials` writes
	// for the GKE cluster the broker runs on.
	DefaultKubeContext = "gke_sherpas-raw_europe-west1_dagster-cluster"
	MaterialNamespace  = "sesame-material"
	MaterialCronJob    = "sesame-material"
	// materialWait outlasts the jobTemplate's activeDeadlineSeconds (600), after which
	// Kubernetes marks the Job Failed.
	materialWait = 11 * time.Minute
)

// jobPoll is how often Reload reads the Job's conditions while it waits.
var jobPoll = 2 * time.Second

// Kube runs kubectl against the cluster that holds the CronJob sesame-material.
type Kube interface {
	Kubectl(ctx context.Context, args ...string) ([]byte, error)
}

// Kubectl shells out to the operator's kubectl, which authenticates to GKE through
// gke-gcloud-auth-plugin: client-go would add its dependency tree for four calls.
type Kubectl struct {
	Context string
}

func (k Kubectl) Kubectl(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "kubectl", append([]string{"--context", k.Context}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return out, fmt.Errorf("kubectl %s: %w: %s", strings.Join(args, " "), err, msg)
		}
		return out, fmt.Errorf("kubectl %s: %w", strings.Join(args, " "), err)
	}
	return out, nil
}

func (a *Admin) kubectl(ctx context.Context, args ...string) (string, error) {
	out, err := a.Kube.Kubectl(ctx, append([]string{"-n", MaterialNamespace}, args...)...)
	return strings.TrimSpace(string(out)), err
}

// startMaterialJob creates a Job from the CronJob as `kubectl create job --from=cronjob`
// does (its jobTemplate, an owner reference to the CronJob, the annotation
// cronjob.kubernetes.io/instantiate: manual). It returns "" when the cluster has no
// such CronJob.
func (a *Admin) startMaterialJob(ctx context.Context) (string, error) {
	found, err := a.kubectl(ctx, "get", "cronjob", MaterialCronJob, "--ignore-not-found", "-o", "name")
	if err != nil || found == "" {
		return "", err
	}
	job := fmt.Sprintf("reload-%d", time.Now().Unix())
	if _, err := a.kubectl(ctx, "create", "job", job, "--from=cronjob/"+MaterialCronJob); err != nil {
		return "", err
	}
	return job, nil
}

// waitMaterialJob waits for the Job to complete and returns the writer's last log line;
// a Failed Job returns its last lines as the error.
func (a *Admin) waitMaterialJob(ctx context.Context, job string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, materialWait)
	defer cancel()
	for {
		conds, err := a.kubectl(ctx, "get", "job", job, "-o", `jsonpath={.status.conditions[?(@.status=="True")].type}`)
		if err != nil {
			return "", err
		}
		types := strings.Fields(conds)
		switch {
		case slices.Contains(types, "Complete"):
			return a.kubectl(ctx, "logs", "job/"+job, "--tail=1")
		case slices.Contains(types, "Failed"):
			logs, _ := a.kubectl(ctx, "logs", "job/"+job, "--tail=5")
			return "", fmt.Errorf("job %s/%s failed: %s", MaterialNamespace, job, logs)
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("job %s/%s: %w", MaterialNamespace, job, ctx.Err())
		case <-time.After(jobPoll):
		}
	}
}
