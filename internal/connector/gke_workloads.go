package connector

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/xilasec/xila-api/internal/assetkey"
	"github.com/xilasec/xila-api/internal/deploy"
	"github.com/xilasec/xila-api/internal/domain"
)

// GKE workloads: which image builds run where in an organization's (folder's,
// project's) Kubernetes clusters, read from Cloud Asset Inventory (pods,
// services and ingresses, as the cluster reports them) and recorded on the
// image assets that hold them (internal/deploy). Credentials as for the
// Security Command Center connector; the identity needs Cloud Asset Viewer.

const (
	caiDefaultBase = "https://cloudasset.googleapis.com"
	caiPageSize    = 1000
)

type gkeWorkloads struct {
	googleAuth
	base     string
	parent   string
	pageSize int
}

// caiAsset is one Cloud Asset Inventory asset with its Kubernetes object.
type caiAsset struct {
	Name      string `json:"name"`
	AssetType string `json:"assetType"`
	Resource  struct {
		Data json.RawMessage `json:"data"`
	} `json:"resource"`
}

type caiPage struct {
	Assets []caiAsset `json:"assets"`
	Next   string     `json:"nextPageToken"`
}

var caiTypes = []string{"k8s.io/Pod", "k8s.io/Service", "networking.k8s.io/Ingress"}

func (g *gkeWorkloads) page(ctx context.Context, auth map[string]string, size int, token string) (caiPage, error) {
	q := url.Values{}
	for _, t := range caiTypes {
		q.Add("assetTypes", t)
	}
	q.Set("contentType", "RESOURCE")
	q.Set("pageSize", strconv.Itoa(size))
	if token != "" {
		q.Set("pageToken", token)
	}
	var p caiPage
	if _, err := httpJSON(ctx, g.hc, http.MethodGet, g.base+"/v1/"+g.parent+"/assets?"+q.Encode(), auth, nil, &p); err != nil {
		return caiPage{}, err
	}
	return p, nil
}

// Check lists one asset and returns the parent it reads.
func (g *gkeWorkloads) Check(ctx context.Context) (string, error) {
	auth, err := g.headers(ctx)
	if err != nil {
		return "", err
	}
	if _, err := g.page(ctx, auth, 1, ""); err != nil {
		return "", err
	}
	return g.parent, nil
}

// FetchInventory reads every pod, service and ingress under the parent and
// returns the workloads they make up.
func (g *gkeWorkloads) FetchInventory(ctx context.Context) ([]deploy.Workload, error) {
	auth, err := g.headers(ctx)
	if err != nil {
		return nil, err
	}
	var all []caiAsset
	seen := map[string]bool{}
	token := ""
	for {
		p, err := g.page(ctx, auth, g.pageSize, token)
		if err != nil {
			return nil, err
		}
		all = append(all, p.Assets...)
		if p.Next == "" {
			break
		}
		if seen[p.Next] {
			return nil, remoteErr("Cloud Asset Inventory repeated a page token")
		}
		seen[p.Next], token = true, p.Next
	}
	return workloadsFrom(all), nil
}

// A Kubernetes object's asset name:
// //container.googleapis.com/projects/P/locations/L/clusters/C/k8s/namespaces/NS/...
var k8sAssetRe = regexp.MustCompile(`^//container\.googleapis\.com/projects/([^/]+)/(?:locations|zones)/([^/]+)/clusters/([^/]+)/k8s/namespaces/([^/]+)/`)

type k8sMeta struct {
	Name            string            `json:"name"`
	Labels          map[string]string `json:"labels"`
	OwnerReferences []struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"ownerReferences"`
}

type k8sPod struct {
	Metadata k8sMeta `json:"metadata"`
	Status   struct {
		ContainerStatuses     []k8sContainerStatus `json:"containerStatuses"`
		InitContainerStatuses []k8sContainerStatus `json:"initContainerStatuses"`
	} `json:"status"`
}

type k8sContainerStatus struct {
	Image   string `json:"image"`
	ImageID string `json:"imageID"`
}

type k8sService struct {
	Metadata k8sMeta `json:"metadata"`
	Spec     struct {
		Type     string            `json:"type"`
		Selector map[string]string `json:"selector"`
	} `json:"spec"`
}

type k8sBackend struct {
	Service *struct {
		Name string `json:"name"`
	} `json:"service"`
}

type k8sIngress struct {
	Metadata k8sMeta `json:"metadata"`
	Spec     struct {
		DefaultBackend *k8sBackend `json:"defaultBackend"`
		Rules          []struct {
			HTTP *struct {
				Paths []struct {
					Backend k8sBackend `json:"backend"`
				} `json:"paths"`
			} `json:"http"`
		} `json:"rules"`
	} `json:"spec"`
}

// workloadsFrom groups the pods into workloads (a Deployment's pods are one
// workload) with the image builds they run, and decides each workload's
// exposure from the services selecting its pods: a LoadBalancer service or
// one an ingress routes to is reachable from the internet, any other is
// internal; none leaves it unknown.
func workloadsFrom(assets []caiAsset) []deploy.Workload {
	type nsKey struct{ cluster, namespace string }
	services := map[nsKey][]k8sService{}
	ingressed := map[nsKey]map[string]string{} // service name -> ingress name
	var pods []struct {
		ns  nsKey
		pod k8sPod
	}
	for _, a := range assets {
		m := k8sAssetRe.FindStringSubmatch(a.Name)
		if m == nil {
			continue
		}
		ns := nsKey{"gke:" + m[1] + "/" + m[2] + "/" + m[3], m[4]}
		switch a.AssetType {
		case "k8s.io/Pod":
			var p k8sPod
			if json.Unmarshal(a.Resource.Data, &p) == nil {
				pods = append(pods, struct {
					ns  nsKey
					pod k8sPod
				}{ns, p})
			}
		case "k8s.io/Service":
			var s k8sService
			if json.Unmarshal(a.Resource.Data, &s) == nil {
				services[ns] = append(services[ns], s)
			}
		case "networking.k8s.io/Ingress":
			var in k8sIngress
			if json.Unmarshal(a.Resource.Data, &in) != nil {
				continue
			}
			if ingressed[ns] == nil {
				ingressed[ns] = map[string]string{}
			}
			add := func(b *k8sBackend) {
				if b != nil && b.Service != nil && b.Service.Name != "" {
					ingressed[ns][b.Service.Name] = in.Metadata.Name
				}
			}
			add(in.Spec.DefaultBackend)
			for _, r := range in.Spec.Rules {
				if r.HTTP != nil {
					for i := range r.HTTP.Paths {
						add(&r.HTTP.Paths[i].Backend)
					}
				}
			}
		}
	}

	byID := map[string]*deploy.Workload{}
	for _, p := range pods {
		kind, name := workloadOf(p.pod.Metadata)
		w := deploy.Workload{Cluster: p.ns.cluster, Namespace: p.ns.namespace, Kind: kind, Name: name}
		cur := byID[w.Identifier()]
		if cur == nil {
			cur = &w
			byID[w.Identifier()] = cur
		}
		for _, st := range append(p.pod.Status.ContainerStatuses, p.pod.Status.InitContainerStatuses...) {
			img := imageOf(st)
			if img.Digest != "" && !slices.Contains(cur.Images, img) {
				cur.Images = append(cur.Images, img)
			}
		}
		for _, s := range services[p.ns] {
			if !selects(s.Spec.Selector, p.pod.Metadata.Labels) {
				continue
			}
			e, reason := domain.ExposureInternal, "selected by service "+s.Metadata.Name
			if strings.EqualFold(s.Spec.Type, "LoadBalancer") {
				e, reason = domain.ExposureInternet, "behind LoadBalancer service "+s.Metadata.Name
			} else if ing, ok := ingressed[p.ns][s.Metadata.Name]; ok {
				e, reason = domain.ExposureInternet, "behind ingress "+ing+" (service "+s.Metadata.Name+")"
			}
			if e.Rank() > cur.Exposure.Rank() {
				cur.Exposure, cur.ExposureReason = e, reason+" in "+p.ns.cluster
			}
		}
	}
	out := make([]deploy.Workload, 0, len(byID))
	for _, id := range slices.Sorted(maps.Keys(byID)) {
		if w := byID[id]; len(w.Images) > 0 {
			out = append(out, *w)
		}
	}
	return out
}

// A CronJob names each run's Job <cronjob>-<scheduled time in minutes>.
var cronJobRunRe = regexp.MustCompile(`^(.+)-[0-9]{8,}$`)

// workloadOf names the long-lived controller a pod belongs to, so a
// workload's asset outlives its pods and runs: a ReplicaSet with the
// Deployment's pod-template-hash is that Deployment, a CronJob's run is the
// CronJob, a static pod's mirror (owned by its node, named <pod>-<node>) is
// the static pod. Any other controller (an operator's custom resource, such
// as CI runners that make one object per job) counts as one workload per
// namespace and kind ("*"), never one per run.
func workloadOf(m k8sMeta) (kind, name string) {
	if len(m.OwnerReferences) == 0 {
		return "Pod", m.Name
	}
	o := m.OwnerReferences[0]
	switch o.Kind {
	case "ReplicaSet":
		if h := m.Labels["pod-template-hash"]; h != "" && strings.HasSuffix(o.Name, "-"+h) {
			return "Deployment", strings.TrimSuffix(o.Name, "-"+h)
		}
		return o.Kind, o.Name
	case "Job":
		if run := cronJobRunRe.FindStringSubmatch(o.Name); run != nil {
			return "CronJob", run[1]
		}
		return o.Kind, o.Name
	case "Node":
		return "StaticPod", strings.TrimSuffix(m.Name, "-"+o.Name)
	case "StatefulSet", "DaemonSet", "ReplicationController":
		return o.Kind, o.Name
	}
	return o.Kind, "*"
}

// imageOf is the build a container runs: imageID names it by digest
// (docker-pullable://repo@sha256:…, repo@sha256:…).
func imageOf(st k8sContainerStatus) deploy.Image {
	id := strings.TrimPrefix(st.ImageID, "docker-pullable://")
	img := deploy.Image{Ref: st.Image, Digest: assetkey.NormalizeDigest(id)}
	if repo, _, ok := strings.Cut(id, "@"); ok && repo != "" {
		img.Ref = repo
	}
	return img
}

// selects reports whether a service selector matches a pod's labels (an
// empty selector selects nothing: such a service has hand-made endpoints).
func selects(selector, labels map[string]string) bool {
	if len(selector) == 0 {
		return false
	}
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}
