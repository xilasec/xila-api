package connector

import (
	"encoding/json"
	"maps"
	"testing"

	"github.com/xilasec/xila-api/internal/domain"
)

const (
	gkeDigestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	gkeDigestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	gkeCluster = "//container.googleapis.com/projects/acme-prod/locations/us-central1/clusters/main/k8s/namespaces/"
)

func gkeAsset(t *testing.T, kind, namespace, name string, data any) caiAsset {
	t.Helper()
	b, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	a := caiAsset{Name: gkeCluster + namespace + "/" + name, AssetType: kind}
	a.Resource.Data = b
	return a
}

func gkePod(name, owner, ownerKind, hash string, labels map[string]string, imageIDs ...string) map[string]any {
	l := map[string]string{}
	maps.Copy(l, labels)
	if hash != "" {
		l["pod-template-hash"] = hash
	}
	var statuses []map[string]string
	for _, id := range imageIDs {
		statuses = append(statuses, map[string]string{"image": "us-east1-docker.pkg.dev/acme-prod/apps/api:1.4", "imageID": id})
	}
	meta := map[string]any{"name": name, "labels": l}
	if owner != "" {
		meta["ownerReferences"] = []map[string]string{{"kind": ownerKind, "name": owner}}
	}
	return map[string]any{"metadata": meta, "status": map[string]any{"containerStatuses": statuses}}
}

// Pods group into their workload (a ReplicaSet with the pod-template-hash is
// its Deployment); a container's imageID names its build; services decide
// exposure: LoadBalancer or behind an ingress is the internet, any other
// service internal, none unknown.
func TestWorkloadsFrom(t *testing.T) {
	api := map[string]string{"app": "api"}
	ws := workloadsFrom([]caiAsset{
		gkeAsset(t, "k8s.io/Pod", "shop", "pods/api-7d9f8-x1", gkePod("api-7d9f8-x1", "api-7d9f8", "ReplicaSet", "7d9f8", api,
			"docker-pullable://us-east1-docker.pkg.dev/acme-prod/apps/api@"+gkeDigestA)),
		gkeAsset(t, "k8s.io/Pod", "shop", "pods/api-7d9f8-x2", gkePod("api-7d9f8-x2", "api-7d9f8", "ReplicaSet", "7d9f8", api,
			"us-east1-docker.pkg.dev/acme-prod/apps/api@"+gkeDigestA)),
		gkeAsset(t, "k8s.io/Service", "shop", "services/api", map[string]any{
			"metadata": map[string]any{"name": "api"}, "spec": map[string]any{"type": "LoadBalancer", "selector": api}}),

		gkeAsset(t, "k8s.io/Pod", "shop", "pods/web-0", gkePod("web-0", "web", "StatefulSet", "", map[string]string{"app": "web"},
			"us-east1-docker.pkg.dev/acme-prod/apps/web@"+gkeDigestB)),
		gkeAsset(t, "k8s.io/Service", "shop", "services/web", map[string]any{
			"metadata": map[string]any{"name": "web"}, "spec": map[string]any{"type": "ClusterIP", "selector": map[string]string{"app": "web"}}}),
		gkeAsset(t, "networking.k8s.io/Ingress", "shop", "networking.k8s.io/ingresses/front", map[string]any{
			"metadata": map[string]any{"name": "front"},
			"spec":     map[string]any{"rules": []any{map[string]any{"http": map[string]any{"paths": []any{map[string]any{"backend": map[string]any{"service": map[string]string{"name": "web"}}}}}}}}}),

		gkeAsset(t, "k8s.io/Pod", "ops", "pods/db-0", gkePod("db-0", "db", "StatefulSet", "", map[string]string{"app": "db"},
			"us-east1-docker.pkg.dev/acme-prod/apps/db@"+gkeDigestB)),
		gkeAsset(t, "k8s.io/Service", "ops", "services/db", map[string]any{
			"metadata": map[string]any{"name": "db"}, "spec": map[string]any{"type": "ClusterIP", "selector": map[string]string{"app": "db"}}}),

		gkeAsset(t, "k8s.io/Pod", "ops", "pods/migrate", gkePod("migrate", "migrate-1", "Job", "", nil,
			"us-east1-docker.pkg.dev/acme-prod/apps/api@"+gkeDigestA)),
		// A CronJob's run is the CronJob; a static pod's mirror is the static
		// pod; a custom controller's per-job objects are one workload.
		gkeAsset(t, "k8s.io/Pod", "ops", "pods/backup-29012345-q", gkePod("backup-29012345-q", "backup-29012345", "Job", "", nil,
			"us-east1-docker.pkg.dev/acme-prod/apps/api@"+gkeDigestA)),
		gkeAsset(t, "k8s.io/Pod", "kube-system", "pods/proxy-node-1", gkePod("proxy-node-1", "node-1", "Node", "", nil,
			"us-east1-docker.pkg.dev/acme-prod/apps/web@"+gkeDigestB)),
		gkeAsset(t, "k8s.io/Pod", "ci", "pods/runner-abcde", gkePod("runner-abcde", "set-x7k2p-runner-abcde", "EphemeralRunner", "", nil,
			"us-east1-docker.pkg.dev/acme-prod/apps/web@"+gkeDigestB)),
		gkeAsset(t, "k8s.io/Pod", "ci", "pods/runner-fghij", gkePod("runner-fghij", "set-x7k2p-runner-fghij", "EphemeralRunner", "", nil,
			"us-east1-docker.pkg.dev/acme-prod/apps/web@"+gkeDigestB)),
		// A pod still pulling its image (no digest yet) runs nothing known.
		gkeAsset(t, "k8s.io/Pod", "ops", "pods/pending", gkePod("pending", "", "", "", nil, "")),
		// Not a Kubernetes object.
		{Name: "//compute.googleapis.com/projects/acme-prod/zones/us-central1-a/instances/vm", AssetType: "compute.googleapis.com/Instance"},
	})

	got := map[string]struct {
		exposure domain.Exposure
		images   int
	}{}
	for _, w := range ws {
		got[w.Identifier()] = struct {
			exposure domain.Exposure
			images   int
		}{w.Exposure, len(w.Images)}
	}
	const c = "gke:acme-prod/us-central1/main/"
	want := map[string]struct {
		exposure domain.Exposure
		images   int
	}{
		c + "shop/Deployment/api":         {domain.ExposureInternet, 1}, // two pods, one build
		c + "shop/StatefulSet/web":        {domain.ExposureInternet, 1},
		c + "ops/StatefulSet/db":          {domain.ExposureInternal, 1},
		c + "ops/Job/migrate-1":           {domain.ExposureUnknown, 1},
		c + "ops/CronJob/backup":          {domain.ExposureUnknown, 1},
		c + "kube-system/StaticPod/proxy": {domain.ExposureUnknown, 1},
		c + "ci/EphemeralRunner/*":        {domain.ExposureUnknown, 1}, // two runs, one workload
	}
	if len(got) != len(want) {
		t.Fatalf("workloads = %v, want %v", got, want)
	}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("%s = %+v, want %+v", id, got[id], w)
		}
	}
	for _, w := range ws {
		if w.Name == "api" && (w.Images[0].Ref != "us-east1-docker.pkg.dev/acme-prod/apps/api" || w.Images[0].Digest != gkeDigestA ||
			w.ExposureReason != "behind LoadBalancer service api in gke:acme-prod/us-central1/main") {
			t.Errorf("api workload = %+v", w)
		}
	}
}
