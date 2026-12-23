package api

import (
	"crypto/sha256"
	"encoding/json"
	"maps"
	"strings"
	"sync"

	"github.com/radowitz/meridian/internal/apply"
	"github.com/radowitz/meridian/internal/compile"
	"github.com/radowitz/meridian/internal/credentials"
	"github.com/radowitz/meridian/internal/model"
	"github.com/radowitz/meridian/internal/validate"
	"github.com/radowitz/meridian/internal/verify"
)

// GET /status, GET /provision/state and GET /leakcheck share this single
// immutable projection. Writes always build their own bundles.
type statusCompileCache struct {
	mu   sync.Mutex
	last *statusCompilation
}

type statusCompilation struct {
	key              [32]byte
	wssKey           [32]byte
	dnsIDs, socksIDs []string
	dns              map[string]int
	socks            map[string]credentials.SOCKSVersion

	canonical [32]byte
	gateway   apply.Manifest
	nodes     map[string]plannedNode
	endpoints []validate.EndpointAccess
	leakItems []verify.Item
}

// MeshHost is deliberately excluded from stored topology JSON. Include it
// by node position, after applying current host detections and ownership.
// ECHPublicNames uses omitempty but nil means defaults and [] means none.
func statusCompileKey(t model.Topology, dec map[string]string) ([32]byte, error) {
	hosts := make([]*model.NodeMeshHost, len(t.Nodes))
	for i, n := range t.Nodes {
		hosts[i] = n.MeshHost
	}
	return statusCompileDigest(struct {
		Topology  model.Topology
		Hosts     []*model.NodeMeshHost
		Decisions map[string]string
		ECH       []string
	}{t, hosts, dec, t.Settings.Sniff.EffectiveECHPublicNames()})
}

func statusCompileDigest(v any) ([32]byte, error) {
	data, err := json.Marshal(v)
	return sha256.Sum256(data), err
}

func (s *Server) statusVersions(dnsIDs, socksIDs []string) (map[string]int, map[string]credentials.SOCKSVersion) {
	if len(dnsIDs)+len(socksIDs) == 0 {
		return nil, nil
	}
	cs, err := s.credStore()
	if err != nil {
		return nil, nil
	}
	return cs.DNSAccountVersions(dnsIDs), cs.SOCKSVersions(socksIDs)
}

// IDs parsed from rendered files can share the backing string of the file.
// Detach them before publishing the summary so it never retains file bodies.
func detachStatusIDs(ids []string) []string {
	for i, id := range ids {
		ids[i] = strings.Clone(id)
	}
	return ids
}

func detachStatusVersions(versions map[string]int) map[string]int {
	if versions == nil {
		return nil
	}
	out := make(map[string]int, len(versions))
	for id, version := range versions {
		out[strings.Clone(id)] = version
	}
	return out
}

func (s *Server) compileStatus(t model.Topology) (*statusCompilation, error) {
	cache := &s.statusCache
	cache.mu.Lock()
	defer cache.mu.Unlock()
	dec := s.unlockDecisions(t)
	effective := s.overlayHostMesh(t)
	key, keyErr := statusCompileKey(effective, dec)
	var wss model.WSSState
	var ends []model.WSSEnd
	var wssKey [32]byte
	var wssKeyErr error
	prev := cache.last
	sameInput := prev != nil && keyErr == nil && prev.key == key
	if sameInput {
		wss, ends = s.compileWSSState(effective)
		wssKey, wssKeyErr = statusCompileDigest(wss)
		if wssKeyErr == nil && prev.wssKey == wssKey {
			dns, socks := s.statusVersions(prev.dnsIDs, prev.socksIDs)
			if maps.Equal(prev.dns, dns) && maps.Equal(prev.socks, socks) {
				return prev, nil
			}
		}
	}
	cache.last = nil
	b, err := compile.CompileWithDecisions(effective, dec)
	if err != nil {
		return &statusCompilation{}, err
	}
	if !sameInput {
		wss, ends = s.compileWSSState(effective)
		wssKey, wssKeyErr = statusCompileDigest(wss)
	}
	b, _ = compile.ResolveWSSForEnds(b, wss, ends)
	// Remember missing and untracked IDs too. Stamp exactly the snapshots
	// we compare on subsequent polls, even when a rotation races this build.
	c := &statusCompilation{
		key: key, wssKey: wssKey,
		dnsIDs:   detachStatusIDs(dnsAccountIDsOf(b.Files)),
		socksIDs: detachStatusIDs(socksCredsOf(b.Files)),
	}
	c.dns, c.socks = s.statusVersions(c.dnsIDs, c.socksIDs)
	if len(c.dns) > 0 {
		b = withDNSAccountVersions(b, c.dns)
	}
	b = withTrackedSOCKS(b, trackedSOCKS(c.socks))
	c.nodes = plannedNodes(effective, b)
	for id, node := range c.nodes {
		node.dns = detachStatusVersions(node.dns)
		node.socks = detachStatusVersions(node.socks)
		node.socksIDs = detachStatusIDs(node.socksIDs)
		c.nodes[id] = node
	}
	c.endpoints = b.EndpointAccess
	// Keep the checklist's original inputs: stored topology and final files.
	c.leakItems = verify.CheckBundle(t, b.Files)
	c.canonical = sha256.Sum256([]byte(b.Canonical()))
	// Same root-relative paths and derivation as apply.InstalledDiff.
	local := map[string]string{}
	for path, body := range b.Files {
		if p, ok := strings.CutPrefix(path, "nodes/"+localNodeID+"/"); ok {
			local[p] = body
		}
	}
	c.gateway, err = apply.DeriveManifest(localNodeID, local, 0, "")
	if err != nil {
		// As with InstalledDiff, a failed derivation cannot prove in_sync.
		c.gateway = apply.Manifest{}
	} else if keyErr == nil && wssKeyErr == nil {
		cache.last = c
	}
	return c, nil
}

func (c *statusCompilation) installState(ap apply.Applier, inst apply.Manifest, err error) statusInstall {
	return compareInstall(ap, inst, err, func(applied string) bool {
		return sha256.Sum256([]byte(applied)) == c.canonical
	}, func() bool {
		d := apply.DiffManifests(inst, c.gateway)
		return d.Empty()
	})
}
