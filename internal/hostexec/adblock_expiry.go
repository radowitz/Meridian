package hostexec

import (
	"bytes"
	"context"
	"os"
	"strconv"
	"time"

	"github.com/radowitz/meridian/internal/lists"
	"github.com/radowitz/meridian/internal/ordered"
)

// An old snapshot can be restored without the panel. Watch the installed
// manifest, never a proposed topology. This path has no provider download,
// file install, or permission to merge any pending panel change.
type expiryWatch struct {
	file     os.FileInfo
	manifest ordered.Manifest
	done     int64
}

func (w *expiryWatch) tick(path string, now time.Time, refresh func(int64) bool) {
	fi, err := os.Stat(path)
	if err != nil {
		*w = expiryWatch{}
		return
	}
	if w.file == nil || !os.SameFile(fi, w.file) || fi.Size() != w.file.Size() || !fi.ModTime().Equal(w.file.ModTime()) {
		b, err := os.ReadFile(path)
		if err != nil {
			return
		}
		*w = expiryWatch{file: fi}
		if !bytes.Contains(b, []byte("exclude-until-")) {
			return
		}
		if w.manifest, err = ordered.ParseManifest(b); err != nil {
			*w = expiryWatch{}
			return
		}
	}
	last := w.manifest.LastExpired(now)
	if last < w.done {
		w.done = 0
	}
	if last > w.done && refresh(last) {
		w.done = last
	}
}

func (a *Agent) RunExclusionExpiry(ctx context.Context) {
	manifest := a.ListsManifest
	if manifest == "" {
		manifest = lists.ManifestPath
	}
	var w expiryWatch
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		w.tick(manifest, time.Now(), func(at int64) bool {
			if d := a.dnsReloadStatus(); d != nil && d.Pending {
				return false
			}
			rep, code := a.UpdateLists(ctx, ListsRequest{RequestID: "expiry-" + strconv.FormatInt(at, 10), Policy: string(lists.PolicyAutomatic), Lists: []string{lists.KindRules}})
			if code != 200 || !rep.OK || rep.Partial || len(rep.Warnings) > 0 {
				return false
			}
			d := a.dnsReloadStatus()
			if d == nil || d.Pending {
				return false
			}
			current, err := dnsFilesDigest(a.listsDir())
			return err == nil && current == d.LoadedDigest
		})
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
