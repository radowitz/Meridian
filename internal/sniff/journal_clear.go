package sniff

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const journalClearMarker = "clear-before"

// JournalClearResidual counts files that a clear could not delete.
type JournalClearResidual struct {
	Segments int   `json:"segments"`
	Records  int   `json:"records"`
	Bytes    int64 `json:"bytes"`
	Unknown  bool  `json:"unknown,omitempty"`

	sizeUnknown bool
}

type journalClearResult struct {
	cleared  int
	residual JournalClearResidual
	problem  string
}

func (r journalClearResult) failure() string {
	residue := ""
	switch {
	case r.residual.Unknown:
		residue = fmt.Sprintf("还有 %d 个日志分段未删除，部分大小或记录数无法读取", r.residual.Segments)
	case r.residual.Segments != 0:
		residue = fmt.Sprintf("还有 %d 个日志分段未删除（%d 条记录，%d 字节）",
			r.residual.Segments, r.residual.Records, r.residual.Bytes)
	}
	if r.problem != "" && residue != "" {
		return r.problem + "。" + residue
	}
	return r.problem + residue
}

// Clear returns the number of records actually deleted. The status handler
// uses clear to also report failures.
func (j *Journal) Clear() int {
	return j.clear().cleared
}

func (j *Journal) clear() journalClearResult {
	j.mu.Lock()
	defer j.mu.Unlock()
	files, err := j.clearFiles()
	if err != nil {
		return journalClearResult{problem: "日志目录无法读取"}
	}
	before := j.nextID
	for _, file := range files {
		if file.first == ^uint64(0) {
			return journalClearResult{problem: "无法分配清理后的日志编号"}
		}
		before = max(before, file.first+1)
	}
	known := make(map[string]*segment, len(j.segs))
	for _, sg := range j.segs {
		known[sg.path] = sg
	}
	if len(files) != 0 {
		// Publish the boundary before removing anything. A restart can
		// then recognize a file whose removal failed or was interrupted.
		published, err := j.saveClearBoundary(before)
		if err != nil {
			result := journalClearResult{problem: "无法写入日志清理标记"}
			for _, file := range files {
				result.residual.add(j.measureClearFile(file, known[file.path]))
			}
			if published {
				// Rename succeeded, so future writes use the new boundary.
				// Keep the files until a durable clear can be retried.
				j.retireClearQueue(before)
				j.clearResidual = &result.residual
				result.problem = "无法同步日志清理标记"
			}
			return result
		}
	}
	j.retireClearQueue(before)
	return j.removeClearFiles(files, known)
}

func (j *Journal) retireClearQueue(before uint64) {
	q := j.queue.Swap(newJournalQueue(j.cfg.Queue))
	close(q.retired)
	j.cancelSync()
	if j.f != nil {
		_ = j.f.Close()
		j.f = nil
	}
	j.segs = nil
	j.nextID = before
	now := j.now()
	j.cleared = &now
	j.unclean = nil
	j.notifyChange()
}

type clearFile struct {
	path  string
	first uint64
}

func segmentFirst(name string) (uint64, error) {
	return strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(name, journalSegPrefix), journalSegSuffix), 10, 64)
}

func (j *Journal) clearFiles() ([]clearFile, error) {
	entries, err := os.ReadDir(j.cfg.Dir)
	if err != nil {
		return nil, err
	}
	var files []clearFile
	for _, entry := range entries {
		if !segNameRe.MatchString(entry.Name()) {
			continue
		}
		first, err := segmentFirst(entry.Name())
		if err != nil {
			return nil, err
		}
		files = append(files, clearFile{path: filepath.Join(j.cfg.Dir, entry.Name()), first: first})
	}
	return files, nil
}

func (j *Journal) measureClearFile(file clearFile, known *segment) JournalClearResidual {
	r := JournalClearResidual{Segments: 1}
	fi, err := os.Lstat(file.path)
	if err != nil {
		r.Unknown = true
		r.sizeUnknown = true
		return r
	}
	if !fi.Mode().IsRegular() {
		return r
	}
	r.Bytes = fi.Size()
	if known != nil && known.size != r.Bytes {
		known = nil
	}
	if known == nil && r.Bytes <= j.cfg.MaxBytes {
		known, _, _ = scanSegment(file.path, false)
	}
	if known == nil {
		r.Unknown = true
	} else {
		r.Records = known.count
	}
	return r
}

func (r *JournalClearResidual) add(file JournalClearResidual) {
	r.Segments += file.Segments
	r.Records += file.Records
	r.Bytes += file.Bytes
	r.Unknown = r.Unknown || file.Unknown
	r.sizeUnknown = r.sizeUnknown || file.sizeUnknown
}

func (j *Journal) removeClearFiles(files []clearFile, known map[string]*segment) journalClearResult {
	var result journalClearResult
	remove := j.cfg.clearRemove
	if remove == nil {
		remove = os.Remove
	}
	for _, file := range files {
		info := j.measureClearFile(file, known[file.path])
		if err := remove(file.path); err == nil {
			result.cleared += info.Records
		} else if !os.IsNotExist(err) {
			result.residual.add(info)
		}
	}
	j.clearResidual = nil
	if result.residual.Segments != 0 {
		j.clearResidual = &result.residual
		return result
	}
	// Persist the removals before removing their recovery boundary.
	if err := syncClearDir(j.cfg.Dir); err != nil {
		result.problem = "无法同步日志目录，清理可能尚未持久化"
	} else if err := os.Remove(filepath.Join(j.cfg.Dir, journalClearMarker)); err != nil && !os.IsNotExist(err) {
		result.problem = "无法移除日志清理标记"
	}
	return result
}

func (j *Journal) saveClearBoundary(before uint64) (published bool, err error) {
	f, err := os.CreateTemp(j.cfg.Dir, "clear-*.tmp")
	if err != nil {
		return false, err
	}
	defer os.Remove(f.Name())
	_, writeErr := f.WriteString(strconv.FormatUint(before, 10))
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return false, err
	}
	if err := os.Rename(f.Name(), filepath.Join(j.cfg.Dir, journalClearMarker)); err != nil {
		return false, err
	}
	return true, syncClearDir(j.cfg.Dir)
}

func syncClearDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

func (j *Journal) recoverClear() (uint64, error) {
	f, err := os.OpenFile(filepath.Join(j.cfg.Dir, journalClearMarker), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return 0, errors.New("invalid journal clear marker")
	}
	b, err := io.ReadAll(io.LimitReader(f, 21))
	_ = f.Close()
	if err != nil {
		return 0, err
	}
	before, err := strconv.ParseUint(string(b), 10, 64)
	if err != nil || before == 0 {
		return 0, errors.New("invalid journal clear marker")
	}
	files, err := j.clearFiles()
	if err != nil {
		return 0, err
	}
	old := files[:0]
	for _, file := range files {
		if file.first < before {
			old = append(old, file)
		}
	}
	result := j.removeClearFiles(old, nil)
	if !j.cfg.RecordNames && result.residual.Segments != 0 {
		// Hidden records are still on disk. Apply the same privacy rule as
		// for visible segments, without ever adding these to j.segs. Keep
		// the clear marker until a later retry actually removes every file.
		var left JournalClearResidual
		for _, file := range old {
			fi, err := os.Lstat(file.path)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil || !fi.Mode().IsRegular() || fi.Size() > j.cfg.MaxBytes {
				return 0, fmt.Errorf("cannot verify cleared segment %s", filepath.Base(file.path))
			}
			n, err := j.rewriteWithoutNames(&segment{path: file.path})
			if err != nil {
				return 0, fmt.Errorf("remove names from cleared segment: %w", err)
			}
			j.purged += n
			left.add(j.measureClearFile(file, nil))
		}
		if err := syncClearDir(j.cfg.Dir); err != nil {
			return 0, err
		}
		j.clearResidual = &left
	}
	return before, nil
}
