package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pvk689/bastio/internal/invoker"
)

func TestCompareSemver(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"0.2.0", "v0.2.0", 0},
		{"0.1.9", "v0.2.0", -1},
		{"0.2.1", "v0.2.0", 1},
		{"1.2.3", "1.2.3+build.5", 0},
		{"0.10.0", "0.9.9", 1},
		{"v1.2.3", "V1.2.3", 0},
		{"1.0.0-alpha", "1.0.0", -1},
		{"1.0.0", "1.0.0-rc.1", 1},
		{"1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"1.0.0-alpha.1", "1.0.0-alpha.beta", -1},
		{"1.0.0-beta.2", "1.0.0-beta.11", -1},
		{"1.0.0-rc.1", "1.0.0-beta.11", 1},
	} {
		a, ok := parseSemver(tc.a)
		if !ok {
			t.Fatalf("parseSemver(%q) failed", tc.a)
		}
		b, ok := parseSemver(tc.b)
		if !ok {
			t.Fatalf("parseSemver(%q) failed", tc.b)
		}
		if got := compareSemver(a, b); got != tc.want {
			t.Errorf("compare(%s, %s) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestParseSemverRejectsNonSemver(t *testing.T) {
	for _, raw := range []string{
		"", "v", "0.2", "1.2.3.4", "abc", "dev-abc123", "1.0.0-", "1.0.0-01..2", "1..0", "1.0.-1", "-1.0.0",
	} {
		if v, ok := parseSemver(raw); ok {
			t.Errorf("parseSemver(%q) = %v, want rejected", raw, v)
		}
	}
	// Build metadata is accepted and ignored when comparing versions.
	v, ok := parseSemver("v0.2.1+sha.abcdef")
	if !ok || v.String() != "0.2.1" {
		t.Fatalf("build metadata: %v %v", v, ok)
	}
}

func TestUpdateAssetName(t *testing.T) {
	for _, tc := range []struct {
		goos, goarch, want string
	}{
		{"linux", "amd64", "bastio-linux-amd64.tar.gz"},
		{"linux", "arm64", "bastio-linux-arm64.tar.gz"},
		{"darwin", "amd64", "bastio-darwin-amd64.tar.gz"},
		{"darwin", "arm64", "bastio-darwin-arm64.tar.gz"},
		{"windows", "amd64", "bastio-windows-amd64.tar.gz"},
		{"windows", "arm64", "bastio-windows-arm64.tar.gz"},
	} {
		got, err := updateAssetName(tc.goos, tc.goarch)
		if err != nil {
			t.Fatalf("updateAssetName(%s, %s): %v", tc.goos, tc.goarch, err)
		}
		if got != tc.want {
			t.Errorf("updateAssetName(%s, %s) = %q, want %q", tc.goos, tc.goarch, got, tc.want)
		}
	}
	for _, tc := range []struct{ goos, goarch string }{
		{"linux", "386"}, {"freebsd", "amd64"}, {"darwin", "riscv64"}, {"plan9", "amd64"},
	} {
		if _, err := updateAssetName(tc.goos, tc.goarch); err == nil || !strings.Contains(err.Error(), "does not support") {
			t.Errorf("updateAssetName(%s, %s) = %v, want unsupported error", tc.goos, tc.goarch, err)
		}
	}
}

// tarEntry describes one entry of a test archive.
type tarEntry struct {
	name     string
	body     []byte
	mode     int64
	typeflag byte
	linkname string
}

func tarGz(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Mode: e.mode, Typeflag: e.typeflag, Linkname: e.linkname}
		if hdr.Mode == 0 {
			hdr.Mode = 0644
		}
		if hdr.Typeflag == 0 {
			hdr.Typeflag = tar.TypeReg
		}
		if hdr.Typeflag == tar.TypeReg {
			hdr.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header %q: %v", e.name, err)
		}
		if hdr.Typeflag == tar.TypeReg {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatalf("write tar body %q: %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// releaseArchive is a realistic release tarball with extra files around the
// single binary the updater must extract.
func releaseArchive(t *testing.T, goos string, binary []byte) []byte {
	t.Helper()
	bin := "bastio"
	if goos == "windows" {
		bin = "bastio.exe"
	}
	return tarGz(t, []tarEntry{
		{name: "./", typeflag: tar.TypeDir},
		{name: "./bin/", typeflag: tar.TypeDir},
		{name: "./bin/" + bin, body: binary, mode: 0755},
		{name: "./install.sh", body: []byte("#!/bin/sh\nexit 0\n"), mode: 0755},
		{name: "./VERSION", body: []byte("v0.2.1\n")},
	})
}

type fakeRelease struct {
	*httptest.Server
	tag             string
	assetName       string
	archive         []byte
	sum             string
	redirect        bool
	missingChecksum bool
	assets          []releaseAsset

	mu       sync.Mutex
	requests []string
	agents   []string
}

func newFakeRelease(t *testing.T, tag, assetName string, archive []byte) *fakeRelease {
	t.Helper()
	f := &fakeRelease{
		tag:       tag,
		assetName: assetName,
		archive:   archive,
		sum:       fmt.Sprintf("%x", sha256.Sum256(archive)),
	}
	f.Server = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.Server.Close)
	return f
}

func (f *fakeRelease) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	f.agents = append(f.agents, r.UserAgent())
	f.mu.Unlock()
	switch {
	case r.URL.Path == "/releases/latest":
		assets := f.assets
		if assets == nil {
			assets = []releaseAsset{{Name: f.assetName, DownloadURL: f.URL + "/download/" + f.assetName}}
			if !f.missingChecksum {
				assets = append(assets, releaseAsset{
					Name:        f.assetName + ".sha256",
					DownloadURL: f.URL + "/download/" + f.assetName + ".sha256",
				})
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(releaseInfo{TagName: f.tag, Assets: assets})
	case strings.HasPrefix(r.URL.Path, "/download/"):
		name := strings.TrimPrefix(r.URL.Path, "/download/")
		if f.redirect {
			http.Redirect(w, r, f.URL+"/blob/"+name, http.StatusFound)
			return
		}
		f.writeAsset(w, name)
	case strings.HasPrefix(r.URL.Path, "/blob/"):
		f.writeAsset(w, strings.TrimPrefix(r.URL.Path, "/blob/"))
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeRelease) writeAsset(w http.ResponseWriter, name string) {
	switch name {
	case f.assetName:
		_, _ = w.Write(f.archive)
	case f.assetName + ".sha256":
		_, _ = fmt.Fprintf(w, "%s  %s\n", f.sum, name)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

func (f *fakeRelease) snapshot() (requests, agents []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...), append([]string(nil), f.agents...)
}

func platformAsset(t *testing.T) string {
	t.Helper()
	name, err := updateAssetName(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Skipf("test host %s/%s has no release asset", runtime.GOOS, runtime.GOARCH)
	}
	return name
}

func writeFileMode(t *testing.T, path string, body []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, body, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func newTestUpdater(f *fakeRelease, target, current string) *updater {
	return &updater{
		apiURL:    f.URL + "/releases/latest",
		current:   current,
		goos:      runtime.GOOS,
		goarch:    runtime.GOARCH,
		allowHTTP: true,
		execPath:  target,
	}
}

func TestUpdateFullFlow(t *testing.T) {
	asset := platformAsset(t)
	newBinary := []byte("#!/bin/sh\necho new-bastio\n")
	archive := releaseArchive(t, runtime.GOOS, newBinary)
	f := newFakeRelease(t, "v0.2.1", asset, archive)
	f.redirect = true

	dir := t.TempDir()
	target := filepath.Join(dir, "bastio")
	writeFileMode(t, target, []byte("old-binary"), 0750)

	u := newTestUpdater(f, target, "0.2.0")
	var progress bytes.Buffer
	res, err := u.run(context.Background(), false, &progress)
	if err != nil {
		t.Fatalf("update: %v (progress: %s)", err, progress.String())
	}
	if !res.Updated || res.UpToDate || !res.UpdateAvailable {
		t.Fatalf("result = %+v", res)
	}
	if res.Current != "0.2.0" || res.Latest != "0.2.1" || res.Tag != "v0.2.1" || res.Asset != asset || res.Path != target {
		t.Fatalf("result = %+v", res)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, newBinary) {
		t.Fatalf("binary was not replaced: %q", got)
	}
	fi, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if mode := fi.Mode().Perm(); mode != 0750 {
		t.Fatalf("mode = %o, want 0750 (the old mode must be preserved)", mode)
	}
	// No temp files next to the binary: the rename was the last step.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "bastio" {
		t.Fatalf("directory after update = %v", entries)
	}
	// Other archive members (install.sh, VERSION) were never written.
	if _, err := os.Stat(filepath.Join(dir, "install.sh")); !os.IsNotExist(err) {
		t.Fatalf("install.sh from the archive leaked next to the binary: %v", err)
	}

	requests, agents := f.snapshot()
	joined := strings.Join(requests, "\n")
	for _, want := range []string{
		"GET /releases/latest",
		"GET /download/" + asset,
		"GET /blob/" + asset, // the 302 redirect was followed
		"GET /download/" + asset + ".sha256",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing request %q in:\n%s", want, joined)
		}
	}
	for _, ua := range agents {
		if ua != "bastio/0.2.0" {
			t.Errorf("User-Agent = %q, want bastio/0.2.0", ua)
		}
	}
	if !strings.Contains(progress.String(), "Downloading") ||
		!strings.Contains(progress.String(), "Verified SHA-256") ||
		!strings.Contains(progress.String(), "Installing") {
		t.Errorf("progress = %q", progress.String())
	}
}

func TestUpdateCheckDownloadsNothing(t *testing.T) {
	asset := platformAsset(t)
	f := newFakeRelease(t, "v0.2.1", asset, releaseArchive(t, runtime.GOOS, []byte("new")))
	dir := t.TempDir()
	target := filepath.Join(dir, "bastio")
	writeFileMode(t, target, []byte("old-binary"), 0755)

	u := newTestUpdater(f, target, "0.2.0")
	res, err := u.run(context.Background(), true, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Check || !res.UpdateAvailable || res.Updated || res.Path != "" {
		t.Fatalf("result = %+v", res)
	}
	if res.Latest != "0.2.1" {
		t.Fatalf("latest = %q", res.Latest)
	}
	requests, _ := f.snapshot()
	if len(requests) != 1 || requests[0] != "GET /releases/latest" {
		t.Fatalf("--check made other requests: %v", requests)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "old-binary" {
		t.Fatalf("--check replaced the binary: %q", got)
	}
}

func TestUpdateAlreadyUpToDate(t *testing.T) {
	asset := platformAsset(t)
	for _, current := range []string{"0.2.0", "0.2.1", "0.3.0", "v0.2.0"} {
		t.Run(current, func(t *testing.T) {
			f := newFakeRelease(t, "v0.2.0", asset, releaseArchive(t, runtime.GOOS, []byte("new")))
			dir := t.TempDir()
			target := filepath.Join(dir, "bastio")
			writeFileMode(t, target, []byte("old-binary"), 0755)

			u := newTestUpdater(f, target, current)
			res, err := u.run(context.Background(), false, io.Discard)
			if err != nil {
				t.Fatalf("current %s: %v", current, err)
			}
			if !res.UpToDate || res.UpdateAvailable || res.Updated {
				t.Fatalf("current %s: result = %+v", current, res)
			}
			requests, _ := f.snapshot()
			if len(requests) != 1 {
				t.Fatalf("current %s: requests = %v", current, requests)
			}
			got, _ := os.ReadFile(target)
			if string(got) != "old-binary" {
				t.Fatalf("current %s: binary replaced: %q", current, got)
			}
		})
	}
}

func TestUpdateDevBuildAllowsUpdate(t *testing.T) {
	asset := platformAsset(t)
	f := newFakeRelease(t, "v0.2.1", asset, releaseArchive(t, runtime.GOOS, []byte("new-binary")))
	dir := t.TempDir()
	target := filepath.Join(dir, "bastio")
	writeFileMode(t, target, []byte("old-binary"), 0755)

	u := newTestUpdater(f, target, "dev-abc1234")
	res, err := u.run(context.Background(), false, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Updated {
		t.Fatalf("a non-semver build must be allowed to update: %+v", res)
	}
	if !strings.Contains(res.Note, "not a semantic version") {
		t.Fatalf("result must explain the dev build: %+v", res)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "new-binary" {
		t.Fatalf("binary = %q", got)
	}
}

func TestUpdateRejectsWrongChecksum(t *testing.T) {
	asset := platformAsset(t)
	f := newFakeRelease(t, "v0.2.1", asset, releaseArchive(t, runtime.GOOS, []byte("new-binary")))
	f.sum = strings.Repeat("ab", sha256.Size)
	dir := t.TempDir()
	target := filepath.Join(dir, "bastio")
	writeFileMode(t, target, []byte("old-binary"), 0755)

	u := newTestUpdater(f, target, "0.2.0")
	_, err := u.run(context.Background(), false, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("err = %v, want SHA-256 mismatch", err)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "old-binary" {
		t.Fatalf("a bad checksum replaced the binary: %q", got)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("leftover files after refused update: %v", entries)
	}
}

func TestUpdateRejectsMissingChecksumAsset(t *testing.T) {
	asset := platformAsset(t)
	f := newFakeRelease(t, "v0.2.1", asset, releaseArchive(t, runtime.GOOS, []byte("new-binary")))
	f.missingChecksum = true
	target := filepath.Join(t.TempDir(), "bastio")
	writeFileMode(t, target, []byte("old-binary"), 0755)

	u := newTestUpdater(f, target, "0.2.0")
	_, err := u.run(context.Background(), false, io.Discard)
	if err == nil || !strings.Contains(err.Error(), ".sha256") {
		t.Fatalf("err = %v, want a missing-checksum error", err)
	}
	requests, _ := f.snapshot()
	if len(requests) != 1 {
		t.Fatalf("downloaded despite a missing checksum: %v", requests)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "old-binary" {
		t.Fatalf("binary modified: %q", got)
	}
}

func TestUpdateRejectsMissingPlatformAsset(t *testing.T) {
	// The release exists, but this platform has no tarball: no update.
	f := newFakeRelease(t, "v0.2.1", platformAsset(t), releaseArchive(t, runtime.GOOS, []byte("x")))
	u := newTestUpdater(f, filepath.Join(t.TempDir(), "bastio"), "0.2.0")
	u.goos, u.goarch = "windows", "arm64"

	_, err := u.run(context.Background(), false, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "bastio-windows-arm64.tar.gz") {
		t.Fatalf("err = %v", err)
	}
	requests, _ := f.snapshot()
	if len(requests) != 1 {
		t.Fatalf("requests = %v", requests)
	}
}

func TestUpdateRejectsNonSemverReleaseTag(t *testing.T) {
	f := newFakeRelease(t, "nightly", platformAsset(t), releaseArchive(t, runtime.GOOS, []byte("x")))
	u := newTestUpdater(f, filepath.Join(t.TempDir(), "bastio"), "0.2.0")
	if _, err := u.run(context.Background(), false, io.Discard); err == nil ||
		!strings.Contains(err.Error(), "not a semantic version") {
		t.Fatalf("err = %v", err)
	}
}

func TestExtractBinarySafety(t *testing.T) {
	good := []tarEntry{{name: "./bin/bastio", body: []byte("binary"), mode: 0755}}
	with := func(prefix ...tarEntry) []tarEntry {
		return append(append([]tarEntry(nil), prefix...), good...)
	}
	for _, tc := range []struct {
		name    string
		entries []tarEntry
		limit   int64
		wantErr string
	}{
		{"absolute path", with(tarEntry{name: "/etc/passwd", body: []byte("x")}), maxExtractBytes, "unsafe path"},
		{"dot-slash absolute", with(tarEntry{name: ".//etc/passwd", body: []byte("x")}), maxExtractBytes, "unsafe path"},
		{"parent traversal", with(tarEntry{name: "../evil", body: []byte("x")}), maxExtractBytes, "unsafe path"},
		{"nested traversal", with(tarEntry{name: "bin/../../evil", body: []byte("x")}), maxExtractBytes, "unsafe path"},
		{"symlink", with(tarEntry{name: "bin/bastio", typeflag: tar.TypeSymlink, linkname: "/bin/sh"}), maxExtractBytes, "link entry"},
		{"hardlink", with(tarEntry{name: "bin/bastio", typeflag: tar.TypeLink, linkname: "/bin/sh"}), maxExtractBytes, "link entry"},
		{"fifo", with(tarEntry{name: "bin/fifo", typeflag: tar.TypeFifo}), maxExtractBytes, "unsupported entry"},
		{"backslash", with(tarEntry{name: `..\evil`, body: []byte("x")}), maxExtractBytes, "unsafe path"},
		{"missing binary", []tarEntry{{name: "bin/other", body: []byte("x")}}, maxExtractBytes, "does not contain"},
		{"duplicate binary", append(with(), good...), maxExtractBytes, "more than once"},
		{"entry over the cap", []tarEntry{{name: "bin/bastio", body: make([]byte, 32)}}, 10, "larger than"},
		{"archive over the cap", []tarEntry{
			{name: "a", body: make([]byte, 6)},
			{name: "bin/bastio", body: make([]byte, 6)},
		}, 10, "expands beyond"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			archivePath := filepath.Join(dir, "a.tar.gz")
			if err := os.WriteFile(archivePath, tarGz(t, tc.entries), 0600); err != nil {
				t.Fatal(err)
			}
			err := extractBinary(archivePath, "bin/bastio", filepath.Join(dir, "out"), tc.limit)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			if _, statErr := os.Stat(filepath.Join(dir, "out")); !os.IsNotExist(statErr) {
				t.Fatalf("an unsafe archive wrote an output file")
			}
		})
	}

	// A safe archive (both with and without "./") extracts exactly one file.
	for _, prefix := range []string{"", "./"} {
		dir := t.TempDir()
		archivePath := filepath.Join(dir, "a.tar.gz")
		body := []byte("the-new-binary")
		entries := []tarEntry{
			{name: prefix + "bin/", typeflag: tar.TypeDir},
			{name: prefix + "bin/bastio", body: body, mode: 0755},
			{name: prefix + "install.sh", body: []byte("#!/bin/sh\n")},
		}
		if err := os.WriteFile(archivePath, tarGz(t, entries), 0600); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(dir, "out")
		if err := extractBinary(archivePath, "bin/bastio", out, maxExtractBytes); err != nil {
			t.Fatalf("prefix %q: %v", prefix, err)
		}
		got, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, body) {
			t.Fatalf("prefix %q: extracted %q", prefix, got)
		}
		if _, err := os.Stat(filepath.Join(dir, "install.sh")); !os.IsNotExist(err) {
			t.Fatalf("prefix %q: extracted another archive member", prefix)
		}
	}
}

func TestUpdateUnwritableDirectory(t *testing.T) {
	asset := platformAsset(t)
	f := newFakeRelease(t, "v0.2.1", asset, releaseArchive(t, runtime.GOOS, []byte("new-binary")))
	dir := t.TempDir()
	target := filepath.Join(dir, "bastio")
	writeFileMode(t, target, []byte("old-binary"), 0755)
	readOnly := true
	if os.Geteuid() == 0 {
		// chmod cannot stop root; /proc is not writable even for root.
		if runtime.GOOS != "linux" {
			t.Skip("need a directory root cannot write to")
		}
		target = "/proc/self/bastio"
		readOnly = false
	} else if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })

	u := newTestUpdater(f, target, "0.2.0")
	_, err := u.run(context.Background(), false, io.Discard)
	if err == nil {
		t.Fatal("update into an unwritable directory succeeded")
	}
	for _, want := range []string{"hint:", "sudo", "reinstall"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
	if readOnly {
		got, readErr := os.ReadFile(target)
		if readErr != nil || string(got) != "old-binary" {
			t.Fatalf("binary changed: %q %v", got, readErr)
		}
	}
}

// A system-wide binary belongs to another user: `bastio update` must refuse
// with the exact sudo command before it downloads anything.
func TestUpdateSystemInstallHintBeforeDownload(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "bastio")
	writeFileMode(t, target, []byte("old-binary"), 0755)
	fi, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, ok := fileOwner(fi)
	fakeEUID := 1
	if ok && owner != fakeEUID {
		fakeEUID = owner + 1
	}
	old := updateEUID
	updateEUID = func() int { return fakeEUID }
	t.Cleanup(func() { updateEUID = old })

	f := newFakeRelease(t, "v0.2.1", platformAsset(t),
		releaseArchive(t, runtime.GOOS, []byte("new-binary")))
	u := newTestUpdater(f, target, "0.2.0")
	res, err := u.run(context.Background(), false, io.Discard)
	if err == nil {
		t.Fatal("update of a root-owned binary succeeded as an unprivileged user")
	}
	for _, want := range []string{"system-wide", "sudo bastio update"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
	if res.Updated {
		t.Errorf("result claims an update: %+v", res)
	}
	if requests, _ := f.snapshot(); len(requests) != 0 {
		t.Errorf("the preflight failure still reached the network: %v", requests)
	}
	if got, _ := os.ReadFile(target); string(got) != "old-binary" {
		t.Fatalf("binary changed to %q", got)
	}

	// --check only reads release metadata: the ownership check must not block
	// the user from asking whether an update exists.
	if _, err := u.run(context.Background(), true, io.Discard); err != nil {
		t.Fatalf("update --check was blocked: %v", err)
	}
}

// `sudo bastio update` replaces a system binary in place and keeps its owner
// and mode (root:root 0755). Skipped where chown is not available.
// Root replacing a binary owned by a normal user must not keep that ownership:
// the user would be able to swap the code root later runs through sudo. The
// replacement is forced to root:root 0755 and the change is reported.
func TestUpdateForcesRootOwnerForUserOwnedBinary(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chown needs root")
	}
	const userUID, userGID = 4242, 4242
	dir := t.TempDir()
	target := filepath.Join(dir, "bastio")
	writeFileMode(t, target, []byte("old-binary"), 0750)
	if err := os.Chown(target, userUID, userGID); err != nil {
		t.Fatal(err)
	}

	f := newFakeRelease(t, "v0.2.1", platformAsset(t),
		releaseArchive(t, runtime.GOOS, []byte("new-binary")))
	u := newTestUpdater(f, target, "0.2.0")
	res, err := u.run(context.Background(), false, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(target); string(got) != "new-binary" {
		t.Fatalf("binary = %q", got)
	}
	if mode := fi.Mode().Perm(); mode != 0755 {
		t.Errorf("mode = %04o, want 0755", mode)
	}
	if uid, gid, ok := fileOwner(fi); !ok || uid != 0 || gid != 0 {
		t.Errorf("owner = %d:%d (ok=%v), want 0:0", uid, gid, ok)
	}
	for _, want := range []string{"owned by uid 4242", "root:root 0755"} {
		if !strings.Contains(res.Note, want) {
			t.Errorf("note %q does not contain %q", res.Note, want)
		}
	}
}

// A genuine system binary keeps its owner and mode across `sudo bastio update`.
func TestUpdatePreservesRootOwnerAndMode(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chown needs root")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "bastio")
	writeFileMode(t, target, []byte("old-binary"), 0750)

	f := newFakeRelease(t, "v0.2.1", platformAsset(t),
		releaseArchive(t, runtime.GOOS, []byte("new-binary")))
	u := newTestUpdater(f, target, "0.2.0")
	res, err := u.run(context.Background(), false, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if mode := fi.Mode().Perm(); mode != 0750 {
		t.Errorf("mode = %04o, want 0750", mode)
	}
	if uid, gid, ok := fileOwner(fi); !ok || uid != 0 || gid != 0 {
		t.Errorf("owner = %d:%d (ok=%v), want 0:0", uid, gid, ok)
	}
	if res.Note != "" {
		t.Errorf("unexpected note for a root-owned binary: %q", res.Note)
	}
}

func TestUpdateRequiresHTTPS(t *testing.T) {
	// A plain-http API is refused before any request is made.
	hit := false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer ts.Close()
	u := defaultUpdater()
	u.apiURL = ts.URL + "/releases/latest"
	if _, err := u.latestRelease(context.Background()); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("plain-http API: err = %v", err)
	}
	if hit {
		t.Fatal("a plain-http request reached the server")
	}

	// Redirects are checked with the same rule: only https (or the injected
	// test exception) may be followed.
	client := u.httpClient(time.Second)
	httpReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/x", nil)
	httpsReq, _ := http.NewRequest(http.MethodGet, "https://example.com/x", nil)
	if err := client.CheckRedirect(httpReq, nil); err == nil {
		t.Fatal("redirect to http was allowed")
	}
	if err := client.CheckRedirect(httpsReq, nil); err != nil {
		t.Fatalf("redirect to https was refused: %v", err)
	}
	u.allowHTTP = true // tests only
	if err := client.CheckRedirect(httpReq, nil); err != nil {
		t.Fatalf("injected test server was refused: %v", err)
	}
}

func TestUpdateDownloadCap(t *testing.T) {
	asset := platformAsset(t)
	f := newFakeRelease(t, "v0.2.1", asset, releaseArchive(t, runtime.GOOS, bytes.Repeat([]byte("x"), 4096)))
	u := newTestUpdater(f, filepath.Join(t.TempDir(), "bastio"), "0.2.0")
	u.maxDownload = 10
	_, err := u.run(context.Background(), false, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("err = %v, want a size-limit error", err)
	}
}

// runUpdateCommand executes the real Cobra command tree in-process, against the
// fake release, and returns stdout/stderr.
func runUpdateCommand(t *testing.T, f *fakeRelease, target, current string, args ...string) (string, string, error) {
	t.Helper()
	// A root shell may itself have been started through sudo. The update tests
	// exercise the caller's own user unless they inject an euid explicitly.
	t.Setenv("SUDO_USER", "")
	t.Setenv("SUDO_UID", "")
	t.Setenv("SUDO_GID", "")
	invoker.Reset()
	t.Cleanup(invoker.Reset)
	oldFactory := newUpdater
	oldJSON := jsonOutput
	newUpdater = func() *updater { return newTestUpdater(f, target, current) }
	t.Cleanup(func() {
		newUpdater = oldFactory
		jsonOutput = oldJSON
	})
	root := newRootCmd()
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs(args)
	err := root.Execute()
	return stdout.String(), stderr.String(), err
}

func TestUpdateCommandJSONStdoutOnly(t *testing.T) {
	asset := platformAsset(t)
	f := newFakeRelease(t, "v0.2.1", asset, releaseArchive(t, runtime.GOOS, []byte("new-binary")))
	target := filepath.Join(t.TempDir(), "bastio")
	writeFileMode(t, target, []byte("old-binary"), 0755)

	stdout, stderr, err := runUpdateCommand(t, f, target, "0.2.0", "update", "--json")
	if err != nil {
		t.Fatalf("update --json: %v (stderr: %s)", err, stderr)
	}
	dec := json.NewDecoder(strings.NewReader(stdout))
	var res updateResult
	if err := dec.Decode(&res); err != nil {
		t.Fatalf("stdout is not JSON: %q (%v)", stdout, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		t.Fatalf("stdout contains more than one JSON value: %q", stdout)
	}
	if !res.Updated || res.Path != target || res.Latest != "0.2.1" {
		t.Fatalf("result = %+v", res)
	}
	if strings.Contains(stdout, "Downloading") || strings.Contains(stdout, "Updated bastio") {
		t.Fatalf("progress leaked to stdout: %q", stdout)
	}
	if !strings.Contains(stderr, "Downloading") || !strings.Contains(stderr, "Installing") {
		t.Fatalf("progress missing from stderr: %q", stderr)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "new-binary" {
		t.Fatalf("binary = %q", got)
	}
}

func TestUpdateCommandCheckTextOutput(t *testing.T) {
	asset := platformAsset(t)
	f := newFakeRelease(t, "v0.2.1", asset, releaseArchive(t, runtime.GOOS, []byte("new-binary")))
	target := filepath.Join(t.TempDir(), "bastio")
	writeFileMode(t, target, []byte("old-binary"), 0755)

	stdout, stderr, err := runUpdateCommand(t, f, target, "0.2.0", "update", "--check")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "Update available: 0.2.0 -> 0.2.1") {
		t.Fatalf("stdout = %q", stdout)
	}
	if strings.Contains(stdout, "Downloading") {
		t.Fatalf("--check printed download progress on stdout: %q", stdout)
	}
	if !strings.Contains(stderr, "Checking the latest Bastio release") {
		t.Fatalf("stderr = %q", stderr)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "old-binary" {
		t.Fatalf("--check replaced the binary: %q", got)
	}

	// A dev build is reported as updateable and explains itself.
	stdout, _, err = runUpdateCommand(t, f, target, "dev-abc", "update", "--check")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "Update available: dev-abc -> 0.2.1") ||
		!strings.Contains(stdout, "not a semantic version") {
		t.Fatalf("dev build output = %q", stdout)
	}
}

// The update path must never touch state.json or the keychain: it only
// replaces the binary.
func TestUpdateLeavesLocalStateAlone(t *testing.T) {
	cfg := cliEnv(t)
	f := newFakeRelease(t, "v0.2.1", platformAsset(t), releaseArchive(t, runtime.GOOS, []byte("new-binary")))
	target := filepath.Join(t.TempDir(), "bastio")
	writeFileMode(t, target, []byte("old-binary"), 0755)
	if err := os.MkdirAll(cfg, 0700); err != nil {
		t.Fatal(err)
	}
	stateBody := []byte(`{"access_token":"keep-me","connected":true}`)
	stateFile := filepath.Join(cfg, "state.json")
	writeFileMode(t, stateFile, stateBody, 0600)

	if _, err := newTestUpdater(f, target, "0.2.0").run(context.Background(), false, io.Discard); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, stateBody) {
		t.Fatalf("state.json changed: %q", got)
	}
	entries, err := os.ReadDir(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "state.json" {
		t.Fatalf("update wrote into the config directory: %v", entries)
	}
}

// End-to-end: the real command runs from a copied executable, replaces that
// very file with the release payload, and the result is executable.
func TestUpdateEndToEndCopiedBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the child process replaces its own running file; covered by the rename-aside unit path")
	}
	if os.Getenv("BASTIO_UPDATE_E2E_CHILD") == "1" {
		u := &updater{
			apiURL:    os.Getenv("BASTIO_UPDATE_E2E_API"),
			current:   "0.2.0",
			goos:      runtime.GOOS,
			goarch:    runtime.GOARCH,
			allowHTTP: true,
		}
		newUpdater = func() *updater { return u }
		root := newRootCmd()
		root.SetArgs([]string{"update", "--json"})
		root.SetOut(os.Stdout)
		root.SetErr(os.Stderr)
		if err := root.Execute(); err != nil {
			fmt.Fprintln(os.Stderr, "child update:", err)
			os.Exit(3)
		}
		os.Exit(0)
	}

	payload := []byte("#!/bin/sh\necho updated-by-bastio\n")
	f := newFakeRelease(t, "v0.2.1", platformAsset(t), releaseArchive(t, runtime.GOOS, payload))
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	selfBody, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	copyPath := filepath.Join(dir, "bastio")
	writeFileMode(t, copyPath, selfBody, 0755)

	cmd := exec.Command(copyPath, "-test.run=^TestUpdateEndToEndCopiedBinary$")
	cmd.Env = append(os.Environ(),
		"BASTIO_UPDATE_E2E_CHILD=1",
		"BASTIO_UPDATE_E2E_API="+f.URL+"/releases/latest",
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("child: %v\nstdout: %s\nstderr: %s", err, stdout.String(), stderr.String())
	}
	var res updateResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("child stdout is not one JSON object: %q (%v)", stdout.String(), err)
	}
	if !res.Updated || res.Path != copyPath {
		t.Fatalf("result = %+v", res)
	}
	got, err := os.ReadFile(copyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("copied binary was not replaced: %q", got)
	}
	fi, err := os.Stat(copyPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0755 {
		t.Fatalf("mode = %o, want 0755", fi.Mode().Perm())
	}
	out, err := exec.Command(copyPath).Output()
	if err != nil {
		t.Fatalf("the updated file is not runnable: %v", err)
	}
	if strings.TrimSpace(string(out)) != "updated-by-bastio" {
		t.Fatalf("updated file output = %q", out)
	}
}
