package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// bastio update downloads the release asset published for this OS/CPU from
// GitHub, verifies its published SHA-256 and atomically replaces the running
// binary. It never touches state.json, tokens or the keychain: only the
// executable file is replaced.
const (
	// latestReleaseAPI is public and needs no token. It is a constant on
	// purpose: there is no environment variable or flag that can point the
	// real command at another host (tests inject a fake via newUpdater).
	latestReleaseAPI = "https://api.github.com/repos/pvk689/bastio/releases/latest"
	releasesPage     = "https://github.com/pvk689/bastio/releases/latest"

	// Bounds for everything read from the network. The release tarball is a
	// few megabytes; 200 MiB matches the installer and stops a hostile or
	// broken response from filling the disk.
	maxReleaseJSON   = 1 << 20
	maxChecksumBytes = 64 << 10
	maxDownloadBytes = 200 << 20
	maxExtractBytes  = 200 << 20

	apiTimeout      = 30 * time.Second
	downloadTimeout = 10 * time.Minute
)

// defaultUpdater builds the production updater. Tests replace newUpdater to
// point at a fake release server and a copy of the binary; no runtime input
// (flag, env, config file) can redirect the installed command.
func defaultUpdater() *updater {
	return &updater{
		apiURL:  latestReleaseAPI,
		current: clientVersion,
		goos:    runtime.GOOS,
		goarch:  runtime.GOARCH,
	}
}

var newUpdater = defaultUpdater

// semver is the subset of semantic versioning needed to compare the build
// with a release tag: major.minor.patch plus dot-separated prerelease
// identifiers. Build metadata (+sha) is accepted and ignored.
type semver struct {
	major, minor, patch int64
	pre                 []string
}

func (v semver) String() string {
	s := fmt.Sprintf("%d.%d.%d", v.major, v.minor, v.patch)
	if len(v.pre) > 0 {
		s += "-" + strings.Join(v.pre, ".")
	}
	return s
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func validPrereleaseID(id string) bool {
	if id == "" {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' {
			continue
		}
		return false
	}
	return true
}

// parseSemver accepts a leading "v" (release tags are vX.Y.Z) and an optional
// build-metadata suffix. Anything else is not a semantic version.
func parseSemver(raw string) (semver, bool) {
	s := strings.TrimSpace(raw)
	if s != "" && (s[0] == 'v' || s[0] == 'V') {
		s = s[1:]
	}
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	var out semver
	core := s
	if i := strings.IndexByte(s, '-'); i >= 0 {
		core = s[:i]
		out.pre = strings.Split(s[i+1:], ".")
		for _, id := range out.pre {
			if !validPrereleaseID(id) {
				return semver{}, false
			}
		}
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return semver{}, false
	}
	nums := make([]int64, 3)
	for i, p := range parts {
		if !isDigits(p) {
			return semver{}, false
		}
		n, err := strconv.ParseInt(p, 10, 64)
		if err != nil {
			return semver{}, false
		}
		nums[i] = n
	}
	out.major, out.minor, out.patch = nums[0], nums[1], nums[2]
	return out, true
}

func cmpInt64(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

func comparePrereleaseID(a, b string) int {
	an, bn := isDigits(a), isDigits(b)
	switch {
	case an && bn:
		// Numeric identifiers have no leading zeros in valid semver, but be
		// lenient: strip them so "01" still compares as 1.
		a = strings.TrimLeft(a, "0")
		b = strings.TrimLeft(b, "0")
		if a == "" {
			a = "0"
		}
		if b == "" {
			b = "0"
		}
		if len(a) != len(b) {
			return cmpInt64(int64(len(a)), int64(len(b)))
		}
		return strings.Compare(a, b)
	case an:
		// Numeric identifiers sort before alphanumeric ones.
		return -1
	case bn:
		return 1
	default:
		return strings.Compare(a, b)
	}
}

// compareSemver implements semver precedence: a negative result means a < b.
// A release without a prerelease wins over any prerelease of the same core.
func compareSemver(a, b semver) int {
	if c := cmpInt64(a.major, b.major); c != 0 {
		return c
	}
	if c := cmpInt64(a.minor, b.minor); c != 0 {
		return c
	}
	if c := cmpInt64(a.patch, b.patch); c != 0 {
		return c
	}
	switch {
	case len(a.pre) == 0 && len(b.pre) == 0:
		return 0
	case len(a.pre) == 0:
		return 1
	case len(b.pre) == 0:
		return -1
	}
	for i := 0; i < len(a.pre) && i < len(b.pre); i++ {
		if c := comparePrereleaseID(a.pre[i], b.pre[i]); c != 0 {
			return c
		}
	}
	return cmpInt64(int64(len(a.pre)), int64(len(b.pre)))
}

// updateAssetName maps the current platform to the release asset published by
// .github/workflows/release.yml (bastio-<os>-<arch>.tar.gz).
func updateAssetName(goos, goarch string) (string, error) {
	known := false
	switch goos {
	case "linux", "darwin", "windows":
		known = true
	}
	switch goarch {
	case "amd64", "arm64":
	default:
		known = false
	}
	if !known {
		return "", fmt.Errorf("bastio update does not support %s/%s\nhint: releases publish linux, darwin and windows builds for amd64 and arm64; reinstall manually from %s", goos, goarch, releasesPage)
	}
	return fmt.Sprintf("bastio-%s-%s.tar.gz", goos, goarch), nil
}

// updateBinaryEntry is the only path bastio update ever extracts.
func updateBinaryEntry(goos string) string {
	if goos == "windows" {
		return "bin/bastio.exe"
	}
	return "bin/bastio"
}

type releaseAsset struct {
	Name        string `json:"name"`
	DownloadURL string `json:"browser_download_url"`
}

type releaseInfo struct {
	TagName string         `json:"tag_name"`
	Assets  []releaseAsset `json:"assets"`
}

// updateResult is the single JSON object printed by `bastio update --json`.
type updateResult struct {
	Current         string `json:"current"`
	Latest          string `json:"latest"`
	Tag             string `json:"tag"`
	Asset           string `json:"asset,omitempty"`
	Path            string `json:"path,omitempty"`
	OldPath         string `json:"old_path,omitempty"`
	UpToDate        bool   `json:"up_to_date"`
	UpdateAvailable bool   `json:"update_available"`
	Updated         bool   `json:"updated"`
	Check           bool   `json:"check"`
	Note            string `json:"note,omitempty"`
}

type updater struct {
	apiURL   string
	current  string
	goos     string
	goarch   string
	execPath string // tests: the copied binary; empty = the running executable
	// allowHTTP is only ever set by tests, which serve a fake release over
	// httptest's plain HTTP. The real command always requires https.
	allowHTTP bool

	maxDownload int64
	maxExtract  int64
}

func (u *updater) version() string {
	if u.current == "" {
		return "dev"
	}
	return u.current
}

func (u *updater) userAgent() string { return "bastio/" + u.version() }

func (u *updater) downloadLimit() int64 {
	if u.maxDownload > 0 {
		return u.maxDownload
	}
	return maxDownloadBytes
}

func (u *updater) extractLimit() int64 {
	if u.maxExtract > 0 {
		return u.maxExtract
	}
	return maxExtractBytes
}

// allowURL is the single place that decides whether a URL may be fetched.
// https is always required; plain http exists only for the injected test
// server. Redirects are checked against the same rule, so a GitHub redirect
// to http:// can never sneak in.
func (u *updater) allowURL(p *url.URL) bool {
	if p == nil || p.Host == "" {
		return false
	}
	if p.Scheme == "https" {
		return true
	}
	return u.allowHTTP && p.Scheme == "http"
}

func (u *updater) checkURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid update URL %q: %w", raw, err)
	}
	if u.allowURL(parsed) {
		return nil
	}
	return fmt.Errorf("refusing to fetch %q: bastio update only uses https://", raw)
}

func (u *updater) httpClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		// The API client (pkg/client) keeps its "never follow redirects"
		// policy for bearer-token requests. This dedicated client must follow
		// GitHub's asset redirects, but only to another https URL.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("stopped after %d redirects", len(via))
			}
			if u.allowURL(req.URL) {
				return nil
			}
			return fmt.Errorf("refusing to follow a redirect to %q: only https:// is allowed", req.URL.Scheme+"://"+req.URL.Host)
		},
	}
}

func (u *updater) latestRelease(ctx context.Context) (releaseInfo, error) {
	var rel releaseInfo
	if err := u.checkURL(u.apiURL); err != nil {
		return rel, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.apiURL, nil)
	if err != nil {
		return rel, err
	}
	req.Header.Set("User-Agent", u.userAgent())
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	resp, err := u.httpClient(apiTimeout).Do(req)
	if err != nil {
		return rel, fmt.Errorf("check the latest release: %w\nhint: check the network connection (or proxy) and retry", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReleaseJSON+1))
	if err != nil {
		return rel, fmt.Errorf("read the release response: %w", err)
	}
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		return rel, fmt.Errorf("GitHub API returned HTTP %d (rate limit or access denied); try again later", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return rel, fmt.Errorf("GitHub API returned HTTP %d for %s", resp.StatusCode, u.apiURL)
	}
	if len(raw) > maxReleaseJSON {
		return rel, fmt.Errorf("release response is larger than %d bytes; refusing", maxReleaseJSON)
	}
	if err := json.Unmarshal(raw, &rel); err != nil {
		return rel, fmt.Errorf("parse the release response: %w", err)
	}
	if rel.TagName == "" {
		return rel, fmt.Errorf("the release response has no tag_name; refusing to update")
	}
	return rel, nil
}

func (u *updater) targetPath() (string, error) {
	if u.execPath != "" {
		return u.execPath, nil
	}
	p, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate the running bastio binary: %w", err)
	}
	// Replace the real file when the command was started through a symlink:
	// renaming over the symlink would leave the old target in use.
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		p = resolved
	}
	if !filepath.IsAbs(p) {
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
	}
	return p, nil
}

// updateEUID is injectable so the root-owned-binary hint can be tested even
// on a root build host.
var updateEUID = os.Geteuid

// checkUpdateTarget fails before any download when the running binary belongs
// to another user (a system-wide install in /usr/local/bin). The hint names
// the exact command that works; the error is not a permission error from the
// middle of the install.
func checkUpdateTarget(target string, euid int) error {
	fi, err := os.Stat(target)
	switch {
	case err == nil:
		if euid == 0 {
			return nil
		}
		if uid, _, ok := fileOwner(fi); ok && uid != euid {
			return fmt.Errorf("bastio is installed system-wide at %s (owned by uid %d); replacing it needs root\nhint: run 'sudo bastio update'", target, uid)
		}
	case os.IsNotExist(err):
		// The binary is gone (or a test targets a new path). Only the parent
		// directory can decide whether the replacement can be written.
		if euid == 0 {
			return nil
		}
	default:
		return fmt.Errorf("locate the running bastio binary at %s: %w\nhint: reinstall it with the install-client.sh release asset or move it to a writable directory", target, err)
	}
	dir := filepath.Dir(target)
	probe, err := os.CreateTemp(dir, ".bastio-write-*")
	if err != nil {
		return fmt.Errorf("cannot write to %s: %w\nhint: the install directory is not writable; rerun 'sudo bastio update' or reinstall manually from %s", dir, err, releasesPage)
	}
	_ = probe.Close()
	_ = os.Remove(probe.Name())
	return nil
}

// download streams rawURL to dest while hashing it, capped at limit bytes, and
// returns the lowercase SHA-256 hex digest of what was written.
func (u *updater) download(ctx context.Context, rawURL, dest string, limit int64) (string, error) {
	if err := u.checkURL(rawURL); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", u.userAgent())
	resp, err := u.httpClient(downloadTimeout).Do(req)
	if err != nil {
		return "", fmt.Errorf("download %s: %w\nhint: check the network connection (or proxy) and retry", rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: HTTP %d", rawURL, resp.StatusCode)
	}
	f, err := os.Create(dest)
	if err != nil {
		return "", fmt.Errorf("create %s: %w", dest, err)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, limit+1))
	if err != nil {
		_ = f.Close()
		return "", fmt.Errorf("download %s: %w", rawURL, err)
	}
	if n > limit {
		_ = f.Close()
		return "", fmt.Errorf("download %s exceeds the %d MiB limit; refusing", rawURL, limit>>20)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("write %s: %w", dest, err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("write %s: %w", dest, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// parseChecksumFile reads the first field of a sha256sum file.
func parseChecksumFile(b []byte) (string, error) {
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return "", fmt.Errorf("checksum file is empty")
	}
	sum := strings.ToLower(fields[0])
	if len(sum) != sha256.Size*2 {
		return "", fmt.Errorf("checksum %q is not a SHA-256 hex digest", sum)
	}
	if _, err := hex.DecodeString(sum); err != nil {
		return "", fmt.Errorf("checksum %q is not hex: %w", sum, err)
	}
	return sum, nil
}

// extractBinary extracts exactly wantPath from a gzip-compressed tar archive.
// Every entry is validated before anything is written: absolute paths, "..",
// symlinks, hardlinks, devices and unusual entry types abort the whole
// archive. Declared sizes are capped so a small archive cannot expand without
// bound. Nothing from the archive is ever executed.
func extractBinary(archivePath, wantPath, destPath string, limit int64) error {
	// A refused archive must not leave a partially written binary behind.
	success := false
	defer func() {
		if !success {
			_ = os.Remove(destPath)
		}
	}()
	f, err := os.Open(archivePath)
	if err != nil {
		return fmt.Errorf("open archive: %w", err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("read archive: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var total int64
	found := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read archive: %w", err)
		}
		name := hdr.Name
		clean := path.Clean(strings.TrimPrefix(name, "./"))
		if strings.HasPrefix(name, "/") || path.IsAbs(name) || path.IsAbs(clean) || clean == ".." ||
			strings.HasPrefix(clean, "../") || strings.ContainsRune(name, '\\') {
			return fmt.Errorf("archive contains an unsafe path %q; refusing to install", name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg:
		case tar.TypeSymlink, tar.TypeLink:
			return fmt.Errorf("archive contains a link entry %q; refusing to install", name)
		default:
			return fmt.Errorf("archive contains an unsupported entry %q (type %q); refusing to install", name, hdr.Typeflag)
		}
		if hdr.Size < 0 || hdr.Size > limit {
			return fmt.Errorf("archive entry %q is larger than the %d MiB limit; refusing", name, limit>>20)
		}
		total += hdr.Size
		if total > limit {
			return fmt.Errorf("archive expands beyond the %d MiB limit; refusing", limit>>20)
		}
		if clean != wantPath {
			continue
		}
		if found {
			return fmt.Errorf("archive contains %s more than once; refusing", wantPath)
		}
		found = true
		out, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|os.O_EXCL, 0600)
		if err != nil {
			return fmt.Errorf("extract %s: %w", wantPath, err)
		}
		n, err := io.Copy(out, io.LimitReader(tr, hdr.Size))
		if err != nil {
			_ = out.Close()
			return fmt.Errorf("extract %s: %w", wantPath, err)
		}
		if n != hdr.Size {
			_ = out.Close()
			return fmt.Errorf("extract %s: short entry (%d of %d bytes)", wantPath, n, hdr.Size)
		}
		if n == 0 {
			_ = out.Close()
			return fmt.Errorf("extract %s: the binary in the archive is empty; refusing", wantPath)
		}
		if err := out.Sync(); err != nil {
			_ = out.Close()
			return fmt.Errorf("extract %s: %w", wantPath, err)
		}
		if err := out.Close(); err != nil {
			return fmt.Errorf("extract %s: %w", wantPath, err)
		}
	}
	if !found {
		return fmt.Errorf("archive does not contain %s; refusing to install", wantPath)
	}
	success = true
	return nil
}

// installExecutable copies newFile over target via a temporary file in the
// same directory, fsyncing it and then renaming it into place. The old binary
// stays intact if anything fails. The mode of the existing binary is kept.
// When root replaces a binary that was owned by a normal user, the result is
// forced to root:root 0755 and a note is returned: a user-writable system
// binary would let that user replace code root later executes through sudo.
// On Windows a running executable cannot be replaced, so the old file is
// renamed to <target>.old first and returned to the caller for a note.
func installExecutable(newFile, target, goos string) (oldPath, note string, err error) {
	dir := filepath.Dir(target)
	mode := os.FileMode(0755)
	var owner *fileOwnerID
	if fi, statErr := os.Stat(target); statErr == nil {
		mode = fi.Mode().Perm()
		if uid, gid, ok := fileOwner(fi); ok {
			owner = &fileOwnerID{uid: uid, gid: gid}
			if os.Geteuid() == 0 && uid != 0 {
				note = fmt.Sprintf("the previous binary was owned by uid %d; installed the system binary root:root 0755", uid)
				mode = 0755
				owner = &fileOwnerID{uid: 0, gid: 0}
			}
		}
	}
	tmp, err := os.CreateTemp(dir, ".bastio-update-*")
	if err != nil {
		return "", "", fmt.Errorf("cannot write to %s: %w\nhint: the install directory is not writable; rerun 'sudo bastio update' or reinstall manually from %s", dir, err, releasesPage)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }

	src, err := os.Open(newFile)
	if err != nil {
		_ = tmp.Close()
		cleanup()
		return "", "", fmt.Errorf("open the new binary: %w", err)
	}
	if _, err := io.Copy(tmp, src); err != nil {
		_ = src.Close()
		_ = tmp.Close()
		cleanup()
		return "", "", fmt.Errorf("write the new binary: %w", err)
	}
	if err := src.Close(); err != nil {
		_ = tmp.Close()
		cleanup()
		return "", "", fmt.Errorf("read the new binary: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return "", "", fmt.Errorf("write the new binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return "", "", fmt.Errorf("write the new binary: %w", err)
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		cleanup()
		return "", "", fmt.Errorf("set the binary mode: %w", err)
	}
	if owner != nil {
		if fi, statErr := os.Stat(tmpName); statErr == nil {
			if uid, gid, ok := fileOwner(fi); !ok || uid != owner.uid || gid != owner.gid {
				if err := os.Chown(tmpName, owner.uid, owner.gid); err != nil {
					cleanup()
					return "", "", fmt.Errorf("keep the owner of %s: %w", target, err)
				}
			}
		}
	}

	if goos == "windows" {
		old := target + ".old"
		_ = os.Remove(old)
		if renameErr := os.Rename(target, old); renameErr == nil {
			if err := os.Rename(tmpName, target); err != nil {
				_ = os.Rename(old, target)
				cleanup()
				return "", "", fmt.Errorf("install %s: %w\nhint: close other bastio processes and retry", target, err)
			}
			return old, note, nil
		} else if !os.IsNotExist(renameErr) {
			cleanup()
			return "", "", fmt.Errorf("move the old binary aside: %w\nhint: close other bastio processes and retry", renameErr)
		}
	}
	if err := os.Rename(tmpName, target); err != nil {
		cleanup()
		return "", "", fmt.Errorf("install %s: %w\nhint: close other bastio processes and retry, or reinstall manually from %s", target, err, releasesPage)
	}
	// Persist the rename itself. Best effort: not every platform/filesystem
	// supports fsync on a directory.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return "", note, nil
}

func findReleaseAsset(rel releaseInfo, name string) (releaseAsset, bool) {
	for _, a := range rel.Assets {
		if a.Name == name && a.DownloadURL != "" {
			return a, true
		}
	}
	return releaseAsset{}, false
}

// run performs the whole update (or only the check) and reports what happened.
// Progress belongs on the writer (stderr), never on stdout.
func (u *updater) run(ctx context.Context, check bool, progress io.Writer) (updateResult, error) {
	res := updateResult{Current: u.version(), Check: check}
	logf := func(format string, args ...any) {
		fmt.Fprintf(progress, format+"\n", args...)
	}

	target, err := u.targetPath()
	if err != nil {
		return res, err
	}
	// Fail before touching the network when the binary belongs to root:
	// `bastio update` as a normal user must say "sudo bastio update", not
	// download a release and then fail on rename.
	if !check {
		if err := checkUpdateTarget(target, updateEUID()); err != nil {
			return res, err
		}
	}

	logf("Checking the latest Bastio release...")
	rel, err := u.latestRelease(ctx)
	if err != nil {
		return res, err
	}
	latest, ok := parseSemver(rel.TagName)
	if !ok {
		return res, fmt.Errorf("latest release tag %q is not a semantic version; refusing to guess", rel.TagName)
	}
	res.Tag = rel.TagName
	res.Latest = latest.String()

	current, currentOK := parseSemver(u.current)
	res.UpToDate = currentOK && compareSemver(current, latest) >= 0
	res.UpdateAvailable = !res.UpToDate
	if !currentOK {
		// A local "go build" or the release dry-run injects values such as
		// "dev-<sha>". Treat those as older so a maintainer can still update,
		// but say so.
		res.Note = fmt.Sprintf("current build %q is not a semantic version; treating it as older than %s", u.version(), rel.TagName)
		logf("Note: %s", res.Note)
	}
	if res.UpToDate {
		return res, nil
	}

	name, err := updateAssetName(u.goos, u.goarch)
	if err != nil {
		return res, err
	}
	tarball, ok := findReleaseAsset(rel, name)
	if !ok {
		return res, fmt.Errorf("release %s does not publish %s; no update asset for %s/%s\nhint: reinstall manually from %s", rel.TagName, name, u.goos, u.goarch, releasesPage)
	}
	checksum, ok := findReleaseAsset(rel, name+".sha256")
	if !ok {
		return res, fmt.Errorf("release %s does not publish %s.sha256; refusing to install an unverified binary\nhint: reinstall manually from %s", rel.TagName, name, releasesPage)
	}
	res.Asset = name
	if check {
		return res, nil
	}

	dir, err := os.MkdirTemp("", "bastio-update-*")
	if err != nil {
		return res, fmt.Errorf("create a temporary directory: %w", err)
	}
	defer os.RemoveAll(dir)

	archivePath := filepath.Join(dir, name)
	logf("Downloading %s (%s)...", name, rel.TagName)
	gotSum, err := u.download(ctx, tarball.DownloadURL, archivePath, u.downloadLimit())
	if err != nil {
		return res, err
	}
	checksumPath := filepath.Join(dir, name+".sha256")
	logf("Downloading %s.sha256...", name)
	if _, err := u.download(ctx, checksum.DownloadURL, checksumPath, maxChecksumBytes); err != nil {
		return res, err
	}
	rawSum, err := os.ReadFile(checksumPath)
	if err != nil {
		return res, fmt.Errorf("read the checksum file: %w", err)
	}
	wantSum, err := parseChecksumFile(rawSum)
	if err != nil {
		return res, fmt.Errorf("invalid checksum file for %s: %w; refusing to install", name, err)
	}
	if gotSum != wantSum {
		return res, fmt.Errorf("SHA-256 mismatch for %s: downloaded %s, release says %s; refusing to install", name, gotSum, wantSum)
	}
	logf("Verified SHA-256.")

	extracted := filepath.Join(dir, "bastio-new")
	if err := extractBinary(archivePath, updateBinaryEntry(u.goos), extracted, u.extractLimit()); err != nil {
		return res, fmt.Errorf("extract %s: %w", name, err)
	}
	logf("Installing %s...", target)
	oldPath, note, err := installExecutable(extracted, target, u.goos)
	if err != nil {
		return res, err
	}
	if note != "" {
		if res.Note != "" {
			res.Note += "; " + note
		} else {
			res.Note = note
		}
		logf("Note: %s", note)
	}
	res.Updated = true
	res.Path = target
	res.OldPath = oldPath
	return res, nil
}

func updateCmd() *cobra.Command {
	var check bool
	cmd := &cobra.Command{
		Use:   "update",
		Short: "Update the bastio CLI to the latest release",
		Long: "Download the GitHub release asset for this operating system and CPU, verify its\n" +
			"published SHA-256, and atomically replace the running bastio binary. Only the CLI\n" +
			"binary is updated; state.json, tokens and keychain entries are left untouched.\n" +
			"A system-wide install (/usr/local/bin/bastio) is owned by root: run\n" +
			"'sudo bastio update' to replace it. 'bastio update --check' works as your user.\n" +
			"The first install still comes from scripts/install-client.sh or a release tarball.\n" +
			"--check reports whether a newer release exists without downloading anything.\n" +
			"With --json stdout carries exactly one JSON object and all progress goes to stderr.",
		Example: "  bastio update\n  bastio update --check\n  bastio update --json",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			u := newUpdater()
			res, err := u.run(cmd.Context(), check, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			if jsonOutput {
				return printJSON(cmd, res)
			}
			out := cmd.OutOrStdout()
			switch {
			case res.UpToDate:
				fmt.Fprintf(out, "bastio %s is up to date (latest %s).\n", res.Current, res.Tag)
			case res.Check:
				fmt.Fprintf(out, "Update available: %s -> %s\n", res.Current, res.Latest)
			default:
				fmt.Fprintf(out, "Updated bastio %s -> %s (%s).\n", res.Current, res.Latest, res.Path)
			}
			if res.Note != "" {
				fmt.Fprintf(out, "note: %s\n", res.Note)
			}
			if res.OldPath != "" {
				fmt.Fprintf(out, "note: the previous binary was moved to %s; delete it after this command exits.\n", res.OldPath)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&check, "check", false, "report whether a newer release exists without downloading or replacing anything")
	return cmd
}
