package lab

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"time"
)

// Package format for the lab candidate package.bin. It is a deterministic
// USTAR archive with mode 0644 (0755 for the candidate server), zero
// timestamps, zero uid/gid, sorted entry names and a manifest.json entry whose
// file list/digests covers every other entry.
const (
	// PackageFormat names the archive manifest format.
	PackageFormat = "esf-lab-package/v1"
	// PackageManifestEntry is the manifest filename inside the archive.
	PackageManifestEntry = "manifest.json"
	// MaxPackageBytes bounds one candidate package.
	MaxPackageBytes = 128 << 20
	// MaxPackageFiles bounds one candidate package entry count.
	MaxPackageFiles = 4096
)

// PackageFile is one archive entry described by manifest.json.
type PackageFile struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	Digest string `json:"digest"`
	Mode   string `json:"mode"`
}

// PackageManifest is the package.json manifest embedded in package.bin.
type PackageManifest struct {
	Format string        `json:"format"`
	Files  []PackageFile `json:"files"`
}

// PackageContents is one parsed package archive.
type PackageContents struct {
	Manifest PackageManifest
	Files    map[string][]byte
}

// packageEntryPath validates one archive-relative entry path. Only clean
// relative paths without repository control names are accepted, and the USTAR
// name limit keeps the archive deterministic without PAX headers.
func packageEntryPath(name string) error {
	if name == "" || len(name) > 100 || strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") ||
		strings.Contains(name, "\\") || strings.ContainsAny(name, "\x00\r\n\t") || path.Clean(name) != name {
		return fmt.Errorf("unsafe or oversized package path %q", name)
	}
	for _, segment := range strings.Split(name, "/") {
		switch strings.ToLower(segment) {
		case "", ".", "..", ".git", ".gitconfig", ".gitattributes", ".gitmodules":
			return fmt.Errorf("unsafe package path %q", name)
		}
	}
	if name == PackageManifestEntry {
		return fmt.Errorf("package path %q is reserved", name)
	}
	return nil
}

func packageModeFor(name string) int64 {
	if name == CandidateServerInstallEntry {
		return 0755
	}
	return 0644
}

// BuildPackage builds one deterministic package.bin from repository files and
// the prebuilt candidate server binary. Repository files are placed at their
// repository-relative paths.
func BuildPackage(files map[string][]byte, candidateServer []byte) ([]byte, string, error) {
	if len(candidateServer) == 0 {
		return nil, "", errors.New("candidate server binary is empty")
	}
	entries := make(map[string][]byte, len(files)+1)
	for name, data := range files {
		if err := packageEntryPath(name); err != nil {
			return nil, "", err
		}
		if name == CandidateServerInstallEntry {
			return nil, "", errors.New("repository file collides with the candidate server entry")
		}
		if len(data) > MaxPackageBytes {
			return nil, "", fmt.Errorf("package entry %q is oversized", name)
		}
		entries[name] = slices.Clone(data)
	}
	entries[CandidateServerInstallEntry] = slices.Clone(candidateServer)

	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	slices.Sort(names)
	if len(names) > MaxPackageFiles {
		return nil, "", errors.New("package has too many files")
	}
	manifest := PackageManifest{Format: PackageFormat, Files: make([]PackageFile, 0, len(names))}
	var total int64
	for _, name := range names {
		data := entries[name]
		total += int64(len(data))
		if total > MaxPackageBytes {
			return nil, "", errors.New("package exceeds its size bound")
		}
		manifest.Files = append(manifest.Files, PackageFile{
			Name: name, Size: int64(len(data)), Digest: DigestBytes(data),
			Mode: fmt.Sprintf("%04o", packageModeFor(name)),
		})
	}
	manifestRaw, err := MarshalCompact(manifest)
	if err != nil {
		return nil, "", err
	}
	manifestRaw = append(manifestRaw, '\n')

	allNames := append(slices.Clone(names), PackageManifestEntry)
	slices.Sort(allNames)
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, name := range allNames {
		var data []byte
		mode := int64(0644)
		if name == PackageManifestEntry {
			data = manifestRaw
		} else {
			data = entries[name]
			mode = packageModeFor(name)
		}
		hdr := &tar.Header{
			Name: name, Mode: mode, Size: int64(len(data)),
			ModTime: time.Unix(0, 0).UTC(), Typeflag: tar.TypeReg,
			Format: tar.FormatUSTAR, Uid: 0, Gid: 0, Uname: "", Gname: "",
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, "", err
		}
		if _, err := tw.Write(data); err != nil {
			return nil, "", err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, "", err
	}
	raw := buf.Bytes()
	if len(raw) == 0 || len(raw) > MaxPackageBytes {
		return nil, "", errors.New("package archive is empty or oversized")
	}
	return raw, DigestBytes(raw), nil
}

// ReadPackage parses and verifies a candidate package archive.
func ReadPackage(raw []byte) (*PackageContents, error) {
	if len(raw) == 0 || len(raw) > MaxPackageBytes {
		return nil, errors.New("package bytes are empty or oversized")
	}
	tr := tar.NewReader(bytes.NewReader(raw))
	files := map[string][]byte{}
	var manifest PackageManifest
	manifestSeen := false
	var total int64
	count := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid package archive: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			return nil, fmt.Errorf("package entry %q is not a regular file", hdr.Name)
		}
		if hdr.Name == PackageManifestEntry {
			if manifestSeen {
				return nil, errors.New("package repeats manifest.json")
			}
			manifestSeen = true
		} else if err := packageEntryPath(hdr.Name); err != nil {
			return nil, err
		}
		if _, exists := files[hdr.Name]; exists {
			return nil, fmt.Errorf("package repeats entry %q", hdr.Name)
		}
		if hdr.Size < 0 || hdr.Size > MaxPackageBytes || total+hdr.Size > MaxPackageBytes {
			return nil, errors.New("package entry exceeds its size bound")
		}
		data, err := io.ReadAll(io.LimitReader(tr, hdr.Size+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) != hdr.Size {
			return nil, fmt.Errorf("package entry %q is truncated", hdr.Name)
		}
		total += int64(len(data))
		count++
		if count > MaxPackageFiles+1 {
			return nil, errors.New("package has too many files")
		}
		if hdr.Name == PackageManifestEntry {
			if err := DecodeStrict(data, &manifest); err != nil {
				return nil, fmt.Errorf("package manifest is invalid: %w", err)
			}
			continue
		}
		files[hdr.Name] = data
	}
	if !manifestSeen || manifest.Format != PackageFormat {
		return nil, errors.New("package manifest is missing or unknown")
	}
	if len(manifest.Files) != len(files) {
		return nil, errors.New("package manifest file set differs from the archive")
	}
	seen := map[string]bool{}
	for _, entry := range manifest.Files {
		if err := packageEntryPath(entry.Name); err != nil {
			return nil, err
		}
		if seen[entry.Name] {
			return nil, fmt.Errorf("package manifest repeats %q", entry.Name)
		}
		seen[entry.Name] = true
		data, ok := files[entry.Name]
		if !ok || entry.Size != int64(len(data)) || entry.Digest != DigestBytes(data) || entry.Mode != fmt.Sprintf("%04o", packageModeFor(entry.Name)) {
			return nil, fmt.Errorf("package manifest entry %q is unbound or substituted", entry.Name)
		}
	}
	for name := range files {
		if !seen[name] {
			return nil, fmt.Errorf("package entry %q is missing from the manifest", name)
		}
	}
	return &PackageContents{Manifest: manifest, Files: files}, nil
}

// MarshalManifestStrict is a small helper that rejects malformed manifest JSON.
func MarshalManifestStrict(m PackageManifest) ([]byte, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return raw, nil
}
