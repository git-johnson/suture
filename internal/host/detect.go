package host

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/git-johnson/suture/internal/apt"
	"github.com/git-johnson/suture/internal/model"
)

const DefaultOSReleasePath = "/etc/os-release"

var ErrUnsupportedOS = errors.New("unsupported operating system")

// DetectOptions allows overriding host file paths for testing.
type DetectOptions struct {
	OSReleasePath string
	APTDir        string
}

// Detect inspects the host OS, architecture, and APT sources to build HostInfo.
func Detect(ctx context.Context, runner apt.CommandRunner, opts DetectOptions) (model.HostInfo, error) {
	osReleasePath := opts.OSReleasePath
	if osReleasePath == "" {
		osReleasePath = DefaultOSReleasePath
	}
	aptDir := opts.APTDir
	if aptDir == "" {
		aptDir = DefaultAPTSourcesRoot
	}

	f, err := os.Open(osReleasePath)
	if err != nil {
		return model.HostInfo{}, fmt.Errorf("open %s: %w", osReleasePath, err)
	}
	defer f.Close()

	info, err := ParseOSRelease(f)
	if err != nil {
		return model.HostInfo{}, err
	}

	if runner != nil {
		res, err := runner.Run(ctx, "dpkg", "--print-architecture")
		if err != nil {
			return model.HostInfo{}, fmt.Errorf("detect architecture via dpkg: %w (stderr: %s)", err, strings.TrimSpace(res.Stderr))
		}
		info.Arch = strings.TrimSpace(res.Stdout)

		if unameRes, err := runner.Run(ctx, "uname", "-r"); err == nil {
			info.KernelRelease = strings.TrimSpace(unameRes.Stdout)
		}
	}

	esmStatus, err := DetectProESMStatus(aptDir)
	if err != nil {
		return model.HostInfo{}, fmt.Errorf("inspect apt sources: %w", err)
	}
	info.ProESMAttached = esmStatus.Attached
	info.ProESMInfra = esmStatus.Infra
	info.ProESMApps = esmStatus.Apps
	info.ProFIPSAttached = esmStatus.FIPS

	return info, nil
}

// ParseOSRelease parses key=value lines in os-release(5) format and resolves Tier 1/2 metadata.
func ParseOSRelease(r io.Reader) (model.HostInfo, error) {
	fields := make(map[string]string)
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		v = unquoteOSReleaseValue(v)
		fields[k] = v
	}
	if err := scanner.Err(); err != nil {
		return model.HostInfo{}, fmt.Errorf("read os-release: %w", err)
	}

	id := strings.ToLower(fields["ID"])
	versionCodename := strings.ToLower(fields["VERSION_CODENAME"])
	ubuntuCodename := strings.ToLower(fields["UBUNTU_CODENAME"])
	debianCodename := strings.ToLower(fields["DEBIAN_CODENAME"])
	idLikeTokens := strings.Fields(strings.ToLower(fields["ID_LIKE"]))

	if id == "" {
		return model.HostInfo{}, fmt.Errorf("%w: missing ID in os-release", ErrUnsupportedOS)
	}

	info := model.HostInfo{
		DistroID: id,
	}

	// Tier 1: Native Debian or Ubuntu
	if id == "debian" || id == "ubuntu" {
		info.Tier = model.TierNative
		info.BaseDistro = id
		info.Codename = versionCodename
		if info.Codename == "" && id == "debian" {
			info.Codename = debianCodename
		}
		if info.Codename == "" && id == "ubuntu" {
			info.Codename = ubuntuCodename
		}
		if info.Codename == "" {
			return model.HostInfo{}, fmt.Errorf("%w: %s release missing VERSION_CODENAME", ErrUnsupportedOS, id)
		}
		return info, nil
	}

	// Tier 2: APT derivatives — prefer UBUNTU_CODENAME, then DEBIAN_CODENAME, then ID_LIKE + VERSION_CODENAME.
	if ubuntuCodename != "" {
		info.Tier = model.TierInherited
		info.BaseDistro = "ubuntu"
		info.Codename = ubuntuCodename
		return info, nil
	}
	if debianCodename != "" {
		info.Tier = model.TierInherited
		info.BaseDistro = "debian"
		info.Codename = debianCodename
		return info, nil
	}

	hasUbuntuLike := containsToken(idLikeTokens, "ubuntu")
	hasDebianLike := containsToken(idLikeTokens, "debian")

	if hasUbuntuLike && versionCodename != "" {
		info.Tier = model.TierInherited
		info.BaseDistro = "ubuntu"
		info.Codename = versionCodename
		return info, nil
	}
	if hasDebianLike && versionCodename != "" {
		info.Tier = model.TierInherited
		info.BaseDistro = "debian"
		info.Codename = versionCodename
		return info, nil
	}

	return model.HostInfo{}, fmt.Errorf("%w: distro %q (ID_LIKE=%q) is not Debian/Ubuntu or a recognized APT derivative", ErrUnsupportedOS, id, fields["ID_LIKE"])
}

func containsToken(tokens []string, target string) bool {
	for _, t := range tokens {
		if t == target {
			return true
		}
	}
	return false
}

func unquoteOSReleaseValue(v string) string {
	if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
		return v[1 : len(v)-1]
	}
	return v
}
