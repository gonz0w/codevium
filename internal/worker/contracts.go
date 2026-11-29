// SPDX-License-Identifier: BSD-3-Clause
// Package worker contains the staged, unsigned Go-service job path. No server
// route, scheduler, facility registration or default host executor activates it.
package worker

import (
	"errors"
	"net/netip"
	"strings"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

const JobSchema = "codevium.worker-job/v1"
const ProfileSchema = "codevium.worker-profile/v1"
const ResultSchema = wire.WorkerResultSchema
const OracleIDText = wire.WorkerOracleIDText

var ErrUnavailable = errors.New("admitted worker enforcement/custody boundary unavailable")
var ErrUnknown = errors.New("worker outcome or containment unresolved; retain original reservation")

type Limits struct {
	ArtifactBytes   int64 `json:"artifact_bytes"`
	BootSeconds     int64 `json:"boot_seconds"`
	BuildCPUSeconds int64 `json:"build_cpu_seconds"`
	BuildSeconds    int64 `json:"build_seconds"`
	CleanupSeconds  int64 `json:"cleanup_seconds"`
	CPUs            int   `json:"cpus"`
	DiskBytes       int64 `json:"disk_bytes"`
	LogBytes        int64 `json:"log_bytes"`
	MemoryMiB       int64 `json:"memory_mib"`
	SourceBytes     int64 `json:"source_bytes"`
	TestSeconds     int64 `json:"test_seconds"`
	TransferSeconds int64 `json:"transfer_seconds"`
}

// Profile is trusted admission data, not a candidate-selected resource request.
// Positive limits have no defaults. Bounds preserve the existing B02 workload's
// hardware envelope/build budgets and existing governed artifact maximum.
// The protocol maximum does not qualify B02 planning-artifact fit or admit a profile.
type Profile struct {
	AgentSHA256      string `json:"agent_sha256"`
	BuildImageSHA256 string `json:"build_image_sha256"`
	FirmwareSHA256   string `json:"firmware_sha256"`
	GoSHA256         string `json:"go_sha256"`
	Limits           Limits `json:"limits"`
	MonitorSHA256    string `json:"monitor_sha256"`
	OracleAddress    string `json:"oracle_address"`
	Platform         string `json:"platform"`
	Schema           string `json:"schema"`
	TestImageSHA256  string `json:"test_image_sha256"`
}

func (p Profile) ID() string { id, _ := source.ObjectID("worker-profile", p); return id }
func (p Profile) Check() error {
	for _, id := range []string{p.AgentSHA256, p.BuildImageSHA256, p.FirmwareSHA256, p.GoSHA256, p.MonitorSHA256, p.TestImageSHA256} {
		if !source.ValidID(id, 64) {
			return errors.New("exact worker input identities required")
		}
	}
	l := p.Limits
	if p.Schema != ProfileSchema || p.Platform != "freebsd/amd64" || l.CPUs < 1 || l.CPUs > 16 || l.MemoryMiB < 1 || l.MemoryMiB > 16384 || l.DiskBytes < 1 || l.DiskBytes > 64<<30 || l.SourceBytes < 1 || l.SourceBytes > 1<<20 || l.ArtifactBytes < 1 || l.ArtifactBytes > 16<<20 || l.LogBytes < 1 || l.LogBytes > 1<<20 || l.BuildSeconds < 1 || l.BuildSeconds > 10 || l.BuildCPUSeconds < 1 || l.BuildCPUSeconds > 12 || l.BootSeconds < 1 || l.BootSeconds > 2400 || l.TestSeconds < 1 || l.TestSeconds > 2400 || l.TransferSeconds < 1 || l.TransferSeconds > 2400 || l.CleanupSeconds < 1 || l.CleanupSeconds > 2400 || workSeconds(l)+3*l.CleanupSeconds > 2400 {
		return errors.New("explicit finite admitted-profile limits required")
	}
	address, e := netip.ParseAddrPort(p.OracleAddress)
	if e != nil || !address.Addr().Is4() || !address.Addr().IsPrivate() || address.Port() != 8080 {
		return errors.New("exact private guest service address required")
	}
	return nil
}

type Job struct {
	Epoch          int64  `json:"epoch"`
	ID             string `json:"id"`
	LeaseUntilUnix int64  `json:"lease_until_unix"`
	ObjectiveID    string `json:"objective_id"`
	OracleID       string `json:"oracle_id"`
	OwnerID        string `json:"owner_id"`
	PolicyID       string `json:"policy_id"`
	ProfileID      string `json:"profile_id"`
	ProjectID      string `json:"project_id"`
	RevisionID     string `json:"revision_id"`
	Schema         string `json:"schema"`
	TaskID         string `json:"task_id"`
	TreeID         string `json:"tree_id"`
}

func (j Job) Digest() string { id, _ := source.ObjectID("worker-job", j); return id }
func (j Job) Check(p Profile) error {
	if p.Check() != nil || j.Schema != JobSchema || j.Epoch < 1 || j.LeaseUntilUnix < 1 || j.ProfileID != p.ID() || j.OracleID != source.ID("oracle", []byte(OracleIDText)) {
		return errors.New("job profile/epoch/oracle mismatch")
	}
	for _, id := range []string{j.ID, j.ProjectID, j.ObjectiveID, j.OwnerID, j.TaskID} {
		if !source.ValidID(id, 32) {
			return errors.New("invalid job scope")
		}
	}
	for _, id := range []string{j.PolicyID, j.RevisionID, j.TreeID} {
		if !source.ValidID(id, 64) {
			return errors.New("invalid job source/policy identity")
		}
	}
	return nil
}

type Result = wire.WorkerResult
type ResultRecord = wire.WorkerResultRecord

func workSeconds(l Limits) int64 {
	return 2*l.BootSeconds + l.BuildSeconds + l.TestSeconds + l.TransferSeconds
}

func sourceInput(j Job, p Profile, tree source.Tree, blobs map[string][]byte) error {
	if j.Check(p) != nil || tree.ValidateServer(blobs) != nil {
		return errors.New("invalid exact job/source input")
	}
	id, e := source.ObjectID("tree", tree)
	if e != nil || id != j.TreeID {
		return errors.New("job tree differs")
	}
	moduleFound := false
	for _, entry := range tree {
		if entry.Path == "go.mod" && entry.Kind == "file" && entry.Blob != nil && len(blobs[*entry.Blob]) > 0 {
			moduleFound = true
		}
	}
	if !moduleFound {
		return errors.New("root go.mod required for the offline module-mode build")
	}
	total := int64(0)
	for _, entry := range tree {
		if entry.Blob != nil {
			total += int64(len(blobs[*entry.Blob]))
			if total > p.Limits.SourceBytes {
				return errors.New("worker source byte limit")
			}
		}
	}
	return nil
}

func safePath(s string) bool {
	return strings.HasPrefix(s, "/") && !strings.ContainsAny(s, ",\x00\r\n") && !strings.Contains(s, "/../") && !strings.Contains(s, "/./") && !strings.Contains(s, "//")
}
