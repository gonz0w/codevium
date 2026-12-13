// SPDX-License-Identifier: BSD-3-Clause
package worker

import (
	"github.com/gonz0w/codevium/internal/source"
	"math/bits"
	"strings"
)

// Only a root-owned installed policy supplies these values. No policy is
// installed, registered, qualified or activated by the source implementation.
// Numeric values have no defaults: an architecture approval admits no envelope.
type supervisorPolicy struct {
	Schema, Facility, Release, Dataset, Tap, QualificationID, BudgetSHA256, KernelVersionSHA256 string
	Profile                                                                                     Profile
	WorkerUID, WorkerGID                                                                        uint32
	CPUMask                                                                                     uint64
	AggregateVMBytes, BrokerVMBytes, CPUSeconds, DiskQuotaBytes, DiskReserveBytes               int64
	ToolSHA256                                                                                  map[string]string
	SnapshotSHA256                                                                              map[string]string
}

func (p supervisorPolicy) check() error {
	if p.Schema != "codevium.vm-supervisor-policy/v1" || p.Profile.Check() != nil || !source.ValidID(p.Facility, 64) || !source.ValidID(p.QualificationID, 64) || !source.ValidID(p.KernelVersionSHA256, 64) || p.WorkerUID == 0 || p.WorkerGID == 0 || !supervisorRelease(p.Release) || p.BudgetSHA256 != "3ee66b9b1f36de4f8782f68de1fe440839bb48e7020cea6ebe58589856aa39c7" {
		return ErrUnavailable
	}
	if bits.OnesCount64(p.CPUMask) != p.Profile.Limits.CPUs || p.AggregateVMBytes <= p.Profile.Limits.MemoryMiB<<20 || p.AggregateVMBytes > 16<<30 || p.BrokerVMBytes < 1 || p.BrokerVMBytes > ((16<<30)-p.AggregateVMBytes)/3 || p.CPUSeconds < 1 || p.CPUSeconds > 2400*int64(p.Profile.Limits.CPUs) || p.DiskReserveBytes < 1 || p.DiskQuotaBytes > 64<<30 || p.DiskQuotaBytes < p.Profile.Limits.DiskBytes || p.DiskQuotaBytes-p.Profile.Limits.DiskBytes < p.DiskReserveBytes {
		return ErrUnavailable
	}
	if p.Dataset == "" || len(p.Dataset) > 128 || strings.ContainsAny(p.Dataset, " ,@\t\r\n\x00") || strings.HasPrefix(p.Dataset, "-") {
		return ErrUnavailable
	}
	for _, r := range p.Dataset {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/-_.", r)) {
			return ErrUnavailable
		}
	}
	if len(p.Tap) < 4 || len(p.Tap) > 16 || p.Tap[:3] != "tap" {
		return ErrUnavailable
	}
	for _, r := range p.Tap[3:] {
		if r < '0' || r > '9' {
			return ErrUnavailable
		}
	}
	if len(p.ToolSHA256) != 6 || len(p.SnapshotSHA256) != 4 {
		return ErrUnavailable
	}
	for _, n := range []string{"self", "bhyvectl", "pfctl", "zfs", "rctl", "ifconfig"} {
		if !source.ValidID(p.ToolSHA256[n], 64) {
			return ErrUnavailable
		}
	}
	for _, n := range []string{"rctl", "pf-main", "pf-anchor", "tap"} {
		if !source.ValidID(p.SnapshotSHA256[n], 64) {
			return ErrUnavailable
		}
	}
	return nil
}

func supervisorRelease(s string) bool {
	if s == "15.1-RELEASE" {
		return true
	}
	if !strings.HasPrefix(s, "15.1-RELEASE-p") {
		return false
	}
	suffix := strings.TrimPrefix(s, "15.1-RELEASE-p")
	if suffix == "" {
		return false
	}
	for _, c := range suffix {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// Raw bounded root observations are retained with the unsigned phase proof.
// They support exact original reconciliation, not governing/native acceptance.
type supervisorRetirementObservation struct {
	JobDigest, ProfileID, Facility, Generation, QualificationID, Name, Phase string
	PID, ExitStatus                                                          int
	DeviceDev, DeviceInode, DeviceViewDev, DeviceViewInode                   uint64
	ReaperFlags, ReaperChildren, ReaperDescendants                           uint32
	VMDevicesAbsent                                                          bool
}

func (o supervisorRetirementObservation) check() error {
	for _, id := range []string{o.JobDigest, o.ProfileID, o.Facility, o.QualificationID} {
		if !source.ValidID(id, 64) {
			return ErrUnknown
		}
	}
	if !source.ValidID(o.Generation, 32) || o.PID < 1 || o.DeviceInode == 0 || o.DeviceViewInode == 0 || o.DeviceDev != o.DeviceViewDev || o.ReaperFlags&1 == 0 || o.ReaperChildren != 0 || o.ReaperDescendants != 0 || !o.VMDevicesAbsent || o.Phase != "build" && o.Phase != "test" || o.Name == "" {
		return ErrUnknown
	}
	return nil
}

func (p supervisorPolicy) storageUsage(used, available, toolBytes int64) error {
	if p.check() != nil || used < 0 || available < 0 || toolBytes < 0 || toolBytes > 6*(32<<20) {
		return ErrUnavailable
	}
	usable := p.DiskQuotaBytes - p.DiskReserveBytes
	if used > usable || available < p.DiskReserveBytes || p.Profile.Limits.DiskBytes+toolBytes+12*8193+8192 > usable {
		return ErrUnavailable
	}
	return nil
}
