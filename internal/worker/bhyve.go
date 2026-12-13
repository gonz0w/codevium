// SPDX-License-Identifier: BSD-3-Clause
package worker

import (
	"context"
	"errors"
	"strconv"
)

// Paths are supplied only by the admitted custody boundary, never the Job or
// guest. The boundary must verify byte identities, ownership, disk cap, network
// policy, hardware/resource limits and fresh per-phase allocation before Start.
type BhyveFiles struct {
	Monitor, Firmware, Disk, Tap string
	inputs                       hostInputBinding
}

// HostInputs is retained local custody or the original root-supervisor session.
// Input custody grants no authority to start a job.
type HostInputs interface {
	Files(context.Context, string, string) (BhyveFiles, error)
	Close()
}
type hostInputBinding interface {
	HostInputs
	revalidate(context.Context, Job, Profile, Launch) error
}
type Launch struct {
	Name, Phase, Binary    string
	Args, Environment      []string
	ProfileID, ImageSHA256 string
	Limits                 Limits
	inputs                 hostInputBinding
	tap                    string
}

func BhyveLaunch(j Job, p Profile, phase string, f BhyveFiles) (Launch, error) {
	if j.Check(p) != nil || (phase != "build" && phase != "test") || !safePath(f.Monitor) || !safePath(f.Firmware) || !safePath(f.Disk) {
		return Launch{}, errors.New("invalid fixed bhyve inputs")
	}
	if phase == "build" && f.Tap != "" {
		return Launch{}, errors.New("build guest has no network device")
	}
	if phase == "test" {
		if len(f.Tap) < 4 || len(f.Tap) > 16 || f.Tap[:3] != "tap" {
			return Launch{}, errors.New("admitted isolated tap required")
		}
		for _, c := range f.Tap[3:] {
			if c < '0' || c > '9' {
				return Launch{}, errors.New("invalid tap name")
			}
		}
	}
	name := "codevium-" + j.ID + "-" + strconv.FormatInt(j.Epoch, 10) + "-" + phase
	args := []string{"-A", "-H", "-P", "-c", strconv.Itoa(p.Limits.CPUs), "-m", strconv.FormatInt(p.Limits.MemoryMiB, 10) + "M", "-s", "0,hostbridge", "-s", "1,lpc", "-s", "2,virtio-blk," + f.Disk, "-l", "com1,stdio", "-l", "bootrom," + f.Firmware}
	if phase == "test" {
		args = append(args, "-s", "3,virtio-net,"+f.Tap)
	}
	args = append(args, name)
	image := p.BuildImageSHA256
	if phase == "test" {
		image = p.TestImageSHA256
	}
	return Launch{Name: name, Phase: phase, Binary: f.Monitor, Args: args, Environment: []string{"LANG=C", "LC_ALL=C"}, ProfileID: p.ID(), ImageSHA256: image, Limits: p.Limits, inputs: f.inputs, tap: f.Tap}, nil
}
