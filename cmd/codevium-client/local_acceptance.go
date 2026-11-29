// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"strings"

	"github.com/gonz0w/codevium/internal/localrelease"
	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/worker/localvm"
)

type verifiedAcceptance struct {
	Revision        string   `json:"revision"`
	Receipt         string   `json:"receipt"`
	Evidence        string   `json:"evidence"`
	Composition     string   `json:"composition"`
	Tree            string   `json:"tree"`
	Artifact        string   `json:"artifact"`
	ArtifactSHA256  string   `json:"artifact_sha256"`
	Members         []string `json:"members"`
	Required        []string `json:"required"`
	ArtifactOut     string   `json:"artifact_out,omitempty"`
	SourceVerified  bool     `json:"source_verified,omitempty"`
	MembersVerified bool     `json:"members_verified,omitempty"`
}

func localAcceptanceCommand(f *flag.FlagSet, work *string) func(context.Context, localSession) (any, error) {
	revision := f.String("revision", "", "exact accepted source revision")
	request := f.String("receipt", "", "original committed acceptance receipt")
	directory := f.String("source", "", "optional complete source directory to verify against the accepted tree")
	destination := f.String("artifact-out", "", "optional fresh private file for the verified artifact")
	members := f.String("expect-members", "", "one repaired revision or two distinct expected proposal revision IDs")
	return func(ctx context.Context, verifier localSession) (any, error) {
		sourceRequested, exportRequested, membersRequested := false, false, false
		f.Visit(func(option *flag.Flag) {
			if option.Name == "artifact-out" {
				exportRequested = true
			}
			if option.Name == "expect-members" {
				membersRequested = true
			}
			if option.Name == "source" {
				sourceRequested = true
			}
		})
		var expected []string
		if membersRequested {
			expected = strings.Split(*members, ",")
			if len(expected) > 2 {
				return nil, errors.New("one repair or two distinct expected proposal revision IDs required")
			}
			for i, id := range expected {
				if !source.ValidID(id, 64) || i > 0 && id == expected[0] {
					return nil, errors.New("one repair or two distinct expected proposal revision IDs required")
				}
			}
		}
		if exportRequested && *destination == "" {
			return nil, errors.New("nonempty artifact output required")
		}
		if sourceRequested && *directory == "" {
			return nil, errors.New("nonempty source directory required")
		}
		if !source.ValidID(*revision, 64) || !source.ValidID(*request, 32) {
			return nil, errors.New("exact accepted revision and receipt required")
		}
		w, err := loadWork(*work, verifier.project)
		if err != nil {
			return nil, err
		}
		cert, err := localrelease.ReadCertificate(verifier.state)
		if err != nil {
			return nil, err
		}
		issuer, err := security.Identity(cert)
		key, ok := cert.PublicKey.(ed25519.PublicKey)
		if err != nil || !ok {
			return nil, errors.New("enrolled Ed25519 verifier certificate required")
		}
		accepted, proof, err := releaseEvidence(ctx, verifier, w, *revision, *request, key, issuer)
		if err != nil {
			return nil, err
		}
		artifact, incarnation, err := verifier.client.ReadBlob(ctx, verifier.project, proof.ArtifactBlob, localvm.ArtifactLimit)
		if err != nil {
			return nil, err
		}
		if incarnation != verifier.incarnation {
			return nil, errors.New("artifact observation belongs to another deployment")
		}
		if err := proof.VerifyArtifact(artifact); err != nil {
			return nil, err
		}
		if sourceRequested {
			tree, _, err := source.ServerBounds(true).Snapshot(*directory)
			if err != nil {
				return nil, err
			}
			if err := proof.VerifyTree(tree); err != nil {
				return nil, err
			}
		}
		if membersRequested {
			if err := proof.VerifyMembers(expected); err != nil {
				return nil, err
			}
		}
		if exportRequested {
			verifiedSource := ""
			if sourceRequested {
				verifiedSource = *directory
			}
			if err := exportVerifiedArtifact(*destination, verifiedSource, proof, artifact); err != nil {
				return nil, err
			}
		}
		return verifiedAcceptance{
			Revision: *revision, Receipt: *request, Evidence: accepted.Evidence,
			Composition: accepted.Composition, Tree: proof.TreeID,
			Artifact: proof.ArtifactBlob, ArtifactSHA256: proof.ArtifactSHA256,
			Members: proof.Members, Required: proof.Required, SourceVerified: sourceRequested, ArtifactOut: *destination, MembersVerified: membersRequested,
		}, nil
	}
}
