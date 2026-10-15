// SPDX-License-Identifier: BSD-3-Clause
// Package synthetic implements the admitted private, durable fixture provider.
package synthetic

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"

	"github.com/gonz0w/codevium/internal/infra"
	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

const MaxBytes = 1 << 20

type Receipt struct {
	Action      string          `json:"action"`
	DeletedID   string          `json:"deleted_id"`
	Digest      string          `json:"digest"`
	OperationID string          `json:"operation_id"`
	Outcome     string          `json:"outcome"`
	Resource    *infra.Observed `json:"resource"`
}
type Snapshot struct {
	Epochs      map[string]int64 `json:"epochs"`
	Incarnation string           `json:"incarnation"`
	Receipts    []Receipt        `json:"receipts"`
	Serial      int64            `json:"serial"`
	View        infra.View       `json:"view"`
}
type Request struct {
	Action      string          `json:"action"`
	Effect      *infra.Effect   `json:"effect"`
	Epoch       int64           `json:"epoch"`
	Fault       string          `json:"fault"`
	Incarnation string          `json:"incarnation"`
	OperationID string          `json:"operation_id"`
	Resource    *infra.Observed `json:"resource"`
	Serial      int64           `json:"serial"`
	TaskID      string          `json:"task_id"`
}
type Response struct {
	Receipt  *Receipt  `json:"receipt"`
	Snapshot *Snapshot `json:"snapshot"`
	Status   string    `json:"status"`
}
type Provider interface {
	Call(context.Context, Request) (Response, error)
	Close() error
}
type diskState struct {
	Fault    string   `json:"fault"`
	Owner    string   `json:"owner"`
	Schema   string   `json:"schema"`
	Seen     []string `json:"seen"`
	Snapshot Snapshot `json:"snapshot"`
}
type Engine struct {
	mu    sync.Mutex
	dir   string
	state diskState
	lock  *os.File
}

func Open(dir, adapter, owner string) (result *Engine, err error) {
	if !infra.Label(adapter) || !source.ValidID(owner, 32) {
		return nil, errors.New("invalid provider identity")
	}
	if err = os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		return nil, err
	}
	if err = security.Private(dir, true); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "lock")
	if _, e := os.Lstat(path); e == nil {
		if err = security.Private(path, false); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	lock, e := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		lock.Close()
		return nil, e
	}
	defer func() {
		if err != nil {
			lock.Close()
		}
	}()
	engine := &Engine{dir: dir, lock: lock}
	body, e := security.ReadPrivate(filepath.Join(dir, "state.json"), MaxBytes)
	if os.IsNotExist(e) {
		engine.state = diskState{"", owner, "codevium.synthetic/v1", []string{}, Snapshot{map[string]int64{}, "", []Receipt{}, 0, infra.View{Capability: infra.Capabilities(adapter), Resources: []infra.Observed{}}}}
		if err = engine.save(engine.state); err != nil {
			return nil, err
		}
	} else if e != nil {
		return nil, e
	} else {
		if err = source.DecodeCanonical(body, &engine.state); err != nil {
			return nil, err
		}
	}
	if err = engine.validate(adapter, owner); err != nil {
		return nil, err
	}
	return engine, nil
}
func (e *Engine) validate(adapter, owner string) error {
	s := e.state
	if s.Schema != "codevium.synthetic/v1" || s.Owner != owner || s.Snapshot.View.Capability.AdapterID != adapter || !infra.Same(s.Snapshot.View.Capability, infra.Capabilities(adapter)) || s.Seen == nil || s.Snapshot.Receipts == nil || s.Snapshot.Epochs == nil || s.Snapshot.View.Resources == nil || len(s.Snapshot.View.Resources) > 16 || len(s.Snapshot.Receipts) > 128 || len(s.Seen) > 128 || s.Snapshot.Serial < 0 || s.Snapshot.View.Generation < 0 {
		return errors.New("invalid provider state")
	}
	if s.Snapshot.Incarnation != "" && (!source.ValidID(s.Snapshot.Incarnation, 64) || !slices.Contains(s.Seen, s.Snapshot.Incarnation)) {
		return errors.New("invalid provider fence")
	}
	ids := map[string]bool{}
	for _, r := range s.Snapshot.View.Resources {
		if !source.ValidID(r.ID, 32) || ids[r.ID] || r.AdapterID != adapter || !infra.Label(r.LogicalID) || !source.ValidID(r.Owner, 32) || !infra.Label(r.Scope) || !infra.ValidParameters(r.Parameters) || r.Generation < 1 || r.Generation > s.Snapshot.View.Generation || r.DependsOn == nil || r.Endpoint != "synthetic://"+adapter+"/"+r.ID {
			return errors.New("invalid durable resource")
		}
		ids[r.ID] = true
	}
	ids = map[string]bool{}
	for _, r := range s.Snapshot.Receipts {
		if !source.ValidID(r.OperationID, 32) || ids[r.OperationID] || !source.ValidID(r.Digest, 64) || !slices.Contains(infra.Actions, r.Action) || !slices.Contains([]string{"success", "no-effect"}, r.Outcome) || r.Outcome == "success" && r.Resource == nil && r.DeletedID == "" {
			return errors.New("invalid provider receipt")
		}
		ids[r.OperationID] = true
	}
	for id, epoch := range s.Snapshot.Epochs {
		if !source.ValidID(id, 32) || epoch < 0 {
			return errors.New("invalid worker fence")
		}
	}
	return nil
}
func clone(s diskState) diskState {
	b, _ := source.Canonical(s)
	var out diskState
	_ = source.DecodeCanonical(b, &out)
	return out
}
func (e *Engine) save(s diskState) error {
	b, err := source.Canonical(s)
	if err != nil {
		return err
	}
	if len(b) > MaxBytes {
		return errors.New("provider state budget")
	}
	return security.Atomic(filepath.Join(e.dir, "state.json"), b)
}
func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lock == nil {
		return nil
	}
	err := e.lock.Close()
	e.lock = nil
	return err
}
func (e *Engine) Call(ctx context.Context, req Request) (Response, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return Response{}, err
	}
	if e.lock == nil {
		return Response{}, errors.New("provider closed")
	}
	// Work on a deep copy; failed fsync/rename never publishes successful memory.
	s := clone(e.state)
	r := Response{Status: "ok"}
	persist := false
	snapshot := func() { ss := clone(s).Snapshot; r.Snapshot = &ss }
	switch req.Action {
	case "inventory":
		snapshot()
		return r, nil
	case "fence":
		if !source.ValidID(req.Incarnation, 64) || req.Serial != s.Snapshot.Serial+1 || slices.Contains(s.Seen, req.Incarnation) || len(s.Seen) >= 128 {
			return Response{Status: "stale-fence"}, nil
		}
		s.Seen = append(s.Seen, req.Incarnation)
		s.Snapshot.Incarnation = req.Incarnation
		s.Snapshot.Serial = req.Serial
		s.Snapshot.Epochs = map[string]int64{}
		persist = true
	case "epoch":
		if req.Incarnation != s.Snapshot.Incarnation || !source.ValidID(req.TaskID, 32) || req.Epoch < 1 || req.Epoch < s.Snapshot.Epochs[req.TaskID] || len(s.Snapshot.Epochs) >= 16 && s.Snapshot.Epochs[req.TaskID] == 0 {
			return Response{Status: "stale-worker"}, nil
		}
		s.Snapshot.Epochs[req.TaskID] = req.Epoch
		persist = true
	case "observe":
		for _, receipt := range s.Snapshot.Receipts {
			if receipt.OperationID == req.OperationID {
				rr := receipt
				r.Receipt = &rr
				break
			}
		}
		snapshot()
		return r, nil
	case "inject":
		if !slices.Contains([]string{"fail-next", "drop-next", "unready-next", "exit-after-effect", ""}, req.Fault) {
			return Response{Status: "invalid-injection"}, nil
		}
		s.Fault = req.Fault
		persist = true
	case "fixture-observation":
		// Owner-only fixture control, deliberately absent from the public agent API.
		if req.Resource == nil {
			return Response{Status: "invalid-injection"}, nil
		}
		found := false
		for i, v := range s.Snapshot.View.Resources {
			if v.ID == req.Resource.ID {
				v = *req.Resource
				s.Snapshot.View.Generation++
				v.Generation = s.Snapshot.View.Generation
				s.Snapshot.View.Resources[i] = v
				found = true
			}
		}
		if !found {
			return Response{Status: "unknown-resource"}, nil
		}
		persist = true
	case "apply":
		if req.Incarnation == "" || req.Incarnation != s.Snapshot.Incarnation || !source.ValidID(req.TaskID, 32) || req.Epoch < 1 || req.Epoch != s.Snapshot.Epochs[req.TaskID] {
			return Response{Status: "stale-worker"}, nil
		}
		f := req.Effect
		if f == nil || f.AdapterID != s.Snapshot.View.Capability.AdapterID || f.Owner != s.Owner || !infra.Label(f.LogicalID) || !infra.Label(f.Scope) || !infra.ValidParameters(f.Parameters) || f.DependsOn == nil || !slices.Contains(infra.Actions, f.Action) || !source.ValidID(req.OperationID, 32) {
			return Response{Status: "invalid-effect"}, nil
		}
		digest, err := source.ObjectID("effect", f)
		if err != nil {
			return r, err
		}
		for _, receipt := range s.Snapshot.Receipts {
			if receipt.OperationID == req.OperationID {
				if receipt.Digest != digest {
					return Response{Status: "request-reused"}, nil
				}
				rr := receipt
				return Response{Receipt: &rr, Status: "ok"}, nil
			}
		}
		if f.Generation != s.Snapshot.View.Generation {
			return Response{Status: "stale-observation"}, nil
		}
		if len(s.Snapshot.Receipts) >= 128 {
			return Response{Status: "limit-exceeded"}, nil
		}
		receipt := Receipt{Action: f.Action, Digest: digest, OperationID: req.OperationID, Outcome: "success"}
		index := -1
		for i, v := range s.Snapshot.View.Resources {
			if v.ID == f.BeforeID {
				index = i
			}
		}
		if f.Action != "create" && (index < 0 || s.Snapshot.View.Resources[index].Owner != f.Owner || s.Snapshot.View.Resources[index].Scope != f.Scope || s.Snapshot.View.Resources[index].LogicalID != f.LogicalID) {
			return Response{Status: "foreign-or-missing-resource"}, nil
		}
		if s.Fault == "fail-next" {
			s.Fault = ""
			receipt.Outcome = "no-effect"
		} else {
			switch f.Action {
			case "create", "replace":
				if f.Action == "create" {
					for _, v := range s.Snapshot.View.Resources {
						if v.LogicalID == f.LogicalID && v.Scope == f.Scope {
							return Response{Status: "import-required"}, nil
						}
					}
				}
				if len(s.Snapshot.View.Resources) >= 16 {
					return Response{Status: "limit-exceeded"}, nil
				}
				id, err := source.NewID()
				if err != nil {
					return r, err
				}
				s.Snapshot.View.Generation++
				v := infra.Observed{AdapterID: f.AdapterID, DependsOn: slices.Clone(f.DependsOn), Endpoint: "synthetic://" + f.AdapterID + "/" + id, Generation: s.Snapshot.View.Generation, ID: id, LogicalID: f.LogicalID, Owner: f.Owner, Parameters: f.Parameters, Ready: s.Fault != "unready-next", Scope: f.Scope}
				s.Snapshot.View.Resources = append(s.Snapshot.View.Resources, v)
				receipt.Resource = &v
			case "update":
				v := s.Snapshot.View.Resources[index]
				if v.Parameters.Zone != f.Parameters.Zone {
					return Response{Status: "replacement-required"}, nil
				}
				s.Snapshot.View.Generation++
				v.Generation = s.Snapshot.View.Generation
				v.Parameters = f.Parameters
				v.DependsOn = slices.Clone(f.DependsOn)
				s.Snapshot.View.Resources[index] = v
				receipt.Resource = &v
			case "delete":
				receipt.DeletedID = f.BeforeID
				s.Snapshot.View.Generation++
				s.Snapshot.View.Resources = slices.Delete(s.Snapshot.View.Resources, index, index+1)
			case "import", "observe":
				v := s.Snapshot.View.Resources[index]
				receipt.Resource = &v
			}
		}
		mode := s.Fault
		s.Fault = ""
		s.Snapshot.Receipts = append(s.Snapshot.Receipts, receipt)
		persist = true
		r.Receipt = &receipt
		if mode == "drop-next" {
			r.Receipt = nil
			r.Status = "unknown"
		}
		if mode == "exit-after-effect" {
			r.Status = "exit-after-effect"
		}
	default:
		return Response{Status: "unsupported-action"}, nil
	}
	if persist {
		old := e.state
		e.state = s
		err := e.validate(s.Snapshot.View.Capability.AdapterID, s.Owner)
		e.state = old
		if err != nil {
			return Response{}, err
		}
		if err = e.save(s); err != nil {
			return Response{}, err
		}
		e.state = s
	}
	return r, nil
}

// Serve accepts only bounded canonical messages over inherited private pipes.
func Serve(dir, adapter, owner string, in io.Reader, out io.Writer) error {
	engine, err := Open(dir, adapter, owner)
	if err != nil {
		return err
	}
	defer engine.Close()
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 4096), MaxBytes)
	for scanner.Scan() {
		var req Request
		normalized, decodeErr := wire.Normalize(scanner.Bytes())
		if decodeErr != nil {
			return errors.New("invalid provider message")
		}
		if err = source.DecodeCanonical(normalized, &req); err != nil {
			return errors.New("invalid provider message")
		}
		r, err := engine.Call(context.Background(), req)
		if err != nil {
			return err
		}
		if r.Status == "exit-after-effect" {
			return errors.New("injected provider exit after durable effect")
		}
		body, err := source.Canonical(r)
		if err != nil || len(body) > MaxBytes {
			return errors.New("provider response limit")
		}
		if _, err = out.Write(append(body, '\n')); err != nil {
			return err
		}
	}
	return scanner.Err()
}
