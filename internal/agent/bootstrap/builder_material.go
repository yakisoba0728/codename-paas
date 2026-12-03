package bootstrap

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/agent/secretfiles"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

const buildMaterialTTL = work.BuildCredentialTTL

var errBuildMaterial = errors.New("build credentials do not match the signed input")

type buildMaterialScope struct {
	installation, organization, operation, target, agent, artifact work.ID
	scope                                                          workcodec.BuildScope
}

func builderMaterialScope(envelope runtime.VerifiedEnvelope, scope workcodec.BuildScope) buildMaterialScope {
	key, target := envelope.Key(), envelope.Target()
	return buildMaterialScope{key.InstallationID, key.OrganizationID, key.OperationID, key.TargetID, target.AgentID,
		envelope.Action().Resource().ID, scope}
}

type heldBuildMaterial struct {
	version work.ID
	purpose string
	value   secretvalue.Value
	expires time.Time
	timer   *time.Timer
}

type buildMaterialVault struct {
	node   *secretfiles.Node
	mu     sync.Mutex
	sets   map[buildMaterialScope]map[string]*heldBuildMaterial
	closed bool
}

func (v *buildMaterialVault) deliver(ctx context.Context, envelope runtime.VerifiedEnvelope, action workcodec.BuildDelivery) error {
	scope := builderMaterialScope(envelope, action.Scope)
	material := secretfiles.BuildMaterial{Generation: action.Scope.Enrollment, KeyID: action.KeyID,
		Secret: action.Secret, Version: action.Version, Purpose: action.Purpose, Sealed: action.Sealed}
	return v.node.OpenBuildMaterial(ctx, envelope, material, workcodec.BuildDeliveryBinding, func(raw []byte) error {
		if action.Purpose == "source-key" && !validInstallationToken(raw) {
			return errBuildMaterial
		}
		return v.hold(scope, action, raw)
	})
}

func validInstallationToken(raw []byte) bool {
	if len(raw) == 0 || len(raw) > 255 {
		return false
	}
	for _, c := range raw {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func (v *buildMaterialVault) hold(scope buildMaterialScope, action workcodec.BuildDelivery, raw []byte) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return errBuildMaterial
	}
	set := v.sets[scope]
	if set == nil {
		if len(v.sets) >= 16 {
			return errBuildMaterial
		}
		set = make(map[string]*heldBuildMaterial)
		v.sets[scope] = set
	}
	entry := set[action.Key]
	if entry != nil {
		entry.clear()
	} else if len(set) >= 64 {
		return errBuildMaterial
	}
	entry = &heldBuildMaterial{version: action.Version, purpose: action.Purpose, value: secretvalue.New(raw),
		expires: time.Now().Add(buildMaterialTTL)}
	set[action.Key] = entry
	entry.timer = time.AfterFunc(buildMaterialTTL, func() { v.expire(scope, action.Key, entry) })
	return nil
}

func (v *buildMaterialVault) expire(scope buildMaterialScope, key string, entry *heldBuildMaterial) {
	v.mu.Lock()
	defer v.mu.Unlock()
	set := v.sets[scope]
	if set[key] == entry {
		entry.value.Destroy()
		delete(set, key)
		if len(set) == 0 {
			delete(v.sets, scope)
		}
	}
}

func (v *buildMaterialVault) take(scope buildMaterialScope) map[string]*heldBuildMaterial {
	v.mu.Lock()
	defer v.mu.Unlock()
	set := v.sets[scope]
	delete(v.sets, scope)
	for _, entry := range set {
		entry.timer.Stop()
	}
	return set
}

func (v *buildMaterialVault) Close() error {
	v.mu.Lock()
	v.closed = true
	for _, set := range v.sets {
		clearBuildMaterial(set)
	}
	clear(v.sets)
	v.mu.Unlock()
	v.node.Revoke()
	return nil
}

func (m *heldBuildMaterial) clear() {
	m.timer.Stop()
	m.value.Destroy()
}

func clearBuildMaterial(set map[string]*heldBuildMaterial) {
	for _, entry := range set {
		entry.clear()
	}
}

func matchBuildMaterial(material *heldBuildMaterial, purpose, version string, now time.Time) bool {
	return material != nil && material.purpose == purpose && now.Before(material.expires) &&
		(version == "" || strings.EqualFold(material.version.String(), version))
}
