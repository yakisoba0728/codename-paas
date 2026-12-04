package rest

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strconv"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const (
	specGitSourceField  = "/spec/source/git/sourceRef"
	specGitRefField     = "/spec/source/git/ref"
	specGitURLField     = "/spec/source/git/url"
	specGitContextField = "/spec/source/git/context"
	specRegistryField   = "/spec/build/registryRef"
)

type declaredGitBinding struct {
	key, path, branch string
	source, registry  work.ID
}

func declaredGitBindings(pointer string, docs []declaration) ([]declaredGitBinding, []server.FieldIssue) {
	var bindings []declaredGitBinding
	var issues []server.FieldIssue
	for i, doc := range docs {
		var spec server.ApplicationSpec
		if doc.Kind != "Application" || json.Unmarshal(doc.Spec, &spec) != nil {
			continue
		}
		path := pointer + strconv.Itoa(i)
		binding, invalid := applicationGitBinding(doc.key(), path, spec)
		for _, field := range invalid {
			issues = append(issues, server.FieldIssue{Path: path + field, Code: string(errcode.REQ006)})
		}
		if binding.source != (work.ID{}) && binding.registry != (work.ID{}) {
			bindings = append(bindings, binding)
		}
	}
	return bindings, issues
}

func applicationGitBinding(key, path string, spec server.ApplicationSpec) (declaredGitBinding, []string) {
	var invalid []string
	for _, name := range slices.Sorted(maps.Keys(spec.Services)) {
		if build := spec.Services[name].Build; build != nil && build.RegistryRef != nil {
			invalid = append(invalid, "/spec/services/"+name+"/build/registryRef")
		}
	}
	if spec.Source == nil || spec.Source.Git == nil {
		if spec.Build != nil && spec.Build.RegistryRef != nil {
			invalid = append(invalid, specRegistryField)
		}
		return declaredGitBinding{}, invalid
	}
	git := spec.Source.Git
	if !validate.GitSourceURL(git.Url) {
		invalid = append(invalid, specGitURLField)
	}
	if git.Context != nil && !validate.GitBuildContext(*git.Context) {
		invalid = append(invalid, specGitContextField)
	}
	binding := declaredGitBinding{key: key, path: path, branch: git.Ref}
	if git.SourceRef == nil || *git.SourceRef == (server.UID{}) {
		invalid = append(invalid, specGitSourceField)
	} else {
		binding.source = work.ID(*git.SourceRef)
	}
	if spec.Build == nil || spec.Build.RegistryRef == nil || *spec.Build.RegistryRef == (server.UID{}) {
		invalid = append(invalid, specRegistryField)
	} else {
		binding.registry = work.ID(*spec.Build.RegistryRef)
	}
	return binding, invalid
}

func (s *strictServer) bindGitSpec(ctx context.Context, tx ports.TenantTx, action model.Action,
	ref declaredGitBinding) (ports.SpecGitBinding, []string, error) {
	binding, err := s.deps.Edge.Specs.GitBinding(ctx, tx, action, ref.source, ref.registry)
	if err != nil {
		return ports.SpecGitBinding{}, nil, err
	}
	var invalid []string
	switch {
	case binding.SourceID == (work.ID{}):
		invalid = append(invalid, ref.path+specGitSourceField)
	case !validate.SameGitBranch(ref.branch, binding.Branch):
		invalid = append(invalid, ref.path+specGitRefField)
	}
	if binding.RegistryID == (work.ID{}) || binding.PushVersion == (work.ID{}) {
		invalid = append(invalid, ref.path+specRegistryField)
	}
	return binding, invalid, nil
}
