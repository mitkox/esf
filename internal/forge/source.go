package forge

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/mitkox/esf/internal/identity"
)

// Capabilities declares what a configured source adapter can do. Intake checks
// the capability it needs instead of assuming every adapter supports it.
type Capabilities struct {
	// ResolveActor reports whether the adapter can resolve a requester through
	// the provider and report that actor's repository permission.
	ResolveActor bool
	// ListWorkItems reports whether the adapter can list work items modified
	// since a time, which the reconciliation sweep needs.
	ListWorkItems bool
}

// ActorAuthority is a provider-resolved requester.
//
// Actor is the identity the provider established. CanWrite is the provider's
// answer for "may this actor write the mapped repository", not a payload claim.
// Detail is a short, non-secret reason used in audit entries.
type ActorAuthority struct {
	Actor    identity.Actor
	CanWrite bool
	Detail   string
}

// Source is one configured forge or tracker adapter.
//
// Intake uses Name as the configured source key (never a payload field) and
// resolves actor permission through ResolveActor. The reconciliation sweep uses
// WorkItemsSince; an adapter without that capability fails the sweep closed.
type Source interface {
	Name() string
	Capabilities() Capabilities
	ResolveActor(ctx context.Context, requester string) (ActorAuthority, error)
	WorkItemsSince(ctx context.Context, since time.Time) ([]RawWorkItem, error)
}

// SourceConfig is one operator-declared source key.
type SourceConfig struct {
	// Kind selects the adapter implementation registered for it.
	Kind string `toml:"kind"`
	// APIKeyFile is an optional provider credential path. It is read through
	// the shared private-file reader and is never printed or stored in a
	// change, an audit entry or evidence.
	APIKeyFile string `toml:"api_key_file"`
	// RepositoryPermission is the provider permission name intake requires.
	// Empty defaults to write access.
	RepositoryPermission string `toml:"repository_permission"`
}

// SourceFactory builds one adapter for a configured source key.
type SourceFactory func(key string, cfg SourceConfig) (Source, error)

var (
	sourceMu        sync.RWMutex
	sourceFactories = map[string]SourceFactory{}
)

// RegisterSourceKind registers a provider adapter kind. It is called from the
// adapter's package (the GitHub reference adapter registers "github"), so a
// binary only accepts the source kinds it actually implements.
func RegisterSourceKind(kind string, factory SourceFactory) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" || factory == nil {
		return
	}
	sourceMu.Lock()
	defer sourceMu.Unlock()
	sourceFactories[kind] = factory
}

// RegisteredSourceKinds returns the adapter kinds this binary implements.
func RegisteredSourceKinds() []string {
	sourceMu.RLock()
	defer sourceMu.RUnlock()
	kinds := make([]string, 0, len(sourceFactories))
	for kind := range sourceFactories {
		kinds = append(kinds, kind)
	}
	return kinds
}

// SourceKindRegistered reports whether this binary implements a source kind.
func SourceKindRegistered(kind string) bool {
	kind = strings.ToLower(strings.TrimSpace(kind))
	sourceMu.RLock()
	defer sourceMu.RUnlock()
	_, ok := sourceFactories[kind]
	return ok
}

// NewSource builds the adapter configured for one source key. An unregistered
// kind fails closed: a listener must never serve a source it cannot resolve
// actors through.
func NewSource(key string, cfg SourceConfig) (Source, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil, errors.New("forge: source key is required")
	}
	kind := strings.ToLower(strings.TrimSpace(cfg.Kind))
	if kind == "" {
		return nil, fmt.Errorf("forge: source %q has no kind", key)
	}
	sourceMu.RLock()
	factory, ok := sourceFactories[kind]
	sourceMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("forge: source kind %q is not implemented by this binary; the provider adapter must register it", kind)
	}
	source, err := factory(key, cfg)
	if err != nil {
		return nil, fmt.Errorf("forge: source %q: %w", key, err)
	}
	if source == nil {
		return nil, fmt.Errorf("forge: source %q factory returned no adapter", key)
	}
	return source, nil
}

// operatorSource is the CLI and schedule channel.
//
// It is not a provider: it is reachable only by an operator who already holds
// the host configuration and credential files, so write permission is the
// operator's by construction. It never claims a provider-verified human actor,
// and it can never satisfy a human-required approval.
type operatorSource struct {
	name      string
	requester string
	actor     identity.Actor
	canWrite  bool
}

// OperatorSource returns the source adapter for an operator channel.
func OperatorSource(name, requester string, actor identity.Actor) Source {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "cli"
	}
	if strings.TrimSpace(actor.ID) == "" {
		actor = identity.Actor{ID: "operator", Source: identity.SourceCLI}
	}
	return &operatorSource{name: name, requester: requester, actor: actor, canWrite: true}
}

func (s *operatorSource) Name() string { return s.name }

// Capabilities reports no provider work-item listing: a schedule is driven by
// the operator's own trigger, and the sweep is a provider feature.
func (s *operatorSource) Capabilities() Capabilities {
	return Capabilities{ResolveActor: true, ListWorkItems: false}
}

func (s *operatorSource) ResolveActor(_ context.Context, requester string) (ActorAuthority, error) {
	if strings.TrimSpace(requester) == "" {
		requester = s.requester
	}
	return ActorAuthority{Actor: s.actor, CanWrite: s.canWrite, Detail: "operator channel"}, nil
}

func (s *operatorSource) WorkItemsSince(context.Context, time.Time) ([]RawWorkItem, error) {
	return nil, errors.New("forge: the operator channel does not list provider work items")
}
