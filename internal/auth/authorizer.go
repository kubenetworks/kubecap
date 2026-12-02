package auth

import (
	"context"
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Verb is a custom Kubernetes verb on core Pod resources.
type Verb string

const (
	VerbCapture     Verb = "capture"
	VerbViewTraffic Verb = "viewtraffic"
	VerbViewPayload Verb = "viewpayload"
)

const (
	authorizationCacheTTL          = 30 * time.Second
	defaultMaxAuthorizationEntries = 4096
	defaultMaxAuthorizationPerUser = 512
)

// SubjectAccessReviewClient is the subset of the Kubernetes authorization API
// used to check namespace-scoped Pod access.
type SubjectAccessReviewClient interface {
	Create(context.Context, *authorizationv1.SubjectAccessReview, metav1.CreateOptions) (*authorizationv1.SubjectAccessReview, error)
}

// ResourceAccess identifies the complete delegated Kubernetes authorization
// decision. Custom Pod verbs and standard apps workload permissions use the same
// fail-closed path and distinct cache keys.
type ResourceAccess struct {
	Namespace string
	Group     string
	Resource  string
	Verb      string
}

type authorizationKey struct {
	user, groups, namespace string
	group, resource         string
	verb                    string
}

type authorizationEntry struct {
	allowed bool
	expires time.Time
}

// Authorizer performs and briefly caches SubjectAccessReviews. API failures are
// never converted into allow decisions or cached as denials.
type Authorizer struct {
	client     SubjectAccessReviewClient
	mu         sync.Mutex
	cache      map[authorizationKey]authorizationEntry
	now        func() time.Time
	maxEntries int
	maxPerUser int
}

func NewAuthorizer(client SubjectAccessReviewClient) *Authorizer {
	return &Authorizer{
		client: client, cache: make(map[authorizationKey]authorizationEntry), now: time.Now,
		maxEntries: defaultMaxAuthorizationEntries, maxPerUser: defaultMaxAuthorizationPerUser,
	}
}

func encodeAuthorizationGroups(groups []string) string {
	var encoded strings.Builder
	var length [8]byte
	for _, group := range groups {
		binary.BigEndian.PutUint64(length[:], uint64(len(group)))
		encoded.Write(length[:])
		encoded.WriteString(group)
	}
	return encoded.String()
}

func (a *Authorizer) Allowed(ctx context.Context, identity Identity, namespace string, verb Verb) (bool, error) {
	return a.AllowedResource(ctx, identity, ResourceAccess{Namespace: namespace, Resource: "pods", Verb: string(verb)})
}

func (a *Authorizer) AllowedResource(ctx context.Context, identity Identity, access ResourceAccess) (bool, error) {
	if identity.Username == "" || access.Namespace == "" || access.Resource == "" || access.Verb == "" {
		return false, nil
	}
	key := authorizationKey{
		user:      identity.Username,
		groups:    encodeAuthorizationGroups(identity.Groups),
		namespace: access.Namespace,
		group:     access.Group,
		resource:  access.Resource,
		verb:      access.Verb,
	}
	now := a.now()
	a.mu.Lock()
	a.sweepExpiredLocked(now)
	entry, ok := a.cache[key]
	a.mu.Unlock()
	if ok && now.Before(entry.expires) {
		return entry.allowed, nil
	}

	review, err := a.client.Create(ctx, &authorizationv1.SubjectAccessReview{
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User:   identity.Username,
			Groups: append([]string(nil), identity.Groups...),
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Namespace: access.Namespace,
				Verb:      access.Verb,
				Group:     access.Group,
				Resource:  access.Resource,
			},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		return false, err
	}
	if review == nil {
		return false, fmt.Errorf("SubjectAccessReview returned no response")
	}
	allowed := review.Status.Allowed && !review.Status.Denied
	a.mu.Lock()
	now = a.now()
	a.sweepExpiredLocked(now)
	if a.hasCapacityLocked(key) {
		a.cache[key] = authorizationEntry{allowed: allowed, expires: now.Add(authorizationCacheTTL)}
	}
	a.mu.Unlock()
	return allowed, nil
}

func (a *Authorizer) sweepExpiredLocked(now time.Time) {
	for key, entry := range a.cache {
		if !now.Before(entry.expires) {
			delete(a.cache, key)
		}
	}
}

func (a *Authorizer) hasCapacityLocked(key authorizationKey) bool {
	if _, exists := a.cache[key]; exists {
		return true
	}
	if len(a.cache) >= a.maxEntries {
		return false
	}
	perUser := 0
	for cached := range a.cache {
		if cached.user == key.user {
			perUser++
		}
	}
	return perUser < a.maxPerUser
}
