package auth

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestNamespaceAuthorization(t *testing.T) {
	a := NewAuthorizer(fakeAuthorizationClient(map[string]bool{"alice/shop/viewpayload": true}))
	allowed, err := a.Allowed(context.Background(), Identity{Username: "alice"}, "shop", VerbViewPayload)
	if err != nil || !allowed {
		t.Fatalf("allowed=%v err=%v", allowed, err)
	}
	allowed, err = a.Allowed(context.Background(), Identity{Username: "alice"}, "other", VerbViewPayload)
	if err != nil || allowed {
		t.Fatalf("cross-namespace access allowed=%v err=%v", allowed, err)
	}
}

func TestSubjectAccessReviewUsesCorePodsAndIdentityGroups(t *testing.T) {
	var captured *authorizationv1.SubjectAccessReviewSpec
	client := subjectAccessReviewClient(func(review *authorizationv1.SubjectAccessReview) (*authorizationv1.SubjectAccessReview, error) {
		spec := review.Spec
		spec.Groups = append([]string(nil), review.Spec.Groups...)
		captured = &spec
		review.Status.Allowed = true
		return review, nil
	})
	groups := []string{"system:authenticated", "developers"}
	allowed, err := NewAuthorizer(client).Allowed(context.Background(), Identity{Username: "alice", Groups: groups}, "shop", VerbCapture)
	if err != nil || !allowed {
		t.Fatalf("allowed=%v err=%v", allowed, err)
	}
	groups[1] = "changed-after-call"
	if captured == nil {
		t.Fatal("no SubjectAccessReview received")
	}
	if captured.User != "alice" || !reflect.DeepEqual(captured.Groups, []string{"system:authenticated", "developers"}) {
		t.Fatalf("SAR user/groups=%q/%v", captured.User, captured.Groups)
	}
	attributes := captured.ResourceAttributes
	if attributes == nil || attributes.Group != "" || attributes.Resource != "pods" || attributes.Namespace != "shop" || attributes.Verb != "capture" {
		t.Fatalf("SAR resource attributes=%#v", attributes)
	}
}

func TestResourceAuthorizationUsesCompleteAttributesAndSeparateCacheEntries(t *testing.T) {
	var reviews []*authorizationv1.ResourceAttributes
	client := subjectAccessReviewClient(func(review *authorizationv1.SubjectAccessReview) (*authorizationv1.SubjectAccessReview, error) {
		attributes := review.Spec.ResourceAttributes
		reviews = append(reviews, attributes)
		review.Status.Allowed = attributes.Group == "apps" && attributes.Resource == "deployments" && attributes.Verb == "list"
		return review, nil
	})
	a := NewAuthorizer(client)
	identity := Identity{Username: "alice"}
	allowed, err := a.AllowedResource(context.Background(), identity, ResourceAccess{Namespace: "shop", Group: "apps", Resource: "deployments", Verb: "list"})
	if err != nil || !allowed {
		t.Fatalf("apps list allowed=%v err=%v", allowed, err)
	}
	allowed, err = a.AllowedResource(context.Background(), identity, ResourceAccess{Namespace: "shop", Resource: "pods", Verb: "list"})
	if err != nil || allowed {
		t.Fatalf("core list reused apps decision: allowed=%v err=%v", allowed, err)
	}
	allowed, err = a.AllowedResource(context.Background(), identity, ResourceAccess{Namespace: "shop", Group: "apps", Resource: "deployments", Verb: "list"})
	if err != nil || !allowed || len(reviews) != 2 {
		t.Fatalf("resource cache did not reuse exact key: allowed=%v err=%v reviews=%d", allowed, err, len(reviews))
	}
	if reviews[0].Namespace != "shop" || reviews[0].Group != "apps" || reviews[0].Resource != "deployments" || reviews[0].Verb != "list" {
		t.Fatalf("incomplete SAR attributes: %#v", reviews[0])
	}
}

func TestAuthorizationCacheKeyIncludesGroups(t *testing.T) {
	var calls atomic.Int32
	client := subjectAccessReviewClient(func(review *authorizationv1.SubjectAccessReview) (*authorizationv1.SubjectAccessReview, error) {
		calls.Add(1)
		review.Status.Allowed = len(review.Spec.Groups) == 1 && review.Spec.Groups[0] == "operators"
		return review, nil
	})
	a := NewAuthorizer(client)
	for _, test := range []struct {
		groups []string
		want   bool
	}{
		{groups: []string{"developers"}, want: false},
		{groups: []string{"operators"}, want: true},
		{groups: []string{"developers"}, want: false},
		{groups: []string{"operators"}, want: true},
	} {
		allowed, err := a.Allowed(context.Background(), Identity{Username: "alice", Groups: test.groups}, "shop", VerbViewTraffic)
		if err != nil || allowed != test.want {
			t.Fatalf("groups=%v allowed=%v err=%v, want %v", test.groups, allowed, err, test.want)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("SAR calls=%d, want one per distinct group set", calls.Load())
	}
}

func TestAuthorizationCacheGroupEncodingCannotCollide(t *testing.T) {
	var calls atomic.Int32
	client := subjectAccessReviewClient(func(review *authorizationv1.SubjectAccessReview) (*authorizationv1.SubjectAccessReview, error) {
		calls.Add(1)
		review.Status.Allowed = reflect.DeepEqual(review.Spec.Groups, []string{"a", "b"})
		return review, nil
	})
	a := NewAuthorizer(client)
	allowed, err := a.Allowed(context.Background(), Identity{Username: "alice", Groups: []string{"a\x00b"}}, "shop", VerbViewTraffic)
	if err != nil || allowed {
		t.Fatalf("single embedded-NUL group allowed=%v err=%v, want denial", allowed, err)
	}
	allowed, err = a.Allowed(context.Background(), Identity{Username: "alice", Groups: []string{"a", "b"}}, "shop", VerbViewTraffic)
	if err != nil || !allowed {
		t.Fatalf("distinct two-group identity reused colliding cache entry: allowed=%v err=%v", allowed, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("SAR calls=%d, want separate reviews for collision-resistant group keys", calls.Load())
	}
}

func TestAuthorizationCacheExpiresAfterThirtySeconds(t *testing.T) {
	now := time.Now()
	var calls atomic.Int32
	client := subjectAccessReviewClient(func(review *authorizationv1.SubjectAccessReview) (*authorizationv1.SubjectAccessReview, error) {
		review.Status.Allowed = calls.Add(1) == 1
		return review, nil
	})
	a := NewAuthorizer(client)
	a.now = func() time.Time { return now }
	identity := Identity{Username: "alice"}
	for i := 0; i < 2; i++ {
		allowed, err := a.Allowed(context.Background(), identity, "shop", VerbViewTraffic)
		if err != nil || !allowed {
			t.Fatalf("cached call %d allowed=%v err=%v", i, allowed, err)
		}
	}
	now = now.Add(29 * time.Second)
	allowed, err := a.Allowed(context.Background(), identity, "shop", VerbViewTraffic)
	if err != nil || !allowed || calls.Load() != 1 {
		t.Fatalf("29-second cache allowed=%v calls=%d err=%v", allowed, calls.Load(), err)
	}
	now = now.Add(time.Second)
	allowed, err = a.Allowed(context.Background(), identity, "shop", VerbViewTraffic)
	if err != nil || allowed || calls.Load() != 2 {
		t.Fatalf("expired cache allowed=%v calls=%d err=%v, want refreshed denial", allowed, calls.Load(), err)
	}
}

func TestAuthorizationCacheSweepsNeverRevisitedEntriesAndBoundsUsers(t *testing.T) {
	now := time.Unix(1000, 0)
	a := NewAuthorizer(fakeAuthorizationClient(map[string]bool{}))
	a.now = func() time.Time { return now }
	a.maxEntries = 3
	a.maxPerUser = 2
	for _, namespace := range []string{"one", "two", "three"} {
		allowed, err := a.Allowed(context.Background(), Identity{Username: "alice"}, namespace, VerbViewTraffic)
		if err != nil || allowed {
			t.Fatalf("namespace %s allowed=%v err=%v, want fresh denial", namespace, allowed, err)
		}
	}
	a.mu.Lock()
	count := len(a.cache)
	a.mu.Unlock()
	if count != 2 {
		t.Fatalf("per-user cache entries=%d, want bounded 2", count)
	}
	now = now.Add(authorizationCacheTTL + time.Second)
	allowed, err := a.Allowed(context.Background(), Identity{Username: "bob"}, "fresh", VerbViewTraffic)
	if err != nil || allowed {
		t.Fatalf("bob allowed=%v err=%v, want fresh denial", allowed, err)
	}
	a.mu.Lock()
	count = len(a.cache)
	_, retainedAlice := a.cache[authorizationKey{user: "alice", namespace: "one", resource: "pods", verb: string(VerbViewTraffic)}]
	a.mu.Unlock()
	if retainedAlice || count != 1 {
		t.Fatalf("expired SAR entries retained=%v total=%d", retainedAlice, count)
	}
	for _, namespace := range []string{"four", "five", "six"} {
		_, _ = a.Allowed(context.Background(), Identity{Username: "bob"}, namespace, VerbViewTraffic)
	}
	a.mu.Lock()
	count = len(a.cache)
	a.mu.Unlock()
	if count > 3 {
		t.Fatalf("global SAR cache entries=%d, want at most 3", count)
	}
}

func TestAuthorizationErrorsFailClosedAndAreNotCached(t *testing.T) {
	var calls atomic.Int32
	client := subjectAccessReviewClient(func(review *authorizationv1.SubjectAccessReview) (*authorizationv1.SubjectAccessReview, error) {
		if calls.Add(1) == 1 {
			return nil, errors.New("authorization API unavailable")
		}
		review.Status.Allowed = true
		return review, nil
	})
	a := NewAuthorizer(client)
	allowed, err := a.Allowed(context.Background(), Identity{Username: "alice"}, "shop", VerbViewTraffic)
	if err == nil || allowed {
		t.Fatalf("allowed=%v err=%v, want fail-closed error", allowed, err)
	}
	allowed, err = a.Allowed(context.Background(), Identity{Username: "alice"}, "shop", VerbViewTraffic)
	if err != nil || !allowed || calls.Load() != 2 {
		t.Fatalf("retry allowed=%v calls=%d err=%v", allowed, calls.Load(), err)
	}
}

func TestAuthorizationDeniedOverridesAllowed(t *testing.T) {
	client := subjectAccessReviewClient(func(review *authorizationv1.SubjectAccessReview) (*authorizationv1.SubjectAccessReview, error) {
		review.Status.Allowed = true
		review.Status.Denied = true
		return review, nil
	})
	allowed, err := NewAuthorizer(client).Allowed(context.Background(), Identity{Username: "alice"}, "shop", VerbCapture)
	if err != nil || allowed {
		t.Fatalf("allowed=%v err=%v, want explicit denial", allowed, err)
	}
}

func TestAuthorizationRejectsMissingUserOrNamespaceWithoutSAR(t *testing.T) {
	var calls atomic.Int32
	client := subjectAccessReviewClient(func(review *authorizationv1.SubjectAccessReview) (*authorizationv1.SubjectAccessReview, error) {
		calls.Add(1)
		review.Status.Allowed = true
		return review, nil
	})
	a := NewAuthorizer(client)
	for _, test := range []struct {
		identity  Identity
		namespace string
	}{
		{identity: Identity{}, namespace: "shop"},
		{identity: Identity{Username: "alice"}, namespace: ""},
	} {
		allowed, err := a.Allowed(context.Background(), test.identity, test.namespace, VerbViewTraffic)
		if err != nil || allowed {
			t.Fatalf("identity=%#v namespace=%q allowed=%v err=%v", test.identity, test.namespace, allowed, err)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("invalid requests caused %d SAR calls", calls.Load())
	}
}

func fakeAuthorizationClient(allowed map[string]bool) SubjectAccessReviewClient {
	return subjectAccessReviewClient(func(review *authorizationv1.SubjectAccessReview) (*authorizationv1.SubjectAccessReview, error) {
		attributes := review.Spec.ResourceAttributes
		key := strings.Join([]string{review.Spec.User, attributes.Namespace, attributes.Verb}, "/")
		review.Status.Allowed = allowed[key]
		return review, nil
	})
}

func subjectAccessReviewClient(respond func(*authorizationv1.SubjectAccessReview) (*authorizationv1.SubjectAccessReview, error)) SubjectAccessReviewClient {
	client := fake.NewClientset()
	client.Fake.PrependReactor("create", "subjectaccessreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
		review := action.(k8stesting.CreateAction).GetObject().(*authorizationv1.SubjectAccessReview).DeepCopy()
		response, err := respond(review)
		if err != nil {
			return true, nil, err
		}
		return true, response, nil
	})
	return client.AuthorizationV1().SubjectAccessReviews()
}
