package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const timeHour = time.Hour

func TestLoginDoesNotRetainToken(t *testing.T) {
	a := NewAuthenticator(fakeAuthenticationClient("alice", []string{"system:authenticated", "developers"}), NewSessionStore(timeHour))
	before := time.Now()
	session, identity, err := a.Login(context.Background(), "raw-secret-token")
	if err != nil || identity.Username != "alice" || session == "raw-secret-token" {
		t.Fatalf("identity=%v session=%q err=%v", identity, session, err)
	}
	if a.Sessions.ContainsToken("raw-secret-token") {
		t.Fatal("raw token retained")
	}
	if !reflect.DeepEqual(identity.Groups, []string{"system:authenticated", "developers"}) {
		t.Fatalf("groups=%v", identity.Groups)
	}
	if identity.Expires.Before(before.Add(8*time.Hour-time.Second)) || identity.Expires.After(time.Now().Add(8*time.Hour+time.Second)) {
		t.Fatalf("expiration=%s, want approximately eight hours", identity.Expires)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(session)
	if err != nil || len(decoded) != 32 || len(session) != 43 {
		t.Fatalf("session is not a random 32-byte base64url ID: length=%d decoded=%d err=%v", len(session), len(decoded), err)
	}
	stored, ok := a.Sessions.Get(session)
	if !ok || !reflect.DeepEqual(stored, identity) {
		t.Fatalf("stored identity=%#v ok=%v, want %#v", stored, ok, identity)
	}
	second, _, err := a.Login(context.Background(), "raw-secret-token")
	if err != nil {
		t.Fatal(err)
	}
	if second == session {
		t.Fatal("separate logins received the same session ID")
	}
}

func TestLoginRejectsInvalidTokensWithoutCreatingSessions(t *testing.T) {
	tests := []struct {
		name  string
		token string
		react k8stesting.ReactionFunc
	}{
		{name: "blank", token: " \t\n"},
		{name: "unauthenticated", token: "unauthenticated-secret", react: func(action k8stesting.Action) (bool, runtime.Object, error) {
			return true, &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{Authenticated: false}}, nil
		}},
		{name: "missing username", token: "nameless-secret", react: func(action k8stesting.Action) (bool, runtime.Object, error) {
			return true, &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{Authenticated: true}}, nil
		}},
		{name: "review error", token: "review-error-secret", react: func(action k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("apiserver unavailable")
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			client := tokenReviewClient(func(review *authenticationv1.TokenReview) (*authenticationv1.TokenReview, error) {
				calls++
				if test.react != nil {
					handled, object, err := test.react(nil)
					if handled {
						if err != nil {
							return nil, err
						}
						return object.(*authenticationv1.TokenReview), nil
					}
				}
				review.Status.Authenticated = true
				review.Status.User.Username = "alice"
				return review, nil
			})
			a := NewAuthenticator(client, NewSessionStore(timeHour))
			session, identity, err := a.Login(context.Background(), test.token)
			if err == nil || session != "" || identity.Username != "" {
				t.Fatalf("session=%q identity=%#v err=%v, want rejection", session, identity, err)
			}
			if a.Sessions.ContainsToken(test.token) {
				t.Fatal("rejected raw token retained")
			}
			if test.name == "blank" && calls != 0 {
				t.Fatalf("blank token caused %d TokenReviews", calls)
			}
		})
	}
}

func TestSessionStoreExpiresEntries(t *testing.T) {
	store := NewSessionStore(timeHour)
	now := time.Now()
	store.now = func() time.Time { return now }
	if session, err := store.Put(Identity{Username: "expired", Expires: now.Add(-time.Second)}); err == nil || session != "" {
		t.Fatalf("session=%q err=%v, want expired identity rejection", session, err)
	}
	session, err := store.Put(Identity{Username: "alice", Expires: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	if _, ok := store.Get(session); ok {
		t.Fatal("session remained valid at its expiration")
	}
	store.mu.Lock()
	_, retained := store.sessions[session]
	store.mu.Unlock()
	if retained {
		t.Fatal("expired session was not deleted")
	}
}

func TestSessionStoreSweepsNeverRevisitedEntriesAndBoundsCapacity(t *testing.T) {
	now := time.Unix(1000, 0)
	store := NewSessionStore(timeHour)
	store.now = func() time.Time { return now }
	store.maxEntries = 2
	store.maxPerUser = 1
	alice, err := store.Put(Identity{Username: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(Identity{Username: "alice"}); !errors.Is(err, ErrSessionCapacity) {
		t.Fatalf("second fresh alice session error=%v, want per-user capacity", err)
	}
	now = now.Add(2 * time.Hour)
	if _, err := store.Put(Identity{Username: "bob"}); err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	_, retained := store.sessions[alice]
	count := len(store.sessions)
	store.mu.Unlock()
	if retained || count != 1 {
		t.Fatalf("never-revisited expired session retained=%v total=%d", retained, count)
	}
	if _, err := store.Put(Identity{Username: "carol"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(Identity{Username: "dave"}); !errors.Is(err, ErrSessionCapacity) {
		t.Fatalf("global capacity error=%v, want ErrSessionCapacity", err)
	}
}

func TestSessionStoreCopiesIdentitiesAndDeletesSessions(t *testing.T) {
	store := NewSessionStore(timeHour)
	groups := []string{"developers"}
	session, err := store.Put(Identity{Username: "alice", Groups: groups, Expires: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	groups[0] = "changed-by-caller"
	identity, ok := store.Get(session)
	if !ok || !reflect.DeepEqual(identity.Groups, []string{"developers"}) {
		t.Fatalf("stored groups=%v ok=%v", identity.Groups, ok)
	}
	identity.Groups[0] = "changed-through-get"
	again, _ := store.Get(session)
	if !reflect.DeepEqual(again.Groups, []string{"developers"}) {
		t.Fatalf("Get exposed stored groups: %v", again.Groups)
	}
	store.Delete(session)
	if _, ok := store.Get(session); ok {
		t.Fatal("deleted session remains valid")
	}
	if store.ContainsToken(session) || store.ContainsToken("raw-secret-token") {
		t.Fatal("session records unexpectedly contain bearer tokens")
	}
}

func TestLoginErrorsDoNotContainRawToken(t *testing.T) {
	const token = "do-not-echo-this-secret"
	client := tokenReviewClient(func(review *authenticationv1.TokenReview) (*authenticationv1.TokenReview, error) {
		return nil, errors.New("TokenReview failed")
	})
	_, _, err := NewAuthenticator(client, NewSessionStore(timeHour)).Login(context.Background(), token)
	if err == nil || strings.Contains(err.Error(), token) {
		t.Fatalf("error=%v contains the raw token", err)
	}
}

func fakeAuthenticationClient(username string, groups []string) TokenReviewClient {
	return tokenReviewClient(func(review *authenticationv1.TokenReview) (*authenticationv1.TokenReview, error) {
		review.Status.Authenticated = true
		review.Status.User.Username = username
		review.Status.User.Groups = append([]string(nil), groups...)
		return review, nil
	})
}

func tokenReviewClient(respond func(*authenticationv1.TokenReview) (*authenticationv1.TokenReview, error)) TokenReviewClient {
	client := fake.NewClientset()
	client.Fake.PrependReactor("create", "tokenreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
		review := action.(k8stesting.CreateAction).GetObject().(*authenticationv1.TokenReview).DeepCopy()
		response, err := respond(review)
		if err != nil {
			return true, nil, err
		}
		return true, response, nil
	})
	return client.AuthenticationV1().TokenReviews()
}
