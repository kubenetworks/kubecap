package auth

import (
	"context"
	"fmt"
	"strings"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const maxSessionLifetime = 8 * time.Hour

// Identity is the authenticated Kubernetes user associated with a session.
type Identity struct {
	Username string
	Groups   []string
	Expires  time.Time
}

// TokenReviewClient is the subset of the Kubernetes TokenReview API used for
// login. The bearer token is sent in the request and is never retained here.
type TokenReviewClient interface {
	Create(context.Context, *authenticationv1.TokenReview, metav1.CreateOptions) (*authenticationv1.TokenReview, error)
}

// Authenticator exchanges Kubernetes bearer tokens for opaque local sessions.
type Authenticator struct {
	client   TokenReviewClient
	Sessions *SessionStore
}

func NewAuthenticator(client TokenReviewClient, sessions *SessionStore) *Authenticator {
	return &Authenticator{client: client, Sessions: sessions}
}

func (a *Authenticator) Login(ctx context.Context, token string) (string, Identity, error) {
	if strings.TrimSpace(token) == "" {
		return "", Identity{}, fmt.Errorf("token is required")
	}
	review, err := a.client.Create(ctx, &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{Token: token},
	}, metav1.CreateOptions{})
	if err != nil {
		return "", Identity{}, err
	}
	if review == nil || !review.Status.Authenticated || review.Status.User.Username == "" {
		return "", Identity{}, fmt.Errorf("token is not authenticated")
	}
	identity := Identity{
		Username: review.Status.User.Username,
		Groups:   append([]string(nil), review.Status.User.Groups...),
		Expires:  time.Now().Add(maxSessionLifetime),
	}
	session, err := a.Sessions.Put(identity)
	return session, identity, err
}
