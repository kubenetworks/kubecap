package main

import (
	"encoding/base64"
	"testing"

	"k8s.io/client-go/rest"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

func TestLegacyOIDCAuthProviderIsRegistered(t *testing.T) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"exp":4102444800,"iss":"https://issuer.example"}`))
	config := &rest.Config{
		Host: "http://127.0.0.1",
		AuthProvider: &clientcmdapi.AuthProviderConfig{
			Name: "oidc",
			Config: map[string]string{
				"id-token": header + "." + payload + ".", "idp-issuer-url": "https://issuer.example",
				"client-id": "kubecap",
			},
		},
	}
	wrapped, err := rest.HTTPWrappersForConfig(config, nil)
	if err != nil || wrapped == nil {
		t.Fatalf("legacy OIDC auth-provider transport=%v err=%v", wrapped, err)
	}
}
