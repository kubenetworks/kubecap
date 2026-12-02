package rpc

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"

	agentv1 "github.com/kubenetworks/kubecap/api/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

const (
	ServerURI = "spiffe://kubecap/server"
	AgentURI  = "spiffe://kubecap/agent"
)

func VerifyURI(certificate *x509.Certificate, expectedURI string) error {
	if certificate == nil {
		return fmt.Errorf("certificate is required for URI SAN %q", expectedURI)
	}
	for _, uri := range certificate.URIs {
		if uri.String() == expectedURI {
			return nil
		}
	}
	return fmt.Errorf("certificate must contain URI SAN %q", expectedURI)
}

func NewServer(service *Service, caPath, serverCertPath, serverKeyPath string, options ...grpc.ServerOption) (*grpc.Server, error) {
	serverCertificate, err := tls.LoadX509KeyPair(serverCertPath, serverKeyPath)
	if err != nil {
		return nil, fmt.Errorf("load Agent server certificate: %w", err)
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("read client CA: %w", err)
	}
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("parse client CA %q", caPath)
	}
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{serverCertificate},
		ClientCAs:    clientCAs,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
		VerifyPeerCertificate: func(_ [][]byte, verifiedChains [][]*x509.Certificate) error {
			if len(verifiedChains) == 0 || len(verifiedChains[0]) == 0 {
				return fmt.Errorf("client certificate has no verified chain")
			}
			return VerifyURI(verifiedChains[0][0], ServerURI)
		},
	}
	serverOptions := append([]grpc.ServerOption{grpc.Creds(credentials.NewTLS(tlsConfig))}, options...)
	server := grpc.NewServer(serverOptions...)
	agentv1.RegisterAgentServer(server, service)
	return server, nil
}
