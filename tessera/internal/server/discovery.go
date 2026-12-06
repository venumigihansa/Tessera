package server

import (
	"net/http"

	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
	"github.com/tessera-agent-id/tessera/tessera/internal/scope"
)

// GrantTypeTokenExchange is the RFC 8693 grant type URN.
const GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"

// Metadata is the RFC 8414 authorization server metadata document.
type Metadata struct {
	Issuer                                     string   `json:"issuer"`
	AuthorizationEndpoint                      string   `json:"authorization_endpoint"`
	TokenEndpoint                              string   `json:"token_endpoint"`
	JWKSURI                                    string   `json:"jwks_uri"`
	RevocationEndpoint                         string   `json:"revocation_endpoint"`
	RevocationEndpointAuthMethodsSupported     []string `json:"revocation_endpoint_auth_methods_supported"`
	IntrospectionEndpoint                      string   `json:"introspection_endpoint"`
	ScopesSupported                            []string `json:"scopes_supported"`
	ResponseTypesSupported                     []string `json:"response_types_supported"`
	ResponseModesSupported                     []string `json:"response_modes_supported"`
	GrantTypesSupported                        []string `json:"grant_types_supported"`
	TokenEndpointAuthMethodsSupported          []string `json:"token_endpoint_auth_methods_supported"`
	TokenEndpointAuthSigningAlgValuesSupported []string `json:"token_endpoint_auth_signing_alg_values_supported"`
	CodeChallengeMethodsSupported              []string `json:"code_challenge_methods_supported"`
	AuthorizationResponseISSParameterSupported bool     `json:"authorization_response_iss_parameter_supported"`
	ClientIDMetadataDocumentSupported          bool     `json:"client_id_metadata_document_supported"`
}

// NewMetadata builds Tessera's discovery document for the given issuer URL.
//
// It advertises only what Tessera actually implements.
func NewMetadata(issuer string) Metadata {
	alg := string(tokencheck.Algorithm)
	return Metadata{
		Issuer:                                 issuer,
		AuthorizationEndpoint:                  issuer + "/authorize",
		TokenEndpoint:                          issuer + "/token",
		JWKSURI:                                issuer + "/.well-known/jwks.json",
		RevocationEndpoint:                     issuer + "/revoke",
		RevocationEndpointAuthMethodsSupported: []string{"private_key_jwt", "none"},
		IntrospectionEndpoint:                  issuer + "/introspect",
		ScopesSupported:                        scope.Supported,
		// OAuth 2.1 / RFC 9700: code flow only, no implicit, no password grant.
		ResponseTypesSupported: []string{"code"},
		ResponseModesSupported: []string{"query"},
		GrantTypesSupported: []string{
			"authorization_code",
			"client_credentials",
			GrantTypeTokenExchange,
		},
		// private_key_jwt for agents (RFC 7523); none for public PKCE clients.
		TokenEndpointAuthMethodsSupported:          []string{"private_key_jwt", "none"},
		TokenEndpointAuthSigningAlgValuesSupported: []string{alg},
		CodeChallengeMethodsSupported:              []string{"S256"},
		AuthorizationResponseISSParameterSupported: true, // RFC 9207
		// Client ID Metadata Documents are a stretch goal: pre-registered clients only.
		ClientIDMetadataDocumentSupported: false,
	}
}

func (s *Server) handleMetadata(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=3600")
	writeJSON(w, http.StatusOK, s.metadata)
}

func (s *Server) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	// Short cache: validators refetch on unknown kid anyway, and a short
	// max-age keeps key rotation quick.
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, s.keys.JWKS())
}
