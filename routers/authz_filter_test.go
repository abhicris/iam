// Copyright 2026 The Hanzo Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package routers

import (
	"net/http"
	"testing"
)

// TestGetUrlPath_NormalizesV1IamOAuth verifies that both the legacy bare
// (/login/oauth/*, /oauth/*) and canonical /v1/iam/-prefixed OAuth surfaces
// collapse to the same authz resource so the anonymous policy applies. Without
// this, public OIDC clients hitting /v1/iam/login/oauth/access_token saw
// `{"status":"error","msg":"Unauthorized operation"}` because Casbin matched
// against the full prefixed path and no policy granted anonymous access.
func TestGetUrlPath_NormalizesV1IamOAuth(t *testing.T) {
	cases := []struct {
		name string
		path string
		want string
	}{
		// /login/oauth surface — bare + /v1/iam-prefixed must both collapse.
		{"login_oauth_authorize", "/login/oauth/authorize", "/login/oauth"},
		{"v1_iam_login_oauth_authorize", "/v1/iam/login/oauth/authorize", "/login/oauth"},
		{"v1_iam_login_oauth_access_token", "/v1/iam/login/oauth/access_token", "/login/oauth"},
		{"v1_iam_login_oauth_refresh_token", "/v1/iam/login/oauth/refresh_token", "/login/oauth"},

		// /oauth/* RFC aliases — bare + /v1/iam-prefixed must both collapse.
		{"oauth_authorize", "/oauth/authorize", "/login/oauth"},
		{"v1_iam_oauth_authorize", "/v1/iam/oauth/authorize", "/login/oauth"},
		{"oauth_token", "/oauth/token", "/login/oauth"},
		{"v1_iam_oauth_token", "/v1/iam/oauth/token", "/login/oauth"},
		{"oauth_access_token", "/oauth/access_token", "/login/oauth"},
		{"v1_iam_oauth_access_token", "/v1/iam/oauth/access_token", "/login/oauth"},
		{"oauth_introspect", "/oauth/introspect", "/login/oauth"},
		{"v1_iam_oauth_introspect", "/v1/iam/oauth/introspect", "/login/oauth"},
		{"oauth_revoke", "/oauth/revoke", "/login/oauth"},
		{"v1_iam_oauth_revoke", "/v1/iam/oauth/revoke", "/login/oauth"},

		// userinfo, device, logout collapse to their existing canonical /v1/iam/* paths.
		{"oauth_userinfo", "/oauth/userinfo", "/v1/iam/userinfo"},
		{"v1_iam_oauth_userinfo", "/v1/iam/oauth/userinfo", "/v1/iam/userinfo"},
		{"oauth_device", "/oauth/device", "/v1/iam/device-auth"},
		{"v1_iam_oauth_device", "/v1/iam/oauth/device", "/v1/iam/device-auth"},
		{"oauth_logout", "/oauth/logout", "/v1/iam/logout"},
		{"v1_iam_oauth_logout", "/v1/iam/oauth/logout", "/v1/iam/logout"},

		// Non-OAuth paths must pass through unchanged.
		{"healthz", "/healthz", "/healthz"},
		{"v1_iam_healthz", "/v1/iam/healthz", "/v1/iam/healthz"},
		{"v1_iam_login", "/v1/iam/login", "/v1/iam/login"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := newTestCtx(http.MethodGet, tc.path, "127.0.0.1")
			got := getUrlPath(ctx)
			if got != tc.want {
				t.Fatalf("getUrlPath(%q) = %q; want %q", tc.path, got, tc.want)
			}
		})
	}
}

// TestGetUrlPath_CollapsesNonOAuthPrefixes covers the remaining getUrlPath
// branches not exercised by TestGetUrlPath_NormalizesV1IamOAuth: the CAS
// validate-suffix collapse, the /scim prefix, the /oauth/refresh alias, and
// the /v1/iam/{webauthn,saml/redirect} prefixes. Without these tests, a
// refactor that drops one of the CAS suffixes — or stops matching
// /v1/iam/webauthn/* — would silently route anonymous requests through the
// default authz path and break passkey / SAML / CAS clients.
func TestGetUrlPath_CollapsesNonOAuthPrefixes(t *testing.T) {
	cases := []struct {
		name string
		path string
		want string
	}{
		// CAS validate-suffix collapse — every documented CAS suffix must
		// resolve to /cas so the anonymous CAS policy applies.
		{"cas_service_validate", "/cas/serviceValidate", "/cas"},
		{"cas_proxy", "/cas/proxy", "/cas"},
		{"cas_proxy_validate", "/cas/proxyValidate", "/cas"},
		{"cas_validate", "/cas/validate", "/cas"},
		{"cas_p3_service_validate", "/cas/p3/serviceValidate", "/cas"},
		{"cas_p3_proxy_validate", "/cas/p3/proxyValidate", "/cas"},
		{"cas_saml_validate", "/cas/samlValidate", "/cas"},
		{"cas_app_service_validate", "/cas/myapp/serviceValidate", "/cas"},
		// CAS path that does NOT match a validate suffix must pass through.
		{"cas_login_passthrough", "/cas/login", "/cas/login"},

		// /scim prefix — any sub-path collapses to /scim.
		{"scim_users", "/scim/Users", "/scim"},
		{"scim_groups", "/scim/Groups", "/scim"},
		{"scim_schemas", "/scim/Schemas", "/scim"},

		// /oauth/refresh alias — present in the switch but absent from the
		// existing test matrix.
		{"oauth_refresh", "/oauth/refresh", "/login/oauth"},
		{"v1_iam_oauth_refresh", "/v1/iam/oauth/refresh", "/login/oauth"},

		// /v1/iam/webauthn — passkey registration / assertion must collapse.
		{"webauthn_signup_begin", "/v1/iam/webauthn/signup/begin", "/v1/iam/webauthn"},
		{"webauthn_signin_finish", "/v1/iam/webauthn/signin/finish", "/v1/iam/webauthn"},

		// /v1/iam/saml/redirect — anonymous SAML AuthnRequest entry.
		{"saml_redirect_default", "/v1/iam/saml/redirect/built-in/app-built-in", "/v1/iam/saml/redirect"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := newTestCtx(http.MethodGet, tc.path, "127.0.0.1")
			got := getUrlPath(ctx)
			if got != tc.want {
				t.Fatalf("getUrlPath(%q) = %q; want %q", tc.path, got, tc.want)
			}
		})
	}
}
