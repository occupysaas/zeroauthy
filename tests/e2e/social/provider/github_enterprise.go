package provider

import "net/http"

// GitHub Enterprise stand-ins for the documented oauth2 recipes (Plan 39e).
// They share the GitHub fixture's accounts, codes and tokens, so accounts
// registered through /github/account sign in on every host:
//
//   - GitHub Enterprise Server: web /ghes/login/oauth/*, API /ghes/api/v3/*
//   - GHE.com: web /ghecom/login/oauth/*, API /ghecom-api/*
func (p *Provider) serveGitHubEnterprise(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/ghes/login/oauth/authorize":
		p.gitHubEnterpriseAuthorize(w, r, "/ghes")
	case "/ghecom/login/oauth/authorize":
		p.gitHubEnterpriseAuthorize(w, r, "/ghecom")
	case "/ghes/login/oauth/access_token", "/ghecom/login/oauth/access_token":
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		p.gitHubToken(w, r)
	case "/ghes/api/v3/user", "/ghecom-api/user":
		p.gitHubUser(w, r, false)
	case "/ghes/api/v3/user/emails", "/ghecom-api/user/emails":
		p.gitHubEmails(w, r, false)
	default:
		http.NotFound(w, r)
	}
}

func (p *Provider) gitHubEnterpriseAuthorize(w http.ResponseWriter, r *http.Request, prefix string) {
	switch r.Method {
	case http.MethodGet:
		p.gitHubAuthorizePage(w, r, prefix)
	case http.MethodPost:
		p.gitHubAuthorizeSubmit(w, r)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
