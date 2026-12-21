package server

import (
	"context"
	"net/http"
	"sort"

	"github.com/Autumn-27/artex/db"
)

// Actor represents the verified authenticated principal attached to each
// protected HTTP request context by requireAuth.
type Actor struct {
	ID          string `json:"id"`
	Username    string `json:"username"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	Role        string `json:"role"`
	SessionID   string `json:"session_id,omitempty"`
}

// Label returns a human-readable identifier for audit/updated_by columns.
func (a Actor) Label() string {
	if a.Email != "" {
		return a.Email
	}
	if a.Username != "" {
		return a.Username
	}
	return a.ID
}

type actorCtxKey struct{}

func withActor(ctx context.Context, a Actor) context.Context {
	return context.WithValue(ctx, actorCtxKey{}, a)
}

func actorFromContext(ctx context.Context) (Actor, bool) {
	a, ok := ctx.Value(actorCtxKey{}).(Actor)
	return a, ok && a.ID != ""
}

// Reusable least-privilege role sets for route declarations.
var (
	rolesAll           = []string{db.RoleReviewer, db.RoleOperator, db.RoleAdmin}
	rolesReviewerAdmin = []string{db.RoleReviewer, db.RoleAdmin}
	rolesOperatorAdmin = []string{db.RoleOperator, db.RoleAdmin}
	rolesAdminOnly     = []string{db.RoleAdmin}
)

// rbacRouter wraps http.ServeMux so every /api/ route explicitly declares
// either Public access or an allowlist of roles. Any route lacking a policy is
// denied by default (HTTP 403) in requireAuth.
type rbacRouter struct {
	mux           *http.ServeMux
	publicRoutes  map[string]bool
	routePolicies map[string]map[string]bool
}

func newRBACRouter() *rbacRouter {
	return &rbacRouter{
		mux:           http.NewServeMux(),
		publicRoutes:  make(map[string]bool),
		routePolicies: make(map[string]map[string]bool),
	}
}

// Public registers a route that does not require authentication (e.g. login/setup/health).
func (rr *rbacRouter) Public(pattern string, fn http.HandlerFunc) {
	rr.publicRoutes[pattern] = true
	rr.mux.HandleFunc(pattern, fn)
}

// Handle registers a protected route with an explicit set of permitted roles.
func (rr *rbacRouter) Handle(pattern string, roles []string, fn http.HandlerFunc) {
	allowed := make(map[string]bool, len(roles))
	for _, r := range roles {
		if db.ValidRole(r) {
			allowed[r] = true
		}
	}
	rr.routePolicies[pattern] = allowed
	rr.mux.HandleFunc(pattern, fn)
}

// IsPublic returns true when the matched ServeMux pattern is explicitly public.
func (rr *rbacRouter) IsPublic(pattern string) bool {
	return pattern != "" && rr.publicRoutes[pattern]
}

// RoutePolicies returns a sorted snapshot of all protected route policies (for tests/audits).
func (rr *rbacRouter) RoutePolicies() map[string][]string {
	out := make(map[string][]string, len(rr.routePolicies))
	for pattern, roles := range rr.routePolicies {
		list := make([]string, 0, len(roles))
		for r := range roles {
			list = append(list, r)
		}
		sort.Strings(list)
		out[pattern] = list
	}
	return out
}

// PublicRoutes returns a sorted list of all public route patterns.
func (rr *rbacRouter) PublicRoutes() []string {
	out := make([]string, 0, len(rr.publicRoutes))
	for pattern := range rr.publicRoutes {
		out = append(out, pattern)
	}
	sort.Strings(out)
	return out
}
