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

// Allows returns true when the given role is explicitly permitted for pattern.
func (rr *rbacRouter) Allows(pattern, role string) bool {
	if rr == nil || pattern == "" || !db.ValidRole(role) {
		return false
	}
	roles, ok := rr.routePolicies[pattern]
	if !ok {
		return false
	}
	return roles[role]
}

// AllowsAll returns true when every pattern in patterns is explicitly permitted for role.
func (rr *rbacRouter) AllowsAll(patterns []string, role string) bool {
	if len(patterns) == 0 {
		return false
	}
	for _, pattern := range patterns {
		if !rr.Allows(pattern, role) {
			return false
		}
	}
	return true
}

type capabilitySpec struct {
	name     string
	patterns []string
}

// capabilitySpecs maps UI capability identifiers to the authoritative API route
// patterns enforced by rbacRouter. Deriving capabilities from routePolicies
// keeps GET /api/auth/me automatically in sync whenever role policies change.
var capabilitySpecs = []capabilitySpec{
	{
		name: "settings.write",
		patterns: []string{
			"PUT /api/settings",
			"POST /api/settings/web-search/test",
			"POST /api/settings/python/detect",
			"PUT /api/exploration/findings/sla-policy",
		},
	},
	{
		name:     "updates.read",
		patterns: []string{"GET /api/update/check"},
	},
	{
		name: "updates.write",
		patterns: []string{
			"POST /api/update/apply",
			"POST /api/update/rollback",
		},
	},
	{
		name: "users.manage",
		patterns: []string{
			"GET /api/users",
			"POST /api/users",
			"PATCH /api/users/{id}",
			"DELETE /api/users/{id}",
		},
	},
	{
		name: "traffic.rewrite_rules.write",
		patterns: []string{
			"POST /api/traffic/rewrite-rules",
			"PUT /api/traffic/rewrite-rules/{id}",
			"DELETE /api/traffic/rewrite-rules/{id}",
			"POST /api/traffic/rewrite-rules/{id}/toggle",
			"POST /api/traffic/rewrite-rules/{id}/reveal",
			"POST /api/traffic/rewrite-rules/reorder",
		},
	},
	{
		name: "governance.audit.read",
		patterns: []string{
			"GET /api/governance/audit-events",
			"GET /api/governance/policy-status",
			"GET /api/audit/governance",
		},
	},
	{
		name:     "governance.approvals.decide",
		patterns: []string{"POST /api/intercept/pending/{id}/decide"},
	},
	{
		name: "governance.rules.write",
		patterns: []string{
			"POST /api/intercept/rules",
			"PUT /api/intercept/rules/{id}",
			"DELETE /api/intercept/rules/{id}",
		},
	},
	{
		name: "tasks.write",
		patterns: []string{
			"POST /api/tasks",
			"PATCH /api/tasks/{id}",
			"DELETE /api/tasks/{id}",
			"POST /api/tasks/{id}/control",
		},
	},
	{
		name: "tasks.rewrite_rules.write",
		patterns: []string{
			"POST /api/tasks/{id}/rewrite-rules",
			"PUT /api/tasks/{id}/rewrite-rules/{rid}",
			"DELETE /api/tasks/{id}/rewrite-rules/{rid}",
			"POST /api/tasks/{id}/rewrite-rules/{rid}/toggle",
			"POST /api/tasks/{id}/rewrite-rules/{rid}/reveal",
			"POST /api/tasks/{id}/rewrite-rules/reorder",
		},
	},
	{
		name: "assets.write",
		patterns: []string{
			"POST /api/assets",
			"POST /api/assets/import",
			"DELETE /api/assets",
		},
	},
	{
		name: "findings.write",
		patterns: []string{
			"PATCH /api/exploration/findings/{id}",
			"DELETE /api/exploration/findings/{id}",
			"POST /api/exploration/findings/{id}/deepen",
		},
	},
	{
		name: "traffic.presets.write",
		patterns: []string{
			"POST /api/traffic/presets",
			"PATCH /api/traffic/presets/{id}",
			"DELETE /api/traffic/presets/{id}",
		},
	},
	{
		name: "traffic.repeater.write",
		patterns: []string{
			"POST /api/traffic/repeater/tabs",
			"PATCH /api/traffic/repeater/tabs/{id}",
			"DELETE /api/traffic/repeater/tabs/{id}",
			"POST /api/traffic/repeater/tabs/{id}/duplicate",
			"POST /api/traffic/repeater/tabs/{id}/send",
			"POST /api/traffic/repeater/from-traffic",
			"POST /api/traffic/repeater/from-evidence",
			"POST /api/traffic/repeater/history/{id}/bind-finding",
		},
	},
	{
		name: "traffic.delete",
		patterns: []string{
			"DELETE /api/traffic",
			"DELETE /api/traffic/hosts",
		},
	},
	{
		name:     "traffic.delete_all",
		patterns: []string{"DELETE /api/traffic/all"},
	},
}

// Capabilities derives the capability manifest for role directly from the
// router's declared route policies.
func (rr *rbacRouter) Capabilities(role string) map[string]bool {
	caps := make(map[string]bool, len(capabilitySpecs))
	for _, spec := range capabilitySpecs {
		caps[spec.name] = rr.AllowsAll(spec.patterns, role)
	}
	return caps
}

// CapabilityPatterns returns a copy of capability names to their route patterns (for tests).
func CapabilityPatterns() map[string][]string {
	out := make(map[string][]string, len(capabilitySpecs))
	for _, spec := range capabilitySpecs {
		out[spec.name] = append([]string(nil), spec.patterns...)
	}
	return out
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
