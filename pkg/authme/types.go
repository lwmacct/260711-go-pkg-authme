package authme

import (
	"context"
	"net/http"
	"net/url"

	"github.com/lwmacct/260711-go-pkg-authme/pkg/authme/internal/model"
)

type LoginFlow = model.LoginFlow

const (
	LoginFlowRedirect = model.LoginFlowRedirect
	LoginFlowSecret   = model.LoginFlowSecret
)

type MethodInfo = model.MethodInfo
type Session = model.Session
type SessionKey = model.SessionKey
type SessionConfig = model.SessionConfig
type Transport = model.Transport

const (
	TransportBearer  = model.TransportBearer
	TransportSession = model.TransportSession
)

type Principal = model.Principal
type Authentication = model.Authentication

// Decision is the result of authorization for one authenticated request.
// Allowed is the explicit allow/deny decision; Roles are the effective
// application roles, opaque strings chosen by the application. Reason is for
// server-side logging and should not be sent to clients.
type Decision struct {
	Allowed bool
	Roles   []string
	Reason  string
}

// HasAnyRole reports whether the decision grants any of the requested roles.
func (d Decision) HasAnyRole(roles ...string) bool {
	for _, want := range roles {
		for _, role := range d.Roles {
			if role == want {
				return true
			}
		}
	}
	return false
}

// Policy turns an authenticated identity into an authorization decision.
// Return Decision{Allowed: false} for a denial. Return a non-nil error only
// when the policy backend itself failed; the caller maps that to 503.
type Policy interface {
	Decide(context.Context, Authentication) (Decision, error)
}

// PolicyFunc adapts a function to Policy.
type PolicyFunc func(context.Context, Authentication) (Decision, error)

func (f PolicyFunc) Decide(ctx context.Context, authentication Authentication) (Decision, error) {
	return f(ctx, authentication)
}

func AuthenticationFromContext(ctx context.Context) (Authentication, bool) {
	return model.AuthenticationFromContext(ctx)
}

type decisionKey struct{}

// ContextWithDecision stores an authorization decision in ctx.
func ContextWithDecision(ctx context.Context, decision Decision) context.Context {
	return context.WithValue(ctx, decisionKey{}, decision)
}

// DecisionFromContext returns the decision stored by RequireAccess.
func DecisionFromContext(ctx context.Context) (Decision, bool) {
	decision, ok := ctx.Value(decisionKey{}).(Decision)
	return decision, ok
}

type SessionIssuer interface {
	IssueSession(http.ResponseWriter, Session) error
}

// RedirectContext exposes the route information needed by a redirect adapter.
type RedirectContext interface {
	SessionIssuer
	ExternalURL(*http.Request) (*url.URL, bool)
	Prefix() string
	Secure() bool
}
type Method interface {
	Info() MethodInfo
	ValidateSession(context.Context, Session) (Principal, error)
}
type BearerMethod interface {
	AuthenticateBearer(context.Context, string) (Session, error)
}
type LoginMethod interface {
	LoginHandler(SessionIssuer) http.Handler
}
type RedirectMethod interface {
	LoginHandler(RedirectContext) http.Handler
	CallbackHandler(RedirectContext) http.Handler
}
type CookieCleaner interface{ ClearCookies(http.ResponseWriter) }
