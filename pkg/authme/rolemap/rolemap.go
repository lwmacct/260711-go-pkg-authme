// Package rolemap maps authenticated principals to application roles.
//
// It is an optional authme.Policy for the common "match a few identity
// fields, assign roles" case. The rules contain no provider-specific or
// application-specific semantics: method, provider, subject, username and
// email are opaque strings from authme.Authentication.
package rolemap

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/lwmacct/260711-go-pkg-authme/pkg/authme"
)

var ErrInvalidConfig = errors.New("invalid rolemap config")

// Rule assigns Roles when every non-empty matcher matches.
type Rule struct {
	Method   string   `json:"method,omitempty"`
	Provider string   `json:"provider,omitempty"`
	Subject  string   `json:"subject,omitempty"`
	Username string   `json:"username,omitempty"`
	Email    string   `json:"email,omitempty"`
	Roles    []string `json:"roles"`
}

// Config is the role mapping configuration.
type Config struct {
	// Default is assigned to every authenticated identity.
	Default []string `json:"default,omitempty"`
	// Rules are evaluated in order; a matching identity gets all matching roles.
	Rules []Rule `json:"rules,omitempty"`
}

// Mapper is an immutable authme.Policy.
type Mapper struct {
	defaultRoles []string
	rules        []rule
}

type rule struct {
	method   string
	provider string
	subject  string
	username string
	email    string
	roles    []string
}

// New validates the configuration and builds a Mapper.
func New(config Config) (Mapper, error) {
	defaultRoles, err := normalizeRoles(config.Default, false)
	if err != nil {
		return Mapper{}, fmt.Errorf("%w: default roles: %v", ErrInvalidConfig, err)
	}
	if len(config.Rules) == 0 && len(defaultRoles) == 0 {
		return Mapper{}, fmt.Errorf("%w: at least one rule or default role is required", ErrInvalidConfig)
	}
	rules := make([]rule, 0, len(config.Rules))
	for index, value := range config.Rules {
		normalized, err := normalizeRule(value)
		if err != nil {
			return Mapper{}, fmt.Errorf("%w: rule %d: %v", ErrInvalidConfig, index, err)
		}
		rules = append(rules, normalized)
	}
	return Mapper{defaultRoles: defaultRoles, rules: rules}, nil
}

// Decide implements authme.Policy.
func (m Mapper) Decide(_ context.Context, authentication authme.Authentication) (authme.Decision, error) {
	roles := append([]string(nil), m.defaultRoles...)
	for _, rule := range m.rules {
		if rule.matches(authentication) {
			roles = append(roles, rule.roles...)
		}
	}
	roles = dedupe(roles)
	if len(roles) == 0 {
		return authme.Decision{Allowed: false, Reason: "no role assigned"}, nil
	}
	return authme.Decision{Allowed: true, Roles: roles}, nil
}

func normalizeRule(value Rule) (rule, error) {
	normalized := rule{
		method:   strings.TrimSpace(value.Method),
		provider: strings.ToLower(strings.TrimSpace(value.Provider)),
		subject:  strings.TrimSpace(value.Subject),
		username: strings.ToLower(strings.TrimSpace(value.Username)),
		email:    strings.ToLower(strings.TrimSpace(value.Email)),
	}
	if normalized.method == "" && normalized.provider == "" && normalized.subject == "" && normalized.username == "" && normalized.email == "" {
		return rule{}, errors.New("at least one matcher is required")
	}
	roles, err := normalizeRoles(value.Roles, true)
	if err != nil {
		return rule{}, fmt.Errorf("roles: %v", err)
	}
	normalized.roles = roles
	return normalized, nil
}

func normalizeRoles(values []string, required bool) ([]string, error) {
	if len(values) == 0 {
		if required {
			return nil, errors.New("at least one role is required")
		}
		return nil, nil
	}
	roles := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		role := strings.TrimSpace(value)
		if role == "" {
			return nil, errors.New("empty role")
		}
		if _, exists := seen[role]; exists {
			continue
		}
		seen[role] = struct{}{}
		roles = append(roles, role)
	}
	return roles, nil
}

func dedupe(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

func (r rule) matches(authentication authme.Authentication) bool {
	if r.method != "" && authentication.Method != r.method {
		return false
	}
	principal := authentication.Principal
	if r.provider != "" && !strings.EqualFold(principal.Provider, r.provider) {
		return false
	}
	if r.subject != "" && principal.Subject != r.subject {
		return false
	}
	if r.username != "" && !strings.EqualFold(principal.Username, r.username) {
		return false
	}
	if r.email != "" && !strings.EqualFold(principal.Email, r.email) {
		return false
	}
	return true
}
