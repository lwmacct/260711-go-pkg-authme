package rolemap

import (
	"context"
	"errors"
	"testing"

	"github.com/lwmacct/260711-go-pkg-authme/pkg/authme"
)

func TestNewRejectsInvalidConfig(t *testing.T) {
	for name, config := range map[string]Config{
		"empty":              {},
		"rule without match": {Rules: []Rule{{Roles: []string{"admin"}}}},
		"rule without roles": {Rules: []Rule{{Provider: "github"}}},
		"rule with empty role": {
			Rules: []Rule{{Provider: "github", Roles: []string{"admin", " "}}},
		},
		"default with empty role": {Default: []string{" "}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := New(config); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("New() error = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestDefaultRoles(t *testing.T) {
	mapper, err := New(Config{Default: []string{"viewer"}})
	if err != nil {
		t.Fatal(err)
	}
	decision, err := mapper.Decide(context.Background(), authme.Authentication{Principal: authme.Principal{Provider: "github", Username: "anyone"}})
	if err != nil {
		t.Fatal(err)
	}
	if !decision.Allowed || len(decision.Roles) != 1 || decision.Roles[0] != "viewer" {
		t.Fatalf("decision = %#v", decision)
	}
}

func TestRulesMatchCaseInsensitiveAndUnionRoles(t *testing.T) {
	mapper, err := New(Config{Rules: []Rule{
		{Provider: "GitHub", Username: "LwMacct", Roles: []string{"admin"}},
		{Method: "github", Roles: []string{"operator"}},
		{Subject: "other-subject", Roles: []string{"viewer"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	decision, err := mapper.Decide(context.Background(), authme.Authentication{
		Method:    "github",
		Principal: authme.Principal{Provider: "github", Username: "lwmacct", Subject: "subject"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !decision.Allowed {
		t.Fatalf("decision = %#v", decision)
	}
	if !decision.HasAnyRole("admin") || !decision.HasAnyRole("operator") || decision.HasAnyRole("viewer") {
		t.Fatalf("roles = %v", decision.Roles)
	}
}

func TestUnmatchedIdentityIsDenied(t *testing.T) {
	mapper, err := New(Config{Rules: []Rule{
		{Provider: "github", Username: "lwmacct", Roles: []string{"admin"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	decision, err := mapper.Decide(context.Background(), authme.Authentication{
		Principal: authme.Principal{Provider: "github", Username: "visitor"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if decision.Allowed || len(decision.Roles) != 0 || decision.Reason == "" {
		t.Fatalf("decision = %#v", decision)
	}
}

func TestEmailMatcher(t *testing.T) {
	mapper, err := New(Config{Rules: []Rule{
		{Email: "user@example.com", Roles: []string{"viewer"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	decision, err := mapper.Decide(context.Background(), authme.Authentication{
		Principal: authme.Principal{Provider: "github", Email: "USER@EXAMPLE.COM"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !decision.Allowed || !decision.HasAnyRole("viewer") {
		t.Fatalf("decision = %#v", decision)
	}
}
