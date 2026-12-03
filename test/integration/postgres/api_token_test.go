//go:build integration

package postgres_test

import (
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5"
)

func (f *apiFixture) issuePAT(t *testing.T, admin *pgx.Conn, installation work.ID, session, path string) server.TokenIssued {
	t.Helper()
	permissions := []string{"operations:read", "projects:write"}
	input := map[string]any{"kind": "pat", "scopes": permissions}
	spec := identity.TokenSpec{Kind: identity.TokenPAT, Scope: model.ScopeRef{InstallationID: installation, OrganizationID: f.org}, Permissions: permissions}
	intent, err := identity.TokenIntent(spec)
	require(t, err)
	var challenge server.StepUpChallenge
	start := "/api/v1/auth/step-up/challenge"
	f.call(t, false, "POST", start, session, map[string]any{
		"operation": "createToken", "orgRef": f.org, "requestDigest": "sha256:" + intent.Digest.String(),
	}, 200, &challenge)
	f.call(t, false, "POST", "/api/v1/auth/step-up/verify", session,
		map[string]any{"challengeId": challenge.ChallengeId, "totp": f.code(f.step + 1)}, 403, nil)
	if delay := time.Until(time.Unix((f.step+1)*30, 0)); delay > 0 {
		time.Sleep(delay + 100*time.Millisecond)
	}
	var proof server.StepUpProofIssued
	f.call(t, false, "POST", "/api/v1/auth/step-up/verify", session,
		map[string]any{"challengeId": challenge.ChallengeId, "totp": f.code(f.step + 2)}, 200, &proof)

	execute(t, f.ctx, admin, "ALTER TABLE codename.audit_events ADD CONSTRAINT test_token_audit_failure CHECK (action <> 'createToken') NOT VALID")
	f.callHeaders(t, false, "POST", path, session, input, map[string]string{
		"Idempotency-Key": rand.Text(), "Codename-Step-Up": proof.Proof,
	}, 500, nil)
	execute(t, f.ctx, admin, "ALTER TABLE codename.audit_events DROP CONSTRAINT test_token_audit_failure")

	type submission struct {
		key    string
		result apiResult
	}
	results := make(chan submission, 2)
	for range 2 {
		key := rand.Text()
		go func() {
			results <- submission{key: key, result: f.send(f.ctx, false, "POST", path, session, input,
				map[string]string{"Idempotency-Key": key, "Codename-Step-Up": proof.Proof})}
		}()
	}
	var token server.TokenIssued
	var winningKey string
	for range 2 {
		submitted := <-results
		require(t, submitted.result.err)
		switch submitted.result.status {
		case 201:
			if winningKey != "" {
				t.Fatal("the same MFA proof issued two credentials")
			}
			winningKey = submitted.key
			require(t, json.Unmarshal(submitted.result.body, &token))
		case 403:
		default:
			var problem server.Problem
			_ = json.Unmarshal(submitted.result.body, &problem)
			t.Fatalf("concurrent proof consumption returned %d (%s)", submitted.result.status, problem.Code)
		}
	}
	if !strings.HasPrefix(token.Token, "cdn_pat_") {
		t.Fatal("concurrent proof submissions did not issue exactly one PAT")
	}
	headers := map[string]string{"Idempotency-Key": winningKey, "Codename-Step-Up": proof.Proof}
	for _, retry := range []struct {
		input any
		code  errcode.Code
	}{{input, errcode.AUTH005}, {map[string]any{"kind": "pat", "scopes": []string{"operations:read"}}, errcode.PLAN004}} {
		var problem server.Problem
		f.callHeaders(t, false, "POST", path, session, retry.input, headers, 409, &problem)
		if problem.Code != string(retry.code) {
			t.Fatalf("token issuance retry returned %s, want %s", problem.Code, retry.code)
		}
	}
	return token
}
