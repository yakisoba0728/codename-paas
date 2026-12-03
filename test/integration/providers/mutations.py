"""Run IR-5 negative controls using Go file overlays and local providers."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[3]
SUITE = "./test/integration/providers"

# Each edit removes a single production check. Require the specific assertion
# to fail, so compilation failures and unrelated errors cannot kill a mutant.
MUTATIONS = {
    "redirect": (
        "internal/transport/egress/egress.go", "if !input.FollowRedirects {", "if false {",
        "TestProviderRedirectRejection",
    ),
    "tls": (
        "internal/transport/egress/egress.go",
        "MinVersion: tls.VersionTLS12, RootCAs: client.roots",
        "MinVersion: tls.VersionTLS12, RootCAs: client.roots, InsecureSkipVerify: true",
        "TestProviderTLSRejection",
    ),
    "dns-reobserve": (
        "internal/adapters/cloudflare/dns.go",
        "if unknown(err) {\n\t\tobserved, lookupErr := d.find(ctx, intent.Record.Host)",
        "if false {\n\t\tobserved, lookupErr := d.find(ctx, intent.Record.Host)",
        "TestCloudflareDNSReobservesLostWrite",
    ),
    "dns-zone": (
        "internal/adapters/cloudflare/scope.go", "required && exact", "required",
        "TestCloudflareDNSRejectsForeignScopeAndOwnership",
    ),
    "dns-owner": (
        "internal/adapters/cloudflare/dns.go", "if !matches(found, ref, expected) {", "if false {",
        "TestCloudflareDNSRejectsForeignScopeAndOwnership",
    ),
    "cloudflare-retry-after": (
        "internal/adapters/cloudflare/client.go",
        'retryAfter: egress.RetryAfter(response)',
        'retryAfter: egress.RetryAfter(egress.BoundedResponse{})',
        "TestCloudflareRetriesAndRetryAfter",
    ),
    "tailscale-retry-after": (
        "internal/adapters/tailscale/client.go",
        'retryAfter: egress.RetryAfter(response)',
        'retryAfter: egress.RetryAfter(egress.BoundedResponse{})',
        "TestTailscaleRetriesAndRetryAfter",
    ),
    "tailnet-outcome": (
        "internal/adapters/tailscale/client.go", "write := method != ", "write := false && method != ",
        "TestTailscaleDoesNotRepeatUnconfirmedMint",
    ),
    "tailnet-one-off": (
        "internal/adapters/tailscale/keys.go", "if caps.Reusable || !caps.Preauthorized", "if !caps.Preauthorized",
        "TestTailscaleRevokesOverprivilegedKey",
    ),
    "enrollment-binding": (
        "internal/ports/providers.go",
        'm.ref == (EnrollmentRef{}) || m.ref != ref',
        'm.ref == (EnrollmentRef{}) || ref == (EnrollmentRef{})',
        "TestTailscaleKeyBoundToEnrollment",
    ),
    "rotation-replace": (
        "internal/cp/bootstrap/provider_effects.go", "rand.Read(raw[:])", "_ = rand.Reader",
        "TestCloudflareRotationLostResponseAndIntakeReplay",
    ),
    "rotation-claims": (
        "internal/adapters/cloudflare/rotation.go", "claims.Tunnel != string(ref) || ", "",
        "TestProviderApprovalAndConnectorClaims",
    ),
    "step-binding": (
        "internal/cp/bootstrap/provider_effects.go", "approved.Step != step || ", "",
        "TestProviderApprovalAndConnectorClaims",
    ),
    "account-binding": (
        "internal/cp/bootstrap/provider_effects.go", "approved.Account != account || ", "",
        "TestProviderApprovalAndConnectorClaims",
    ),
    "recipient-mode": (
        "internal/cp/bootstrap/secret_keys.go",
        "info.Mode() == 0o400", "info.Mode().Perm()&0o077 == 0",
        "TestSecretRecipientFileMutations", "./internal/cp/bootstrap",
    ),
    "recipient-purpose": (
        "internal/cp/bootstrap/provider_socket.go",
        'if purpose != "connector" && purpose != "tailnet-join" {', "if false {",
        "TestProviderIntakeUsesSharedRecipientAgreement", "./internal/cp/bootstrap",
    ),
    "version-binding": (
        "internal/adapters/secrets/store.go", "return append(binding, ref.VersionID[:]...)", "return binding",
        "TestCloudflareRotationLostResponseAndIntakeReplay",
    ),
    "unknown-mint-as-known": (
        "internal/adapters/tailscale/client.go", "unknown: write}", "unknown: false}",
        "TestTailscaleUncertainMintSchedulesAutomaticHold",
    ),
    "revoke-failure-as-known": (
        "internal/cp/bootstrap/provider_effects.go", "if key != (tailscale.KeyBinding{}) {",
        "if key != (tailscale.KeyBinding{}) && false {",
        "TestTailscaleUncertainMintSchedulesAutomaticHold",
    ),
    "automatic-hold-with-cause": (
        "internal/cp/bootstrap/provider_effects.go", "return ports.ProviderMaterialRetry{At: at}",
        "return errors.Join(ports.ProviderMaterialRetry{At: at}, err)",
        "TestTailscaleUncertainMintSchedulesAutomaticHold",
    ),
    "unverifiable-rotation-not-retried": (
        "internal/cp/bootstrap/provider_effects.go", "|| (errors.Is(err, errcode.TUN001)",
        "|| (false && errors.Is(err, errcode.TUN001)",
        "TestCloudflareRotationRetriesUnverifiableToken",
    ),
    "unconfirmed-intake-not-retried": (
        "internal/cp/bootstrap/provider_effects.go", "if unconfirmedAcceptance ||",
        "if (false && unconfirmedAcceptance) ||",
        "TestCloudflareRotationLostResponseAndIntakeReplay",
    ),
    "key-outlives-approval": (
        "internal/cp/bootstrap/provider_effects.go", "expires.After(limit) {",
        "true {", "TestTailscaleKeyExpiryRespectsApproval",
    ),
    "recorded-intake": (
        "internal/cp/bootstrap/provider_effects.go",
        'm.readApproval(ctx, step, node, client.AccountRef(), "tailnet-join")\n\t\tif err != nil || approved.Recorded {',
        'm.readApproval(ctx, step, node, client.AccountRef(), "tailnet-join")\n\t\tif err != nil {',
        "TestTailscaleCommittedIntakeReplaysWithoutMinting",
    ),
    "manual-hold": (
        "internal/cp/worker/providers/dispatch.go", "outcome = runtime.OutcomeUnknown", "outcome = runtime.OutcomeObserved",
        "TestUnconfirmedTunnelCreationRequiresOperator",
    ),
    "audit-fields": (
        "internal/domain/audit/audit.go",
        "_, registered := errcode.Lookup(errcode.Code(denied.Code))",
        "registered := true",
        "TestProviderDenialCanaries",
    ),
    "redaction": (
        "internal/platform/secretvalue/value.go",
        "func (Value) LogValue() slog.Value         { return slog.StringValue(redacted) }",
        """func (v Value) LogValue() slog.Value {
            text := redacted
            _ = v.Reveal(func(value []byte) error { text = string(value); return nil })
            return slog.StringValue(text)
        }""",
        "TestCloudflareRetriesAndRetryAfter",
    ),
}


def run_mutation(name, directory):
    path, old, new, test, *package = MUTATIONS[name]
    source = ROOT / path
    contents = source.read_text()
    if contents.count(old) != 1:
        raise RuntimeError(f"{name}: 변이 기준이 한 곳과 일치해야 합니다.")
    mutated = directory / "mutated.go"
    mutated.write_text(contents.replace(old, new))
    overlay = directory / "overlay.json"
    overlay.write_text(json.dumps({"Replace": {str(source): str(mutated)}}))
    result = subprocess.run(
        ["go", "test", "-vet=off", "-tags=integration", "-count=1", "-timeout=40s", f"-overlay={overlay}",
         "-run", f"^{test}$", package[0] if package else SUITE],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
    )
    if result.returncode != 1 or not re.search(rf"^--- FAIL: {test} \(", result.stdout, re.M):
        raise RuntimeError(f"{name}: 보호 제거 후 지정 시험 실패를 확인할 수 없습니다.\n{result.stdout}")
    print(f"{name}: {test} 실패 검출", flush=True)


DATABASE_MUTATIONS = {
    "tailnet-wait": (
        "internal/adapters/postgres/provider_attempts.go", "started.Add(11 * time.Minute)",
        "started.Add(10 * time.Minute)",
    ),
    "stored-expiry-unclamped": (
        "internal/adapters/postgres/provider_material.go", "limit.Before(approved.ExpiresAt)",
        "limit.Before(approved.ExpiresAt) && false",
    ),
    "legacy-wait-disabled": (
        "internal/adapters/postgres/provider_attempts.go", ", s.tailnet_issue_started_at)",
        ")",
    ),
}


def run_database_mutation(name, directory):
    path, old, new = DATABASE_MUTATIONS[name]
    source = ROOT / path
    contents = source.read_text()
    if contents.count(old) != 1:
        raise RuntimeError(f"{name}: 변이 기준이 한 곳과 일치해야 합니다.")
    mutated = directory / "mutated.go"
    mutated.write_text(contents.replace(old, new))
    overlay = directory / "overlay.json"
    overlay.write_text(json.dumps({"Replace": {str(source): str(mutated)}}))
    binary = directory / "postgres.test"
    subprocess.run(["go", "test", "-vet=off", "-c", f"-overlay={overlay}", "-o", binary, "./internal/adapters/postgres"],
                   cwd=ROOT, check=True)
    binary.chmod(0o700)
    goose = subprocess.check_output(["./scripts/ci/install-tool", "goose"], cwd=ROOT, text=True).strip()
    runner = directory / "goose"
    shutil.copyfile(goose, runner)
    runner.chmod(0o700)
    evidence = directory / "provider-assertion"
    evidence.unlink(missing_ok=True)
    env = {**os.environ, "CN_TEST_PROVIDER_MUTATION_EVIDENCE": str(evidence), "TESTCONTAINERS_RYUK_DISABLED": "true", "CODENAME_TEST_POSTGRES": "1",
           "CN_TEST_GOOSE": str(runner), "CN_TEST_PG_ADAPTER_BINARY": str(binary)}
    result = subprocess.run(
        ["go", "test", "-tags=integration", "-v", "-count=1", "-timeout=90s",
         "-run", "^TestProviderMaterialRecovery$", "./test/integration/postgres"],
        cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
    )
    assertion = evidence.read_text() if evidence.is_file() else "없음"
    if result.returncode != 1 or assertion != name:
        raise RuntimeError(f"{name}: 지정 시험 실패를 확인할 수 없습니다 (기록된 단언: {assertion}).\n{result.stdout}")
    print(f"{name}: TestProviderMaterialAcceptanceUsesApprovedStep 실패 검출", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mutation", nargs="*", metavar="mutation")
    database = parser.add_mutually_exclusive_group()
    database.add_argument("--database", action="store_true")
    database.add_argument("--database-only", action="store_true")
    args = parser.parse_args()
    names = () if args.database_only else args.mutation or MUTATIONS
    with tempfile.TemporaryDirectory(prefix="cn-ir5-mutations-") as work:
        for name in names:
            run_mutation(name, Path(work))
        if args.database or args.database_only:
            for name in DATABASE_MUTATIONS:
                run_database_mutation(name, Path(work))


if __name__ == "__main__":
    main()
