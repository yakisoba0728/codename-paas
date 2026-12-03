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
        'retryAfter: retryAfter(textproto.MIMEHeader(response.Header).Get("Retry-After"))',
        'retryAfter: retryAfter(textproto.MIMEHeader(response.Header).Get("X-Ignored"))',
        "TestCloudflareRetriesAndRetryAfter",
    ),
    "tailscale-retry-after": (
        "internal/adapters/tailscale/client.go",
        'retryAfter: retryAfter(textproto.MIMEHeader(response.Header).Get("Retry-After"))',
        'retryAfter: retryAfter(textproto.MIMEHeader(response.Header).Get("X-Ignored"))',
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
        "internal/cp/bootstrap/provider_effects.go", "if step.Fence.Attempt > 1 {", "if false {",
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
        "internal/cp/bootstrap/provider_socket.go",
        'info.Mode().Perm() == 0o400',
        'info.Mode().Perm()&0o077 == 0',
        "TestCloudflareRotationLostResponseAndIntakeReplay",
    ),
    "recipient-purpose": (
        "internal/adapters/secrets/provider.go",
        'map[ports.SecretPurpose]*age.HybridRecipient{"connector": connector, "tailnet-join": join}',
        'map[ports.SecretPurpose]*age.HybridRecipient(r.active)',
        "TestCloudflareRotationLostResponseAndIntakeReplay",
    ),
    "version-binding": (
        "internal/adapters/secrets/store.go", "return append(binding, ref.VersionID[:]...)", "return binding",
        "TestCloudflareRotationLostResponseAndIntakeReplay",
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
    path, old, new, test = MUTATIONS[name]
    source = ROOT / path
    contents = source.read_text()
    if contents.count(old) != 1:
        raise RuntimeError(f"{name}: 변이 기준이 한 곳과 일치해야 합니다.")
    mutated = directory / "mutated.go"
    mutated.write_text(contents.replace(old, new))
    overlay = directory / "overlay.json"
    overlay.write_text(json.dumps({"Replace": {str(source): str(mutated)}}))
    result = subprocess.run(
        ["go", "test", "-tags=integration", "-count=1", "-timeout=40s", f"-overlay={overlay}",
         "-run", f"^{test}$", SUITE],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
    )
    if result.returncode != 1 or not re.search(rf"^--- FAIL: {test} \(", result.stdout, re.M):
        raise RuntimeError(f"{name}: 보호 제거 후 지정 시험 실패를 확인할 수 없습니다.\n{result.stdout}")
    print(f"{name}: {test} 실패 검출", flush=True)


def run_database_mutation(directory):
    source = ROOT / "internal/adapters/postgres/tailnet_issue.go"
    mutated = directory / "mutated.go"
    mutated.write_text(source.read_text().replace("tailnetWait = 11 * time.Minute", "tailnetWait = 10 * time.Minute"))
    overlay = directory / "overlay.json"
    overlay.write_text(json.dumps({"Replace": {str(source): str(mutated)}}))
    binary = directory / "postgres.test"
    subprocess.run(["go", "test", "-c", f"-overlay={overlay}", "-o", binary, "./internal/adapters/postgres"],
                   cwd=ROOT, check=True)
    binary.chmod(0o700)
    goose = subprocess.check_output(["./scripts/ci/install-tool", "goose"], cwd=ROOT, text=True).strip()
    runner = directory / "goose"
    shutil.copyfile(goose, runner)
    runner.chmod(0o700)
    evidence = directory / "wait-assertion"
    env = {**os.environ, "TESTCONTAINERS_RYUK_DISABLED": "true", "CODENAME_TEST_POSTGRES": "1",
           "CN_TEST_GOOSE": str(runner), "CN_TEST_PG_ADAPTER_BINARY": str(binary),
           "CN_TEST_PROVIDER_WAIT_EVIDENCE": str(evidence)}
    result = subprocess.run(
        ["go", "test", "-tags=integration", "-v", "-count=1", "-timeout=90s",
         "-run", "^TestProviderMaterialRecovery$", "./test/integration/postgres"],
        cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
    )
    if result.returncode != 1 or not evidence.is_file() or evidence.read_text() != "tailnet wait assertion failed\n":
        raise RuntimeError(f"tailnet-wait: 지정 시험 실패를 확인할 수 없습니다.\n{result.stdout}")
    print("tailnet-wait: TestProviderMaterialAcceptanceUsesApprovedStep 실패 검출", flush=True)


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
            run_database_mutation(Path(work))


if __name__ == "__main__":
    main()
