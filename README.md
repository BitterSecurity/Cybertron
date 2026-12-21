# Cybertron

**Autonomous Security Intelligence for Humanity**

> **Project Status: Planned — Coming Soon**

Cybertron is an upcoming open-source autonomous security intelligence ecosystem by [BitterSecurity](https://github.com/BitterSecurity).

Envisioned as the unifying platform for [Decepticon](https://github.com/BitterSecurity/Decepticon) and [AutoBot](https://github.com/BitterSecurity/AutoBot), Cybertron aims to bring offensive and defensive AI systems together through collaborative intelligence, continuous adversarial evaluation, and autonomous security operations.

## Vision

**Attack. Defend. Learn. Evolve.**

Security is not a static state. It is a continuous process of adaptation, intelligence, and evolution.

We envision a future where autonomous AI systems work together to understand threats, simulate adversarial behavior, evaluate defenses, and continuously improve security capabilities.

Cybertron aims to move beyond isolated security tools and disconnected workflows by establishing a unified intelligence layer across offensive and defensive security.

**Our mission is simple: Autonomous Security Intelligence for Humanity.**

## The Ecosystem

**Three Projects. One Vision.**

| Project | Domain | Description |
|---|---|---|
| [Decepticon](https://github.com/BitterSecurity/Decepticon) | Red Team | Autonomous Hacking Agent for Red Team |
| [AutoBot](https://github.com/BitterSecurity/AutoBot) | Blue Team | Autonomous Defense Agent for Blue Team |
| **Cybertron** | Unified Security Intelligence | Autonomous Security Intelligence for Humanity |

### Decepticon — Attack

An autonomous offensive security agent harness designed to simulate adversarial behavior, identify vulnerabilities, and evaluate security posture.

Decepticon represents the offensive intelligence component of the ecosystem.

### AutoBot — Defend

A planned autonomous defensive security agent designed to assist with threat intelligence, detection engineering, security investigation, incident response, and defensive automation.

AutoBot represents the defensive intelligence component of the ecosystem.

### Cybertron — Unite

A planned autonomous security intelligence platform designed to connect offensive and defensive AI systems through shared knowledge, coordinated workflows, and continuous evaluation.

Cybertron represents the unified intelligence layer of the ecosystem.

## Planned Capabilities

The following capabilities represent our long-term vision and are subject to change.

- **Unified Security Intelligence** — Connect offensive and defensive security knowledge within a shared intelligence framework.
- **Multi-Agent Orchestration** — Coordinate specialized autonomous agents across offensive and defensive security workflows.
- **Autonomous Purple Teaming** — Connect authorized adversarial simulation with defensive detection and response.
- **Continuous Security Validation** — Evaluate security posture through iterative attack simulation, defensive analysis, and feedback.
- **Shared Knowledge & Memory** — Explore persistent representations of attack paths, vulnerabilities, detections, and defensive outcomes.
- **Adaptive Security Intelligence** — Investigate how security systems can improve their reasoning and workflows through accumulated evaluation results.
- **Security Research & Analysis** — Support collaborative vulnerability research, threat analysis, and security investigation.
- **Human Oversight & Control** — Maintain authorization, transparency, and human control over sensitive security operations.

## Conceptual Architecture

```text
                       CYBERTRON
             Autonomous Security Intelligence
                     for Humanity
                          |
                Unified Intelligence
                          |
              +-----------+-----------+
              |                       |
          DECEPTICON                AUTOBOT
           Red Team                 Blue Team
              |                       |
      Offensive Intelligence   Defensive Intelligence
      Attack Simulation        Threat Detection
      Vulnerability Research   Security Investigation
      Adversarial Validation   Incident Response
              |                       |
              +-----------+-----------+
                          |
                 Shared Knowledge
                          |
               Continuous Evaluation
                          |
                  Feedback & Learning
                          |
                Security Improvement
                          |
                        EVOLVE
```

This architecture illustrates the project's long-term vision and does not represent an existing implementation.

## Philosophy

**Security is not a static state. It is a continuous process of adaptation and evolution.**

Traditional cybersecurity often separates offensive testing from defensive operations, limiting opportunities for continuous feedback and shared intelligence.

Cybertron explores a different approach: autonomous offensive and defensive AI systems working collaboratively rather than independently.

Through adversarial simulation, defensive evaluation, shared knowledge, and iterative feedback, Cybertron aims to explore how autonomous security intelligence can continuously improve.

Our long-term vision is not simply to automate existing security workflows, but to investigate how AI-driven security systems can reason, collaborate, adapt, and evolve.

**Built for defenders. Informed by attackers. Designed for humanity.**

## Project Status

Cybertron is currently in the planning stage.

The platform has no confirmed release timeline. The standalone evidence inventory below does not implement the platform or connect to agents.

Technical architecture, agent communication protocols, shared intelligence mechanisms, evaluation methodology, and integrations will be defined as the project evolves.

## Offline release evidence inventory

Run `python3 assurance.py inventory.json` to review local software qualification records by project, release and platform. Add `--json` for a machine-readable summary. Python 3.9+ is sufficient. The command never executes files, publishes releases, or uploads data.

The smallest inventory lists a candidate with no evidence yet:

```json
{
  "version": 1,
  "candidates": [{
    "project": "example-library",
    "release": "1.0.0",
    "platform": "linux-x64",
    "revision": "0123456789abcdef0123456789abcdef01234567",
    "checks": {}
  }]
}
```

Use the full lowercase commit ID for `revision`. For each of `source`, `package`, `install` and `rollback`, add an object under `checks`. For example, a `source` check for a file containing exactly the three bytes `abc` would look like this:

```json
{
  "source": {
    "result": "passed",
    "revision": "0123456789abcdef0123456789abcdef01234567",
    "file": "source.txt",
    "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  }
}
```

Keep evidence files next to the inventory. A `passed` record requires a matching revision and digest of a nonempty regular file. Other results (`failed`, `skipped`, `unsupported`) need only the `result` field. Duplicate JSON object keys and duplicate candidate identities are invalid. Missing, empty or unreadable evidence is reported as `missing-file`. Exit codes: `0` all four records present and matching for every candidate; `1` gaps or mismatches; `2` invalid inventory or inventory read error.

For portable, read-only sharing, use `python3 assurance.py inventory.json --summary-json` for version 1 JSON or `python3 assurance.py inventory.json --markdown` for a readable platform matrix. Redirect standard output to save a copy. These options are mutually exclusive with `--json`; the existing plain and `--json` formats remain available. The JSON contains `version`, aggregate `counts`, and a `platforms` array with project, release, platform, revision and the four check states. Markdown presents the same information. Counts are per check, not per candidate: `incomplete` covers missing records, missing or unreadable files, wrong revisions and digest mismatches; `skipped`, `unsupported` and `failed` are counted separately. Recorded checks are not included in these counts.

Share formats omit file paths, evidence contents, notes and raw errors, including on invalid input. Project, release, platform and revision are included as public metadata: review those values before sharing. The command remains offline and does not approve or automate a release.

Trust the inventory's source separately. A matching digest does not authenticate the reviewer, prove a test passed, or authorize publication. Reviewers must inspect the records themselves.

### Review a release plan across projects

Create `plan.json` in the same version 1 format, listing every expected project, release, platform and revision **without evidence**. Omit `checks` or use `{}`. Use one revision per project and release across all platforms. Each team keeps its inventory beside its own evidence files.

```sh
python3 assurance.py --plan plan.json sdk/inventory.json converter/inventory.json --markdown
python3 assurance.py --plan plan.json sdk/inventory.json converter/inventory.json --summary-json
```

The plan defines coverage, not the set of files you happen to have received. Reports follow plan order. Missing platforms, even for an entirely absent project, contribute four missing checks each (exit `1`). Run with only `--plan plan.json` to see the starting gaps. A submitted candidate with no checks is distinct from a missing submission. Planned JSON includes `submitted` on each platform and `coverage` per project and release: `expected`, `submitted` and `complete` are platform counts. Only platforms with all four records matching are complete. Duplicate, unplanned or wrong-revision submissions invalidate the whole report (exit `2`). Use plain output to diagnose errors locally.

Supply original inventories, not summary exports or raw CI results. In particular, a native integration test result alone is not evidence of packaging, installation or rollback.

### Check the actual release artifact (version 2)

Use a version 2 plan and version 2 inventories together with the same `--plan` command. A trusted reviewer pins the SHA-256 of each expected package independently of the submitting team. For example, this plan pins a sample artifact containing the three bytes `abc`:

```json
{
  "version": 2,
  "candidates": [{
    "project": "example-library", "release": "1.0.0", "platform": "linux-x64",
    "revision": "0123456789abcdef0123456789abcdef01234567",
    "artifact_sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  }]
}
```

In the team's inventory, replace the candidate's `artifact_sha256` with `"artifact": "package.bin"`. Place that nonempty regular file beside the inventory. Keep `source` evidence as in version 1. Each passed `package`, `install` and `rollback` check must additionally name the planned digest as `artifact_sha256` **inside the check**. Its existing `sha256` refers to the evidence file, not the package. A missing or different binding appears as `unbound` or `wrong-artifact`. A changed package blocks the target even when every check record still matches. No package is run or extracted.

For a shared Markdown report, use `python3 assurance.py --plan plan.json team-a/inventory.json team-b/inventory.json --markdown > readiness.md`. Preserve the exit code: `1` produces a report with gaps; `2` means invalid input, not a completed review. `--summary-json` reports version 2 and adds `readiness`: blocked releases and platform targets count each once, while `blockers` counts each unmet stage separately, including the artifact itself. `counts` still covers only the four evidence checks. Expected package digests are public in these exports; local filenames, logs and raw artifact bytes are not.

Version 1 does not verify artifacts. Version 2 verifies byte identity and reported associations, not publisher identity, build provenance signatures or the truth of test results. A zero exit code never approves publication.

### Verify a signed plan

A reviewer can attest to the exact bytes of a version 2 plan, including its target revisions, package digests and rebuild policy. This is a detached OpenSSH signature, not a signature over submissions, a builder identity or proof that tests ran. Use a POSIX host with `ssh-keygen -Y verify`. Keep the verification policy and allowed signers outside the submitted files. Pin the intended literal principal and trusted public key in an OpenSSH `allowed_signers` file obtained independently.

```sh
# Reviewer: sign the finalized plan using a dedicated release key.
ssh-keygen -Y sign -f "$RELEASE_KEY" -n bittersecurity-release-plan-v2 plan.json

# Verifier: supply all three trust options on every run that requires a signature.
python3 assurance.py --plan plan.json --signature plan.json.sig \
  --allowed-signers "$TRUSTED_SIGNERS" --signer release@example.org \
  team-a/inventory.json team-b/inventory.json --summary-json
```

Use regular files without symlinks or `..` components for the signature and trusted signers. Missing options, verifier failures, an unexpected principal or any change to the signed bytes (even whitespace) produce exit `2` without a report. With no trust options the normal offline review still works, but `plan_signature` is `not-checked` rather than `verified`. Require the verification command in release policy; a zero exit from an unsigned review is not an attestation.

### Compare independent builds

Set `"require_rebuild": true` at the top level of the version 2 plan **before signing**. Each submitted candidate then needs a `"rebuild": "package-rebuilt.bin"` alongside `"artifact": "package.bin"`. Both must be distinct, nonempty regular files matching the same planned SHA-256. A missing rebuild, differing bytes or the same file under two names blocks the platform (exit `1`). The `rebuild` column and `readiness.blockers.rebuild` report those gaps separately from test records.

To compare complete output trees without loading a plan:

```sh
python3 reproducibility.py build-a/out build-b/out --json
python3 reproducibility.py build-a/out build-b/out --markdown
```

Compare two finished, separate directories. Exit `0` means matching relative file names and bytes, `1` means differences, `2` means invalid inputs (including overlapping directories, symlinks, shared files or two empty trees). `missing` means only in the first tree; `extra` means only in the second. Review relative names before sharing. Neither mode builds or executes artifacts, compares permissions or timestamps, nor proves that two matching copies came from independent builds.

### Enforce release policy in CI

Use `--enforce-policy` with the expected lowercase **plan** SHA-256 from a trusted release configuration, not a digest calculated from the submission. The `signed-rebuild-v1` policy requires the matching signed v2 plan, `require_rebuild: true`, both package files matching the planned digest, and all four evidence stages on every target.

```sh
python3 assurance.py --plan plan.json --signature plan.json.sig \
  --allowed-signers "$TRUSTED_SIGNERS" --signer release@example.org \
  --enforce-policy "$EXPECTED_PLAN_SHA256" inventory.json --summary-json > release.json
```

Require exit `0` on this command. A verified plan with a missing requirement returns `1` and lists reasons under `policy`. Bad trust inputs, an unexpected plan or invalid data return `2` without a report. Do not substitute an unsigned review or the original `--json` row export. No command publishes a release.

### Verify rollback files

For a target with a known prior package, set `previous_artifact_sha256` in the version 2 plan before signing it. Use a lowercase SHA-256 distinct from the candidate digest. In addition to its normal evidence file, digest, revision and candidate binding, the passed `checks.rollback` record must include the same `previous_artifact_sha256`, `before_file` and `restored_file`. The two files beside the inventory must be distinct regular files, both matching the prior digest. Review with the signature options above. Missing or inconsistent evidence blocks the target. Matching bytes do not prove that a live restore occurred.

### Sign a collection of evidence

Place the selected public files under one directory. Use absolute paths without symlinks for the directory, manifest, signature, key and allowed signers. File names supplied to `--sbom` and `--evidence` are relative to the directory; repeat either flag to add files. Keep signing keys and trust policy outside the collection.

```sh
python3 bundle.py create --root "$PWD/files" --sbom sdk.cdx.json --evidence release.json --manifest "$PWD/manifest.json"
python3 bundle.py sign --root "$PWD/files" --manifest "$PWD/manifest.json" --key "$SIGNING_KEY" --signature "$PWD/manifest.sig"
python3 bundle.py verify --root "$PWD/files" --manifest "$PWD/manifest.json" --signature "$PWD/manifest.sig" --allowed-signers "$TRUSTED_SIGNERS" --principal "$PRINCIPAL"
```

The signing helper needs Linux procfs and a dedicated non-interactive OpenSSH key. It does not use an SSH agent. For an encrypted key, sign the reviewed manifest externally with `ssh-keygen -Y sign -f "$SIGNING_KEY" -n bittersecurity-evidence-bundle-v1 manifest.json` and verify `manifest.json.sig` instead. Do not remove an existing key's passphrase. Use a separately trusted principal and allowed-signers file. Only listed bytes are covered, not extra files, SBOM validity, provenance or release authorization. Outputs are new files; the helper will not overwrite an earlier manifest or signature.

### Measure comparison costs

```sh
python3 benchmark.py --json > baseline.json
python3 benchmark.py --baseline baseline.json --tolerance 0.5 > comparison.json
```

The first run measures, not passes. The second compares five synthetic directory comparisons (32 files of 16 KiB per side), excluding fixture setup. Either median wall time or maximum per-run Python-traced peak allocation exceeding the baseline by more than 50% returns `1`. This is not total process memory. Use a trusted baseline on the same machine under similar load; an incompatible workload or runtime returns `2`.

Add `--history history.json --trend` to either command to retain up to 100 compatible samples and show a text chart on stderr. Label measurements to compare releases:
```sh
python3 benchmark.py --history history.json --version 1.0.0 --revision abc123 --trend > run.json
python3 benchmark.py --history history.json --version 1.1.0 --revision def456 --trend > next.json
```

Version and revision are optional user-supplied labels, not verified build identities. Each must be 1–128 ASCII letters, digits, `.`, `_`, `+` or `-`, starting with a letter or digit. The JSON output's `history_summary` groups retained samples by the exact version/revision pair (unlabeled legacy samples form one group), reporting sample counts and per-metric medians. Groups follow first appearance in retained history; each comparison gives percentage changes and pass/fail against the preceding group's medians using the requested tolerance. The chart also lists these groups on stderr. These are descriptive comparisons: only an explicit baseline affects the regression exit status. History requires the same workload and runtime identity and is limited to 1 MiB. Retention can change group ordering and aggregates as old samples expire. Keep history, baseline and redirected output in separate files. If interrupted, confirm no writer remains before removing a stale history lock. Measurements are synthetic and sensitive to machine load; matching runtime does not establish equivalent hardware or conditions.

### Collect engineering results

Generate the following files locally in their respective checkouts. Collect them in one directory after preserving each command's exit status.

| File | Producer |
| --- | --- |
| `release.json` | The enforced policy command above |
| `sdk.json` | quantum-agent: `python3 tools/sdk-matrix.py --json sdk.json` |
| `docs.json` | docs: `node scripts/check-parity.mjs --json > docs.json` |
| `install.json` | portage: `portage doctor > install.json` |
| `comparison.json` | The benchmark comparison above |

```sh
python3 quality.py --release release.json --sdk sdk.json --docs docs.json \
  --install install.json --benchmark comparison.json --markdown
```

Use `--json` for automation. The summary reports only check names, states and aggregate details. `0` means all five report a pass; omitted reports, warnings, untested configurations, a benchmark without a baseline or failures return `1`. Invalid reports return `2`. This command reads saved results, not artifacts or keys. It cannot authenticate results or establish that they belong to the same build. Keep the original checks as the source of truth.

### Optional Tern view

In a Python 3.11+ virtual environment, install `python -m pip install tern-sdk==0.2.0` and run `python assurance.py inventory.json --tern` in a Tern pane. Use the same flag with `--plan` for multiple projects. The read-only snapshot stays in terminal history; use only public project metadata. Redirected output, a missing SDK, `TERN_TSP=0` or an unsupported terminal uses plain text with the same exit status. The other formats need no SDK.

## Related Projects

- [Decepticon](https://github.com/BitterSecurity/Decepticon) — Autonomous Hacking Agent for Red Team
- [AutoBot](https://github.com/BitterSecurity/AutoBot) — Autonomous Defense Agent for Blue Team

## License

To be determined.

---

**BitterSecurity — Autonomous Security Intelligence for Humanity.**
