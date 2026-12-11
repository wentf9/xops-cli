# XOps v2

## Verification

Run from repo root without setting `GOWORK=off` externally:

```sh
go run ./scripts/ci/verify.go --stage=all     # xopsvet + core + root (--stage=xopsvet|core|root, --pkg)
go run ./scripts/ci/verify.go --stage=e2e     # compiled-binary & sshd process-level E2E tests (-tags=e2e)
go run ./scripts/ci/verify.go --stage=cross   # windows/darwin/freebsd cross-build, vet, lint
go run ./scripts/ci/verify.go --stage=dst     # deterministic simulation tests
npm run docs:check                            # bilingual docs & link checks
python3 -m unittest discover -s scripts -p test_ci_changes.py -v
```

## Non-Negotiable Safety Rules

- Never run unauthorized `git push`, force-push, merge main, or bypass CI/lint gates.
- Never connect dev runs or tests to real user servers/hosts (use `core/internal/sim` or loopback stubs).
- Never claim unexecuted commands passed; keep code comments accurate when editing logic.
