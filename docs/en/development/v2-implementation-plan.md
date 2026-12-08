# XOps v2 Clean-Slate Phased Implementation Plan

> **Architecture Authority**: [XOps v2 Clean-Slate Architecture Specification (Architecture RFC)](./v2-architecture-rfc.md) (ADR-001 – ADR-012)  
> **Plan Status**: Finalized and persisted (**no Go source code written yet**; do not modify production code until implementation is authorized)  
> **Execution Mandate**: Go 1.26+ · Independent `GOWORK=off` builds across all 3 modules · **Build `xopsvet` guardrails before writing business code** · Strict phase exit gates · Zero dual-track legacy patches

---

## 1. Execution Strategy & Clean-Room Cutover Protocol

### 1.1 Branching & Clean-Room Workspace Protocol

To eliminate any temptation to copy legacy patterns or bridge v1/v2 packages:

1. **Dedicated Rewrite Branch**: Branch `refactor/v2-architecture` cleanly from the finalized baseline (never directly on `master` or `feat/openssh-compatibility`). Historical domain edge cases remain readable via `git show <base-sha>:<path>` as specification reference only.
2. **Commit-0 Clean-Room Clearance**: On `refactor/v2-architecture`, remove legacy Go source packages (`cmd/`, `pkg/`, `core/`, `internal/`) while retaining `docs/development/`, platform validation templates (`scripts/validation/`, `deploy/macos-vm/`), and CI/Makefile skeletons. Initialize the 3-module workspace immediately at its canonical import paths (`github.com/wentf9/xops-cli/core`, `github.com/wentf9/xops-cli`, `github.com/wentf9/xops-cli/tools/xopsvet`) so zero path-rewriting migration is ever required.
3. **Guardrails First**: No `Phase 1` domain code may be authored until `Phase 0` completes all 8 `tools/xopsvet` analyzers with full positive/negative `analysistest` coverage. Every subsequent phase is gated behind an explicit exit gate (`Gate G0` – `Gate G5`).
4. **Size & Complexity Ceilings**: Package soft cap **3,000 production LOC**, file soft cap **500 LOC**, `gocyclo <= 15`, and **zero inline `//nolint`** outside whitelisted security-primitive packages.

### 1.2 Phase Dependency DAG & Parallel Tracks

```mermaid
flowchart TD
    G0_START["Branch Init & Clean-Room Setup (P0-T1)"] --> P0_VET_A["P0-T2: xopsvet Group A<br/>(archbound/noimplicit/osboundary/nolintban)"]
    G0_START --> P0_VET_B["P0-T3: xopsvet Group B<br/>(sumexhaust/failclosed/digestcover/linearlease/secrettaint)"]
    G0_START --> P0_CONC["P0-T4: foundation/conc & trace<br/>(Nursery/Actor/TraceID)"]
    P0_VET_A --> GATE0{"Gate G0: Guardrails & Foundation Green"}
    P0_VET_B --> GATE0
    P0_CONC --> GATE0

    GATE0 --> P1_A["P1-T1: algebraic + secret + netaddr"]
    P1_A --> P1_B["P1-T2: pathalg (paths/symlinks/protected)"]
    P1_A --> P1_C["P1-T3: option (4-tier monoid)"]
    P1_A --> P1_D["P1-T4: security (lattices/Authorized[C]/envelope)"]
    P1_B --> P1_E["P1-T5: execution + inventory DAG + plan Merkle"]
    P1_C --> P1_E
    P1_D --> P1_E
    P1_E --> P1_F["P1-T6: playbook AST + 5 pure Mealy FSMs"]
    P1_F --> GATE1{"Gate G1: Pure Domain Kernel Green"}

    GATE1 --> P2_A["P2-T1: core/ports + tck suites"]
    GATE1 --> P2_B["P2-T2: core/osfs 3-OS handle primitives"]
    GATE1 --> P2_C["P2-T3: core/events scoped dual-layer streams"]
    P2_A --> P2_D["P2-T4: internal/gate capability & audit bracket"]
    P2_C --> P2_D
    P2_A --> P2_E["P2-T5: internal/pool Actor Merkle pool + SlotMap"]
    P2_C --> P2_E
    P2_D --> P2_F["P2-T6: internal/sim DST + 10k-seed suite"]
    P2_E --> P2_F
    P2_B --> GATE2{"Gate G2: Runtime Engine & DST Green"}
    P2_F --> GATE2

    GATE2 --> P3_A["P3-T1: usecase/inventory + credential"]
    GATE2 --> P3_B["P3-T2: usecase/session (PTY/Exec/Priv/Mux/Fwd)"]
    GATE2 --> P3_C["P3-T3: usecase/transfer (SCP/SFTP/File/HTTP10G)"]
    P3_A --> P3_D["P3-T4: usecase/automation + observability"]
    P3_B --> P3_D
    P3_C --> P3_D
    P3_D --> P3_E["P3-T5: internal/mcpruntime + core/engine facade"]
    P3_E --> GATE3{"Gate G3: All UseCases & MCP DST Green"}

    GATE2 --> P4_A["P4-T1: sshnet/{dial,hostkey,priv,probe}"]
    GATE2 --> P4_B["P4-T2: sshnet/{sftp,forward,mux}"]
    GATE2 --> P4_C["P4-T3: host/{store,openssh,audit}"]
    GATE2 --> P4_D["P4-T4: host/{vault,sys}"]
    GATE3 --> GATE4{"Gate G4: Real Adapters TCK & Native 3-OS Green"}
    P4_A --> GATE4
    P4_B --> GATE4
    P4_C --> GATE4
    P4_D --> GATE4

    GATE4 --> P5_A["P5-T1: entry/cli (commands + --json/--policy)"]
    GATE4 --> P5_B["P5-T2: entry/tui + entry/sftpshell"]
    GATE4 --> P5_C["P5-T3: entry/mcpcmd + entry/muxdaemon + cmd/xops"]
    P5_A --> P5_D["P5-T4: CI/Makefile/Bilingual Docs/Skill Cutover"]
    P5_B --> P5_D
    P5_C --> P5_D
    P5_D --> GATE5{"Gate G5: Final Release Acceptance"}
```

> **Parallel Acceleration**: Because `Phase 4` (real protocol and host adapters) depends only on `core/ports`, `core/domain`, `core/osfs`, and `tck`, it can run **in parallel** with `Phase 3` (use-case services and MCP runtime) immediately after `Gate G2` passes.

---

## 2. Phase-by-Phase Work Breakdown & Mandatory Exit Gates

### Phase 0: Multi-Module Workspace, Custom Compiler Guardrails & Concurrency Foundation

**Goal**: Stand up the 3-module physical boundary, all 8 `tools/xopsvet` analyzers, and the sole whitelisted concurrency/trace packages before writing any domain code.

| Task ID | Work Package | Target Paths | ADRs Enforced |
| :--- | :--- | :--- | :--- |
| **`P0-T1`** | **Workspace & Toolchain Bootstrap**: Create `go.work`, `go.mod`, `core/go.mod`, `tools/xopsvet/go.mod`; rewrite `.golangci.yml` (`gocyclo: 15`, strict linters); update `Makefile` (`vet`, `test-all`, `dst`, `verify-modules`, `./cmd/xops` build target). | `go.work`, `go.mod`, `core/go.mod`, `tools/xopsvet/go.mod`, `.golangci.yml`, `Makefile` | ADR-001, ADR-002 |
| **`P0-T2`** | **`xopsvet` Group A (Boundaries & Anti-Implicitness)**: Implement `archbound` (hexagonal DAG matrix), `noimplicit` (bans `init()`, mutable globals, `context.WithValue` outside `trace`, anonymous interface assertions), `osboundary` (type-aware ban on raw OS file/lock/ACL/env/exec and `filepath.*` on `RemotePath`), and `nolintban` (zero inline `//nolint` outside whitelisted packages). | `tools/xopsvet/analyzers/{archbound,noimplicit,osboundary,nolintban}/**` | ADR-001, ADR-003, ADR-011 |
| **`P0-T3`** | **`xopsvet` Group B (Types, Ownership & Taint)**: Implement `sumexhaust` (`go/types` exhaustiveness for `sealed*()` sum types + fail-closed `default`), `failclosed` (bans error-to-bool swallowing, opaque literal construction, permissive zero values), `digestcover` (compile-time field completeness for `WriteCanonical`), `linearlease` (`go/ssa` borrowed non-escape, must-close CFG verification, bare `go` banned outside `conc`), and `secrettaint` (`go/ssa` blocking `SecretBox` leakage). | `tools/xopsvet/analyzers/{sumexhaust,failclosed,digestcover,linearlease,secrettaint}/**`, `tools/xopsvet/cmd/xopsvet/main.go` | ADR-008, ADR-009, ADR-011 |
| **`P0-T4`** | **Structured Concurrency & Read-Only Trace Foundation**: Implement `conc.Nursery`, `conc.Actor[Msg]`, `conc.CtxMutex` (channel-based cancelable lock eliminating 1ms polling), and `trace` (read-only `TraceID`/`OpID`). | `core/internal/foundation/{conc,trace}/**` | ADR-009, ADR-011 |

**Gate G0 Verification Commands**:
```sh
cd tools/xopsvet && GOWORK=off go test -race -count=1 ./...
cd tools/xopsvet && GOWORK=off go build -o ../../bin/xopsvet ./cmd/xopsvet
cd core && GOWORK=off go vet -vettool=../bin/xopsvet ./... && GOWORK=off go test -race -shuffle=on -count=50 ./internal/foundation/...
```

---

### Phase 1: Pure Functional Domain Kernel (`core/domain/**`)

**Goal**: Implement the 100% pure mathematical domain core (zero I/O, zero `context`, zero `sync`, zero `reflect`), making illegal states unrepresentable at compile time.

| Task ID | Work Package | Target Paths | Verification Focus |
| :--- | :--- | :--- | :--- |
| **`P1-T1`** | **Algebraic Primitives, `SecretBox` & `Endpoint`**: `Option[T]`, `Result[T]`, `NonEmpty[T]`, `FirstWins[T]`; `SecretBox` (`Use`, `Wipe` with `clear()`, non-printable/non-serializable); `Endpoint`/`HostPort`/`CanonicalHost` (zero-value invalid & `Equal==false`). | `core/domain/{algebraic,secret,netaddr}/**` | Zero-value table, zeroization, `secrettaint` tests |
| **`P1-T2`** | **Path, Symlink & Protected-Path Algebra**: `RemotePath`, `RemoteName`, `LocalRootedDest`, `ValidateLocalComponent` (Win32 reserved devices, NTFS ADS, trailing dot/space, control chars); symlink policy `(b)` + NFC/NFD & case-folding collision denial; OS-agnostic $O(\|P\|\cdot\|S\|)$ UTF-8 `ProtectedPathMatcher` (POSIX + Win32 dual match). | `core/domain/pathalg/**` | Idempotence laws, traversal/collision Fuzz, cross-OS matrices |
| **`P1-T3`** | **4-Tier OpenSSH Option Monoid & Pure Solver**: Canonical `ParseOption`; `PathList`, `AlgoPolicy` (endomorphism composition), `ProxyRoute` (dual-slot shadowing sum type), `ControlPolicy`, `EnvFilter`; `OptionLayer` and single pure `ResolveEffectivePolicy(origin, endpoint, t1, t2, t3, t4)`. | `core/domain/option/**` | Associativity / identity / absorption property tests + round-trip Fuzz |
| **`P1-T4`** | **Security Lattices, Capability Proofs & Approval Envelopes**: `Verdict` meet-semilattice, `RiskLevel`/`Decision` join-semilattices, order-independent `NodeOverrides` fold; phantom `Capability` set & sealed `Authorized[C]`; `ApprovalEnvelope` canonical digest & `CanonicalScopeEscalated` (including `Protected-A -> Protected-B` redirects). | `core/domain/security/**` | Commutativity/associativity/idempotence/monotonicity + zero-value fail-closed |
| **`P1-T5`** | **Command Plans, Inventory DAG & Merkle Connection Plans**: `CommandPlan` payload compiler (all Unix/Windows shells, 64KiB/16MiB limits, POSIX Bourne validator) + `ExecutionOutcome` ADT; `Host`/`Identity`/`Node`/`AuthMethod` ADT/`NodeOrigin` ADT/cross-namespace Tarjan `ProxyJump` DAG validator; `HopSpec`/`SealedConnectionPlan`/`WriteCanonical` Merkle `HopDigest` + `ManagedHandle[K]`. | `core/domain/{execution,inventory,plan}/**` | `digestcover` 0 issues, Tarjan cycle property tests, command Fuzz |
| **`P1-T6`** | **Discriminated Playbook AST & 5 Pure Mealy FSMs**: `Playbook` vNext AST, `StepAction` ADT, pure `FoldPlaybookReport`; pure `VaultSagaFSM`, `ApprovalFSM`, `TransferFSM`, `EnsureFSM`, `PendingEnrollFSM`. | `core/domain/{playbook,fsm}/**` | Exhaustive state-transition tables, fail-closed invalid transitions, `sumexhaust` 0 issues |

**Gate G1 Verification Commands**:
```sh
cd core && GOWORK=off go build ./domain/... && GOWORK=off go vet -vettool=../bin/xopsvet ./domain/...
cd core && GOWORK=off go test -race -shuffle=on -count=1 ./domain/...
cd core && GOWORK=off go test -run='^$' -fuzz=. -fuzztime=5s ./domain/pathalg ./domain/option ./domain/execution ./domain/security
```

---

### Phase 2: Hexagonal Ports, TCK, `core/osfs` & Core Runtime Engine

**Goal**: Establish all driven port contracts and TCK suites, build 3-OS handle-first `core/osfs`, implement `events` + `gate` + `pool` + `sim`, and verify concurrency invariants across 10,000+ deterministic simulation seeds.

| Task ID | Work Package | Target Paths | Verification Focus |
| :--- | :--- | :--- | :--- |
| **`P2-T1`** | **Driven Ports & Reusable TCK Suites**: Define all out-bound ports (`InventoryStore`, `JournalStore`, `SecretVault`, `KeySignerPort`, `HostTrustPort`, `DialerPort`, `MuxSocketPort`, `RemoteFSPort`, `ProcessPort`, `TerminalPort`, `Clock`, `Entropy`, `AuditSink`, `InteractionPort`) and reusable `tck.RunXxxSuite` harnesses. | `core/ports/**`, `core/ports/tck/**` | Zero concrete infra/protocol imports in `core/ports` |
| **`P2-T2`** | **Cross-Platform Handle-First `core/osfs`**: `OpenRegular`, `ReadAllBounded`, `CreateExclusive` (`0600` / Windows Owner-Only SD), `OpenLockedContext` (`SameFile` verification + bounded retry), `AtomicReplace` (`DurabilityOutcome`), directory-locked `SocketSlot`, Windows handle DACL + `\\?\` long paths + `AF_UNIX` peer token, Unix peer UID verification. | `core/osfs/**` | Passes `tck.RunHandleFSSuite`; 3-OS cross-build + native validation |
| **`P2-T3`** | **Scoped Dual-Layer Event Streams (`core/events`)**: Sealed `Event` ADT, per-operation `OperationStream` (`BlockWithContext` & `CoalesceLatest` backpressure, deterministic EOF), synchronous fail-closed `AuditDispatcher`, bounded non-blocking `SystemBus` (`DropAndCount`). | `core/events/**` | Slow-consumer isolation, `secrettaint` 0 leaks, deterministic close |
| **`P2-T4`** | **Unified `CapabilityGate` (`core/internal/gate`)**: `WithAuthorized[C]` bracket minting `Authorized[C]`, `PolicyProfile` (`StrictAgentProfile` vs `DirectOperatorProfile`), two-phase canonical path & `RecursivePaths` evaluation, `ApprovalFSM` interpreter, synchronous pre-audit & unconditional `defer` post-audit (`AuditPostWriteError`). | `core/internal/gate/**` | Zero orphan audit invariant, approval replay & symlink redirect tests |
| **`P2-T5`** | **Actor Merkle Connection Pool (`core/internal/pool`)**: Single-owner Actor loop, Merkle Hop DAG, in-flight dial coalescing, parent `Epoch` CAS & cascading descendant retirement, `Nursery`-supervised 90ms bounded teardown, per-hop keepalive, `WithLease` scoped borrow + `ManagedHandle` SlotMap arena, external `ControlPath` transport support. | `core/internal/pool/**` | Zero mutex deadlocks, stale-parent rejection, `linearlease` 0 escapes |
| **`P2-T6`** | **Deterministic Simulation (`core/internal/sim`) & 10,000-Seed DST**: `SimClock`, `SeededRand`, fault-injecting `SimStore`/`SimVault`/`SimTransport`/`SimRemoteFS`/`SimAudit` (all passing `core/ports/tck`), plus 5 global post-run invariant checkers (0 orphan audits, 0 dangling refs, 0 `goleak`, 0 unwiped `SecretBox`, 0 residual leases). | `core/internal/sim/**`, `core/internal/{pool,gate}/dst_test.go` | 100% seed-reproducible 10,000-seed DST under `-race -shuffle=on` |

**Gate G2 Verification Commands**:
```sh
cd core && GOWORK=off go build ./... && GOWORK=off go vet -vettool=../bin/xopsvet ./...
GOOS=windows GOARCH=amd64 sh -c 'cd core && GOWORK=off go build ./...'
GOOS=darwin  GOARCH=amd64 sh -c 'cd core && GOWORK=off go build ./...'
cd core && GOWORK=off go test -race -shuffle=on -count=1 ./...
cd core && GOWORK=off XOPS_DST_SEEDS=10000 go test -race -count=1 -run '^TestDST_' ./internal/pool ./internal/gate
```

---

### Phase 3: Unified Use-Case Services, MCP Runtime & `core/engine` Facade

**Goal**: Implement all 6 authoritative use-case services, the MCP stdio/HTTP runtime, and the minimal `core/engine` public facade, fully validated end-to-end under deterministic simulation.

| Task ID | Work Package | Target Paths | Business Coverage |
| :--- | :--- | :--- | :--- |
| **`P3-T1`** | **`InventoryService` & `CredentialService`**: CAS CRUD, full-graph DAG validation, 5-ref GC delete, OpenSSH import, `Doctor`, unified target resolution, `WithPendingEnrollment`; `VaultSagaFSM` interpreter (vault-first write + constant-time readback + CAS commit + GC / `UncertainDurability` halt) and scoped `SecretBox` resolution. | `core/internal/usecase/{inventory,credential}/**` | Inventory & credential lifecycle, verify-then-enroll |
| **`P3-T2`** | **`SessionService`**: One-shot `CommandPlan` exec, interactive PTY, `sudo`/`sudo-rs`/`su` privilege escalation, 2-stage shell probe, persistent PTY (`ManagedHandle`), port forwards (`-L`/`-R`/`-D`/`-W`/StreamLocal/TUN), ControlMaster `-O` & `ControlPersist` handoff. | `core/internal/usecase/session/**` | SSH, escalation, probing, forwarding, mux, MCP persistent PTY/tunnel |
| **`P3-T3`** | **`TransferService`**: Parallel chunked `scp` upload/download (resume, `--no-clobber`, `Lstat` dangling-symlink check, single expansion + `UploadExact`, symlink policy `(b)`), SFTP workspace ops, atomic remote `read`/`write`/`patch`/`stat`, MCP HTTP 10 GiB streaming & journal recovery (`TransferFSM`). | `core/internal/usecase/transfer/**` | SCP, SFTP shell, MCP `file` & `transfer` (stdio + HTTP 10GiB) |
| **`P3-T4`** | **`AutomationService` & `ObservabilityService`**: Parallel batch `exec` (selectors, excludes, concurrency, `OperationStream` / `--out-dir`); declarative Playbook runner (frozen snapshots, Dry-Run, `on_error`, `EnsureFSM`, `FoldPlaybookReport`); TUI live metrics & remote/Docker log streams; POSIX-validated GUI actions. | `core/internal/usecase/{automation,observability}/**` | `exec`, `play`, TUI monitor/logs, MCP `gui` |
| **`P3-T5`** | **MCP Runtime (`core/internal/mcpruntime`) & `core/engine` Facade**: stdio & Streamable HTTP (Bearer Token/Origin/Host admission), 7 discriminated tools (`nodes`/`terminal_exec`/`terminal_session`/`file`/`transfer`/`tunnel`/`gui`), Elicitation round-trip, auth-before-`not_found`, standalone Python transfer client; minimal `core/engine` constructor facade. | `core/internal/mcpruntime/**`, `core/engine/**` | Dual-mode MCP & sole entry point for external hosts (`xops-mcp`) |

**Gate G3 Verification Commands**:
```sh
cd core && GOWORK=off go build ./... && GOWORK=off go vet -vettool=../bin/xopsvet ./...
cd core && GOWORK=off golangci-lint run --max-issues-per-linter=0 --max-same-issues=0 ./...
cd core && GOWORK=off go test -race -shuffle=on -count=1 ./...
```

---

### Phase 4: Real Protocol Adapters (`core/internal/sshnet/*`) & CLI Host Infrastructure (`internal/host/*`)

**Goal**: Implement all real network, filesystem, vault, and OS-kernel driven adapters under strict file/package size caps and pass 100% of `core/ports/tck` + native 3-OS CI.

| Task ID | Work Package | Target Paths | Key Security & Platform Requirements |
| :--- | :--- | :--- | :--- |
| **`P4-T1`** | **SSH Dial, HostKey, Privilege & Probe**: `sshnet/dial` (`x/crypto/ssh`, `SecretBox.Use`, bounded proxy channels); `sshnet/hostkey` (single locked `O_NOFOLLOW` `knownHostsDB` shared between `HostKeyCallback` & `HostKeyAlgorithms`, SSHFP); `sshnet/priv` (random `-p` marker + redacted diagnostics); `sshnet/probe` (bounded 2-stage probe). | `core/internal/sshnet/{dial,hostkey,priv,probe}/**` | `secrettaint` 0 issues, nil-safe, `tck.RunDialerSuite` |
| **`P4-T2`** | **SFTP, Forwards & `PROTOCOL.mux` v4**: `sshnet/sftp` (`RemoteFSPort`, sole `*pkgsftp.Client.ReadDir` wrapper, `UploadExact`, chunked resume, DEBUG2-3 traces); `sshnet/forward` (`-L`/`-R`/`-D` SOCKS5/`-W`/StreamLocal/TUN); `sshnet/mux` (`PROTOCOL.mux` v4 wire codec, `MuxServer`/`MuxClient`, `SocketSlot`, `agentForwardEpoch`, bounded drain). | `core/internal/sshnet/{sftp,forward,mux}/**` | `tck.RunRemoteFSSuite`, `PROTOCOL.mux` v4 wire conformance |
| **`P4-T3`** | **CLI YAML vNext Store, OpenSSH Parser & Audit Sink**: `host/store` (strict YAML vNext, load/commit `ValidateGraph`, `core/osfs.OpenLockedContext` + `AtomicReplace`, CRC WAL journal); `host/openssh` (read-only `~/.ssh/config` parser, virtual nodes, `ControlPersist` spec); `host/audit` (fail-closed atomic JSONL `AuditSink`). | `internal/host/{store,openssh,audit}/**` | Passes store/journal/audit TCKs + live `ssh -G` differential suite |
| **`P4-T4`** | **Local Vault vNext & Cross-Platform System Adapters**: `host/vault` (isolated Argon2id KDF helper + XChaCha20-Poly1305 AEAD + `core/osfs` dirfd atomic store, OS Keychain, external helper); `host/sys` (Unix PTY + Windows ConPTY, Windows JobObject Console Relay, `ProcessStdioConn`, SSHFP DNS, POSIX orphaned-pgrp suspend check). | `internal/host/{vault,sys}/**` | Passes `tck.RunVaultSuite`; native Linux/Windows/macOS CI validation |

**Gate G4 Verification Commands**:
```sh
cd core && GOWORK=off go test -race -shuffle=on -count=1 ./...
GOWORK=off go build ./internal/host/... && GOWORK=off go vet -vettool=./bin/xopsvet ./internal/host/...
GOWORK=off go test -race -shuffle=on -count=1 ./internal/host/...
go test -tags=integration -race -count=1 ./internal/host/openssh ./internal/host/vault
```

---

### Phase 5: Thin Driving Adapters, Composition Root & Release Cutover

**Goal**: Build thin zero-business-logic entry adapters and the sole composition root `cmd/xops`, update CI/Makefile/bilingual docs/Agent Skill, and pass full multi-module + native 3-OS release gates.

| Task ID | Work Package | Target Paths | Boundary Constraints |
| :--- | :--- | :--- | :--- |
| **`P5-T1`** | **Thin CLI Driving Adapter**: Separate thin command files (`ssh`/`exec`/`scp`/`sftp`/`play`/`host`/`identity`/`credential`/`config`/`init`/`mcp`/`tui`/`version`); zero struct-embedded `SshOptions`; unified human renderer + `--json` stream renderer + opt-in `--policy`. | `internal/entry/cli/**` | Zero `internal/host/*` & `core/osfs` imports enforced by `archbound` |
| **`P5-T2`** | **TUI Workbench & Interactive SFTP Shell**: `entry/tui` (Bubble Tea v2 projecting `OperationStream`/`SystemBus` to `tea.Msg` for inventory CRUD+verify, terminal handoff, live monitor, logs, vault lock); `entry/sftpshell` (REPL delegating 100% to `TransferService`/`SessionService`). | `internal/entry/{tui,sftpshell}/**` | Zero `host/*`, zero `osfs`, zero bare `go` |
| **`P5-T3`** | **MCP Entry, `ControlPersist` Daemon & Composition Root**: `entry/mcpcmd` (stdio/HTTP listener wiring), `entry/muxdaemon`, and `cmd/xops` (sole `main.go` + `wire.go`, zero `init()`, zero global singletons, deterministic reverse-order shutdown). | `internal/entry/{mcpcmd,muxdaemon}/**`, `cmd/xops/**` | `noimplicit` 0 issues; `goleak` 0 leaks on shutdown |
| **`P5-T4`** | **CI, Build System & Bilingual Docs Cutover**: Update `.github/workflows/ci.yml` (3-module `GOWORK=off`, `xopsvet`, 10k DST, native Linux/Windows/macOS, remove `scripts/check_core.py`); update `Makefile`; rewrite `README{,_en}.md`, `docs/{,en/}/**`, `AGENTS.md`, `skills/xops-agent/`. | `.github/workflows/**`, `Makefile`, `AGENTS.md`, `README*.md`, `docs/**`, `skills/xops-agent/**` | `npm run docs:check` green; zero obsolete scripts/fixtures |

**Gate G5 Final Release Acceptance**:
```sh
(cd tools/xopsvet && GOWORK=off go test -race -count=1 ./... && GOWORK=off go build -o ../../bin/xopsvet ./cmd/xopsvet)
(cd core && GOWORK=off go build ./... && GOWORK=off go vet -vettool=../bin/xopsvet ./... && GOWORK=off golangci-lint run --max-issues-per-linter=0 --max-same-issues=0 ./... && GOWORK=off go test -race -shuffle=on -count=1 ./...)
GOWORK=off go build ./... && GOWORK=off go vet -vettool=./bin/xopsvet ./... && GOWORK=off golangci-lint run --max-issues-per-linter=0 --max-same-issues=0 ./... && GOWORK=off go test -race -shuffle=on -count=1 ./...
(cd core && GOWORK=off XOPS_DST_SEEDS=10000 go test -race -count=1 -run '^TestDST_' ./...)
GOOS=windows GOARCH=amd64 GOWORK=off go build ./... && GOOS=darwin GOARCH=amd64 GOWORK=off go build ./...
GOOS=windows GOARCH=amd64 golangci-lint run --max-issues-per-linter=0 --max-same-issues=0 ./...
GOOS=darwin  GOARCH=amd64 golangci-lint run --max-issues-per-linter=0 --max-same-issues=0 ./...
npm run docs:check
```

---

## 3. Risk Register & Early Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| **R1: `go/ssa` analyzer false positives or slow runtime (`linearlease`/`secrettaint`)** | Slow developer loop or blocked valid Go idioms | Benchmark SSA speed in `P0-T3` (target < 5s full repo); scope SSA queries strictly to annotated types (`//xops:borrowed`, `*secret.SecretBox`). |
| **R2: Windows native runtime divergence (ConPTY, DACL, `\\?\`, AF_UNIX peer token)** | Cross-compile passes while native Windows fails | Trigger `windows-latest` native CI immediately after `P2-T2` and `P4-T4`; never defer to Phase 5. |
| **R3: macOS native divergence (`kqueue`, nonblocking pipes, Keychain, Unix sockets)** | Linux green while macOS fails | Run `deploy/macos-vm` and `macos-latest` CI at Phase 2 and Phase 4 gates. |
| **R4: Actor pool control-plane contention under high concurrency** | Latency spikes during `--task 100` or 10GiB transfers | Actor handles pure in-memory metadata transitions only; all I/O executes in `Nursery` workers; add concurrency benchmarks in `P2-T5`. |
| **R5: `go.work` masking missing `core` module pins or stray `replace` directives** | External `xops-mcp` consumer fails to build | Enforce `GOWORK=off` and `go mod tidy` zero-diff in every gate and CI job. |
| **R6: TUI terminal handoff race with live monitor/log event streams** | Corrupted raw terminal state or leaked readers | Pause & drain TUI `OperationStream` subscriptions via `Nursery` before switching `TerminalPort` to raw SSH PTY mode. |

---

## 4. Persistent Execution Checklist

- **Phase 0**: `[ ] P0-T1` · `[ ] P0-T2` · `[ ] P0-T3` · `[ ] P0-T4` · **`[ ] Gate G0`**
- **Phase 1**: `[ ] P1-T1` · `[ ] P1-T2` · `[ ] P1-T3` · `[ ] P1-T4` · `[ ] P1-T5` · `[ ] P1-T6` · **`[ ] Gate G1`**
- **Phase 2**: `[ ] P2-T1` · `[ ] P2-T2` · `[ ] P2-T3` · `[ ] P2-T4` · `[ ] P2-T5` · `[ ] P2-T6` · **`[ ] Gate G2`**
- **Phase 3**: `[ ] P3-T1` · `[ ] P3-T2` · `[ ] P3-T3` · `[ ] P3-T4` · `[ ] P3-T5` · **`[ ] Gate G3`**
- **Phase 4**: `[ ] P4-T1` · `[ ] P4-T2` · `[ ] P4-T3` · `[ ] P4-T4` · **`[ ] Gate G4`**
- **Phase 5**: `[ ] P5-T1` · `[ ] P5-T2` · `[ ] P5-T3` · `[ ] P5-T4` · **`[ ] Gate G5`**
