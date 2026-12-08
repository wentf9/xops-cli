# XOps v2 Clean-Slate Architecture Specification (Architecture RFC)

> **Status**: Finalized Architecture Specification (awaiting offline review before Phase 0 implementation)  
> **Audit Baseline**: `feat/openssh-compatibility` @ `b15df20` (2026-11-23)  
> **Engineering Mandate**: Go 1.26+ · **Zero Legacy Compatibility** · **Zero Patching** · **Explicit over Implicit** · **Types as Proofs** · **Machine-Enforced Rules over Human Discipline**

---

## 0. Locked Architectural Decisions (ADR 001–012)

All 12 foundational architectural decisions are locked in and serve as the non-negotiable blueprint for Phases 0–5:

| ID | Decision Domain | Finalized Choice |
| :--- | :--- | :--- |
| **ADR-001** | **Module Physical Isolation** | **Go Multi-Module Workspace** (`core/go.mod` + root CLI `go.mod` + `tools/xopsvet/go.mod`), enforcing physical separation between core and host via Go's own module compiler. |
| **ADR-002** | **Multi-Module Responsibility Split** | Complete host-agnostic hexagonal core lives in `core/` (pure domain kernel, port contracts/TCK, Actor connection pool, event streams, capability gate, unified use-case services, MCP runtime, pure SSH/SFTP/Mux/OSFS adapters). The CLI host module contains only local config store, local Vault/Keychain/Helper, `~/.ssh/config` parser, CLI/TUI/SFTPShell driving adapters, and the composition root. |
| **ADR-003** | **`core/` Public API Surface** | Minimal contract surface + 100% locked `core/internal/`: `core/` exports ONLY `core/domain/...`, `core/ports` (with `tck`), `core/events`, `core/osfs`, and `core/engine`. The Actor pool, SSH/SFTP wire implementations, and guardrail internals remain physically sealed inside `core/internal/`. |
| **ADR-004** | **OpenSSH Integration Boundary** | Retain full core OpenSSH experience (`~/.ssh/config` live read-only virtual nodes, 4-tier option monoid, `ProxyJump`/`ProxyCommand`, `ControlMaster`/`ControlPersist`), unified under a single pure algebraic solver and explicit `NodeOrigin` sum type. |
| **ADR-005** | **Business Feature Parity** | Retain all existing business capabilities (SSH/Mux/forwards including TUN, SCP/interactive SFTP shell, batch `exec`, YAML Playbook, TUI with live monitor & log stream, MCP stdio/HTTP/10GiB transfer/tunnel/GUI, offline Vault/Keychain/Helper), all cleanly rewritten from scratch. |
| **ADR-006** | **Zero-Compat External Contracts** | Clean-slate redesign of config schema (YAML vNext), offline Vault format, discriminated Playbook YAML, strongly-typed discriminated MCP Tool Schemas, and clean CLI flags — preserving only standard OpenSSH short flag ergonomics (`-p/-l/-i/-J/-L/-R/-D/-o/-O/-M/-S`). |
| **ADR-007** | **Persistence Backend** | Zero-CGO pure-Go static binary: human-readable, Git-friendly **YAML vNext** for static inventory/config (handle-first atomic replace + cross-process dir lock + write-boundary full-graph validation) paired with dedicated structured **WAL/JSONL** for Vault Saga Journal, MCP transfer recovery, and audit logs. |
| **ADR-008** | **Security Capability Gate Scope** | Unified `CapabilityGate` minting compile-time `Authorized[Cap]` proofs across ALL entry points via explicit `PolicyProfile`: MCP defaults to `StrictAgentProfile` (risk lattice + protected paths + two-phase canonicalization + envelope approval + mandatory audit); CLI/TUI/Playbook default to `DirectOperatorProfile` with opt-in high-risk interception and audit. |
| **ADR-009** | **Pool Ownership Model** | **Dual-Mode Zero-Raw-Pointer Ownership** (Rust Scoped Borrow + Generational SlotMap): single-request work uses scoped closures `WithLease(ctx, plan, func(ctx, BorrowedSession))`; cross-request long sessions (MCP persistent PTY, tunnels, multi-phase HTTP transfers, ControlMaster) are Actor-owned inside the pool and referenced externally ONLY via unforgeable generational handles `Handle(id, gen)`. |
| **ADR-010** | **Event Stream & Backpressure Model** | **Scoped Dual-Layer Event Streams**: each use-case invocation owns an isolated `OperationStream` (deterministically closed on completion; slow per-host rendering never stalls peers; supports pure functional `Fold` projections), alongside a synchronous fail-closed `AuditSink` and a bounded non-blocking `SystemBus`. |
| **ADR-011** | **Custom Compiler Guardrail Policy** | **Package-Level Capability Whitelisting + ZERO Inline `//nolint` Outside Whitelisted Packages** (raw OS/syscall only in `core/osfs`, raw `go` only in `foundation/conc`, `context.WithValue` only in `foundation/trace`, `os.Getenv`/`exec.Command` only in `sys`). Any new privileged need must be encapsulated as a safe primitive passing TCK. |
| **ADR-012** | **Execution Cadence** | Finalize and land this Architecture RFC for offline review first; begin clean-room Phase 0 → Phase 5 implementation on a fresh branch only after sign-off, with zero temporary legacy compatibility bridges. |

---

## 1. Current Architecture Audit Summary (Root Causes of Recurring Bugs)

At baseline `b15df20`, the repository contains **157,496 production LOC** and **296,952 test LOC**. Despite P0–P7 and 20 rounds of independent adversarial auditing (W0–W19; see [invariants.md](./governance/invariants.md)), bug variants kept resurfacing due to 8 structural flaws that patching cannot cure:

| Structural Flaw | Verified Codebase Evidence | Recurring Failure Class |
| :--- | :--- | :--- |
| **1. Collapsed Physical Boundaries** | `core/ssh` is a single **47,157 LOC (107 files)** flat package exporting **122 types / 704 funcs**, with **136 bare `go` / 72 mutexes / 280 channels / 63 `reflect` calls**; `cmd` imports 26 internal packages; `pkg/config` is 18,966 LOC importing 14 packages. | Unbounded internal state sharing; callers routinely bypass high-level facades. |
| **2. Mutable Anemic Structs & Fake Sum Types** | `core/ssh/types_api.go:ClientConfig` (34 exported mutable fields mixing plaintext secrets) mirrors `ConnectionConfig` (31 fields); `pkg/playbook/types.go:Step` (5 nullable fields), `core/mcp/runtime/tool_tunnel.go:TunnelPolyInput` (11-field flat bag), `cmd/ssh.go:SshOptions` (72 fields struct-embedded into `ExecOptions`/`ScpOptions`). | Illegal states remain constructible; required a 639-line syntax test (`p7_clientconfig_guard_test.go`) and runtime reflection `panic` (`hop_digest.go:73`). |
| **3. Duplicated Entry-Layer Orchestration** | `cmd/ssh.go` (3,652 LOC), `cmd/sftpshell/shell.go` (3,172 LOC), `cmd/scp.go` (2,232 LOC), `cmd/exec.go` (1,685 LOC), `pkg/adapter/policy_solver.go` (2,144 LOC), `pkg/config/target.go` (2,875 LOC); MCP has two parallel backend wrappers (`core/mcp/sshexec` and `internal/mcphost/host.go`). | Fixes in one command immediately drift from sibling commands (e.g. `L3-20-L1`). |
| **4. Implicit Conventions, Duck-Typing & Context Smuggling** | `core/ssh/connector.go:157-162` sniffs `SecretResolver`/`CredentialRecorder`; `internal/mcphost/host.go:45,78,214,224` performs anonymous interface assertions; `core/mcp/guardrail/context.go:21-48` smuggles `Policy` and untyped `any` envelopes via `context.WithValue`; `cmd/utils/credential_runtime.go:12` installs a process singleton; `pkg/logger/log.go:31` mutates globals in `init()`. | Security preconditions vanish from function signatures and silently degrade. |
| **5. Split Pools & Comment-Enforced 6-Lock Hierarchy** | `core/ssh/connector.go:24-76` mixes `c.pool`, `c.plans` (spawning nested child `*Connector` per plan), and `c.masters`; 6 interacting mutexes rely on comments for lock order; `PlanConnection` exposes raw `*Client`; `pkg/config/repository.go:191-212` busy-polls `TryLock()` every 1ms. | AB-BA deadlocks, stale-generation pool poisoning, lease leaks, and goroutine leaks. |
| **6. Fragmented Observability & Audit** | 6 incompatible notification mechanisms (`DiagnosticObserver`, `ProgressCallback`, `playbook.EventListener`, `AuditSink`, TUI internal messages, `exec` writers); terminal audit entries manually scattered. | Orphan `"authorized"` audit records (W19), UI blocking I/O, non-replayable behavior. |
| **7. Security Escape Hatches & Regex Guards** | `guardrail.go:90` silently disables protection when `g == nil`; `FileSession.Do(*pkgsftp.Client)` exposes raw SFTP pointers; `p7_security_predicate_analyzer_test.go` relies on function-name regexes; 43 `//nolint:forbidigo` and 19 `//nolint:gocyclo` remain in production code. | Guardrails easily bypassed by new names or inline suppressions. |
| **8. Persistence & Migration Coupled into Runtime Domain** | `pkg/config` intertwines 7 `migration*.go` files, v1/v2 branches, OpenSSH parsing, file locks, vault transactions, and target resolution. | Every domain edit risks cascading regressions across persistence and routing. |

---

## 2. Three-Module Hexagonal Topology & Physical Boundaries

### 2.1 Go Multi-Module Workspace Layout

Local development coordinates via root `go.work`; CI independently builds and tests every module with `GOWORK=off`:

```text
xops-cli/
├── go.work                                 # Local workspace (use ., ./core, ./tools/xopsvet)
├── go.mod                                  # Module 1: github.com/wentf9/xops-cli (CLI host; imports only core public contracts)
├── cmd/xops/                               # [Sole Composition Root] main.go + wire.go (zero init, zero globals, deterministic shutdown)
├── internal/
│   ├── host/                               # [CLI Driven Adapters] implements core/ports; imports only core/{domain,ports,osfs}
│   │   ├── store/                          # YAML vNext atomic CAS store + write-boundary graph validator + WAL journals
│   │   ├── openssh/                        # ~/.ssh/config read-only parser + virtual node source + ControlPersist spec
│   │   ├── vault/                          # Offline AEAD vault (Argon2id + XChaCha20-Poly1305/dirfd) + OS Keychain + Helper
│   │   ├── sys/                            # Cross-platform PTY/ConPTY + Windows JobObject ConsoleRelay + ProcDialer + SSHFP DNS
│   │   └── audit/                          # Fail-Closed atomic JSONL AuditSink
│   └── entry/                              # [CLI Driving Adapters] zero business logic; forbidden from importing internal/host/*
│       ├── cli/                            # Thin Cobra shell (Flags -> Typed Request -> core/engine -> Stream Renderer)
│       ├── tui/                            # Bubble Tea workbench (ViewModel + OperationStream/SystemBus -> tea.Msg projection)
│       ├── sftpshell/                      # Interactive SFTP REPL (command parser -> TransferService/SessionService)
│       ├── mcpcmd/                         # MCP stdio / Streamable HTTP host wiring & listener
│       └── muxdaemon/                      # ControlPersist background daemon entry
│
├── core/                                   # Module 2: github.com/wentf9/xops-cli/core (host-agnostic hexagonal core)
│   ├── go.mod                              # Zero dependency on CLI module, Cobra, BubbleTea, or local user home paths
│   ├── domain/                             # [Public Contract 1: Pure Functional Domain Kernel] zero I/O, context, sync, reflect
│   │   ├── algebraic/                      # Option[T], Result[T], NonEmpty[T], FirstWins[T]
│   │   ├── secret/                         # SecretBox (scoped Use + automatic zeroization; non-printable/non-serializable)
│   │   ├── netaddr/                        # Endpoint, HostPort, CanonicalHost (zero-value invalid)
│   │   ├── pathalg/                        # RemotePath, RemoteName, LocalRootedDest, SymlinkPolicy, ProtectedPathMatcher
│   │   ├── option/                         # 4-tier OpenSSH option monoids: OptionLayer, PathList, AlgoPolicy, ProxyRoute, ControlPolicy, EnvFilter
│   │   ├── security/                       # Verdict(lattice), RiskLevel(lattice), Decision(lattice), Capability(phantom), Authorized[C], ApprovalEnvelope
│   │   ├── execution/                      # LaunchDialect, Interpreter, LoginMode, CommandPlan, ExecutionOutcome(ADT)
│   │   ├── inventory/                      # Host, Identity, Node, AuthMethod(ADT), NodeOrigin(ADT), ProxyJump DAG validator
│   │   ├── plan/                           # HopSpec, SealedConnectionPlan, Merkle HopDigest (deterministic encoding, zero reflect)
│   │   ├── playbook/                       # Playbook AST, StepAction(ADT: Shell|Script|Copy|Template|Ensure)
│   │   └── fsm/                            # Pure Mealy FSMs: VaultSagaFSM, ApprovalFSM, EnsureFSM, TransferFSM, PendingEnrollFSM
│   ├── ports/                              # [Public Contract 2: Hexagonal Driven Ports] depends only on core/domain
│   │   ├── store.go                        # InventoryStore, JournalStore, DurabilityOutcome
│   │   ├── vault.go                        # SecretVault, KeySignerPort, HostTrustPort
│   │   ├── transport.go                    # DialerPort, MuxSocketPort, RemoteFSPort
│   │   ├── system.go                       # ProcessPort, TerminalPort, Clock, Entropy, AuditSink, InteractionPort
│   │   └── tck/                            # Implementation-agnostic Technology Compatibility Kits for every port
│   ├── events/                             # [Public Contract 3: Typed Dual-Layer Event Streams] Sealed Event ADT + OperationStream + SystemBus
│   ├── osfs/                               # [Public Contract 4: Handle-First OS Primitives] sole whitelist for raw OS file/lock/ACL/SocketSlot
│   ├── engine/                             # [Public Contract 5: Thin Assembly & Use-Case Facade] Engine, UseCase interfaces, PolicyProfile, MCPRuntime, SimHarness
│   └── internal/                           # [Physically Sealed Core Internals] invisible to CLI and external hosts
│       ├── foundation/
│       │   ├── conc/                       # Structured concurrency Nursery + Single-Owner Actor (sole whitelist for bare go)
│       │   └── trace/                      # Read-only TraceID/OpID propagation (sole whitelist for context.WithValue)
│       ├── pool/                           # Single-Owner Actor Merkle Pool + Scoped WithLease + Generational SlotMap
│       ├── gate/                           # CapabilityGate (sole minter of Authorized[C] + mandatory audit bracket)
│       ├── usecase/                        # 6 canonical use-case services: inventory, credential, session, transfer, automation, observability
│       ├── mcpruntime/                     # MCP protocol runtime (stdio + Streamable HTTP admission + typed tools + 10GiB recovery)
│       ├── sshnet/                         # Focused protocol subpackages: dial, hostkey, mux(PROTOCOL.mux v4), sftp, forward, priv, probe
│       └── sim/                            # Deterministic simulation adapters (SimClock, SeededRand, FaultInjector)
│
└── tools/xopsvet/                          # Module 3: github.com/wentf9/xops-cli/tools/xopsvet (custom compiler guardrails)
    ├── go.mod                              # Isolates golang.org/x/tools from core and CLI dependency graphs
    ├── cmd/xopsvet/main.go                 # multichecker binary (go vet -vettool=xopsvet ./...)
    └── analyzers/                          # 8 analyzers: archbound, sumexhaust, linearlease, failclosed, secrettaint, osboundary, noimplicit, digestcover
```

### 2.2 Architecture Flow Diagram

```mermaid
flowchart TD
    subgraph CLI_Mod["CLI Host Module (github.com/wentf9/xops-cli)"]
        ROOT["cmd/xops Composition Root<br/>(Zero Globals / Explicit Shutdown)"]
        subgraph Entries["Driving Adapters internal/entry/* (Zero Business / Zero Host Imports)"]
            E_CLI["entry/cli"]
            E_TUI["entry/tui"]
            E_SFTP["entry/sftpshell"]
            E_MCP["entry/mcpcmd"]
            E_MUX["entry/muxdaemon"]
        end
        subgraph HostInfra["Local Host Adapters internal/host/*"]
            H_STORE["host/store (YAML vNext + WAL)"]
            H_OPENSSH["host/openssh (~/.ssh/config)"]
            H_VAULT["host/vault (AEAD Vault/Keychain/Helper)"]
            H_SYS["host/sys (PTY/ConPTY/Relay/DNS)"]
            H_AUDIT["host/audit (Fail-Closed JSONL)"]
        end
    end

    subgraph Core_Mod["Standalone Core Module (github.com/wentf9/xops-cli/core)"]
        subgraph CorePub["Only 5 Public Contract Packages"]
            C_ENG["core/engine (Use-Case & MCP Facade)"]
            C_DOM["core/domain (Pure Functional Kernel)"]
            C_EVT["core/events (Scoped Event Stream Contracts)"]
            C_PRT["core/ports + tck (Driven Port Contracts)"]
            C_OSFS["core/osfs (Handle-First OS Primitives)"]
        end
        subgraph CoreInt["Physically Sealed core/internal/*"]
            I_UC["usecase/* (6 Unified Use-Case Services)"]
            I_GATE["gate (CapabilityGate / Authorized[C])"]
            I_POOL["pool (Actor Merkle Pool + WithLease + SlotMap)"]
            I_MCP["mcpruntime (stdio + Streamable HTTP)"]
            I_SSH["sshnet/* (SSH/SFTP/Mux/Forward/Priv/Probe)"]
            I_CONC["foundation/conc (Nursery + Actor)"]
        end
    end

    ROOT --> Entries
    ROOT --> HostInfra
    ROOT --> C_ENG
    Entries --> C_ENG
    Entries --> C_DOM
    Entries -.Subscribe & Project.-> C_EVT
    HostInfra -.Implements.-> C_PRT
    HostInfra --> C_OSFS
    C_ENG --> I_UC
    C_ENG --> I_MCP
    I_MCP --> I_UC
    I_UC --> I_GATE
    I_UC --> I_POOL
    I_UC --> C_EVT
    I_GATE --> C_DOM
    I_POOL --> I_SSH
    I_POOL --> I_CONC
    I_SSH --> C_OSFS
    I_SSH --> C_PRT
```

### 2.3 Hard Dependency Matrix (Enforced by Go Modules + `xopsvet/archbound`)

| Layer | Allowed Internal Imports | Strictly Forbidden |
| :--- | :--- | :--- |
| `core/domain/**` | Lower `core/domain/**` + pure stdlib only | **`context`, `os`, `net`, `os/exec`, `syscall`, `sync`, `reflect`, `time.Now`, `math/rand`, `core/ports`, `core/events`, `core/osfs`, `core/internal`** |
| `core/ports/**` | `core/domain/**` | `core/internal/**`, `core/osfs`, `x/crypto/ssh`, `pkg/sftp`, CLI module |
| `core/events` | `core/domain/**` | `core/internal/**`, `core/ports`, `core/osfs`, `os`, `net` |
| `core/osfs` | `core/domain/{pathalg,security}` | `core/internal/**`, `core/ports`, `core/events`, `net`, `os/exec` |
| `core/internal/pool` | `core/domain/**`, `core/ports`, `core/events`, `core/internal/{foundation,sshnet}` | `core/internal/{usecase,gate,mcpruntime}` |
| `core/internal/gate` | `core/domain/**`, `core/ports`, `core/events`, `core/internal/foundation/**` | `core/internal/{pool,sshnet,mcpruntime}` |
| `core/internal/usecase/**` | `core/domain/**`, `core/ports`, `core/events`, `core/internal/{foundation,pool,gate}` | `core/internal/sshnet` (use cases never bypass pool), `core/internal/mcpruntime` |
| `internal/host/**` (CLI) | `core/{domain,ports,osfs}` | `core/engine`, `core/internal/**`, `internal/entry/**` |
| `internal/entry/**` (CLI) | `core/{domain,events,engine}` | **`internal/host/**`**, **`core/osfs`** (zero raw I/O in entries), `core/internal/**` |
| `cmd/xops` | Wiring & lifecycle orchestration only | Business logic, protocol parsing, concurrency state machines |

---

## 3. Functional Algebra & Rust-Inspired Type/Ownership Semantics in Go 1.26+

### 3.1 Sealed Sum Types (Eliminating Illegal States)

Every multi-mode domain concept is modeled as a **Sealed Sum Type** (an interface bearing an unexported `sealedXxx()` marker method), with compile-time exhaustiveness enforced on every `type switch` by `xopsvet/sumexhaust`:

- `inventory.AuthMethod` (`AuthPassword | AuthPrivateKey | AuthAgent | AuthKeyboardInteractive | AuthComposite`), where `AuthPrivateKey` binds `(SecretRef, Fingerprint)` structurally so passphrase-without-fingerprint is unrepresentable.
- `inventory.ChallengeRule` (`RuleTOTP | RuleSecretRef | RuleCommand | RuleLoginPassword`) and `inventory.NodeOrigin` (`OriginManaged | OriginOpenSSHVirtual | OriginOpenSSHDerived | OriginAdHoc`).
- `option.ProxyRoute` (`ProxyUnset | ProxyDisabled | ProxyJumpChain | ProxyCommandSpec`).
- `execution.ExecutionOutcome` (`OutcomeNotStarted | OutcomeCompleted(ExitStatus, Truncated) | OutcomeUnknown`) — calling code cannot read an exit code or retry `OutcomeUnknown`.
- `security.GuardrailDecision` (`DecisionDeny | DecisionNeedApproval | DecisionAllow`).
- `playbook.StepAction` (`StepShell | StepScript | StepCopy | StepTemplate | StepEnsure`).
- `fsm.TransferState`, `fsm.VaultSagaState`, `events.Event`.

### 3.2 Algebraic Laws (Monoids & Bounded Lattices)

1. **4-Tier OpenSSH Option Monoid `(OptionLayer, ⊕, Unset)`**:
   - Every option field carries its own associative algebra: `FirstWins[T]` (scalars), `PathList` (3-state with right-absorbing `Disabled` for `none`), `AlgoPolicy` (endomorphism composition $\text{End}(L)$), `ProxyRoute` (dual-slot cross-tier shadowing), `ControlPolicy` (literal-expanded immutability), and `EnvFilter` (`-PATTERN` subtraction).
   - A single pure function `option.ResolveEffectivePolicy(origin, endpoint, t1, t2, t3, t4)` serves all planes (`dial`, `-f`, `-O`, `ControlPersist`, `exec`, `scp`, `play`, `mcp`), eliminating cross-plane divergence by associativity.
2. **Security Bounded Lattices**:
   - `Verdict = ({Deny(0), Allow(1)}, ⊓=And, ⊥=Deny)` with zero-value fail-closed and `Decide` collapsing all errors to `Deny`.
   - `RiskLevel = ({Safe < Moderate < Dangerous < Blocked}, ⊔=max)` and `Decision = ({Allow < NeedApproval < Deny}, ⊔=max, zero=Deny)`.
   - Aggregating `NodeOverrides`, multiple paths, ancestors, and symlink-resolved canonical targets folds via `⊔` — commutative, associative, and idempotent, eliminating Go `map` iteration randomness mathematically.

### 3.3 Typestate & Unforgeable Capability Proofs

- `security.Authorized[C Capability]` (`CapInspect`, `CapExecute`, `CapFileRead`, `CapFileMut`, `CapTransfer`, `CapTunnel`, `CapMutate`) holds an unexported witness token mintable **exclusively inside `core/internal/gate`**.
- All mutating/executing use-case methods require `Authorized[C]`, `plan.SealedConnectionPlan`, `execution.CommandPlan`, `pathalg.CanonicalRemotePath`, and `pathalg.LocalRootedDest` in their static signatures. Bypassing guardrail evaluation, forgetting canonicalization, or passing raw strings fails compilation.

### 3.4 Rust-Inspired Ownership, Borrowing & Zeroization

- **Short-Lived Scoped Borrow (`WithLease`)**: `Pool.WithLease(ctx, sealedPlan, func(ctx, s BorrowedSession) error)` lends a capability-narrowed `BorrowedSession` with **no `Close()` method**; `xopsvet/linearlease` forbids `s` from escaping the closure via SSA escape analysis.
- **Cross-Request Generational SlotMap (`ManagedHandle[K]`)**: Long-lived cross-request resources (MCP persistent PTY, tunnels, HTTP multi-phase transfers, ControlMaster) stay owned by the Pool Actor and hand out only opaque `(id, gen, bindingHash)` generational handles — zero raw `*ssh.Client` or `*pkgsftp.Client` pointers ever leak outside `core/internal/`.
- **Secret Ownership (`core/domain/secret.SecretBox`)**: Private buffer, non-printable, non-serializable, accessed strictly inside `box.Use(func(plain []byte) error)` and wiped via `clear()` on `Wipe()`; `xopsvet/secrettaint` blocks taint flow into events, audits, errors, logs, plans, or digests.
- **Structured Concurrency (`foundation/conc`)**: All goroutines are supervised inside `conc.Nursery` (enforcing cancel + join before return) or single-owner `conc.Actor[Msg]` loops; bare `go` is forbidden everywhere outside `foundation/conc`.

### 3.5 Pure Mealy State Machines (`core/domain/fsm`)

Five high-risk multi-step protocols are expressed as pure total transition functions `Transition(S, I) -> (S', []Effect, []Event)` executed by minimal interpreters:
1. `VaultSagaFSM` (Vault-first write + constant-time readback + CAS commit + `Applied && !Durable` halt + 5-ref GC)
2. `ApprovalFSM` (Lexical preflight → SFTP canonicalize → escalation check including Protected-A → Protected-B redirects → envelope-bound nonce verification → permit minting)
3. `TransferFSM` (MCP HTTP 10 GiB streaming, dual-version journal, `Streaming -> Commit` atomic handoff, crash recovery)
4. `EnsureFSM` (Playbook idempotent check → action → recheck; strict no-retry on `OutcomeUnknown`)
5. `PendingEnrollFSM` (First-connect verify-then-enroll scoped lease with automatic discard on error/cancel/panic)

---

## 4. Core Inner Tri-Pillar Specification

1. **Unified Use-Case Services (`core/internal/usecase/*` exposed via `core/engine`)**: Six authoritative services (`InventoryService`, `CredentialService`, `SessionService`, `TransferService`, `AutomationService`, `ObservabilityService`) plus `CapabilityGate` (mandatory bracket writing synchronous `OperationAuthorized` pre-execution and unconditional `OperationFinalized` in `defer`, guaranteeing zero orphan audit entries).
2. **Single-Owner Actor Merkle Connection Pool (`core/internal/pool`)**: Consolidates legacy `pool`, `plans`, and `masters` into one CSP Actor managing a Merkle-addressed Hop DAG (`HopDigest(i) = SHA256(HopDigest(i-1) || Canonical(HopSpec_i) || TrustVer || AuthVer || Scope)` with zero reflection), parent `Epoch` CAS validation, cascading descendant retirement, bounded `90ms` teardown via `Nursery` workers, unified `ControlMaster`/`SocketSlot` transport integration, and zero nested mutexes.
3. **Scoped Dual-Layer Event Streams (`core/events`)**:
   - **Critical Layer**: Synchronous fail-closed `AuditSink`.
   - **Per-Operation Layer**: Isolated `OperationStream` per use-case call with deterministic EOF on return and explicit per-event backpressure (`BlockWithContext` for stdout/stderr/step transitions; `CoalesceLatest` for transfer progress & TUI metrics), enabling pure functional projections (`FoldPlaybookReport`, CLI renderers, Bubble Tea `tea.Msg` adapters, test golden traces).
   - **System Layer**: Bounded non-blocking `SystemBus` (`DropAndCount`) for pool lifecycle and protocol diagnostics (`SSHNegotiated`, `SFTPPacketTrace`, redacted `PrivilegePromptMatched`).

---

## 5. Clean-Slate External Contracts

- **Config YAML vNext**: Structured discriminated `auth`, explicit `proxy` union (`unset | disabled | jump | command`), explicit `policy` profiles (`cli_default` / `mcp_default`), zero legacy v1 plaintext fields or migration code.
- **Vault vNext & WAL Journals**: Argon2id (isolated KDF helper) + XChaCha20-Poly1305 AEAD + `core/osfs` dirfd atomic storage; CRC/versioned WAL/JSONL for Saga Journal, MCP transfer recovery, and audit logs.
- **Discriminated Playbook & MCP Tool Schemas**: Playbook steps carry explicit `kind: shell | script | copy | template | ensure`; MCP exposes clean discriminated tools (`nodes`, `terminal_exec`, `terminal_session`, `file`, `transfer`, `tunnel`, `gui`); CLI keeps OpenSSH short flags (`-p/-l/-i/-J/-L/-R/-D/-o/-O/-M/-S`) while removing struct-embedded `SshOptions` and adding unified `--json` streaming and opt-in `--policy`.

---

## 6. Four-Pillar Machine-Enforced Engineering Defense System

1. **Physical Isolation**: Multi-module Go compiler boundary (`core/go.mod` + `core/internal/`), entry-layer zero-infra visibility, and hard complexity ceilings (package <= 3,000 LOC, file <= 500 LOC, `gocyclo` <= 15).
2. **Encapsulated Invariants**: Unexported fields + fail-closed zero values across all security/domain types + zero raw-pointer escape hatches.
3. **Custom Compiler Guardrails (`tools/xopsvet`)**: Eight `go/analysis` + `go/types` + `go/ssa` analyzers executed via `go vet -vettool=xopsvet ./...` across all modules with **package-level capability whitelisting and zero inline `//nolint` exemptions**:
   - `archbound` (Hexagonal DAG & pure-domain import firewall)
   - `sumexhaust` (`go/types` sealed sum-type switch exhaustiveness)
   - `linearlease` (`go/ssa` borrowed-handle non-escape, must-close CFG verification, bare `go` banned outside `foundation/conc`)
   - `failclosed` (`go/types`+`ssa` ban on error-to-bool swallowing, opaque construction enforcement, fail-closed zero-value checks)
   - `secrettaint` (`go/ssa` non-interference taint analysis blocking `SecretBox` leakage)
   - `osboundary` (`go/types` symbol ban on raw OS file/lock/ACL outside `core/osfs`, env/exec outside `host/sys`, `filepath.*` on `RemotePath`)
   - `noimplicit` (bans `init()`, mutable globals, `context.WithValue` outside `foundation/trace`, anonymous interface assertions)
   - `digestcover` (`go/types` compile-time field-completeness verification for `WriteCanonical`, replacing runtime `reflect`)
4. **Contract & Deterministic Testing**:
   - `core/ports/tck` run identically against `core/internal/sim` and real adapters;
   - Algebraic law / property / Fuzz verification for every monoid, lattice, and canonicalizer;
   - **Deterministic Simulation Testing (DST)** using `SimClock` + `SeededRand` + `FaultInjector` validating 5 global post-run invariants (0 orphan audits, 0 dangling credential refs, 0 `goleak` goroutines, 0 unwiped `SecretBox`, 0 residual pool leases) across thousands of reproducible seeds;
   - `ssh -G` differential oracle, `PROTOCOL.mux` v4 wire conformance, and native Linux/Windows/macOS CI verification.

---

## 7. Phased Clean-Room Construction Roadmap & Exit Gates

| Phase | Deliverables | Mandatory Exit Gate |
| :--- | :--- | :--- |
| **Phase 0: Guardrails & Workspace Foundation** | `go.work`, `core/go.mod`, `tools/xopsvet/go.mod`, all 8 `xopsvet` analyzers + tests, `foundation/{conc,trace}` | 100% positive/negative unit tests for all 8 analyzers; `conc` passes `-race -count=50` + `goleak` |
| **Phase 1: Pure Functional Domain Kernel** | Complete `core/domain/**` (ADTs, monoids, lattices, `SecretBox`, `Authorized[C]`, `CommandPlan`, Merkle `SealedConnectionPlan`, 5 Mealy FSMs) | `GOWORK=off` build in `core/`; 0 `xopsvet` diagnostics; 100% algebraic laws + Fuzz green |
| **Phase 2: Ports, TCK, `core/osfs` & Core Runtime** | `core/ports` + `tck`, `core/events`, `core/osfs`, `core/internal/{pool,gate,sim}` | `core/osfs` passes native 3-OS TCK; 10,000+ seed DST passes `-race -shuffle=on` + `goleak` |
| **Phase 3: Unified Use-Case Services & MCP Runtime** | `core/internal/usecase/*` (6 services), `core/internal/mcpruntime`, `core/engine` public facade | End-to-end DST + adversarial two-phase path/envelope replay tests + golden event traces green |
| **Phase 4: Protocol & Host Infrastructure Adapters** | `core/internal/sshnet/*` + CLI `internal/host/{store,openssh,vault,sys,audit}` | 100% `core/ports/tck` pass; `ssh -G` differential suite green; native Linux/Windows/macOS CI green |
| **Phase 5: Thin Entries, Composition Root & Cutover** | `internal/entry/{cli,tui,sftpshell,mcpcmd,muxdaemon}`, `cmd/xops`; complete removal of legacy packages; rewritten bilingual docs & Agent Skill | All 3 modules pass `GOWORK=off` build/test; `xopsvet` 0 issues; `golangci-lint` 0 issues (0 legacy nolint); native 3-OS CI + `npm run docs:check` green |
