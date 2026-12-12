package clikit

import (
	"context"
	"io"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/internal/xferpolicy"
	"github.com/wentf9/xops-cli/internal/entry/mcpcmd"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type TUIStartRequest struct {
	InitOptions     EngineInitOptions
	Locale          domi18n.Locale
	ColorMode       termstyle.Mode
	InitialNode     string
	RefreshInterval algebraic.Option[algebraic.Duration]
	NoAltScreen     bool
	Stdin           io.Reader
	Stdout          io.Writer
	Stderr          io.Writer
}

type TUIRunner func(ctx context.Context, req TUIStartRequest) error

type DefaultOverwriteMode = xferpolicy.DefaultOverwriteMode

const (
	DefaultOverwriteAsk       = xferpolicy.DefaultOverwriteAsk
	DefaultOverwriteForce     = xferpolicy.DefaultOverwriteForce
	DefaultOverwriteNoClobber = xferpolicy.DefaultOverwriteNoClobber
)

type SFTPShellStartRequest struct {
	InitOptions                 EngineInitOptions
	Locale                      domi18n.Locale
	ColorMode                   termstyle.Mode
	TargetSpec                  string
	CLIOptions                  option.OptionLayer
	InitialDir                  string
	Privilege                   engine.TransferPrivilegeOptions
	SFTPServerPath              algebraic.Option[pathalg.RemotePath]
	SymlinkPolicy               pathalg.SymlinkPolicy
	NoHistory                   bool
	NoProgress                  bool
	DefaultOverwrite            DefaultOverwriteMode
	DefaultConcurrency          int
	DefaultChunkSize            int64
	DefaultPreserve             bool
	DefaultResume               bool
	DefaultRecursive            bool
	RememberMode                algebraic.Option[engine.RememberPromptedMode]
	RememberAllowNonInteractive bool
	RememberAlias               string
	Stdin                       io.Reader
	Stdout                      io.Writer
	Stderr                      io.Writer
	BindPromptPause             func(onStart, onEnd func()) (unregister func())
}

type SFTPShellRunner func(ctx context.Context, req SFTPShellStartRequest) error

type MCPStartRequest struct {
	InitOptions           EngineInitOptions
	Locale                domi18n.Locale
	Overrides             mcpcmd.LaunchOptions
	TransferRootRaw       algebraic.Option[string]
	ArtifactRootRaw       algebraic.Option[string]
	UnlockVault           bool
	UnlockStores          []string
	UnlockPassphraseStdin bool
	UnlockPassphraseEnv   string
	Stdin                 io.Reader
	Stdout                io.Writer
	Stderr                io.Writer
}

type MCPRunner func(ctx context.Context, req MCPStartRequest) error

type MuxDaemonStartRequest struct {
	InitOptions EngineInitOptions
	Locale      domi18n.Locale
	TargetSpec  string
	CLIOptions  option.OptionLayer
	Forwards    []engine.ForwardSpec
	SocketPath  algebraic.Option[pathalg.LocalSourcePath]
	Stdout      io.Writer
	Stderr      io.Writer

	Stdin                   io.Reader
	DetachedHandshakeSocket string
	CommandArgs             []string
	Subsystem               string
	NoCommand               bool
	ExplicitForwardAgent    bool
	ExplicitForwardX11      bool
}

type MuxDaemonRunner func(ctx context.Context, req MuxDaemonStartRequest) error

type DetachedMuxSpawnRequest struct {
	InitOptions          EngineInitOptions
	Locale               domi18n.Locale
	TargetSpec           string
	CLIOptions           option.OptionLayer
	Forwards             []engine.ForwardSpec
	SocketPath           algebraic.Option[pathalg.LocalSourcePath]
	CommandArgs          []string
	Subsystem            string
	NoCommand            bool
	MasterOnly           bool
	ExplicitForwardAgent bool
	ExplicitForwardX11   bool
	BatchMode            bool
	VerboseLevel         uint8
	Stdin                io.Reader
	Stdout               io.Writer
	Stderr               io.Writer
}

type DetachedMuxForwardResult struct {
	Direction  engine.ForwardDirection
	BindAddr   string
	TargetAddr string
}

type DetachedMuxSpawnResult struct {
	PID            uint32
	SocketPath     string
	ReusedExisting bool
	Forwards       []DetachedMuxForwardResult
}

type DetachedMuxSpawner func(ctx context.Context, req DetachedMuxSpawnRequest) (DetachedMuxSpawnResult, error)

type AuditQueryRequest struct {
	Limit       int
	Tail        bool
	Phase       string
	Outcome     string
	OperationID algebraic.Option[security.OperationID]
	TraceID     algebraic.Option[security.TraceID]
	NodeID      string
	Search      string
}

type AuditRecordView struct {
	ProcessID      string                               `json:"process_id"`
	TraceID        security.TraceID                     `json:"trace_id"`
	OperationID    security.OperationID                 `json:"operation_id"`
	Phase          string                               `json:"phase"`
	Outcome        string                               `json:"outcome"`
	Risk           security.RiskLevel                   `json:"risk"`
	Decision       security.DecisionKind                `json:"decision"`
	Capability     security.CapabilityKind              `json:"capability"`
	Tool           string                               `json:"tool"`
	Action         string                               `json:"action"`
	NodeID         string                               `json:"node_id,omitzero"`
	NodeIDs        []string                             `json:"node_ids,omitzero"`
	Endpoint       string                               `json:"endpoint,omitzero"`
	CanonicalPaths []string                             `json:"canonical_paths,omitzero"`
	RecursivePaths []string                             `json:"recursive_paths,omitzero"`
	CommandDigest  string                               `json:"command_digest,omitzero"`
	Parameters     map[string]string                    `json:"parameters,omitzero"`
	PlaybookID     string                               `json:"playbook_id,omitzero"`
	PlaybookDigest string                               `json:"playbook_digest,omitzero"`
	Summary        string                               `json:"summary,omitzero"`
	Command        string                               `json:"command,omitzero"`
	Timestamp      time.Time                            `json:"timestamp"`
	Duration       algebraic.Option[algebraic.Duration] `json:"duration,omitzero"`
	ErrorCode      string                               `json:"error_code,omitzero"`
	Reason         string                               `json:"reason,omitzero"`
}

type AuditQueryResult struct {
	TotalMatched int               `json:"total_matched"`
	Truncated    bool              `json:"truncated,omitzero"`
	Entries      []AuditRecordView `json:"entries"`
}

type AuditLogReader func(ctx context.Context, req AuditQueryRequest) (AuditQueryResult, error)

type OperatorFileReader func(ctx context.Context, path pathalg.LocalSourcePath, policy pathalg.SymlinkPolicy, maxBytes int64) ([]byte, error)

type OperatorFileWriter func(ctx context.Context, path string, data []byte) error

type WorkDirResolver func() (pathalg.LocalDir, error)

type HomeDirResolver func() (pathalg.LocalDir, error)

type ConfigInitRequest struct {
	Store      string
	UnlockMode string
	KeyFile    string
	Force      bool
	JSONOut    bool
	Locale     domi18n.Locale
	Stdin      io.Reader
	Stdout     io.Writer
	Stderr     io.Writer
	ColorMode  termstyle.Mode
}

type ConfigInitResult struct {
	OK                      bool   `json:"ok"`
	Path                    string `json:"path"`
	Revision                uint64 `json:"revision"`
	DefaultStore            string `json:"default_store"`
	StoreKind               string `json:"store_kind"`
	UnlockMode              string `json:"unlock_mode,omitzero"`
	KeyFilePath             string `json:"key_file_path,omitzero"`
	KeychainAvailable       bool   `json:"keychain_available"`
	FallbackUsed            bool   `json:"fallback_used"`
	Overwritten             bool   `json:"overwritten"`
	VaultInitialized        bool   `json:"vault_initialized,omitzero"`
	VaultAlreadyInitialized bool   `json:"vault_already_initialized,omitzero"`
	KeyFileCreated          bool   `json:"key_file_created,omitzero"`
	SessionUnlocked         bool   `json:"session_unlocked,omitzero"`
}

type ConfigInitializer func(ctx context.Context, req ConfigInitRequest) (ConfigInitResult, error)

type UpgradeRequest struct {
	CheckOnly bool
	Version   string
	Repo      string
	Force     bool
}

type UpgradeResult struct {
	Action                string `json:"action"`
	Channel               string `json:"channel"`
	CurrentVersion        string `json:"current_version"`
	TargetVersion         string `json:"target_version"`
	UpdateAvailable       bool   `json:"update_available"`
	Repo                  string `json:"repo"`
	BinaryPath            string `json:"binary_path"`
	AssetName             string `json:"asset_name"`
	SHA256                string `json:"sha256"`
	ReleaseURL            string `json:"release_url"`
	PackageManagerCommand string `json:"package_manager_command,omitzero"`
}

type UpgradeRunner func(ctx context.Context, req UpgradeRequest) (UpgradeResult, error)

type SubEntryHooks struct {
	RunTUI            TUIRunner
	RunSFTPShell      SFTPShellRunner
	RunMCP            MCPRunner
	RunMuxDaemon      MuxDaemonRunner
	SpawnDetachedMux  DetachedMuxSpawner
	ReadAuditLog      AuditLogReader
	ReadOperatorFile  OperatorFileReader
	WriteOperatorFile OperatorFileWriter
	InitConfig        ConfigInitializer
	RunUpgrade        UpgradeRunner
	ResolveWorkDir    WorkDirResolver
	ResolveHomeDir    HomeDirResolver
	StdinIsTTY        func() bool
	StdoutIsTTY       func() bool
	StderrIsTTY       func() bool
	BindPromptPause   func(onStart, onEnd func()) (unregister func())
	StreamTTYCols     func(io.Writer) (int, bool)
}
