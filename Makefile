BINARY_NAME=xops
MIGRATE_BINARY_NAME=xops-migrate
MODULE=github.com/wentf9/xops-cli
BIN_DIR=bin
DIST_DIR=dist

RELEASE_ARCHIVES := \
	$(BINARY_NAME)-darwin-amd64.tar.gz \
	$(BINARY_NAME)-darwin-arm64.tar.gz \
	$(BINARY_NAME)-freebsd-amd64.tar.gz \
	$(BINARY_NAME)-freebsd-arm64.tar.gz \
	$(BINARY_NAME)-linux-aarch64.tar.gz \
	$(BINARY_NAME)-linux-amd64.tar.gz \
	$(BINARY_NAME)-windows-amd64.zip \
	$(BINARY_NAME)-windows-arm64.zip \
	$(MIGRATE_BINARY_NAME)-darwin-amd64.tar.gz \
	$(MIGRATE_BINARY_NAME)-darwin-arm64.tar.gz \
	$(MIGRATE_BINARY_NAME)-freebsd-amd64.tar.gz \
	$(MIGRATE_BINARY_NAME)-freebsd-arm64.tar.gz \
	$(MIGRATE_BINARY_NAME)-linux-aarch64.tar.gz \
	$(MIGRATE_BINARY_NAME)-linux-amd64.tar.gz \
	$(MIGRATE_BINARY_NAME)-windows-amd64.zip \
	$(MIGRATE_BINARY_NAME)-windows-arm64.zip

# Apple Make spawns bare recipe commands using the parent PATH; POSIX shells prefix `exec` so our exported PATH applies, while native Windows shells must not. Explicit GOPATH_BIN (even empty) disables Go path discovery.
RUN_TOOL :=
ifeq ($(wildcard /dev/null),/dev/null)
    DEVNULL := /dev/null
else
    DEVNULL := nul
endif

ifeq ($(OS),Windows_NT)
    SHELL_EXT := .exe
    # Windows Make may report sh.exe yet fall back to cmd.exe; `&&` forces shell invocation and cmd preserves single quotes while POSIX shells strip them.
    POSIX_SHELL :=
    ifneq ($(filter sh sh.exe bash bash.exe dash dash.exe zsh zsh.exe ksh ksh.exe,$(notdir $(subst \,/,$(SHELL)))),)
        ifeq ($(shell echo 'xops-posix-shell' && echo 'xops-posix-shell'),xops-posix-shell xops-posix-shell)
            POSIX_SHELL := yes
        endif
    endif
    ifeq ($(POSIX_SHELL),yes)
        RUN_TOOL := exec
        PYTHON ?= python3
        # cygpath converts drive-letter paths to the shell's mount layout.
        ifeq ($(origin GOPATH_BIN),undefined)
            GOPATH_BIN := $(shell if command -v cygpath >/dev/null 2>&1; then cygpath -u "$$(go env GOPATH)/bin"; else printf '%s/bin' "$$(go env GOPATH)"; fi)
        endif
        ifneq ($(shell test -d "$(GOPATH_BIN)" && echo yes),)
            export PATH := $(GOPATH_BIN):$(PATH)
        endif
        VERSION ?= $(shell git describe --tags --match "v[0-9]*" --always --dirty 2>$(DEVNULL) || echo unknown)
        COMMIT  ?= $(shell git rev-parse --short HEAD 2>$(DEVNULL) || echo unknown)
        DATE    ?= $(shell date +%Y-%m-%dT%H:%M:%S%z 2>$(DEVNULL) || git log -1 --format=%cI 2>$(DEVNULL) || echo unknown)
        RM_CMD  := rm -rf $(BIN_DIR) $(DIST_DIR) coverage.out
        ECHO_BLANK := echo ""
    else
        PYTHON ?= python
        ifeq ($(origin GOPATH_BIN),undefined)
            GOPATH_BIN := $(shell go env GOPATH 2>$(DEVNULL))\bin
        endif
        ifneq ($(wildcard $(GOPATH_BIN)),)
            export PATH := $(GOPATH_BIN);$(PATH)
        endif
        VERSION ?= $(shell git describe --tags --match "v[0-9]*" --always --dirty 2>$(DEVNULL) || echo unknown)
        COMMIT  ?= $(shell git rev-parse --short HEAD 2>$(DEVNULL) || echo unknown)
        DATE    ?= $(shell powershell -NoProfile -Command "Get-Date -Format 'yyyy-MM-ddTHH:mm:sszzz'" 2>$(DEVNULL) || git log -1 --format=%cI 2>$(DEVNULL) || echo unknown)
        RM_CMD  := if exist $(subst /,\,$(BIN_DIR)) ( rmdir /s /q $(subst /,\,$(BIN_DIR)) ) & if exist $(subst /,\,$(DIST_DIR)) ( rmdir /s /q $(subst /,\,$(DIST_DIR)) ) & if exist coverage.out ( del /f /q coverage.out )
        ECHO_BLANK := echo.
    endif
else
    RUN_TOOL := exec
    PYTHON ?= python3
    SHELL_EXT :=
    ifeq ($(origin GOPATH_BIN),undefined)
        GOPATH_BIN := $(shell go env GOPATH 2>$(DEVNULL))/bin
    endif
    ifneq ($(shell test -d "$(GOPATH_BIN)" && echo yes),)
        export PATH := $(GOPATH_BIN):$(PATH)
    endif

    VERSION ?= $(shell git describe --tags --match "v[0-9]*" --always --dirty 2>$(DEVNULL) || echo unknown)
    COMMIT  ?= $(shell git rev-parse --short HEAD 2>$(DEVNULL) || echo unknown)
    DATE    ?= $(shell date +%Y-%m-%dT%H:%M:%S%z 2>$(DEVNULL) || git log -1 --format=%cI 2>$(DEVNULL) || echo unknown)
    RM_CMD  := rm -rf $(BIN_DIR) $(DIST_DIR) coverage.out
    ECHO_BLANK := echo ""
endif

VERSION := $(strip $(VERSION))
COMMIT  := $(strip $(COMMIT))
DATE    := $(strip $(DATE))

VERIFY_CMD := $(RUN_TOOL) go run ./scripts/ci/verify.go

PACKAGE_CMD := $(RUN_TOOL) go run ./scripts/release/package.go

GCFLAGS :=

# Go 1.27 compiles package main with `-p main`, so -X must target main.<var> paired with //xops:buildvar.
LDFLAGS := -s -w -funcalign=1 \
           -X 'main.buildVersion=$(VERSION)' \
           -X 'main.buildCommit=$(COMMIT)' \
           -X 'main.buildTime=$(DATE)'

GCFLAGS_ARG = $(if $(strip $(GCFLAGS)),-gcflags "$(GCFLAGS)",)
BUILD_FLAGS := -trimpath $(GCFLAGS_ARG) -ldflags "$(LDFLAGS)"
PACKAGE_BUILD_ARGS := --dist="$(DIST_DIR)" --version="$(VERSION)" --commit="$(COMMIT)" --date="$(DATE)" --gcflags="$(GCFLAGS)"

.PHONY: default all clean help build build-cli build-migrate build-all release
.PHONY: windows windows-arm64 linux linux-arm64 darwin darwin-amd64 darwin-arm64 freebsd freebsd-amd64 freebsd-arm64
.PHONY: xopsvet core cross dst e2e vet lint test test-race test-cover verify verify-e2e verify-cross verify-dst verify-release docs-check ci

default: all

all: clean build

build: build-cli

build-cli: export CGO_ENABLED := 0
build-cli:
	@echo "Building xops CLI ($(VERSION)) for current OS..."
	$(RUN_TOOL) go build $(BUILD_FLAGS) -o $(BIN_DIR)/$(BINARY_NAME)$(SHELL_EXT) ./cmd/xops

build-migrate: export CGO_ENABLED := 0
build-migrate:
	@echo "Building xops-migrate ($(VERSION)) for current OS..."
	$(RUN_TOOL) go build $(BUILD_FLAGS) -o $(BIN_DIR)/$(MIGRATE_BINARY_NAME)$(SHELL_EXT) ./cmd/xops-migrate

windows:
	$(PACKAGE_CMD) build --target=windows-amd64 $(PACKAGE_BUILD_ARGS)

windows-arm64:
	$(PACKAGE_CMD) build --target=windows-arm64 $(PACKAGE_BUILD_ARGS)

linux:
	$(PACKAGE_CMD) build --target=linux-amd64 $(PACKAGE_BUILD_ARGS)

linux-arm64:
	$(PACKAGE_CMD) build --target=linux-arm64 $(PACKAGE_BUILD_ARGS)

darwin: darwin-amd64 darwin-arm64

darwin-amd64:
	$(PACKAGE_CMD) build --target=darwin-amd64 $(PACKAGE_BUILD_ARGS)

darwin-arm64:
	$(PACKAGE_CMD) build --target=darwin-arm64 $(PACKAGE_BUILD_ARGS)

freebsd: freebsd-amd64 freebsd-arm64

freebsd-amd64:
	$(PACKAGE_CMD) build --target=freebsd-amd64 $(PACKAGE_BUILD_ARGS)

freebsd-arm64:
	$(PACKAGE_CMD) build --target=freebsd-arm64 $(PACKAGE_BUILD_ARGS)

release:
	$(PACKAGE_CMD) build --target=all $(PACKAGE_BUILD_ARGS) --checksums
	@echo "Generated $(DIST_DIR)/checksums.txt."

build-all: release

clean:
	@echo "Cleaning..."
	@$(RM_CMD)
	@$(RUN_TOOL) go clean

XOPS_DST_SEEDS ?= 10000

xopsvet:
	$(VERIFY_CMD) --stage=xopsvet

core:
	$(VERIFY_CMD) --stage=core

verify:
	$(VERIFY_CMD) --stage=all

verify-e2e:
	$(VERIFY_CMD) --stage=e2e

e2e: verify-e2e

verify-cross:
	$(VERIFY_CMD) --stage=cross

cross: verify-cross

verify-dst:
	$(VERIFY_CMD) --stage=dst --dst-seeds=$(XOPS_DST_SEEDS)

dst: verify-dst

verify-release:
	$(VERIFY_CMD) --stage=all --gowork-off
	$(VERIFY_CMD) --stage=e2e --gowork-off

vet:
	$(VERIFY_CMD) --stage=all --skip-lint

lint:
	$(VERIFY_CMD) --stage=all

test:
	$(VERIFY_CMD) --stage=all --skip-lint

test-race:
	$(VERIFY_CMD) --stage=all --skip-lint

test-cover: export GOWORK := off
test-cover:
	@echo "Running tests with coverage..."
	$(RUN_TOOL) go -C core test ./... -covermode=atomic -coverprofile=../coverage.out
	$(RUN_TOOL) go tool cover -func=coverage.out

docs-check:
	$(RUN_TOOL) npm run docs:check

ci: verify verify-e2e verify-cross docs-check
	@echo "Running CI script unit tests..."
	$(RUN_TOOL) $(PYTHON) -m unittest discover -s scripts -p test_ci_changes.py -v
	$(RUN_TOOL) $(PYTHON) -m unittest discover -s scripts -p test_install_sh.py -v

help:
	@echo "使用方法: make [target]"
	@$(ECHO_BLANK)
	@echo "Build Targets (CGO_ENABLED=0 -> $(BIN_DIR)/):"
	@echo "  all             默认目标，清理并编译当前系统主程序 (xops)"
	@echo "  build           编译当前系统主程序 (build-cli；旧版迁移工具请显式运行 build-migrate)"
	@echo "  build-cli       编译当前系统主程序 (./cmd/xops，含 buildVersion/Commit/Time)"
	@echo "  build-migrate   编译当前系统独立迁移工具 (./cmd/xops-migrate，已冻结维护，计划两个版本后于 v0.19.0 移除)"
	@$(ECHO_BLANK)
	@echo "Release & Cross-Platform Targets (CGO_ENABLED=0 -> $(DIST_DIR)/, .tar.gz / .zip):"
	@echo "  release         交叉编译并打包全部支持平台双压缩归档并生成 $(DIST_DIR)/checksums.txt（不含 xopsvet）"
	@echo "  build-all       同 release"
	@echo "  windows         交叉编译并打包 Windows (amd64) 双归档 (xops-windows-amd64.zip + xops-migrate-windows-amd64.zip)"
	@echo "  windows-arm64   交叉编译并打包 Windows (arm64) 双归档 (.zip)"
	@echo "  linux           交叉编译并打包 Linux (amd64) 双归档 (.tar.gz)"
	@echo "  linux-arm64     交叉编译并打包 Linux (arm64/aarch64) 双归档 (.tar.gz)"
	@echo "  darwin          交叉编译并打包 macOS (amd64 & arm64) 双归档 (.tar.gz)"
	@echo "  darwin-amd64    交叉编译并打包 macOS (amd64) 双归档 (.tar.gz)"
	@echo "  darwin-arm64    交叉编译并打包 macOS (arm64) 双归档 (.tar.gz)"
	@echo "  freebsd         交叉编译并打包 FreeBSD (amd64 & arm64) 双归档 (.tar.gz)"
	@echo "  freebsd-amd64   交叉编译并打包 FreeBSD (amd64) 双归档 (.tar.gz)"
	@echo "  freebsd-arm64   交叉编译并打包 FreeBSD (arm64) 双归档 (.tar.gz)"
	@echo "  clean           清理 $(BIN_DIR)/、$(DIST_DIR)/ 与 coverage.out 及 Go 构建缓存产物"
	@$(ECHO_BLANK)
	@echo "Verification & Guardrails (via scripts/ci/verify.go):"
	@echo "  verify          运行提交前全量三模块构建、xopsvet、golangci-lint 与竞态测试"
	@echo "  verify-e2e      运行进程级编译二进制与真实 sshd 沙箱 E2E 测试 (-tags=e2e, 别名: e2e)"
	@echo "  verify-cross    Windows & macOS 交叉编译与跨平台 golangci-lint (别名: cross)"
	@echo "  verify-dst      运行确定性仿真测试 DST (XOPS_DST_SEEDS=$(XOPS_DST_SEEDS), 别名: dst)"
	@echo "  verify-release  发布门禁：三模块全量 GOWORK=off 验收 (--stage=all --gowork-off)"
	@echo "  xopsvet         测试、构建、自检并 lint 编译器护栏 (GOWORK=off)"
	@echo "  core            独立验证 core/ 模块 (GOWORK=off + xopsvet + lint + race)"
	@echo "  vet             运行三模块 xopsvet 与竞态测试 (--skip-lint)"
	@echo "  lint            运行三模块全量验证含 golangci-lint"
	@echo "  test            运行三模块 -race -shuffle=on 测试 (--skip-lint)"
	@echo "  test-race       同 test（全模块强制 -race -shuffle=on）"
	@echo "  test-cover      运行 core/ 覆盖率测试并生成报告"
	@echo "  docs-check      运行双语文档一致性与脚本校验 (npm run docs:check)"
	@echo "  ci              在本地复现完整三模块 CI、跨平台检查、CI 脚本单测与文档校验"
