# quietly-crypto — build the Go crypto core as a C shared library.
#
# `go build -buildmode=c-shared` compiles the `ffi` package into a shared
# object (.so on Linux, .dylib on macOS, .dll on Windows) plus a matching C
# header, so the library can be loaded from any FFI consumer (Dart/Flutter,
# C, C++, Rust, ...).

GO      ?= go
OUT     := dist
PKG     := ./ffi
LIBNAME := quietly_crypto

# Release optimizations:
#   -trimpath      strip local filesystem paths (reproducible builds)
#   -buildvcs=false omit VCS stamping (reproducible builds)
#   -ldflags -s -w strip the symbol table and DWARF debug info
#   CGO_CFLAGS -O3 optimize the small cgo C shim aggressively
GOFLAGS   := -trimpath -buildvcs=false
LDFLAGS   := -s -w
CGO_CFLAGS  ?= -O3 -g0
CGO_LDFLAGS ?= -s

export CGO_CFLAGS CGO_LDFLAGS

UNAME_S := $(shell uname -s 2>/dev/null)
ifeq ($(OS),Windows_NT)
  HOST_OS := windows
else ifeq ($(UNAME_S),Darwin)
  HOST_OS := darwin
else
  HOST_OS := linux
endif

# Android (CLIENT_DESIGN.md §15: arm64-v8a, armeabi-v7a, x86_64).
#   NDK_VERSION is the documented, pinned NDK (r28c). CI installs exactly this
#   version; local discovery prefers it when present and otherwise falls back
#   to the newest installed NDK. ANDROID_NDK_HOME (or ANDROID_NDK) overrides.
NDK_VERSION := 28.2.13676358
# minSdk per CLIENT_DESIGN.md §15.
ANDROID_API := 26
ANDROID_OUT := $(OUT)/android
# Play requires 16 KB page support for targetSdk 35+; Go 1.26's runtime is
# ready, and this makes the ELF layout match (every LOAD segment 0x4000).
ANDROID_LDFLAGS := $(LDFLAGS) -extldflags=-Wl,-z,max-page-size=16384

# NDK discovery: ANDROID_NDK_HOME first, then the pinned version under
# $ANDROID_HOME/ndk, then the newest installed.
ANDROID_NDK ?= $(shell \
	if [ -n "$$ANDROID_NDK_HOME" ]; then echo "$$ANDROID_NDK_HOME"; \
	elif [ -d "$${ANDROID_HOME}/ndk/$(NDK_VERSION)" ]; then echo "$${ANDROID_HOME}/ndk/$(NDK_VERSION)"; \
	else ls -d "$${ANDROID_HOME}"/ndk/* 2>/dev/null | sort -V | tail -1; fi)

ANDROID_HOST_TAG := $(if $(filter darwin,$(HOST_OS)),darwin-x86_64,linux-x86_64)
ANDROID_CC_DIR   := $(ANDROID_NDK)/toolchains/llvm/prebuilt/$(ANDROID_HOST_TAG)/bin

.PHONY: all build build-linux build-darwin build-windows build-windows-arm64 \
	build-android build-android-arm64 build-android-armv7 build-android-x86_64 \
	android android-check check-ndk test vet fmt clean help

## all: build the shared library for every supported platform
all: build-linux build-windows

## build: build the shared library for the host OS
build: build-$(HOST_OS)

## build-linux: build dist/libquietly_crypto.so (linux/amd64)
build-linux:
	@mkdir -p $(OUT)
	CGO_ENABLED=1 GOOS=linux GOARCH=amd64 \
	$(GO) build -buildmode=c-shared $(GOFLAGS) -ldflags "$(LDFLAGS)" \
		-o $(OUT)/lib$(LIBNAME).so $(PKG)

## build-darwin: build dist/libquietly_crypto.dylib (darwin/arm64)
# Cross-compiling cgo to macOS needs osxcross; normally run this on a Mac.
build-darwin:
	@mkdir -p $(OUT)
	CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 CC=o64-clang \
	$(GO) build -buildmode=c-shared $(GOFLAGS) -ldflags "$(LDFLAGS)" \
		-o $(OUT)/lib$(LIBNAME).dylib $(PKG)

## build-windows: build dist/quietly_crypto.dll (windows/amd64)
build-windows:
	@mkdir -p $(OUT)
	CGO_ENABLED=1 GOOS=windows GOARCH=amd64 CC=x86_64-w64-mingw32-gcc \
	$(GO) build -buildmode=c-shared $(GOFLAGS) -ldflags "$(LDFLAGS)" \
		-o $(OUT)/$(LIBNAME).dll $(PKG)

## build-windows-arm64: build dist/quietly_crypto.dll (windows/arm64)
build-windows-arm64:
	@mkdir -p $(OUT)
	CGO_ENABLED=1 GOOS=windows GOARCH=arm64 CC=aarch64-w64-mingw32-gcc \
	$(GO) build -buildmode=c-shared $(GOFLAGS) -ldflags "$(LDFLAGS)" \
		-o $(OUT)/$(LIBNAME).dll $(PKG)

## check-ndk: verify a usable Android NDK toolchain is discoverable
check-ndk:
	@if [ -z "$(ANDROID_NDK)" ]; then \
		echo "error: Android NDK not found — set ANDROID_NDK_HOME or install NDK $(NDK_VERSION) under \$$ANDROID_HOME/ndk" >&2; \
		exit 1; \
	fi
	@if [ ! -x "$(ANDROID_CC_DIR)/aarch64-linux-android$(ANDROID_API)-clang" ]; then \
		echo "error: $(ANDROID_NDK) has no $(ANDROID_HOST_TAG) toolchain (want NDK $(NDK_VERSION))" >&2; \
		exit 1; \
	fi

## build-android-arm64: build dist/android/arm64-v8a/libquietly_crypto.so
build-android-arm64: check-ndk
	@mkdir -p $(ANDROID_OUT)/arm64-v8a
	CGO_ENABLED=1 GOOS=android GOARCH=arm64 \
	CC=$(ANDROID_CC_DIR)/aarch64-linux-android$(ANDROID_API)-clang \
	$(GO) build -buildmode=c-shared $(GOFLAGS) -ldflags "$(ANDROID_LDFLAGS)" \
		-o $(ANDROID_OUT)/arm64-v8a/lib$(LIBNAME).so $(PKG)

## build-android-armv7: build dist/android/armeabi-v7a/libquietly_crypto.so
build-android-armv7: check-ndk
	@mkdir -p $(ANDROID_OUT)/armeabi-v7a
	CGO_ENABLED=1 GOOS=android GOARCH=arm GOARM=7 \
	CC=$(ANDROID_CC_DIR)/armv7a-linux-androideabi$(ANDROID_API)-clang \
	$(GO) build -buildmode=c-shared $(GOFLAGS) -ldflags "$(ANDROID_LDFLAGS)" \
		-o $(ANDROID_OUT)/armeabi-v7a/lib$(LIBNAME).so $(PKG)

## build-android-x86_64: build dist/android/x86_64/libquietly_crypto.so
build-android-x86_64: check-ndk
	@mkdir -p $(ANDROID_OUT)/x86_64
	CGO_ENABLED=1 GOOS=android GOARCH=amd64 \
	CC=$(ANDROID_CC_DIR)/x86_64-linux-android$(ANDROID_API)-clang \
	$(GO) build -buildmode=c-shared $(GOFLAGS) -ldflags "$(ANDROID_LDFLAGS)" \
		-o $(ANDROID_OUT)/x86_64/lib$(LIBNAME).so $(PKG)

## build-android: build all three Android ABIs + shared header and COMMIT record
build-android: build-android-arm64 build-android-armv7 build-android-x86_64
	@cp $(ANDROID_OUT)/arm64-v8a/lib$(LIBNAME).h $(ANDROID_OUT)/lib$(LIBNAME).h
	@git rev-parse HEAD > $(ANDROID_OUT)/COMMIT

## android: alias for build-android
android: build-android

## android-check: verify Android artifacts (ELF class, 16 KB pages, symbols)
android-check:
	bash scripts/android-check.sh

## test: run the test suite
test:
	$(GO) test -race ./...

## vet: run go vet
vet:
	$(GO) vet ./...

## fmt: format all Go source files
fmt:
	gofmt -w auth cryptocore ffi identity pow protocol safety quietly

## clean: remove build artifacts (dist/, including dist/android)
clean:
	rm -rf $(OUT)

## help: list available targets
help:
	@printf "Available targets:\n"
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/^## //' | column -t -s ':'
