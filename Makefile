# urlfinder-rs: checks, the release build and the archive of a release - on
# Linux, macOS, and on Windows with make (Git Bash, MSYS2). On Windows without
# make, scripts\build.bat does the same into a zip.
#
#   make            the release binary of the host, every feature
#   make check      fmt --check, clippy -D warnings, the tests (every feature)
#   make dist       dist/urlfinder-rs-<version>-<os>-<arch>.tar.gz and dist/SHA256SUMS
#   make install    the binary into ~/.local/bin
#   make clean      the build directory and dist/
#
# Variables (make dist TARGET=aarch64-unknown-linux-musl):
#   FEATURES  the features of the release binary (ast,browser; `none` = the default build)
#   TARGET    a rustc triple; the host when empty. A binary for another
#             target gets the config.yaml the host's binary writes
#   DIST      where the archives go (dist)
#   PREFIX    where `install` puts the binary (~/.local)
#
# $CARGO_TARGET_DIR is honoured, as it is by cargo.

CARGO ?= cargo
FEATURES ?= ast,browser
TARGET ?=
DIST ?= dist
PREFIX ?= $(HOME)/.local
# Where cargo builds: target, or $CARGO_TARGET_DIR where that is set.
TARGET_DIR ?= $(if $(CARGO_TARGET_DIR),$(CARGO_TARGET_DIR),target)

# The version is that of [package] in Cargo.toml: the first line that starts
# with one. (No parentheses in these shell commands: make reads a `)` as the
# end of $(shell ...).)
VERSION := $(shell awk -F'"' '/^version = /{print $$2; exit}' Cargo.toml)
HOST := $(shell rustc -vV | sed -n 's/^host: //p')
# Another target than the host's; naming the host's changes nothing.
OTHER := $(filter-out $(HOST),$(TARGET))
TRIPLE := $(if $(OTHER),$(OTHER),$(HOST))
# The parts of the triple: x86_64-unknown-linux-gnu, aarch64-apple-darwin.
# amd64 and arm64 (as Go and `uname` name them) become x86_64 and aarch64.
WORDS := $(subst -, ,$(TRIPLE))
ARCH := $(subst arm64,aarch64,$(subst amd64,x86_64,$(firstword $(WORDS))))
PLATFORM := $(if $(findstring darwin,$(TRIPLE)),macos,$(if $(findstring windows,$(TRIPLE)),windows,linux))
NAME := urlfinder-rs-$(VERSION)-$(PLATFORM)-$(ARCH)

FEATURE_FLAGS := $(if $(filter-out none,$(FEATURES)),--features $(FEATURES),)
TARGET_FLAGS := $(if $(OTHER),--target $(OTHER),)
# Where cargo puts the binaries: the host's, and that of the other target.
HOST_BIN := $(TARGET_DIR)/release/urlfinder-rs$(if $(findstring windows,$(HOST)),.exe,)
BIN := $(if $(OTHER),$(TARGET_DIR)/$(OTHER)/release/urlfinder-rs$(if $(findstring windows,$(TRIPLE)),.exe,),$(HOST_BIN))

.PHONY: release check fmt clippy test doc dist sums install clean

release:
	$(CARGO) build --release --locked $(strip $(FEATURE_FLAGS) $(TARGET_FLAGS))

check: fmt clippy test

fmt:
	$(CARGO) fmt --all -- --check

clippy:
	$(CARGO) clippy --locked --all-targets --all-features -- -D warnings

test:
	$(CARGO) test --locked --all-features

doc:
	$(CARGO) doc --locked --no-deps --all-features

# The archive: the binary, the docs, and the default config (`-i config.yaml`
# then takes it). The config is written by the host's binary - one built for
# another target does not run here - so that is built too when they differ.
# COPYFILE_DISABLE: Apple's tar puts extended attributes in `._*` entries,
# which only litter the archive on every other system.
dist:
	$(strip $(CARGO) build --release --locked $(FEATURE_FLAGS))
	$(if $(OTHER),$(strip $(CARGO) build --release --locked $(FEATURE_FLAGS) $(TARGET_FLAGS)),)
	rm -rf "$(DIST)/$(NAME)"
	mkdir -p "$(DIST)/$(NAME)"
	install -m 755 "$(BIN)" "$(DIST)/$(NAME)/"
	install -m 644 README.md LICENSE "$(DIST)/$(NAME)/"
	"$(HOST_BIN)" -i "$(DIST)/$(NAME)/config.yaml"
	COPYFILE_DISABLE=1 tar -C "$(DIST)" -czf "$(DIST)/$(NAME).tar.gz" "$(NAME)"
	rm -rf "$(DIST)/$(NAME)"
	@$(MAKE) --no-print-directory sums
	@ls -l "$(DIST)"

# The checksums of every archive in dist/, in the form `sha256sum -c` takes.
sums:
	@cd "$(DIST)" && : > SHA256SUMS && for f in *.tar.gz *.zip; do [ -f "$$f" ] || continue; \
		if command -v sha256sum > /dev/null 2>&1; then sha256sum "$$f"; else shasum -a 256 "$$f"; fi; done >> SHA256SUMS
	@cat "$(DIST)/SHA256SUMS"

install: release
	mkdir -p "$(PREFIX)/bin"
	cp "$(BIN)" "$(PREFIX)/bin/urlfinder-rs$(if $(findstring windows,$(TRIPLE)),.exe,)"

clean:
	$(CARGO) clean
	rm -rf "$(DIST)"
