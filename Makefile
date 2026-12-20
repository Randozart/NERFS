# SPDX-License-Identifier: GPL-2.0-only
BRIEV_ROOT ?= ../briev-lang
BRIEVC ?= $(BRIEV_ROOT)/target/release/brievc
BUILD_DIR ?= /scratch/briev-builds/nerfs

.PHONY: demo test briev workspace-lib scope-lib nodes-lib audit-lib origin-lib access-lib
demo:
	python3 -B -m absinthe
test: workspace-lib scope-lib nodes-lib audit-lib origin-lib access-lib
	NERFS_WORKSPACE_LIB="$(BUILD_DIR)/workspace.so" NERFS_SCOPE_LIB="$(BUILD_DIR)/scope.so" NERFS_NODES_LIB="$(BUILD_DIR)/nodes.so" NERFS_AUDIT_LIB="$(BUILD_DIR)/audit.so" NERFS_ORIGIN_LIB="$(BUILD_DIR)/origin.so" NERFS_ACCESS_LIB="$(BUILD_DIR)/access.so" python3 -B -m unittest -v

briev:
	"$(BRIEVC)" build briev/session.bv --stdlib-path "$(abspath $(BRIEV_ROOT)/lib)" --out "$(BUILD_DIR)" --verify-bodies

workspace-lib: briev
	mkdir -p "$(BUILD_DIR)"
	@out=$$("$(BRIEVC)" build briev/workspace.bv --library --stdlib-path "$(abspath $(BRIEV_ROOT)/lib)" --out "$(BUILD_DIR)" --verify-bodies 2>&1); status=$$?; printf '%s\n' "$$out"; test $$status -eq 0; printf '%s\n' "$$out" | grep -q 'proven (5 own)'

scope-lib: briev
	mkdir -p "$(BUILD_DIR)"
	@out=$$("$(BRIEVC)" build briev/scope.bv --library --stdlib-path "$(abspath $(BRIEV_ROOT)/lib)" --out "$(BUILD_DIR)" --verify-bodies 2>&1); status=$$?; printf '%s\n' "$$out"; test $$status -eq 0; printf '%s\n' "$$out" | grep -q 'proven (5 own)'

nodes-lib: briev
	mkdir -p "$(BUILD_DIR)"
	@out=$$("$(BRIEVC)" build briev/nodes.bv --library --stdlib-path "$(abspath $(BRIEV_ROOT)/lib)" --out "$(BUILD_DIR)" --verify-bodies 2>&1); status=$$?; printf '%s\n' "$$out"; test $$status -eq 0; printf '%s\n' "$$out" | grep -q 'proven (8 own)'

audit-lib: briev
	mkdir -p "$(BUILD_DIR)"
	@out=$$("$(BRIEVC)" build briev/audit.bv --library --stdlib-path "$(abspath $(BRIEV_ROOT)/lib)" --out "$(BUILD_DIR)" --verify-bodies 2>&1); status=$$?; printf '%s\n' "$$out"; test $$status -eq 0; printf '%s\n' "$$out" | grep -q 'proven (3 own)'

origin-lib: briev
	mkdir -p "$(BUILD_DIR)"
	@out=$$("$(BRIEVC)" build briev/origin.bv --library --stdlib-path "$(abspath $(BRIEV_ROOT)/lib)" --out "$(BUILD_DIR)" --verify-bodies 2>&1); status=$$?; printf '%s\n' "$$out"; test $$status -eq 0; printf '%s\n' "$$out" | grep -q 'proven (5 own)'

access-lib: briev
	mkdir -p "$(BUILD_DIR)"
	@out=$$("$(BRIEVC)" build briev/access.bv --library --stdlib-path "$(abspath $(BRIEV_ROOT)/lib)" --out "$(BUILD_DIR)" --verify-bodies 2>&1); status=$$?; printf '%s\n' "$$out"; test $$status -eq 0; printf '%s\n' "$$out" | grep -q 'proven (3 own)'

PREFIX ?= /usr/local
FUSE_CFLAGS = $(shell pkg-config --cflags fuse3)
FUSE_LIBS = $(shell pkg-config --libs fuse3)
POLICY = "$(BUILD_DIR)/policy.o"
MIRROR_CC = $(CC) $(CPPFLAGS) $(CFLAGS) -Wall -Wextra -Werror -D_FILE_OFFSET_BITS=64 $(FUSE_CFLAGS) -I"$(BUILD_DIR)"

.PHONY: projection-mount check-projection mirror workspace-mount nodes-mount native-mount check-mirror install smoke-install
projection-mount:
	pkg-config --exists fuse3 json-c
	mkdir -p "$(BUILD_DIR)"
	@out=$$("$(BRIEVC)" build briev/projection.bv --library --stdlib-path "$(abspath $(BRIEV_ROOT)/lib)" --out "$(BUILD_DIR)" --verify-bodies 2>&1); status=$$?; printf '%s\n' "$$out"; test $$status -eq 0 && printf '%s\n' "$$out" | grep -q 'proven (5 own), .* skipped (0 own)'
	llvm-extract --recursive --func=projection_edge --func=projection_listed --func=projection_read --func=projection_observed --func=projection_matches "$(BUILD_DIR)/projection.ll" -o "$(BUILD_DIR)/projection.bc"
	clang -O2 -fPIC -c "$(BUILD_DIR)/projection.bc" -o "$(BUILD_DIR)/projection.o"
	"$(BRIEVC)" build briev/manifest.bv --library --stdlib-path "$(abspath $(BRIEV_ROOT)/lib)" --out "$(BUILD_DIR)"
	$(MIRROR_CC) $(shell pkg-config --cflags json-c) fuse/projection.c "$(BUILD_DIR)/projection.o" "$(BUILD_DIR)/libmanifest.a" $(LDFLAGS) $(FUSE_LIBS) $(shell pkg-config --libs json-c) -lm -o "$(BUILD_DIR)/nerfs-mount"

check-projection: projection-mount
	$(MIRROR_CC) $(shell pkg-config --cflags json-c) -UNDEBUG fuse/test_projection.c "$(BUILD_DIR)/projection.o" "$(BUILD_DIR)/libmanifest.a" $(LDFLAGS) $(FUSE_LIBS) $(shell pkg-config --libs json-c) -lm -o "$(BUILD_DIR)/check-projection"
	"$(BUILD_DIR)/check-projection"

mirror: briev
	pkg-config --exists fuse3
	llvm-extract --func=step --func=tick_stage --func=remaining --func=fixture "$(BUILD_DIR)/session.ll" -o "$(BUILD_DIR)/policy.bc"
	clang -O2 -fPIC -c "$(BUILD_DIR)/policy.bc" -o $(POLICY)
	python3 -B fuse/fixtures.py "$(BUILD_DIR)/session" "$(BUILD_DIR)/fixtures.h"
	$(MIRROR_CC) fuse/nerfs.c $(POLICY) $(LDFLAGS) $(FUSE_LIBS) -o "$(BUILD_DIR)/nerfs-mirror"

check-mirror: mirror
	$(MIRROR_CC) -UNDEBUG fuse/test_callbacks.c $(POLICY) $(LDFLAGS) $(FUSE_LIBS) -o "$(BUILD_DIR)/check-mirror"
	"$(BUILD_DIR)/check-mirror"

workspace-mount:
	mkdir -p "$(BUILD_DIR)"
	pkg-config --exists fuse3 json-c
	$(MIRROR_CC) $(shell pkg-config --cflags json-c) fuse/workspace.c $(LDFLAGS) $(FUSE_LIBS) $(shell pkg-config --libs json-c) -o "$(BUILD_DIR)/nerfs-workspace-mount"

nodes-mount:
	mkdir -p "$(BUILD_DIR)"
	pkg-config --exists fuse3 json-c
	$(MIRROR_CC) $(shell pkg-config --cflags json-c) fuse/nodes.c $(LDFLAGS) $(FUSE_LIBS) $(shell pkg-config --libs json-c) -o "$(BUILD_DIR)/nerfs-nodes-mount"

native-mount:
	mkdir -p "$(BUILD_DIR)"
	pkg-config --exists fuse3 json-c
	$(MIRROR_CC) -DNERFS_NATIVE_MOUNT $(shell pkg-config --cflags json-c) fuse/nodes.c $(LDFLAGS) $(FUSE_LIBS) $(shell pkg-config --libs json-c) -o "$(BUILD_DIR)/nerfs-native-adapter"

install: projection-mount mirror workspace-mount nodes-mount native-mount workspace-lib scope-lib nodes-lib audit-lib origin-lib access-lib
	install -Dm755 "$(BUILD_DIR)/nerfs-mount" "$(DESTDIR)$(PREFIX)/bin/nerfs-mount"
	install -Dm755 "$(BUILD_DIR)/nerfs-workspace-mount" "$(DESTDIR)$(PREFIX)/bin/nerfs-workspace-mount"
	install -Dm755 "$(BUILD_DIR)/nerfs-nodes-mount" "$(DESTDIR)$(PREFIX)/bin/nerfs-nodes-mount"
	install -Dm755 "$(BUILD_DIR)/nerfs-native-adapter" "$(DESTDIR)$(PREFIX)/libexec/nerfs/nerfs-native-adapter"
	install -Dm755 workspace_native_mount.py "$(DESTDIR)$(PREFIX)/libexec/nerfs/workspace_native_mount.py"
	ln -sfnT ../libexec/nerfs/workspace_native_mount.py "$(DESTDIR)$(PREFIX)/bin/nerfs-native-mount"
	install -Dm755 "$(BUILD_DIR)/nerfs-mirror" "$(DESTDIR)$(PREFIX)/bin/nerfs-mirror"
	install -Dm755 "$(BUILD_DIR)/session" "$(DESTDIR)$(PREFIX)/bin/nerfs-trace"
	install -Dm644 LICENSE "$(DESTDIR)$(PREFIX)/share/licenses/nerfs/LICENSE"
	install -Dm644 fuse/README.md "$(DESTDIR)$(PREFIX)/share/doc/nerfs/README.md"
	sed -E 's/\[([^]]+)\]\([^)]+\)/\1/g' briev/README.md > "$(BUILD_DIR)/trace.md"
	install -Dm644 "$(BUILD_DIR)/trace.md" "$(DESTDIR)$(PREFIX)/share/doc/nerfs/trace.md"
	install -Dm755 absinthe.py "$(DESTDIR)$(PREFIX)/libexec/nerfs/absinthe.py"
	install -m644 fairy.py nerfs.py mount_session.py workspace_record.py "$(DESTDIR)$(PREFIX)/libexec/nerfs/"
	ln -sfnT ../libexec/nerfs/absinthe.py "$(DESTDIR)$(PREFIX)/bin/nerfs-absinthe"
	install -Dm755 workspace_console.py "$(DESTDIR)$(PREFIX)/libexec/nerfs/workspace_console.py"
	ln -sfnT ../libexec/nerfs/workspace_console.py "$(DESTDIR)$(PREFIX)/bin/nerfs-workspace"
	install -Dm755 workspace_broker.py "$(DESTDIR)$(PREFIX)/libexec/nerfs/workspace_broker.py"
	install -Dm644 workspace_policy.py "$(DESTDIR)$(PREFIX)/libexec/nerfs/workspace_policy.py"
	install -Dm644 workspace_scope.py "$(DESTDIR)$(PREFIX)/libexec/nerfs/workspace_scope.py"
	install -Dm644 workspace_nodes.py "$(DESTDIR)$(PREFIX)/libexec/nerfs/workspace_nodes.py"
	install -Dm644 workspace_nodes_rpc.py "$(DESTDIR)$(PREFIX)/libexec/nerfs/workspace_nodes_rpc.py"
	install -Dm644 workspace_audit.py "$(DESTDIR)$(PREFIX)/libexec/nerfs/workspace_audit.py"
	install -Dm644 workspace_origin.py "$(DESTDIR)$(PREFIX)/libexec/nerfs/workspace_origin.py"
	install -Dm644 workspace_trust.py "$(DESTDIR)$(PREFIX)/libexec/nerfs/workspace_trust.py"
	install -Dm755 workspace_trust_cli.py "$(DESTDIR)$(PREFIX)/libexec/nerfs/workspace_trust_cli.py"
	ln -sfnT ../libexec/nerfs/workspace_trust_cli.py "$(DESTDIR)$(PREFIX)/bin/nerfs-trust"
	install -Dm755 workspace_audit_cli.py "$(DESTDIR)$(PREFIX)/libexec/nerfs/workspace_audit_cli.py"
	ln -sfnT ../libexec/nerfs/workspace_audit_cli.py "$(DESTDIR)$(PREFIX)/bin/nerfs-audit"
	install -Dm644 workspace_access.py "$(DESTDIR)$(PREFIX)/libexec/nerfs/workspace_access.py"
	install -Dm644 workspace_session_binding.py "$(DESTDIR)$(PREFIX)/libexec/nerfs/workspace_session_binding.py"
	install -Dm644 workspace_seccomp.py "$(DESTDIR)$(PREFIX)/libexec/nerfs/workspace_seccomp.py"
	install -Dm644 workspace_isolation.py "$(DESTDIR)$(PREFIX)/libexec/nerfs/workspace_isolation.py"
	install -Dm755 workspace_session.py "$(DESTDIR)$(PREFIX)/libexec/nerfs/workspace_session.py"
	install -Dm755 "$(BUILD_DIR)/workspace.so" "$(DESTDIR)$(PREFIX)/libexec/nerfs/libnerfs-workspace.so"
	install -Dm755 "$(BUILD_DIR)/scope.so" "$(DESTDIR)$(PREFIX)/libexec/nerfs/libnerfs-scope.so"
	install -Dm755 "$(BUILD_DIR)/nodes.so" "$(DESTDIR)$(PREFIX)/libexec/nerfs/libnerfs-nodes.so"
	install -Dm755 "$(BUILD_DIR)/audit.so" "$(DESTDIR)$(PREFIX)/libexec/nerfs/libnerfs-audit.so"
	install -Dm755 "$(BUILD_DIR)/origin.so" "$(DESTDIR)$(PREFIX)/libexec/nerfs/libnerfs-origin.so"
	install -Dm755 "$(BUILD_DIR)/access.so" "$(DESTDIR)$(PREFIX)/libexec/nerfs/libnerfs-access.so"
	ln -sfnT ../libexec/nerfs/workspace_session.py "$(DESTDIR)$(PREFIX)/bin/nerfs-session"
	ln -sfnT ../libexec/nerfs/workspace_broker.py "$(DESTDIR)$(PREFIX)/bin/nerfs-broker"
	install -Dm755 workspace_client.py "$(DESTDIR)$(PREFIX)/libexec/nerfs/workspace_client.py"
	ln -sfnT ../libexec/nerfs/workspace_client.py "$(DESTDIR)$(PREFIX)/bin/nerfs-client"
	install -Dm755 workspace_nodes_console.py "$(DESTDIR)$(PREFIX)/libexec/nerfs/workspace_nodes_console.py"
	ln -sfnT ../libexec/nerfs/workspace_nodes_console.py "$(DESTDIR)$(PREFIX)/bin/nerfs-nodes"

# Stage the normal install and exercise it using disposable mounts.
smoke-install:
	@set -eu; \
	stage=$$(mktemp -d "$${TMPDIR:-/tmp}/nerfs-stage.XXXXXX"); \
	trap 'rm -rf -- "$$stage"' EXIT; \
	$(MAKE) install DESTDIR="$$stage"; \
	for mode in static revoke expire cellar-revoke cellar-expire; do \
		python3 -B fuse/smoke.py "$$stage$(PREFIX)/bin/nerfs-mirror" "$$mode"; \
	done; \
	python3 -B fuse/smoke_session.py "$$stage$(PREFIX)/bin"; \
	python3 -B fuse/smoke_workspace.py "$$stage$(PREFIX)/bin/nerfs-workspace"; \
	python3 -B fuse/smoke_nodes.py "$$stage$(PREFIX)/bin/nerfs-nodes"
