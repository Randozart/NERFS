# SPDX-License-Identifier: GPL-2.0-only
.PHONY: demo test
demo:
	python3 -B -m absinthe
test:
	python3 -B -m unittest -v

BRIEV_ROOT ?= ../briev-lang
BRIEVC ?= $(BRIEV_ROOT)/target/release/brievc
BUILD_DIR ?= /scratch/briev-builds/nerfs

.PHONY: briev
briev:
	"$(BRIEVC)" build briev/session.bv --stdlib-path "$(abspath $(BRIEV_ROOT)/lib)" --out "$(BUILD_DIR)" --verify-bodies
