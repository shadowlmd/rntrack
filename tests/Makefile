#
# Makefile for RNtrack regression tests (Linux)
#
# The tests build their own RNtrack variants out of tree in build/<variant>
# (MakeFiles/linux/Makefile with ROOTDIR set), so they do not touch the
# normal build in MakeFiles/linux.
#
# make / make test  - build RNtrack and msgtool, run all test suites
# make asan         - the same with AddressSanitizer + UndefinedBehaviorSanitizer
# make perl         - the same with embedded Perl (ENABLE_SCRIPTS=1)
# make clang        - the same built with clang (USE_CLANG=1)
# make c98          - only check that RNtrack compiles as C++98 (-pedantic)
# make check        - test, asan, perl, clang and c98
# make RNTRACK=/path/to/rntrack test-only
#                   - run the suites against another executable
# make SUITES="run_pkt_tests.py" K=substring asan
#                   - run only some suites / tests whose names contain K
# make clean        - remove build results
#

ROOTDIR := $(abspath ..)
SMAPIDIR := $(ROOTDIR)/smapi
BUILDDIR := build
MAKEFILE_LNX := $(ROOTDIR)/MakeFiles/linux/Makefile

SUITES ?= run_tests.py run_pkt_tests.py run_smapi_tests.py \
          run_outbound_tests.py run_action_tests.py run_bug_tests.py
K ?=
MINGW ?= x86_64-w64-mingw32
WINE ?= wine

SAN := -fsanitize=address,undefined -fno-sanitize-recover=all \
       -fno-omit-frame-pointer

SMAPI_SRCS := $(wildcard $(SMAPIDIR)/src/*.c)

.PHONY: all test asan perl clang mingw c98 check test-only clean \
        $(BUILDDIR)/normal/rntrack $(BUILDDIR)/asan/rntrack \
        $(BUILDDIR)/perl/rntrack $(BUILDDIR)/clang/rntrack \
        $(BUILDDIR)/$(MINGW)/rntrack_w32.exe

all: test

# ---- RNtrack variants -----------------------------------------------------

# The makefiles of RNtrack do not track headers and included sources (scd_do.cpp),
# so everything is rebuilt if any of them is newer than the program
REBUILD = $(if $(shell find $(ROOTDIR)/src $(ROOTDIR)/hpp $(SMAPIDIR) \
                       -newer $@ 2>/dev/null | head -n 1),-B)

RNT_MAKE = mkdir -p $(dir $@) && $(MAKE) -s $(REBUILD) -C $(dir $@) -f $(MAKEFILE_LNX) \
           ROOTDIR=$(ROOTDIR) DEBUG=1 rntrack

$(BUILDDIR)/normal/rntrack:
	$(RNT_MAKE)

$(BUILDDIR)/asan/rntrack:
	$(RNT_MAKE) CC="g++ $(SAN)" smapi_CC="gcc $(SAN)" LFLAGS="$(SAN)"

$(BUILDDIR)/perl/rntrack:
	$(RNT_MAKE) ENABLE_SCRIPTS=1

$(BUILDDIR)/clang/rntrack:
	$(RNT_MAKE) USE_CLANG=1

$(BUILDDIR)/$(MINGW)/rntrack_w32.exe:
	mkdir -p $(dir $@) && $(MAKE) -s $(REBUILD) -C $(dir $@) \
	    -f $(ROOTDIR)/MakeFiles/mingw32/Makefile ROOTDIR=$(ROOTDIR) \
	    TERM=msys CC=$(MINGW)-g++ smapi_CC=$(MINGW)-gcc
	$(MINGW)-gcc -O2 -Wall -o $(dir $@)args.exe args.c

c98:
	mkdir -p $(BUILDDIR)/c98 && $(MAKE) -s -B -C $(BUILDDIR)/c98 \
	    -f $(MAKEFILE_LNX) ROOTDIR=$(ROOTDIR) DEBUG=1 \
	    CC="g++ -std=gnu++98 -pedantic -Wno-long-long" rntrack

# ---- Helpers ----------------------------------------------------------------

MSGTOOL_CFLAGS = -O2 -g -Wall -funsigned-char -I$(SMAPIDIR)/h -DUNIX
MSGTOOL_CXXFLAGS = -O2 -g -Wall -I$(SMAPIDIR)/h -Dunix -D__linux__

$(BUILDDIR)/%/msgtool: msgtool.cpp $(SMAPI_SRCS)
	mkdir -p $(dir $@)obj
	cd $(dir $@)obj && for f in $(SMAPI_SRCS); do \
	    gcc $(MSGTOOL_CFLAGS) $(if $(findstring asan,$*),$(SAN)) -w -c $$f \
	    || exit 1; done
	g++ $(MSGTOOL_CXXFLAGS) $(if $(findstring asan,$*),$(SAN)) -o $@ \
	    msgtool.cpp $(dir $@)obj/*.o

$(BUILDDIR)/faketime.so: faketime.c
	mkdir -p $(BUILDDIR)
	cc -O2 -Wall -shared -fPIC -o $@ faketime.c -ldl

# ---- Running the suites -----------------------------------------------------

# $(1) - RNtrack executable, $(2) - msgtool
define run_suites
	@rc=0; for s in $(SUITES); do \
	    echo "=== $$s ($(1))"; \
	    python3 $$s --rntrack $(1) --msgtool $(2) $(if $(K),-k $(K)) || rc=1; \
	done; exit $$rc
endef

test: $(BUILDDIR)/normal/rntrack $(BUILDDIR)/normal/msgtool
	$(call run_suites,$(BUILDDIR)/normal/rntrack,$(BUILDDIR)/normal/msgtool)

asan: $(BUILDDIR)/asan/rntrack $(BUILDDIR)/asan/msgtool
	$(call run_suites,$(BUILDDIR)/asan/rntrack,$(BUILDDIR)/asan/msgtool)

perl: $(BUILDDIR)/perl/rntrack $(BUILDDIR)/normal/msgtool
	$(call run_suites,$(BUILDDIR)/perl/rntrack,$(BUILDDIR)/normal/msgtool)

clang: $(BUILDDIR)/clang/rntrack $(BUILDDIR)/normal/msgtool
	$(call run_suites,$(BUILDDIR)/clang/rntrack,$(BUILDDIR)/normal/msgtool)

# Windows build under wine: make mingw [MINGW=i686-w64-mingw32] [WINE=wine]
mingw: export WINE := $(WINE)
mingw: $(BUILDDIR)/$(MINGW)/rntrack_w32.exe $(BUILDDIR)/normal/msgtool
	$(call run_suites,$(BUILDDIR)/$(MINGW)/rntrack_w32.exe,$(BUILDDIR)/normal/msgtool)

test-only: $(BUILDDIR)/normal/msgtool
	$(call run_suites,$(RNTRACK),$(BUILDDIR)/normal/msgtool)

check: c98
	@rc=0; for t in test asan perl clang; do \
	    $(MAKE) --no-print-directory $$t || rc=1; done; exit $$rc

clean:
	rm -rf $(BUILDDIR) __pycache__
