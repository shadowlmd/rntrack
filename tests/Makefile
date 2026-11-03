#
# Makefile for RNtrack regression tests (Linux)
#
# make            - build the msgtool helper and run all tests
#                   against ../MakeFiles/linux/rntrack
# make RNTRACK=/path/to/rntrack
#                 - run the tests against another executable
# make clean      - remove build results
#

ROOTDIR := ..
SMAPIDIR := $(ROOTDIR)/smapi
BUILDDIR := build
RNTRACK ?= $(ROOTDIR)/MakeFiles/linux/rntrack

SMAPI_SRCS := $(wildcard $(SMAPIDIR)/src/*.c)
SMAPI_OBJS := $(patsubst $(SMAPIDIR)/src/%.c,$(BUILDDIR)/%.o,$(SMAPI_SRCS))

CFLAGS := -O2 -Wall -funsigned-char -I$(SMAPIDIR)/h -DUNIX
CXXFLAGS := -O2 -Wall -I$(SMAPIDIR)/h -Dunix -D__linux__

.PHONY: all test clean

all: test

test: $(BUILDDIR)/msgtool
	python3 run_tests.py --rntrack $(RNTRACK) --msgtool $(BUILDDIR)/msgtool

$(BUILDDIR)/msgtool: msgtool.cpp $(SMAPI_OBJS)
	g++ $(CXXFLAGS) -o $@ msgtool.cpp $(SMAPI_OBJS)

$(BUILDDIR)/%.o: $(SMAPIDIR)/src/%.c | $(BUILDDIR)
	gcc $(CFLAGS) -w -c -o $@ $<

$(BUILDDIR):
	mkdir -p $(BUILDDIR)

clean:
	rm -rf $(BUILDDIR)
