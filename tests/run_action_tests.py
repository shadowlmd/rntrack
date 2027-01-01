#!/usr/bin/env python3
#
#  RNtrack regression tests for actions that run programs and expand
#  templates: Call, Display, WriteFile, AppendToFile, NewMsg.
#
#  Usage: run_action_tests.py --rntrack <rntrack> --msgtool <msgtool>
#                             [-k <substring>] [-v] [--keep]
#
#  Run it also against an AddressSanitizer build of RNtrack.
#

import argparse
import os
import shutil
import sys
import tempfile

import run_tests as rt
import run_pkt_tests as rp
import run_outbound_tests as ro
from run_tests import TestFailure, check, msg_create

ARGS = None
TESTS = []

H_LOCAL = 0x0100



def test(func):
    TESTS.append(func)
    return func


def run(body, head="", rc=0):
    return ro.run(body, head=head, rc=rc)


def scan(action, mask="* * * * * *"):
    return ro.scan(action, mask=mask)


@test
def call_runs_program(w):
    """Call runs the program with the template macros expanded."""
    msg_create("netmail", 1, H_LOCAL, "Hello world")
    run(scan('Call "echo @Subject from @FromName @FromAddr > out.txt"'))
    with open("out.txt") as f:
        # echo of cmd.exe keeps the space before '>'
        check(f.read().rstrip() == "Hello world from Tester 2:5030/1997.2",
              "macros expanded")


@test
def call_with_template_file(w):
    """Call "tpl" "file" "prg": the file is created from the template, the
    program is run, then the file is deleted."""
    with open("call.tpl", "w") as f:
        f.write("Subject: @Subject\n")
    msg_create("netmail", 1, H_LOCAL, "Hello")
    run(scan('Call "call.tpl" "msg.txt" "%s msg.txt copy.txt"' %
             ("copy" if rt.is_win() else "cp")))
    with open("copy.txt") as f:
        check(f.read() == "Subject: Hello\n", "template written")
    check(not os.path.exists("msg.txt"), "template file deleted")


@test
def display_not_quoted(w):
    """Display: macros are not quoted outside of Call."""
    msg_create("netmail", 1, H_LOCAL, "a'b c")
    log = run(scan('Display "Subj: @Subject"'))
    check("Subj: a'b c" in log, "text displayed as is")


# --------------------------------------------------------------------------

def main():
    global ARGS
    ap = argparse.ArgumentParser()
    ap.add_argument("--rntrack", required=True)
    ap.add_argument("--msgtool", required=True)
    ap.add_argument("-k", default="")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--keep", action="store_true")
    ARGS = ap.parse_args()
    ARGS.rntrack = os.path.abspath(ARGS.rntrack)
    ARGS.msgtool = os.path.abspath(ARGS.msgtool)
    rt.ARGS = rp.ARGS = ro.ARGS = ARGS

    failed = 0
    cwd = os.getcwd()
    for t in TESTS:
        if ARGS.k not in t.__name__:
            continue
        w = tempfile.mkdtemp(prefix="rnt-")
        os.chdir(w)
        try:
            t(w)
            print("PASS  %s" % t.__name__)
            ok = True
        except rt.Skip as e:
            print("SKIP  %s: %s" % (t.__name__, e))
            ok = True
        except TestFailure as e:
            print("FAIL  %s: %s" % (t.__name__, e))
            ok = False
        except Exception as e:
            print("ERROR %s: %r" % (t.__name__, e))
            ok = False
        finally:
            os.chdir(cwd)
        if ok or not ARGS.keep:
            shutil.rmtree(w, ignore_errors=True)
        else:
            print("      kept in %s" % w)
        failed += 0 if ok else 1

    print("%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
