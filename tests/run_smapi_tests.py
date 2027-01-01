#!/usr/bin/env python3
#
#  Regression tests for smapi: long paths to message bases, the base name
#  in the Squish base header, deleting a *.MSG base, writing *.MSG text.
#
#  Usage: run_smapi_tests.py --rntrack <rntrack> --msgtool <msgtool>
#                            [-k <substring>] [-v] [--keep]
#
#  Run it against AddressSanitizer builds of RNtrack and msgtool: smapi
#  code for *.MSG bases is reached only through msgtool, and errors there
#  (heap use after free, overflows) are not visible without ASan.
#

import argparse
import os
import shutil
import subprocess
import sys
import tempfile

import run_tests as rt
import run_pkt_tests as rp
from run_tests import TestFailure, check, create, squish_read, msg_read, \
    msg_create, MSGLOCAL

ARGS = None
TESTS = []


def test(func):
    TESTS.append(func)
    return func


def run(scandirs):
    """Run RNtrack in the current directory, fail on memory errors."""
    return rp.run(scandirs)


def msgtool(*args, env=None):
    """Run msgtool, fail on memory errors. Returns (exit code, stdout)."""
    e = dict(os.environ, ASAN_OPTIONS="detect_leaks=0")
    e.update(env or {})
    res = subprocess.run([ARGS.msgtool] + list(args), capture_output=True,
                         text=True, errors="replace", env=e)
    check("AddressSanitizer" not in res.stderr and
          "buffer overflow" not in res.stderr,
          "no memory errors in msgtool %s\n%s" % (args[:2],
                                                    res.stderr[-3000:]))
    return res.returncode, res.stdout


def long_dir():
    """A directory with the path longer than 300 characters (for a Windows
    build: as long as MAX_PATH allows)."""
    if rt.is_win():
        d = rt.long_path(os.getcwd())
        os.makedirs(d)
        return d
    d = os.path.join(os.getcwd(), "d" * 150, "e" * 150)
    os.makedirs(d)
    check(len(d) > 300, "path is long enough")
    return d


def sq_header_name(base):
    """The base name field of the Squish base header (80 bytes)."""
    with open(base + ".sqd", "rb") as f:
        return f.read(104)[24:104]


def jam_count(base):
    return len(rt.jam_read(base))


# ---- Long paths ------------------------------------------------------------

@test
def squish_long_path(w):
    """RNtrack creates, writes, reads and deletes messages in a Squish base
    with a path longer than 300 characters."""
    d = long_dir()
    create("squish", "sq/net", MSGLOCAL, "one")
    run('ScanDir: "$sq/net"\nMask: * * * * * *\n'
        'Action: Copy "$%s/net"\n' % d)
    msgs = squish_read(d + "/net")
    check(len(msgs) == 1 and msgs[0]["subj"] == "one", "message is copied")
    run('ScanDir: "$%s/net"\nMask: * * * * * *\nAction: Delete\n' % d)
    check(len(squish_read(d + "/net")) == 0, "message is deleted")


@test
def jam_long_path(w):
    """RNtrack creates, writes, reads and deletes messages in a JAM base
    with a path longer than 300 characters."""
    d = long_dir()
    create("jam", "jam/net", MSGLOCAL, "one")
    run('ScanDir: "@jam/net"\nMask: * * * * * *\n'
        'Action: Copy "@%s/net"\n' % d)
    msgs = rt.jam_read(d + "/net")
    check(len(msgs) == 1 and msgs[0]["subj"] == "one", "message is copied")
    run('ScanDir: "@%s/net"\nMask: * * * * * *\nAction: Delete\n' % d)
    check(jam_count(d + "/net") == 0, "message is deleted")


@test
def validate_long_path(w):
    """MsgValidate works for Squish, JAM and *.MSG bases with a path longer
    than 300 characters."""
    d = long_dir()
    for t, base in (("squish", d + "/sq"), ("jam", d + "/jam"),
                    ("msg", d + "/netmail")):
        check(msgtool("validate", t, base)[0] == 1,
              "%s: missing base is not valid" % t)
        check(msgtool("create", t, base, "0x100", "one")[0] == 0,
              "%s: base is created" % t)
        check(msgtool("validate", t, base)[0] == 0,
              "%s: existing base is valid" % t)


@test
def msg_long_path(w):
    """smapi creates, reads and deletes *.MSG messages in a directory with
    a path longer than 300 characters."""
    d = long_dir() + "/netmail"
    for subj in ("one", "two"):
        check(msgtool("create", "msg", d, "0x100", subj)[0] == 0,
              "message '%s' is created" % subj)
    check(sorted(os.listdir(d)) == ["1.msg", "2.msg"], "files 1.msg 2.msg")
    check(msg_read(d + "/2.msg")["subj"] == "two", "subject of 2.msg")
    rc, out = msgtool("dump", "msg", d)
    check(rc == 0 and len(out.splitlines()) == 2, "two messages are read")
    check(msgtool("kill", "msg", d, "1")[0] == 0, "message 1 is deleted")
    check(os.listdir(d) == ["2.msg"], "only 2.msg is left")


@test
def msg_delete_base(w):
    """MsgDeleteBase removes the *.MSG messages, lastread and the
    directory."""
    d = long_dir() + "/netmail/"
    msg_create(d, 1, MSGLOCAL, "one")
    msg_create(d, 2, MSGLOCAL, "two")
    open(d + "lastread", "wb").close()
    check(msgtool("delete", "msg", d)[0] == 0, "base is deleted")
    check(not os.path.exists(d), "directory is removed")


@test
def msg_intl_max_address(w):
    """INTL, FMPT and TOPT kludges for the largest addresses are written
    completely."""
    env = {"MSGTOOL_ORIG": "65535:65535/65535.65535",
           "MSGTOOL_DEST": "65534:65534/65534.65534"}
    check(msgtool("create", "msg", "netmail", "0x100", "one",
                  env=env)[0] == 0, "message is created")
    ctrl = msg_read("netmail/1.msg")["ctrl"]
    for k in ("INTL 65534:65534/65534 65535:65535/65535", "FMPT 65535",
              "TOPT 65534"):
        check(k in ctrl, "kludge '%s' in %r" % (k, ctrl))


@test
def msg_text_terminated(w):
    """*.MSG text is written with exactly one trailing zero, whether the
    length passed to smapi includes the zero or not."""
    for d, env in (("with", {}), ("without", {"MSGTOOL_NONUL": "1"})):
        check(msgtool("create", "msg", d, "0x100", "one", env=env)[0] == 0,
              "message is created (%s zero)" % d)
        with open(d + "/1.msg", "rb") as f:
            data = f.read()
        check(data.endswith(b"Test message body.\r\0"),
              "text ends with one zero (%s zero), got %r" % (d, data[-24:]))


# ---- Base name in the Squish header ---------------------------------------

@test
def squish_header_name_on_create(w):
    """A Squish base created by RNtrack has its name without the path in
    the header, and it is kept when the header is rewritten."""
    create("jam", "jam/net", MSGLOCAL, "one")
    run('ScanDir: "@jam/net"\nMask: * * * * * *\n'
        'Action: Copy "$sq/net"\n')
    check(sq_header_name("sq/net") == b"net".ljust(80, b"\0"),
          "header has 'net', got %r" % sq_header_name("sq/net"))


@test
def squish_header_long_name_truncated(w):
    """A base name longer than the header field is truncated to 79
    characters plus the terminating zero."""
    name = "n" * 100
    create("jam", "jam/net", MSGLOCAL, "one")
    run('ScanDir: "@jam/net"\nMask: * * * * * *\n'
        'Action: Copy "$sq/%s"\n' % name)
    check(sq_header_name("sq/" + name) == b"n" * 79 + b"\0",
          "header has 79 characters, got %r" % sq_header_name("sq/" + name))
    check(len(squish_read("sq/" + name)) == 1, "message is copied")


@test
def squish_header_foreign_name_kept(w):
    """The base name written into the header by other software is not
    changed when RNtrack writes and deletes messages."""
    foreign = b"C:\\MAX\\MSG\\FOREIGN".ljust(80, b"\0")
    create("squish", "sq/net", MSGLOCAL, "old")
    with open("sq/net.sqd", "r+b") as f:
        f.seek(24)
        f.write(foreign)
    create("jam", "jam/net", MSGLOCAL, "one")
    run('ScanDir: "@jam/net"\nMask: * * * * * *\n'
        'Action: Copy "$sq/net"\n')
    check(len(squish_read("sq/net")) == 2, "message is copied")
    check(sq_header_name("sq/net") == foreign,
          "name kept after write, got %r" % sq_header_name("sq/net"))
    run('ScanDir: "$sq/net"\nMask: * * * * "old" *\nAction: Delete\n')
    check([m["subj"] for m in squish_read("sq/net")] == ["one"],
          "message is deleted")
    check(sq_header_name("sq/net") == foreign,
          "name kept after delete, got %r" % sq_header_name("sq/net"))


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
    rt.ARGS = ARGS
    rp.ARGS = ARGS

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
