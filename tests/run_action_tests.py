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


def args_program():
    """A program which writes its arguments to args.txt as [argument] lines
    and returns 3. Returns the name to use in the config."""
    if rt.is_win():
        shutil.copy(os.path.join(os.path.dirname(ARGS.rntrack), "args.exe"),
                    "args.exe")
        return ".\\args.exe"
    with open("args.sh", "w") as f:
        f.write('#!/bin/sh\nfor a; do printf "[%s]\\n" "$a"; done > args.txt\n'
                'exit 3\n')
    os.chmod("args.sh", 0o755)
    return "./args.sh"


def call_args(cmd, rc=0):
    """Run Call, return the arguments of the program (None if it was not
    run) and the log. %22% is a double quote in the config."""
    if os.path.exists("args.txt"):
        os.unlink("args.txt")
    log = run(scan('Call "%s"' % cmd.replace('"', "%22%")), rc=rc)
    if not os.path.exists("args.txt"):
        return None, log
    with open("args.txt", encoding="latin-1", newline="") as f:
        return f.read(), log


# Subjects which run a command or change the arguments if a shell is used
HOSTILE = ["hi; touch PWNED", "$(touch PWNED)", "`touch PWNED`",
           "a'b\"c & touch PWNED | cat > PWNED2", "x' ; touch PWNED ; '",
           'x" ; touch PWNED ; "', "x\\", "a b\\", 'x\\" & echo 1 > PWNED & "',
           "a & echo 1 > PWNED", "%PATH% %CMDCMDLINE:~-1% & echo 1 > PWNED",
           "^& echo 1 > PWNED", "-rf * ~ $HOME", "two  spaces ", "@FromName"]


@test
def call_macros_are_data(w):
    """Call: the text of a message is always one argument, whatever
    characters it has and whether the macro is in quotes or not."""
    prg = args_program()
    forms = ["@Subject", '"@Subject"']
    if not rt.is_win():
        forms.append("'@Subject'")
    for subj in HOSTILE:
        msg_create("netmail", 1, H_LOCAL, subj)
        for form in forms:
            got, log = call_args("%s %s last" % (prg, form))
            check(got == "[%s]\n[last]\n" % subj, "%s, %r: got %r\n%s" %
                  (form, subj, got, log))
            check(not [f for f in os.listdir(".") if "PWNED" in f],
                  "%s, %r: a command is run" % (form, subj))
    check("Error code == 3" in log, "exit code in the log:\n" + log)


@test
def call_from_name(w):
    """Call: the same for the name of the sender and the text."""
    prg = args_program()
    msg_create("netmail", 1, H_LOCAL, "one")
    with open("netmail/1.msg", "r+b") as f:
        f.write(b"x; touch PWNED\0")
    got, log = call_args("%s @FromName @FromAddr" % prg)
    check(got == "[x; touch PWNED]\n[2:5030/1997.2]\n", "got %r\n%s" %
          (got, log))


@test
def call_splits_arguments(w):
    """Call: spaces and quotes in the command of the config."""
    prg = args_program()
    msg_create("netmail", 1, H_LOCAL, "a b")
    got, log = call_args('%s  one "two three"  x"@Subject" "" ' % prg)
    check(got == "[one]\n[two three]\n[xa b]\n[]\n", "got %r\n%s" %
          (got, log))
    if not rt.is_win():
        got, log = call_args(prg + " 'a \"b' c\\ d \"e'f\" \"g\\\"h\"")
        check(got == "[a \"b]\n[c d]\n[e'f]\n[g\"h]\n", "got %r\n%s" %
              (got, log))


@test
def call_shell_operators(w):
    """Call: characters of a shell are ordinary ones: the program gets them as
    they are. Errors in the command."""
    prg = args_program()
    msg_create("netmail", 1, H_LOCAL, "one")
    for op in ("> out.txt", "&& echo", "| cat", "< in.txt", "; $HOME ~ *",
               "a=1&b=2;c"):
        got, log = call_args("%s @Subject %s" % (prg, op))
        want = "".join("[%s]\n" % x for x in ["one"] + op.split())
        check(got == want, "%s: got %r\n%s" % (op, got, log))
        check(not os.path.exists("out.txt"), "%s: no redirection" % op)
    got, log = call_args('%s "a > b"' % prg)
    check(got == "[a > b]\n", "quoted: got %r\n%s" % (got, log))
    for cmd, text in (('%s "one' % prg, "Unclosed quote"),
                      (" ", "Empty command")):
        got, log = call_args(cmd, rc=1)
        check(text in log, "%r: log:\n%s" % (cmd, log))


@test
def call_missing_program(w):
    """Call of a missing program is an error in the log."""
    msg_create("netmail", 1, H_LOCAL, "one")
    log = run(scan('Call "no_such_program @Subject"'))
    check("no_such_program" in log and "Error executing" in log,
          "log:\n" + log)


@test
def call_batch_file(w):
    """Batch files are not programs: they are not run, whether the extension is
    written or not. cmd.exe can be called explicitly."""
    if not rt.is_win():
        raise rt.Skip("Windows only")
    with open("b.bat", "w", newline="\r\n") as f:
        f.write("@echo off\necho %1> args.txt\n")
    shutil.copy("b.bat", "c.cmd")
    msg_create("netmail", 1, H_LOCAL, "one")
    for name in ("b.bat", ".\\b.bat", "B.BAT", "b.bat.", '"b.bat "', "c.cmd",
                 "b", ".\\b", ".\\c"):
        got, log = call_args(name + " @Subject")
        check(got is None and "Error executing" in log,
              "%s: got %r\n%s" % (name, got, log))
    got, log = call_args("cmd /c b.bat one")
    check(got is not None and got.strip() == "one", "cmd /c: got %r\n%s" %
          (got, log))


@test
def call_with_template_file(w):
    """Call "tpl" "file" "prg": the file is created from the template, the
    program is run, then the file is deleted."""
    with open("call.tpl", "w") as f:
        f.write("Subject: @Subject\n")
    prg = "cmd /c copy" if rt.is_win() else "cp"
    msg_create("netmail", 1, H_LOCAL, "Hello")
    run(scan('Call "call.tpl" "msg.txt" "%s msg.txt copy.txt"' % prg))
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
