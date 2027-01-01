#!/usr/bin/env python3
#
#  RNtrack regression tests for fixed bugs: messages with unusual contents
#  (long and broken kludges, bad dates), bad *.MSG files, log, configuration
#  file, nodelists. Perl tests are skipped if RNtrack is built without it.
#
#  Usage: run_bug_tests.py --rntrack <rntrack> --msgtool <msgtool>
#                          [-k <substring>] [-v] [--keep]
#
#  Run it also against an AddressSanitizer build of RNtrack.
#

import argparse
import os
import resource
import shutil
import signal
import sys
import tempfile
import time

import run_tests as rt
import run_pkt_tests as rp
import run_outbound_tests as ro
from run_tests import TestFailure, check, msg_create, msg_read

ARGS = None
TESTS = []

H_LOCAL = 0x0100
ALL = "Mask: * * * * * *\n"


def test(func):
    TESTS.append(func)
    return func


def run(body, head="", rc=0):
    return ro.run(body, head=head, rc=rc)


def scan(action, mask="* * * * * *"):
    return ro.scan(action, mask=mask)


def body_of(path):
    with open(path, "rb") as f:
        return f.read()[190:].split(b"\0")[0]


def pkt_to_netmail(*msgs, **kw):
    rp.pkt_write("pktin/1.pkt", list(msgs))
    return run('ScanDir: "#pktin"\n' + ALL + 'Action: Copy "netmail"\n', **kw)


# --------------------------------------------------------------------------
# Contents of messages
# --------------------------------------------------------------------------

@test
def long_kludge(w):
    """A kludge longer than 60000 characters is copied as is."""
    long = "XLONG " + "k" * 70000
    pkt_to_netmail(rp.pkt_msg("one", body="\x01" + long + "\rText"))
    check(long in msg_read("netmail/1.msg")["ctrl"], "kludge is copied")


@test
def long_origin(w):
    """Origin longer than 4096 characters in an echomail message: only the
    address is replaced."""
    text = "o" * 9000
    m = bytearray(rp.pkt_msg("one"))
    pos = m.index(b"one\0") + 4
    m[pos:] = ("AREA:TEST\rText\r * Origin: %s (2:5030/1)\r\0" %
               text).encode()
    pkt_to_netmail(bytes(m))
    check((" * Origin: %s (2:5030/1)\r" % text).encode() in
          body_of("netmail/1.msg"), "origin is kept")


@test
def empty_origin(w):
    """Origin without text and without the space after the colon."""
    for origin, want in (("* Origin:", b" * Origin: ("),
                         ("* Origin:text", b" * Origin: text(")):
        m = bytearray(rp.pkt_msg("one"))
        pos = m.index(b"one\0") + 4
        m[pos:] = ("AREA:TEST\rText\r %s\r\0" % origin).encode()
        pkt_to_netmail(bytes(m))
        check(want in body_of("netmail/1.msg"), "%r: got %r" %
              (origin, body_of("netmail/1.msg")))
        shutil.rmtree("netmail")


@test
def bad_month(w):
    """A message with an unknown month gets the current date."""
    m = rp.pkt_msg("one").replace(b"05 Jan 24", b"05 Xyz 24")
    pkt_to_netmail(m)
    with open("netmail/1.msg", "rb") as f:
        date = f.read()[144:164].split(b"\0")[0].decode()
    check(date[7:9] == time.strftime("%y") or date[7:9] ==
          time.strftime("%y", time.localtime(time.time() - 60)),
          "current year, got %r" % date)


@test
def msg_date_without_null(w):
    """The date field of *.MSG without the terminating zero."""
    msg_create("netmail", 1, H_LOCAL, "one")
    with open("netmail/1.msg", "r+b") as f:
        f.seek(144)
        f.write(b"05 Jan 24  20:01:009")
    log = run(scan('Display "Date: @MsgDate"'))
    check("Date: 05 Jan 24  20:01:00" in log, "date is read")


@test
def log_long_text(w):
    """Text longer than 20480 characters in the log (Display @MsgBody)."""
    line = "abcdefghi " * 7
    pkt_to_netmail(rp.pkt_msg("one", body="\r".join([line] * 1000)))
    log = run(scan('Display "@MsgBody"'))
    check(log.count(line) == 1000, "whole text is in the log, got %d" %
          log.count(line))


@test
def log_lines_have_dates(w):
    """Every line of a multi-line text in the log starts with the date."""
    with open("t.tpl", "w") as f:
        f.write("x\n")
    msg_create("netmail", 1, H_LOCAL, "one")
    with open("netmail/1.msg", "r+b") as f:
        d = f.read()
        f.seek(190)
        f.write(b"first%nsecond\r\0")
        f.truncate()
    log = run(scan('Display "a%0A%b: @MsgBody"'))
    lines = [l for l in log.splitlines() if l.endswith(" a") or
             "first%nsecond" in l]
    check(len(lines) == 2 and all(l[:2] == "20" for l in lines),
          "two lines with dates, got %r" % lines)


@test
def inet_to_addr_point(w):
    """@InetToAddr uses the point of the recipient, not of the sender."""
    msg_create("netmail", 1, H_LOCAL, "one")
    with open("netmail/1.msg", "rb") as f:
        d = f.read()
    with open("netmail/1.msg", "wb") as f:
        f.write(d.replace(b"\x01TOPT 2\r", b"\x01TOPT 7\r"))
    log = run(scan('Display "To: @InetToAddr From: @InetFromAddr"'))
    check("To: p7.f1997.n5030.z2 From: p2.f1997.n5030.z2" in log,
          "addresses, got\n%s" % log)


# --------------------------------------------------------------------------
# Bad *.MSG files
# --------------------------------------------------------------------------

def bad_msgs():
    """Messages 1 and 3 are good, 2 is shorter than the header."""
    shutil.rmtree("netmail", ignore_errors=True)
    msg_create("netmail", 1, H_LOCAL, "one")
    msg_create("netmail", 3, H_LOCAL, "three")
    with open("netmail/2.msg", "wb") as f:
        f.write(b"short")


def run_bad(mode, rc=0, prefix=""):
    cfg = ('Address: 2:5030/1997\nSysopName: "Tester"\n'
           'LogFile: "rntrack.log"\nLogLevel: 2\nOutbound: "out"\n')
    if mode:
        cfg += "BadMessages: %s\n" % mode
    for d in ("out", "bad"):
        os.makedirs(d, exist_ok=True)
    with open("rntrack.cfg", "w") as f:
        f.write(cfg + prefix + 'ScanDir: "netmail"\n' + ALL +
                'Action: Display "Subj: @Subject."\n')
    if os.path.exists("rntrack.log"):
        os.unlink("rntrack.log")
    res = rt.launch()
    check("Sanitizer" not in res.stderr, "no memory errors\n" + res.stderr)
    with open("rntrack.log") as f:
        log = f.read()
    check((res.returncode != 0) == (rc != 0), "exit code %d\n%s" %
          (res.returncode, log))
    return log


@test
def bad_msg_modes(w):
    """A broken *.MSG is processed by BadMessages, the rest of the base is
    scanned."""
    bad_msgs()
    log = run_bad("Skip")
    check("Subj: one." in log and "Subj: three." in log and
          "Skip bad message netmail/2.msg" in log, "Skip:\n" + log)
    log = run_bad("Delete")
    check("Subj: three." in log and sorted(os.listdir("netmail")) ==
          ["1.msg", "3.msg"], "Delete:\n" + log)
    bad_msgs()
    log = run_bad('Move "bad"')
    check("Subj: three." in log and sorted(os.listdir("netmail")) ==
          ["1.msg", "3.msg"] and os.listdir("bad") == ["1.msg"],
          "Move:\n" + log)
    bad_msgs()
    for mode in ("Exit", None):
        log = run_bad(mode, rc=1)
        check("netmail/2.msg is bad. Exit" in log and "three" not in log,
              "%s:\n%s" % (mode, log))


@test
def bad_msg_after_errors(w):
    """A broken *.MSG after a missing or unreadable file: an old errno does
    not turn it into a locked or missing one."""
    rt.unix_only("permissions")
    if os.getuid() == 0:
        raise rt.Skip("root ignores permissions")
    bad_msgs()
    # 1.msg is locked; ENOENT is left by the check of a missing flag file
    os.chmod("netmail/1.msg", 0)
    log = run_bad("Delete", prefix='ScanDir: "netmail"\n' + ALL +
                  'Action: DelFile "no/such/file"\n')
    check("netmail/1.msg Locked" in log and "Subj: three." in log,
          "locked message is skipped:\n" + log)
    check("Delete bad message netmail/2.msg" in log and
          os.path.exists("netmail/1.msg"), "only the broken one is deleted")


@test
def msg_disappeared(w):
    """A message deleted by another process after the scan of the directory is
    skipped, the next ones are processed."""
    for n, s in ((1, "one"), (2, "two"), (3, "three")):
        msg_create("netmail", n, H_LOCAL, s)
    log = run(scan('Call "%s"' % ("cmd /c del netmail\\2.msg" if rt.is_win()
                                 else "rm -f netmail/2.msg")) +
              'Action: Display "Subj: @Subject."\n')
    check("Subj: one." in log and "Subj: three." in log and
          "netmail/2.msg has disappeared" in log, "log:\n" + log)


@test
def msg_strange_numbers(w):
    """0.msg and too big numbers are skipped with a warning; leading zeros
    are ignored as before."""
    msg_create("netmail", 1, H_LOCAL, "one")
    for n in ("0", "4294967297", "2000000000"):
        shutil.copy("netmail/1.msg", "netmail/%s.msg" % n)
    log = run(scan('Display "Subj: @Subject."'))
    check(log.count("Subj: one.") == 1, "one message:\n" + log)
    check(log.count("has invalid number") == 3, "warnings:\n" + log)
    os.unlink("netmail/1.msg")
    log = run(scan('Display "Subj: @Subject."'))
    check("Subj:" not in log, "only 0.msg and big numbers")


@test
def pkt_password_after_eacces(w):
    """The password of a packet is checked even if something was not
    accessible before."""
    rt.unix_only("permissions")
    if os.getuid() == 0:
        raise rt.Skip("root ignores permissions")
    os.makedirs("pktin")
    for n in ("1.pkt", "2.pkt"):
        rp.pkt_write("pktin/" + n, [rp.pkt_msg(n)])
    os.makedirs("closed", 0)
    msg_create("net1", 1, H_LOCAL | ro.H_FILE, "closed/a.zip")
    log = run('ScanDir: "net1"\n' + ALL + 'Action: DeleteAttach\n'
              'ScanDir: "#pktin"\n' + ALL + 'Action: Copy "netmail"\n',
              head='Password: "SECRET" 2:5030/1\n')
    os.chmod("closed", 0o755)
    check(log.count("Wrong password") == 2 and rp.netmail() == [],
          "packets without the password are rejected:\n" + log)


# --------------------------------------------------------------------------
# Actions
# --------------------------------------------------------------------------

def run_limited(body, size):
    """Run RNtrack so that it can not write files longer than size: the same
    error as on a full disk."""
    def limit():
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (size, size))

    with open("rntrack.cfg", "w") as f:
        f.write('Address: 2:5030/1997\nSysopName: "Tester"\n'
                'LogFile: "rntrack.log"\nLogLevel: 2\nOutbound: "out"\n' + body)
    rt.launch(preexec_fn=limit)
    with open("rntrack.log") as f:
        return f.read()


def msg_big(size):
    msg_create("netmail", 1, H_LOCAL, "one")
    with open("netmail/1.msg", "r+b") as f:
        f.seek(190)
        f.write((b"Text line\r" * (size // 10)) + b"\0")


@test
def msg_write_error(w):
    """An error writing *.MSG, at once or when the file is closed: a part of
    the message is not left, the original is kept."""
    rt.unix_only("limit of the file size")
    for size, limit in ((3000, 2000), (30000, 16384)):
        msg_big(size)
        orig = ro.read("netmail/1.msg")
        os.makedirs("other", exist_ok=True)
        run_limited(scan('Move "other"'), limit)
        check(os.listdir("other") == [], "%d: no part of the message" % size)
        check(ro.read("netmail/1.msg") == orig, "%d: message is kept" % size)


@test
def pkt_write_error(w):
    """The same for a packet: the message is not deleted."""
    rt.unix_only("limit of the file size")
    for size, limit in ((3000, 2000), (30000, 16384)):
        msg_big(size)
        orig = ro.read("netmail/1.msg")
        os.makedirs("out", exist_ok=True)
        run_limited(scan("Route Hold 2:5030/1"), limit)
        check(os.path.exists("netmail/1.msg") and
              ro.read("netmail/1.msg") == orig, "%d: message is kept" % size)


@test
def lo_write_error(w):
    """An error writing ?LO (here the limit of the file size, the same as a
    full disk): the error is logged and the message is not deleted."""
    rt.unix_only("limit of the file size")

    def limit():
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (16384, 16384))

    os.makedirs("out")
    with open("out/13a60001.hlo", "w") as f:
        for i in range(1000):
            f.write("/some/long/path/to/the/file/%d.zip\n" % i)
    ro.attach_files("files/a.zip")
    ro.attach_msg("files/a.zip")
    with open("rntrack.cfg", "w") as f:
        f.write('Address: 2:5030/1997\nSysopName: "Tester"\n'
                'LogFile: "rntrack.log"\nLogLevel: 2\nOutbound: "out"\n' +
                scan("Route Hold 2:5030/1"))
    rt.launch(preexec_fn=limit)
    with open("rntrack.log") as f:
        log = f.read()
    check("Error writing 'out/13a60001.hlo'" in log, "error in the log:\n" +
          log)
    check(os.path.exists("netmail/1.msg"), "message is kept")


@test
def mask_all_flags_debug_log(w):
    """Printing a mask with many flags at LogLevel 5."""
    msg_create("netmail", 1, H_LOCAL, "one")
    with open("rntrack.cfg", "w") as f:
        f.write('Address: 2:5030/1997\nSysopName: "Tester"\n'
                'LogFile: "rntrack.log"\nLogLevel: 5\nOutbound: "out"\n'
                'BadMessages: Skip\nScanDir: "netmail"\n'
                'Mask: * * * * * -p-c-r-s-a-i-o-k-h-f-q-y-u-d-m-t-j-n-L-S\n'
                'Action: Ignore\n')
    res = rt.launch()
    check(res.returncode == 0 and "Sanitizer" not in res.stderr,
          "exit code %d\n%s" % (res.returncode, res.stderr[-1500:]))


# --------------------------------------------------------------------------
# Configuration file
# --------------------------------------------------------------------------

@test
def include_nested(w):
    """Nested Include, the same file included twice in turn; the files are
    parsed up to the end."""
    with open("a.inc", "w") as f:
        f.write('Include: "b.inc"\nOrigin: "from a"\n')
    with open("b.inc", "w") as f:
        f.write('Include: "c.inc"\nTearline: "from b"\n')
    open("c.inc", "w").close()
    msg_create("netmail", 1, H_LOCAL, "one")
    log = run(scan('Display "@Tearline|@Origin"'),
              head='Include: "a.inc"\nInclude: "c.inc"\n')
    check("--- from b| * Origin: from a" in log, "settings are read:\n" + log)


@test
def include_error(w):
    """An error in an included file is reported with its name and line."""
    with open("a.inc", "w") as f:
        f.write('Include: "b.inc"\n')
    with open("b.inc", "w") as f:
        f.write('\nNoSuchKeyword: 1\n')
    msg_create("netmail", 1, H_LOCAL, "one")
    log = run(scan("Ignore"), head='Include: "a.inc"\n', rc=1)
    check("Error in 'b.inc' Line: 2" in log, "log:\n" + log)


@test
def include_loop(w):
    """A file which includes itself (by another name too) is an error."""
    with open("a.inc", "w") as f:
        f.write('Include: "b.inc"\n')
    with open("b.inc", "w") as f:
        f.write('Include: "./a.inc"\n')
    log = run(scan("Ignore"), head='Include: "a.inc"\n', rc=1)
    check("nested too deep" in log and ".inc' Line: 1" in log,
          "log:\n" + log)
    log = run(scan("Ignore"), head='Include: "rntrack.cfg"\n', rc=1)
    check("Address already defined" in log, "log:\n" + log)


@test
def config_percent(w):
    """%VAR%, %hex%, %% and a single % in a string, also as the last
    character."""
    os.environ["RNT_TEST"] = "value"
    msg_create("netmail", 1, H_LOCAL, "one")
    log = run(scan('Display "[%RNT_TEST%|%41%|%%|100%"'))
    check("[value|A|%|100%\n" in log, "log:\n" + log)


@test
def config_long_variable(w):
    """A variable which does not fit into the line is an error."""
    os.environ["RNT_TEST"] = "v" * 6000
    msg_create("netmail", 1, H_LOCAL, "one")
    try:
        log = run(scan('Display "%RNT_TEST%"'), rc=1)
    finally:
        del os.environ["RNT_TEST"]
    check("String is too long" in log, "log:\n" + log[:2000])


@test
def config_long_line(w):
    """A line longer than the limit is an error, not two lines."""
    log = run(scan("Ignore"), head='Origin: "x" (%s)\n' % ("c" * 5000), rc=1)
    check("The line is longer than" in log and "Line: 7" in log,
          "log:\n" + log[:2000])


# --------------------------------------------------------------------------
# Nodelists
# --------------------------------------------------------------------------

def nodelist(path):
    with open(path, "w", newline="") as f:
        f.write("; comment\r\nZone,2,Europe,X,X,-Unpublished-,300\r\n"
                "Host,5030,Net,X,X,-Unpublished-,300\r\n"
                ",1," + "N" * 700 + ",X,X,-Unpublished-,300\r\n"
                ",1997,Node,X,X,-Unpublished-,300\r\n\x1a")


def listed(log, *addr):
    return [a for a in addr if "listed %s." % a in log]


@test
def nodelist_long_line(w):
    """A nodelist line longer than the buffer is one line."""
    nodelist("nodelist.005")
    msg_create("netmail", 1, H_LOCAL, "one")
    log = run('ScanDir: "netmail"\nMask: * * * # * *\n'
              'Action: Display "listed"\n', head='Nodelist: "nodelist.*"\n')
    check("Unknown format" not in log and "listed" in log, "log:\n" + log)


@test
def nodelist_long_path(w):
    """A nodelist in a directory with a path longer than 511 characters (the
    size of the name in the index) is an error."""
    rt.unix_only("longer than MAX_PATH")
    d = os.path.join(w, *(["n" * 200] * 3))
    os.makedirs(d)
    nodelist(d + "/nodelist.005")
    log = run(scan("Ignore"), head='Nodelist: "%s/nodelist.*"\n' % d, rc=1)
    check("longer than 511" in log, "log:\n" + log[:2000])


# --------------------------------------------------------------------------
# Perl
# --------------------------------------------------------------------------

def has_perl():
    with open(ARGS.rntrack, "rb") as f:
        return b"perl_NewMsg" in f.read()


@test
def perl_kludge_is_not_code(w):
    """The text of a kludge is passed to the script as data: it can not run
    Perl code."""
    if not has_perl():
        raise rt.Skip("Perl only")
    evil = "x\\'); open(F,q(>PWNED)); close(F); #"
    with open("s.pl", "w") as f:
        f.write("sub show { open(my $f, '>', 'out.txt'); "
                "print $f join('|', @{$FKludges{\"\\x01XEVIL\"}}); close($f); "
                "return 1; }\n1;\n")
    msg_create("netmail", 1, H_LOCAL, "one", "XEVIL " + evil, "XEVIL two")
    run(scan('Script "show"'), head='ScriptFile: "s.pl"\n')
    check(not os.path.exists("PWNED"), "no code is executed")
    with open("out.txt") as f:
        got = f.read()
    check(got == evil + "|two", "kludges, got %r" % got)


@test
def perl_long_kludge(w):
    """A kludge of any length is passed to the script."""
    if not has_perl():
        raise rt.Skip("Perl only")
    long = "L" * 20000
    with open("s.pl", "w") as f:
        f.write("sub show { open(my $f, '>', 'out.txt'); "
                "print $f $FKludges{\"\\x01XLONG\"}[0]; close($f); "
                "return 1; }\n1;\n")
    msg_create("netmail", 1, H_LOCAL, "one", "XLONG " + long)
    run(scan('Script "show"'), head='ScriptFile: "s.pl"\n')
    with open("out.txt") as f:
        check(f.read() == long, "the whole kludge")


@test
def perl_update_longer_body(w):
    """Update() with a text longer than the original one and for a message
    without text."""
    if not has_perl():
        raise rt.Skip("Perl only")
    with open("s.pl", "w") as f:
        f.write("sub grow { $FMSG{'Body'} = 'Z' x 50000; "
                "$FMSG{'AreaName'} = 'a' x 300; Update(); return 1; }\n1;\n")
    msg_create("netmail", 1, H_LOCAL, "one")
    msg_create("netmail", 2, H_LOCAL, "two")
    with open("netmail/2.msg", "r+b") as f:
        f.truncate(190)
    run(scan('Script "grow"\nAction: Rewrite * * * * * *'),
        head='ScriptFile: "s.pl"\n')
    for n in (1, 2):
        check(b"Z" * 50000 in body_of("netmail/%d.msg" % n),
              "new text of message %d" % n)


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
