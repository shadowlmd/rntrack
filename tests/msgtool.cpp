/*
 *  msgtool - test helper for RNtrack: creates and dumps messages
 *            in JAM, Squish and *.MSG message bases using smapi.
 *
 *  Usage:
 *    msgtool create jam|squish|msg <base> <attr> <subject> [<kludge>...]
 *        <attr>   - XMSG attributes (hex, e.g. 0x0100)
 *        <kludge> - control line without the leading ^A, e.g. "FLAGS DIR"
 *        MSGTOOL_FROM and MSGTOOL_TO environment variables set the names,
 *        MSGTOOL_ORIG and MSGTOOL_DEST the addresses (zone:net/node.point),
 *        MSGTOOL_NONUL passes the text length without the trailing zero
 *    msgtool dump jam|squish|msg <base>
 *        prints one line per message:
 *        <num> attr=<hex> subj=<subject> ctrl=<kludge>|<kludge>|...
 *    msgtool kill jam|squish|msg <base> <num>
 *        deletes message number <num>
 *    msgtool validate jam|squish|msg <base>
 *        exit code 0 if the base exists, 1 if not
 *    msgtool delete jam|squish|msg <base>
 *        deletes the whole base
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "msgapi.h"

static word BaseType(const char * t)
{
    if(strcmp(t, "jam") == 0)
    {
        return MSGTYPE_JAM;
    }

    if(strcmp(t, "squish") == 0)
    {
        return MSGTYPE_SQUISH | MSGTYPE_NOTH;
    }

    if(strcmp(t, "msg") == 0)
    {
        return MSGTYPE_SDM;
    }

    fprintf(stderr, "unknown base type '%s'\n", t);
    exit(2);
}

static size_t FieldLen(const char * s, size_t size)
{
    return strlen(s) < size ? strlen(s) : size;
}

static void SetAddr(NETADDR & a, const char * env)
{
    unsigned z = 2, n = 5030, f = 1997, p = 2;

    if(getenv(env))
    {
        sscanf(getenv(env), "%u:%u/%u.%u", &z, &n, &f, &p);
    }

    a.zone  = (word)z;
    a.net   = (word)n;
    a.node  = (word)f;
    a.point = (word)p;
}

static int Create(word type, const char * base, dword attr,
                  const char * subj, int nklu, char ** klu)
{
    HAREA area = MsgOpenArea((byte *)base, MSGAREA_CRIFNEC, type);

    if(area == NULL)
    {
        fprintf(stderr, "cannot open area '%s', msgapierr=%d\n", base,
                (int)msgapierr);
        return 1;
    }

    XMSG x;
    memset(&x, 0, sizeof(x));
    x.attr = attr;
    /* MSGTOOL_FROM and MSGTOOL_TO set the names; a string which fills the
       whole field is stored without the terminating null */
    const char * from = getenv("MSGTOOL_FROM") ? getenv("MSGTOOL_FROM") : "Tester";
    const char * to = getenv("MSGTOOL_TO") ? getenv("MSGTOOL_TO") : "Tester";
    memcpy(x.from, from, FieldLen(from, sizeof(x.from)));
    memcpy(x.to, to, FieldLen(to, sizeof(x.to)));
    memcpy(x.subj, subj, FieldLen(subj, sizeof(x.subj)));
    SetAddr(x.orig, "MSGTOOL_ORIG");
    SetAddr(x.dest, "MSGTOOL_DEST");
    x.date_written.date.da = 5;
    x.date_written.date.mo = 1;
    x.date_written.date.yr = 2024 - 1980;
    x.date_written.time.hh = 20;
    x.date_written.time.mm = 1;
    x.date_arrived = x.date_written;
    strcpy((char *)x.__ftsc_date, "05 Jan 24  20:01:00");

    char ctrl[4096] = "\001MSGID: 2:5030/1997.2 12345678";
    for(int i = 0; i < nklu; i++)
    {
        strcat(ctrl, "\001");
        strcat(ctrl, klu[i]);
    }

    /* smapi modifies the text in place, so it must be writable;
       MSGTOOL_NONUL passes the text length without the trailing zero */
    char text[] = "Test message body.\r";
    dword tlen = (dword)strlen(text) + (getenv("MSGTOOL_NONUL") ? 0 : 1);
    dword clen = (dword)strlen(ctrl) + 1;

    HMSG msg = MsgOpenMsg(area, MOPEN_CREATE, 0);
    if(msg == NULL ||
       MsgWriteMsg(msg, 0, &x, (byte *)text, tlen, tlen, clen,
                   (byte *)ctrl) != 0)
    {
        fprintf(stderr, "cannot write message, msgapierr=%d\n",
                (int)msgapierr);
        return 1;
    }

    MsgCloseMsg(msg);
    MsgCloseArea(area);
    return 0;
}

static int Dump(word type, const char * base)
{
    HAREA area = MsgOpenArea((byte *)base, MSGAREA_NORMAL, type);

    if(area == NULL)
    {
        fprintf(stderr, "cannot open area '%s', msgapierr=%d\n", base,
                (int)msgapierr);
        return 1;
    }

    for(dword n = 1; n <= MsgGetHighMsg(area); n++)
    {
        HMSG msg = MsgOpenMsg(area, MOPEN_READ, n);
        if(msg == NULL)
        {
            continue;
        }

        XMSG x;
        dword clen = MsgGetCtrlLen(msg);
        char * ctrl = (char *)calloc(1, clen + 1);
        MsgReadMsg(msg, &x, 0, 0, NULL, clen, (byte *)ctrl);

        printf("%lu attr=0x%08lx subj=%s ctrl=", (unsigned long)n,
               (unsigned long)x.attr, (char *)x.subj);
        int first = 1;
        for(char * p = strtok(ctrl, "\001"); p != NULL; p = strtok(NULL, "\001"))
        {
            printf("%s%s", first ? "" : "|", p);
            first = 0;
        }
        printf("\n");
        free(ctrl);
        MsgCloseMsg(msg);
    }

    MsgCloseArea(area);
    return 0;
}

static int Kill(word type, const char * base, dword num)
{
    HAREA area = MsgOpenArea((byte *)base, MSGAREA_NORMAL, type);

    if(area == NULL)
    {
        fprintf(stderr, "cannot open area '%s', msgapierr=%d\n", base,
                (int)msgapierr);
        return 1;
    }

    int rc = 0;
    if(MsgKillMsg(area, num) != 0)
    {
        fprintf(stderr, "cannot kill message %lu, msgapierr=%d\n",
                (unsigned long)num, (int)msgapierr);
        rc = 1;
    }

    MsgCloseArea(area);
    return rc;
}

int main(int argc, char ** argv)
{
    struct _minf minf;

    if(argc < 4)
    {
        fprintf(stderr, "usage: msgtool create|dump|kill|validate|delete "
                "jam|squish|msg <base> ...\n");
        return 2;
    }

    memset(&minf, 0, sizeof(minf));
    minf.req_version = 0;
    minf.def_zone    = 2;
    MsgOpenApi(&minf);

    word type = BaseType(argv[2]);
    int rc;

    if(strcmp(argv[1], "create") == 0 && argc >= 6)
    {
        rc = Create(type, argv[3], (dword)strtoul(argv[4], NULL, 16), argv[5],
                    argc - 6, argv + 6);
    }
    else if(strcmp(argv[1], "dump") == 0)
    {
        rc = Dump(type, argv[3]);
    }
    else if(strcmp(argv[1], "kill") == 0 && argc >= 5)
    {
        rc = Kill(type, argv[3], (dword)strtoul(argv[4], NULL, 10));
    }
    else if(strcmp(argv[1], "validate") == 0)
    {
        rc = MsgValidate(type, (byte *)argv[3]) ? 0 : 1;
    }
    else if(strcmp(argv[1], "delete") == 0)
    {
        rc = MsgDeleteBase(argv[3], type) ? 0 : 1;
    }
    else
    {
        fprintf(stderr, "bad command line\n");
        rc = 2;
    }

    MsgCloseApi();
    return rc;
}
