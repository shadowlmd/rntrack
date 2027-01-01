/*
 *  RNtrack - FTN message tracker/router
 *
 *  outbound.cpp - Work with outbound
 *
 *  Copyright (c) 2003-2005 Alex Soukhotine, 2:5030/1157
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  $Id$
 */

#ifndef __GNUC__
    #include <io.h>
    #include <direct.h>
#else
    #include <unistd.h>
    #include <sys/types.h>
    #include <dirent.h>
    #include <sys/stat.h>
    #include <errno.h>
#endif
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include "string.hpp"
#include <ctype.h>
#include "constant.hpp"
#include "help.hpp"
#include "utils.hpp"
#include "vars.hpp"
#include "configure.hpp"
#include "parsetpl.hpp"
#include "fidoaddr.hpp"
#include "msg.hpp"
#include "msgbase.hpp"
#include "pktbase.hpp"
#include "attach.hpp"
#include "aka.hpp"
#include "passwd.hpp"
#include "outbound.hpp"
#include "filebox.hpp"
#include "badpkt.hpp"
#include "mytypes.hpp"
#include "msgapi.h"
#include "progprot.h"
#include "tpkt.hpp"

#ifdef _AIX_CONV
    #include "aix_conv.hpp"
#endif

#if defined (__sun__) || defined (__OSX__)
    #define strftim strftime
#endif

// --------------------------------------------------------------------
typedef struct
{
    word c0002;
    word FromNode;
    word ToNode;
    word FromNet;
    word ToNet;
    word Attr;
    word Cost;
    char DateTime[20];
} tPMSG;
char * LoFile = NULL;
// --------------------------------------------------------------------

void LogTraffic(cMSG & m, FA & ToAddr)
{
    FILE * fh;
    char Buff[128];
    time_t t;
    Template * tpl;

    if(TrafficLog == NULL)
    {
        return;
    }

    if(TrafficLogTpl == NULL)
    {
        fh = fopen(TrafficLog, "a+t");

        if(fh == NULL)
        {
            Log.Level(LOGE) << "Unable to open file '" << TrafficLog << "'" <<
                            EOL;
            return;
        }

        t = time(NULL);
        strftime(
            Buff, 128,
            "-------------------- Packed on %b %d %Y %H:%M:%S --------------------\n",
            localtime(&t));
        fputs(Buff, fh);
        fprintf(fh, "From : %s, %s\n", m._FromName, m._FromAddr.ToStr());
        fprintf(fh, "To   : %s, %s\n", m._ToName, m._ToAddr.ToStr());
        fprintf(fh, "Subj : %s\n", m._Subject);
        fprintf(fh, "Date : %s\n", FromTime(m._Time));
        fprintf(fh, "Size : %d\n",
                (int)(m.Body() != NULL ? strlen(m.Body()) : 0));
        fprintf(fh, "Via  : %s\n", ToAddr.ToStr());
        fputs(
            "------------------------------------------------------------------------\n",
            fh);
        fclose(fh);
    }
    else
    {
        tpl = new Template();

        if(tpl->Set(TrafficLogTpl) != TRUE)
        {
            Log.Level(LOGE) << "Unable to open traffic log template file '" <<
                            TrafficLogTpl << "'." << EOL;
            delete tpl;
            return;
        }

        tpl->SetMsg(m);

        if(tpl->Parse())
        {
            tpl->Save(TrafficLog, 2);
        }

        tpl->Clean();
        delete tpl;
    }
} // LogTraffic

// --------------------------------------------------------------------
char * MakePktName(FA & f, char * PathPrefix)
{
    static char Buff[PATH_BUFF_SIZE];
    char * tmt;

    RSTRLCPY(Buff, PathPrefix, BUFF_SIZE);

    if(UseASO || UseBrake)
    {
        if(Buff[strlen(Buff) - 1] != PATHDELIMC)
        {
            RSTRLCAT(Buff, PATHDELIMS, BUFF_SIZE);
        }

        if(UseBrake)
        {
            tmt = GetDomain(f);

            if(tmt)
            {
                RSTRLCAT(Buff, tmt, BUFF_SIZE);
            }
            else
            {
                RSTRLCAT(Buff, "fidonet", BUFF_SIZE);
            }

            RSTRLCAT(Buff, ".", BUFF_SIZE);
        }

        sprintf(Buff + strlen(Buff), "%u.%u.%u.%u",
                (word)(f.Zone() & 0xffff),
                (word)(f.Net() & 0xffff),
                (word)(f.Node() & 0xffff),
                (word)(f.Point() & 0xffff));
    }
    else
    {
        if(Buff[strlen(Buff) - 1] == PATHDELIMC)
        {
            Buff[strlen(Buff) - 1] = '\0';
        }

        if((MyAddr.Zone() & 0xffff) != (f.Zone() & 0xffff))
        {
            sprintf(Buff + strlen(Buff), ".%03x", (word)(f.Zone() & 0xffff));
        }

        RSTRLCAT(Buff, PATHDELIMS, BUFF_SIZE);
        sprintf(Buff + strlen(Buff), "%04x%04x", (word)(f.Net() & 0xffff),
                (word)(f.Node() & 0xffff));

        if((f.Point() & 0xffff) != 0)
        {
            RSTRLCAT(Buff, PntExtension PATHDELIMS "0000", BUFF_SIZE);
            sprintf(Buff + strlen(Buff), "%04x", (word)(f.Point() & 0xffff));
        }
    }

    return Buff;
} // MakePktName

// --------------------------------------------------------------------
void AddOutExt(PKTMode m, char * Buff, int outmode)
{
    if(UseBrake)
    {
        switch(m)
        {
        case F_DIRECT:
            RSTRLCAT(Buff, ".direct", BUFF_SIZE);
            break;

        case F_CRASH:
            RSTRLCAT(Buff, ".crash", BUFF_SIZE);
            break;

        case F_HOLD:
            RSTRLCAT(Buff, ".hold", BUFF_SIZE);
            break;

        case F_NORMAL:
            RSTRLCAT(Buff, ".normal", BUFF_SIZE);
            break;

        case F_IMMEDIATE:
            RSTRLCAT(Buff, ".immediate", BUFF_SIZE);
            break;

        case F_ATTACH:
            break;
        }

        if(outmode == 1)
        {
            RSTRLCAT(Buff, ".mail", BUFF_SIZE);
        }
        else
        {
            RSTRLCAT(Buff, ".list", BUFF_SIZE);
        }
    }
    else
    {
        if(outmode == 1)
        {
            switch(m)
            {
            case F_DIRECT:
                RSTRLCAT(Buff, ".dut", BUFF_SIZE);
                break;

            case F_CRASH:
                RSTRLCAT(Buff, ".cut", BUFF_SIZE);
                break;

            case F_HOLD:
                RSTRLCAT(Buff, ".hut", BUFF_SIZE);
                break;

            case F_NORMAL:
                RSTRLCAT(Buff, ".out", BUFF_SIZE);
                break;

            case F_IMMEDIATE:
                RSTRLCAT(Buff, ".iut", BUFF_SIZE);
                break;

            case F_ATTACH:
                break;
            }
        }
        else
        {
            switch(m)
            {
            case F_DIRECT:
                RSTRLCAT(Buff, ".dlo", BUFF_SIZE);
                break;

            case F_CRASH:
                RSTRLCAT(Buff, ".clo", BUFF_SIZE);
                break;

            case F_HOLD:
                RSTRLCAT(Buff, ".hlo", BUFF_SIZE);
                break;

            case F_NORMAL:
                RSTRLCAT(Buff, ".flo", BUFF_SIZE);
                break;

            case F_IMMEDIATE:
                RSTRLCAT(Buff, ".ilo", BUFF_SIZE);
                break;

            case F_ATTACH:
                break;
            }
        }
    }
} // AddOutExt

// --------------------------------------------------------------------

char * MakeAPktName(char * PathPrefix)
{
    static char Buff[PATH_BUFF_SIZE];
    char * tmt;

    RSTRLCPY(Buff, PathPrefix, BUFF_SIZE);

    if(Buff[strlen(Buff) - 1] == PATHDELIMC)
    {
        Buff[strlen(Buff) - 1] = '\0';
    }

    tmt = Buff + strlen(Buff);

    do
    {
        sprintf(tmt, PATHDELIMS "%08lx" PktExtension, MsgID());
    }
    while(access(Buff, F_OK) == 0);
    return Buff;
}

// --------------------------------------------------------------------

static void FreeLoFile(void)
{
    if(LoFile != NULL)
    {
        free(LoFile);
        LoFile = NULL;
    }
}

int AddToLo(char * Txt)
{
    int ind;
    size_t size;

    ind = 0;

    while(LoFile[ind] != 0)
    {
        if(stricmp(&LoFile[ind], Txt) == 0)
        {
            return TRUE;
        }

        while(LoFile[ind])
        {
            ind++;
        }
        ind++;
    }
    size   = ind + 1 + strlen(Txt) + 1;
    LoFile = (char *)realloc(LoFile, size);
    CheckMem(LoFile);
    strcpy(LoFile + ind, Txt);
    ind += (int)strlen(Txt);
    LoFile[ind++] = '\0';
    LoFile[ind]   = '\0';
    return TRUE;
} // AddToLo

int DelFromLo(char * Txt)
{
    int ind;
    int rc;

    if(LogLevel >= 5)
    {
        Log.Level(LOGD) << "Delete " << Txt << " from ?lo" << EOL;
    }

    ind = 0;

    while(LoFile[ind] != 0)
    {
        if(LoFile[ind] == '^' || LoFile[ind] == '#')
        {
            rc = stricmp(&LoFile[ind + 1], Txt);
        }
        else
        {
            rc = stricmp(&LoFile[ind], Txt);
        }

        if(rc == 0)
        {
            LoFile[ind] = '~';
        }

        while(LoFile[ind] != '\0')
        {
            ind++;
        }
        ind++;
    }

    if(LogLevel >= 5)
    {
        Log.Level(LOGD) << "Done" << EOL;
    }

    return TRUE;
} // DelFromLo

// ?LO before the packet is unpacked
static char * LoOrig = NULL;

// Takes the first line with this file (or any file with its name) which is not
// taken yet. Several messages may have the same file, then the line is the same.
static char * TakeLine(char * Path, bool ByName)
{
    char Name[PATH_BUFF_SIZE];
    char LineName[PATH_BUFF_SIZE];
    char * File;
    char * Found;
    int ind;

    Found = NULL;
    GetFileName(Name, Path);

    for(ind = 0; LoOrig[ind] != '\0'; ind += strlen(&LoOrig[ind]) + 1)
    {
        File = &LoOrig[ind];

        if(*File == '~')
        {
            continue;    // The mailer has already sent it
        }

        if(*File == '^' || *File == '#')
        {
            File++;
        }

        GetFileName(LineName, File);

        if(ByName ? stricmp(LineName, Name) != 0 : stricmp(File, Path) != 0)
        {
            continue;
        }

        Found = &LoOrig[ind];

        if(LoFile[ind] != '~')
        {
            LoFile[ind] = '~';
            break;
        }
    }

    return Found;
} // TakeLine

// Takes the file of an unpacked message from ?LO. Returns its line or NULL.
char * TakeFromLo(char * Path)
{
    char * Line;

    // With StripPathInPKT the path in the packet is not the real one
    Line = StripPathInPKT ? NULL : TakeLine(Path, FALSE);
    return (Line != NULL) ? Line : TakeLine(Path, TRUE);
}

int ReadLoFile(char * Name)
{
    char TmtName[PATH_BUFF_SIZE];
    char * tmt2;
    FILE * fh;

    RSTRLCPY(TmtName, Name, BUFF_SIZE);

    if(!UseBrake)
    {
        tmt2    = TmtName + strlen(TmtName) - 2;
        tmt2[0] = 'l';
        tmt2[1] = 'o';
    }

    FreeLoFile();
    LoFile = (char *)malloc(2);
    CheckMem(LoFile);
    memset(LoFile, 0, 2);

    if(access(TmtName, F_OK) != 0)
    {
        return TRUE;
    }

    fh = fopen(TmtName, "rt");

    if(fh == NULL)
    {
        FreeLoFile();
        return FALSE;
    }

    while(fgets(TmtName, sizeof(TmtName), fh) != NULL)
    {
        if((tmt2 = strchr(TmtName, '\n')) != NULL)
        {
            *tmt2 = '\0';
        }

        AddToLo(TmtName);
    }

    if(!feof(fh))
    {
        FreeLoFile();
        fclose(fh);
        return FALSE;
    }

    fclose(fh);
    return TRUE;
} // ReadLoFile

int ReadLoFile(FA & f, PKTMode m)
{
    char TmtName[PATH_BUFF_SIZE];

    RSTRLCPY(TmtName, MakePktName(f, Outbound), BUFF_SIZE);
    AddOutExt(m, TmtName, 0);
    return ReadLoFile(TmtName);
}

int SaveLoFile(char * Name)
{
    char TmtName[PATH_BUFF_SIZE];
    char * tmt2;
    int ind;
    int rc;
    bool Empty;
    FILE * fh;

    if(LoFile[0] == '\0')
    {
        FreeLoFile();
        return TRUE;
    }

    RSTRLCPY(TmtName, Name, BUFF_SIZE);

    if(!UseBrake)
    {
        tmt2    = TmtName + strlen(TmtName) - 2;
        tmt2[0] = 'l';
        tmt2[1] = 'o';
    }

    fh = fcopen(TmtName, "wt");

    if(fh == NULL)
    {
        FreeLoFile();
        return FALSE;
    }

    ind = 0;

    while(LoFile[ind] != 0)
    {
        if(LoFile[ind] != '~')
        {
            fprintf(fh, "%s\n", &LoFile[ind]);
        }

        while(LoFile[ind] != '\0')
        {
            ind++;
        }
        ind++;
    }
    FreeLoFile();

    rc = ferror(fh) == 0;
    Empty = ftell(fh) == 0;

    if(fclose(fh) != 0)
    {
        rc = FALSE;
    }

    if(!rc)
    {
        Log.Level(LOGE) << "Error writing '" << TmtName << "'" << EOL;
        return FALSE;
    }

    if(Empty)
    {
        unlink(TmtName);
    }

    return TRUE;
} // SaveLoFile

int SaveLoFile(FA & f, PKTMode m)
{
    char TmtName[PATH_BUFF_SIZE];

    RSTRLCPY(TmtName, MakePktName(f, Outbound), BUFF_SIZE);
    AddOutExt(m, TmtName, 0);
    return SaveLoFile(TmtName);
}

// --------------------------------------------------------------------
// --------------------------------------------------------------------

PKT::PKT()
{
    BsyFile = NULL;
    fh = NULL;
    Addr.Clean();
}

PKT::~PKT()
{
    Clean();
}

// --------------------------------------------------------------------

int PKT::Clean(void)
{
    if(fh != NULL)
    {
        fclose(fh);
        fh = NULL;
    }

    DelBsy();
    Addr.Clean();
    return TRUE;
}

// --------------------------------------------------------------------

void PKT::DelBsy(void)
{
    if(IgnoreBSY)
    {
        return;
    }

    if(BsyFile != NULL)
    {
        unlink(BsyFile);
        free(BsyFile);
        BsyFile = NULL;
    }
}

// --------------------------------------------------------------------

int PKT::Set(FA & f)
{
    Clean();

    if(!f.Valid() || f.Masked())
    {
        return FALSE;
    }

    Addr = f;
    return TRUE;
}

// --------------------------------------------------------------------

int PKT::Bsy(void)
{
    char TmtName[PATH_BUFF_SIZE];
    char BsyName[PATH_BUFF_SIZE];
    FILE * fh;
    int bfh;

    if(IgnoreBSY)
    {
        return TRUE;
    }

    if(BsyFile != NULL)
    {
        return TRUE;
    }

    RSTRLCPY(TmtName, MakePktName(Addr, Outbound), BUFF_SIZE);
    RSTRLCPY(BsyName, TmtName, BUFF_SIZE);
    RSTRLCAT(TmtName, ".ftr", BUFF_SIZE);

    if(UseBrake)
    {
        RSTRLCAT(BsyName, ".busy", BUFF_SIZE);
    }
    else
    {
        RSTRLCAT(BsyName, BsyExtension, BUFF_SIZE);
    }

// Create temp file name. Just for make directory, if need...
    fh = fcopen(TmtName, "wb");

    if(fh == NULL)
    {
        return FALSE;
    }

    fclose(fh);
    unlink(TmtName);

    bfh = open(BsyName, O_CREAT | O_EXCL | O_RDWR, S_IREAD | S_IWRITE);

    if(bfh == -1)
    {
        return FALSE;
    }

    close(bfh);
    BsyFile = strdup(BsyName);
    return TRUE;
} // Bsy

// --------------------------------------------------------------------
static char _PKTName[PATH_BUFF_SIZE];

// If it fails, the caller calls Clean().
PKTrc PKT::Open(PKTMode m, char * pktFileName)
{
    long PktSize;

    if(!Addr.Valid())
    {
        return PKTERROR;
    }

    Mode = m;

    if(!Bsy())
    {
        return BSY;
    }

    RSTRLCPY(_PKTName, pktFileName, BUFF_SIZE);

    if(access(_PKTName, F_OK) != 0)
    {
        fh = fcopen(_PKTName, "w+b");

        if(fh == NULL)
        {
            return PKTERROR;
        }

        return NEWPKT;
    }
    else
    {
        fh = fcopen(_PKTName, "r+b");
    }

    if(fh == NULL)
    {
        return PKTERROR;
    }

    if(fseek(fh, 0L, SEEK_END) != 0)
    {
        return PKTERROR;
    }

    if((PktSize = ftell(fh)) == -1)
    {
        return PKTERROR;
    }

    if(PktSize == 0 && Mode == F_ATTACH)
    {
        return NEWPKT;
    }

    if(PktSize == 0)
    {
        if(!AddToNullPkt)
        {
            return NULLPKT;
        }
        else
        {
            return NEWPKT;
        }
    }

    if(PktSize < (long)(sizeof(tPKTH) + 2))
    {
        return BADPKT;
    }

    if(fseek(fh, 0, SEEK_SET) != 0)
    {
        return PKTERROR;
    }

    return PKTOK;
} // Open

PKTrc PKT::AddMsg(cMSG & m, PKTMode mod, int Dest)
{
    PKTrc rc;
    int NewPkt;
    tPKTH p;
    tPMSG pm;
    struct tm * tp;
    char * tmt;
    time_t ltime;
    char Buff[PATH_BUFF_SIZE];
    char Subject[72];
    size_t Written;

    if(!Bsy())
    {
        return BSY;
    }

    if(m.fFileAttach && (APktDir != NULL || UseFileBoxes == TRUE || Dest == 1))
    {
        if(!ReadLoFile(Addr, mod))
        {
            Clean();
            return ATTERROR;
        }

        if(UseFileBoxes == TRUE || Dest == 1)
        {
            RSTRLCPY(Buff, MakeFileboxName(Addr, mod), BUFF_SIZE);

            if(!DirExists(Buff))
            {
                mymkdir(Buff);
            }

            if(m.fKFS)
            {
                if(!MoveAttach(m, Buff))
                {
                    return ATTERROR;
                }
            }
            else
            {
                if(!CopyAttach(m, Buff))
                {
                    return ATTERROR;
                }
            }

            AddFboxAttachToLo(m, Buff);
        }
        else
        {
            RSTRLCPY(Buff, APktDir, BUFF_SIZE);
            AddAttachToLo(m);
        }

        rc = Open(F_ATTACH, MakeAPktName(Buff));

        switch(rc)
        {
        case PKTOK:
        case NEWPKT:
            break;

        default:
            Clean();
            return rc;
        }
        NewPkt = TRUE;
        Mode   = mod;
    }
    else if(Dest == 1)
    {
        NewPkt = TRUE;
        RSTRLCPY(Buff, MakeFileboxName(Addr, mod), BUFF_SIZE);

        if(!DirExists(Buff))
        {
            mymkdir(Buff);
        }

        rc = Open(F_ATTACH, MakeAPktName(Buff));

        switch(rc)
        {
        case PKTOK:
            break;

        case NEWPKT:
            NewPkt = TRUE;
            break;

        default:
            Clean();
            return rc;
        }
    }
    else
    {
        NewPkt = FALSE;

        RSTRLCPY(Buff, MakePktName(Addr, Outbound), BUFF_SIZE);
        AddOutExt(mod, Buff, 1);

        rc = Open(mod, Buff);

        switch(rc)
        {
        case PKTOK:
            break;

        case NEWPKT:
            NewPkt = TRUE;
            Log.Level(LOGI) << Buff;
            Log.Level(LOGI) << " has been created" << EOL;
            break;

        default:
            Clean();
            return rc;
        }
    }

    memset(&p, 0, sizeof(tPKTH));
    p.FromZone  = (unsigned short)(GetMyAka(Addr).Zone() & 0xffff);
    p.FromZone2 = (unsigned short)(GetMyAka(Addr).Zone() & 0xffff);
    p.FromNet   = (unsigned short)(GetMyAka(Addr).Net() & 0xffff);
    p.FromNode  = (unsigned short)(GetMyAka(Addr).Node() & 0xffff);
// FSC-0048
//  if(GetMyAka(Addr).Point() & 0xffff)
//  {
//      p.FromPoint = GetMyAka(Addr).Point() & 0xffff;
//      p.AuxNet    = p.FromNet;
//      p.FromNet   = -1;
//  }
    p.FromPoint = (unsigned short)(GetMyAka(Addr).Point() & 0xffff);

    if((tmt = GetPasswd(Addr)) != NULL)
    {
        strncpy(p.Passwd, tmt, 8);
    }

    p.ToZone  = (unsigned short)(Addr.Zone()  & 0xffff);
    p.ToZone2 = (unsigned short)(Addr.Zone()  & 0xffff);
    p.ToNet   = (unsigned short)(Addr.Net()   & 0xffff);
    p.ToNode  = (unsigned short)(Addr.Node()  & 0xffff);
    p.ToPoint = (unsigned short)(Addr.Point() & 0xffff);
    p.c0002   = 2;
    p.c0001   = 1;
    p.c0100   = 256;
    p.ProductCodeL = ProductLO;
    p.ProductCodeH = ProductHI;
    p.Baud = 2400;
    p.RevisionH = RevisionHI;
    p.RevisionL = RevisionLO;
    ltime    = time(NULL);
    tp       = localtime(&ltime);
    p.Year   = tp->tm_year + 1900;
    p.Month  = tp->tm_mon;
    p.Day    = tp->tm_mday;
    p.Hour   = tp->tm_hour;
    p.Minute = tp->tm_min;
    p.Second = tp->tm_sec;
#ifdef _AIX_CONV
    AIXConvPKTH(p);
#endif

    if(fwrite(&p, sizeof(tPKTH), 1, fh) != 1)
    {
        Clean();
        return PKTERROR;
    }

    if(!NewPkt)
    {
        if(fseek(fh, -2, SEEK_END) != 0)
        {
            Clean();
            return PKTERROR;
        }
    }

    memset(&pm, 0, sizeof(tPMSG));
    pm.c0002    = 2;
    pm.FromNode = (unsigned short)(m._FromAddr.Node() & 0xffff);
    pm.ToNode   = (unsigned short)(m._ToAddr.Node()   & 0xffff);
    pm.FromNet  = (unsigned short)(m._FromAddr.Net()  & 0xffff);
    pm.ToNet    = (unsigned short)(m._ToAddr.Net()    & 0xffff);
    pm.Cost     = m._Cost;
    RSTRLCPY(pm.DateTime, FromTime(m._Time), 20);
    SetMsgAttr(m, pm.Attr);
    /* In accordance to fts-0001 reset all attributes except Private, Crash,
       FileAttach, unused, RRQ, IRR, ARQ */
    pm.Attr = pm.Attr & 0x7413;
#ifdef _AIX_CONV
    pm.ToNode   = RotateShort(pm.ToNode);
    pm.FromNode = RotateShort(pm.FromNode);
    pm.ToNet    = RotateShort(pm.ToNet);
    pm.FromNet  = RotateShort(pm.FromNet);
    pm.Attr     = RotateShort(pm.Attr);
    pm.Cost     = RotateShort(pm.Cost);
    pm.c0002    = RotateShort(pm.c0002);
#endif

    if(fwrite(&pm, sizeof(tPMSG), 1, fh) != 1)
    {
        Clean();
        return PKTERROR;
    }

    // FTS-0001 limits these strings by 36, 36 and 72 bytes including the
    // null, the same sizes as the message fields have
    CopyMsgField(m._ToName, sizeof(m._ToName), m._ToName, sizeof(m._ToName),
                 "ToName", NULL);
    CopyMsgField(m._FromName, sizeof(m._FromName), m._FromName,
                 sizeof(m._FromName), "FromName", NULL);
    CopyMsgField(m._Subject, sizeof(m._Subject), m._Subject,
                 sizeof(m._Subject), "Subject", NULL);

    if(strlen(m._ToName) != 0)
    {
        if(fwrite(m._ToName, strlen(m._ToName), 1, fh) != 1)
        {
            Clean();
            return PKTERROR;
        }
    }

    if(fwrite("\0", 1, 1, fh) != 1)
    {
        Clean();
        return PKTERROR;
    }

    if(strlen(m._FromName) != 0)
    {
        if(fwrite(m._FromName, strlen(m._FromName), 1, fh) != 1)
        {
            Clean();
            return PKTERROR;
        }
    }

    if(fwrite("\0", 1, 1, fh) != 1)
    {
        Clean();
        return PKTERROR;
    }

    strcpy(Subject, m._Subject);

    if(StripPathInPKT && m.fFileAttach)
    {
        ChangePath(m, (char *)"");
    }

    Written = fwrite(m._Subject, strlen(m._Subject) + 1, 1, fh);
    strcpy(m._Subject, Subject);

    if(Written != 1)
    {
        Clean();
        return PKTERROR;
    }

    if(!WriteMsgBody(m, fh))
    {
        Clean();
        return PKTERROR;
    }

    if(fwrite("\0\0", 2, 1, fh) != 1)
    {
        Clean();
        return PKTERROR;
    }

    if(fclose(fh) != 0)
    {
        fh = NULL;
        Clean();
        return PKTERROR;
    }

    fh = NULL;

    if(m.fFileAttach && (APktDir != NULL || UseFileBoxes == TRUE || Dest == 1))
    {
        memmove(_PKTName + 1, _PKTName, strlen(_PKTName) + 1);
        _PKTName[0] = '^';
        AddToLo(_PKTName);

        if(!SaveLoFile(Addr, Mode))
        {
            Clean();
            return ATTERROR;
        }
    }

    if(m.fFileAttach && APktDir == NULL && UseFileBoxes != TRUE && Dest != 1)
    {
        if(!ReadLoFile(Addr, Mode))
        {
            Clean();
            return ATTERROR;
        }

        AddAttachToLo(m);

        if(!SaveLoFile(Addr, Mode))
        {
            Clean();
            return ATTERROR;
        }
    }


    Clean();
    return PKTOK;
} // AddMsg

// --------------------------------------------------------------------

PKTrc PKT::Poll(PKTMode mod)
{
    char TmtName[PATH_BUFF_SIZE];
    int i;

    RSTRLCPY(TmtName, MakePktName(Addr, Outbound), BUFF_SIZE);
    AddOutExt(mod, TmtName, 0);

    if(!Bsy())
    {
        return BSY;
    }

    fh = fcopen(TmtName, "ab");
    i  = errno;

    if(fh == NULL)
    {
        Clean();
        Log.Level(LOGD) << "PKT.Poll: Unbale to create/open '" << TmtName <<
                        "', Errno: " << i << EOL;
        return PKTERROR;
    }

    Clean();
    return PKTOK;
} // Poll

// --------------------------------------------------------------------
// --------------------------------------------------------------------


// Copies a null terminated string of a packed message (toUserName{36},
// fromUserName{36} or subject{72} in FTS-0001) from Src to Dst of Size
// bytes. A longer string written by broken software is truncated.
// Returns a pointer past the null, or NULL if there is no null before End.
static char * GetPktString(char * Src, char * End, char * Dst,
                           unsigned int Size, const char * Name)
{
    char * s;

    for(s = Src; s < End && *s != '\0'; s++)
    {}

    if(s >= End)
    {
        Log.Level(LOGE) << "   Error: Destroyed packet (" << Name <<
                        " of a packed message is not terminated)." << EOL;
        return NULL;
    }

    CopyMsgField(Dst, Size, Src, s - Src, Name, NULL);
    return s + 1;
} // GetPktString

typedef enum {UNPACK_OK, UNPACK_SKIP, UNPACK_BAD, UNPACK_ERROR} UnpackRc;

// Unpacks the message at tmt to TempMail, End points past the end of the
// packet data. Moves tmt past the message. Returns UNPACK_SKIP if the message
// has to stay in the packet.
static UnpackRc UnpackOneMsg(char * & tmt, char * End)
{
    cMSG m;
    tPMSG pm;
    tPMSG * p;
    char Date[21];
    char * Text;

    m.Clear();

    if(End - tmt < (long)sizeof(tPMSG))
    {
        Log.Level(LOGE) << "   Error: Destroyed packet." << EOL;
        return UNPACK_BAD;
    }

    // The message may have any alignment in the packet
    memcpy(&pm, tmt, sizeof(tPMSG));
    p    = &pm;
    tmt += sizeof(tPMSG);

    if(p->c0002 != 2)
    {
        Log.Level(LOGE) << "   Error: Destroyed packet." << EOL;
        return UNPACK_BAD;
    }

    m._FromAddr.Node(p->FromNode);
    m._ToAddr.Node(p->ToNode);
    m._FromAddr.Net(p->FromNet);
    m._ToAddr.Net(p->ToNet);
    m._Cost = p->Cost;
    memcpy(Date, p->DateTime, 20);
    Date[20] = '\0';
    m._Time = ToTime(Date);
    SetMsgAttr(p->Attr, m);

    if((tmt = GetPktString(tmt, End, m._ToName, 36, "ToName")) == NULL ||
            (tmt = GetPktString(tmt, End, m._FromName, 36,
                                "FromName")) == NULL ||
            (tmt = GetPktString(tmt, End, m._Subject, 72, "Subject")) == NULL)
    {
        return UNPACK_BAD;
    }

    for(Text = tmt; tmt < End && *tmt != '\0'; tmt++)
    {}

    if(tmt >= End)
    {
        Log.Level(LOGE) << "   Error: Destroyed packet." << EOL;
        return UNPACK_BAD;
    }

    m.ParseMem(Text);
    m.DelLastOurVia();

    tmt++;

    if(m.fFileAttach && !TakeAttachFromLo(m))
    {
        return UNPACK_SKIP;
    }

    if(!TempMail->WriteNewMsg(m))
    {
        Log.Level(LOGE) << "   Unable to write message to base " <<
                        TempMail->BaseName() << EOL;
        return UNPACK_ERROR;
    }

    return UNPACK_OK;
} // UnpackOneMsg

// Writes back the packet with skipped messages only
static UnpackRc WriteKept(char * Name, char * Pkt, size_t Size)
{
    FILE * fh;
    bool ok;

    fh = fcopen(Name, "wb");
    ok = fh != NULL;

    if(ok)
    {
        // The packet ends with two nulls
        ok = fwrite(Pkt, Size, 1, fh) == 1 && fwrite("\0", 2, 1, fh) == 1;
        ok = fclose(fh) == 0 && ok;
    }

    if(!ok)
    {
        Log.Level(LOGE) << "Error writing " << Name << EOL;
        return UNPACK_ERROR;
    }

    return UNPACK_SKIP;
} // WriteKept

// Unpacks a packet to TempMail and takes its files from ?LO, which has to be
// read. Skipped messages stay in the packet and their files in ?LO. If the
// packet is not unpacked, ?LO is not changed.
static UnpackRc DoRepackFile(char * Name)
{
    char * tmt, * tmt2;
    char * Msg, * Kept;
    char * LoPrev;
    FILE * fh;
    long PktSize;
    size_t LoSize;
    UnpackRc rc;

    fh = fcopen(Name, "rb");

    if(fh == NULL)
    {
        Log.Level(LOGE) << "Unable to open " << Name << EOL;
        return UNPACK_ERROR;
    }

    if(fseek(fh, 0, SEEK_END) != 0)
    {
        Log.Level(LOGE) << "Error reading " << Name << EOL;
        fclose(fh);
        return UNPACK_ERROR;
    }

    if((PktSize = ftell(fh)) == 0)
    {
        Log.Level(LOGW) << "Packet " << Name << " have null size. Skipped." <<
                        EOL;
        fclose(fh);
        return UNPACK_ERROR;
    }

    if(PktSize < (long)(sizeof(tPKTH) + 2))
    {
        Log.Level(LOGE) << "Packet " << Name << " is wrong." << EOL;
        fclose(fh);
        return UNPACK_BAD;
    }

    if(fseek(fh, 0, SEEK_SET) != 0)
    {
        Log.Level(LOGE) << "Error reading " << Name << EOL;
        fclose(fh);
        return UNPACK_ERROR;
    }

    Log.Level(LOGI) << "Unpack " << Name << EOL;

    tmt = (char *)malloc(PktSize);
    CheckMem(tmt);
    tmt2 = tmt;

    if(fread(tmt, PktSize, 1, fh) != 1)
    {
        free(tmt2);
        Log.Level(LOGE) << "Error reading " << Name << EOL;
        fclose(fh);
        return UNPACK_ERROR;
    }

    fclose(fh);
    tmt += sizeof(tPKTH);

    for(LoSize = 0; LoFile[LoSize] != '\0'; LoSize++)
    {
        LoSize += strlen(&LoFile[LoSize]);
    }

    LoSize++;
    LoOrig = (char *)malloc(LoSize);
    CheckMem(LoOrig);
    memcpy(LoOrig, LoFile, LoSize);
    LoPrev = (char *)malloc(LoSize);
    CheckMem(LoPrev);
    Kept = tmt;
    rc   = UNPACK_OK;

    while(rc == UNPACK_OK && tmt < tmt2 + PktSize && *tmt == '\2')
    {
        Msg = tmt;
        memcpy(LoPrev, LoFile, LoSize);
        rc = UnpackOneMsg(tmt, tmt2 + PktSize);

        if(rc == UNPACK_SKIP)
        {
            memcpy(LoFile, LoPrev, LoSize);
            memmove(Kept, Msg, tmt - Msg);
            Kept += tmt - Msg;
            rc    = UNPACK_OK;
        }
    }

    // After the last message the packet ends with nulls. Anything else means
    // the message structure is broken (e.g. a string lost its null).
    if(rc == UNPACK_OK && tmt < tmt2 + PktSize && *tmt != '\0')
    {
        Log.Level(LOGE) << "   Error: Destroyed packet." << EOL;
        rc = UNPACK_BAD;
    }

    if(rc == UNPACK_OK && Kept != tmt2 + sizeof(tPKTH))
    {
        rc = WriteKept(Name, tmt2, Kept - tmt2);
    }
    else if(rc == UNPACK_OK)
    {
        unlink(Name);
    }

    if(rc == UNPACK_BAD || rc == UNPACK_ERROR)
    {
        memcpy(LoFile, LoOrig, LoSize);
    }

    free(LoPrev);
    free(LoOrig);
    free(tmt2);
    return rc;
} // DoRepackFile

static int _FileInAPKT(char * FName)
{
    char Buff[PATH_BUFF_SIZE];
    char * tmt;

    Log.Level(LOGD) << "_FileInAPKT: Check '" << FName << "' in APKT dir?" <<
                    EOL;
    RSTRLCPY(Buff, FName, BUFF_SIZE);
    tmt = strrchr(Buff, PATHDELIMC);

    if(tmt != NULL)
    {
        *tmt = '\0';
    }

    if(stricmp(Buff, APktDir) != 0)
    {
        return FALSE;
    }

    Log.Level(LOGD) << "_FileInAPKT: Check '" << FName << "' is a PKT?" << EOL;

    if(tmt != NULL)
    {
        *tmt = PATHDELIMC;
    }

    tmt = strrchr(Buff, '.');

    if(tmt == NULL || fsCompareName(tmt, ".[Pp][Kk][Tt]") == 0)
    {
        return FALSE;
    }

    Log.Level(LOGD) << "_FileInAPKT: Ok. '" << FName << "' is a PKT." << EOL;
    return TRUE;
} // _FileInAPKT

int DoRepackAPKT(char * Name)
{
    int ind;

    Log.Level(LOGD) << "Unpack APkt " << Name << EOL;

    if(APktDir == NULL)
    {
        return TRUE;
    }

    if(!ReadLoFile(Name))
    {
        Log.Level(LOGE) << "Unable to read ?lo file" << EOL;
        Log.Level(LOGD) << "Name == " << Name << EOL;
        return TRUE;
    }

    ind = 0;

    while(LoFile[ind] != 0)
    {
        if(LoFile[ind] != '~')
        {
            if(LoFile[ind] == '^' || LoFile[ind] == '#')
            {
                ind++;
            }

            if(_FileInAPKT(&LoFile[ind]) &&
                    DoRepackFile(&LoFile[ind]) == UNPACK_OK)
            {
                DelFromLo(&LoFile[ind]);
            }
        }

        while(LoFile[ind] != '\0')
        {
            ind++;
        }
        ind++;
    }

    if(!SaveLoFile(Name))
    {
        Log.Level(LOGE) << "Unable to save ?lo file" << EOL;
        Log.Level(LOGD) << "Name == " << Name << EOL;
        return TRUE;
    }

    return TRUE;
} // DoRepackAPKT

int DoRepackBundle(char * Name)
{
    char Buff[PATH_BUFF_SIZE];
    char TmtName[PATH_BUFF_SIZE];
    char * tmt;
    FILE * fh;
    int bfh;
    UnpackRc rc;

    Log.Level(LOGD) << "DoRepackBundle.Name == " << Name << EOL;
    RSTRLCPY(Buff, Name, BUFF_SIZE);
    tmt = strrchr(Buff, '.');

    if(tmt == NULL)
    {
        return TRUE;
    }

    *tmt = '\0';
    tmt++;

    if(strchr("fcdohiFCDOHI", *tmt) == NULL)
    {
        return TRUE;
    }

    RSTRLCPY(TmtName, Buff, BUFF_SIZE);
    RSTRLCAT(TmtName, ".ftr", BUFF_SIZE);

    if(UseBrake)
    {
        RSTRLCAT(Buff, ".busy", BUFF_SIZE);
    }
    else
    {
        RSTRLCAT(Buff, BsyExtension, BUFF_SIZE);
    }

    fh = fcopen(TmtName, "wb");

    if(fh == NULL)
    {
        Log.Level(LOGW) << "Unable to create temp file '" << Name << "'" <<
                        EOL;
        return TRUE;
    }

    fclose(fh);
    unlink(TmtName);
    bfh = open(Buff, O_CREAT | O_EXCL | O_RDWR, S_IREAD | S_IWRITE);

    if(bfh == -1)
    {
        Log.Level(LOGW) << "Packet " << Name << " is locked." << EOL;
        return TRUE;
    }

    close(bfh);

    if(toupper((uchar)Name[strlen(Name) - 1]) == 'T')
    {
        if(!ReadLoFile(Name))
        {
            Log.Level(LOGE) << "Unable to read ?lo file" << EOL;
            unlink(Buff);
            return TRUE;
        }

        rc = DoRepackFile(Name);

        if((rc == UNPACK_OK || rc == UNPACK_SKIP) && !SaveLoFile(Name))
        {
            Log.Level(LOGE) << "Unable to save ?lo file" << EOL;
        }

        if(rc == UNPACK_BAD)
        {
            if(BadPktMode == EXIT)
            {
                Log.Level(LOGE) << "   PKT '" << Name << "' is bad. Exit." <<
                                EOL;
                unlink(Buff);
                exit(-1);
            }

            BadPkt(Name);
        }
    }

    DoRepackAPKT(Name);
    unlink(Buff);
    return TRUE;
} // DoRepackBundle

int DoRepackDir(char * Name);

int DoRepackPoints(char * Dir)
{
    char fdir[PATH_BUFF_SIZE];
    DIR * dd;
    struct dirent * ff;
    struct stat statb;

    dd = opendir(dirslashbug(Dir));

    if(dd == NULL)
    {
        return TRUE;
    }

    while((ff = readdir(dd)) != NULL)
    {
        if(fsCompareName(ff->d_name, "*.[pP][nN][tT]") != 0)
        {
            RSTRLCPY(fdir, Dir, BUFF_SIZE);
            RSTRLCAT(fdir, ff->d_name, BUFF_SIZE);
            RSTRLCAT(fdir, PATHDELIMS, BUFF_SIZE);

            if(stat(dirslashbug(fdir), &statb) == 0 && S_ISDIR(statb.st_mode))
            {
                DoRepackDir(fdir);
            }
        }
    }
    closedir(dd);
    return TRUE;
} // DoRepackPoints

int DoRepackDir(char * Name)
{
    char fdir[PATH_BUFF_SIZE];
    DIR * dd;
    struct dirent * ff;
    struct stat statb;

    Log.Level(LOGD) << "DoRepackDir: " << Name << EOL;

    if(strlen(Name) == 0)
    {
        return TRUE;
    }

    Log.Level(LOGD) << "Unpack dir " << Name << " by mask *.?ut" << EOL;
    dd = opendir(dirslashbug(Name));

    if(dd != NULL)
    {
        while((ff = readdir(dd)) != NULL)
        {
            if(fsCompareName(ff->d_name, "*.?[Uu][Tt]") != 0)
            {
                RSTRLCPY(fdir, Name, BUFF_SIZE);
                RSTRLCAT(fdir, ff->d_name, BUFF_SIZE);

                if(stat(fdir, &statb) == 0 && S_ISREG(statb.st_mode))
                {
                    DoRepackBundle(fdir);
                }
            }
        }
        closedir(dd);
    }

    if(APktDir == NULL)
    {
        return TRUE;
    }

    Log.Level(LOGD) << "Unpack dir " << Name << " by mask *.?lo" << EOL;
    dd = opendir(dirslashbug(Name));

    if(dd == NULL)
    {
        return TRUE;
    }

    while((ff = readdir(dd)) != NULL)
    {
        if(fsCompareName(ff->d_name, "*.?[Ll][Oo]") != 0)
        {
            RSTRLCPY(fdir, Name, BUFF_SIZE);
            RSTRLCAT(fdir, ff->d_name, BUFF_SIZE);

            if(stat(fdir, &statb) == 0 && S_ISREG(statb.st_mode))
            {
                DoRepackBundle(fdir);
            }
        }
    }
    closedir(dd);

    return TRUE;
} // DoRepackDir

int DoRepack(void)
{
    char Buff[PATH_BUFF_SIZE];
    char fname[PATH_BUFF_SIZE];
    char fdir[PATH_BUFF_SIZE];
    char * tmt;
    DIR * dd;
    struct dirent * ff;
    struct stat statb;
    int rc;

    Log.Level(LOGD) << "--==( DoRepack )==--" << EOL;
    Log.Level(LOGD) << "DoRepack started. Outbound directory: '" <<
                    Outbound << "'." << EOL;
    TempMail->Rewind();
    RSTRLCPY(Buff, Outbound, BUFF_SIZE);

    if(Buff[strlen(Buff) - 1] == PATHDELIMC)
    {
        Buff[strlen(Buff) - 1] = '\0';
    }

    GetFilePath(fdir, Buff);
    GetFileName(fname, Buff);
    RSTRLCAT(fname, ".*", BUFF_SIZE);
    rc = stat(dirslashbug(Outbound), &statb);

    if(rc == 0 && S_ISDIR(statb.st_mode))
    {
        DoRepackPoints(Outbound);
        DoRepackDir(Outbound);
    }
    else
    {
        Log.Level(LOGD) << "DoRepack: Outbound is not a directory???" << EOL;
        Log.Level(LOGD) << "          rc == " << rc << EOL;
        Log.Level(LOGD) << "          statb.st_mode == " << statb.st_mode <<
                        EOL;
    }

    dd = opendir(fdir[0] == '\0' ? "." : dirslashbug(fdir));

    if(dd == NULL)
    {
        Log.Level(LOGD) << "DoRepack: Unable to open '" << fdir <<
                        "', exit." << EOL;
        Log.Level(LOGD) << "--==( End DoRepack )==--" << EOL;
        return TRUE;
    }

    while((ff = readdir(dd)) != NULL)
    {
        tmt = strrchr(ff->d_name, '.');

        // The extension is a hexadecimal number of the zone
        if(fsCompareName(ff->d_name, fname) != 0 && StrIsXNum(tmt + 1))
        {
            RSTRLCPY(Buff, fdir, BUFF_SIZE);
            RSTRLCAT(Buff, ff->d_name, BUFF_SIZE);
            RSTRLCAT(Buff, PATHDELIMS, BUFF_SIZE);

            if(stat(dirslashbug(Buff), &statb) == 0 && S_ISDIR(statb.st_mode))
            {
                DoRepackPoints(Buff);
                DoRepackDir(Buff);
            }
        }
    }
    closedir(dd);

    Log.Level(LOGD) << "--==( End DoRepack )==--" << EOL;
    return TRUE;
} // DoRepack

// --------------------------------------------------------------------
// --------------------------------------------------------------------

int SetAddToNullPkt(void)
{
    if(AddToNullPkt)
    {
        yyerror("AddToNullPkt is already set.");
        return -1;
    }

    AddToNullPkt = TRUE;
    return 0;
}

int SetOutbound(char * tmt)
{
    size_t size;

    if(Outbound != NULL)
    {
        yyerror("Outbound directory already defined.");
        return -1;
    }

    if(strlen(tmt) == 0)
    {
        yyerror("Missing parameter: Outbound directory name.");
        return -1;
    }

    if(APktDir != NULL && stricmp(APktDir, tmt) == 0)
    {
        yyerror("APKT directory and Outbound directory should be different.");
        return -1;
    }

    size = strlen(tmt) + 2;
    Outbound = (char *)malloc(size);
    CheckMem(Outbound);
    RSTRLCPY(Outbound, tmt, size);

    if(Outbound[strlen(Outbound) - 1] != PATHDELIMC)
    {
        RSTRLCAT(Outbound, PATHDELIMS, size);
    }

    return 0;
} // SetOutbound

int SetTrafficLog(char * tmt)
{
    if(TrafficLog != NULL)
    {
        yyerror("Traffic log already defined.");
        return -1;
    }

    if(strlen(tmt) == 0)
    {
        yyerror("Missing parameter: Traffic log file name.");
        return -1;
    }

    TrafficLog = strdup(tmt);
    return 0;
}

int SetTempMail(char * tmt)
{
    if(TempMail != NULL)
    {
        yyerror("Directory for TempMail already defined.");
        return -1;
    }

    if(strlen(tmt) == 0)
    {
        yyerror("Missing parameter: TempMail base name.");
        return -1;
    }

    TempMail = MakeBase(tmt);

    if(TempMail == NULL)
    {
        return -1;
    }

    if(!TempMail->Set(tmt, BASE_OUT))
    {
        yyerror("Unable to open TempMail base.");
        return -1;
    }

    if(!TempMail->CheckOut())
    {
        return -1;
    }

    return 0;
} // SetTempMail

int SetKillRoutedMessages(KillModeT kmode)
{
    KillMode = kmode;
    return 0;
}

int InitOutbound(void)
{
    if(UnpackNeed)
    {
        if(Outbound == NULL)
        {
            Log.Level(LOGE) << "Outbound directory not specified." << EOL;
            return FALSE;
        }

        if(TempMail == NULL)
        {
            Log.Level(LOGE) << "TempMail base not specified." << EOL;
            return FALSE;
        }
    }

    return TRUE;
}

// ---------------------------- END --------------------------------------
