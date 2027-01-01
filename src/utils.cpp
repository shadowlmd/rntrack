/** @file utils.cpp
 *  @brief Common routines
 */
/*
 *  RNtrack - FTN message tracker/router
 *
 *  utils.cpp - Common routines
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

#ifndef __unix__
    #include <process.h>
#endif
#ifndef __GNUC__
    #include <io.h>
    #include <direct.h>
#else
    #include <limits.h>
    #include <unistd.h>
    #include <sys/types.h>
    #include <dirent.h>
    #include <sys/stat.h>
    #include <errno.h>
#endif
#ifdef __unix__
    #include <sys/wait.h>
#endif
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#if defined (__FreeBSD__) || defined (__OpenBSD__) || defined (__NetBSD__) || \
    defined (__OSX__)
    #include <stdlib.h>
#else
    #include <malloc.h>
#endif
#include "compiler.h"
#include "log.hpp"
#include "mytypes.hpp"
#include "constant.hpp"
#include "utils.hpp"
#include "string.hpp"
#include "vars.hpp"
#include "wildmat.hpp"

#ifdef __WATCOMC__
    #include <dos.h>
    #undef far
#endif

#ifdef __OS2__
    #include <os2.h>
#endif

#ifdef __NT__
    #undef byte
    #undef EXPENTRY
    #include <windows.h>
#endif

extern LogStream Log;

void CheckMem(char * ptr)
{
    if(ptr == NULL)
    {
        Log.Level(100) << "Internal Error. Out of memory." << EOL;
        exit(-1);
    }
}

int DirExists(char * ptr)
{
    struct stat dd;

    if(stat(dirslashbug(ptr), &dd) != 0)
    {
        Log.Level(105) << "DirExists: stat return -1. Errno: " << errno << EOL;
        return FALSE;
    }

    if(S_ISDIR(dd.st_mode))
    {
        return TRUE;
    }

    Log.Level(105) << "DirExists: dd.st_mode:" << dd.st_mode << EOL;
    return FALSE;
}

int StrIsNum(char * Str)
{
    while(*Str != '\0')
    {
        if(isdigit((uchar) * Str) == 0)
        {
            return FALSE;
        }

        Str++;
    }
    return TRUE;
}

int StrIsXNum(char * Str)
{
    while(*Str != '\0')
    {
        if(isxdigit((uchar) * Str) == 0)
        {
            return FALSE;
        }

        Str++;
    }
    return TRUE;
}

int FileCopy(char * Dst, char * Src)
{
    if(strcmp(Dst, Src) == 0)
    {
        return TRUE;
    }

#if defined (__OS2__) && !defined (__WATCOMC__)
    return DosCopy((uchar *)Src, (uchar *)Dst, 1) == 0;
#elif defined (__NT__)
    return CopyFile(Src, Dst, FALSE);
#else
    FILE * inf;
    FILE * ouf;
    char Buff[4096];
    size_t i;

    inf = fopen(Src, "r");

    if(inf == NULL)
    {
        return FALSE;
    }

    ouf = fopen(Dst, "w+");

    if(ouf == NULL)
    {
        fclose(inf);
        return FALSE;
    }

    clearerr(inf);
    clearerr(ouf);

    while(feof(inf) == 0)
    {
        i = fread(Buff, 1, 4096, inf);

        if(ferror(inf) != 0)
        {
            fclose(inf);
            fclose(ouf);
            unlink(Dst);
            return FALSE;
        }

        if(fwrite(Buff, 1, i, ouf) != i || ferror(ouf) != 0)
        {
            fclose(inf);
            fclose(ouf);
            unlink(Dst);
            return FALSE;
        }
    }
    fclose(inf);
    fclose(ouf);
    return TRUE;
#endif // if defined (__OS2__) && !defined (__WATCOMC__)
} // FileCopy

int FileMove(char * Dst, char * Src)
{
    if(strcmp(Dst, Src) == 0)
    {
        return TRUE;
    }

    if(!FileCopy(Dst, Src))
    {
        return FALSE;
    }

    if(unlink(Src) != 0)
    {
        return FALSE;
    }

    return TRUE;
}

FILE * fcopen(const char * Name, const char * Mode)
{
// Open file and create path if need.
    char * tmt;
    char * Buff;

    Buff = strdup(Name);
    CheckMem(Buff);
    tmt = strrchr(Buff, PATHDELIMC);

    if(tmt != NULL)
    {
        *tmt = '\0';
        tmt  = Buff;

        while((tmt = strchr(tmt, PATHDELIMC)) != NULL)
        {
            *tmt = '\0';
            mymkdir(Buff);
            *tmt = PATHDELIMC;
            tmt++;
        }
        strcpy(Buff, Name);
        *strrchr(Buff, PATHDELIMC) = '\0';
        mymkdir(Buff);
    }

    free(Buff);
    return fopen(Name, Mode);
} // fcopen

static bool IsBlank(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

// Splits a command line into arguments. They are separated with spaces; text
// in double quotes is one argument. On Unix single quotes and a backslash work
// as in sh, on other systems they are ordinary characters. Argv ends with NULL
// and is freed with FreeCommand. Returns NULL or the text of the error, then
// Argv is not set.
const char * SplitCommand(const char * Cmd, char ** & Argv)
{
    char ** Args;
    char * Arg, * d;
    const char * Err;
    char Quote;
    int Count;
#ifdef __unix__
    static const char Quotes[] = "\"'";
    static const char Operators[] = "<>|&;";
#else
    static const char Quotes[] = "\"";
    static const char Operators[] = "<>|&";
#endif

    Err   = NULL;
    Count = 0;
    Args  = (char **)malloc(sizeof(char *) * (strlen(Cmd) / 2 + 2));
    Arg   = (char *)malloc(strlen(Cmd) + 1);
    CheckMem((char *)Args);
    CheckMem(Arg);

    while(Err == NULL)
    {
        while(IsBlank(*Cmd))
        {
            Cmd++;
        }

        if(*Cmd == '\0')
        {
            break;
        }

        Quote = '\0';

        for(d = Arg; *Cmd != '\0' && (Quote != '\0' || !IsBlank(*Cmd)); Cmd++)
        {
            if(Quote != '\0' && *Cmd == Quote)
            {
                Quote = '\0';
            }
            else if(Quote == '\0' && strchr(Quotes, *Cmd) != NULL)
            {
                Quote = *Cmd;
            }
#ifdef __unix__
            else if(*Cmd == '\\' && Cmd[1] != '\0' && (Quote == '\0' ||
                    (Quote == '"' && strchr("\"\\$`", Cmd[1]) != NULL)))
            {
                *d++ = *++Cmd;
            }
#endif
            else if(Quote == '\0' && strchr(Operators, *Cmd) != NULL)
            {
                Err = "Programs are run without a shell: put < > | & ; in "
                      "quotes or the command into a script.";
                break;
            }
            else
            {
                *d++ = *Cmd;
            }
        }

        if(Quote != '\0')
        {
            Err = "Unclosed quote in the command.";
        }

        *d = '\0';
        Args[Count] = strdup(Arg);
        CheckMem(Args[Count]);
        Count++;
    }

    Args[Count] = NULL;
    free(Arg);

    if(Count == 0)
    {
        Err = "Empty command.";
    }

    if(Err != NULL)
    {
        FreeCommand(Args);
        return Err;
    }

    Argv = Args;
    return NULL;
} // SplitCommand

void FreeCommand(char ** Argv)
{
    int i;

    for(i = 0; Argv[i] != NULL; i++)
    {
        free(Argv[i]);
    }

    free(Argv);
}

#ifndef __unix__
// spawnvp joins arguments with spaces. Quotes the argument, so that the C
// runtime of the called program reads it back as one argument.
static void QuoteArg(char * Line, const char * Arg)
{
    size_t Slashes;

    if(*Arg != '\0' && strpbrk(Arg, " \t\r\n\v\"") == NULL)
    {
        strcpy(Line, Arg);
        return;
    }

    *Line++ = '"';

    for(Slashes = 0; *Arg != '\0'; Arg++)
    {
        if(*Arg == '\\')
        {
            Slashes++;
        }
        else
        {
            // Backslashes before a quote are doubled, the quote is escaped
            if(*Arg == '"')
            {
                for(Slashes++; Slashes != 0; Slashes--)
                {
                    *Line++ = '\\';
                }
            }

            Slashes = 0;
        }

        *Line++ = *Arg;
    }

    for(; Slashes != 0; Slashes--)
    {
        *Line++ = '\\';
    }

    *Line++ = '"';
    *Line   = '\0';
} // QuoteArg
#endif

// Runs the program directly, without a shell. Returns its exit code or -1 if it
// can not be run.
#ifdef __unix__
int ExecP(char ** Argv)
{
    int Status;
    pid_t Pid;

    Pid = fork();

    if(Pid == 0)
    {
        execvp(Argv[0], Argv);
        perror(Argv[0]);
        _exit(127);
    }

    if(Pid == -1)
    {
        return -1;
    }

    while(waitpid(Pid, &Status, 0) == -1)
    {
        if(errno != EINTR)
        {
            return -1;
        }
    }

    if(!WIFEXITED(Status))
    {
        return 128 + WTERMSIG(Status);
    }

    return WEXITSTATUS(Status) == 127 ? -1 : WEXITSTATUS(Status);
} // ExecP

#else

int ExecP(char ** Argv)
{
    char ** Quoted;
    char * Name, * Ext;
    int i, rc;

    // Only .exe and .com are programs, batch files are run by a shell
    Name = (char *)malloc(strlen(Argv[0]) + 5);
    CheckMem(Name);
    strcpy(Name, Argv[0]);
    Ext = strrchr(Name, '.');

    if(Ext == NULL || strpbrk(Ext, "\\/") != NULL)
    {
        strcat(Name, ".exe");
    }
    else if(stricmp(Ext, ".exe") != 0 && stricmp(Ext, ".com") != 0)
    {
        Log.Level(LOGE) << "'" << Name << "' is not a program (.exe or .com)." <<
                        EOL;
        free(Name);
        return -1;
    }

    for(i = 0; Argv[i] != NULL; i++)
    {}

    Quoted = (char **)malloc(sizeof(char *) * (i + 1));
    CheckMem((char *)Quoted);

    for(i = 0; Argv[i] != NULL; i++)
    {
        Quoted[i] = (char *)malloc(strlen(Argv[i]) * 2 + 3);
        CheckMem(Quoted[i]);
        QuoteArg(Quoted[i], Argv[i]);
    }

    Quoted[i] = NULL;
    rc = spawnvp(P_WAIT, Name, Quoted);
    FreeCommand(Quoted);
    free(Name);
    return rc;
} // ExecP
#endif

char * GetFilePath(char * Path, char * Name)
{
    char * tmt;

    *Path = '\0';

    if(strlen(Name) == 0)
    {
        return NULL;
    }

    strcpy(Path, Name);

    if(Path[strlen(Path) - 1] == PATHDELIMC)
    {
        return Path;
    }

    tmt = strrchr(Path, PATHDELIMC);

    if(tmt != NULL)
    {
        tmt++;
        *tmt = '\0';
    }

#ifndef __unix__

    if(strcmp(Path, Name) == 0)
    {
        tmt = strchr(Path, ':');

        if(tmt != NULL)
        {
            tmt++;
            *tmt = '\0';
        }
    }

#endif

    if(strcmp(Path, Name) == 0)
    {
        *Path = '\0';
        return NULL;
    }

    return Path;
} // GetFilePath

char * GetFileName(char * FName, char * Name)
{
    char * tmt;

    *FName = '\0';

    if(strlen(Name) == 0)
    {
        return NULL;
    }

    if(Name[strlen(Name) - 1] == PATHDELIMC)
    {
        return NULL;
    }

    tmt = strrchr(Name, PATHDELIMC);

    if(tmt != NULL)
    {
        tmt++;
        strcpy(FName, tmt);
    }

#ifndef __unix__

    if(strlen(FName) == 0)
    {
        tmt = strchr(Name, ':');

        if(tmt != NULL)
        {
            tmt++;
            strcpy(FName, tmt);
        }
    }

#endif

    if(strlen(FName) == 0)
    {
        strcpy(FName, Name);
    }

    return FName;
} // GetFileName

// Changes the case of the text, on Windows it is in the OEM code page
static void ChangeCase(char * s, bool Upper)
{
#ifdef __NT__
    char * s2 = strdup(s);

    if(s2)
    {
        int slen = (int)strlen(s);

        OemToChar(s2, s);
        LCMapString(LOCALE_SYSTEM_DEFAULT,
                    Upper ? LCMAP_UPPERCASE : LCMAP_LOWERCASE, s, slen, s2,
                    slen + 1);
        CharToOem(s2, s);
        free(s2);
    }
#else
    while(*s)
    {
        *s = Upper ? toupper((uchar) * s) : tolower((uchar) * s);
        s++;
    }
#endif
} // ChangeCase

void nls_strupr(char * s)
{
    ChangeCase(s, TRUE);
}

void nls_strlwr(char * s)
{
    ChangeCase(s, FALSE);
}

#ifdef __unix__
unsigned int filelength(int fh)
{
    struct stat bstat;

    if(fstat(fh, &bstat) != 0)
    {
        return 0;
    }

    return bstat.st_size;
}
#endif

//  ------------------------------------------------------------------
//  Returns current timezone offset based on TZ environment variable.
//  ------------------------------------------------------------------

int tzoffset()
{
    struct tm * a;
    int tz;
    time_t t;

    t   = time(NULL);
    a   = localtime(&t);
    tz  = a->tm_hour * 100 + a->tm_min;
    a   = gmtime(&t);
    tz -= a->tm_hour * 100 + a->tm_min;

    if(tz < -12 * 100)
    {
        tz += 24 * 100;
    }
    else if(tz > 12 * 100)
    {
        tz -= 24 * 100;
    }

    tz = tz / 100;
    return tz;
}

// #ifndef __unix__
#ifndef MAX_PATH
    #ifdef PATH_MAX
        #define MAX_PATH PATH_MAX
    #else
        #define MAX_PATH 1025
    #endif
#endif
// #endif

const char * dirslashbug(const char * dirname)
{
    static char newname[MAX_PATH];
    int len;

//   len = GetFullPathName(dirname, MAX_PATH, newname, &p);
//   if ((len > 3) && (newname[len-1] == PATHDELIMC)) {
    my_strlcpy(newname, dirname, MAX_PATH);
    len = (int)strlen(newname);

    if((len > 1) && (newname[len - 1] == PATHDELIMC))
    {
        newname[len - 1] = '\0';
    }

    return newname;
}

int fsCompareName(const char * Name, const char * Mask)
{
#ifdef __unix__
    return wildmat(Name, Mask);
#else
    char NewName[MAX_PATH];
    char NewMask[MAX_PATH];
    my_strlcpy(NewName, Name, MAX_PATH);
    my_strlcpy(NewMask, Mask, MAX_PATH);
    strupr(NewName);
    strupr(NewMask);
    return wildmat(NewName, NewMask);
#endif
}

#if defined (__WATCOMC__) && defined (MSDOS)
extern "C"
{
    // special function. Replaces located in SMAPI.
    void pascal far flush_handle2_(int fh) {}
}
#endif

int SetSemaphore(void)
{
    unsigned int SemTime;
    FILE * fh;

    SemTime = SemaphoreTime;

    if(Semaphore == NULL)
    {
        return TRUE;
    }

    do
    {
        if(access(Semaphore, F_OK) != 0)
        {
            break;
        }

        if(SemTime == SemaphoreTime)
        {
            Log.Level(101) << "Detected semaphore file '" << Semaphore <<
                           "'." << EOL;
        }

        sleep(1);
        SemTime--;
    }
    while(SemTime != 0);

    if(SemTime != SemaphoreTime)
    {
        if(access(Semaphore, F_OK) != 0)
        {
            Log.Level(101) << "Semaphore file '" << Semaphore <<
                           "' now released." << EOL;
        }
        else
        {
            Log.Level(101) << "Semaphore file '" << Semaphore <<
                           "' now ignored by time." << EOL;
        }
    }

    unlink(Semaphore);
    fh = fopen(Semaphore, "wb");

    if(fh == NULL)
    {
        Log.Level(100) << "Unable to create semaphore file '" << Semaphore <<
                       "'." << EOL;
        return FALSE;
    }

    fclose(fh);
    return TRUE;
} // SetSemaphore

int ReleaseSemaphore(void)
{
    if(Semaphore == NULL)
    {
        return TRUE;
    }

    unlink(Semaphore);
    return TRUE;
}

extern "C"
{
    void ShowLogLine(char * msg)
    {
        Log.Level(102) << msg;
    }
}
