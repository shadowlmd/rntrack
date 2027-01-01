/*
 *  faketime - LD_PRELOAD library for RNtrack tests: makes time(),
 *             gettimeofday() and clock_gettime(CLOCK_REALTIME) return a
 *             fixed time from the RNT_FAKE_TIME environment variable
 *             (seconds since the epoch), so that MSGIDs, packet names and
 *             dates written by RNtrack are the same on every run.
 *
 *  Build: cc -shared -fPIC -o faketime.so faketime.c -ldl
 *  Use:   RNT_FAKE_TIME=1700000000 TZ=UTC LD_PRELOAD=./faketime.so rntrack
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <sys/time.h>
#include <time.h>

static int Fake(time_t * t)
{
    const char * s = getenv("RNT_FAKE_TIME");

    if(s == NULL || *s == '\0')
    {
        return 0;
    }

    *t = (time_t)strtoll(s, NULL, 10);
    return 1;
}

time_t time(time_t * tloc)
{
    time_t t;

    if(!Fake(&t))
    {
        struct timespec ts;

        clock_gettime(CLOCK_REALTIME, &ts);
        t = ts.tv_sec;
    }

    if(tloc != NULL)
    {
        *tloc = t;
    }

    return t;
}

int gettimeofday(struct timeval * tv, void * tz)
{
    time_t t;
    static int (* real)(struct timeval *, void *) = NULL;

    if(!Fake(&t))
    {
        if(real == NULL)
        {
            real = (int (*)(struct timeval *, void *))dlsym(RTLD_NEXT,
                                                            "gettimeofday");
        }

        return real(tv, tz);
    }

    if(tv != NULL)
    {
        tv->tv_sec  = t;
        tv->tv_usec = 0;
    }

    return 0;
}

int clock_gettime(clockid_t clk, struct timespec * ts)
{
    time_t t;
    static int (* real)(clockid_t, struct timespec *) = NULL;

    if(real == NULL)
    {
        real = (int (*)(clockid_t, struct timespec *))dlsym(RTLD_NEXT,
                                                            "clock_gettime");
    }

    if(clk != CLOCK_REALTIME || !Fake(&t))
    {
        return real(clk, ts);
    }

    ts->tv_sec  = t;
    ts->tv_nsec = 0;
    return 0;
}
