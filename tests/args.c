/*
 *  Helper for the tests of Action: Call in Windows builds: writes its
 *  arguments to args.txt, one per line, and returns 3.
 */

#include <stdio.h>

int main(int argc, char ** argv)
{
    int i;
    FILE * f = fopen("args.txt", "wb");

    for(i = 1; i < argc; i++)
    {
        fprintf(f, "[%s]\n", argv[i]);
    }

    fclose(f);
    return 3;
}
