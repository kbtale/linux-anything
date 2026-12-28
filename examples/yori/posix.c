#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <ctype.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <sys/stat.h>
#include <errno.h>

typedef int BOOL, BOOLEAN, SYSERR;
typedef unsigned char UCHAR, *PUCHAR;
typedef char TCHAR;
typedef const char *LPCSTR;
typedef uint16_t WORD;
typedef uint32_t DWORD, YORI_ALLOC_SIZE_T, *PYORI_ALLOC_SIZE_T;
typedef long long LONGLONG, YORI_MAX_SIGNED_T;
typedef unsigned long long DWORDLONG;
typedef void VOID, *PVOID;
typedef FILE *HANDLE;
typedef union {
    int64_t QuadPart;
    struct {uint32_t LowPart; int32_t HighPart;};
} LARGE_INTEGER;
typedef struct {
    char *StartOfString;
    uint32_t LengthInChars;
    uint32_t LengthAllocated;
} YORI_STRING, *PYORI_STRING;

#define TRUE 1
#define FALSE 0
#define CONST const
#define ASSERT assert
#define _T(x) x
#define YoriLibFree free
#define YoriLibMalloc malloc
#define YoriLibSPrintfS snprintf
#define YoriLibAddToPointer(p,n) ((p)+(n))
#define YoriLibInitEmptyString(s) memset(s,0,sizeof(*(s)))
#define YoriLibFreeStringContents(s) free((s)->StartOfString)
#define FILE_BEGIN SEEK_SET
#define FILE_TYPE_PIPE 1
#define YORI_LIB_HEXDUMP_BYTES_PER_LINE 16
#define YORI_LIB_HEX_FLAG_DISPLAY_CHARS 1
#define YORI_LIB_HEX_FLAG_DISPLAY_WCHARS 2
#define YORI_LIB_HEX_FLAG_DISPLAY_OFFSET 4
#define YORI_LIB_HEX_FLAG_DISPLAY_LARGE_OFFSET 8
#define YORI_LIB_HEX_FLAG_C_STYLE 16

static int YoriLibIsCharPrintable(unsigned char c) {
    return isprint(c);
}
static size_t allocation(size_t low,size_t high) {
    return high>=low ? high : low;
}
static int YoriLibAllocateString(YORI_STRING *s,uint32_t n) {
    s->LengthInChars=0;
    s->LengthAllocated=n;
    s->StartOfString=malloc(n);
    return s->StartOfString!=NULL;
}
static int YoriLibReadLineToString(YORI_STRING *s,void **context,FILE *source) {
    size_t cap=s->LengthAllocated;
    ssize_t len=getline(&s->StartOfString,&cap,source);
    if(len<0) return 0;
    while(len && strchr("\r\n",s->StartOfString[len-1])) len--;
    s->LengthAllocated=cap;
    s->LengthInChars=len;
    return 1;
}
static int file_type(FILE *f) {
    struct stat st;
    return fstat(fileno(f),&st)==0 && S_ISREG(st.st_mode) ? 0 : FILE_TYPE_PIPE;
}
static int seek_file(FILE *f,uint32_t low,int32_t *high,int origin) {
    return fseeko(f,((int64_t)*high<<32)|low,origin)==0;
}
static int read_file(FILE *f,void *p,uint32_t n,uint32_t *actual,void *overlap) {
    *actual=fread(p,1,n,f);
    return !ferror(f);
}
static int write_file(FILE *f,void *p,uint32_t n,uint32_t *actual,void *overlap) {
    *actual=fwrite(p,1,n,f);
    return *actual==n;
}
static void emit(FILE *f,YORI_STRING *s) {
    for(uint32_t i=0;i<s->LengthInChars;i++) {
        if(s->StartOfString[i]=='\n') fputc('\r',f);
        fputc(s->StartOfString[i],f);
    }
}
#include "engine.inc"

static long long number(const char *s) {
    char *tail;
    errno=0;
    long long value=strtoll(s,&tail,0);
    if(errno || *tail || tail==s || value<0) exit(2);
    return value;
}
int main(int argc,char **argv) {
    HEXDUMP_CONTEXT ctx={0};
    ctx.BytesPerGroup=4;
    int i=1, reverse=0;
    for(;i<argc && argv[i][0]=='-';i++) {
        const char *opt=argv[i]+1;
        if(!strcmp(opt,"-")) {i++;break;}
        if(!strcmp(opt,"ho")) ctx.HideOffset=TRUE;
        else if(!strcmp(opt,"hc")) ctx.HideCharacters=TRUE;
        else if(!strcmp(opt,"i")) ctx.CStyleInclude=TRUE;
        else if(!strcmp(opt,"r")) reverse=1;
        else if(!strcmp(opt,"bin")) reverse=2;
        else if(!strcmp(opt,"o") && i+1<argc) ctx.OffsetToDisplay=number(argv[++i]);
        else if(!strcmp(opt,"l") && i+1<argc) ctx.LengthToDisplay=number(argv[++i]);
        else if(opt[0]=='g' && strlen(opt)==2 && strchr("1248",opt[1])) ctx.BytesPerGroup=opt[1]-'0';
        else return 2;
    }
    int matched=0;
    do {
        FILE *input=i<argc?fopen(argv[i],"rb"):stdin;
        if(!input) {
            fprintf(stderr,"File or directory not found: %s\r\n",argv[i]);
            continue;
        }
        matched++;
        if(reverse==1) HexDumpReverseProcessStream(input,&ctx);
        else if(reverse==2) HexDumpBinaryProcessStream(input,&ctx);
        else HexDumpProcessStream(input,&ctx);
        if(ferror(input) || ferror(stdout)) return 2;
        if(input!=stdin) fclose(input);
    } while(++i<argc);
    if(!matched) fprintf(stderr,"hexdump: no matching files found\r\n");
    return !matched;
}
