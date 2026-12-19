// SPDX-License-Identifier: GPL-2.0-or-later
// Native x86-64 hardware oracle for the INC/DEC + Jcc probe in IncDecProbe.cs.
// stdin:  one case per line: width(1|2|4|8) inc|dec cc(0..15) rax(hex,no 0x) cf(0|1)
// stdout: <final full RAX, lowercase hex> <RFLAGS & 0x8d5, lowercase hex> <taken 0|1>
#define _POSIX_C_SOURCE 200809L
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#define FLAG_MASK 0x8d5

static _Noreturn void fail(int line,const char *msg) {
    if (line) fprintf(stderr,"FAIL: InvalidDataException: line %d: %s\n",line,msg);
    else fprintf(stderr,"FAIL: InvalidDataException: %s\n",msg);
    exit(1);
}

static void step(int width,int inc,int cc,uint64_t *rax,int cf,uint64_t *flags,int *taken_out) {
    uint64_t a=*rax,f=0;
    unsigned char taken[16]={0};
#define PROBE(OP) do { \
    uint64_t cfv=(uint64_t)(cf!=0); \
    __asm__ volatile( \
        "btq $0, %[cf]\n\t" \
        OP "\n\t" \
        "pushfq\n\t" \
        "popq %[f]\n\t" \
        "seto 0(%[t])\n\t" \
        "setno 1(%[t])\n\t" \
        "setb 2(%[t])\n\t" \
        "setae 3(%[t])\n\t" \
        "sete 4(%[t])\n\t" \
        "setne 5(%[t])\n\t" \
        "setbe 6(%[t])\n\t" \
        "seta 7(%[t])\n\t" \
        "sets 8(%[t])\n\t" \
        "setns 9(%[t])\n\t" \
        "setp 10(%[t])\n\t" \
        "setnp 11(%[t])\n\t" \
        "setl 12(%[t])\n\t" \
        "setge 13(%[t])\n\t" \
        "setle 14(%[t])\n\t" \
        "setg 15(%[t])\n\t" \
        : [a] "+a"(a), [f] "=&r"(f) \
        : [cf] "r"(cfv), [t] "r"(taken) \
        : "cc", "memory"); \
} while(0)
    switch(width) {
    case 1: if(inc) { PROBE("incb %%al"); } else { PROBE("decb %%al"); } break;
    case 2: if(inc) { PROBE("incw %%ax"); } else { PROBE("decw %%ax"); } break;
    case 4: if(inc) { PROBE("incl %%eax"); } else { PROBE("decl %%eax"); } break;
    case 8: if(inc) { PROBE("incq %%rax"); } else { PROBE("decq %%rax"); } break;
    default: fail(0,"width must be 1, 2, 4 or 8");
    }
    *rax=a; *flags=f & FLAG_MASK; *taken_out=taken[cc];
#undef PROBE
}

int main(void) {
    char *line=NULL,*buf=NULL;
    size_t cap=0,len=0;
    FILE *out=open_memstream(&buf,&len);
    if(!out) fail(0,"cannot allocate output stream");
    int cases=0;
    while(getline(&line,&cap,stdin)!=-1) {
        cases++;
        char *f[5]={0};
        int count=0;
        for(char *t=strtok(line," \t\r\n\v\f"); t; t=strtok(NULL," \t\r\n\v\f")) {
            if(count<5) f[count]=t;
            count++;
        }
        if(count!=5) {
            char msg[64];
            snprintf(msg,sizeof msg,"expected 5 fields, got %d",count);
            fail(cases,msg);
        }
        int width;
        if(!strcmp(f[0],"1")) width=1;
        else if(!strcmp(f[0],"2")) width=2;
        else if(!strcmp(f[0],"4")) width=4;
        else if(!strcmp(f[0],"8")) width=8;
        else fail(cases,"width must be 1, 2, 4 or 8");
        int inc;
        if(!strcmp(f[1],"inc")) inc=1;
        else if(!strcmp(f[1],"dec")) inc=0;
        else fail(cases,"op must be inc or dec");
        const char *cs=f[2];
        if(!cs[0]||strlen(cs)>2||(cs[0]=='0'&&cs[1]))
            fail(cases,"condition code must be decimal 0..15");
        int cc=0;
        for(const char *p=cs; *p; p++) {
            if(*p<'0'||*p>'9') fail(cases,"condition code must be decimal 0..15");
            cc=cc*10+(*p-'0');
        }
        if(cc>15) fail(cases,"condition code must be decimal 0..15");
        const char *hs=f[3];
        size_t hl=strlen(hs);
        if(!hl||hl>16) fail(cases,"initial RAX must be 1..16 hex digits without 0x");
        uint64_t rax=0;
        for(const char *p=hs; *p; p++) {
            int d;
            if(*p>='0'&&*p<='9') d=*p-'0';
            else if(*p>='a'&&*p<='f') d=*p-'a'+10;
            else if(*p>='A'&&*p<='F') d=*p-'A'+10;
            else fail(cases,"initial RAX must be hex digits without 0x");
            rax=(rax<<4)|(uint64_t)d;
        }
        int cf;
        if(!strcmp(f[4],"0")) cf=0;
        else if(!strcmp(f[4],"1")) cf=1;
        else fail(cases,"CF must be 0 or 1");
        uint64_t flags=0;
        int taken=0;
        step(width,inc,cc,&rax,cf,&flags,&taken);
        fprintf(out,"%" PRIx64 " %" PRIx64 " %d\n",rax,flags,taken);
    }
    free(line);
    if(ferror(stdin)) fail(0,"stdin read failed");
    if(cases==0) fail(0,"no probe cases on stdin");
    if(fclose(out)!=0) fail(0,"output buffer close failed");
    if(fwrite(buf,1,len,stdout)!=len) fail(0,"stdout write failed");
    free(buf);
    return 0;
}
