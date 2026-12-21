#include "probe.h"
#include <stdio.h>
#include <string.h>
int main(int argc,char **argv){
    if(argc<4){fprintf(stderr,"usage: %s FRAMEWORKS ELF baseline|small|4g|plain|chunks|almost|fit|vm|file|copy|file-exec|copy-exec|alias|alias-compact|alias-aligned|dual|diag\n",argv[0]);return 2;}
    const char *mode=argv[3];
    if(!strcmp(mode,"baseline"))probe_framework(stdout,argv[1],"Baseline");
    else if(!strcmp(mode,"small"))probe_framework(stdout,argv[1],"LayoutSmall");
    else if(!strcmp(mode,"4g"))probe_framework(stdout,argv[1],"Layout4G");
    else if(!strcmp(mode,"plain"))probe_framework(stdout,argv[1],"Layout4GPlain");
    else if(!strcmp(mode,"chunks"))probe_framework(stdout,argv[1],"LayoutChunks");
    else if(!strcmp(mode,"almost"))probe_framework(stdout,argv[1],"LayoutAlmost4G");
    else if(!strcmp(mode,"fit"))probe_framework(stdout,argv[1],"LayoutFit4G");
    else if(!strcmp(mode,"alias"))probe_signed_alias(stdout,argv[1]);
    else if(!strcmp(mode,"alias-compact"))probe_signed_alias_compact(stdout,argv[1]);
    else if(!strcmp(mode,"alias-aligned"))probe_signed_alias_aligned(stdout,argv[1]);
    else if(!strcmp(mode,"dual"))probe_signed_alias_dual(stdout,argv[1]);
    else if(!strcmp(mode,"diag"))probe_vm_diag(stdout,argc>4?argv[4]:"two-4g-align");
    else if(!strcmp(mode,"vm"))probe_vm(stdout);
    else if(!strcmp(mode,"file")||!strcmp(mode,"file-exec"))probe_elf(stdout,argv[2],0,!strcmp(mode,"file-exec"));
    else if(!strcmp(mode,"copy")||!strcmp(mode,"copy-exec"))probe_elf(stdout,argv[2],1,!strcmp(mode,"copy-exec"));
    else return 2;
    return 0;
}
