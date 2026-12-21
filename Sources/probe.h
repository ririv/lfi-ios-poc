#ifndef LFI_IOS_PROBE_H
#define LFI_IOS_PROBE_H
#include <stdio.h>
void probe_framework(FILE *out, const char *frameworks, const char *name);
void probe_vm(FILE *out);
void probe_signed_alias(FILE *out,const char *frameworks);
void probe_signed_alias_compact(FILE *out, const char *frameworks);
void probe_signed_alias_aligned(FILE *out, const char *frameworks);
void probe_signed_alias_dual(FILE *out, const char *frameworks);
void probe_vm_diag(FILE *out, const char *variant);
void probe_elf(FILE *out, const char *path, int copy, int execute);
#endif
