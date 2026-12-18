#define _DARWIN_C_SOURCE 1
#include "probe.h"
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <mach/mach.h>
#include <libkern/OSCacheControl.h>
#include <mach-o/loader.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define GIB4 (UINT64_C(1) << 32)
#define PF(...) do { fprintf(out, __VA_ARGS__); fputc('\n', out); fflush(out); fsync(fileno(out)); } while (0)

static int protection(FILE *out, const char *label, uintptr_t p) {
    vm_address_t addr = (vm_address_t)p;
    vm_size_t size = 0;
    vm_region_basic_info_data_64_t info = {0};
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object = MACH_PORT_NULL;
    kern_return_t kr = vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64,
                                   (vm_region_info_t)&info, &count, &object);
    if (object != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), object);
    if (kr != KERN_SUCCESS || p < addr || p - addr >= size) {
        PF("  %s addr=0x%" PRIxPTR " unmapped/error=%d", label, p, kr);
        return -1;
    }
    PF("  %s addr=0x%" PRIxPTR " region=0x%" PRIx64 "+0x%" PRIx64
       " prot=%c%c%c max=%c%c%c", label, p, (uint64_t)addr, (uint64_t)size,
       info.protection & VM_PROT_READ ? 'r':'-', info.protection & VM_PROT_WRITE ? 'w':'-',
       info.protection & VM_PROT_EXECUTE ? 'x':'-', info.max_protection & VM_PROT_READ ? 'r':'-',
       info.max_protection & VM_PROT_WRITE ? 'w':'-', info.max_protection & VM_PROT_EXECUTE ? 'x':'-');
    return info.protection;
}

void probe_framework(FILE *out, const char *dir, const char *name) {
    char path[4096];
    if (snprintf(path, sizeof(path), "%s/%s.framework/%s", dir,name,name) >= (int)sizeof(path)) {
        PF("framework path too long"); return;
    }
    PF("BEGIN framework=%s", name);
    if (access(path, R_OK)) { PF("SKIP fixture absent (see fixture-build.log): %s", strerror(errno)); return; }
    void *h = dlopen(path, RTLD_LOCAL | RTLD_NOW);
    if (!h) { PF("DLOPEN_FAIL %s", dlerror()); return; }
    int (*fn)(void) = (int (*)(void))dlsym(h, "lfi_probe_return");
    if (!fn) { PF("DLSYM_FAIL %s", dlerror()); dlclose(h); return; }
    PF("DLOPEN_OK signed image result=%d (expected 42)", fn());
    Dl_info di;
    if (!dladdr((void *)fn, &di)) { PF("dladdr failed"); dlclose(h); return; }
    const struct mach_header_64 *mh = di.dli_fbase;
    if (mh->magic != MH_MAGIC_64) { PF("not native Mach-O 64"); dlclose(h); return; }
    uintptr_t slide = 0;
    const unsigned char *first = (const unsigned char *)(mh+1);
    // Find preferred __TEXT address, then compute actual ASLR slide.
    const unsigned char *p = first, *end = first + mh->sizeofcmds;
    for (uint32_t i=0; i<mh->ncmds && (size_t)(end-p)>=sizeof(struct load_command); ++i) {
        const struct load_command *lc = (const struct load_command *)p;
        if(lc->cmdsize<sizeof(*lc) || lc->cmdsize>(size_t)(end-p)) break;
        if(lc->cmd==LC_SEGMENT_64 && lc->cmdsize>=sizeof(struct segment_command_64)){
            const struct segment_command_64 *s=(const struct segment_command_64 *)p;
            if(!strncmp(s->segname,"__TEXT",16)){slide=(uintptr_t)mh-s->vmaddr; break;}
        }
        p+=lc->cmdsize;
    }
    uint64_t low=UINT64_MAX, high=0, arena_total=0;
    p=first;
    for (uint32_t i=0; i<mh->ncmds && (size_t)(end-p)>=sizeof(struct load_command); ++i) {
        const struct load_command *lc = (const struct load_command *)p;
        if(lc->cmdsize<sizeof(*lc) || lc->cmdsize>(size_t)(end-p)) break;
        if(lc->cmd==LC_SEGMENT_64 && lc->cmdsize>=sizeof(struct segment_command_64)){
            const struct segment_command_64 *s=(const struct segment_command_64 *)p;
            uintptr_t a=(uintptr_t)s->vmaddr+slide;
            PF("SEG %.16s vmaddr=0x%" PRIx64 " size=0x%" PRIx64 " file=0x%" PRIx64
               " actual=0x%" PRIxPTR " mod4GiB=0x%" PRIxPTR " init=%d max=%d",
               s->segname,(uint64_t)s->vmaddr,(uint64_t)s->vmsize,(uint64_t)s->filesize,a,(uintptr_t)(a&(GIB4-1)),s->initprot,s->maxprot);
            if(!strncmp(s->segname,"__LFI_VM",8)) arena_total+=s->vmsize;
            if(s->vmsize && strncmp(s->segname,"__PAGEZERO",16)) {
                if(a<low)low=a;
                if(a+s->vmsize>high)high=a+s->vmsize;
                int previous=protection(out,"first",a);
                protection(out,"last",a+s->vmsize-1);
                // Only change our dedicated, single-page guarded fixture segment,
                // and restore it before unloading. Never change executable pages.
                if ((!strncmp(s->segname,"__LFI_LOW",16) || !strncmp(s->segname,"__LFI_HIGH",16)) &&
                     s->filesize==0 && s->vmsize==(uint64_t)getpagesize() &&
                     !(a%getpagesize()) && previous>=0 && !(previous&VM_PROT_EXECUTE)) {
                    if(mprotect((void *)a,(size_t)s->vmsize,PROT_NONE))
                        PF("  GUARD_MPROTECT_FAIL errno=%d %s",errno,strerror(errno));
                    else {
                        PF("  GUARD_MPROTECT_OK");
                        protection(out,"after mprotect",a);
                        if(mprotect((void *)a,(size_t)s->vmsize,previous))
                            PF("  GUARD_RESTORE_FAIL errno=%d %s",errno,strerror(errno));
                    }
                }
            }
        }
        p+=lc->cmdsize;
    }
    PF("arena_total=0x%" PRIx64 " >=4GiB=%s",arena_total,arena_total>=GIB4?"yes":"no");
    PF("image span=0x%" PRIx64 " base_4GiB_aligned=%s",high>low?high-low:0,
       low!=UINT64_MAX && !(low&(GIB4-1))?"yes":"no");
    dlclose(h);
    PF("END framework=%s",name);
}

void probe_vm(FILE *out) {
    size_t page=(size_t)getpagesize();
    size_t len=(size_t)(2*GIB4+2*page);
    PF("BEGIN VM reserve size=0x%zx page=%zu (PROT_NONE, not physical allocation)",len,page);
    void *p=mmap(NULL,len,PROT_NONE,MAP_PRIVATE|MAP_ANON,-1,0);
    if(p==MAP_FAILED){PF("MMAP_FAIL errno=%d %s",errno,strerror(errno));return;}
    uintptr_t base=(uintptr_t)p;
    uintptr_t aligned=(base+page+GIB4-1)&~(GIB4-1);
    bool fits=aligned>=base+page && aligned+GIB4+page<=base+len;
    PF("RESERVE_OK addr=0x%" PRIxPTR " aligned=0x%" PRIxPTR " fits=%s",
       base,aligned,fits?"yes":"no");
    if(fits){
        if(!mprotect((void *)aligned,page,PROT_READ|PROT_WRITE)){
            *(volatile unsigned char *)aligned=42;
            PF("TOUCH_OK one data page");
            protection(out,"lower guard",aligned-page);
            protection(out,"data",aligned);
            protection(out,"upper guard",aligned+GIB4);
        } else PF("MPROTECT_RW_FAIL errno=%d %s",errno,strerror(errno));
    }
    munmap(p,len);
    PF("END VM");
}

/* Only the generated 64-bit little-endian ELF fixture is accepted. */
static uint64_t u64le(const unsigned char *p) {
    uint64_t v=0; for(int i=7;i>=0;--i)v=(v<<8)|p[i]; return v;
}
static uint32_t u32le(const unsigned char *p) {
    return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;
}
void probe_elf(FILE *out,const char *path,int copy,int execute) {
    PF("BEGIN ELF mode=%s execute=%s",copy?"anonymous RW then RX":"file-backed RX",execute?"yes":"no");
    int fd=open(path,O_RDONLY);
    if(fd<0){PF("OPEN_FAIL %s",strerror(errno));return;}
    unsigned char head[120];
    if(pread(fd,head,sizeof(head),0)!=sizeof(head) || memcmp(head,"\177ELF\2\1\1",7) ||
       head[18]!=183 || head[19]!=0 || u64le(head+32)!=64 || head[54]!=56 ||
       head[56]!=1 || u32le(head+64)!=1 || u32le(head+68)!=5 ||
       u64le(head+72)!=0x4000 || u64le(head+80)!=0x4000 || u64le(head+24)!=0x4000 ||
       u64le(head+96)!=8 || u64le(head+104)!=8 || u64le(head+112)!=0x4000) {
        PF("FIXTURE_INVALID"); close(fd); return;
    }
    unsigned char code[8];
    if(pread(fd,code,8,0x4000)!=8 || u32le(code)!=0x52800540 || u32le(code+4)!=0xd65f03c0) {
        PF("FIXTURE_CODE_INVALID");close(fd);return;
    }
    size_t page=(size_t)getpagesize();
    if(0x4000%page){PF("SKIP ELF offset not host-page aligned");close(fd);return;}
    void *p;
    if(copy) {
        p=mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);
        if(p==MAP_FAILED){PF("MMAP_RW_FAIL errno=%d %s",errno,strerror(errno));close(fd);return;}
        memcpy(p,code,8);
        sys_icache_invalidate(p,8);
        if(mprotect(p,page,PROT_READ|PROT_EXEC)){
            PF("MPROTECT_RX_FAIL errno=%d %s",errno,strerror(errno));munmap(p,page);close(fd);return;
        }
    } else {
        p=mmap(NULL,page,PROT_READ|PROT_EXEC,MAP_PRIVATE,fd,0x4000);
        if(p==MAP_FAILED){PF("MMAP_RX_FAIL errno=%d %s",errno,strerror(errno));close(fd);return;}
    }
    close(fd);
    PF("RX_MAPPING_OK (not proof of execution)");
    protection(out,"ELF code", (uintptr_t)p);
    if(execute) {
#if defined(__aarch64__) && !defined(__arm64e__)
        PF("ABOUT_TO_EXECUTE (a termination here is a distinct result)");
        int (*fn)(void)=(int(*)(void))p;
        PF("ELF_EXEC_RETURN %d (expected 42)",fn());
#else
        PF("SKIP execution: fixture requires non-arm64e AArch64");
#endif
    }
    munmap(p,page);
    PF("END ELF");
}
