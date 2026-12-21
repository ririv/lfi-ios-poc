#define _DARWIN_C_SOURCE 1
#include "probe.h"
#include <TargetConditionals.h>
#if TARGET_OS_OSX
#include <libkern/OSCacheControl.h>
#endif
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <mach/mach.h>
#include <mach-o/loader.h>
#include <mach-o/dyld.h>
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
    PF("DLOPEN_HANDLE_OK");
    int (*fn)(void) = (int (*)(void))dlsym(h, "lfi_probe_return");
    const struct mach_header_64 *mh = NULL;
    if (fn) {
        PF("DLOPEN_OK signed image result=%d (expected 42)", fn());
        Dl_info di;
        if (dladdr((void *)fn, &di)) mh = di.dli_fbase;
    } else {
        const char *why=dlerror();
        PF("DLSYM_FAIL %s",why?why:"unknown");
    }
    // Even when export lookup fails, inspect the image if dyld registered it.
    if (!mh) {
        char actual[4096],wanted[4096];
        if (realpath(path,wanted)) {
            for (uint32_t i=0;i<_dyld_image_count();i++) {
                const char *image=_dyld_get_image_name(i);
                if (image && realpath(image,actual) && !strcmp(actual,wanted)) {
                    mh=(const struct mach_header_64 *)_dyld_get_image_header(i);
                    PF("IMAGE_FOUND_WITHOUT_DLSYM"); break;
                }
            }
        }
    }
    if (!mh) {PF("IMAGE_HEADER_UNAVAILABLE");dlclose(h);return;}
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

static void reserve_window(FILE *out,int require_alignment) {
    size_t page=(size_t)getpagesize();
    size_t len=(size_t)((require_alignment?2:1)*GIB4+2*page);
    PF("BEGIN VM reserve size=0x%zx page=%zu (PROT_NONE, not physical allocation)",len,page);
    void *p=mmap(NULL,len,PROT_NONE,MAP_PRIVATE|MAP_ANON,-1,0);
    if(p==MAP_FAILED){PF("MMAP_FAIL errno=%d %s",errno,strerror(errno));return;}
    uintptr_t base=(uintptr_t)p;
    uintptr_t aligned=require_alignment?((base+page+GIB4-1)&~(GIB4-1)):base+page;
    bool fits=aligned>=base+page && aligned+GIB4+page<=base+len;
    PF("RESERVE_OK addr=0x%" PRIxPTR " candidate=0x%" PRIxPTR " fits=%s aligned=%s",
       base,aligned,fits?"yes":"no",(aligned&(GIB4-1))?"no":"yes");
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
void probe_vm(FILE *out) {
    reserve_window(out,0);
    reserve_window(out,1);
}

static uint32_t u32le(const unsigned char *p) {
    return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;
}

#if TARGET_OS_OSX
/* Only the generated 64-bit little-endian ELF fixture is accepted. */
static uint64_t u64le(const unsigned char *p) {
    uint64_t v=0; for(int i=7;i>=0;--i)v=(v<<8)|p[i]; return v;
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

#endif

enum alias_layout {
    ALIAS_OVERRESERVED,
    ALIAS_COMPACT,
    ALIAS_ALIGNED,
};

struct alias_window {
    uintptr_t reservation;
    uintptr_t base;
    size_t size;
};

/** Reserve the selected layout without replacing any existing mappings. */
static bool reserve_alias_window(FILE *out, enum alias_layout layout, size_t page,
                                 struct alias_window *window) {
    if (layout == ALIAS_ALIGNED) {
        vm_address_t address = 0;
        kern_return_t result = vm_map(mach_task_self(), &address, (vm_size_t)GIB4,
                                      (vm_address_t)(GIB4 - 1), VM_FLAGS_ANYWHERE,
                                      MEMORY_OBJECT_NULL, 0, FALSE, VM_PROT_NONE,
                                      VM_PROT_DEFAULT, VM_INHERIT_NONE);
        if (result != KERN_SUCCESS) {
            PF("ALIAS_DIRECT_ALIGNED_RESERVE_FAIL kr=%d %s", result, mach_error_string(result));
            return false;
        }
        *window = (struct alias_window){address, address, (size_t)GIB4};
        return true;
    }

    size_t length = layout == ALIAS_COMPACT ? 4 * page : (size_t)(2 * GIB4 + 2 * page);
    void *start = mmap(NULL, length, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (start == MAP_FAILED) {
        PF("ALIAS_RESERVE_FAIL errno=%d %s", errno, strerror(errno));
        return false;
    }
    uintptr_t address = (uintptr_t)start;
    uintptr_t base = layout == ALIAS_COMPACT ? address :
                     (address + page + GIB4 - 1) & ~(GIB4 - 1);
    *window = (struct alias_window){address, base, length};
    return true;
}

/* Alternative to relying on dyld's random image base: can a page of our
 * already signed, dyld-loaded Mach-O be mapped RX at an aligned location?
 * No signature registration tricks, writable executable mappings, or patches.
 * The only executed function is the same known two-instruction control. */
static void probe_signed_alias_layout(FILE *out, const char *dir, enum alias_layout layout) {
    PF("BEGIN signed Mach-O RX alias");
#if defined(__aarch64__) && !defined(__arm64e__)
    char path[4096];
    if(snprintf(path,sizeof(path),"%s/Baseline.framework/Baseline",dir)>=(int)sizeof(path))return;
    void *h=dlopen(path,RTLD_LOCAL|RTLD_NOW);
    if(!h){PF("ALIAS_DLOPEN_FAIL %s",dlerror());return;}
    void *fn=dlsym(h,"lfi_probe_return");
    Dl_info di;
    if(!fn || !dladdr(fn,&di)){PF("ALIAS_DLSYM_FAIL");dlclose(h);return;}
    const struct mach_header_64 *mh=di.dli_fbase;
    uint64_t off=(uintptr_t)fn-(uintptr_t)mh;
    uint64_t text_bound=0;
    if(mh->magic==MH_MAGIC_64){
        const unsigned char *p=(const unsigned char *)(mh+1),*end=p+mh->sizeofcmds;
        for(uint32_t i=0;i<mh->ncmds && (size_t)(end-p)>=sizeof(struct load_command);i++){
            const struct load_command *lc=(const struct load_command *)p;
            if(lc->cmdsize<sizeof(*lc)||lc->cmdsize>(size_t)(end-p))break;
            if(lc->cmd==LC_SEGMENT_64&&lc->cmdsize>=sizeof(struct segment_command_64)){
                const struct segment_command_64 *s=(const struct segment_command_64 *)p;
                if(!strncmp(s->segname,"__TEXT",16)&&!s->fileoff)text_bound=s->filesize;
            }
            p+=lc->cmdsize;
        }
    }
    int fd=open(path,O_RDONLY);
    if(fd<0){PF("ALIAS_OPEN_FAIL %s",strerror(errno));dlclose(h);return;}
    unsigned char code[8];
    if(off>text_bound || text_bound-off<8 || pread(fd,code,8,(off_t)off)!=8 ||
       u32le(code)!=0x52800540 || u32le(code+4)!=0xd65f03c0) {
        PF("ALIAS_SKIP unexpected control function bytes or offset");
        close(fd);dlclose(h);return;
    }
    size_t page=(size_t)getpagesize();
    uint64_t file_page=off&~((uint64_t)page-1),delta=off-file_page;
    if(delta+8>page || file_page>text_bound || page>text_bound-file_page){
        PF("ALIAS_SKIP code not contained in one file-backed text page");
        close(fd);dlclose(h);return;
    }
    struct alias_window window;
    if (!reserve_alias_window(out, layout, page, &window)) {
        close(fd);
        dlclose(h);
        return;
    }
    uintptr_t base = window.base;
    uintptr_t lower = base;
    uintptr_t upper = base + window.size - page;
    if (layout == ALIAS_OVERRESERVED) {
        lower = base - page;
        upper = base + GIB4;
    }
    if (lower < window.reservation || upper - window.reservation > window.size - page ||
        (layout != ALIAS_COMPACT && (base & (GIB4 - 1)))) {
        PF("ALIAS_SKIP requested window unavailable");
        munmap((void *)window.reservation, window.size);
        close(fd);
        dlclose(h);
        return;
    }
    PF("ALIAS_WINDOW_OK base=0x%" PRIxPTR " size=0x%zx aligned_4GiB=%s",
       base, window.size, (base & (GIB4 - 1)) ? "no" : "yes");
    // MAP_FIXED 只替换本次预留范围中的一个页面。
    void *alias=mmap((void *)(base+page),page,PROT_READ|PROT_EXEC,
                     MAP_PRIVATE|MAP_FIXED,fd,(off_t)file_page);
    close(fd);
    if(alias==MAP_FAILED)PF("ALIAS_MMAP_FAIL errno=%d %s",errno,strerror(errno));
    else {
        PF("ALIAS_RX_OK base=0x%" PRIxPTR " code=0x%" PRIxPTR " fileoff=0x%" PRIx64,
           base,(uintptr_t)alias+(uintptr_t)delta,file_page);
        protection(out,"alias text",(uintptr_t)alias);
        protection(out,"lower guard",lower);
        protection(out,"upper guard",upper);
        PF("ALIAS_ABOUT_TO_EXECUTE (a termination here is a distinct result)");
        int (*call)(void)=(int(*)(void))((uintptr_t)alias+delta);
        PF("ALIAS_EXEC_RETURN %d (expected 42)",call());
    }
    munmap((void *)window.reservation,window.size);
    dlclose(h);
#else
    (void)dir;
    (void)layout;
    PF("ALIAS_SKIP fixture requires non-arm64e AArch64");
#endif
    PF("END signed Mach-O RX alias");
}

void probe_signed_alias(FILE *out, const char *dir) {
    probe_signed_alias_layout(out, dir, ALIAS_OVERRESERVED);
}

void probe_signed_alias_compact(FILE *out, const char *dir) {
    probe_signed_alias_layout(out, dir, ALIAS_COMPACT);
}

void probe_signed_alias_aligned(FILE *out, const char *dir) {
    probe_signed_alias_layout(out, dir, ALIAS_ALIGNED);
}
