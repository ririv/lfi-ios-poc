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
#include <sys/sysctl.h>
#include <unistd.h>

/* mach_vm_range_recipe_v1_t and mach_vm_range_create() are new in the 26 SDK.
 * The function is resolved by dlsym so older OS versions can still launch. */
#if defined(__IPHONE_26_0) || defined(__MAC_26_0) || defined(__TVOS_26_0) || \
    defined(__WATCHOS_26_0) || defined(__VISIONOS_26_0)
#define LFI_HAS_MACH_VM_RANGE 1
#else
#define LFI_HAS_MACH_VM_RANGE 0
#endif

static bool range_is_unmapped(uintptr_t address, uint64_t size);
static kern_return_t create_fixed_user_range(uintptr_t base, uint64_t size);

#define GIB4 (UINT64_C(1) << 32)
#ifndef VM_FLAGS_FIXED
#define VM_FLAGS_FIXED 0x00000000
#endif
#ifndef VM_FLAGS_4GB_CHUNK
#define VM_FLAGS_4GB_CHUNK 0x00000004
#endif
#ifndef VM_FLAGS_GUARD_OBJECT_OPTOUT
#define VM_FLAGS_GUARD_OBJECT_OPTOUT 0x00400000
#endif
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

/** Reserve one empty aligned window with optional vm_map flags. */
static bool reserve_aligned_anywhere_sized(FILE *out, const char *tag, uint64_t size,
                                           uint64_t alignment, int flags,
                                           struct alias_window *window) {
    vm_address_t address = 0;
    kern_return_t result = vm_map(mach_task_self(), &address, (vm_size_t)size,
                                  (vm_address_t)(alignment - 1), VM_FLAGS_ANYWHERE | flags,
                                  MEMORY_OBJECT_NULL, 0, FALSE, VM_PROT_NONE,
                                  VM_PROT_DEFAULT, VM_INHERIT_NONE);
    if (result != KERN_SUCCESS) {
        PF("%s_RESERVE_FAIL size=0x%" PRIx64 " kr=%d %s", tag, size, result,
           mach_error_string(result));
        return false;
    }
    *window = (struct alias_window){address, address, (size_t)size};
    return true;
}

/** Reserve one empty 4 GiB window whose base is 4 GiB aligned. */
static bool reserve_aligned_anywhere(FILE *out, const char *tag, int flags,
                                     struct alias_window *window) {
    return reserve_aligned_anywhere_sized(out, tag, GIB4, GIB4, flags, window);
}

/** Reserve one empty 4 GiB window whose base is also 4 GiB aligned. */
static bool reserve_direct_aligned_window(FILE *out, struct alias_window *window) {
    return reserve_aligned_anywhere(out, "ALIAS_DIRECT_ALIGNED", 0, window);
}

/** Reserve a larger 4 GiB-aligned span; used to carve two 4 GiB windows. */
static bool reserve_span_anywhere(FILE *out, uint64_t size, int flags, uintptr_t *base) {
    vm_address_t address = 0;
    kern_return_t result = vm_map(mach_task_self(), &address, (vm_size_t)size,
                                  (vm_address_t)(GIB4 - 1), VM_FLAGS_ANYWHERE | flags,
                                  MEMORY_OBJECT_NULL, 0, FALSE, VM_PROT_NONE,
                                  VM_PROT_DEFAULT, VM_INHERIT_NONE);
    if (result != KERN_SUCCESS) {
        PF("DUAL_SPAN_RESERVE_FAIL size=0x%" PRIx64 " flags=0x%x kr=%d %s",
           size, flags, result, mach_error_string(result));
        return false;
    }
    *base = (uintptr_t)address;
    return true;
}

/** Collect 4 GiB-aligned gaps that fit one window; first 4 GiB is skipped. */
static int find_aligned_gaps(FILE *out, uintptr_t *bases, int max_bases, int *total) {
    int found = 0;
    *total = 0;
    const uintptr_t limit = (uintptr_t)1 << 40;
    uintptr_t cursor = (uintptr_t)GIB4;
    while (cursor < limit) {
        vm_address_t addr = (vm_address_t)cursor;
        vm_size_t size = 0;
        vm_region_basic_info_data_64_t info = {0};
        mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t object = MACH_PORT_NULL;
        kern_return_t kr = vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64,
                                       (vm_region_info_t)&info, &count, &object);
        if (object != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), object);
        uintptr_t next = limit;
        if (kr == KERN_SUCCESS) {
            next = (uintptr_t)addr + (uintptr_t)size;
        } else if (kr != KERN_INVALID_ADDRESS) {
            PF("HOLES_REGION_ERR kr=%d cursor=0x%" PRIxPTR, kr, cursor);
            break;
        }
        if (next > cursor) {
            uintptr_t aligned = (cursor + GIB4 - 1) & ~((uintptr_t)GIB4 - 1);
            if (aligned + GIB4 <= next) {
                (*total)++;
                if (found < max_bases) bases[found++] = aligned;
            }
        }
        if (kr != KERN_SUCCESS || next <= cursor || next >= limit) break;
        cursor = next;
    }
    return found;
}

static bool reserve_fixed_window(uintptr_t base, int flags, struct alias_window *window) {
    vm_address_t address = (vm_address_t)base;
    kern_return_t result = vm_map(mach_task_self(), &address, (vm_size_t)GIB4, 0,
                                  VM_FLAGS_FIXED | flags, MEMORY_OBJECT_NULL, 0, FALSE,
                                  VM_PROT_NONE, VM_PROT_DEFAULT, VM_INHERIT_NONE);
    if (result != KERN_SUCCESS) return false;
    if ((uintptr_t)address != base) {
        munmap((void *)address, (size_t)GIB4);
        return false;
    }
    *window = (struct alias_window){address, address, (size_t)GIB4};
    return true;
}

/** Reserve the selected layout without replacing any existing mappings. */
static bool reserve_alias_window(FILE *out, enum alias_layout layout, size_t page,
                                 struct alias_window *window) {
    if (layout == ALIAS_ALIGNED) {
        return reserve_direct_aligned_window(out, window);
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

/* True when the instruction is an ADRP whose 4 KiB-page target is target_page. */
static bool adrp_targets(uint32_t instruction, uint64_t pc_page, uint64_t target_page) {
    if ((instruction & 0x9f000000u) != 0x90000000u) return false;
    int64_t immediate = (int64_t)(((instruction >> 5) & 0x7ffffu) << 2 | ((instruction >> 29) & 3u));
    if (immediate & (1LL << 20)) immediate -= (1LL << 21);
    int64_t target = (int64_t)pc_page + immediate * 4096;
    return target >= 0 && (uint64_t)target == target_page;
}

/* Register a fixed-only VM range in a user-range void.  Requires a process
 * with user ranges; returns KERN_NOT_SUPPORTED otherwise.  The symbol is
 * looked up with dlsym so the app still runs on OS versions without it. */
static kern_return_t create_fixed_user_range(uintptr_t base, uint64_t size) {
#if LFI_HAS_MACH_VM_RANGE
    typedef kern_return_t (*range_create_fn)(vm_map_t, mach_vm_range_flavor_t,
                                             mach_vm_range_recipes_raw_t,
                                             mach_msg_type_number_t);
    range_create_fn create = (range_create_fn)dlsym(RTLD_DEFAULT, "mach_vm_range_create");
    if (!create) return KERN_NOT_SUPPORTED;
    mach_vm_range_recipe_v1_t recipe = {0};
    recipe.range_tag = MACH_VM_RANGE_FIXED;
    recipe.vm_tag = 0;
    recipe.range.min_address = base;
    recipe.range.max_address = base + size;
    return create(mach_task_self(), MACH_VM_RANGE_FLAVOR_V1,
                  (mach_vm_range_recipes_raw_t)&recipe,
                  (mach_msg_type_number_t)sizeof(recipe));
#else
    (void)base;
    (void)size;
    return KERN_NOT_SUPPORTED;
#endif
}

/* Two instances of the same already signed code page, in two separate
 * 4 GiB-aligned windows, each with its own anonymous RW state page.  The
 * signed function's first ADRP must target that state page; both instances
 * start from zero and keep independent values. */
void probe_signed_alias_dual(FILE *out, const char *dir) {
    PF("BEGIN signed Mach-O RX alias dual instance");
#if defined(__aarch64__) && !defined(__arm64e__)
    char path[4096];
    if (snprintf(path, sizeof(path), "%s/InstanceState.framework/InstanceState", dir) >= (int)sizeof(path)) {
        PF("DUAL_SKIP framework path too long");
        goto end;
    }
    void *h = dlopen(path, RTLD_LOCAL | RTLD_NOW);
    if (!h) { PF("DUAL_DLOPEN_FAIL %s", dlerror()); goto end; }
    int (*add)(int) = (int (*)(int))dlsym(h, "lfi_instance_add");
    unsigned long (*state_address)(void) = (unsigned long (*)(void))dlsym(h, "lfi_instance_state_address");
    Dl_info di;
    int fd = -1;
    struct alias_window windows[2] = {{0}};
    int reserved = 0;
    if (!add || !state_address || !dladdr((void *)add, &di) || !di.dli_fbase) {
        PF("DUAL_DLSYM_FAIL missing fixture symbols");
        goto cleanup;
    }
    const struct mach_header_64 *mh = di.dli_fbase;
    uint64_t fn_offset = (uintptr_t)add - (uintptr_t)mh;
    uint64_t state_offset = (uint64_t)state_address() - (uintptr_t)mh;
    uint64_t text_bound = 0;
    if (mh->magic == MH_MAGIC_64) {
        const unsigned char *p = (const unsigned char *)(mh + 1);
        const unsigned char *end = p + mh->sizeofcmds;
        for (uint32_t i = 0; i < mh->ncmds && (size_t)(end - p) >= sizeof(struct load_command); i++) {
            const struct load_command *lc = (const struct load_command *)p;
            if (lc->cmdsize < sizeof(*lc) || lc->cmdsize > (size_t)(end - p)) break;
            if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
                const struct segment_command_64 *s = (const struct segment_command_64 *)p;
                if (!strncmp(s->segname, "__TEXT", 16) && !s->fileoff) text_bound = s->filesize;
            }
            p += lc->cmdsize;
        }
    }
    size_t page = (size_t)getpagesize();
    uint64_t fn_page = fn_offset & ~((uint64_t)page - 1);
    uint64_t fn_delta = fn_offset - fn_page;
    uint64_t state_page = state_offset & ~((uint64_t)page - 1);
    /* The linker may place code in the first page (macOS) or after the
     * header page (iOS).  If the first page is used, shift the image by one
     * page so the window's first page remains the guard. */
    uint64_t image_shift = fn_page < page ? page : 0;
    uint64_t image_end = image_shift + state_page + page;
    if (!text_bound || (state_offset & ((uint64_t)page - 1)) ||
        state_page == fn_page || fn_page >= text_bound || page > text_bound - fn_page ||
        image_shift + fn_page < page) {
        PF("DUAL_SKIP unexpected fixture layout fn_off=0x%" PRIx64 " state_off=0x%" PRIx64,
           fn_offset, state_offset);
        goto cleanup;
    }
    fd = open(path, O_RDONLY);
    if (fd < 0) { PF("DUAL_OPEN_FAIL %s", strerror(errno)); goto cleanup; }
    unsigned char bytes[4];
    if (pread(fd, bytes, sizeof(bytes), (off_t)fn_offset) != sizeof(bytes) ||
        !adrp_targets(u32le(bytes), fn_page, state_page)) {
        PF("DUAL_SKIP function does not start with ADRP to its state page");
        goto cleanup;
    }
    bool got_two = false;
    uintptr_t span_base = 0;
    bool has_span = false;
    if (reserve_span_anywhere(out, 2 * GIB4, 0, &span_base)) has_span = true;
    else if (reserve_span_anywhere(out, 2 * GIB4, VM_FLAGS_GUARD_OBJECT_OPTOUT, &span_base)) has_span = true;
    else if (reserve_span_anywhere(out, 2 * GIB4, VM_FLAGS_4GB_CHUNK, &span_base)) has_span = true;
    else if (reserve_span_anywhere(out, 2 * GIB4, VM_FLAGS_4GB_CHUNK | VM_FLAGS_GUARD_OBJECT_OPTOUT, &span_base)) has_span = true;
    if (has_span) {
        PF("DUAL_SPAN_OK base=0x%" PRIxPTR " size=0x%" PRIx64, span_base, (uint64_t)(2 * GIB4));
        windows[0] = (struct alias_window){span_base, span_base, (size_t)GIB4};
        windows[1] = (struct alias_window){span_base + GIB4, span_base + GIB4, (size_t)GIB4};
        reserved = 2;
        got_two = true;
    }
    uintptr_t gaps[8];
    int gap_total = 0;
    int gap_count = 0;
    if (!got_two) {
        gap_count = find_aligned_gaps(out, gaps, 8, &gap_total);
        PF("DUAL_GAPS4G total=%d first=0x%" PRIxPTR, gap_total, gap_count ? gaps[0] : 0);
    }
    for (int g = 0; !got_two && g < gap_count && reserved < 2; g++) {
        if (reserve_fixed_window(gaps[g], VM_FLAGS_GUARD_OBJECT_OPTOUT, &windows[reserved])) {
            PF("DUAL_FIXED_OPTOUT index=%d base=0x%" PRIxPTR, reserved, windows[reserved].base);
            reserved++;
        } else if (reserve_fixed_window(gaps[g], 0, &windows[reserved])) {
            PF("DUAL_FIXED_PLAIN index=%d base=0x%" PRIxPTR, reserved, windows[reserved].base);
            reserved++;
        } else {
            PF("DUAL_FIXED_FAIL base=0x%" PRIxPTR, gaps[g]);
        }
    }
    if (reserved == 2) got_two = true;
    else {
        for (int i = 0; i < reserved; i++) munmap((void *)windows[i].reservation, windows[i].size);
        reserved = 0;
    }
    if (!got_two && reserve_aligned_anywhere(out, "DUAL_PLAIN", 0, &windows[0])) {
        reserved = 1;
        if (reserve_aligned_anywhere(out, "DUAL_PLAIN", 0, &windows[1])) got_two = true;
        if (!got_two) { munmap((void *)windows[0].reservation, windows[0].size); reserved = 0; }
    }
    if (!got_two) {
        /* If this process has user ranges, an exported VM call can register
         * fixed-only ranges inside the otherwise unusable voids. */
        int made = 0;
        for (int g = 0; g < gap_count && made < 2; g++) {
            uintptr_t base = gaps[g];
            if (base & (GIB4 - 1)) continue;
            if (!range_is_unmapped(base, GIB4)) {
                PF("DUAL_RANGE_TARGET_BUSY base=0x%" PRIxPTR, base);
                continue;
            }
            kern_return_t kr = create_fixed_user_range(base, GIB4);
            PF("DUAL_RANGE_CREATE base=0x%" PRIxPTR " kr=%d %s",
               base, kr, mach_error_string(kr));
            if (kr == KERN_NOT_SUPPORTED) {
                PF("DUAL_RANGE_CREATE_UNSUPPORTED");
                break;
            }
            if (kr == KERN_SUCCESS) {
                windows[made] = (struct alias_window){base, base, (size_t)GIB4};
                made++;
            }
        }
        if (made == 2) {
            reserved = 2;
            got_two = true;
            PF("DUAL_WINDOW_RANGE_CREATE ok");
        } else {
            for (int i = 0; i < made; i++) {
                munmap((void *)windows[i].reservation, windows[i].size);
            }
        }
    }
    if (!got_two) {
        /* The high VM zone on iOS 27.2 holds at most 6 GiB here, so two
         * 4 GiB windows cannot coexist.  Two 2 GiB windows that are each
         * still 4 GiB aligned do fit; use them as the fallback. */
        if (reserve_aligned_anywhere_sized(out, "DUAL_2G", (uint64_t)2 << 30, GIB4, 0,
                                          &windows[0])) {
            reserved = 1;
            if (reserve_aligned_anywhere_sized(out, "DUAL_2G", (uint64_t)2 << 30, GIB4, 0,
                                               &windows[1])) {
                reserved = 2;
                got_two = true;
                PF("DUAL_WINDOW_FALLBACK size=0x%" PRIx64 " alignment=0x%" PRIx64,
                   (uint64_t)2 << 30, GIB4);
            } else {
                munmap((void *)windows[0].reservation, windows[0].size);
                reserved = 0;
            }
        }
    }
    if (!got_two) { PF("DUAL_WINDOW_FAIL resolved=%d", reserved); goto cleanup; }
    reserved = 2;
    for (int i = 0; i < 2; i++) {
        PF("DUAL_WINDOW_OK index=%d base=0x%" PRIxPTR " size=0x%zx aligned_4GiB=%s image_shift=0x%" PRIx64,
           i, windows[i].base, windows[i].size,
           (windows[i].base & (GIB4 - 1)) ? "no" : "yes", image_shift);
    }
    uintptr_t separation = windows[0].base > windows[1].base ?
                           windows[0].base - windows[1].base : windows[1].base - windows[0].base;
    bool overlap = windows[0].base < windows[1].base + windows[1].size &&
                   windows[1].base < windows[0].base + windows[0].size;
    PF("DUAL_SEPARATION=0x%" PRIxPTR " non_overlapping=%s", separation, overlap ? "no" : "yes");
    if (overlap || (windows[0].base & (GIB4 - 1)) || (windows[1].base & (GIB4 - 1)) ||
        image_end > windows[0].size - page || image_end > windows[1].size - page) {
        PF("DUAL_WINDOW_INVALID");
        goto cleanup;
    }

    uintptr_t text[2] = {0, 0}, data[2] = {0, 0};
    bool mapped_ok = true;
    for (int i = 0; i < 2; i++) {
        void *alias = mmap((void *)(windows[i].base + image_shift + fn_page), page,
                           PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_FIXED, fd, (off_t)fn_page);
        if (alias == MAP_FAILED) {
            PF("DUAL_MMAP_TEXT_FAIL index=%d errno=%d %s", i, errno, strerror(errno));
            mapped_ok = false; break;
        }
        void *data_page = mmap((void *)(windows[i].base + image_shift + state_page), page,
                               PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
        if (data_page == MAP_FAILED) {
            PF("DUAL_MMAP_DATA_FAIL index=%d errno=%d %s", i, errno, strerror(errno));
            mapped_ok = false; break;
        }
        text[i] = (uintptr_t)alias;
        data[i] = (uintptr_t)data_page;
        PF("DUAL_MAP_OK index=%d base=0x%" PRIxPTR " text=0x%" PRIxPTR " data=0x%" PRIxPTR,
           i, windows[i].base, text[i], data[i]);
        int text_prot = protection(out, "text", text[i]);
        int data_prot = protection(out, "data", data[i]);
        int low_prot = protection(out, "lower guard", windows[i].base);
        int high_prot = protection(out, "upper guard", windows[i].base + windows[i].size - page);
        if (text_prot != (PROT_READ | PROT_EXEC) || data_prot != (PROT_READ | PROT_WRITE) ||
            low_prot != PROT_NONE || high_prot != PROT_NONE || *(volatile int *)data[i] != 0) {
            PF("DUAL_INITIAL_STATE_BAD index=%d", i);
            mapped_ok = false; break;
        }
    }
    if (!mapped_ok || !text[0] || !text[1] || data[0] == data[1]) {
        PF("DUAL_MAPPING_FAILED");
        goto cleanup;
    }

    int (*fn[2])(int) = {
        (int (*)(int))(text[0] + (uintptr_t)fn_delta),
        (int (*)(int))(text[1] + (uintptr_t)fn_delta),
    };
    PF("DUAL_ABOUT_TO_EXECUTE (a termination here is a distinct result)");
    int first[2], second[2];
    first[0] = fn[0](5);
    PF("DUAL_EXEC index=0 add=5 return=%d (expected 5)", first[0]);
    first[1] = fn[1](7);
    PF("DUAL_EXEC index=1 add=7 return=%d (expected 7)", first[1]);
    second[0] = fn[0](1);
    PF("DUAL_EXEC index=0 add=1 return=%d (expected 6)", second[0]);
    second[1] = fn[1](2);
    PF("DUAL_EXEC index=1 add=2 return=%d (expected 9)", second[1]);
    int host_state = *(volatile int *)state_address();
    PF("DUAL_HOST_IMAGE_STATE value=%d (expected 0)", host_state);
    PF("DUAL_STATE index=0 addr=0x%" PRIxPTR " value=%d (expected 6)",
       data[0], *(volatile int *)data[0]);
    PF("DUAL_STATE index=1 addr=0x%" PRIxPTR " value=%d (expected 9)",
       data[1], *(volatile int *)data[1]);
    bool independent = first[0] == 5 && first[1] == 7 && second[0] == 6 && second[1] == 9 &&
                       host_state == 0 && *(volatile int *)data[0] == 6 &&
                       *(volatile int *)data[1] == 9 && data[0] != data[1];
    PF("DUAL_INDEPENDENT_STATE %s", independent ? "yes" : "no");

cleanup:
    for (int i = 0; i < reserved; i++) {
        munmap((void *)windows[i].reservation, windows[i].size);
    }
    if (fd >= 0) close(fd);
    dlclose(h);
end:
#else
    (void)dir;
    PF("DUAL_SKIP fixture requires non-arm64e AArch64");
#endif
    PF("END signed Mach-O RX alias dual instance");
}


struct diag_mapping {
    uintptr_t base;
    uint64_t size;
};

static bool diag_reserve(FILE *out, const char *label, uint64_t size,
                         uint64_t alignment, int flags, bool fixed, uintptr_t requested,
                         struct diag_mapping *mapping) {
    vm_address_t address = (vm_address_t)requested;
    int map_flags = (fixed ? 0 : VM_FLAGS_ANYWHERE) | flags;
    kern_return_t result = vm_map(mach_task_self(), &address, (vm_size_t)size,
                                  (vm_address_t)(alignment - 1), map_flags,
                                  MEMORY_OBJECT_NULL, 0, FALSE, VM_PROT_NONE,
                                  VM_PROT_DEFAULT, VM_INHERIT_NONE);
    uintptr_t mapped = (uintptr_t)address;
    if (result != KERN_SUCCESS) {
        PF("DIAG_%s_FAIL kr=%d %s", label, result, mach_error_string(result));
        return false;
    }
    PF("DIAG_%s_OK addr=0x%" PRIxPTR " size=0x%" PRIx64 " alignment_ok=%s",
       label, mapped, size, (mapped & (alignment - 1)) ? "no" : "yes");
    *mapping = (struct diag_mapping){mapped, size};
    return true;
}

static void diag_free(struct diag_mapping *mapping) {
    if (mapping->base) munmap((void *)mapping->base, mapping->size);
    *mapping = (struct diag_mapping){0, 0};
}

/* Diagnostic only: true when no vm_region intersects the range. */
static bool range_is_unmapped(uintptr_t address, uint64_t size) {
    uintptr_t cursor = address;
    uintptr_t end = address + size;
    while (cursor < end) {
        vm_address_t region = (vm_address_t)cursor;
        vm_size_t region_size = 0;
        vm_region_basic_info_data_64_t info = {0};
        mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t object = MACH_PORT_NULL;
        kern_return_t kr = vm_region_64(mach_task_self(), &region, &region_size,
                                        VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info,
                                        &count, &object);
        if (object != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), object);
        if (kr == KERN_INVALID_ADDRESS) return true;
        if (kr != KERN_SUCCESS) return false;
        if ((uintptr_t)region >= end) return true;
        return false;
    }
    return true;
}

/* Diagnostic only: probe which simultaneous large reservations the OS permits. */
static void diag_map_info(FILE *out) {
    task_vm_info_data_t info;
    mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
    kern_return_t kr = task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&info, &count);
    if (kr == KERN_SUCCESS) {
        PF("DIAG_MAP virtual_size=0x%" PRIx64 " region_count=%d min=0x%" PRIx64
           " max=0x%" PRIx64 " phys_footprint=0x%" PRIx64,
           (uint64_t)info.virtual_size, info.region_count, (uint64_t)info.min_address,
           (uint64_t)info.max_address, (uint64_t)info.phys_footprint);
    } else {
        PF("DIAG_MAP_FAIL kr=%d", kr);
    }
    typedef uint64_t (*security_config_fn)(void);
    security_config_fn security_config = (security_config_fn)dlsym(RTLD_DEFAULT,
                                                                  "os_security_config_get");
    if (security_config) {
        PF("DIAG_SECURITY_CONFIG value=0x%" PRIx64, (uint64_t)security_config());
    } else {
        PF("DIAG_SECURITY_CONFIG unavailable");
    }
    uint32_t guard_objects = 0;
    size_t guard_objects_size = sizeof(guard_objects);
    if (sysctlbyname("vm.guard_objects_enabled", &guard_objects, &guard_objects_size,
                     NULL, 0) == 0) {
        PF("DIAG_GUARD_OBJECTS enabled=%u", guard_objects);
    } else {
        PF("DIAG_GUARD_OBJECTS_ERR errno=%d %s", errno, strerror(errno));
    }
    char ranges[256];
    size_t ranges_size = sizeof(ranges) - 1;
    if (sysctlbyname("vm.malloc_ranges", ranges, &ranges_size, NULL, 0) == 0) {
        ranges[ranges_size] = '\0';
        PF("DIAG_MALLOC_RANGES %s", ranges);
    } else {
        PF("DIAG_MALLOC_RANGES_ERR errno=%d %s", errno, strerror(errno));
    }
}

/* Diagnostic only: probe which simultaneous large reservations the OS permits. */
void probe_vm_diag(FILE *out, const char *variant) {
    PF("BEGIN VM diag variant=%s", variant);
    diag_map_info(out);
    struct diag_mapping first = {0}, second = {0};
    const char *label = variant;
    if (!strcmp(variant, "two-4g-align")) {
        bool a = diag_reserve(out, "FIRST", GIB4, GIB4, 0, false, 0, &first);
        bool b = a && diag_reserve(out, "SECOND", GIB4, GIB4, 0, false, 0, &second);
        PF("DIAG_RESULT %s first=%d second=%d", label, a, b);
    } else if (!strcmp(variant, "two-4g-noalign")) {
        bool a = diag_reserve(out, "FIRST", GIB4, 1, 0, false, 0, &first);
        bool b = a && diag_reserve(out, "SECOND", GIB4, 1, 0, false, 0, &second);
        PF("DIAG_RESULT %s first=%d second=%d", label, a, b);
    } else if (!strcmp(variant, "two-2g-align")) {
        uint64_t two = (uint64_t)2 << 30;
        bool a = diag_reserve(out, "FIRST", two, two, 0, false, 0, &first);
        bool b = a && diag_reserve(out, "SECOND", two, two, 0, false, 0, &second);
        PF("DIAG_RESULT %s first=%d second=%d", label, a, b);
    } else if (!strcmp(variant, "two-1g-align")) {
        uint64_t one = (uint64_t)1 << 30;
        bool a = diag_reserve(out, "FIRST", one, one, 0, false, 0, &first);
        bool b = a && diag_reserve(out, "SECOND", one, one, 0, false, 0, &second);
        PF("DIAG_RESULT %s first=%d second=%d", label, a, b);
    } else if (!strcmp(variant, "two-4g-mach")) {
        bool a = diag_reserve(out, "FIRST", GIB4, GIB4, 0, false, 0, &first);
        bool b = a && diag_reserve(out, "SECOND", GIB4, GIB4, 0, false, 0, &second);
        PF("DIAG_RESULT %s first=%d second=%d", label, a, b);
    } else if (!strcmp(variant, "one-8g") || !strcmp(variant, "one-8g-noalign") ||
               !strcmp(variant, "one-6g")) {
        uint64_t size = !strcmp(variant, "one-6g") ? (uint64_t)6 << 30 : (uint64_t)8 << 30;
        uint64_t alignment = strcmp(variant, "one-8g-noalign") ? GIB4 : 1;
        bool a = diag_reserve(out, "ONE", size, alignment, 0, false, 0, &first);
        PF("DIAG_RESULT %s ok=%d", label, a);
    } else if (!strcmp(variant, "fixed-710") || !strcmp(variant, "fixed-710-optout") ||
               !strcmp(variant, "fixed-400") || !strcmp(variant, "fixed-100")) {
        uintptr_t target = !strcmp(variant, "fixed-710") || !strcmp(variant, "fixed-710-optout")
                               ? (uintptr_t)0x7100000000ULL
                           : !strcmp(variant, "fixed-400") ? (uintptr_t)0x400000000ULL
                                                           : (uintptr_t)0x1000000000ULL;
        int flags = strstr(variant, "optout") ? VM_FLAGS_GUARD_OBJECT_OPTOUT : 0;
        bool a = diag_reserve(out, "FIXED", GIB4, GIB4, flags, true, target, &first);
        PF("DIAG_RESULT %s target=0x%" PRIxPTR " ok=%d", label, target, a);
    } else if (!strcmp(variant, "first-then-710") || !strcmp(variant, "first-then-710-optout")) {
        bool a = diag_reserve(out, "FIRST", GIB4, GIB4, 0, false, 0, &first);
        int flags = strstr(variant, "optout") ? VM_FLAGS_GUARD_OBJECT_OPTOUT : 0;
        bool b = a && diag_reserve(out, "SECOND_FIXED", GIB4, GIB4, flags, true,
                                   0x7100000000ULL, &second);
        PF("DIAG_RESULT %s first=%d second=%d", label, a, b);
    } else if (!strcmp(variant, "first-offset-optout")) {
        bool a = diag_reserve(out, "FIRST", GIB4, GIB4, 0, false, 0, &first);
        bool b = a && diag_reserve(out, "SECOND_OFFSET", GIB4, GIB4,
                                   VM_FLAGS_GUARD_OBJECT_OPTOUT, true,
                                   first.base + GIB4, &second);
        PF("DIAG_RESULT %s first=%d second=%d", label, a, b);
    } else if (!strcmp(variant, "two-2g-align4g") || !strcmp(variant, "two-3g-align4g") ||
               !strcmp(variant, "two-3g-align1g")) {
        uint64_t size = strstr(variant, "2g-align4g") ? ((uint64_t)2 << 30) : ((uint64_t)3 << 30);
        uint64_t alignment = strstr(variant, "align4g") ? GIB4 : ((uint64_t)1 << 30);
        bool a = diag_reserve(out, "FIRST", size, alignment, 0, false, 0, &first);
        bool b = a && diag_reserve(out, "SECOND", size, alignment, 0, false, 0, &second);
        PF("DIAG_RESULT %s first=%d second=%d", label, a, b);
    } else if (!strcmp(variant, "one-7g")) {
        bool a = diag_reserve(out, "ONE", (uint64_t)7 << 30, GIB4, 0, false, 0, &first);
        PF("DIAG_RESULT %s ok=%d", label, a);
    } else if (!strcmp(variant, "six-plus-two")) {
        bool a = diag_reserve(out, "SIX", (uint64_t)6 << 30, GIB4, 0, false, 0, &first);
        bool b = a && diag_reserve(out, "TWO", (uint64_t)2 << 30, GIB4, 0, false, 0, &second);
        PF("DIAG_RESULT %s first=%d second=%d", label, a, b);
    } else if (!strcmp(variant, "regions-high")) {
        uintptr_t cursor = (uintptr_t)0x7000000000ULL;
        for (int i = 0; i < 12; i++) {
            vm_address_t addr = (vm_address_t)cursor;
            vm_size_t size = 0;
            vm_region_basic_info_data_64_t info = {0};
            mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
            mach_port_t object = MACH_PORT_NULL;
            kern_return_t kr = vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64,
                                           (vm_region_info_t)&info, &count, &object);
            if (object != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), object);
            if (kr != KERN_SUCCESS) {
                PF("DIAG_REGION i=%d cursor=0x%" PRIxPTR " kr=%d %s", i, cursor, kr,
                   mach_error_string(kr));
                break;
            }
            PF("DIAG_REGION i=%d addr=0x%" PRIx64 " size=0x%" PRIx64 " prot=%d max=%d",
               i, (uint64_t)addr, (uint64_t)size, info.protection, info.max_protection);
            cursor = (uintptr_t)(addr + size);
        }
        PF("DIAG_RESULT %s done", label);
    } else if (!strcmp(variant, "regions") || !strcmp(variant, "regions-big")) {
        uintptr_t cursor = 0;
        uint64_t total = 0;
        int regions = 0;
        while (cursor < (uintptr_t)0x8000000000ULL) {
            vm_address_t region = (vm_address_t)cursor;
            vm_size_t region_size = 0;
            vm_region_extended_info_data_t info;
            mach_msg_type_number_t count = VM_REGION_EXTENDED_INFO_COUNT;
            mach_port_t object = MACH_PORT_NULL;
            kern_return_t kr = vm_region_64(mach_task_self(), &region, &region_size,
                                            VM_REGION_EXTENDED_INFO,
                                            (vm_region_info_t)&info, &count, &object);
            if (object != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), object);
            if (kr == KERN_INVALID_ADDRESS) break;
            if (kr != KERN_SUCCESS) {
                PF("REGION_ERR cursor=0x%" PRIxPTR " kr=%d", cursor, kr);
                break;
            }
            if ((uint64_t)region_size >= (1ULL << 30) || !strcmp(variant, "regions")) {
                PF("REGION addr=0x%" PRIx64 " size=0x%" PRIx64 " prot=%d tag=%u",
                   (uint64_t)region, (uint64_t)region_size, info.protection, info.user_tag);
            }
            regions++;
            total += region_size;
            cursor = (uintptr_t)(region + region_size);
        }
        PF("DIAG_RESULT %s regions=%d total=0x%" PRIx64, label, regions, total);
    } else if (!strcmp(variant, "range-create")) {
        const uintptr_t targets[] = {
            (uintptr_t)0x400000000ULL, (uintptr_t)0x1000000000ULL,
            (uintptr_t)0x2000000000ULL, (uintptr_t)0x3000000000ULL,
        };
        struct alias_window windows[2];
        int made = 0;
        for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]) && made < 2; i++) {
            uintptr_t target = targets[i];
            if (!range_is_unmapped(target, GIB4)) {
                PF("RANGE_TARGET_BUSY base=0x%" PRIxPTR, target);
                continue;
            }
            kern_return_t kr = create_fixed_user_range(target, GIB4);
            PF("RANGE_CREATE base=0x%" PRIxPTR " kr=%d %s", target, kr, mach_error_string(kr));
            if (kr != KERN_SUCCESS) continue;
            windows[made] = (struct alias_window){target, target, (size_t)GIB4};
            PF("RANGE_WINDOW_OK index=%d base=0x%" PRIxPTR " size=0x%" PRIx64,
               made, windows[made].base, (uint64_t)GIB4);
            made++;
        }
        for (int i = 0; i < made; i++) {
            munmap((void *)windows[i].reservation, windows[i].size);
        }
        PF("DIAG_RESULT %s created=%d", label, made);
    } else if (!strcmp(variant, "two-4g-optout")) {
        bool a = diag_reserve(out, "FIRST", GIB4, GIB4, VM_FLAGS_GUARD_OBJECT_OPTOUT, false, 0, &first);
        bool b = a && diag_reserve(out, "SECOND", GIB4, GIB4, VM_FLAGS_GUARD_OBJECT_OPTOUT, false, 0, &second);
        PF("DIAG_RESULT %s first=%d second=%d", label, a, b);
    } else {
        PF("DIAG_UNKNOWN_VARIANT %s", variant);
    }
    diag_free(&second);
    diag_free(&first);
    PF("END VM diag");
}
