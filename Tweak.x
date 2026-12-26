#import <Foundation/Foundation.h>
#import <substrate.h>
#import <UIKit/UIKit.h>
#import <CoreMotion/CoreMotion.h>
#import <CoreLocation/CoreLocation.h>
#import <Security/Security.h>
#import <SystemConfiguration/SystemConfiguration.h>
#import <SystemConfiguration/CaptiveNetwork.h>
#import <CoreTelephony/CTTelephonyNetworkInfo.h>
#import <CoreTelephony/CTCarrier.h>
#import <CommonCrypto/CommonDigest.h>
#import <notify.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <sys/stat.h>
#import <sys/socket.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>
#import <netinet/in.h>
#import <ifaddrs.h>
#import <unistd.h>
#import <fcntl.h>
#import <string.h>
#import <stdio.h>
#import <errno.h>
#import <pthread.h>
#import <math.h>
#import <mach/mach_time.h>
#import <signal.h>
#import <execinfo.h>
#import <stdlib.h>
static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_log_fd = -1;
static __thread int g_in_probe = 0;

static id json_safe(id obj) {
    if (!obj || obj == [NSNull null]) return [NSNull null];
    if ([obj isKindOfClass:[NSString class]]) return obj;
    if ([obj isKindOfClass:[NSNumber class]]) {
        double d = [(NSNumber *)obj doubleValue];
        return isfinite(d) ? obj : @(0);
    }
    if ([obj isKindOfClass:[NSArray class]]) {
        NSMutableArray *arr = [NSMutableArray array];
        for (id item in (NSArray *)obj) [arr addObject:json_safe(item)];
        return arr;
    }
    if ([obj isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *dict = [NSMutableDictionary dictionary];
        [(NSDictionary *)obj enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *stop) {
            NSString *ks = [k isKindOfClass:[NSString class]] ? k : [k description];
            if (ks) dict[ks] = json_safe(v);
        }];
        return dict;
    }
    return [obj description] ?: @"";
}

static void probe_log(NSString *kind, NSDictionary *data) {
    if (!kind) return;
    @try {
        NSDictionary *entry = @{
            @"kind": kind,
            @"ts": @((long long)([[NSDate date] timeIntervalSince1970] * 1000.0)),
            @"data": json_safe(data ?: @{})
        };
        if (![NSJSONSerialization isValidJSONObject:entry]) return;
        NSError *err = nil;
        NSData *json = [NSJSONSerialization dataWithJSONObject:entry options:0 error:&err];
        if (!json) return;

        pthread_mutex_lock(&g_log_lock);
        if (g_log_fd < 0) {
            NSString *p = [NSTemporaryDirectory() stringByAppendingPathComponent:@"wmprobe.jsonl"];
            g_log_fd = open(p.UTF8String, O_WRONLY | O_CREAT | O_APPEND, 0644);
        }
        if (g_log_fd >= 0) {
            write(g_log_fd, json.bytes, json.length);
            write(g_log_fd, "\n", 1);
        }
        pthread_mutex_unlock(&g_log_lock);
    } @catch (NSException *ex) {
        (void)ex;
    }
}

static const char *caller_image(void *ra) {
    Dl_info info;
    if (dladdr(ra, &info) && info.dli_fname) {
        const char *slash = strrchr(info.dli_fname, '/');
        return slash ? slash + 1 : info.dli_fname;
    }
    return "unknown";
}

static bool is_sdk_or_app_caller(const char *c) {
    if (!c) return false;
    return (strstr(c, "FraudForce") || strstr(c, "TMX") || strstr(c, "BehavioSec") ||
            strstr(c, "PerimeterX") || strstr(c, "Walmart"));
}

static bool is_jb_path(const char *p) {
    if (!p) return false;
    const char *tokens[] = {
        "cydia", "Cydia", "sileo", "Sileo", "zebra", "Zebra", "filza", "Filza",
        "jbroot", "/var/jb", "dopamine", "Dopamine", "ellekit", "Substrate",
        "substrate", "TweakInject", "/bin/bash", "/usr/sbin/sshd", "/etc/apt",
        "/var/lib/apt", "dpkg", "jailbreak", "procursus", "SSLKillSwitch",
        "wmprobe", "wmhook", "wmfarmd", "frida", "roothide"
    };
    for (size_t i = 0; i < sizeof(tokens)/sizeof(tokens[0]); i++) {
        if (strstr(p, tokens[i])) return true;
    }
    return false;
}

static NSString *sha256_text_section(uintptr_t base, NSUInteger *outSize) {
    if (outSize) *outSize = 0;
    if (!base) return @"";
    const struct mach_header_64 *mh = (const struct mach_header_64 *)base;
    if (mh->magic != MH_MAGIC_64) return @"";

    const uint8_t *ptr = (const uint8_t *)(mh + 1);
    uintptr_t text_vmaddr = 0;
    uintptr_t slide = 0;
    BOOL have_text_seg = NO;
    uint64_t sect_addr = 0;
    uint64_t sect_size = 0;

    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)ptr;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strcmp(seg->segname, "__TEXT") == 0) {
                text_vmaddr = (uintptr_t)seg->vmaddr;
                slide = base - text_vmaddr;
                have_text_seg = YES;
                const struct section_64 *sects = (const struct section_64 *)(seg + 1);
                for (uint32_t j = 0; j < seg->nsects; j++) {
                    if (strcmp(sects[j].sectname, "__text") == 0) {
                        sect_addr = sects[j].addr;
                        sect_size = sects[j].size;
                        break;
                    }
                }
                break;
            }
        }
        ptr += lc->cmdsize;
    }

    if (!have_text_seg || !sect_addr || !sect_size) return @"";
    const void *mem = (const void *)((uintptr_t)sect_addr + slide);
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(mem, (CC_LONG)sect_size, digest);
    if (outSize) *outSize = (NSUInteger)sect_size;

    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return hex;
}

// --- Passive C-level observers ---
static int (*orig_stat)(const char *, struct stat *) = NULL;
static int hook_stat(const char *path, struct stat *st) {
    int r = orig_stat(path, st);
    if (!g_in_probe && is_jb_path(path)) {
        g_in_probe = 1;
        const char *c = caller_image(__builtin_return_address(0));
        if (is_sdk_or_app_caller(c)) {
            probe_log(@"fs_probe", @{@"fn": @"stat", @"path": @(path), @"ret": @(r), @"caller": @(c)});
        }
        g_in_probe = 0;
    }
    return r;
}

static int (*orig_lstat)(const char *, struct stat *) = NULL;
static int hook_lstat(const char *path, struct stat *st) {
    int r = orig_lstat(path, st);
    if (!g_in_probe && is_jb_path(path)) {
        g_in_probe = 1;
        const char *c = caller_image(__builtin_return_address(0));
        if (is_sdk_or_app_caller(c)) {
            probe_log(@"fs_probe", @{@"fn": @"lstat", @"path": @(path), @"ret": @(r), @"caller": @(c)});
        }
        g_in_probe = 0;
    }
    return r;
}

static int (*orig_access)(const char *, int) = NULL;
static int hook_access(const char *path, int mode) {
    int r = orig_access(path, mode);
    if (!g_in_probe && is_jb_path(path)) {
        g_in_probe = 1;
        const char *c = caller_image(__builtin_return_address(0));
        if (is_sdk_or_app_caller(c)) {
            probe_log(@"fs_probe", @{@"fn": @"access", @"path": @(path), @"ret": @(r), @"caller": @(c)});
        }
        g_in_probe = 0;
    }
    return r;
}

static FILE *(*orig_fopen)(const char *, const char *) = NULL;
static FILE *hook_fopen(const char *path, const char *mode) {
    FILE *f = orig_fopen(path, mode);
    if (!g_in_probe && is_jb_path(path)) {
        g_in_probe = 1;
        const char *c = caller_image(__builtin_return_address(0));
        if (is_sdk_or_app_caller(c)) {
            probe_log(@"fs_probe", @{@"fn": @"fopen", @"path": @(path), @"ret": @(f != NULL ? 1 : 0), @"caller": @(c)});
        }
        g_in_probe = 0;
    }
    return f;
}

static int (*orig_bind)(int, const struct sockaddr *, socklen_t) = NULL;
static int hook_bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    int r = orig_bind(sockfd, addr, addrlen);
    if (!g_in_probe && addr && addr->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        uint16_t port = ntohs(sin->sin_port);
        if (port == 22) {
            g_in_probe = 1;
            probe_log(@"bind22", @{
                @"port": @(22),
                @"ret": @(r),
                @"errno": @(errno),
                @"caller": @(caller_image(__builtin_return_address(0)))
            });
            g_in_probe = 0;
        }
    }
    return r;
}

static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t) = NULL;
static int hook_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int r = orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    if (!g_in_probe && name && namelen >= 3 && name[0] == CTL_KERN && name[1] == KERN_PROC) {
        g_in_probe = 1;
        const char *c = caller_image(__builtin_return_address(0));
        if (is_sdk_or_app_caller(c)) {
            probe_log(@"sysctl_proc", @{
                @"sub": @(name[2]),
                @"namelen": @(namelen),
                @"ret": @(r),
                @"bytes": oldlenp ? @(*oldlenp) : @(0),
                @"caller": @(c)
            });
        }
        g_in_probe = 0;
    }
    return r;
}

static int (*orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t) = NULL;
static int hook_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int r = orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
    if (!g_in_probe && name && r == 0 && oldp && oldlenp && *oldlenp > 0) {
        g_in_probe = 1;
        const char *c = caller_image(__builtin_return_address(0));
        if (is_sdk_or_app_caller(c)) {
            NSString *val = @"";
            if (strstr(name, "memsize") && *oldlenp == 8) {
                uint64_t v = *(uint64_t *)oldp;
                val = [NSString stringWithFormat:@"%llu", v];
            } else if (*oldlenp < 256) {
                val = [[NSString alloc] initWithBytes:oldp length:strnlen((const char *)oldp, *oldlenp) encoding:NSUTF8StringEncoding] ?: @"";
            }
            probe_log(@"sysctlbyname_sdk", @{@"name": @(name), @"val": val, @"caller": @(c)});
        }
        g_in_probe = 0;
    }
    return r;
}

static int (*orig_uname)(struct utsname *) = NULL;
static int hook_uname(struct utsname *u) {
    int r = orig_uname(u);
    if (!g_in_probe && r == 0 && u) {
        g_in_probe = 1;
        const char *c = caller_image(__builtin_return_address(0));
        if (is_sdk_or_app_caller(c)) {
            probe_log(@"uname_sdk", @{
                @"caller": @(c),
                @"sysname": @(u->sysname),
                @"nodename": @(u->nodename),
                @"release": @(u->release),
                @"version": @(u->version),
                @"machine": @(u->machine)
            });
        }
        g_in_probe = 0;
    }
    return r;
}

static int (*orig_getifaddrs)(struct ifaddrs **) = NULL;
static int hook_getifaddrs(struct ifaddrs **ifap) {
    int r = orig_getifaddrs(ifap);
    if (!g_in_probe && r == 0 && ifap && *ifap) {
        g_in_probe = 1;
        const char *c = caller_image(__builtin_return_address(0));
        if (is_sdk_or_app_caller(c)) {
            NSMutableSet *utuns = [NSMutableSet set];
            NSMutableSet *ifnames = [NSMutableSet set];
            for (struct ifaddrs *ifa = *ifap; ifa; ifa = ifa->ifa_next) {
                if (ifa->ifa_name) {
                    [ifnames addObject:@(ifa->ifa_name)];
                    if (strncmp(ifa->ifa_name, "utun", 4) == 0 ||
                        strncmp(ifa->ifa_name, "ppp", 3) == 0 ||
                        strncmp(ifa->ifa_name, "ipsec", 5) == 0) {
                        [utuns addObject:@(ifa->ifa_name)];
                    }
                }
            }
            probe_log(@"getifaddrs_sdk", @{
                @"caller": @(c),
                @"tunnels": [utuns allObjects],
                @"ifaces_count": @(ifnames.count)
            });
        }
        g_in_probe = 0;
    }
    return r;
}

static CFDictionaryRef (*orig_CFNetworkCopySystemProxySettings)(void) = NULL;
static CFDictionaryRef hook_CFNetworkCopySystemProxySettings(void) {
    CFDictionaryRef d = orig_CFNetworkCopySystemProxySettings();
    if (!g_in_probe) {
        g_in_probe = 1;
        const char *c = caller_image(__builtin_return_address(0));
        if (is_sdk_or_app_caller(c)) {
            NSDictionary *nsd = (__bridge NSDictionary *)d;
            probe_log(@"sdk_proxy_check", @{
                @"fn": @"CFNetworkCopySystemProxySettings",
                @"caller": @(c),
                @"HTTPEnable": nsd[@"HTTPEnable"] ?: @(0),
                @"HTTPProxy": nsd[@"HTTPProxy"] ?: @"",
                @"HTTPPort": nsd[@"HTTPPort"] ?: @(0),
                @"HTTPSEnable": nsd[@"HTTPSEnable"] ?: @(0)
            });
        }
        g_in_probe = 0;
    }
    return d;
}

static CFArrayRef (*orig_CFNetworkCopyProxiesForURL)(CFURLRef, CFDictionaryRef) = NULL;
static CFArrayRef hook_CFNetworkCopyProxiesForURL(CFURLRef url, CFDictionaryRef settings) {
    CFArrayRef arr = orig_CFNetworkCopyProxiesForURL(url, settings);
    if (!g_in_probe) {
        g_in_probe = 1;
        const char *c = caller_image(__builtin_return_address(0));
        if (is_sdk_or_app_caller(c)) {
            NSArray *nsa = (__bridge NSArray *)arr;
            probe_log(@"sdk_proxy_check", @{
                @"fn": @"CFNetworkCopyProxiesForURL",
                @"caller": @(c),
                @"url": url ? ([(__bridge NSURL *)url absoluteString] ?: @"") : @"",
                @"proxies": nsa ?: @[]
            });
        }
        g_in_probe = 0;
    }
    return arr;
}

static CFDictionaryRef (*orig_SCDynamicStoreCopyProxies)(void *) = NULL;
static CFDictionaryRef hook_SCDynamicStoreCopyProxies(void *store) {
    CFDictionaryRef d = orig_SCDynamicStoreCopyProxies(store);
    if (!g_in_probe) {
        g_in_probe = 1;
        const char *c = caller_image(__builtin_return_address(0));
        if (is_sdk_or_app_caller(c)) {
            NSDictionary *nsd = (__bridge NSDictionary *)d;
            probe_log(@"sdk_proxy_check", @{
                @"fn": @"SCDynamicStoreCopyProxies",
                @"caller": @(c),
                @"HTTPEnable": nsd[@"HTTPEnable"] ?: @(0),
                @"HTTPProxy": nsd[@"HTTPProxy"] ?: @"",
                @"HTTPPort": nsd[@"HTTPPort"] ?: @(0)
            });
        }
        g_in_probe = 0;
    }
    return d;
}

static bool (*orig_nw_path_uses_interface_type)(void *, int) = NULL;
static bool hook_nw_path_uses_interface_type(void *path, int type) {
    bool r = orig_nw_path_uses_interface_type(path, type);
    if (!g_in_probe) {
        g_in_probe = 1;
        const char *c = caller_image(__builtin_return_address(0));
        if (is_sdk_or_app_caller(c)) {
            probe_log(@"sdk_nw_iface_check", @{
                @"caller": @(c),
                @"iface_type": @(type),
                @"result": @(r)
            });
        }
        g_in_probe = 0;
    }
    return r;
}

// --- NSFileManager passive JB path observer ---
static BOOL (*orig_fileExists)(id, SEL, NSString *) = NULL;
static BOOL hook_fileExists(id self, SEL _cmd, NSString *path) {
    BOOL r = orig_fileExists(self, _cmd, path);
    if (!g_in_probe && path && is_jb_path(path.UTF8String)) {
        g_in_probe = 1;
        probe_log(@"fs_probe", @{
            @"fn": @"fileExistsAtPath:",
            @"path": path,
            @"ret": @(r),
            @"caller": @(caller_image(__builtin_return_address(0)))
        });
        g_in_probe = 0;
    }
    return r;
}

// --- Touch & CoreMotion Event logger ---
static void (*orig_sendEvent)(id, SEL, UIEvent *) = NULL;
static void hook_sendEvent(id self, SEL _cmd, UIEvent *event) {
    if (event && event.type == UIEventTypeTouches) {
        NSSet<UITouch *> *touches = [event allTouches];
        if (touches.count > 0) {
            NSMutableArray *arr = [NSMutableArray arrayWithCapacity:touches.count];
            for (UITouch *t in touches) {
                CGPoint pt = [t locationInView:nil];
                NSString *vcls = t.view ? NSStringFromClass([t.view class]) : @"";
                [arr addObject:@{
                    @"phase": @(t.phase),
                    @"x": @(isfinite(pt.x) ? pt.x : 0.0),
                    @"y": @(isfinite(pt.y) ? pt.y : 0.0),
                    @"r": @(isfinite(t.majorRadius) ? t.majorRadius : 0.0),
                    @"tol": @(isfinite(t.majorRadiusTolerance) ? t.majorRadiusTolerance : 0.0),
                    @"force": @(isfinite(t.force) ? t.force : 0.0),
                    @"maxForce": @(isfinite(t.maximumPossibleForce) ? t.maximumPossibleForce : 0.0),
                    @"type": @(t.type),
                    @"taps": @(t.tapCount),
                    @"t": @(isfinite(t.timestamp) ? t.timestamp : 0.0),
                    @"view": vcls ?: @""
                }];
            }
            probe_log(@"touch", @{@"touches": arr});
        }
    }
    orig_sendEvent(self, _cmd, event);
}

static void (*orig_startDM)(id, SEL, NSOperationQueue *, CMDeviceMotionHandler) = NULL;
static void hook_startDM(id self, SEL _cmd, NSOperationQueue *q, CMDeviceMotionHandler handler) {
    probe_log(@"motion_start", @{@"type": @"deviceMotion"});
    if (!handler) { orig_startDM(self, _cmd, q, handler); return; }
    __block double lastLog = 0;
    CMDeviceMotionHandler origH = [handler copy];
    CMDeviceMotionHandler wrapped = ^(CMDeviceMotion *motion, NSError *error) {
        if (motion) {
            double now = CACurrentMediaTime();
            if (now - lastLog >= 1.0) {
                lastLog = now;
                probe_log(@"motion_dm", @{
                    @"pitch": @(motion.attitude.pitch),
                    @"roll": @(motion.attitude.roll),
                    @"yaw": @(motion.attitude.yaw),
                    @"gx": @(motion.gravity.x), @"gy": @(motion.gravity.y), @"gz": @(motion.gravity.z),
                    @"rx": @(motion.rotationRate.x), @"ry": @(motion.rotationRate.y), @"rz": @(motion.rotationRate.z)
                });
            }
        }
        origH(motion, error);
    };
    orig_startDM(self, _cmd, q, wrapped);
}

// --- FraudForce & TMXProfiling observers ---
static NSString *(*orig_ff_blackbox)(id, SEL) = NULL;
static NSString *hook_ff_blackbox(id self, SEL _cmd) {
    NSString *bb = orig_ff_blackbox(self, _cmd);
    probe_log(@"fraudforce_blackbox_call", @{
        @"len": @(bb.length),
        @"prefix": bb.length > 24 ? [bb substringToIndex:24] : (bb ?: @""),
        @"value": bb ?: @""
    });
    return bb;
}

static id (*orig_tmx_profile)(id, SEL, NSDictionary *, id) = NULL;
static id hook_tmx_profile(id self, SEL _cmd, NSDictionary *opts, id cb) {
    probe_log(@"tmx_profile_call", @{@"keys": opts ? opts.allKeys : @[]});
    return orig_tmx_profile(self, _cmd, opts, cb);
}

static void (*orig_tmx_configure)(id, SEL, NSDictionary *) = NULL;
static void hook_tmx_configure(id self, SEL _cmd, NSDictionary *cfg) {
    NSMutableArray *keys = [NSMutableArray array];
    if ([cfg isKindOfClass:[NSDictionary class]]) {
        for (id k in cfg) {
            id v = cfg[k];
            [keys addObject:[NSString stringWithFormat:@"%@:%@=%@", [k description], v ? NSStringFromClass([v class]) : @"nil", v ? [v description] : @"nil"]];
        }
    }
    probe_log(@"tmx_configure_call", @{
        @"cls": cfg ? NSStringFromClass([cfg class]) : @"nil",
        @"count": [cfg isKindOfClass:[NSDictionary class]] ? @(cfg.count) : @(-1),
        @"entries": keys
    });
    if (orig_tmx_configure) orig_tmx_configure(self, _cmd, cfg);
}

// --- Directly invoke the app's own SDK & system checks (Source of Truth) ---
static void invoke_app_sdk_checks(NSString *tag) {
    uintptr_t wm_base = 0, px_base = 0, ff_base = 0, tmx_base = 0, bbs_base = 0;
    NSMutableArray *wm_imgs = [NSMutableArray array];
    uint32_t cnt = _dyld_image_count();
    for (uint32_t i = 0; i < cnt; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (!nm) continue;
        const struct mach_header *hdr = _dyld_get_image_header(i);
        size_t nlen = strlen(nm);
        if (strstr(nm, "wm") || strstr(nm, "Walmart")) {
            [wm_imgs addObject:[NSString stringWithFormat:@"%u:%s(ft=%u)", i, nm, hdr ? hdr->filetype : 0]];
        }
        if ((hdr && hdr->filetype == MH_EXECUTE) || (nlen >= 8 && strcmp(nm + nlen - 8, "/Walmart") == 0)) {
            if (!wm_base) wm_base = (uintptr_t)hdr;
        }
        if (strstr(nm, "PerimeterX")) px_base = (uintptr_t)hdr;
        else if (strstr(nm, "FraudForce.framework/FraudForce")) ff_base = (uintptr_t)hdr;
        else if (strstr(nm, "TMXProfiling.framework/TMXProfiling")) tmx_base = (uintptr_t)hdr;
        else if (strstr(nm, "TMXBehavioSec")) bbs_base = (uintptr_t)hdr;
    }

    NSUInteger wm_sz = 0, tmx_sz = 0, bbs_sz = 0, ff_sz = 0, px_sz = 0;
    NSString *wm_hash = sha256_text_section(wm_base, &wm_sz);
    NSString *tmx_hash = sha256_text_section(tmx_base, &tmx_sz);
    NSString *bbs_hash = sha256_text_section(bbs_base, &bbs_sz);
    NSString *ff_hash = sha256_text_section(ff_base, &ff_sz);
    NSString *px_hash = sha256_text_section(px_base, &px_sz);

    NSString *appVer = [[[NSBundle mainBundle] infoDictionary] objectForKey:@"CFBundleShortVersionString"] ?: @"";
    BOOL is25122 = [appVer isEqualToString:@"25.12.2"];

    id px5a1dc = [NSNull null];
    if (px_base && is25122) {
        int (*fn_px_jb)(void) = (int (*)(void))(px_base + 0x5a1dc);
        px5a1dc = @(fn_px_jb());
    }

    // --- 1. PerimeterX internal methods ---
    NSMutableDictionary *pxInternal = [NSMutableDictionary dictionary];
    @try {
        Class pxCls = objc_getClass("_TtC14PerimeterX_SDK10PerimeterX") ?: objc_getClass("PerimeterX");
        if (pxCls) {
            pxInternal[@"class"] = NSStringFromClass(pxCls) ?: @"";
            SEL sVer = NSSelectorFromString(@"sdkVersion");
            if ([pxCls respondsToSelector:sVer]) {
                NSString *(*fnVer)(id, SEL) = (NSString *(*)(id, SEL))[pxCls methodForSelector:sVer];
                pxInternal[@"sdkVersion"] = fnVer(pxCls, sVer) ?: @"";
            }
            SEL sVid = NSSelectorFromString(@"vidForAppId:");
            if ([pxCls respondsToSelector:sVid]) {
                NSString *(*fnVid)(id, SEL, NSString *) = (NSString *(*)(id, SEL, NSString *))[pxCls methodForSelector:sVid];
                NSString *v = fnVid(pxCls, sVid, @"PXUArm9B04");
                if (!v.length) v = fnVid(pxCls, sVid, nil);
                pxInternal[@"vid"] = v ?: @"";
            }
            SEL sHdr = NSSelectorFromString(@"headersForURLRequestForAppId:");
            if ([pxCls respondsToSelector:sHdr]) {
                NSDictionary *(*fnHdr)(id, SEL, NSString *) = (NSDictionary *(*)(id, SEL, NSString *))[pxCls methodForSelector:sHdr];
                NSDictionary *h = fnHdr(pxCls, sHdr, @"PXUArm9B04");
                if (!h.count) h = fnHdr(pxCls, sHdr, nil);
                pxInternal[@"headers"] = h ?: @{};
            }
        }
        NSUserDefaults *pxUd = [[NSUserDefaults alloc] initWithSuiteName:@"com.perimeterx.mobile_sdk.PXUArm9B04"];
        if (pxUd) {
            NSDictionary *rep = [pxUd dictionaryRepresentation];
            NSMutableDictionary *pxStore = [NSMutableDictionary dictionary];
            for (NSString *k in rep) {
                if ([k rangeOfString:@"px" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                    [k rangeOfString:@"vid" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                    [k rangeOfString:@"token" options:NSCaseInsensitiveSearch].location != NSNotFound) {
                    id val = rep[k];
                    NSString *desc = [val description] ?: @"";
                    pxStore[k] = desc.length > 160 ? [desc substringToIndex:160] : desc;
                }
            }
            pxInternal[@"storage"] = pxStore;
        }
    } @catch (NSException *ex) {
        pxInternal[@"err"] = ex.reason ?: @"px_ex";
    }

    // --- 2. FraudForce internal methods & full cleartext signal aggregator ---
    id ff_cofo02 = [NSNull null], ff_dbg = [NSNull null], ff_dylibs = [NSNull null];
    NSMutableDictionary *ffChecks = [NSMutableDictionary dictionary];
    NSDictionary *ffCollectedSignals = @{};
    NSDictionary *ffScreenDict = @{};
    @try {
        Class ffm14 = objc_getClass("FFMClassOneFour");
        if (ffm14) {
            id inst = [[ffm14 alloc] init];
            if (inst) {
                SEL s02 = NSSelectorFromString(@"cofoSymbolZeroTwo");
                if ([inst respondsToSelector:s02]) {
                    uint64_t (*fn02)(id, SEL) = (uint64_t (*)(id, SEL))[inst methodForSelector:s02];
                    uint64_t v02 = fn02(inst, s02);
                    ff_cofo02 = @(v02);
                    ffChecks[@"cofoSymbolZeroTwo_mask"] = @(v02);
                }
                NSArray<NSString *> *boolSels = @[
                    @"cofoSymbolZeroOne", @"cofoSymbolZeroThree", @"cofoSymbolZeroFour",
                    @"cofoSymbolZeroNine", @"cofoSymbolOneNine", @"cofoSymbolTwoZero",
                    @"cofoSymbolTwoOne", @"cofoSymbolTwoTwo", @"cofoSymbolTwoThree"
                ];
                for (NSString *sn in boolSels) {
                    SEL bs = NSSelectorFromString(sn);
                    if ([inst respondsToSelector:bs]) {
                        BOOL (*fnB)(id, SEL) = (BOOL (*)(id, SEL))[inst methodForSelector:bs];
                        BOOL bv = fnB(inst, bs);
                        ffChecks[sn] = @(bv ? 1 : 0);
                        if ([sn isEqualToString:@"cofoSymbolZeroFour"]) ff_dbg = @(bv ? 1 : 0);
                        if ([sn isEqualToString:@"cofoSymbolTwoTwo"]) ff_dylibs = @(bv ? 1 : 0);
                    }
                }
            }
        }
        if (ff_base && is25122 && (ff_dbg == [NSNull null] || ff_dylibs == [NSNull null])) {
            int (*fn_dbg)(void) = (int (*)(void))(ff_base + 0x12b78);
            ff_dbg = @(fn_dbg());
            int (*fn_dy)(id, SEL) = (int (*)(id, SEL))(ff_base + 0x12960);
            if (ffm14) {
                id inst = [[ffm14 alloc] init];
                ff_dylibs = @(fn_dy(inst, NSSelectorFromString(@"cofoSymbolOneEight")));
            }
        }
        Class ffm15 = objc_getClass("FFMClassOneFive");
        if (ffm15) {
            id inst15 = [[ffm15 alloc] init];
            SEL sScr = NSSelectorFromString(@"cofiSymbolZeroSix");
            if (inst15 && [inst15 respondsToSelector:sScr]) {
                NSDictionary *(*fnScr)(id, SEL) = (NSDictionary *(*)(id, SEL))[inst15 methodForSelector:sScr];
                ffScreenDict = fnScr(inst15, sScr) ?: @{};
            }
        }
        Class ffm01 = objc_getClass("FFMClassZeroOne");
        SEL sAgg = NSSelectorFromString(@"czoSymbolZeroOne");
        if (ffm01 && [ffm01 respondsToSelector:sAgg]) {
            id (*fnAgg)(id, SEL) = (id (*)(id, SEL))[ffm01 methodForSelector:sAgg];
            id snapObj = fnAgg(ffm01, sAgg);
            SEL sDict = NSSelectorFromString(@"czoSymbolZeroSix");
            if (snapObj && [snapObj respondsToSelector:sDict]) {
                NSDictionary *(*fnDict)(id, SEL) = (NSDictionary *(*)(id, SEL))[snapObj methodForSelector:sDict];
                NSDictionary *rawSig = fnDict(snapObj, sDict);
                if ([rawSig isKindOfClass:[NSDictionary class]]) {
                    ffCollectedSignals = rawSig;
                }
            }
        }
    } @catch (NSException *ex) {
        ffChecks[@"err"] = ex.reason ?: @"ff_ex";
    }

    NSString *ff_bb = @"";
    Class ffCls = objc_getClass("FraudForce");
    if (ffCls && [ffCls respondsToSelector:@selector(blackbox)]) {
        NSString *(*fnBB)(id, SEL) = (NSString *(*)(id, SEL))[ffCls methodForSelector:@selector(blackbox)];
        ff_bb = fnBB(ffCls, @selector(blackbox)) ?: @"";
    }

    // --- 3. ThreatMetrix internal methods & collectors ---
    NSString *tmx_spx = @"";
    if (tmx_base && is25122) {
        NSString *(*fn_spx)(void) = (NSString *(*)(void))(tmx_base + 0x7d960);
        NSString *r = fn_spx();
        if (r) tmx_spx = r;
    }

    NSMutableDictionary *tmxInternal = [NSMutableDictionary dictionary];
    BOOL tmx_triggered = NO;
    @try {
        Class tmxCls = objc_getClass("TMXProfiling");
        if (tmxCls && [tmxCls respondsToSelector:@selector(sharedInstance)]) {
            id (*fnShared)(id, SEL) = (id (*)(id, SEL))[tmxCls methodForSelector:@selector(sharedInstance)];
            id tmxInst = fnShared(tmxCls, @selector(sharedInstance));
            if (tmxInst) {
                SEL sVer = NSSelectorFromString(@"version");
                if ([tmxInst respondsToSelector:sVer]) {
                    NSString *(*fnV)(id, SEL) = (NSString *(*)(id, SEL))[tmxInst methodForSelector:sVer];
                    tmxInternal[@"version"] = fnV(tmxInst, sVer) ?: @"";
                }
                SEL profSel = @selector(profileDeviceUsing:callbackBlock:);
                if ([tmxInst respondsToSelector:profSel]) {
                    tmx_triggered = YES;
                    void (*fn_prof)(id, SEL, NSDictionary *, id) = (void (*)(id, SEL, NSDictionary *, id))[tmxInst methodForSelector:profSel];
                    fn_prof(tmxInst, profSel, @{@"session_id": @"wmprobe-direct-check"}, ^(NSDictionary *res) {
                        probe_log(@"tmx_direct_callback", @{@"tag": tag ?: @"", @"result": res ?: @{}});
                    });
                }
            }
        }
        Class tmxNetCls = objc_getClass("dFtnkuiYNWWqYOKfGfjBbfhGRJ");
        SEL sNet = NSSelectorFromString(@"qEAPxHfrZIqtHR");
        if (tmxNetCls && [tmxNetCls respondsToSelector:sNet]) {
            id (*fnNet)(id, SEL) = (id (*)(id, SEL))[tmxNetCls methodForSelector:sNet];
            id netInfo = fnNet(tmxNetCls, sNet);
            if (netInfo) tmxInternal[@"network_ifaces"] = json_safe(netInfo);
        }
        Class tmxScrCls = objc_getClass("iUIoedQjEMHkgQxFdauAohTiT");
        if (tmxScrCls) {
            id scr = [[tmxScrCls alloc] init];
            if (scr) {
                NSMutableDictionary *sd = [NSMutableDictionary dictionary];
                for (NSString *k in @[@"width", @"height", @"widthInPixel", @"heightInPixel", @"nativeBoundX", @"nativeBoundY", @"pixelsPerInch", @"orientation"]) {
                    @try {
                        id v = [scr valueForKey:k];
                        if (v) sd[k] = v;
                    } @catch (NSException *e) { (void)e; }
                }
                tmxInternal[@"screen"] = sd;
            }
        }
    } @catch (NSException *ex) {
        tmxInternal[@"err"] = ex.reason ?: @"tmx_ex";
    }

    // --- 4. Walmart internal app/device/network/GPS/Keychain/cookie signals ---
    NSMutableDictionary *wmInternal = [NSMutableDictionary dictionary];
    @try {
        g_in_probe = 1;
        UIDevice *dev = [UIDevice currentDevice];
        BOOL prevBat = dev.isBatteryMonitoringEnabled;
        if (!prevBat) dev.batteryMonitoringEnabled = YES;
        wmInternal[@"idfv"] = dev.identifierForVendor.UUIDString ?: @"";
        wmInternal[@"device_name"] = dev.name ?: @"";
        wmInternal[@"device_model"] = dev.model ?: @"";
        wmInternal[@"system_name"] = dev.systemName ?: @"";
        wmInternal[@"system_version"] = dev.systemVersion ?: @"";
        wmInternal[@"battery_level"] = @(dev.batteryLevel);
        wmInternal[@"battery_state"] = @(dev.batteryState);
        if (!prevBat) dev.batteryMonitoringEnabled = NO;

        struct utsname un;
        if (uname(&un) == 0) {
            wmInternal[@"hw_machine"] = @(un.machine);
            wmInternal[@"kern_release"] = @(un.release);
            wmInternal[@"kern_nodename"] = @(un.nodename);
        }
        char osv[64] = {0}; size_t osvLen = sizeof(osv) - 1;
        if (sysctlbyname("kern.osversion", osv, &osvLen, NULL, 0) == 0) wmInternal[@"os_build"] = @(osv);
        char hwm[64] = {0}; size_t hwmLen = sizeof(hwm) - 1;
        if (sysctlbyname("hw.model", hwm, &hwmLen, NULL, 0) == 0) wmInternal[@"hw_board"] = @(hwm);
        uint64_t memSz = 0; size_t memLen = sizeof(memSz);
        if (sysctlbyname("hw.memsize", &memSz, &memLen, NULL, 0) == 0) wmInternal[@"ram_bytes"] = @(memSz);

        NSDictionary *fsAttr = [[NSFileManager defaultManager] attributesOfFileSystemForPath:NSHomeDirectory() error:nil];
        if (fsAttr) {
            wmInternal[@"disk_total_cats"] = fsAttr[NSFileSystemSize] ?: @(0);
            wmInternal[@"disk_free_cafs"] = fsAttr[NSFileSystemFreeSize] ?: @(0);
        }

        UIScreen *scr = [UIScreen mainScreen];
        wmInternal[@"screen"] = @{
            @"bounds_w": @(scr.bounds.size.width),
            @"bounds_h": @(scr.bounds.size.height),
            @"native_w": @(scr.nativeBounds.size.width),
            @"native_h": @(scr.nativeBounds.size.height),
            @"scale": @(scr.scale),
            @"max_fps": @(scr.maximumFramesPerSecond),
            @"brightness": @(scr.brightness)
        };

        wmInternal[@"bundle_id"] = [[NSBundle mainBundle] bundleIdentifier] ?: @"";
        wmInternal[@"app_version"] = appVer;
        wmInternal[@"app_build"] = [[[NSBundle mainBundle] infoDictionary] objectForKey:@"CFBundleVersion"] ?: @"";
        wmInternal[@"locale"] = [[NSLocale currentLocale] localeIdentifier] ?: @"";
        wmInternal[@"preferred_languages"] = [NSLocale preferredLanguages] ?: @[];
        wmInternal[@"preferred_localizations"] = [[NSBundle mainBundle] preferredLocalizations] ?: @[];
        wmInternal[@"timezone"] = [[NSTimeZone localTimeZone] name] ?: @"";
        wmInternal[@"tz_offset_sec"] = @([[NSTimeZone localTimeZone] secondsFromGMT]);

        NSString *docDir = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        NSDictionary *docAttr = docDir ? [[NSFileManager defaultManager] attributesOfItemAtPath:docDir error:nil] : nil;
        NSDate *cDate = docAttr[NSFileCreationDate];
        if (cDate) {
            long long ms = (long long)([cDate timeIntervalSince1970] * 1000.0);
            long long fuzzy = (ms / 100000000LL) * 100000000LL;
            wmInternal[@"install_ms"] = @(ms);
            wmInternal[@"x_o_fuzzy_install_date"] = @(fuzzy);
        }

        // Network, Carrier, Proxy as seen inside Walmart process
        CTTelephonyNetworkInfo *ct = [[CTTelephonyNetworkInfo alloc] init];
        NSMutableDictionary *carriersOut = [NSMutableDictionary dictionary];
        NSDictionary<NSString *, CTCarrier *> *providers = ct.serviceSubscriberCellularProviders;
        for (NSString *k in providers) {
            CTCarrier *c = providers[k];
            carriersOut[k] = @{
                @"carrierName": c.carrierName ?: @"",
                @"mcc": c.mobileCountryCode ?: @"",
                @"mnc": c.mobileNetworkCode ?: @"",
                @"iso": c.isoCountryCode ?: @"",
                @"voip": @(c.allowsVOIP)
            };
        }
        wmInternal[@"carriers"] = carriersOut;
        wmInternal[@"radio_tech"] = ct.serviceCurrentRadioAccessTechnology ?: @{};

        NSDictionary *pxSettings = CFBridgingRelease(CFNetworkCopySystemProxySettings()) ?: @{};
        wmInternal[@"proxy_seen_by_app"] = @{
            @"HTTPEnable": pxSettings[@"HTTPEnable"] ?: @(0),
            @"HTTPProxy": pxSettings[@"HTTPProxy"] ?: @"",
            @"HTTPPort": pxSettings[@"HTTPPort"] ?: @(0),
            @"HTTPSEnable": pxSettings[@"HTTPSEnable"] ?: @(0),
            @"SOCKSEnable": pxSettings[@"SOCKSEnable"] ?: @(0)
        };

        // Location & ATT status without triggering permission prompt
        int locAuth = (int)[CLLocationManager authorizationStatus];
        NSMutableDictionary *locDict = [NSMutableDictionary dictionary];
        locDict[@"enabled"] = @([CLLocationManager locationServicesEnabled]);
        locDict[@"auth_status"] = @(locAuth);
        if (locAuth == 3 || locAuth == 4) {
            CLLocationManager *lm = [[CLLocationManager alloc] init];
            if ([lm respondsToSelector:@selector(accuracyAuthorization)]) {
                locDict[@"accuracy_auth"] = @((int)lm.accuracyAuthorization);
            }
            CLLocation *loc = lm.location;
            if (loc) {
                locDict[@"lat"] = @(loc.coordinate.latitude);
                locDict[@"lon"] = @(loc.coordinate.longitude);
                locDict[@"h_acc"] = @(loc.horizontalAccuracy);
                locDict[@"ts"] = @([loc.timestamp timeIntervalSince1970]);
            }
        }
        wmInternal[@"location"] = locDict;

        Class attCls = objc_getClass("ATTrackingManager");
        SEL sAtt = NSSelectorFromString(@"trackingAuthorizationStatus");
        if (attCls && [attCls respondsToSelector:sAtt]) {
            NSUInteger (*fnAtt)(id, SEL) = (NSUInteger (*)(id, SEL))[attCls methodForSelector:sAtt];
            wmInternal[@"att_status"] = @(fnAtt(attCls, sAtt));
        }

        // Key Walmart cookies (vtc / x-wm-vid, bstc, isoLoc, assortmentStoreId, xpm, ACID)
        NSMutableDictionary *cookieMap = [NSMutableDictionary dictionary];
        NSArray *allCookies = [[NSHTTPCookieStorage sharedHTTPCookieStorage] cookies] ?: @[];
        NSHTTPCookieStorage *grpCS = [[NSHTTPCookieStorage class] respondsToSelector:@selector(sharedCookieStorageForGroupContainerIdentifier:)]
            ? [NSHTTPCookieStorage sharedCookieStorageForGroupContainerIdentifier:@"group.walmart.extension"] : nil;
        if (grpCS.cookies.count) allCookies = [allCookies arrayByAddingObjectsFromArray:grpCS.cookies];
        NSArray *wantedCookies = @[@"vtc", @"bstc", @"svtc", @"sbstc", @"xpm", @"xpa", @"xptc", @"xpth", @"isoLoc", @"assortmentStoreId", @"hasLocData", @"ACID", @"hasACID"];
        for (NSHTTPCookie *c in allCookies) {
            if (c.name && [wantedCookies containsObject:c.name]) {
                cookieMap[c.name] = c.value ?: @"";
            }
        }
        wmInternal[@"cookies"] = cookieMap;

        // Keychain non-secret device IDs (deviceUID, tmx-bpxl_uuid_account)
        NSMutableDictionary *kcIds = [NSMutableDictionary dictionary];
        for (NSArray<NSString *> *pair in @[ @[@"deviceUID", @"deviceUID"], @[@"tmx-bpxl_uuid_service", @"tmx-bpxl_uuid_account"] ]) {
            NSDictionary *q = @{
                (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
                (__bridge id)kSecAttrService: pair[0],
                (__bridge id)kSecAttrAccount: pair[1],
                (__bridge id)kSecReturnData: @YES,
                (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne
            };
            CFTypeRef dRef = NULL;
            if (SecItemCopyMatching((__bridge CFDictionaryRef)q, &dRef) == errSecSuccess && dRef) {
                NSData *d = (__bridge_transfer NSData *)dRef;
                NSString *s = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
                if (s.length) kcIds[pair[1]] = s;
            }
        }
        wmInternal[@"keychain_ids"] = kcIds;

        // Selected Walmart NSUserDefaults device/session/store keys
        NSMutableDictionary *udMap = [NSMutableDictionary dictionary];
        NSDictionary *stdRep = [[NSUserDefaults standardUserDefaults] dictionaryRepresentation];
        for (NSString *k in stdRep) {
            NSString *kl = [k lowercaseString];
            if ([kl containsString:@"deviceid"] || [kl containsString:@"device_id"] ||
                [kl containsString:@"visitor"] || [kl containsString:@"vid"] ||
                [kl containsString:@"fuzzy"] || [kl containsString:@"storeid"] ||
                [kl containsString:@"postal"] || [kl containsString:@"zipcode"]) {
                id v = stdRep[k];
                if ([v isKindOfClass:[NSString class]] || [v isKindOfClass:[NSNumber class]]) {
                    NSString *vs = [v description];
                    if (vs.length <= 120) udMap[k] = v;
                }
            }
        }
        wmInternal[@"user_defaults"] = udMap;
        g_in_probe = 0;
    } @catch (NSException *ex) {
        g_in_probe = 0;
        wmInternal[@"err"] = ex.reason ?: @"wm_ex";
    }

    probe_log(@"direct_sdk_results", @{
        @"tag": tag ?: @"",
        @"wm_imgs": wm_imgs,
        @"wm_base": @(wm_base),
        @"px_base": @(px_base),
        @"ff_base": @(ff_base),
        @"tmx_base": @(tmx_base),
        @"bbs_base": @(bbs_base),
        @"hash_wm_text": wm_hash,
        @"hash_wm_size": @(wm_sz),
        @"hash_tmx_text": tmx_hash,
        @"hash_tmx_size": @(tmx_sz),
        @"hash_bbs_text": bbs_hash,
        @"hash_bbs_size": @(bbs_sz),
        @"hash_ff_text": ff_hash,
        @"hash_ff_size": @(ff_sz),
        @"hash_px_text": px_hash,
        @"hash_px_size": @(px_sz),
        @"px_sub_5A1DC": px5a1dc,
        @"ff_cofoSymbolZeroTwo": ff_cofo02,
        @"ff_debug_12b78": ff_dbg,
        @"ff_dylibs_12960": ff_dylibs,
        @"ff_blackbox_len": @(ff_bb.length),
        @"ff_blackbox_prefix": ff_bb.length > 24 ? [ff_bb substringToIndex:24] : ff_bb,
        @"tmx_spx_7d960": tmx_spx,
        @"tmx_profile_triggered": @(tmx_triggered)
    });

    NSDictionary *fullInternal = @{
        @"tag": tag ?: @"",
        @"ts": @((long long)([[NSDate date] timeIntervalSince1970] * 1000.0)),
        @"pid": @(getpid()),
        @"perimeterx_internal": pxInternal,
        @"fraudforce_checks": ffChecks,
        @"fraudforce_screen": ffScreenDict ?: @{},
        @"fraudforce_signals": ffCollectedSignals ?: @{},
        @"tmx_internal": tmxInternal,
        @"walmart_internal": wmInternal,
        @"hashes": @{
            @"wm": wm_hash ?: @"",
            @"px": px_hash ?: @"",
            @"ff": ff_hash ?: @"",
            @"tmx": tmx_hash ?: @"",
            @"bbs": bbs_hash ?: @""
        }
    };
    probe_log(@"internal_device_info", fullInternal);

    @try {
        NSDictionary *safeSnap = json_safe(fullInternal);
        NSData *snapData = [NSJSONSerialization dataWithJSONObject:safeSnap options:NSJSONWritingPrettyPrinted error:nil];
        if (snapData.length) {
            NSString *tmpSnap = [NSTemporaryDirectory() stringByAppendingPathComponent:@"wm_internal_snapshot.json"];
            [snapData writeToFile:tmpSnap atomically:YES];
            const char *gpaths[2] = {"/rootfs/private/var/tmp/wm_internal_snapshot.json", "/var/tmp/wm_internal_snapshot.json"};
            for (size_t gi = 0; gi < 2; gi++) {
                const char *gp = gpaths[gi];
                int fd = open(gp, O_WRONLY | O_CREAT | O_TRUNC, 0666);
                if (fd >= 0) {
                    (void)write(fd, snapData.bytes, snapData.length);
                    close(fd);
                    chmod(gp, 0666);
                }
            }
        }
    } @catch (NSException *ex) { (void)ex; }
}

static void send_hid_home_key(void) {
    static void *(*p_client_create)(CFAllocatorRef) = NULL;
    static void (*p_client_dispatch)(void *, void *) = NULL;
    static void *(*p_kb_event)(CFAllocatorRef, uint64_t, uint32_t, uint32_t, Boolean, uint32_t) = NULL;
    static void *s_client = NULL;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        void *h = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW);
        if (h) {
            p_client_create = (void *(*)(CFAllocatorRef))dlsym(h, "IOHIDEventSystemClientCreate");
            p_client_dispatch = (void (*)(void *, void *))dlsym(h, "IOHIDEventSystemClientDispatchEvent");
            p_kb_event = (void *(*)(CFAllocatorRef, uint64_t, uint32_t, uint32_t, Boolean, uint32_t))dlsym(h, "IOHIDEventCreateKeyboardEvent");
            if (p_client_create) s_client = p_client_create(kCFAllocatorDefault);
        }
    });
    if (!s_client || !p_client_dispatch || !p_kb_event) return;
    void *down = p_kb_event(kCFAllocatorDefault, mach_absolute_time(), 0x0C, 0x40, true, 0);
    if (down) {
        p_client_dispatch(s_client, down);
        CFRelease((CFTypeRef)down);
    }
    usleep(25000);
    void *up = p_kb_event(kCFAllocatorDefault, mach_absolute_time(), 0x0C, 0x40, false, 0);
    if (up) {
        p_client_dispatch(s_client, up);
        CFRelease((CFTypeRef)up);
    }
}

static void springboard_auto_unlock_once(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        send_hid_home_key();
        usleep(400000);
        send_hid_home_key();
    });
}

static NSArray<NSString *> *walmart_keychain_groups(void) {
    NSMutableArray *groups = [NSMutableArray array];
    typedef void *(*fn_SecTaskCreate)(CFAllocatorRef);
    typedef CFTypeRef (*fn_SecTaskCopyEnt)(void *, CFStringRef, CFErrorRef *);
    fn_SecTaskCreate pCreate = (fn_SecTaskCreate)dlsym(RTLD_DEFAULT, "SecTaskCreateFromSelf");
    fn_SecTaskCopyEnt pCopy = (fn_SecTaskCopyEnt)dlsym(RTLD_DEFAULT, "SecTaskCopyValueForEntitlement");
    if (pCreate && pCopy) {
        void *task = pCreate(kCFAllocatorDefault);
        if (task) {
            CFTypeRef v = pCopy(task, CFSTR("keychain-access-groups"), NULL);
            if (v && CFGetTypeID(v) == CFArrayGetTypeID()) {
                CFArrayRef arr = (CFArrayRef)v;
                for (CFIndex i = 0; i < CFArrayGetCount(arr); i++) {
                    CFStringRef s = (CFStringRef)CFArrayGetValueAtIndex(arr, i);
                    if (s && CFGetTypeID(s) == CFStringGetTypeID()) {
                        [groups addObject:(__bridge NSString *)s];
                    }
                }
            }
            if (v) CFRelease(v);
            CFRelease(task);
        }
    }
    return groups;
}

static NSString *kc_class_tag(id cls) {
    if ([cls isEqual:(__bridge id)kSecClassGenericPassword]) return @"genp";
    if ([cls isEqual:(__bridge id)kSecClassInternetPassword]) return @"inet";
    if ([cls isEqual:(__bridge id)kSecClassKey]) return @"keys";
    if ([cls isEqual:(__bridge id)kSecClassCertificate]) return @"cert";
    return @"";
}

static id kc_class_from_tag(NSString *tag) {
    if ([tag isEqualToString:@"genp"]) return (__bridge id)kSecClassGenericPassword;
    if ([tag isEqualToString:@"inet"]) return (__bridge id)kSecClassInternetPassword;
    if ([tag isEqualToString:@"keys"]) return (__bridge id)kSecClassKey;
    if ([tag isEqualToString:@"cert"]) return (__bridge id)kSecClassCertificate;
    return nil;
}

static NSArray *dump_cookie_store(NSHTTPCookieStorage *st) {
    NSMutableArray *out = [NSMutableArray array];
    if (!st) return out;
    for (NSHTTPCookie *c in [st.cookies copy] ?: @[]) {
        if (![c isKindOfClass:[NSHTTPCookie class]]) continue;
        NSMutableDictionary *row = [NSMutableDictionary dictionary];
        row[@"name"] = c.name ?: @"";
        row[@"domain"] = c.domain ?: @"";
        row[@"path"] = c.path ?: @"/";
        row[@"value"] = c.value ?: @"";
        NSDictionary *props = c.properties;
        if ([props isKindOfClass:[NSDictionary class]] && props.count) {
            NSMutableDictionary *safe = [NSMutableDictionary dictionary];
            for (id k in props) {
                if (![k isKindOfClass:[NSString class]]) continue;
                id v = props[k];
                if ([v isKindOfClass:[NSDate class]]) {
                    safe[k] = @([(NSDate *)v timeIntervalSince1970]);
                } else if ([v isKindOfClass:[NSString class]] || [v isKindOfClass:[NSNumber class]]) {
                    safe[k] = v;
                }
            }
            if (safe.count) row[@"properties"] = safe;
        }
        [out addObject:row];
    }
    return out;
}

static NSInteger restore_cookie_store(NSHTTPCookieStorage *st, NSArray *rows) {
    if (!st) return 0;
    for (NSHTTPCookie *old in [st.cookies copy] ?: @[]) {
        [st deleteCookie:old];
    }
    if (![rows isKindOfClass:[NSArray class]]) return 0;
    NSInteger count = 0;
    for (id raw in rows) {
        if (![raw isKindOfClass:[NSDictionary class]]) continue;
        NSDictionary *row = raw;
        NSHTTPCookie *c = nil;
        NSDictionary *props = row[@"properties"];
        if ([props isKindOfClass:[NSDictionary class]] && props.count) {
            NSMutableDictionary *pm = [NSMutableDictionary dictionary];
            for (id k in props) {
                if (![k isKindOfClass:[NSString class]]) continue;
                id v = props[k];
                if ([k isEqual:NSHTTPCookieExpires] && [v isKindOfClass:[NSNumber class]]) {
                    pm[k] = [NSDate dateWithTimeIntervalSince1970:[v doubleValue]];
                } else {
                    pm[k] = v;
                }
            }
            c = [NSHTTPCookie cookieWithProperties:pm];
        }
        if (!c) {
            NSMutableDictionary *m = [NSMutableDictionary dictionary];
            m[NSHTTPCookieName] = row[@"name"] ?: @"";
            m[NSHTTPCookieDomain] = row[@"domain"] ?: @"";
            m[NSHTTPCookiePath] = row[@"path"] ?: @"/";
            m[NSHTTPCookieValue] = row[@"value"] ?: @"";
            c = [NSHTTPCookie cookieWithProperties:m];
        }
        if (c) {
            [st setCookie:c];
            count++;
        }
    }
    return count;
}

static NSDictionary *perform_keychain_wipe_internal(void) {
    NSArray<NSString *> *groups = walmart_keychain_groups();
    NSArray *classes = @[
        (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecClassInternetPassword,
        (__bridge id)kSecClassKey,
        (__bridge id)kSecClassCertificate,
        (__bridge id)kSecClassIdentity
    ];
    NSArray *syncs = @[ [NSNull null], @YES, @NO ];
    NSInteger deleted = 0, left = 0;
    NSMutableArray *targets = [NSMutableArray arrayWithObject:@""];
    [targets addObjectsFromArray:groups];

    for (NSString *g in targets) {
        for (id cls in classes) {
            for (id syn in syncs) {
                NSMutableDictionary *q = [@{ (__bridge id)kSecClass: cls } mutableCopy];
                if (g.length) q[(__bridge id)kSecAttrAccessGroup] = g;
                if (syn != [NSNull null]) q[(__bridge id)kSecAttrSynchronizable] = syn;
                if (SecItemDelete((__bridge CFDictionaryRef)q) == errSecSuccess) deleted++;
            }
        }
    }
    for (NSString *g in targets) {
        for (id cls in classes) {
            for (id syn in syncs) {
                NSMutableDictionary *chk = [@{
                    (__bridge id)kSecClass: cls,
                    (__bridge id)kSecReturnAttributes: @YES,
                    (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitAll
                } mutableCopy];
                if (g.length) chk[(__bridge id)kSecAttrAccessGroup] = g;
                if (syn != [NSNull null]) chk[(__bridge id)kSecAttrSynchronizable] = syn;
                CFTypeRef after = NULL;
                if (SecItemCopyMatching((__bridge CFDictionaryRef)chk, &after) == errSecSuccess && after) {
                    if (CFGetTypeID(after) == CFArrayGetTypeID()) left += CFArrayGetCount((CFArrayRef)after);
                    else left += 1;
                    CFRelease(after);
                }
            }
        }
    }
    return @{ @"groups": groups, @"deleted_queries": @(deleted), @"left": @(left) };
}

static void snapshot_walmart_state_if_requested(void) {
    NSString *flag = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kc_snapshot_flag"];
    if (![[NSFileManager defaultManager] fileExistsAtPath:flag]) return;
    [[NSFileManager defaultManager] removeItemAtPath:flag error:nil];

    NSArray<NSString *> *groups = walmart_keychain_groups();
    NSArray *classes = @[
        (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecClassInternetPassword,
        (__bridge id)kSecClassKey,
        (__bridge id)kSecClassCertificate
    ];
    NSArray *syncs = @[ [NSNull null], @YES, @NO ];
    NSMutableArray *targets = [NSMutableArray arrayWithObject:@""];
    [targets addObjectsFromArray:groups];

    NSMutableArray *itemsOut = [NSMutableArray array];
    NSMutableSet *seen = [NSMutableSet set];

    for (id cls in classes) {
        NSString *cname = kc_class_tag(cls);
        for (id syn in syncs) {
            for (NSString *g in targets) {
                NSMutableDictionary *q = [@{
                    (__bridge id)kSecClass: cls,
                    (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitAll,
                    (__bridge id)kSecReturnAttributes: @YES,
                    (__bridge id)kSecReturnData: @YES
                } mutableCopy];
                if (syn != [NSNull null]) q[(__bridge id)kSecAttrSynchronizable] = syn;
                if (g.length) q[(__bridge id)kSecAttrAccessGroup] = g;

                CFTypeRef res = NULL;
                OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)q, &res);
                if (st != errSecSuccess || !res) continue;
                NSArray *arr = (CFGetTypeID(res) == CFArrayGetTypeID())
                             ? (__bridge NSArray *)res
                             : @[ (__bridge id)res ];

                for (id rawItem in arr) {
                    if (![rawItem isKindOfClass:[NSDictionary class]]) continue;
                    NSDictionary *item = rawItem;
                    NSString *ag = [item[(__bridge id)kSecAttrAccessGroup] isKindOfClass:[NSString class]] ? item[(__bridge id)kSecAttrAccessGroup] : @"";
                    NSString *svc = [item[(__bridge id)kSecAttrService] isKindOfClass:[NSString class]] ? item[(__bridge id)kSecAttrService] : @"";
                    NSString *acct = [item[(__bridge id)kSecAttrAccount] isKindOfClass:[NSString class]] ? item[(__bridge id)kSecAttrAccount] : @"";
                    NSString *srv = [item[(__bridge id)kSecAttrServer] isKindOfClass:[NSString class]] ? item[(__bridge id)kSecAttrServer] : @"";
                    NSString *lbl = [item[(__bridge id)kSecAttrLabel] isKindOfClass:[NSString class]] ? item[(__bridge id)kSecAttrLabel] : @"";

                    NSString *tagB64 = @"";
                    id appTag = item[(__bridge id)kSecAttrApplicationTag];
                    if ([appTag isKindOfClass:[NSData class]]) tagB64 = [(NSData *)appTag base64EncodedStringWithOptions:0];
                    else if ([appTag isKindOfClass:[NSString class]]) tagB64 = [[(NSString *)appTag dataUsingEncoding:NSUTF8StringEncoding] base64EncodedStringWithOptions:0] ?: @"";

                    NSString *appLblB64 = @"";
                    id appLbl = item[(__bridge id)kSecAttrApplicationLabel];
                    if ([appLbl isKindOfClass:[NSData class]]) appLblB64 = [(NSData *)appLbl base64EncodedStringWithOptions:0];

                    NSData *val = [item[(__bridge id)kSecValueData] isKindOfClass:[NSData class]] ? item[(__bridge id)kSecValueData] : nil;
                    NSString *valB64 = val ? [val base64EncodedStringWithOptions:0] : @"";

                    NSString *dedup = [NSString stringWithFormat:@"%@|%@|%@|%@|%@|%@|%@|%@|%@",
                                       cname, ag, svc, acct, srv, lbl, tagB64, appLblB64, valB64];
                    if ([seen containsObject:dedup]) continue;
                    [seen addObject:dedup];

                    NSMutableDictionary *row = [NSMutableDictionary dictionary];
                    row[@"class"] = cname;
                    if (ag.length) row[@"group"] = ag;
                    if (svc.length) row[@"service"] = svc;
                    if (acct.length) row[@"account"] = acct;
                    if (srv.length) row[@"server"] = srv;
                    if (lbl.length) row[@"label"] = lbl;
                    if (tagB64.length) row[@"app_tag_b64"] = tagB64;
                    if (appLblB64.length) row[@"app_label_b64"] = appLblB64;

                    id gen = item[(__bridge id)kSecAttrGeneric];
                    if ([gen isKindOfClass:[NSData class]]) row[@"generic_b64"] = [(NSData *)gen base64EncodedStringWithOptions:0];
                    if ([item[(__bridge id)kSecAttrProtocol] isKindOfClass:[NSString class]] || [item[(__bridge id)kSecAttrProtocol] isKindOfClass:[NSNumber class]])
                        row[@"protocol"] = item[(__bridge id)kSecAttrProtocol];
                    if ([item[(__bridge id)kSecAttrPort] isKindOfClass:[NSNumber class]])
                        row[@"port"] = item[(__bridge id)kSecAttrPort];
                    if ([item[(__bridge id)kSecAttrPath] isKindOfClass:[NSString class]])
                        row[@"path"] = item[(__bridge id)kSecAttrPath];
                    if ([item[(__bridge id)kSecAttrDescription] isKindOfClass:[NSString class]])
                        row[@"desc"] = item[(__bridge id)kSecAttrDescription];
                    if ([item[(__bridge id)kSecAttrAccessible] isKindOfClass:[NSString class]])
                        row[@"accessible"] = item[(__bridge id)kSecAttrAccessible];
                    if ([item[(__bridge id)kSecAttrSynchronizable] isKindOfClass:[NSNumber class]])
                        row[@"sync"] = item[(__bridge id)kSecAttrSynchronizable];
                    if (item[(__bridge id)kSecAttrKeyType])
                        row[@"key_type"] = [NSString stringWithFormat:@"%@", item[(__bridge id)kSecAttrKeyType]];
                    if (item[(__bridge id)kSecAttrKeyClass])
                        row[@"key_class"] = [NSString stringWithFormat:@"%@", item[(__bridge id)kSecAttrKeyClass]];
                    if ([item[(__bridge id)kSecAttrKeySizeInBits] isKindOfClass:[NSNumber class]])
                        row[@"key_size"] = item[(__bridge id)kSecAttrKeySizeInBits];
                    if ([item[(__bridge id)kSecAttrIsPermanent] isKindOfClass:[NSNumber class]])
                        row[@"perm"] = item[(__bridge id)kSecAttrIsPermanent];
                    if (valB64.length) {
                        row[@"value_b64"] = valB64;
                        row[@"value_len"] = @(val.length);
                    }
                    [itemsOut addObject:row];
                }
                CFRelease(res);
            }
        }
    }

    NSArray *stdCookies = dump_cookie_store([NSHTTPCookieStorage sharedHTTPCookieStorage]);
    NSHTTPCookieStorage *grpStore = [[NSHTTPCookieStorage class] respondsToSelector:@selector(sharedCookieStorageForGroupContainerIdentifier:)]
        ? [NSHTTPCookieStorage sharedCookieStorageForGroupContainerIdentifier:@"group.walmart.extension"]
        : nil;
    NSArray *grpCookies = dump_cookie_store(grpStore);

    NSDictionary *snap = @{
        @"version": @1,
        @"ts": @((long long)([[NSDate date] timeIntervalSince1970] * 1000.0)),
        @"groups": groups,
        @"keychain": itemsOut,
        @"cookies": stdCookies,
        @"group_cookies": grpCookies
    };
    NSData *json = [NSJSONSerialization dataWithJSONObject:snap options:NSJSONWritingPrettyPrinted error:nil];
    NSString *outPath = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kc_snapshot.json"];
    BOOL ok = json ? [json writeToFile:outPath atomically:YES] : NO;
    probe_log(@"keychain_snapshotted", @{
        @"ok": @(ok),
        @"path": outPath ?: @"",
        @"items": @(itemsOut.count),
        @"cookies": @(stdCookies.count),
        @"group_cookies": @(grpCookies.count)
    });
}

static void restore_walmart_state_if_requested(void) {
    NSString *inPath = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kc_restore.json"];
    if (![[NSFileManager defaultManager] fileExistsAtPath:inPath]) return;
    NSData *raw = [NSData dataWithContentsOfFile:inPath];
    [[NSFileManager defaultManager] removeItemAtPath:inPath error:nil];
    if (!raw.length) return;

    NSDictionary *snap = [NSJSONSerialization JSONObjectWithData:raw options:0 error:nil];
    if (![snap isKindOfClass:[NSDictionary class]]) return;

    perform_keychain_wipe_internal();

    NSArray *rows = [snap[@"keychain"] isKindOfClass:[NSArray class]] ? snap[@"keychain"] : @[];
    NSInteger added = 0, replaced = 0, failed = 0;
    NSMutableArray *errs = [NSMutableArray array];

    for (id rawRow in rows) {
        if (![rawRow isKindOfClass:[NSDictionary class]]) continue;
        NSDictionary *row = rawRow;
        id cls = kc_class_from_tag(row[@"class"] ?: @"");
        if (!cls) { failed++; continue; }

        // Secure Enclave / hardware-backed kSecClassKey entries (e.g. TM_SID_hardware_key,
        // FF_SEC_KEY) cannot export raw key bytes. Re-adding metadata without value_b64 creates
        // a broken row whose SecItemCopyMatching(kSecReturnRef) returns NULL and crashes
        // TMXProfiling in CFRetain(NULL). Skip kSecClassKey entries when value_b64 is absent
        // (and skip orphaned public keys whose Secure Enclave private half was not exportable)
        // so the SDK regenerates a valid hardware keypair on launch.
        if ([cls isEqual:(__bridge id)kSecClassKey]) {
            NSString *vb = row[@"value_b64"];
            NSString *kc = [row[@"key_class"] isKindOfClass:[NSString class]] ? row[@"key_class"] : @"";
            if (![vb isKindOfClass:[NSString class]] || vb.length == 0 || [kc isEqualToString:@"0"]) {
                continue;
            }
        }

        NSMutableDictionary *add = [@{ (__bridge id)kSecClass: cls } mutableCopy];
        NSMutableDictionary *ident = [@{ (__bridge id)kSecClass: cls } mutableCopy];

        if ([row[@"group"] isKindOfClass:[NSString class]] && [row[@"group"] length]) {
            add[(__bridge id)kSecAttrAccessGroup] = row[@"group"];
            ident[(__bridge id)kSecAttrAccessGroup] = row[@"group"];
        }
        if ([row[@"service"] isKindOfClass:[NSString class]]) {
            add[(__bridge id)kSecAttrService] = row[@"service"];
            ident[(__bridge id)kSecAttrService] = row[@"service"];
        }
        if ([row[@"account"] isKindOfClass:[NSString class]]) {
            add[(__bridge id)kSecAttrAccount] = row[@"account"];
            ident[(__bridge id)kSecAttrAccount] = row[@"account"];
        }
        if ([row[@"server"] isKindOfClass:[NSString class]]) {
            add[(__bridge id)kSecAttrServer] = row[@"server"];
            ident[(__bridge id)kSecAttrServer] = row[@"server"];
        }
        if ([row[@"protocol"] isKindOfClass:[NSString class]] || [row[@"protocol"] isKindOfClass:[NSNumber class]])
            add[(__bridge id)kSecAttrProtocol] = row[@"protocol"];
        if ([row[@"port"] isKindOfClass:[NSNumber class]])
            add[(__bridge id)kSecAttrPort] = row[@"port"];
        if ([row[@"path"] isKindOfClass:[NSString class]])
            add[(__bridge id)kSecAttrPath] = row[@"path"];
        if ([row[@"label"] isKindOfClass:[NSString class]])
            add[(__bridge id)kSecAttrLabel] = row[@"label"];
        if ([row[@"desc"] isKindOfClass:[NSString class]])
            add[(__bridge id)kSecAttrDescription] = row[@"desc"];
        if ([row[@"accessible"] isKindOfClass:[NSString class]] && [row[@"accessible"] length])
            add[(__bridge id)kSecAttrAccessible] = row[@"accessible"];
        if ([row[@"sync"] isKindOfClass:[NSNumber class]]) {
            add[(__bridge id)kSecAttrSynchronizable] = row[@"sync"];
            ident[(__bridge id)kSecAttrSynchronizable] = row[@"sync"];
        }
        if ([row[@"generic_b64"] isKindOfClass:[NSString class]]) {
            NSData *gd = [[NSData alloc] initWithBase64EncodedString:row[@"generic_b64"] options:0];
            if (gd) add[(__bridge id)kSecAttrGeneric] = gd;
        }
        if ([row[@"app_tag_b64"] isKindOfClass:[NSString class]]) {
            NSData *td = [[NSData alloc] initWithBase64EncodedString:row[@"app_tag_b64"] options:0];
            if (td) {
                add[(__bridge id)kSecAttrApplicationTag] = td;
                ident[(__bridge id)kSecAttrApplicationTag] = td;
            }
        }
        if ([row[@"app_label_b64"] isKindOfClass:[NSString class]]) {
            NSData *ld = [[NSData alloc] initWithBase64EncodedString:row[@"app_label_b64"] options:0];
            if (ld) {
                add[(__bridge id)kSecAttrApplicationLabel] = ld;
                ident[(__bridge id)kSecAttrApplicationLabel] = ld;
            }
        }
        if ([row[@"key_type"] isKindOfClass:[NSString class]] && [row[@"key_type"] length])
            add[(__bridge id)kSecAttrKeyType] = row[@"key_type"];
        if ([row[@"key_class"] isKindOfClass:[NSString class]] && [row[@"key_class"] length])
            add[(__bridge id)kSecAttrKeyClass] = row[@"key_class"];
        if ([row[@"key_size"] isKindOfClass:[NSNumber class]])
            add[(__bridge id)kSecAttrKeySizeInBits] = row[@"key_size"];
        if ([row[@"perm"] isKindOfClass:[NSNumber class]])
            add[(__bridge id)kSecAttrIsPermanent] = row[@"perm"];
        if ([row[@"value_b64"] isKindOfClass:[NSString class]]) {
            NSData *vd = [[NSData alloc] initWithBase64EncodedString:row[@"value_b64"] options:0];
            if (vd) add[(__bridge id)kSecValueData] = vd;
        }

        OSStatus st = SecItemAdd((__bridge CFDictionaryRef)add, NULL);
        if (st == errSecDuplicateItem) {
            SecItemDelete((__bridge CFDictionaryRef)ident);
            st = SecItemAdd((__bridge CFDictionaryRef)add, NULL);
            if (st == errSecSuccess) { replaced++; continue; }
        }
        if (st == errSecSuccess) added++;
        else {
            failed++;
            if (errs.count < 20) [errs addObject:[NSString stringWithFormat:@"%@/%@=%d", row[@"class"] ?: @"?", row[@"service"] ?: (row[@"account"] ?: @"key"), (int)st]];
        }
    }

    NSInteger stdRestored = restore_cookie_store([NSHTTPCookieStorage sharedHTTPCookieStorage], snap[@"cookies"]);
    NSHTTPCookieStorage *grpStore = [[NSHTTPCookieStorage class] respondsToSelector:@selector(sharedCookieStorageForGroupContainerIdentifier:)]
        ? [NSHTTPCookieStorage sharedCookieStorageForGroupContainerIdentifier:@"group.walmart.extension"]
        : nil;
    NSInteger grpRestored = restore_cookie_store(grpStore, snap[@"group_cookies"]);

    probe_log(@"keychain_restored", @{
        @"added": @(added),
        @"replaced": @(replaced),
        @"failed": @(failed),
        @"cookies": @(stdRestored),
        @"group_cookies": @(grpRestored),
        @"errs": errs
    });
}

static void wipe_walmart_keychain_if_requested(void) {
    NSString *flag = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kc_reset_flag"];
    if (![[NSFileManager defaultManager] fileExistsAtPath:flag]) return;
    [[NSFileManager defaultManager] removeItemAtPath:flag error:nil];

    NSDictionary *res = perform_keychain_wipe_internal();

    NSHTTPCookieStorage *cs = [NSHTTPCookieStorage sharedHTTPCookieStorage];
    for (NSHTTPCookie *c in [cs.cookies copy]) [cs deleteCookie:c];
    NSHTTPCookieStorage *gcs = [[NSHTTPCookieStorage class] respondsToSelector:@selector(sharedCookieStorageForGroupContainerIdentifier:)]
        ? [NSHTTPCookieStorage sharedCookieStorageForGroupContainerIdentifier:@"group.walmart.extension"]
        : nil;
    if (gcs) {
        for (NSHTTPCookie *c in [gcs.cookies copy]) [gcs deleteCookie:c];
    }
    [[NSURLCache sharedURLCache] removeAllCachedResponses];

    probe_log(@"keychain_wiped", res);
}

static void crash_sig_handler(int sig, siginfo_t *info, void *uap) {
    void *frames[16];
    int n = backtrace(frames, 16);
    NSMutableArray *bt = [NSMutableArray array];
    for (int i = 0; i < n; i++) {
        Dl_info di;
        if (dladdr(frames[i], &di) && di.dli_fname && di.dli_fbase) {
            const char *bn = strrchr(di.dli_fname, '/');
            bn = bn ? bn + 1 : di.dli_fname;
            uintptr_t off = (uintptr_t)frames[i] - (uintptr_t)di.dli_fbase;
            [bt addObject:[NSString stringWithFormat:@"%s+0x%llx(%s)", bn, (unsigned long long)off, di.dli_sname ?: "?"]];
        } else {
            [bt addObject:[NSString stringWithFormat:@"%p", frames[i]]];
        }
    }
    ucontext_t *uc = (ucontext_t *)uap;
    NSMutableDictionary *regs = [NSMutableDictionary dictionary];
    if (uc && uc->uc_mcontext) {
        regs[@"x0"] = [NSString stringWithFormat:@"0x%llx", (unsigned long long)uc->uc_mcontext->__ss.__x[0]];
        regs[@"x1"] = [NSString stringWithFormat:@"0x%llx", (unsigned long long)uc->uc_mcontext->__ss.__x[1]];
        regs[@"x2"] = [NSString stringWithFormat:@"0x%llx", (unsigned long long)uc->uc_mcontext->__ss.__x[2]];
        regs[@"x8"] = [NSString stringWithFormat:@"0x%llx", (unsigned long long)uc->uc_mcontext->__ss.__x[8]];
        regs[@"pc"] = [NSString stringWithFormat:@"0x%llx", (unsigned long long)arm_thread_state64_get_pc(uc->uc_mcontext->__ss)];
        regs[@"lr"] = [NSString stringWithFormat:@"0x%llx", (unsigned long long)arm_thread_state64_get_lr(uc->uc_mcontext->__ss)];
    }
    probe_log(@"crash_signal", @{
        @"sig": @(sig),
        @"code": @(info ? info->si_code : 0),
        @"addr": info ? [NSString stringWithFormat:@"%p", info->si_addr] : @"0x0",
        @"regs": regs,
        @"bt": bt
    });
    signal(sig, SIG_DFL);
    raise(sig);
}

static void on_uncaught_ex(NSException *ex) {
    probe_log(@"crash_exception", @{
        @"name": ex.name ?: @"",
        @"reason": ex.reason ?: @"",
        @"bt": ex.callStackSymbols ?: @[]
    });
}

static void on_atexit_log(void) {
    probe_log(@"atexit", @{@"pid": @(getpid())});
}

static void install_crash_probes(void) {
    NSSetUncaughtExceptionHandler(&on_uncaught_ex);
    atexit(&on_atexit_log);
    int sigs[] = {SIGABRT, SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGSYS};
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = crash_sig_handler;
    sa.sa_flags = SA_SIGINFO;
    for (size_t i = 0; i < sizeof(sigs)/sizeof(sigs[0]); i++) {
        sigaction(sigs[i], &sa, NULL);
    }
}

%ctor {
    const char *prog = getprogname();
    if (prog && strcmp(prog, "SpringBoard") == 0) {
        springboard_auto_unlock_once();
        return;
    }

    snapshot_walmart_state_if_requested();
    restore_walmart_state_if_requested();
    wipe_walmart_keychain_if_requested();
    install_crash_probes();
    probe_log(@"init", @{@"pid": @(getpid()), @"tmp": NSTemporaryDirectory() ?: @""});

    MSHookFunction((void *)stat, (void *)hook_stat, (void **)&orig_stat);
    MSHookFunction((void *)lstat, (void *)hook_lstat, (void **)&orig_lstat);
    MSHookFunction((void *)access, (void *)hook_access, (void **)&orig_access);
    MSHookFunction((void *)fopen, (void *)hook_fopen, (void **)&orig_fopen);
    MSHookFunction((void *)bind, (void *)hook_bind, (void **)&orig_bind);
    MSHookFunction((void *)sysctl, (void *)hook_sysctl, (void **)&orig_sysctl);
    MSHookFunction((void *)sysctlbyname, (void *)hook_sysctlbyname, (void **)&orig_sysctlbyname);
    MSHookFunction((void *)uname, (void *)hook_uname, (void **)&orig_uname);
    MSHookFunction((void *)getifaddrs, (void *)hook_getifaddrs, (void **)&orig_getifaddrs);

    void *cf = dlopen("/System/Library/Frameworks/CFNetwork.framework/CFNetwork", RTLD_NOW);
    void *cfp = cf ? dlsym(cf, "CFNetworkCopySystemProxySettings") : dlsym(RTLD_DEFAULT, "CFNetworkCopySystemProxySettings");
    if (cfp) MSHookFunction(cfp, (void *)hook_CFNetworkCopySystemProxySettings, (void **)&orig_CFNetworkCopySystemProxySettings);
    void *cfpu = cf ? dlsym(cf, "CFNetworkCopyProxiesForURL") : dlsym(RTLD_DEFAULT, "CFNetworkCopyProxiesForURL");
    if (cfpu) MSHookFunction(cfpu, (void *)hook_CFNetworkCopyProxiesForURL, (void **)&orig_CFNetworkCopyProxiesForURL);
    void *sc = dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration", RTLD_NOW);
    void *scdp = sc ? dlsym(sc, "SCDynamicStoreCopyProxies") : dlsym(RTLD_DEFAULT, "SCDynamicStoreCopyProxies");
    if (scdp) MSHookFunction(scdp, (void *)hook_SCDynamicStoreCopyProxies, (void **)&orig_SCDynamicStoreCopyProxies);
    void *nw = dlopen("/System/Library/Frameworks/Network.framework/Network", RTLD_NOW);
    void *nwit = nw ? dlsym(nw, "nw_path_uses_interface_type") : dlsym(RTLD_DEFAULT, "nw_path_uses_interface_type");
    if (nwit) MSHookFunction(nwit, (void *)hook_nw_path_uses_interface_type, (void **)&orig_nw_path_uses_interface_type);

    Class fmCls = objc_getClass("NSFileManager");
    if (fmCls) {
        Method mf = class_getInstanceMethod(fmCls, @selector(fileExistsAtPath:));
        if (mf) orig_fileExists = (BOOL (*)(id, SEL, NSString *))method_setImplementation(mf, (IMP)hook_fileExists);
    }

    Class appCls = objc_getClass("UIApplication");
    if (appCls) {
        Method me = class_getInstanceMethod(appCls, @selector(sendEvent:));
        if (me) orig_sendEvent = (void (*)(id, SEL, UIEvent *))method_setImplementation(me, (IMP)hook_sendEvent);
    }

    Class cmCls = objc_getClass("CMMotionManager");
    if (cmCls) {
        Method mdm = class_getInstanceMethod(cmCls, @selector(startDeviceMotionUpdatesToQueue:withHandler:));
        if (mdm) orig_startDM = (void (*)(id, SEL, NSOperationQueue *, CMDeviceMotionHandler))method_setImplementation(mdm, (IMP)hook_startDM);
    }

    Class ffCls = objc_getClass("FraudForce");
    if (ffCls) {
        Method mbb = class_getClassMethod(ffCls, @selector(blackbox));
        if (mbb) orig_ff_blackbox = (NSString *(*)(id, SEL))method_setImplementation(mbb, (IMP)hook_ff_blackbox);
    }

    Class tmxCls = objc_getClass("TMXProfiling");
    if (tmxCls) {
        Method mt = class_getInstanceMethod(tmxCls, @selector(profileDeviceUsing:callbackBlock:));
        if (mt) orig_tmx_profile = (id (*)(id, SEL, NSDictionary *, id))method_setImplementation(mt, (IMP)hook_tmx_profile);
        Method mc = class_getInstanceMethod(tmxCls, @selector(configure:));
        if (mc) orig_tmx_configure = (void (*)(id, SEL, NSDictionary *))method_setImplementation(mc, (IMP)hook_tmx_configure);
    }

    [[NSNotificationCenter defaultCenter] addObserverForName:UITextFieldTextDidChangeNotification object:nil queue:nil usingBlock:^(NSNotification *n) {
        UITextField *tf = n.object;
        probe_log(@"text_input", @{
            @"cls": @"UITextField",
            @"len": @(tf.text.length),
            @"secure": @(tf.secureTextEntry),
            @"placeholder": tf.placeholder ?: @""
        });
    }];
    [[NSNotificationCenter defaultCenter] addObserverForName:UITextViewTextDidChangeNotification object:nil queue:nil usingBlock:^(NSNotification *n) {
        UITextView *tv = n.object;
        probe_log(@"text_input", @{@"cls": @"UITextView", @"len": @(tv.text.length)});
    }];

    int notifyTok = 0;
    notify_register_dispatch("com.wallmark.wmprobe.dump", &notifyTok, dispatch_get_main_queue(), ^(int t) {
        (void)t;
        invoke_app_sdk_checks(@"manual");
    });

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        invoke_app_sdk_checks(@"t5");
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(15 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        invoke_app_sdk_checks(@"t15");
    });
}
