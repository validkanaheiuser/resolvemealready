#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <CoreMotion/CoreMotion.h>
#import <CoreLocation/CoreLocation.h>
#import <WebKit/WebKit.h>
#import <Security/Security.h>
#import <mach-o/dyld.h>
#import <objc/runtime.h>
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

typedef void (*MSHookFunction_t)(void *sym, void *rep, void **orig);
static MSHookFunction_t g_MSHook = NULL;
static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_log_fd = -1;
static __thread int g_in_probe = 0;

static void probe_log(NSString *kind, NSDictionary *data) {
    if (!kind) return;
    NSDictionary *entry = @{
        @"kind": kind,
        @"ts": @((long long)([[NSDate date] timeIntervalSince1970] * 1000.0)),
        @"data": data ?: @{}
    };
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

static bool is_static_media_url(NSString *url) {
    if (!url.length) return true;
    NSString *low = url.lowercaseString;
    if ([low containsString:@"walmartimages.com"] &&
        ([low containsString:@".png"] || [low containsString:@".jpg"] ||
         [low containsString:@".jpeg"] || [low containsString:@".webp"] ||
         [low containsString:@".gif"])) {
        return true;
    }
    return false;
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
                @"url": url ? [(__bridge NSURL *)url absoluteString] : @"",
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

// --- NSURLSession FULL API Request + Response Capture ---
static void log_url_request(NSString *selName, NSURLRequest *req, NSData *extraBody) {
    if (!req || !req.URL) return;
    NSString *url = req.URL.absoluteString ?: @"";
    if (is_static_media_url(url)) return;

    NSData *body = extraBody ?: req.HTTPBody;
    NSString *bodyStr = @"";
    if (body.length > 0) {
        NSUInteger cap = body.length > 65536 ? 65536 : body.length;
        NSString *s = [[NSString alloc] initWithBytes:body.bytes length:cap encoding:NSUTF8StringEncoding];
        bodyStr = s ?: [NSString stringWithFormat:@"<binary len=%lu>", (unsigned long)body.length];
    }
    probe_log(@"net_req", @{
        @"sel": selName,
        @"method": req.HTTPMethod ?: @"GET",
        @"url": url,
        @"headers": req.allHTTPHeaderFields ?: @{},
        @"body_len": @(body.length),
        @"body": bodyStr
    });
}

static void log_url_response(NSString *url, NSURLResponse *resp, NSData *data, NSError *err) {
    if (!url.length || is_static_media_url(url)) return;
    NSInteger status = 0;
    NSDictionary *hdrs = @{};
    if ([resp isKindOfClass:[NSHTTPURLResponse class]]) {
        NSHTTPURLResponse *hr = (NSHTTPURLResponse *)resp;
        status = hr.statusCode;
        hdrs = hr.allHeaderFields ?: @{};
    }
    NSString *bodyStr = @"";
    if (data.length > 0) {
        NSUInteger cap = data.length > 16384 ? 16384 : data.length;
        NSString *s = [[NSString alloc] initWithBytes:data.bytes length:cap encoding:NSUTF8StringEncoding];
        bodyStr = s ?: [NSString stringWithFormat:@"<binary len=%lu>", (unsigned long)data.length];
    }
    probe_log(@"net_resp", @{
        @"url": url,
        @"status": @(status),
        @"error": err ? (err.localizedDescription ?: @"err") : @"",
        @"headers": hdrs,
        @"body_len": @(data.length),
        @"body": bodyStr
    });
}

typedef void (^NSDataTaskCH)(NSData * _Nullable data, NSURLResponse * _Nullable response, NSError * _Nullable error);

static id (*orig_dataTask)(id, SEL, NSURLRequest *) = NULL;
static id hook_dataTask(id self, SEL _cmd, NSURLRequest *req) {
    log_url_request(@"dataTaskWithRequest:", req, nil);
    return orig_dataTask(self, _cmd, req);
}

static id (*orig_dataTaskURL)(id, SEL, NSURL *) = NULL;
static id hook_dataTaskURL(id self, SEL _cmd, NSURL *url) {
    if (url) log_url_request(@"dataTaskWithURL:", [NSURLRequest requestWithURL:url], nil);
    return orig_dataTaskURL(self, _cmd, url);
}

static id (*orig_dataTaskCH)(id, SEL, NSURLRequest *, id) = NULL;
static id hook_dataTaskCH(id self, SEL _cmd, NSURLRequest *req, id ch) {
    log_url_request(@"dataTaskWithRequest:completionHandler:", req, nil);
    if (!ch || !req.URL || is_static_media_url(req.URL.absoluteString)) {
        return orig_dataTaskCH(self, _cmd, req, ch);
    }
    NSString *u = [req.URL.absoluteString copy];
    NSDataTaskCH origBlock = [ch copy];
    NSDataTaskCH wrapped = ^(NSData *data, NSURLResponse *resp, NSError *err) {
        log_url_response(u, resp, data, err);
        origBlock(data, resp, err);
    };
    return orig_dataTaskCH(self, _cmd, req, wrapped);
}

static id (*orig_uploadData)(id, SEL, NSURLRequest *, NSData *) = NULL;
static id hook_uploadData(id self, SEL _cmd, NSURLRequest *req, NSData *data) {
    log_url_request(@"uploadTaskWithRequest:fromData:", req, data);
    return orig_uploadData(self, _cmd, req, data);
}

static id (*orig_uploadDataCH)(id, SEL, NSURLRequest *, NSData *, id) = NULL;
static id hook_uploadDataCH(id self, SEL _cmd, NSURLRequest *req, NSData *data, id ch) {
    log_url_request(@"uploadTaskWithRequest:fromData:completionHandler:", req, data);
    if (!ch || !req.URL || is_static_media_url(req.URL.absoluteString)) {
        return orig_uploadDataCH(self, _cmd, req, data, ch);
    }
    NSString *u = [req.URL.absoluteString copy];
    NSDataTaskCH origBlock = [ch copy];
    NSDataTaskCH wrapped = ^(NSData *rdata, NSURLResponse *resp, NSError *err) {
        log_url_response(u, resp, rdata, err);
        origBlock(rdata, resp, err);
    };
    return orig_uploadDataCH(self, _cmd, req, data, wrapped);
}

// --- Touch, Swipe & CoreMotion Event logger ---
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
                    @"x": @(pt.x),
                    @"y": @(pt.y),
                    @"r": @(t.majorRadius),
                    @"tol": @(t.majorRadiusTolerance),
                    @"force": @(t.force),
                    @"maxForce": @(t.maximumPossibleForce),
                    @"type": @(t.type),
                    @"taps": @(t.tapCount),
                    @"t": @(t.timestamp),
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

// --- WKWebView observer ---
static id (*orig_wk_load)(id, SEL, NSURLRequest *) = NULL;
static id hook_wk_load(id self, SEL _cmd, NSURLRequest *req) {
    NSString *ua = [self valueForKey:@"customUserAgent"] ?: @"";
    probe_log(@"wk_load", @{
        @"url": req.URL.absoluteString ?: @"",
        @"customUA": ua
    });
    return orig_wk_load(self, _cmd, req);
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

// --- Directly invoke the app's own SDK functions inside Walmart ---
static void invoke_app_sdk_checks(void) {
    uintptr_t px_base = 0, ff_base = 0, tmx_base = 0;
    uint32_t cnt = _dyld_image_count();
    for (uint32_t i = 0; i < cnt; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (!nm) continue;
        if (strstr(nm, "PerimeterX")) px_base = (uintptr_t)_dyld_get_image_header(i);
        else if (strstr(nm, "FraudForce.framework/FraudForce")) ff_base = (uintptr_t)_dyld_get_image_header(i);
        else if (strstr(nm, "TMXProfiling.framework/TMXProfiling")) tmx_base = (uintptr_t)_dyld_get_image_header(i);
    }

    id px5a1dc = [NSNull null];
    if (px_base) {
        int (*fn_px_jb)(void) = (int (*)(void))(px_base + 0x5a1dc);
        px5a1dc = @(fn_px_jb());
    }

    id ff_cofo02 = [NSNull null], ff_dbg = [NSNull null], ff_dylibs = [NSNull null];
    Class ffm14 = objc_getClass("FFMClassOneFour");
    if (ffm14) {
        id inst = [[ffm14 alloc] init];
        SEL s02 = NSSelectorFromString(@"cofoSymbolZeroTwo");
        if (inst && [inst respondsToSelector:s02]) {
            int (*fn02)(id, SEL) = (int (*)(id, SEL))[inst methodForSelector:s02];
            ff_cofo02 = @(fn02(inst, s02));
        }
    }
    if (ff_base) {
        int (*fn_dbg)(void) = (int (*)(void))(ff_base + 0x12b78);
        ff_dbg = @(fn_dbg());
        int (*fn_dy)(id, SEL) = (int (*)(id, SEL))(ff_base + 0x12960);
        if (ffm14) {
            id inst = [[ffm14 alloc] init];
            ff_dylibs = @(fn_dy(inst, NSSelectorFromString(@"cofoSymbolOneEight")));
        }
    }

    NSString *ff_bb = @"";
    Class ffCls = objc_getClass("FraudForce");
    if (ffCls) ff_bb = [ffCls performSelector:@selector(blackbox)] ?: @"";

    NSString *tmx_spx = @"";
    if (tmx_base) {
        NSString *(*fn_spx)(void) = (NSString *(*)(void))(tmx_base + 0x7d960);
        NSString *r = fn_spx();
        if (r) tmx_spx = r;
    }

    BOOL tmx_triggered = NO;
    Class tmxCls = objc_getClass("TMXProfiling");
    if (tmxCls && [tmxCls respondsToSelector:@selector(sharedInstance)]) {
        id tmxInst = [tmxCls performSelector:@selector(sharedInstance)];
        SEL profSel = @selector(profileDeviceUsing:callbackBlock:);
        if (tmxInst && [tmxInst respondsToSelector:profSel]) {
            tmx_triggered = YES;
            void (*fn_prof)(id, SEL, NSDictionary *, id) = (void (*)(id, SEL, NSDictionary *, id))[tmxInst methodForSelector:profSel];
            fn_prof(tmxInst, profSel, @{@"session_id": @"wmprobe-direct-check"}, ^(NSDictionary *res) {
                probe_log(@"tmx_direct_callback", @{@"result": res ? [res description] : @"nil"});
            });
        }
    }

    probe_log(@"direct_sdk_results", @{
        @"px_base": @(px_base),
        @"ff_base": @(ff_base),
        @"tmx_base": @(tmx_base),
        @"px_sub_5A1DC": px5a1dc,
        @"ff_cofoSymbolZeroTwo": ff_cofo02,
        @"ff_debug_12b78": ff_dbg,
        @"ff_dylibs_12960": ff_dylibs,
        @"ff_blackbox_len": @(ff_bb.length),
        @"ff_blackbox_prefix": ff_bb.length > 24 ? [ff_bb substringToIndex:24] : ff_bb,
        @"tmx_spx_7d960": tmx_spx,
        @"tmx_profile_triggered": @(tmx_triggered)
    });
}

__attribute__((constructor))
static void wmprobe_init(void) {
    probe_log(@"init", @{@"pid": @(getpid()), @"tmp": NSTemporaryDirectory() ?: @""});

    void *ms = dlsym(RTLD_DEFAULT, "MSHookFunction");
    if (!ms) {
        void *h = dlopen("/usr/lib/libellekit.dylib", RTLD_NOW | RTLD_NOLOAD);
        if (h) ms = dlsym(h, "MSHookFunction");
    }
    g_MSHook = (MSHookFunction_t)ms;

    if (g_MSHook) {
        g_MSHook((void *)stat, (void *)hook_stat, (void **)&orig_stat);
        g_MSHook((void *)lstat, (void *)hook_lstat, (void **)&orig_lstat);
        g_MSHook((void *)access, (void *)hook_access, (void **)&orig_access);
        g_MSHook((void *)fopen, (void *)hook_fopen, (void **)&orig_fopen);
        g_MSHook((void *)bind, (void *)hook_bind, (void **)&orig_bind);
        g_MSHook((void *)sysctl, (void *)hook_sysctl, (void **)&orig_sysctl);
        g_MSHook((void *)sysctlbyname, (void *)hook_sysctlbyname, (void **)&orig_sysctlbyname);
        g_MSHook((void *)uname, (void *)hook_uname, (void **)&orig_uname);
        g_MSHook((void *)getifaddrs, (void *)hook_getifaddrs, (void **)&orig_getifaddrs);

        void *cfp = dlsym(RTLD_DEFAULT, "CFNetworkCopySystemProxySettings");
        if (cfp) g_MSHook(cfp, (void *)hook_CFNetworkCopySystemProxySettings, (void **)&orig_CFNetworkCopySystemProxySettings);
        void *cfpu = dlsym(RTLD_DEFAULT, "CFNetworkCopyProxiesForURL");
        if (cfpu) g_MSHook(cfpu, (void *)hook_CFNetworkCopyProxiesForURL, (void **)&orig_CFNetworkCopyProxiesForURL);
        void *scdp = dlsym(RTLD_DEFAULT, "SCDynamicStoreCopyProxies");
        if (scdp) g_MSHook(scdp, (void *)hook_SCDynamicStoreCopyProxies, (void **)&orig_SCDynamicStoreCopyProxies);
        void *nwit = dlsym(RTLD_DEFAULT, "nw_path_uses_interface_type");
        if (nwit) g_MSHook(nwit, (void *)hook_nw_path_uses_interface_type, (void **)&orig_nw_path_uses_interface_type);
    }

    Class fmCls = objc_getClass("NSFileManager");
    if (fmCls) {
        Method mf = class_getInstanceMethod(fmCls, @selector(fileExistsAtPath:));
        if (mf) orig_fileExists = (BOOL (*)(id, SEL, NSString *))method_setImplementation(mf, (IMP)hook_fileExists);
    }

    Class sessCls = objc_getClass("NSURLSession");
    if (sessCls) {
        Method m1 = class_getInstanceMethod(sessCls, @selector(dataTaskWithRequest:));
        if (m1) orig_dataTask = (id (*)(id, SEL, NSURLRequest *))method_setImplementation(m1, (IMP)hook_dataTask);
        Method m1u = class_getInstanceMethod(sessCls, @selector(dataTaskWithURL:));
        if (m1u) orig_dataTaskURL = (id (*)(id, SEL, NSURL *))method_setImplementation(m1u, (IMP)hook_dataTaskURL);
        Method m2 = class_getInstanceMethod(sessCls, @selector(dataTaskWithRequest:completionHandler:));
        if (m2) orig_dataTaskCH = (id (*)(id, SEL, NSURLRequest *, id))method_setImplementation(m2, (IMP)hook_dataTaskCH);
        Method m3 = class_getInstanceMethod(sessCls, @selector(uploadTaskWithRequest:fromData:));
        if (m3) orig_uploadData = (id (*)(id, SEL, NSURLRequest *, NSData *))method_setImplementation(m3, (IMP)hook_uploadData);
        Method m4 = class_getInstanceMethod(sessCls, @selector(uploadTaskWithRequest:fromData:completionHandler:));
        if (m4) orig_uploadDataCH = (id (*)(id, SEL, NSURLRequest *, NSData *, id))method_setImplementation(m4, (IMP)hook_uploadDataCH);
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

    Class wkCls = objc_getClass("WKWebView");
    if (wkCls) {
        Method mw = class_getInstanceMethod(wkCls, @selector(loadRequest:));
        if (mw) orig_wk_load = (id (*)(id, SEL, NSURLRequest *))method_setImplementation(mw, (IMP)hook_wk_load);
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

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        invoke_app_sdk_checks();
    });
}
