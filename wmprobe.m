#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <CoreMotion/CoreMotion.h>
#import <CommonCrypto/CommonDigest.h>
#import <mach-o/dyld.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <sys/stat.h>
#import <sys/socket.h>
#import <sys/sysctl.h>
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

static NSString *hex_bytes(const unsigned char *buf, size_t len) {
    NSMutableString *s = [NSMutableString stringWithCapacity:len * 2];
    for (size_t i = 0; i < len; i++) [s appendFormat:@"%02x", buf[i]];
    return s;
}

// --- Passive C-level observers (only log when app or SDKs actually call them) ---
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

// --- Observe Proxy & VPN checks actually called by the app / SDKs ---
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

// --- Observe exact SHA-1 / SHA-256 hashes computed by TMX / app on large __TEXT buffers ---
static unsigned char *(*orig_CC_SHA1)(const void *, CC_LONG, unsigned char *) = NULL;
static unsigned char *hook_CC_SHA1(const void *data, CC_LONG len, unsigned char *md) {
    unsigned char *r = orig_CC_SHA1(data, len, md);
    if (!g_in_probe && len >= 32768 && md) {
        g_in_probe = 1;
        const char *c = caller_image(__builtin_return_address(0));
        if (is_sdk_or_app_caller(c)) {
            probe_log(@"sdk_code_hash", @{
                @"alg": @"SHA1",
                @"len": @(len),
                @"digest": hex_bytes(md, CC_SHA1_DIGEST_LENGTH),
                @"caller": @(c)
            });
        }
        g_in_probe = 0;
    }
    return r;
}

static unsigned char *(*orig_CC_SHA256)(const void *, CC_LONG, unsigned char *) = NULL;
static unsigned char *hook_CC_SHA256(const void *data, CC_LONG len, unsigned char *md) {
    unsigned char *r = orig_CC_SHA256(data, len, md);
    if (!g_in_probe && len >= 32768 && md) {
        g_in_probe = 1;
        const char *c = caller_image(__builtin_return_address(0));
        if (is_sdk_or_app_caller(c)) {
            probe_log(@"sdk_code_hash", @{
                @"alg": @"SHA256",
                @"len": @(len),
                @"digest": hex_bytes(md, CC_SHA256_DIGEST_LENGTH),
                @"caller": @(c)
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

// --- NSURLSession plaintext request logger ---
static void log_url_request(NSString *selName, NSURLRequest *req, NSData *extraBody) {
    if (!req || !req.URL) return;
    NSString *url = req.URL.absoluteString ?: @"";
    NSString *low = url.lowercaseString;
    if (!([low containsString:@"perimeterx"] ||
          [low containsString:@"drfdisvc"] ||
          [low containsString:@"online-metrix"] ||
          [low containsString:@"analytics.mobile"] ||
          [low containsString:@"iovation"] ||
          [low containsString:@"mpsnare"] ||
          [low containsString:@"walmart.com/orchestra"] ||
          [low containsString:@"walmart.com/swag"])) {
        return;
    }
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

static id (*orig_dataTask)(id, SEL, NSURLRequest *) = NULL;
static id hook_dataTask(id self, SEL _cmd, NSURLRequest *req) {
    log_url_request(@"dataTaskWithRequest:", req, nil);
    return orig_dataTask(self, _cmd, req);
}

static id (*orig_dataTaskCH)(id, SEL, NSURLRequest *, id) = NULL;
static id hook_dataTaskCH(id self, SEL _cmd, NSURLRequest *req, id ch) {
    log_url_request(@"dataTaskWithRequest:completionHandler:", req, nil);
    return orig_dataTaskCH(self, _cmd, req, ch);
}

static id (*orig_uploadData)(id, SEL, NSURLRequest *, NSData *) = NULL;
static id hook_uploadData(id self, SEL _cmd, NSURLRequest *req, NSData *data) {
    log_url_request(@"uploadTaskWithRequest:fromData:", req, data);
    return orig_uploadData(self, _cmd, req, data);
}

static id (*orig_uploadDataCH)(id, SEL, NSURLRequest *, NSData *, id) = NULL;
static id hook_uploadDataCH(id self, SEL _cmd, NSURLRequest *req, NSData *data, id ch) {
    log_url_request(@"uploadTaskWithRequest:fromData:completionHandler:", req, data);
    return orig_uploadDataCH(self, _cmd, req, data, ch);
}

// --- Touch & Event logger ---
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
        g_MSHook((void *)getifaddrs, (void *)hook_getifaddrs, (void **)&orig_getifaddrs);
        g_MSHook((void *)CC_SHA1, (void *)hook_CC_SHA1, (void **)&orig_CC_SHA1);
        g_MSHook((void *)CC_SHA256, (void *)hook_CC_SHA256, (void **)&orig_CC_SHA256);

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
}
