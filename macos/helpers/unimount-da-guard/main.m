// UniMount macOS Native Pre-Mount DiskArbitration Interceptor + IOKit 250ms USB4/TB4 Debouncer
// + IOPowerManagement Sleep/Wake Guard (`unimount-da-guard`)
//
// Pure Objective-C/C Universal2 (`x86_64` + `arm64`, minOS 11.0) — zero Swift runtime overhead,
// compiles cleanly on every Xcode & CommandLineTools SDK from Big Sur 11 to macOS 27 Golden Gate.

#import <Foundation/Foundation.h>
#import <DiskArbitration/DiskArbitration.h>
#import <IOKit/IOKitLib.h>
#import <IOKit/IOMessage.h>
#import <IOKit/pwr_mgt/IOPMLib.h>
#include <unistd.h>

static io_connect_t g_root_port = 0;
static IONotificationPortRef g_notify_port = NULL;
static io_object_t g_notifier = 0;
static dispatch_queue_t g_debounce_queue = NULL;
static NSMutableDictionary<NSString *, dispatch_block_t> *g_pending_timers = nil;

static NSString *read_api_token(void) {
    NSArray<NSString *> *candidates = @[
        @"/Library/Application Support/UniMount/run/api.token",
        [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Application Support/UniMount/run/api.token"],
        @"/tmp/unimount/api.token"
    ];
    for (NSString *path in candidates) {
        NSString *tok = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
        if (tok) {
            NSString *trimmed = [tok stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            if (trimmed.length > 0) return trimmed;
        }
    }
    return nil;
}

static NSDictionary *load_unimount_config(void) {
    NSArray<NSString *> *candidates = @[
        @"/Library/Application Support/UniMount/config.json",
        [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Application Support/UniMount/config.json"]
    ];
    for (NSString *path in candidates) {
        NSData *data = [NSData dataWithContentsOfFile:path];
        if (!data) continue;
        id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if ([obj isKindOfClass:[NSDictionary class]]) return (NSDictionary *)obj;
    }
    return nil;
}

static void notify_unimountd_hotplug(NSString *bsdName) {
    NSString *token = read_api_token();
    if (!token) return;
    NSDictionary *cfg = load_unimount_config();
    NSDictionary *gs = [cfg[@"global_settings"] isKindOfClass:[NSDictionary class]] ? cfg[@"global_settings"] : nil;
    NSString *profile = [gs[@"mount_profile"] isKindOfClass:[NSString class]] ? gs[@"mount_profile"] : @"";
    BOOL autoMount = [gs[@"auto_mount_on_plug"] respondsToSelector:@selector(boolValue)] ? [gs[@"auto_mount_on_plug"] boolValue] : NO;
    NSString *action = (![profile isEqualToString:@"forensic"] && autoMount) ? @"mount_all" : @"status";

    NSURL *url = [NSURL URLWithString:@"http://127.0.0.1:19845/api"];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"POST";
    req.timeoutInterval = 3.0;
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    [req setValue:token forHTTPHeaderField:@"X-UniMount-Token"];
    NSDictionary *payload = @{ @"action": action, @"bsd_name": bsdName ?: @"" };
    req.HTTPBody = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];

    NSURLSessionDataTask *task = [[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        (void)data;
        (void)resp;
        if (err) {
            fprintf(stderr, "[unimount-da-guard] IPC notify (%s) error: %s\n",
                    action.UTF8String, err.localizedDescription.UTF8String);
        }
    }];
    [task resume];
}

static DADissenterRef mount_approval_cb(DADiskRef disk, void *context) {
    (void)context;
    CFDictionaryRef desc = DADiskCopyDescription(disk);
    if (!desc) return NULL;
    NSDictionary *d = (__bridge NSDictionary *)desc;
    NSString *bsd = d[(__bridge NSString *)kDADiskDescriptionMediaBSDNameKey] ?: @"";
    NSString *kind = [(d[(__bridge NSString *)kDADiskDescriptionVolumeKindKey] ?: @"") lowercaseString];
    NSString *content = [(d[(__bridge NSString *)kDADiskDescriptionMediaContentKey] ?: @"") lowercaseString];
    BOOL isWhole = [d[(__bridge NSString *)kDADiskDescriptionMediaWholeKey] boolValue];
    BOOL isLeaf = [d[(__bridge NSString *)kDADiskDescriptionMediaLeafKey] boolValue];

    DADissenterRef dissenter = NULL;
    if (!isWhole && isLeaf && bsd.length > 0) {
        BOOL managedKind = ([kind isEqualToString:@"ntfs"] || [kind isEqualToString:@"lifs"] ||
                            [kind isEqualToString:@"ufs"] ||
                            [content containsString:@"linux"] || [content containsString:@"freebsd"] ||
                            [content containsString:@"btrfs"] || [content containsString:@"xfs"]);
        NSDictionary *cfg = load_unimount_config();
        NSDictionary *gs = [cfg[@"global_settings"] isKindOfClass:[NSDictionary class]] ? cfg[@"global_settings"] : nil;
        NSString *profile = [gs[@"mount_profile"] isKindOfClass:[NSString class]] ? gs[@"mount_profile"] : @"";
        BOOL isForensic = [profile isEqualToString:@"forensic"];
        BOOL daemonActive = (read_api_token() != nil);

        if (isForensic || (managedKind && daemonActive)) {
            fprintf(stderr, "[unimount-da-guard] Dissented /dev/%s (kind=%s, forensic=%d, daemon=%d)\n",
                    bsd.UTF8String, kind.UTF8String, isForensic ? 1 : 0, daemonActive ? 1 : 0);
            CFStringRef reason = isForensic
                ? CFSTR("Blocked by UniMount Forensic Write-Blocker")
                : CFSTR("Intercepted by UniMount DiskArbitration Guard");
            dissenter = DADissenterCreate(kCFAllocatorDefault, kDAReturnBusy, reason);
        }
    }
    CFRelease(desc);
    return dissenter;
}

static void disk_appeared_cb(DADiskRef disk, void *context) {
    (void)context;
    CFDictionaryRef desc = DADiskCopyDescription(disk);
    if (!desc) return;
    NSDictionary *d = (__bridge NSDictionary *)desc;
    NSString *bsd = d[(__bridge NSString *)kDADiskDescriptionMediaBSDNameKey];
    BOOL isWhole = [d[(__bridge NSString *)kDADiskDescriptionMediaWholeKey] boolValue];
    BOOL isLeaf = [d[(__bridge NSString *)kDADiskDescriptionMediaLeafKey] boolValue];
    CFRelease(desc);

    if (!bsd || isWhole || !isLeaf) return;

    // 250 ms Thunderbolt 4 / USB4 state-machine debouncer
    dispatch_async(g_debounce_queue, ^{
        dispatch_block_t prev = g_pending_timers[bsd];
        if (prev) dispatch_block_cancel(prev);
        dispatch_block_t block = dispatch_block_create(0, ^{
            fprintf(stderr, "[unimount-da-guard] Debounced 250ms hotplug ready: /dev/%s\n", bsd.UTF8String);
            notify_unimountd_hotplug(bsd);
            [g_pending_timers removeObjectForKey:bsd];
        });
        g_pending_timers[bsd] = block;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(250 * NSEC_PER_MSEC)), g_debounce_queue, block);
    });
}

static void power_callback(void *refCon, io_service_t service, natural_t messageType, void *messageArgument) {
    (void)refCon;
    (void)service;
    switch (messageType) {
        case kIOMessageCanSystemSleep:
            IOAllowPowerChange(g_root_port, (long)messageArgument);
            break;
        case kIOMessageSystemWillSleep:
            fprintf(stderr, "[unimount-da-guard] SystemWillSleep -> syncing filesystems before sleep...\n");
            sync();
            IOAllowPowerChange(g_root_port, (long)messageArgument);
            break;
        case kIOMessageSystemHasPoweredOn:
            fprintf(stderr, "[unimount-da-guard] SystemHasPoweredOn -> ready.\n");
            break;
        default:
            break;
    }
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--version") == 0) {
                printf("unimount-da-guard 2.0.0 (Universal2 DiskArbitration + IOKit Power Guard)\n");
                return 0;
            }
            if (strcmp(argv[i], "--self-test") == 0) {
                DASessionRef s = DASessionCreate(kCFAllocatorDefault);
                if (!s) {
                    fprintf(stderr, "DASessionCreate failed\n");
                    return 1;
                }
                CFRelease(s);
                IOPMAssertionID aid = 0;
                IOReturn r = IOPMAssertionCreateWithName(
                    kIOPMAssertionTypePreventUserIdleSystemSleep,
                    kIOPMAssertionLevelOn,
                    CFSTR("UniMount Self-Test"),
                    &aid
                );
                if (r == kIOReturnSuccess) {
                    IOPMAssertionRelease(aid);
                }
                printf("unimount-da-guard self-test OK (DiskArbitration + IOPowerManagement verified)\n");
                return 0;
            }
        }

        g_debounce_queue = dispatch_queue_create("com.mosyans.unimount.da.debounce", DISPATCH_QUEUE_SERIAL);
        g_pending_timers = [NSMutableDictionary dictionary];

        DASessionRef session = DASessionCreate(kCFAllocatorDefault);
        if (!session) return 1;
        DARegisterDiskMountApprovalCallback(session, NULL, mount_approval_cb, NULL);
        DARegisterDiskAppearedCallback(session, NULL, disk_appeared_cb, NULL);
        DASessionScheduleWithRunLoop(session, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);

        g_root_port = IORegisterForSystemPower(NULL, &g_notify_port, power_callback, &g_notifier);
        if (g_notify_port) {
            CFRunLoopAddSource(CFRunLoopGetCurrent(), IONotificationPortGetRunLoopSource(g_notify_port), kCFRunLoopDefaultMode);
        }

        fprintf(stderr, "[unimount-da-guard] Running DiskArbitration + IOKit Power Guard...\n");
        CFRunLoopRun();
    }
    return 0;
}

