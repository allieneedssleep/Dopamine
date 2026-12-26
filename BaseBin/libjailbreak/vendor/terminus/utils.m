#import "utils.h"
#import <Foundation/Foundation.h>
#import <sys/sysctl.h>

NSString *fetchSysctlString(const char *name) {
    char buffer[256];
    size_t size = sizeof(buffer);
    if (sysctlbyname(name, buffer, &size, NULL, 0) != 0) {
        return nil;
    }
    return [NSString stringWithCString:buffer encoding:NSUTF8StringEncoding];
}

NSString *getOsStr(void) {
#if TARGET_OS_MACCATALYST || TARGET_OS_OSX
    return @"macOS";
#else
    if (NSProcessInfo.processInfo.iOSAppOnMac) {
        return @"macOS";
    } else {
        // Avoid UIKit here: libjailbreak is also loaded into launchd, where
        // UIKit is not available.
        NSString *machine = fetchSysctlString("hw.machine");
        if ([machine hasPrefix:@"iPad"]) {
            return @"iPadOS";
        } else if ([machine hasPrefix:@"iPhone"] || [machine hasPrefix:@"iPod"]) {
            return @"iOS";
        }
        ERRLOG("Unrecognized device type %s!\n", machine.UTF8String ?: "unknown");
        return nil;
    }
#endif

    ERRLOG("Unsupported platform!\n");
    return nil;
}

NSString* getBuild(void) {
    NSString* build = fetchSysctlString("kern.osversion");
    if (!build) {
        ERRLOG("Failed to get build!\n");
        return nil;
    }

    return build;
}

NSString* getModelIdentifier(void) {
    NSString* modelIdentifier = fetchSysctlString("hw.product");
    if (!modelIdentifier) {
        ERRLOG("Failed to get model identifier!\n");
        return nil;
    }

    return modelIdentifier;
}

NSString *getBoardconfig(void) {
    NSString *boardconfig = fetchSysctlString("hw.target");
    if (!boardconfig) {
        ERRLOG("Failed to get boardconfig!\n");
        return nil;
    }

    return boardconfig;
}

