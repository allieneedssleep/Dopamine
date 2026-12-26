#import "terminus_bridge.h"
#import "krw.h"
#import "info.h"
#import "primitives.h"
#import "primitives_IOSurface.h"
#import "translation.h"
#import "jbroot.h"
#import <dispatch/dispatch.h>
#import <dlfcn.h>
#import <errno.h>
#import <fcntl.h>
#import <stdlib.h>
#import <stdio.h>
#import <string.h>
#import <unistd.h>

static const uint64_t kTerminusLaunchdBulkRefreshSeconds = 20ULL * 60ULL;

static dispatch_source_t gTerminusLaunchdBulkTimer = nil;
static BOOL gTerminusLaunchdBulkPausedByApp = NO;
static BOOL gTerminusLaunchdBulkStopped = NO;

static NSRecursiveLock *TerminusBulkLifecycleLock(void)
{
	static NSRecursiveLock *lock = nil;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		lock = [NSRecursiveLock new];
	});
	return lock;
}

typedef BOOL (*TerminusReadyFunction)(void);
typedef int (*TerminusBulkFunction)(void);
typedef NSString *(*TerminusErrorFunction)(void);
typedef void (*TerminusMarkFunction)(const char *);

// The Dopamine app runs the exploit from Terminus.framework, which carries its
// own KRW context. libjailbreak's copy is only initialized in launchd, so fall
// back to the framework's copy when the local context is not ready.
static void *TerminusFrameworkHandle(void)
{
	static void *handle = NULL;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		NSString *frameworksPath = [NSBundle mainBundle].privateFrameworksPath;
		if (frameworksPath) {
			NSString *path = [frameworksPath stringByAppendingPathComponent:@"Terminus.framework/Terminus"];
			handle = dlopen(path.fileSystemRepresentation, RTLD_NOW);
		}
	});
	return handle;
}

static NSString *TerminusTimestamp(void)
{
	static NSISO8601DateFormatter *formatter = nil;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		formatter = [NSISO8601DateFormatter new];
		formatter.formatOptions = NSISO8601DateFormatWithInternetDateTime |
		                          NSISO8601DateFormatWithFractionalSeconds;
		formatter.timeZone = NSTimeZone.localTimeZone;
	});
	return [formatter stringFromDate:NSDate.date];
}

// The app stores its krw-probe.txt path in <jbroot>/basebin/terminus/report-path
// before it injects launchdhook. Launchd uses that path so its Terminus marks
// land in the same file that the app's Terminus Framework Log reads.
static NSString *TerminusReportPathFromMarker(void)
{
	const char *jbroot = get_jbroot();
	if (!jbroot || !jbroot[0]) return nil;
	NSString *marker = [NSString stringWithFormat:
		@"%s/basebin/terminus/report-path", jbroot];
	NSString *text = [NSString stringWithContentsOfFile:marker
	                                           encoding:NSUTF8StringEncoding
	                                              error:nil];
	text = [text stringByTrimmingCharactersInSet:
		NSCharacterSet.whitespaceAndNewlineCharacterSet];
	return text.length ? text : nil;
}

static NSString *TerminusReportPath(void)
{
	const char *overridePath = getenv("KRW_REPORT_PATH");
	if (overridePath && overridePath[0]) {
		return [NSString stringWithUTF8String:overridePath];
	}
	NSString *markerPath = TerminusReportPathFromMarker();
	if (markerPath) return markerPath;
	NSURL *documents = [[[NSFileManager defaultManager]
		URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask]
		firstObject];
	return documents ?
		[documents URLByAppendingPathComponent:@"krw-probe.txt"].path : nil;
}

static void TerminusApplyLaunchdReportPath(void)
{
	const char *overridePath = getenv("KRW_REPORT_PATH");
	if (overridePath && overridePath[0]) return;
	NSString *path = TerminusReportPathFromMarker();
	if (!path) return;
	setenv("KRW_REPORT_PATH", path.fileSystemRepresentation, 1);
	setenv("KRW_REPORT_APPEND", "1", 1);
}

// Direct file fallback for launchd before (or without) a ready KRW context.
// Mirrors the KRWContext progress mark format so the log stays uniform.
static void TerminusAppendReportLine(NSString *label)
{
	NSString *path = TerminusReportPath();
	if (!path.length || !label.length) return;
	NSString *entry = [NSString stringWithFormat:@"%@  %@\n",
		TerminusTimestamp(), label];
	NSData *data = [entry dataUsingEncoding:NSUTF8StringEncoding];
	if (!data.length) return;
	int fd = open(path.fileSystemRepresentation,
	              O_WRONLY | O_CREAT | O_APPEND, 0600);
	if (fd < 0) return;
	const uint8_t *cursor = data.bytes;
	size_t remaining = data.length;
	while (remaining != 0) {
		ssize_t written = write(fd, cursor, remaining);
		if (written < 0 && errno == EINTR) continue;
		if (written <= 0) break;
		cursor += written;
		remaining -= (size_t)written;
	}
	fsync(fd);
	fcntl(fd, F_FULLFSYNC, 0);
	close(fd);
}

static int TerminusBeginBulkSessionLocked(void)
{
	if (krw_is_ready()) return krw_kread_bulk_session_begin();

	void *handle = TerminusFrameworkHandle();
	if (handle) {
		TerminusReadyFunction ready = (TerminusReadyFunction)dlsym(handle, "krw_is_ready");
		TerminusBulkFunction begin = (TerminusBulkFunction)dlsym(handle, "krw_kread_bulk_session_begin");
		if (ready && begin && ready()) return begin();
	}
	return KRWStatusNotReady;
}

static int TerminusEndBulkSessionLocked(void)
{
	if (krw_is_ready()) return krw_kread_bulk_session_end();

	void *handle = TerminusFrameworkHandle();
	if (handle) {
		TerminusReadyFunction ready = (TerminusReadyFunction)dlsym(handle, "krw_is_ready");
		TerminusBulkFunction end = (TerminusBulkFunction)dlsym(handle, "krw_kread_bulk_session_end");
		if (ready && end && ready()) return end();
	}
	return KRWStatusOK;
}

static void TerminusCancelLaunchdRefreshTimerLocked(void)
{
	if (gTerminusLaunchdBulkTimer) {
		dispatch_source_cancel(gTerminusLaunchdBulkTimer);
		gTerminusLaunchdBulkTimer = nil;
	}
}

static void TerminusScheduleLaunchdRefreshTimerLocked(uint64_t delaySeconds)
{
	TerminusCancelLaunchdRefreshTimerLocked();

	dispatch_queue_t queue = dispatch_get_global_queue(QOS_CLASS_UTILITY, 0);
	dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, queue);
	uint64_t interval = kTerminusLaunchdBulkRefreshSeconds * NSEC_PER_SEC;
	dispatch_source_set_timer(timer,
		dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delaySeconds * NSEC_PER_SEC)),
		interval, 30ULL * NSEC_PER_SEC);
	dispatch_source_set_event_handler(timer, ^{
		NSRecursiveLock *lock = TerminusBulkLifecycleLock();
		[lock lock];
		@try {
			if (gTerminusLaunchdBulkPausedByApp || gTerminusLaunchdBulkStopped) return;
			int endStatus = TerminusEndBulkSessionLocked();
			if (endStatus != KRWStatusOK) {
				// Do not open a new session on top of an incomplete restore.
				fprintf(stderr,
					"[Terminus] launchd bulk session refresh teardown failed (%d): %s\n",
					endStatus, terminus_last_error());
				return;
			}
			int status = TerminusBeginBulkSessionLocked();
			if (status != KRWStatusOK) {
				fprintf(stderr,
					"[Terminus] launchd bulk session refresh failed (%d): %s\n",
					status, terminus_last_error());
				// Retry shortly instead of leaving launchd on the sealed path
				// for a full refresh interval.
				TerminusScheduleLaunchdRefreshTimerLocked(30);
			}
		} @finally {
			[lock unlock];
		}
	});
	gTerminusLaunchdBulkTimer = timer;
	dispatch_resume(timer);
}

int terminus_init_for_launchd(uint64_t slide)
{
	if (slide == 0) return KRWStatusInvalidArgument;

	// Point launchd's own KRWContext at the app's report file before krw_init
	// creates it, and keep appending so the app log is not truncated.
	TerminusApplyLaunchdReportPath();

	char mark[160];
	snprintf(mark, sizeof(mark), "LAUNCHD krw_init begin slide=0x%llx",
		(unsigned long long)slide);
	terminus_progress_mark(mark);

	int r = KRWStatusOK;
	if (!krw_is_ready()) {
		char seed[32];
		snprintf(seed, sizeof(seed), "0x%llx", (unsigned long long)slide);
		setenv("KRW_SEED_SLIDE", seed, 1);
		setenv("KRW_REQUIRE_SEED", "1", 1);
		krw_set_suppress_logging(YES);

		r = krw_init(NULL);

		unsetenv("KRW_SEED_SLIDE");
		unsetenv("KRW_REQUIRE_SEED");
	}

	if (r != KRWStatusOK) {
		snprintf(mark, sizeof(mark), "LAUNCHD krw_init failed status=%d", r);
		terminus_progress_mark(mark);
		return r;
	}
	terminus_progress_mark("LAUNCHD krw_init done");

	gPrimitives.kreadbuf = krw_kreadbuf;
	gPrimitives.kwritebuf = krw_kwritebuf;
	gPrimitives.krwMinSafeReadSize = 0;
	gSystemInfo.kernelConstant.slide = slide;
	gSystemInfo.jailbreakInfo.usesTerminus = 1;
	gSystemInfo.jailbreakInfo.usesTerminusDirect = 1;

	terminus_progress_mark("LAUNCHD translation init begin");
	libjailbreak_translation_init();
	libjailbreak_IOSurface_primitives_init();
	terminus_progress_mark("LAUNCHD translation init done");

	int bulkStatus = terminus_begin_launchd_bulk_session();
	if (bulkStatus != KRWStatusOK) {
		fprintf(stderr,
			"[Terminus] launchd bulk session unavailable (%d): %s\n",
			bulkStatus, terminus_last_error());
	}

	terminus_progress_mark("LAUNCHD init done");
	return 0;
}

const char *terminus_last_error(void)
{
	NSString *error = nil;
	if (krw_is_ready()) {
		error = krw_last_error();
	}
	else {
		void *handle = TerminusFrameworkHandle();
		if (handle) {
			TerminusReadyFunction ready = (TerminusReadyFunction)dlsym(handle, "krw_is_ready");
			TerminusErrorFunction lastError = (TerminusErrorFunction)dlsym(handle, "krw_last_error");
			if (ready && lastError && ready()) {
				error = lastError();
			}
		}
	}
	const char *utf8 = error.UTF8String;
	return utf8 ?: "";
}

void terminus_progress_mark(const char *label)
{
	if (!label || !*label) return;
	if (krw_is_ready()) {
		krw_progress_mark(label);
		return;
	}
	void *handle = TerminusFrameworkHandle();
	if (handle) {
		TerminusReadyFunction ready = (TerminusReadyFunction)dlsym(handle, "krw_is_ready");
		TerminusMarkFunction mark = (TerminusMarkFunction)dlsym(handle, "krw_progress_mark");
		if (ready && mark && ready()) {
			mark(label);
			return;
		}
	}
	@autoreleasepool {
		TerminusAppendReportLine([NSString stringWithUTF8String:label]);
	}
}

int terminus_begin_bulk_session(void)
{
	NSRecursiveLock *lock = TerminusBulkLifecycleLock();
	[lock lock];
	@try {
		return TerminusBeginBulkSessionLocked();
	} @finally {
		[lock unlock];
	}
}

int terminus_begin_launchd_bulk_session(void)
{
	NSRecursiveLock *lock = TerminusBulkLifecycleLock();
	[lock lock];
	@try {
		terminus_progress_mark("LAUNCHD bulk session begin");
		gTerminusLaunchdBulkPausedByApp = NO;
		gTerminusLaunchdBulkStopped = NO;
		int status = TerminusBeginBulkSessionLocked();
		char mark[96];
		snprintf(mark, sizeof(mark), "LAUNCHD bulk session %s status=%d",
			status == KRWStatusOK ? "done" : "failed", status);
		terminus_progress_mark(mark);
		if (status == KRWStatusOK) {
			TerminusScheduleLaunchdRefreshTimerLocked(kTerminusLaunchdBulkRefreshSeconds);
		}
		return status;
	} @finally {
		[lock unlock];
	}
}

int terminus_end_bulk_session(void)
{
	NSRecursiveLock *lock = TerminusBulkLifecycleLock();
	[lock lock];
	@try {
		gTerminusLaunchdBulkStopped = YES;
		TerminusCancelLaunchdRefreshTimerLocked();
		return TerminusEndBulkSessionLocked();
	} @finally {
		[lock unlock];
	}
}

int terminus_pause_launchd_bulk_session(void)
{
	NSRecursiveLock *lock = TerminusBulkLifecycleLock();
	[lock lock];
	@try {
		terminus_progress_mark("LAUNCHD bulk session pause begin");
		gTerminusLaunchdBulkPausedByApp = YES;
		TerminusCancelLaunchdRefreshTimerLocked();
		int status = TerminusEndBulkSessionLocked();
		char mark[96];
		snprintf(mark, sizeof(mark), "LAUNCHD bulk session pause status=%d", status);
		terminus_progress_mark(mark);
		return status;
	} @finally {
		[lock unlock];
	}
}

int terminus_resume_launchd_bulk_session(void)
{
	return terminus_begin_launchd_bulk_session();
}
