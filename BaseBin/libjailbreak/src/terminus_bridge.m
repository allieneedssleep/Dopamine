#import "terminus_bridge.h"
#import "krw.h"
#import "info.h"
#import "primitives.h"
#import "primitives_IOSurface.h"
#import "translation.h"
#import <dispatch/dispatch.h>
#import <dlfcn.h>
#import <stdlib.h>
#import <stdio.h>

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

	if (r != KRWStatusOK) return r;

	gPrimitives.kreadbuf = krw_kreadbuf;
	gPrimitives.kwritebuf = krw_kwritebuf;
	gPrimitives.krwMinSafeReadSize = 0;
	gSystemInfo.kernelConstant.slide = slide;
	gSystemInfo.jailbreakInfo.usesTerminus = 1;
	gSystemInfo.jailbreakInfo.usesTerminusDirect = 1;
	libjailbreak_translation_init();
	libjailbreak_IOSurface_primitives_init();

	int bulkStatus = terminus_begin_launchd_bulk_session();
	if (bulkStatus != KRWStatusOK) {
		fprintf(stderr,
			"[Terminus] launchd bulk session unavailable (%d): %s\n",
			bulkStatus, terminus_last_error());
	}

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
		TerminusMarkFunction mark = (TerminusMarkFunction)dlsym(handle, "krw_progress_mark");
		if (mark) mark(label);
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
		gTerminusLaunchdBulkPausedByApp = NO;
		gTerminusLaunchdBulkStopped = NO;
		int status = TerminusBeginBulkSessionLocked();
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
		gTerminusLaunchdBulkPausedByApp = YES;
		TerminusCancelLaunchdRefreshTimerLocked();
		return TerminusEndBulkSessionLocked();
	} @finally {
		[lock unlock];
	}
}

int terminus_resume_launchd_bulk_session(void)
{
	return terminus_begin_launchd_bulk_session();
}
