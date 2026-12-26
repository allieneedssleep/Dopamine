#import "terminus_bridge.h"
#import "krw.h"
#import "info.h"
#import "primitives.h"
#import "primitives_IOSurface.h"
#import "translation.h"
#import <stdlib.h>
#import <stdio.h>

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
	return 0;
}

const char *terminus_last_error(void)
{
	NSString *error = krw_last_error();
	const char *utf8 = error.UTF8String;
	return utf8 ?: "";
}
