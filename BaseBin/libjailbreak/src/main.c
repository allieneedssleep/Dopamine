#include "jbclient_xpc.h"
#include <stdlib.h>
#include "physrw.h"
#include "physrw_pte.h"
#include "primitives_IOSurface.h"
#include "terminus_bridge.h"
#include "info.h"
#include <unistd.h>
#include "translation.h"
#include "util.h"
#include "kcall_Fugu14.h"
#include "kcall_arm64.h"
#include <xpc/xpc.h>

int jbclient_initialize_primitives_internal(bool physrwPTE)
{
	if (getuid() != 0) return -1;

	xpc_object_t xSystemInfo = NULL;
	if (jbclient_root_get_sysinfo(&xSystemInfo) == 0) {
		SYSTEM_INFO_DESERIALIZE(xSystemInfo);
		xpc_release(xSystemInfo);
		if (jbinfo(usesTerminusDirect)) {
			if (getpid() == 1) {
				int r = terminus_init_for_launchd(kconstant(slide));
				return r == 0 ? 0 : -1;
			}
			// Helper processes (boomerang) only relay the serialized system
			// info to the next launchd. The next launchd runs Terminus itself,
			// so no physical R/W page-table handoff is needed.
			return 0;
		}
		uint64_t asidPtr = 0;
		if (jbclient_root_get_physrw(physrwPTE, &asidPtr) == 0) {
			if (physrwPTE) {
				libjailbreak_physrw_pte_init(true, asidPtr);
			}
			else {
				libjailbreak_physrw_init(true);
			}
			libjailbreak_translation_init();
			libjailbreak_IOSurface_primitives_init();
			if (gPrimitives.kalloc_local) {
				if (host_is_arm64e()) {
					if (jbinfo(usesPACBypass)) {
						jbclient_get_fugu14_kcall();
					}
				}
				else {
					arm64_kcall_init();
				}
			}

			return 0;
		}
	}

	return -1;
}

int jbclient_initialize_primitives(void)
{
	return jbclient_initialize_primitives_internal(false);
}

// Used for supporting third party legacy software that still calls this function
int jbdInitPPLRW(void)
{
	return jbclient_initialize_primitives();
}
