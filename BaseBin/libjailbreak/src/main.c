#include "jbclient_xpc.h"
#include <stdio.h>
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

	// Terminus direct mode: launchdhook loads the serialized system info from
	// the jailbreak root before calling this, there is no root XPC server to
	// ask for it and no page-table handoff from the app. launchd runs Terminus
	// itself with the slide the app recovered in this boot.
	if (jbinfo(usesTerminusDirect)) {
		if (getpid() == 1) {
			char mark[256];
			snprintf(mark, sizeof(mark),
				"LAUNCHD boot constants base=0x%llx virt=0x%llx phys=0x%llx size=0x%llx ttep=0x%llx slide=0x%llx",
				(unsigned long long)kconstant(base),
				(unsigned long long)kconstant(virtBase),
				(unsigned long long)kconstant(physBase),
				(unsigned long long)kconstant(physSize),
				(unsigned long long)kconstant(cpuTTEP),
				(unsigned long long)kconstant(slide));
			terminus_progress_mark(mark);
			int r = terminus_init_for_launchd(kconstant(slide));
			if (r != 0) terminus_progress_mark("LAUNCHD init failed");
			return r == 0 ? 0 : -1;
		}
		return 0;
	}

	xpc_object_t xSystemInfo = NULL;
	if (jbclient_root_get_sysinfo(&xSystemInfo) == 0) {
		SYSTEM_INFO_DESERIALIZE(xSystemInfo);
		xpc_release(xSystemInfo);
		if (jbinfo(usesTerminusDirect)) {
			if (getpid() == 1) {
				// Boot constants arrive through SYSTEM_INFO_DESERIALIZE above.
				char mark[256];
				snprintf(mark, sizeof(mark),
					"LAUNCHD boot constants base=0x%llx virt=0x%llx phys=0x%llx size=0x%llx ttep=0x%llx slide=0x%llx",
					(unsigned long long)kconstant(base),
					(unsigned long long)kconstant(virtBase),
					(unsigned long long)kconstant(physBase),
					(unsigned long long)kconstant(physSize),
					(unsigned long long)kconstant(cpuTTEP),
					(unsigned long long)kconstant(slide));
				terminus_progress_mark(mark);
				int r = terminus_init_for_launchd(kconstant(slide));
				if (r != 0) terminus_progress_mark("LAUNCHD init failed");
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
