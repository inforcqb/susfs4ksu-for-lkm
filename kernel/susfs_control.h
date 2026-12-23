/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __SUSFS_CONTROL_H
#define __SUSFS_CONTROL_H

#include <linux/types.h>
#include "sus_path.h"
#include "susfs_main_data.h"	/* susfs_expose_proc (D layer) */

/* Whether a /proc/susfs_* control node may be created.  Three independent
 * conditions, none optional: susfs_expose_proc (operator opted in),
 * !sus_path_no_extra() (no_extra suppresses every proc node), and
 * sus_path_lsm_active() (0777 DAC passes every caller, so only the LSM layer
 * can answer ENOENT for an app).  Gates node CREATION ONLY, never hook
 * registration. */
static inline bool susfs_control_node_allowed(void)
{
	return susfs_expose_proc && !sus_path_no_extra() &&
	       sus_path_lsm_active();
}

#endif /* __SUSFS_CONTROL_H */
