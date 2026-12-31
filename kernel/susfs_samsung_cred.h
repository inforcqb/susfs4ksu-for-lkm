/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __SUSFS_SAMSUNG_CRED_H
#define __SUSFS_SAMSUNG_CRED_H

#include <linux/cred.h>
#include <linux/types.h>

/* Credential references through Samsung's KDP helpers, falling back to the plain inline pair.
 * See susfs_samsung_cred.c for why that pair is not safe on a Samsung kernel.
 */

/* Resolve the helpers once.  Idempotent; when absent the pair stays on the standard path. */
void susfs_samsung_cred_init(void);

const struct cred *susfs_samsung_get_cred(const struct cred *cred);
void susfs_samsung_put_cred(const struct cred *cred);

#endif /* __SUSFS_SAMSUNG_CRED_H */
