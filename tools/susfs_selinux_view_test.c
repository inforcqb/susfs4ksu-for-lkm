/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "susfs_selinux_view.h"

static bool hidden(const char *ctx)
{
	return susfs_selinux_view_context_hidden(ctx, strlen(ctx));
}

int main(void)
{
	static const char *const hidden_types[] = {
		"ksu", "ksu_file", "ksud", "ksud_file", "magisk",
		"magisk_file", "zygisk", "zygisk_file", "susfs",
		"susfs_file",
	};
	unsigned int i;

	for (i = 0; i < sizeof(hidden_types) / sizeof(hidden_types[0]); i++)
		assert(susfs_selinux_view_type_hidden(hidden_types[i],
						     strlen(hidden_types[i])));

	/* Platform types must stay visible, including every MLS form. */
	assert(!hidden("u:r:su:s0"));
	assert(!hidden("u:object_r:su:s0"));
	assert(!hidden("u:r:su:s0:c512,c768"));
	assert(!hidden("u:r:su_file:s0"));
	assert(!hidden("u:object_r:su_file:s0"));
	assert(!hidden("u:r:shell_data_file:s0"));
	assert(!hidden("u:r:su_extra:s0"));
	assert(!hidden("u:r:su"));

	/* A hidden type answers the same for every role/user and for any MLS
	 * category or range, because the type component is what is compared. */
	assert(hidden("u:r:ksu:s0"));
	assert(hidden("u:object_r:ksu:s0"));
	assert(hidden("u:r:ksu:s0:c512,c768"));
	assert(hidden("u:r:ksu:s0-s0:c512,c768"));
	assert(hidden("system_u:object_r:ksu:s0"));
	assert(hidden("u:r:ksu_file:s0"));
	assert(hidden("u:object_r:ksu_file:s0"));
	assert(hidden("u:r:ksu_file:s0:c512,c768"));
	assert(hidden("u:r:ksud:s0"));
	assert(hidden("u:object_r:magisk_file:s0"));
	assert(hidden("u:r:zygisk:s0"));
	assert(hidden("u:r:susfs:s0"));
	assert(hidden("u:object_r:susfs_file:s0"));
	/* Non-MLS policies still put the type in the third component. */
	assert(hidden("u:r:ksu"));

	/* Malformed or different types are left to the original node. */
	assert(!hidden("u:r::s0"));
	assert(!hidden("ksu"));
	assert(!hidden("u:r:xksu:s0"));
	assert(!hidden("u:r:ksu_filex:s0"));
	assert(!hidden("u:r:susfs_extra:s0"));
	assert(!susfs_selinux_view_type_hidden("su", 2));
	assert(!susfs_selinux_view_type_hidden("ksu_fil", 7));
	assert(susfs_selinux_view_type_hidden("ksu_file", 8));
	assert(!susfs_selinux_view_type_hidden("ksu_filex", 9));

	/* The query buffer is bounded by size; trailing bytes after the MLS
	 * fields are not needed and the input need not be NUL-terminated. */
	{
		char raw[15];
		size_t len = sizeof(raw);

		memcpy(raw, "u:r:ksu:s0:c512", len);
		assert(susfs_selinux_view_context_hidden(raw, len));
	}
	assert(!susfs_selinux_view_context_hidden(NULL, 10));
	assert(!susfs_selinux_view_context_hidden("u:r:ksu:s0", 0));

	puts("susfs_selinux_view: ok (su visible, hidden types and MLS forms)");
	return 0;
}
