// SPDX-License-Identifier: GPL-2.0
/*
 * ksu_allow_gate.c - resolve KernelSU's allow predicate once, at load, and hand it to the layers.
 *
 * The address is resolved by NAME through kallsyms (kernel/symbol_resolver.c), the same way
 * ksu_umount_gate.c does it and for the same two reasons: a weak import is emitted as a GOT entry
 * that arm64's module relocator cannot handle (the module then refuses to load at all), and
 * resolving by name answers the environment question directly - the symbol is there or it is not.
 *
 * Two spellings are tried.  The SukiSU build on the test device exports the compiler-prefixed
 * __ksu_is_allow_uid_for_current; another fork may have it without the prefix.  A KernelSU loaded
 * after this module is not noticed until this module is reloaded, and one that is UNLOADED would
 * leave the saved address dangling - so a module notifier clears the pointer on MODULE_STATE_GOING
 * and the call runs inside an RCU read-side section (susfs_ksu_allow_ask()).  Nothing here holds a
 * module reference.
 */
#include <linux/kallsyms.h>	/* KSYM_SYMBOL_LEN for ksu_symbol_name_of() */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/notifier.h>
#include <linux/rcupdate.h>
#include <linux/string.h>
#include <linux/types.h>

#include "ksu_allow_gate.h"
#include "ksu_allow_gate_data.h"
#include "symbol_resolver.h"
#include "susfs_control.h"
#include "susfs_log.h"

static const char *const ksu_allow_symbols[] = {
	"__ksu_is_allow_uid_for_current",
	"ksu_is_allow_uid_for_current",
};

/* Written once in init, read by every caller through susfs_ksu_allow_current().  Non-NULL exactly
 * while susfs_ksu_allow_kind == 1, which is what lets the inline above test the kind instead of the
 * pointer on every call. */
static bool (*ksu_allow_fn)(uid_t uid);
/* Provider module recorded at resolve time; the GOING notifier clears the pointer only for it. */
static char ksu_allow_owner[MODULE_NAME_LEN];
static struct notifier_block ksu_allow_nb;
static bool ksu_allow_nb_registered;

/* noinline __nocfi: an indirect call through a resolved address.  CFI checks indirect call sites,
 * and LTO would otherwise inline a small static helper back into a caller that is not marked.
 *
 * The switch is the extension point, and it is deliberately a switch on a kind rather than a chain
 * of ifs: adding a second allow source (another root solution, a local rule table) means adding a
 * case here and setting the kind in init - no caller changes, and the strict default stays put for
 * every kind nobody implemented.
 */
bool __nocfi noinline susfs_ksu_allow_ask(uid_t uid)
{
	bool (*fn)(uid_t);
	bool answer;

	/* The provider may be removed while this call is in flight: keep the pointer load and call in
	 * one RCU read-side section so free_module()'s synchronize_rcu() waits for us. */
	rcu_read_lock();
	switch (READ_ONCE(susfs_ksu_allow_kind)) {
	case 1:
		fn = READ_ONCE(ksu_allow_fn);
		answer = fn ? fn(uid) : (uid == 0);
		break;
	default:
		/* Unreachable while the flag above says a source exists; the strict answer is the safe
		 * one if the kind ever changes under a caller.
		 */
		answer = uid == 0;
		break;
	}
	rcu_read_unlock();
	return answer;
}

/* Runs before the provider module's memory is released (MODULE_STATE_GOING is delivered after exit()
 * and before free_module()'s synchronize_rcu()).  Clear the pointer first, the kind second: a reader
 * that already checked kind==1 then sees either the live function (protected by RCU) or NULL, which
 * falls back to the strict uid==0 answer.
 */
static int ksu_allow_notify(struct notifier_block *nb, unsigned long action, void *data)
{
	struct module *mod = data;

	(void)nb;
	if (action != MODULE_STATE_GOING || !READ_ONCE(ksu_allow_fn))
		return NOTIFY_DONE;
	if (!ksu_allow_owner[0] || strcmp(mod->name, ksu_allow_owner) != 0)
		return NOTIFY_DONE;
	WRITE_ONCE(ksu_allow_fn, NULL);
	WRITE_ONCE(susfs_ksu_allow_kind, 0);
	pr_warn("susfs_guard_lkm: %s went away - the control-node gate falls back to uid 0 only\n",
		mod->name);
	return NOTIFY_DONE;
}

int susfs_ksu_allow_gate_init(void)
{
	unsigned long addr = 0;
	const char *used = NULL;
	char name[KSYM_SYMBOL_LEN];
	char *owner = NULL;
	int i;

	for (i = 0; i < ARRAY_SIZE(ksu_allow_symbols); i++) {
		addr = ksu_kallsyms_lookup_name(ksu_allow_symbols[i]);
		if (addr) {
			used = ksu_allow_symbols[i];
			break;
		}
	}

	if (!addr) {
		WRITE_ONCE(susfs_ksu_allow_kind, 0);
		/* pr_warn, not SUSFS_LOGI: "the allowlist predicate is not in effect on this device"
		 * is something an operator has to be able to see from the load alone - but only where
		 * the predicate can be asked at all.  susfs_control_visible() is its one caller, and
		 * that one answers uid == 0 until susfs_control_relabelled is set, which
		 * susfs_relabel_control_nodes() cannot do from 6.4 up: on every GKI from 6.6 the
		 * control surface is root-only whatever this resolves, so a missing symbol changes
		 * nothing and warning about it names a problem that is not one.  The version alone
		 * is not enough: below 6.4, expose_proc=0 reaches the same early return and leaves
		 * the same root-only gate. */
		if (SUSFS_CONTROL_GATE_CAN_WIDEN && READ_ONCE(susfs_expose_proc))
			pr_warn("susfs_guard_lkm: neither %s nor %s is in kallsyms - the privileged-view predicate falls back to uid == 0, so a su-granted app and the manager app are NOT covered here.\n",
				ksu_allow_symbols[0], ksu_allow_symbols[1]);
		else
			SUSFS_LOGI("ksu_allow_gate: no KernelSU predicate here, and nothing to ask it: the control surface is root-only on this kernel\n");
		return 0;
	}

	if (ksu_symbol_name_of(addr, name, &owner) < 0)
		owner = NULL;
	if (owner && strscpy(ksu_allow_owner, owner, sizeof(ksu_allow_owner)) < 0) {
		pr_warn("susfs_guard_lkm: %s comes from %s, whose name does not fit %zu bytes - the control-node gate stays root-only\n",
			used, owner, sizeof(ksu_allow_owner));
		WRITE_ONCE(susfs_ksu_allow_kind, 0);
		return 0;
	}
	if (owner) {
		ksu_allow_nb.notifier_call = ksu_allow_notify;
		if (register_module_notifier(&ksu_allow_nb) != 0) {
			/* Without the notifier a later rmmod of the provider leaves a dangling call. */
			pr_warn("susfs_guard_lkm: register_module_notifier failed - %s stays unasked (root-only gate)\n",
				used);
			WRITE_ONCE(susfs_ksu_allow_kind, 0);
			return 0;
		}
		ksu_allow_nb_registered = true;
	}
	ksu_allow_fn = (bool (*)(uid_t))addr;
	WRITE_ONCE(susfs_ksu_allow_kind, 1);	/* only now is there something to ask */
	SUSFS_LOGI("ksu_allow_gate: resolved %s at %px - the privileged-view predicate now answers KernelSU\n",
		   used, (void *)addr);
	return 0;
}

/* Runs on unload and failed-load rollback; idempotent.  Stops the notifier first so no callback can
 * run after this module's text is freed, then clears the state for a reload in the same boot. */
void susfs_ksu_allow_gate_exit(void)
{
	if (ksu_allow_nb_registered) {
		ksu_allow_nb_registered = false;
		if (unregister_module_notifier(&ksu_allow_nb) != 0)
			pr_warn("susfs_guard_lkm: unregister_module_notifier failed - the allow-gate notifier may outlive this module\n");
	}
	WRITE_ONCE(ksu_allow_fn, NULL);
	WRITE_ONCE(susfs_ksu_allow_kind, 0);
}
