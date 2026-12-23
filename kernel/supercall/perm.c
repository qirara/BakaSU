#include <linux/types.h>

#include "avc.h"
#include "supercall/internal.h"
#include "manager/manager_identity.h"
#include "policy/allowlist.h"
#include "selinux/selinux.h"
#include "objsec.h"

#include "compat/kernel_compat.h"

bool only_manager(void)
{
#ifdef CONFIG_KSU_DISABLE_MANAGER
    // is_manager() is plain uid 0 without manager support
    return ksu_is_privileged_root();
#else
    return is_manager();
#endif
}

bool only_root(void)
{
    return ksu_get_uid_t(current_uid()) == 0;
}

/*
 * uid 0 alone does not make a process trusted on Android: most root daemons
 * (vold, netd, vendor HALs, ...) are confined by SELinux, and every one of them
 * can obtain a KernelSU driver fd through the reboot magic. Supercalls that
 * change the SELinux policy, the manager identity, or other global KernelSU
 * state must therefore also require the KernelSU domain, which is what ksud,
 * su sessions with the default root profile and adb root run in. This matches
 * ksu_is_uid_granted_root(), which already demands the KernelSU domain from
 * uid 0 before granting root.
 *
 * Until cache_sid() has run (first stage init and the preinit runner, before
 * the KernelSU domain exists) no other userspace is around yet, so plain uid 0
 * is accepted there.
 */
bool ksu_is_privileged_root(void)
{
    if (ksu_get_uid_t(current_uid()) != 0)
        return false;

    if (!ksu_is_sid_cache_initialized())
        return true;

    return is_ksu_domain();
}

bool only_privileged_root(void)
{
    return ksu_is_privileged_root();
}

bool require_load_policy_perm(void)
{
    return ksu_avc_has_perm_compat(current_sid(), SECINITSID_SECURITY, SECCLASS_SECURITY, SECURITY__LOAD_POLICY,
                                   NULL) == 0;
}

bool manager_or_root(void)
{
    return ksu_get_uid_t(current_uid()) == 0 || is_manager();
}

bool manager_or_privileged_root(void)
{
#ifdef CONFIG_KSU_DISABLE_MANAGER
    return ksu_is_privileged_root();
#else
    return is_manager() || ksu_is_privileged_root();
#endif
}

bool always_allow(void)
{
    return true;
}

bool allowed_for_su(void)
{
    bool is_allowed = is_manager() || ksu_is_allow_uid_for_current(ksu_get_uid_t(current_uid()));

    return is_allowed;
}
