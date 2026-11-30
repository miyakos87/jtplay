// SPDX-License-Identifier: GPL-3.0-or-later
//
// GoldHEN SDK syscall interface used under the MIT license.
// GoldHEN Plugin SDK: https://github.com/GoldHEN/GoldHEN_Plugins_SDK
// Its MIT license is included at vendor/goldhen_sdk/LICENSE.
//
// The process is only changed through GoldHEN's documented syscall-500
// commands (SDK version, jailbreak, unjailbreak). No raw kernel memory access
// or firmware patching is performed here.

#include "platform/ps4_sandbox.h"

#if defined(__ORBIS__)

#include <errno.h>
#include <grp.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>
#include <vector>

extern "C" int sceKernelIsInSandbox(void);

extern "C" int* __error(void);
extern "C" int orbis_syscall(int num, ...);

// This is the syscall trampoline from GoldHEN_Plugins_SDK/source/Syscall.c
// (MIT). syscall 0 dispatches the requested syscall number in the first arg.
__asm__(
    ".att_syntax prefix\n"
    ".globl orbis_syscall\n"
    "orbis_syscall:\n"
    "  movq $0, %rax\n"
    "  movq %rcx, %r10\n"
    "  syscall\n"
    "  jb 1f\n"
    "  retq\n"
    "1:\n"
    "  pushq %rax\n"
    "  callq __error\n"
    "  popq %rcx\n"
    "  movl %ecx, 0(%rax)\n"
    "  movq $0xFFFFFFFFFFFFFFFF, %rax\n"
    "  movq $0xFFFFFFFFFFFFFFFF, %rdx\n"
    "  retq\n"
);

namespace {

struct JailbreakBackup {
    uint32_t cr_uid;
    uint32_t cr_ruid;
    uint32_t cr_rgid;
    uint32_t cr_groups;
    uint64_t cr_paid;
    uint64_t cr_caps[2];
    void* cr_prison;
    void* fd_cdir;
    void* fd_jdir;
    void* fd_rdir;
};
static_assert(sizeof(JailbreakBackup) == 72, "GoldHEN SDK backup ABI changed");
static_assert(offsetof(JailbreakBackup, cr_prison) == 40, "GoldHEN SDK ABI changed");
static_assert(offsetof(JailbreakBackup, fd_cdir) == 48, "GoldHEN SDK ABI changed");

constexpr uint64_t kSdkVersionCommand = 0;
constexpr uint64_t kSdkJailbreakCommand = 2;
constexpr uint64_t kSdkUnjailbreakCommand = 3;
constexpr int kSigSys = 12;       // FreeBSD SIGSYS on Orbis
constexpr int kSysSetgid = 181;   // setgid syscall; libc stub is unavailable

struct FreeBsdSigaction {
    void (*handler)(int);
    int flags;
    uint32_t mask[4];
};
extern "C" int fbsd_sigaction(int, const FreeBsdSigaction*, FreeBsdSigaction*)
    __asm__("sigaction");

class IgnoreSigSys {
public:
    IgnoreSigSys() {
        FreeBsdSigaction ignore{};
        ignore.handler = reinterpret_cast<void (*)(int)>(static_cast<uintptr_t>(1)); // SIG_IGN
        saved_ = fbsd_sigaction(kSigSys, &ignore, &old_) == 0;
    }
    ~IgnoreSigSys() {
        if (saved_)
            fbsd_sigaction(kSigSys, &old_, nullptr);
    }
private:
    FreeBsdSigaction old_{};
    bool saved_ = false;
};

JailbreakBackup g_backup{};
bool g_lifted = false;
uid_t g_uid = 0;
gid_t g_gid = 0;
std::vector<gid_t> g_groups;

uint32_t SdkVersion() {
    return static_cast<uint32_t>(orbis_syscall(500, kSdkVersionCommand, nullptr));
}

int SdkJailbreak(JailbreakBackup* backup) {
    return orbis_syscall(500, kSdkJailbreakCommand, backup);
}

int SdkUnjailbreak(JailbreakBackup* backup) {
    return orbis_syscall(500, kSdkUnjailbreakCommand, backup);
}

// GoldHEN's jailbreak elevates the process. Drop back to the app's original
// uid/gid/groups immediately, while retaining only the changed prison/root.
bool DropRoot() {
    if (geteuid() != 0 || g_uid == 0)
        return true;

    bool ok = true;
    if (!g_groups.empty() && setgroups(g_groups.size(), g_groups.data()) != 0)
        ok = false;

    {
        IgnoreSigSys guard;
        if (orbis_syscall(kSysSetgid, static_cast<int>(g_gid)) != 0)
            ok = false;
    }

    if (setuid(g_uid) != 0)
        ok = false;

    return ok && geteuid() != 0 && getuid() == g_uid && getgid() == g_gid;
}

void RestoreGoldHENState() {
    if (!g_lifted)
        return;

    int rc;
    {
        IgnoreSigSys guard;
        rc = SdkUnjailbreak(&g_backup);
    }
    if (rc == 0)
        g_lifted = false;
    else
        fprintf(stderr, "JTPlay: GoldHEN sandbox restore returned %d\n", rc);
}

} // namespace

namespace platform {

Ps4SandboxGuard::Ps4SandboxGuard() {
    if (sceKernelIsInSandbox() == 0) {
        active_ = true;
        return;
    }

    // Save the app identity before asking GoldHEN to change this process.
    g_uid = getuid();
    g_gid = getgid();
    const int group_count = getgroups(0, nullptr);
    if (group_count < 0) {
        fprintf(stderr, "JTPlay: cannot read supplementary groups; keeping sandbox\n");
        return;
    }
    if (group_count > 0) {
        g_groups.resize(static_cast<size_t>(group_count));
        if (getgroups(group_count, g_groups.data()) != group_count) {
            g_groups.clear();
            fprintf(stderr, "JTPlay: cannot save supplementary groups; keeping sandbox\n");
            return;
        }
    }

    // Unsupported syscall 500 raises SIGSYS on firmware without GoldHEN's
    // SDK interface. Ignore it only for the probe, then restore the handler.
    uint32_t version;
    int kernel_error;
    {
        IgnoreSigSys guard;
        *__error() = 0;
        version = SdkVersion();
        kernel_error = *__error();
    }
    if (version == 0 || version == 0xFFFFFFFFu) {
        fprintf(stderr, "JTPlay: GoldHEN SDK unavailable (error %d); keeping sandbox\n",
                kernel_error);
        return;
    }

    memset(&g_backup, 0, sizeof(g_backup));
    int rc;
    {
        IgnoreSigSys guard;
        *__error() = 0;
        rc = SdkJailbreak(&g_backup);
        kernel_error = *__error();
    }
    if (rc != 0) {
        fprintf(stderr, "JTPlay: GoldHEN jailbreak refused (rc %d, error %d); keeping sandbox\n",
                rc, kernel_error);
        return;
    }

    g_lifted = true;

    // Do not continue with elevated credentials. If this fails, put the
    // original credentials and sandbox back before returning to the app.
    if (!DropRoot() || sceKernelIsInSandbox() != 0) {
        fprintf(stderr, "JTPlay: could not safely leave sandbox; restoring original state\n");
        RestoreGoldHENState();
        if (g_lifted) {
            fprintf(stderr, "JTPlay: unable to restore process sandbox; exiting safely\n");
            ::exit(1);
        }
        return;
    }

    active_ = true;
    fprintf(stderr, "JTPlay: GoldHEN SDK %u.%02u; external filesystem access enabled\n",
            static_cast<unsigned>(version >> 8),
            static_cast<unsigned>(version & 0xFF));
}

Ps4SandboxGuard::~Ps4SandboxGuard() {
    if (g_lifted)
        RestoreGoldHENState();
}

} // namespace platform

#else

namespace platform {
Ps4SandboxGuard::Ps4SandboxGuard() = default;
Ps4SandboxGuard::~Ps4SandboxGuard() = default;
} // namespace platform

#endif
