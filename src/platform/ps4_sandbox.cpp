// SPDX-License-Identifier: GPL-3.0-or-later
//
// Uses the documented GoldHEN Plugin SDK syscall-500 interface.
// GoldHEN_Plugins_SDK is MIT-licensed; see vendor/goldhen_sdk/LICENSE.

#include "platform/ps4_sandbox.h"

#if defined(__ORBIS__)

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

extern "C" int orbis_syscall(int num, ...);
extern "C" int* __error(void);

// The syscall trampoline is reproduced from
// GoldHEN_Plugins_SDK/source/Syscall.c (MIT).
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
static_assert(sizeof(JailbreakBackup) == 72, "GoldHEN SDK ABI mismatch");
static_assert(offsetof(JailbreakBackup, cr_prison) == 40, "GoldHEN SDK ABI mismatch");

constexpr uint64_t kSdkVersion = 0;
constexpr uint64_t kSdkJailbreak = 2;
constexpr uint64_t kSdkUnjailbreak = 3;
constexpr uint32_t kMinimumSdkVersion = 0x00000100;

JailbreakBackup g_backup{};
bool g_jailbroken = false;

} // namespace

namespace platform {

Ps4SandboxGuard::Ps4SandboxGuard() {
    // Refuse to change process credentials unless the documented GoldHEN
    // SDK interface is present and reports a supported version.
    *__error() = 0;
    const uint32_t version =
        static_cast<uint32_t>(orbis_syscall(500, kSdkVersion, nullptr));
    const int version_error = *__error();

    if (version < kMinimumSdkVersion) {
        std::fprintf(stderr,
                     "JTPlay: GoldHEN SDK unavailable (error %d); sandbox unchanged\n",
                     version_error);
        return;
    }

    std::memset(&g_backup, 0, sizeof(g_backup));
    *__error() = 0;
    const int rc = orbis_syscall(500, kSdkJailbreak, &g_backup);
    const int jailbreak_error = *__error();

    if (rc != 0) {
        std::fprintf(stderr,
                     "JTPlay: GoldHEN jailbreak failed (rc %d, error %d); sandbox unchanged\n",
                     rc, jailbreak_error);
        return;
    }

    g_jailbroken = true;
    active_ = true;
    std::fprintf(stderr,
                 "JTPlay: GoldHEN SDK %u.%02u enabled filesystem access outside app sandbox\n",
                 static_cast<unsigned>(version >> 8),
                 static_cast<unsigned>(version & 0xFF));
}

Ps4SandboxGuard::~Ps4SandboxGuard() {
    if (!g_jailbroken)
        return;

    *__error() = 0;
    const int rc = orbis_syscall(500, kSdkUnjailbreak, &g_backup);
    const int restore_error = *__error();

    if (rc == 0) {
        g_jailbroken = false;
    } else {
        std::fprintf(stderr,
                     "JTPlay: WARNING: GoldHEN restore failed (rc %d, error %d)\n",
                     rc, restore_error);
    }
}

} // namespace platform

#else

namespace platform {
Ps4SandboxGuard::Ps4SandboxGuard() = default;
Ps4SandboxGuard::~Ps4SandboxGuard() = default;
} // namespace platform

#endif
