// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

namespace platform {

// Uses GoldHEN's documented jailbreak API for this process so it can access
// mount points such as /mnt/disc. The original process state is restored when
// the application exits normally. While active, the process has elevated
// filesystem privileges; this is required for the current direct-disc design.
class Ps4SandboxGuard {
public:
    Ps4SandboxGuard();
    ~Ps4SandboxGuard();

    Ps4SandboxGuard(const Ps4SandboxGuard&) = delete;
    Ps4SandboxGuard& operator=(const Ps4SandboxGuard&) = delete;

    bool active() const { return active_; }

private:
    bool active_ = false;
};

} // namespace platform
