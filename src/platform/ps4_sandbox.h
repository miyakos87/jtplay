// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

namespace platform {

// Attempts to use GoldHEN's documented SDK to make this process able to see
// system mount points such as /mnt/disc. Failure leaves the process sandboxed.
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
