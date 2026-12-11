#pragma once

#include <cstdint>
#include <string_view>
#include <vector>

#include "ps4_protocol/packets.hpp"

namespace ps4 {

inline constexpr const char* kDefaultUsersGuideMacro =
    "up,right*10,left,enter,wait:600,up*10,enter,wait:400,enter";

struct RemoteStep {
    bool is_wait = false;
    RemoteOp op = RemoteOp::Enter;
    uint32_t wait_ms = 0;
};

struct RemoteStepTiming {
    uint32_t press_ms = 50;
    uint32_t settle_ms = 80;
};

/** Compute press hold and post-release settle delays for a RemoteControl key. */
RemoteStepTiming compute_remote_step_timing(
    RemoteOp op,
    bool is_initial_up,
    uint32_t key_delay_ms);

/** Parse a single button name (up/down/left/right/enter/back/option/ps/cancel). */
bool parse_remote_op(std::string_view name, RemoteOp& out_op);

/**
 * Parse a comma-separated RemoteControl macro (e.g. "up,right*10,left,enter,wait:600").
 * Returns true if non-empty and all tokens are valid.
 */
bool parse_remote_macro(std::string_view spec, std::vector<RemoteStep>& out_steps);

}  // namespace ps4
