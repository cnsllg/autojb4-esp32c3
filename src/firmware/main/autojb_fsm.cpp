#include "autojb_fsm.hpp"

#include <algorithm>
#include <cstring>

#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/task.h"
#include "ps4_client.hpp"
#include "ps4_protocol/macro.hpp"

namespace {

constexpr const char* kTag = "autojb_fsm";
constexpr int kMissedPollsToUnlatch = 5;
constexpr int64_t kOfflineUnlatchMs = 10000;

const char* state_to_str(FsmState s) {
    switch (s) {
        case FsmState::Unconfigured: return "unconfigured";
        case FsmState::IdlePolling: return "idle_polling";
        case FsmState::RunningSequence: return "running_sequence";
        case FsmState::PairingPinNeeded: return "pairing_pin_needed";
        case FsmState::MimListening: return "mim_listening";
        case FsmState::SessionLatched: return "session_latched";
        case FsmState::Error: return "error";
    }
    return "unknown";
}

}  // namespace

AutoJbFsm::AutoJbFsm(ConfigStore& store, WifiManager& wifi)
    : store_(store), wifi_(wifi) {
    mutex_ = xSemaphoreCreateMutex();
    cmd_queue_ = xQueueCreate(8, sizeof(Command));
    store_.load(cfg_);
    status_.paired = cfg_.paired;
    status_.has_credential = !cfg_.user_credential.empty();
    set_state(
        cfg_.user_credential.empty() ? FsmState::Unconfigured : FsmState::IdlePolling,
        cfg_.user_credential.empty() ? "Waiting for PS4 user-credential" : "Initialized");
}

bool AutoJbFsm::start() {
    const BaseType_t ok = xTaskCreate(
        &AutoJbFsm::task_entry, "autojb_fsm", 8192, this, 5, nullptr);
    return ok == pdPASS;
}

void AutoJbFsm::task_entry(void* arg) {
    static_cast<AutoJbFsm*>(arg)->run_loop();
}

void AutoJbFsm::set_state(FsmState state, std::string_view message) {
    xSemaphoreTake(mutex_, portMAX_DELAY);
    status_.state = state;
    status_.state_name = state_to_str(state);
    status_.message = std::string(message);
    xSemaphoreGive(mutex_);
}

void AutoJbFsm::set_latched(bool latched) {
    xSemaphoreTake(mutex_, portMAX_DELAY);
    status_.session_latched = latched;
    xSemaphoreGive(mutex_);
}

void AutoJbFsm::notify_payload_signal(PayloadSignal sig) {
    if (sig == PayloadSignal::None) {
        return;
    }
    xSemaphoreTake(mutex_, portMAX_DELAY);
    if (waiting_for_handshake_) {
        if (payload_signal_ != PayloadSignal::Done && payload_signal_ != PayloadSignal::Fail) {
            payload_signal_ = sig;
        }
    }
    xSemaphoreGive(mutex_);
}

AutoJbStatus AutoJbFsm::get_status() const {
    xSemaphoreTake(mutex_, portMAX_DELAY);
    AutoJbStatus copy = status_;
    xSemaphoreGive(mutex_);
    return copy;
}

AutoJbConfig AutoJbFsm::get_config() const {
    xSemaphoreTake(mutex_, portMAX_DELAY);
    AutoJbConfig copy = cfg_;
    xSemaphoreGive(mutex_);
    return copy;
}

bool AutoJbFsm::update_config(const AutoJbConfig& new_cfg) {
    if (!store_.save(new_cfg)) {
        return false;
    }
    xSemaphoreTake(mutex_, portMAX_DELAY);
    cfg_ = new_cfg;
    status_.paired = cfg_.paired;
    status_.has_credential = !cfg_.user_credential.empty();
    xSemaphoreGive(mutex_);
    enqueue(CmdType::ReloadConfig);
    return true;
}

void AutoJbFsm::enqueue(CmdType type, std::string_view payload) {
    Command cmd{};
    cmd.type = type;
    if (!payload.empty()) {
        std::memcpy(cmd.payload, payload.data(), std::min(payload.size(), sizeof(cmd.payload) - 1));
    }
    xQueueSend(cmd_queue_, &cmd, pdMS_TO_TICKS(100));
}

void AutoJbFsm::trigger_now() {
    enqueue(CmdType::TriggerNow);
}

void AutoJbFsm::submit_pin(std::string_view pin) {
    enqueue(CmdType::SubmitPin, pin);
}

void AutoJbFsm::start_mim() {
    cancel_mim_.store(false);
    enqueue(CmdType::StartMim);
}

void AutoJbFsm::stop_mim() {
    cancel_mim_.store(true);
    enqueue(CmdType::StopMim);
}

void AutoJbFsm::request_standby() {
    enqueue(CmdType::Standby);
}

void AutoJbFsm::send_key(std::string_view key_name) {
    enqueue(CmdType::SendKey, key_name);
}

void AutoJbFsm::run_loop() {
    while (true) {
        Command cmd{};
        const uint32_t wait_ms = std::max<uint32_t>(100, get_config().poll_interval_ms);
        if (xQueueReceive(cmd_queue_, &cmd, pdMS_TO_TICKS(wait_ms)) == pdTRUE) {
            switch (cmd.type) {
                case CmdType::TriggerNow:
                    execute_launch_sequence("", true);
                    break;
                case CmdType::SubmitPin:
                    execute_pair_only(cmd.payload);
                    break;
                case CmdType::StartMim:
                    execute_mim();
                    break;
                case CmdType::StopMim:
                    break;
                case CmdType::Standby:
                    execute_standby();
                    break;
                case CmdType::SendKey:
                    execute_send_key(cmd.payload);
                    break;
                case CmdType::ReloadConfig: {
                    const AutoJbConfig c = get_config();
                    set_state(
                        c.user_credential.empty() ? FsmState::Unconfigured : FsmState::IdlePolling,
                        "Configuration updated");
                    break;
                }
            }
            continue;
        }

        if (!wifi_.is_sta_connected()) {
            continue;
        }

        const AutoJbConfig c = get_config();
        const ps4_net::DiscoveredPs4 disc = ps4_net::poll_ps4_status(c.ps4_ip, 400);
        const int64_t now_ms = esp_timer_get_time() / 1000;

        xSemaphoreTake(mutex_, portMAX_DELAY);
        if (disc.found) {
            missed_polls_ = 0;
            status_.ps4_ip = disc.ip;
            status_.ps4_name = disc.info.host_name;
            status_.ps4_status_code = disc.info.status_code;
            status_.running_app_titleid = disc.info.running_app_titleid;
            status_.system_version = disc.info.system_version;
        } else {
            ++missed_polls_;
            status_.ps4_status_code = 0;
            status_.running_app_titleid.clear();
        }
        const bool latched = status_.session_latched;
        const FsmState cur_state = status_.state;
        xSemaphoreGive(mutex_);

        if (disc.found && disc.info.status_code != 620) {
            last_awake_ms_ = now_ms;
        }

        if (!disc.found || disc.info.status_code == 620) {
            const bool offline_timed_out =
                (missed_polls_ >= kMissedPollsToUnlatch) &&
                (last_awake_ms_ == 0 || (now_ms - last_awake_ms_) >= kOfflineUnlatchMs);
            if (disc.info.status_code == 620 || offline_timed_out) {
                initial_poll_done_ = true;
                if (latched) {
                    ESP_LOGI(kTag, "PS4 standby/offline; clearing session latch");
                    set_latched(false);
                    if (!c.user_credential.empty()) {
                        set_state(FsmState::IdlePolling, "PS4 offline/standby; ready for next boot");
                    }
                }
            }
            continue;
        }

        if (c.user_credential.empty()) {
            set_state(FsmState::Unconfigured, "PS4 detected; set user-credential to pair");
            continue;
        }

        if (cur_state == FsmState::PairingPinNeeded) {
            continue;
        }

        if (!initial_poll_done_) {
            initial_poll_done_ = true;
            if (c.boot_transition_only && !latched) {
                ESP_LOGI(kTag, "PS4 already awake on initial poll; latching until next boot");
                set_latched(true);
                set_state(FsmState::SessionLatched, "PS4 already awake; waiting for next Standby/Boot");
                continue;
            }
        }

        const bool ps4_idle = (disc.info.status_code == 200) && disc.info.running_app_titleid.empty();
        if (c.auto_trigger && !latched && ps4_idle) {
            execute_launch_sequence("", false);
        }
    }
}

std::string AutoJbFsm::resolve_ps4_ip(const AutoJbConfig& c) {
    std::string target_ip = get_status().ps4_ip;
    if (target_ip.empty()) {
        target_ip = c.ps4_ip;
    }
    if (target_ip.empty()) {
        const auto disc = ps4_net::poll_ps4_status("", 500);
        if (disc.found) {
            target_ip = disc.ip;
        }
    }
    return target_ip;
}

void AutoJbFsm::execute_pair_only(std::string_view pin_code) {
    AutoJbConfig c = get_config();
    if (c.user_credential.empty()) {
        set_state(FsmState::Unconfigured, "Missing user-credential");
        return;
    }

    const std::string target_ip = resolve_ps4_ip(c);
    if (target_ip.empty()) {
        set_state(FsmState::Error, "PS4 not found on network");
        return;
    }

    set_state(FsmState::RunningSequence, "Pairing with PS4 over TCP 997");
    ps4_net::send_wake_and_launch(target_ip, c.user_credential);

    ps4_net::Ps4Session session;
    int32_t login_code = -1;
    const auto login_res = session.connect_and_login(
        target_ip, c.user_credential, pin_code, c.pass_code, login_code, c.system_companion);

    if (login_res == ps4_net::SessionResult::PinNeeded) {
        set_state(FsmState::PairingPinNeeded, "PIN still required; check 8-digit PIN from PS4");
        return;
    }
    if (login_res == ps4_net::SessionResult::NoLocalAccount) {
        set_state(FsmState::Error, "Login error 21: No matching PSN/offline Account ID on PS4");
        return;
    }
    if (login_res != ps4_net::SessionResult::Ok) {
        const std::string detail = session.last_error();
        set_state(
            FsmState::Error,
            detail.empty()
                ? ("PIN pairing failed (code " + std::to_string(login_code) + ")")
                : ("PIN pairing failed: " + detail));
        return;
    }

    c.paired = true;
    store_.set_paired(true);
    xSemaphoreTake(mutex_, portMAX_DELAY);
    cfg_.paired = true;
    status_.paired = true;
    xSemaphoreGive(mutex_);
    session.close();

    initial_poll_done_ = true;
    set_latched(c.boot_transition_only);
    set_state(
        c.boot_transition_only ? FsmState::SessionLatched : FsmState::IdlePolling,
        "Paired with PS4 (click Launch Now to test)");
}

void AutoJbFsm::execute_launch_sequence(std::string_view pin_code, bool manual) {
    AutoJbConfig c = get_config();
    if (c.user_credential.empty()) {
        set_state(FsmState::Unconfigured, "Missing user-credential");
        return;
    }

    const std::string target_ip = resolve_ps4_ip(c);
    if (target_ip.empty()) {
        if (!manual) set_latched(true);
        set_state(FsmState::Error, "PS4 not found on network");
        return;
    }

    // Latch automatic runs immediately so an error never spam-loops the PS4.
    if (!manual) {
        set_latched(true);
        // Wait briefly for PS4 boot/auto-login and TCP 997 service startup.
        set_state(FsmState::RunningSequence, "PS4 booted; settling 1.5s before TCP 997");
        vTaskDelay(pdMS_TO_TICKS(1500));
    }

    ps4_net::Ps4Session session;
    int32_t login_code = -1;
    ps4_net::SessionResult login_res = ps4_net::SessionResult::ConnectFailed;

    const int max_attempts = manual ? 3 : 15;
    const uint32_t retry_delay_ms = manual ? 500 : 1000;
    for (int attempt = 1; attempt <= max_attempts; ++attempt) {
        set_state(FsmState::RunningSequence, "Sending WAKEUP/LAUNCH & connecting TCP 997");
        ps4_net::send_wake_and_launch(target_ip, c.user_credential);

        login_res = session.connect_and_login(
            target_ip, c.user_credential, pin_code, c.pass_code, login_code, c.system_companion);

        const bool transient_boot_err =
            (login_res == ps4_net::SessionResult::ConnectFailed) ||
            (login_res == ps4_net::SessionResult::HandshakeFailed) ||
            (login_res == ps4_net::SessionResult::Timeout && login_code == -1) ||
            (login_res == ps4_net::SessionResult::PasscodeNeeded) ||
            (login_res == ps4_net::SessionResult::AuthFailed && login_code == ps4::login_result::kLoginMgrBusy);

        if (login_res == ps4_net::SessionResult::Ok || !transient_boot_err || attempt == max_attempts) {
            break;
        }
        session.close();
        ESP_LOGW(kTag, "Boot login attempt %d/%d failed (%s, code %ld); retrying",
                 attempt, max_attempts, session.last_error().c_str(), static_cast<long>(login_code));
        set_state(
            FsmState::RunningSequence,
            "Waiting for PS4 Companion service (" + std::to_string(attempt) + "/" + std::to_string(max_attempts) + ")");
        vTaskDelay(pdMS_TO_TICKS(retry_delay_ms));
    }

    if (login_res == ps4_net::SessionResult::PinNeeded) {
        ESP_LOGW(kTag, "PS4 requires 8-digit pairing PIN");
        xSemaphoreTake(mutex_, portMAX_DELAY);
        status_.paired = false;
        xSemaphoreGive(mutex_);
        store_.set_paired(false);
        set_latched(false);
        set_state(FsmState::PairingPinNeeded, "Enter 8-digit PIN from PS4 Settings -> Add Device");
        return;
    }

    if (login_res == ps4_net::SessionResult::PasscodeNeeded) {
        set_state(FsmState::Error, "PS4 Passcode required (code 22) — unlock PS4 or set 4-digit passcode");
        return;
    }

    if (login_res == ps4_net::SessionResult::NoLocalAccount) {
        set_state(FsmState::Error, "Login error 21: No matching PSN/offline Account ID on PS4");
        return;
    }

    if (login_res != ps4_net::SessionResult::Ok) {
        const std::string detail = session.last_error();
        set_state(
            FsmState::Error,
            detail.empty()
                ? ("TCP 997 login failed (code " + std::to_string(login_code) + ")")
                : ("TCP 997 login failed: " + detail));
        return;
    }

    if (!c.paired || !pin_code.empty()) {
        c.paired = true;
        store_.set_paired(true);
        xSemaphoreTake(mutex_, portMAX_DELAY);
        cfg_.paired = true;
        status_.paired = true;
        xSemaphoreGive(mutex_);
    }

    bool use_handshake = c.press_ps_after_delay && c.wait_for_handshake;
    if (use_handshake) {
        xSemaphoreTake(mutex_, portMAX_DELAY);
        waiting_for_handshake_ = true;
        payload_signal_ = PayloadSignal::None;
        xSemaphoreGive(mutex_);
    }

    auto clear_handshake = [this]() {
        xSemaphoreTake(mutex_, portMAX_DELAY);
        waiting_for_handshake_ = false;
        xSemaphoreGive(mutex_);
    };

    bool launched = false;
    if (c.launch_mode == "vue_app") {
        // VueAfterFree: spawn the PlayStation Vue user app (CUSA00960)
        // via Boot2. Regular user titles spawn this way; built-in system
        // titles (NPXS*) ack Boot2 without foregrounding, so verify the
        // app is actually running via discovery before trusting it.
        set_state(FsmState::RunningSequence, "Spawning Vue app CUSA00960 (VueAfterFree)");
        int32_t boot_code = -1;
        const auto boot_res = session.start_title("CUSA00960", boot_code, true);
        bool verified = false;
        if (boot_res == ps4_net::SessionResult::Ok) {
            for (int i = 0; i < 20 && !verified; ++i) {
                const auto disc = ps4_net::poll_ps4_status(target_ip, 400);
                if (disc.found && disc.info.running_app_titleid == "CUSA00960") {
                    verified = true;
                } else {
                    session.wait_and_service_heartbeats(200);
                }
            }
        }
        if (verified) {
            ESP_LOGI(kTag, "Vue app running (verified via discovery)");
            launched = true;
            use_handshake = false;  // app triggers the exploit itself; no Entry4 handshake
            clear_handshake();
        } else {
            ESP_LOGW(kTag, "Vue spawn not verified (boot_res=%d code=%ld); falling back to User's Guide macro",
                     static_cast<int>(boot_res), static_cast<long>(boot_code));
            set_state(FsmState::RunningSequence, "Vue spawn not verified; falling back to User's Guide macro");
        }
    }
    if (!launched && c.launch_mode == "start_title") {
        set_state(FsmState::RunningSequence, "Launching title " + c.title_id);
        int32_t boot_code = -1;
        const auto boot_res = session.start_title(c.title_id, boot_code, c.use_boot2);
        if (boot_res != ps4_net::SessionResult::Ok && boot_code != ps4::boot_result::kNoSuchGame) {
            clear_handshake();
            const std::string detail = session.last_error();
            set_state(
                FsmState::Error,
                (boot_code == -1 && !detail.empty())
                    ? ("startTitle failed: " + detail)
                    : ("startTitle failed (code " + std::to_string(boot_code) + ")"));
            return;
        }
        launched = true;
    }
    if (!launched) {
        std::vector<ps4::RemoteStep> steps;
        if (!ps4::parse_remote_macro(c.rc_macro, steps)) {
            clear_handshake();
            set_state(FsmState::Error, "Invalid RemoteControl macro");
            return;
        }
        set_state(FsmState::RunningSequence, "Navigating Settings -> User's Guide");
        if (!session.send_remote_sequence(steps, c.rc_key_delay_ms)) {
            clear_handshake();
            const std::string detail = session.last_error();
            set_state(
                FsmState::Error,
                detail.empty() ? "RemoteControl macro failed" : ("RemoteControl failed: " + detail));
            return;
        }
    }

    if (use_handshake) {
        const uint32_t max_wait_ms = std::max<uint32_t>(c.exploit_delay_ms, 120000);
        const TickType_t start_tick = xTaskGetTickCount();
        set_state(FsmState::RunningSequence, "Waiting for Entry4 completion handshake...");

        PayloadSignal sig = PayloadSignal::None;
        bool announced_start = false;
        bool session_alive = true;

        while (true) {
            const uint32_t elapsed_ms = static_cast<uint32_t>(
                (xTaskGetTickCount() - start_tick) * portTICK_PERIOD_MS);
            if (elapsed_ms >= max_wait_ms) {
                break;
            }

            xSemaphoreTake(mutex_, portMAX_DELAY);
            sig = payload_signal_;
            xSemaphoreGive(mutex_);

            if (sig == PayloadSignal::Done || sig == PayloadSignal::Fail) {
                break;
            }
            if (sig == PayloadSignal::Start && !announced_start) {
                announced_start = true;
                set_state(FsmState::RunningSequence, "Entry4 running on PS4; waiting for completion...");
            }

            if (session_alive) {
                const uint32_t step_ms = std::min<uint32_t>(1000, max_wait_ms - elapsed_ms);
                const bool hb_ok = session.wait_and_service_heartbeats(step_ms, [this]() {
                    xSemaphoreTake(mutex_, portMAX_DELAY);
                    const PayloadSignal s = payload_signal_;
                    xSemaphoreGive(mutex_);
                    return s == PayloadSignal::Done || s == PayloadSignal::Fail;
                });
                if (!hb_ok) {
                    xSemaphoreTake(mutex_, portMAX_DELAY);
                    sig = payload_signal_;
                    xSemaphoreGive(mutex_);
                    if (sig == PayloadSignal::Done || sig == PayloadSignal::Fail) {
                        break;
                    }
                    ESP_LOGW(kTag, "TCP 997 dropped while awaiting handshake; continuing wait");
                    session.close();
                    session_alive = false;
                }
            } else {
                vTaskDelay(pdMS_TO_TICKS(50));
            }
        }

        clear_handshake();

        if (sig != PayloadSignal::Done) {
            session.close();
            set_latched(true);
            set_state(
                FsmState::SessionLatched,
                sig == PayloadSignal::Fail
                    ? "Entry4 reported failure; browser kept open"
                    : "Handshake timed out; browser kept open");
            return;
        }

        set_state(FsmState::RunningSequence, "Payload finished; waiting 0.5s before PS button");
        if (session_alive) {
            if (!session.wait_and_service_heartbeats(500)) {
                session.close();
                session_alive = false;
            }
        } else {
            vTaskDelay(pdMS_TO_TICKS(500));
        }

        if (!session_alive) {
            int32_t reconnect_code = -1;
            if (session.connect_and_login(
                    target_ip, c.user_credential, "", c.pass_code, reconnect_code, c.system_companion) !=
                ps4_net::SessionResult::Ok) {
                set_state(FsmState::Error, "Payload done, but failed reconnecting TCP 997 for PS button");
                return;
            }
        }

        set_state(FsmState::RunningSequence, "Sending PS button to exit browser");
        if (!session.send_ps_button_exit()) {
            set_state(FsmState::Error, "Failed sending PS button exit");
            return;
        }
    } else {
        if (c.launch_mode == "start_title" || c.press_ps_after_delay) {
            set_state(FsmState::RunningSequence, "Waiting exploit delay (" + std::to_string(c.exploit_delay_ms) + " ms)");
            if (!session.wait_and_service_heartbeats(c.exploit_delay_ms)) {
                const std::string detail = session.last_error();
                set_state(
                    FsmState::Error,
                    detail.empty() ? "TCP session dropped during exploit wait" : ("Exploit wait failed: " + detail));
                return;
            }
        }

        if (c.press_ps_after_delay) {
            set_state(FsmState::RunningSequence, "Sending PS button to exit browser");
            if (!session.send_ps_button_exit()) {
                set_state(FsmState::Error, "Failed sending PS button exit");
                return;
            }
        }
    }

    session.close();
    set_latched(true);
    set_state(
        FsmState::SessionLatched,
        manual ? "Manual launch complete" : "Auto-jailbreak launch complete");
}

void AutoJbFsm::execute_mim() {
    set_state(FsmState::MimListening, "Listening on UDP 987; open PS4 Second Screen app -> AutoJB4");
    const AutoJbStatus st = get_status();
    std::string captured;
    const bool ok = ps4_net::run_mim_capture(
        "AutoJB4",
        st.system_version,
        60000,
        [this]() { return cancel_mim_.load(); },
        captured);

    if (ok && !captured.empty()) {
        AutoJbConfig c = get_config();
        c.user_credential = captured;
        c.paired = false;
        update_config(c);
        set_state(FsmState::IdlePolling, "Captured user-credential via MiM");
    } else {
        const AutoJbConfig c = get_config();
        set_state(
            c.user_credential.empty() ? FsmState::Unconfigured : FsmState::IdlePolling,
            cancel_mim_.load() ? "MiM cancelled" : "MiM timed out (60s)");
    }
}

void AutoJbFsm::execute_standby() {
    const AutoJbConfig c = get_config();
    const std::string target_ip = resolve_ps4_ip(c);
    if (target_ip.empty() || c.user_credential.empty()) {
        set_state(FsmState::Error, "Cannot standby: missing PS4 IP or credential");
        return;
    }
    ps4_net::send_wake_and_launch(target_ip, c.user_credential);
    ps4_net::Ps4Session session;
    int32_t login_code = -1;
    if (session.connect_and_login(target_ip, c.user_credential, "", c.pass_code, login_code, c.system_companion) ==
        ps4_net::SessionResult::Ok) {
        const bool ok = session.request_standby();
        session.close();
        set_state(FsmState::IdlePolling, ok ? "PS4 standby sent" : "PS4 standby failed");
    } else {
        set_state(FsmState::Error, "Standby login failed");
    }
}

void AutoJbFsm::execute_send_key(std::string_view key_name) {
    ps4::RemoteOp op{};
    if (!ps4::parse_remote_op(key_name, op)) {
        set_state(FsmState::Error, "Unknown remote key");
        return;
    }
    const AutoJbConfig c = get_config();
    const std::string target_ip = resolve_ps4_ip(c);
    if (target_ip.empty() || c.user_credential.empty()) {
        set_state(FsmState::Error, "Cannot send key: missing PS4 IP or credential");
        return;
    }
    ps4_net::send_wake_and_launch(target_ip, c.user_credential);
    ps4_net::Ps4Session session;
    int32_t login_code = -1;
    if (session.connect_and_login(target_ip, c.user_credential, "", c.pass_code, login_code, c.system_companion) !=
        ps4_net::SessionResult::Ok) {
        set_state(FsmState::Error, "Remote key login failed (code " + std::to_string(login_code) + ")");
        return;
    }
    ps4::RemoteStep step{};
    step.is_wait = false;
    step.op = op;
    const bool ok = session.send_remote_sequence({step}, c.rc_key_delay_ms);
    session.close();
    const FsmState prev = get_status().session_latched ? FsmState::SessionLatched : FsmState::IdlePolling;
    set_state(ok ? prev : FsmState::Error,
              ok ? ("Sent key: " + std::string(key_name)) : ("Send key failed: " + session.last_error()));
}
