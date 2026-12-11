#include "ps4_client.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>

#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/inet.h"
#include "lwip/sockets.h"
#include "lwip/sys.h"

namespace ps4_net {
namespace {

constexpr const char* kTag = "ps4_client";

int64_t now_ms() {
    return esp_timer_get_time() / 1000;
}

bool set_sock_timeout(int sock, uint32_t timeout_ms) {
    struct timeval tv{};
    tv.tv_sec = static_cast<time_t>(timeout_ms / 1000);
    tv.tv_usec = static_cast<suseconds_t>((timeout_ms % 1000) * 1000);
    return lwip_setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0;
}

sockaddr_in make_addr(std::string_view ip, uint16_t port) {
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (ip.empty()) {
        addr.sin_addr.s_addr = htonl(INADDR_BROADCAST);
    } else {
        std::string ip_str(ip);
        inet_aton(ip_str.c_str(), &addr.sin_addr);
    }
    return addr;
}

}  // namespace

DiscoveredPs4 poll_ps4_status(std::string_view target_ip, uint32_t timeout_ms) {
    DiscoveredPs4 result;
    const int sock = lwip_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) {
        ESP_LOGE(kTag, "UDP socket failed: %d", errno);
        return result;
    }

    if (target_ip.empty()) {
        int broadcast = 1;
        lwip_setsockopt(sock, SOL_SOCKET, SO_BROADCAST, &broadcast, sizeof(broadcast));
    }
    set_sock_timeout(sock, timeout_ms);

    const sockaddr_in dest = make_addr(target_ip, ps4::kDdpPort);
    const std::string srch = ps4::build_srch_message();
    const int sent = lwip_sendto(
        sock,
        srch.data(),
        srch.size(),
        0,
        reinterpret_cast<const sockaddr*>(&dest),
        sizeof(dest));
    if (sent < 0) {
        ESP_LOGW(kTag, "SRCH sendto failed: %d", errno);
        lwip_close(sock);
        return result;
    }

    char rx[1024]{};
    sockaddr_in from{};
    socklen_t from_len = sizeof(from);
    const int n = lwip_recvfrom(
        sock,
        rx,
        sizeof(rx) - 1,
        0,
        reinterpret_cast<sockaddr*>(&from),
        &from_len);
    if (n > 0) {
        const ps4::DdpMessage parsed = ps4::parse_ddp_message(std::string_view(rx, n));
        if (parsed.kind == ps4::DdpKind::DeviceResponse) {
            char ip_buf[INET_ADDRSTRLEN]{};
            inet_ntoa_r(from.sin_addr, ip_buf, sizeof(ip_buf));
            result.found = true;
            result.ip = ip_buf;
            result.info = parsed;
        }
    }

    lwip_close(sock);
    return result;
}

bool send_wake_and_launch(std::string_view ps4_ip, std::string_view user_credential) {
    if (ps4_ip.empty() || user_credential.empty()) {
        return false;
    }
    const int sock = lwip_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) {
        return false;
    }

    const sockaddr_in dest = make_addr(ps4_ip, ps4::kDdpPort);
    const std::string wake = ps4::build_wake_message(user_credential);
    const std::string launch = ps4::build_launch_message(user_credential);

    const bool ok =
        lwip_sendto(sock, wake.data(), wake.size(), 0,
                    reinterpret_cast<const sockaddr*>(&dest), sizeof(dest)) >= 0 &&
        lwip_sendto(sock, launch.data(), launch.size(), 0,
                    reinterpret_cast<const sockaddr*>(&dest), sizeof(dest)) >= 0;

    lwip_close(sock);
    if (ok) {
        vTaskDelay(pdMS_TO_TICKS(150));
    }
    return ok;
}

bool run_mim_capture(
    std::string_view host_name,
    std::string_view system_version,
    uint32_t timeout_ms,
    const std::function<bool()>& should_cancel,
    std::string& out_credential) {
    const int sock = lwip_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) {
        ESP_LOGE(kTag, "MiM UDP socket failed: %d", errno);
        return false;
    }

    int reuse = 1;
    lwip_setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    int broadcast = 1;
    lwip_setsockopt(sock, SOL_SOCKET, SO_BROADCAST, &broadcast, sizeof(broadcast));
    set_sock_timeout(sock, 500);

    sockaddr_in bind_addr{};
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_port = htons(ps4::kDdpPort);
    bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);

    if (lwip_bind(sock, reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)) < 0) {
        ESP_LOGE(kTag, "MiM bind UDP 987 failed: %d", errno);
        lwip_close(sock);
        return false;
    }

    const std::string standby_rsp = ps4::build_dummy_standby_response(
        "1234567890AB",
        host_name,
        system_version.empty() ? "09000000" : system_version);

    const int64_t deadline = now_ms() + static_cast<int64_t>(timeout_ms);
    bool captured = false;

    while (now_ms() < deadline) {
        if (should_cancel && should_cancel()) {
            break;
        }
        char rx[1024]{};
        sockaddr_in from{};
        socklen_t from_len = sizeof(from);
        const int n = lwip_recvfrom(
            sock,
            rx,
            sizeof(rx) - 1,
            0,
            reinterpret_cast<sockaddr*>(&from),
            &from_len);
        if (n <= 0) {
            continue;
        }

        const ps4::DdpMessage msg = ps4::parse_ddp_message(std::string_view(rx, n));
        if (msg.kind == ps4::DdpKind::Search) {
            lwip_sendto(
                sock,
                standby_rsp.data(),
                standby_rsp.size(),
                0,
                reinterpret_cast<const sockaddr*>(&from),
                from_len);
        } else if (msg.kind == ps4::DdpKind::Wakeup && !msg.user_credential.empty()) {
            out_credential = msg.user_credential;
            captured = true;
            break;
        }
    }

    lwip_close(sock);
    return captured;
}

Ps4Session::~Ps4Session() {
    close();
}

void Ps4Session::close() {
    if (sock_ >= 0) {
        if (encrypted_) {
            const auto bye = ps4::build_bye();
            send_encrypted(bye);
        }
        lwip_close(sock_);
        sock_ = -1;
    }
    encrypted_ = false;
    aes_.reset();
    rx_plain_buf_.clear();
}

bool Ps4Session::send_raw(const uint8_t* data, size_t len) {
    size_t sent_total = 0;
    while (sent_total < len) {
        const int n = lwip_send(sock_, data + sent_total, len - sent_total, 0);
        if (n <= 0) {
            ESP_LOGW(kTag, "lwip_send failed: %d", errno);
            return false;
        }
        sent_total += static_cast<size_t>(n);
    }
    return true;
}

bool Ps4Session::send_encrypted(const std::vector<uint8_t>& plain) {
    std::vector<uint8_t> cipher;
    if (!aes_.encrypt(plain.data(), plain.size(), cipher)) {
        return false;
    }
    return send_raw(cipher.data(), cipher.size());
}

bool Ps4Session::recv_exact_raw(uint8_t* buf, size_t len, uint32_t timeout_ms) {
    set_sock_timeout(sock_, timeout_ms);
    size_t got = 0;
    while (got < len) {
        const int n = lwip_recv(sock_, buf + got, len - got, 0);
        if (n <= 0) {
            return false;
        }
        got += static_cast<size_t>(n);
    }
    return true;
}

bool Ps4Session::read_decrypted_packet(
    std::vector<uint8_t>& out_packet,
    uint32_t timeout_ms) {
    set_sock_timeout(sock_, timeout_ms);

    while (true) {
        // Check if rx_plain_buf_ already contains a complete padded packet.
        if (rx_plain_buf_.size() >= 16) {
            uint32_t declared_len = 0;
            uint32_t type = 0;
            ps4::parse_packet_header(rx_plain_buf_.data(), rx_plain_buf_.size(), declared_len, type);
            const size_t aligned_len = ps4::pad16_size(declared_len);
            if (declared_len < 8 || aligned_len > 4096) {
                last_error_ = "invalid packet header (len=" + std::to_string(declared_len) +
                              ", type=" + std::to_string(type) + ")";
                ESP_LOGE(kTag, "%s", last_error_.c_str());
                return false;
            }
            if (rx_plain_buf_.size() >= aligned_len) {
                out_packet.assign(
                    rx_plain_buf_.begin(),
                    rx_plain_buf_.begin() + static_cast<std::ptrdiff_t>(aligned_len));
                rx_plain_buf_.erase(
                    rx_plain_buf_.begin(),
                    rx_plain_buf_.begin() + static_cast<std::ptrdiff_t>(aligned_len));
                return true;
            }
        }

        // Read at least one 16-byte AES block from the socket.
        uint8_t cipher_chunk[256]{};
        size_t chunk_len = 0;
        while (chunk_len == 0 || (chunk_len % 16) != 0) {
            const size_t want = (chunk_len == 0) ? 16 : (16 - (chunk_len % 16));
            const int n = lwip_recv(
                sock_,
                cipher_chunk + chunk_len,
                std::min(want, sizeof(cipher_chunk) - chunk_len),
                0);
            if (n == 0) {
                last_error_ = "socket closed by PS4 (EOF)";
                ESP_LOGW(kTag, "%s", last_error_.c_str());
                return false;
            }
            if (n < 0) {
                const int err = errno;
                if (err == EAGAIN || err == EWOULDBLOCK) {
                    last_error_ = "timeout waiting for PS4 response";
                } else {
                    last_error_ = "socket recv error (errno=" + std::to_string(err) + ")";
                }
                ESP_LOGW(kTag, "%s", last_error_.c_str());
                return false;
            }
            chunk_len += static_cast<size_t>(n);
        }

        std::vector<uint8_t> plain_chunk;
        if (!aes_.decrypt(cipher_chunk, chunk_len, plain_chunk)) {
            last_error_ = "crypto decrypt failed";
            ESP_LOGE(kTag, "%s", last_error_.c_str());
            return false;
        }
        rx_plain_buf_.insert(rx_plain_buf_.end(), plain_chunk.begin(), plain_chunk.end());
    }
}

bool Ps4Session::wait_for_result(
    ps4::PacketType expected_type,
    int32_t& out_result,
    uint32_t timeout_ms) {
    const int64_t deadline = now_ms() + static_cast<int64_t>(timeout_ms);
    while (now_ms() < deadline) {
        const uint32_t rem = static_cast<uint32_t>(
            std::max<int64_t>(100, deadline - now_ms()));
        std::vector<uint8_t> pkt;
        if (!read_decrypted_packet(pkt, rem)) {
            return false;
        }
        uint32_t len = 0;
        uint32_t type = 0;
        ps4::parse_packet_header(pkt.data(), pkt.size(), len, type);
        int32_t res = 0;
        const bool has_res = ps4::parse_result_packet(pkt.data(), pkt.size(), type, res);
        ESP_LOGI(kTag, "RX packet type=%lu len=%lu res=%ld",
                 static_cast<unsigned long>(type),
                 static_cast<unsigned long>(len),
                 static_cast<long>(has_res ? res : -999));
        if (type != static_cast<uint32_t>(ps4::PacketType::ServerStatus) && len > 16) {
            ESP_LOG_BUFFER_HEX_LEVEL(kTag, pkt.data(), std::min<size_t>(pkt.size(), len), ESP_LOG_INFO);
        }
        if (!has_res) {
            continue;
        }
        if (type == static_cast<uint32_t>(ps4::PacketType::ServerStatus)) {
            send_encrypted(ps4::build_status(0));
            continue;
        }
        if (type == static_cast<uint32_t>(expected_type) ||
            (expected_type == ps4::PacketType::BootResult &&
             type == static_cast<uint32_t>(ps4::PacketType::BootResult2))) {
            out_result = res;
            return true;
        }
    }
    last_error_ = "timeout waiting for packet type " +
                  std::to_string(static_cast<uint32_t>(expected_type));
    ESP_LOGW(kTag, "%s", last_error_.c_str());
    return false;
}

SessionResult Ps4Session::connect_and_login(
    std::string_view ps4_ip,
    std::string_view user_credential,
    std::string_view pin_code,
    std::string_view pass_code,
    int32_t& out_login_code,
    bool system_companion) {
    close();
    out_login_code = -1;
    last_error_.clear();

    sock_ = lwip_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock_ < 0) {
        last_error_ = "TCP socket alloc failed (errno=" + std::to_string(errno) + ")";
        return SessionResult::ConnectFailed;
    }

    int nodelay = 1;
    lwip_setsockopt(sock_, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    set_sock_timeout(sock_, 3000);

    const sockaddr_in addr = make_addr(ps4_ip, ps4::kTcpPort);
    if (lwip_connect(sock_, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        last_error_ = "TCP 997 connect failed (errno=" + std::to_string(errno) + ")";
        ESP_LOGW(kTag, "%s", last_error_.c_str());
        close();
        return SessionResult::ConnectFailed;
    }
    connect_time_ms_ = now_ms();

    // 1. ClientHello -> ServerHello
    const auto chello = ps4::build_client_hello();
    if (!send_raw(chello.data(), chello.size())) {
        last_error_ = "ClientHello send failed (errno=" + std::to_string(errno) + ")";
        close();
        return SessionResult::HandshakeFailed;
    }

    uint8_t shello_buf[36]{};
    if (!recv_exact_raw(shello_buf, sizeof(shello_buf), 5000)) {
        last_error_ = "ServerHello timeout/closed (errno=" + std::to_string(errno) + ")";
        ESP_LOGW(kTag, "%s", last_error_.c_str());
        close();
        return SessionResult::HandshakeFailed;
    }

    ps4::ServerHello shello;
    if (!ps4::parse_server_hello(shello_buf, sizeof(shello_buf), shello) || shello.result != 0) {
        last_error_ = "ServerHello invalid/rejected (result=" + std::to_string(shello.result) + ")";
        ESP_LOGE(kTag, "%s", last_error_.c_str());
        close();
        return SessionResult::HandshakeFailed;
    }

    // 2. RSA-2048 OAEP encrypt random 16-byte AES key and send Handshake.
    uint8_t aes_key[16]{};
    esp_fill_random(aes_key, sizeof(aes_key));

    uint8_t encrypted_key[256]{};
    if (!ps4_crypto::rsa_oaep_encrypt_sony_key(aes_key, encrypted_key)) {
        last_error_ = "RSA OAEP encrypt failed";
        close();
        return SessionResult::HandshakeFailed;
    }

    const auto handshake = ps4::build_handshake(encrypted_key, shello.seed.data());
    if (!send_raw(handshake.data(), handshake.size())) {
        last_error_ = "Handshake send failed (errno=" + std::to_string(errno) + ")";
        close();
        return SessionResult::HandshakeFailed;
    }

    if (!aes_.start(aes_key, shello.seed.data())) {
        last_error_ = "AES stream init failed";
        close();
        return SessionResult::HandshakeFailed;
    }
    encrypted_ = true;

    // 3. Encrypted Login
    const uint32_t info_magic = system_companion ? 0x00000200u : 0x00000201u;
    ESP_LOGI(kTag, "Sending Login info=0x%04lx", static_cast<unsigned long>(info_magic));
    const auto login = ps4::build_login(
        user_credential,
        "AutoJB4",
        "4.4",
        "AutoJB4 ESP32",
        pin_code,
        pass_code,
        info_magic);
    if (!send_encrypted(login)) {
        last_error_ = "Encrypted Login send failed (errno=" + std::to_string(errno) + ")";
        close();
        return SessionResult::Timeout;
    }

    if (!wait_for_result(ps4::PacketType::LoginResult, out_login_code, 10000)) {
        close();
        return SessionResult::Timeout;
    }

    if (out_login_code == ps4::login_result::kOk) {
        send_encrypted(ps4::build_status(0));
        return SessionResult::Ok;
    }
    if (out_login_code == ps4::login_result::kPinNeeded) {
        return SessionResult::PinNeeded;
    }
    if (out_login_code == ps4::login_result::kNoLocalAccount) {
        return SessionResult::NoLocalAccount;
    }
    if (out_login_code == ps4::login_result::kPasscodeNeeded) {
        return SessionResult::PasscodeNeeded;
    }
    return SessionResult::AuthFailed;
}

SessionResult Ps4Session::start_title(
    std::string_view title_id,
    int32_t& out_boot_code,
    bool use_boot2) {
    out_boot_code = -1;
    last_error_.clear();
    if (!encrypted_) {
        last_error_ = "session not encrypted";
        return SessionResult::CommandFailed;
    }
    const auto pkt = use_boot2 ? ps4::build_boot2(title_id) : ps4::build_boot(title_id);
    const auto expected_rsp = use_boot2 ? ps4::PacketType::BootResult2 : ps4::PacketType::BootResult;
    ESP_LOGI(kTag, "Sending %s for '%.*s'",
             use_boot2 ? "Boot2(36)" : "Boot(10)",
             static_cast<int>(title_id.size()), title_id.data());
    if (!send_encrypted(pkt)) {
        last_error_ = "failed sending boot packet";
        return SessionResult::CommandFailed;
    }
    if (!wait_for_result(expected_rsp, out_boot_code, 10000)) {
        return SessionResult::Timeout;
    }
    return (out_boot_code == ps4::boot_result::kOk)
               ? SessionResult::Ok
               : SessionResult::CommandFailed;
}

bool Ps4Session::wait_and_service_heartbeats(
    uint32_t delay_ms,
    const std::function<bool()>& should_cancel) {
    const int64_t deadline = now_ms() + static_cast<int64_t>(delay_ms);
    while (now_ms() < deadline) {
        if (should_cancel && should_cancel()) {
            return false;
        }
        const int64_t remaining = deadline - now_ms();
        const uint32_t slice_ms = static_cast<uint32_t>(std::min<int64_t>(remaining, 50));

        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(sock_, &rfds);
        struct timeval tv{};
        tv.tv_sec = static_cast<time_t>(slice_ms / 1000);
        tv.tv_usec = static_cast<suseconds_t>((slice_ms % 1000) * 1000);

        const int ready = lwip_select(sock_ + 1, &rfds, nullptr, nullptr, &tv);
        if (ready < 0) {
            return false;
        }
        if (ready > 0 && FD_ISSET(sock_, &rfds)) {
            std::vector<uint8_t> pkt;
            if (!read_decrypted_packet(pkt, 1000)) {
                return false;
            }
            uint32_t type = 0;
            int32_t res = 0;
            if (ps4::parse_result_packet(pkt.data(), pkt.size(), type, res) &&
                type == static_cast<uint32_t>(ps4::PacketType::ServerStatus)) {
                if (!send_encrypted(ps4::build_status(0))) {
                    return false;
                }
            }
        }
    }
    return true;
}

bool Ps4Session::send_rc(ps4::RemoteOp op, uint32_t hold_ms) {
    return send_encrypted(ps4::build_remote_control(op, hold_ms));
}

bool Ps4Session::send_remote_sequence(
    const std::vector<ps4::RemoteStep>& steps,
    uint32_t key_delay_ms) {
    if (!encrypted_ || steps.empty()) {
        last_error_ = !encrypted_ ? "session not encrypted" : "empty remote sequence";
        return false;
    }

    // PS4 ignores OPEN_RC if sent < 1500 ms after TCP connect.
    const int64_t since_connect = now_ms() - connect_time_ms_;
    if (since_connect < 1500) {
        if (!wait_and_service_heartbeats(static_cast<uint32_t>(1500 - since_connect))) {
            return false;
        }
    }

    if (!send_rc(ps4::RemoteOp::OpenRc)) {
        last_error_ = "failed sending OPEN_RC";
        return false;
    }
    if (!wait_and_service_heartbeats(120)) {
        return false;
    }

    bool seen_first_key = false;
    bool have_prev = false;
    ps4::RemoteOp prev_op = ps4::RemoteOp::Enter;
    for (const auto& step : steps) {
        if (step.is_wait) {
            if (!wait_and_service_heartbeats(step.wait_ms)) {
                return false;
            }
            have_prev = false;  // explicit wait already covers any transition
            continue;
        }
        // Pause briefly only when the button changes so XMB focus can move;
        // same-button repeats (e.g. right*10) stay fast.
        if (have_prev && step.op != prev_op) {
            if (!wait_and_service_heartbeats(200)) {
                return false;
            }
        }
        const bool is_initial_up = (!seen_first_key && step.op == ps4::RemoteOp::Up);
        seen_first_key = true;
        const ps4::RemoteStepTiming timing =
            ps4::compute_remote_step_timing(step.op, is_initial_up, key_delay_ms);

        if (!send_rc(step.op)) {
            last_error_ = "failed sending remote key";
            return false;
        }
        if (!wait_and_service_heartbeats(timing.press_ms)) {
            return false;
        }
        if (!send_rc(ps4::RemoteOp::KeyOff)) {
            last_error_ = "failed sending KEY_OFF";
            return false;
        }
        if (!wait_and_service_heartbeats(timing.settle_ms)) {
            return false;
        }
        prev_op = step.op;
        have_prev = true;
    }

    if (!send_rc(ps4::RemoteOp::CloseRc)) {
        last_error_ = "failed sending CLOSE_RC";
        return false;
    }
    wait_and_service_heartbeats(100);
    return true;
}

bool Ps4Session::send_ps_button_exit() {
    ps4::RemoteStep ps_step{};
    ps_step.is_wait = false;
    ps_step.op = ps4::RemoteOp::Ps;
    return send_remote_sequence({ps_step}, 1000);
}

bool Ps4Session::request_standby() {
    if (!encrypted_) {
        return false;
    }
    if (!send_encrypted(ps4::build_standby())) {
        return false;
    }
    int32_t res = -1;
    return wait_for_result(ps4::PacketType::StandbyResult, res, 5000) && res == 0;
}

}  // namespace ps4_net
