#include "ps4_protocol/ddp.hpp"
#include "ps4_protocol/dns_codec.hpp"
#include "ps4_protocol/macro.hpp"
#include "ps4_protocol/packets.hpp"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

void print_hex(const char* label, const std::vector<uint8_t>& buf) {
    std::printf("%s=", label);
    for (uint8_t b : buf) {
        std::printf("%02x", b);
    }
    std::printf("\n");
}

void test_ddp() {
    const std::string srch = ps4::build_srch_message();
    assert(srch == "SRCH * HTTP/1.1\ndevice-discovery-protocol-version:00020020\n");

    const std::string cred(64, 'a');
    const std::string wake = ps4::build_wake_message(cred);
    const auto parsed_wake = ps4::parse_ddp_message(wake);
    assert(parsed_wake.kind == ps4::DdpKind::Wakeup);
    assert(parsed_wake.user_credential == cred);

    const std::string launch = ps4::build_launch_message(cred);
    const auto parsed_launch = ps4::parse_ddp_message(launch);
    assert(parsed_launch.kind == ps4::DdpKind::Launch);
    assert(parsed_launch.user_credential == cred);

    const std::string standby_rsp = ps4::build_dummy_standby_response("1234567890AB", "AutoJB4", "09000000");
    const auto parsed_standby = ps4::parse_ddp_message(standby_rsp);
    assert(parsed_standby.kind == ps4::DdpKind::DeviceResponse);
    assert(parsed_standby.status_code == 620);
    assert(parsed_standby.host_id == "1234567890AB");
    assert(parsed_standby.host_name == "AutoJB4");
    assert(parsed_standby.host_request_port == 997);

    const std::string ok_rsp =
        "HTTP/1.1 200 Ok\r\n"
        "host-id:ABCDEF012345\r\n"
        "host-type:PS4\r\n"
        "host-name:LivingRoom-PS4\r\n"
        "host-request-port:997\r\n"
        "system-version:09000011\r\n"
        "running-app-titleid:NPXS20102\r\n"
        "running-app-name:Internet: Browser\r\n"
        "device-discovery-protocol-version:00020020\r\n";
    const auto parsed_ok = ps4::parse_ddp_message(ok_rsp);
    assert(parsed_ok.kind == ps4::DdpKind::DeviceResponse);
    assert(parsed_ok.status_code == 200);
    assert(parsed_ok.running_app_titleid == "NPXS20102");
    assert(parsed_ok.running_app_name == "Internet: Browser");
}

void test_packets() {
    assert(ps4::pad16_size(8) == 16);
    assert(ps4::pad16_size(12) == 16);
    assert(ps4::pad16_size(16) == 16);
    assert(ps4::pad16_size(24) == 32);
    assert(ps4::pad16_size(384) == 384);

    const auto chello = ps4::build_client_hello();
    assert(chello.size() == 28);
    assert(ps4::read_u32_le(chello.data(), 0) == 28);
    assert(ps4::read_u32_le(chello.data(), 4) == 0x6f636370);
    assert(ps4::read_u32_le(chello.data(), 8) == 0x00020000);

    std::vector<uint8_t> shello_raw(36, 0);
    shello_raw[0] = 36;
    shello_raw[4] = 0x70;
    shello_raw[5] = 0x63;
    shello_raw[6] = 0x63;
    shello_raw[7] = 0x6f;
    shello_raw[10] = 2;
    for (int i = 0; i < 16; ++i) {
        shello_raw[20 + i] = static_cast<uint8_t>(i + 1);
    }
    ps4::ServerHello shello;
    assert(ps4::parse_server_hello(shello_raw.data(), shello_raw.size(), shello));
    assert(shello.result == 0);
    assert(shello.seed[0] == 1 && shello.seed[15] == 16);

    uint8_t enc_key[256]{};
    enc_key[0] = 0xAA;
    enc_key[255] = 0x55;
    const auto hs = ps4::build_handshake(enc_key, shello.seed.data());
    assert(hs.size() == 280);
    assert(ps4::read_u32_le(hs.data(), 0) == 280);
    assert(ps4::read_u32_le(hs.data(), 4) == 32);
    assert(hs[8] == 0xAA && hs[263] == 0x55 && hs[264] == 1 && hs[279] == 16);

    const std::string cred(64, 'b');
    const auto login = ps4::build_login(cred, "AutoJB4", "4.4", "AutoJB4 ESP32", "12345678", "");
    assert(login.size() == 384);
    assert(ps4::read_u32_le(login.data(), 0) == 384);
    assert(ps4::read_u32_le(login.data(), 4) == 30);
    assert(ps4::read_u32_le(login.data(), 12) == 0x00000201);
    assert(std::memcmp(login.data() + 16, cred.data(), 64) == 0);
    assert(std::memcmp(login.data() + 368, "12345678", 8) == 0);

    const auto boot = ps4::build_boot(ps4::kBrowserTitleId);
    assert(boot.size() == 32);
    assert(ps4::read_u32_le(boot.data(), 0) == 24);
    assert(ps4::read_u32_le(boot.data(), 4) == 10);
    assert(std::memcmp(boot.data() + 8, "NPXS20102", 9) == 0);
    for (size_t i = 17; i < 32; ++i) {
        assert(boot[i] == 0);
    }

    const auto boot2 = ps4::build_boot2(ps4::kBrowserTitleId);
    assert(boot2.size() == 112);
    assert(ps4::read_u32_le(boot2.data(), 0) == 108);
    assert(ps4::read_u32_le(boot2.data(), 4) == 36);
    assert(std::memcmp(boot2.data() + 92, "NPXS20102", 9) == 0);

    const auto rc_ps = ps4::build_remote_control(ps4::RemoteOp::Ps, 0);
    assert(rc_ps.size() == 16);
    assert(ps4::read_u32_le(rc_ps.data(), 0) == 16);
    assert(ps4::read_u32_le(rc_ps.data(), 4) == 28);
    assert(ps4::read_u32_le(rc_ps.data(), 8) == 128);
    assert(ps4::read_u32_le(rc_ps.data(), 12) == 0);

    const auto status = ps4::build_status(0);
    assert(status.size() == 16);
    assert(ps4::read_u32_le(status.data(), 0) == 12);
    assert(ps4::read_u32_le(status.data(), 4) == 20);

    const auto bye = ps4::build_bye();
    assert(bye.size() == 16);
    assert(ps4::read_u32_le(bye.data(), 0) == 8);
    assert(ps4::read_u32_le(bye.data(), 4) == 4);

    std::vector<uint8_t> login_res(16, 0);
    login_res[0] = 12;
    login_res[4] = 7;
    login_res[8] = 20;
    uint32_t out_type = 0;
    int32_t out_res = 0;
    assert(ps4::parse_result_packet(login_res.data(), login_res.size(), out_type, out_res));
    assert(out_type == 7 && out_res == 20);
}

void test_macro() {
    std::vector<ps4::RemoteStep> steps;
    assert(ps4::parse_remote_macro(ps4::kDefaultUsersGuideMacro, steps));
    // up (1) + right*10 (10) + left (1) + enter (1) + wait:600 (1) + up*10 (10) + enter (1) + wait:400 (1) + enter (1) = 27
    assert(steps.size() == 27);
    assert(!steps[0].is_wait && steps[0].op == ps4::RemoteOp::Up);
    assert(!steps[1].is_wait && steps[1].op == ps4::RemoteOp::Right);
    assert(!steps[10].is_wait && steps[10].op == ps4::RemoteOp::Right);
    assert(!steps[11].is_wait && steps[11].op == ps4::RemoteOp::Left);
    assert(!steps[12].is_wait && steps[12].op == ps4::RemoteOp::Enter);
    assert(steps[13].is_wait && steps[13].wait_ms == 600);
    assert(!steps[14].is_wait && steps[14].op == ps4::RemoteOp::Up);
    assert(!steps[23].is_wait && steps[23].op == ps4::RemoteOp::Up);
    assert(!steps[24].is_wait && steps[24].op == ps4::RemoteOp::Enter);
    assert(steps[25].is_wait && steps[25].wait_ms == 400);
    assert(!steps[26].is_wait && steps[26].op == ps4::RemoteOp::Enter);

    assert(!ps4::parse_remote_macro("", steps));
    assert(!ps4::parse_remote_macro("up,bogus,enter", steps));
    assert(!ps4::parse_remote_macro("right*0", steps));
    assert(!ps4::parse_remote_macro("wait:10", steps));

    ps4::RemoteOp op{};
    assert(ps4::parse_remote_op("PS", op) && op == ps4::RemoteOp::Ps);
    assert(ps4::parse_remote_op("Back", op) && op == ps4::RemoteOp::Back);
    assert(!ps4::parse_remote_op("triangle", op));

    const auto t_ps = ps4::compute_remote_step_timing(ps4::RemoteOp::Ps, false, 80);
    assert(t_ps.press_ms == 500 && t_ps.settle_ms == 1000);
    const auto t_ps_slow = ps4::compute_remote_step_timing(ps4::RemoteOp::Ps, false, 1500);
    assert(t_ps_slow.press_ms == 500 && t_ps_slow.settle_ms == 1500);

    const auto t_init_up = ps4::compute_remote_step_timing(ps4::RemoteOp::Up, true, 80);
    assert(t_init_up.press_ms == 80 && t_init_up.settle_ms == 200);

    const auto t_later_up = ps4::compute_remote_step_timing(ps4::RemoteOp::Up, false, 80);
    assert(t_later_up.press_ms == 50 && t_later_up.settle_ms == 80);

    const auto t_right = ps4::compute_remote_step_timing(ps4::RemoteOp::Right, true, 80);
    assert(t_right.press_ms == 50 && t_right.settle_ms == 80);
}

void test_dns_codec() {
    // Standard query for manuals.playstation.net (type A, class IN)
    const std::vector<uint8_t> query = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        7, 'm','a','n','u','a','l','s',
        11,'p','l','a','y','s','t','a','t','i','o','n',
        3, 'n','e','t', 0,
        0x00, 0x01, 0x00, 0x01
    };
    ps4::DnsQuery q;
    assert(ps4::parse_dns_query(query.data(), query.size(), q));
    assert(q.tx_id == 0x1234);
    assert(q.qname == "manuals.playstation.net");
    assert(q.qtype == ps4::kDnsTypeA);
    assert(q.qclass == ps4::kDnsClassIn);
    assert(q.question_end == query.size());

    assert(ps4::dns_domain_matches(q.qname, "manuals.playstation.net, example.com"));
    assert(!ps4::is_sony_blocklist_domain("manuals.playstation.net"));
    assert(ps4::is_sony_blocklist_domain("fuk01.ps4.update.playstation.net"));
    assert(ps4::is_sony_blocklist_domain("nsx.sec.np.dl.playstation.net"));

    const uint8_t ip[4] = {192, 168, 1, 50};
    const auto a_rsp = ps4::build_dns_a_response(query.data(), query.size(), q, ip);
    assert(a_rsp.size() == query.size() + 16);
    assert(a_rsp[0] == 0x12 && a_rsp[1] == 0x34);
    assert((a_rsp[2] & 0x80u) != 0);
    assert(a_rsp[7] == 1);  // ANCOUNT == 1
    assert(std::memcmp(a_rsp.data() + a_rsp.size() - 4, ip, 4) == 0);

    const auto nxd = ps4::build_dns_empty_response(query.data(), query.size(), q, 3);
    assert(nxd.size() == query.size());
    assert((nxd[3] & 0x0Fu) == 3);
    assert(nxd[7] == 0);

    assert(ps4::is_ipv4_literal("192.168.1.50"));
    assert(ps4::is_ipv4_literal(" 10.0.0.1 "));
    assert(!ps4::is_ipv4_literal("e4.alexutzu.pro"));
    assert(!ps4::is_ipv4_literal("999.1.1.1"));
    assert(!ps4::is_ipv4_literal(""));

    assert(ps4::build_redirect_url("e4.alexutzu.pro") == "https://e4.alexutzu.pro/");
    assert(ps4::build_redirect_url("https://e4.alexutzu.pro/900") == "https://e4.alexutzu.pro/900");
    assert(ps4::build_redirect_url("http://192.168.1.50") == "http://192.168.1.50");
    assert(ps4::build_redirect_url("   ").empty());

    assert(ps4::parse_autojb4_signal_domain("autojb4-start.playstation.net") == ps4::DnsSignal::Start);
    assert(ps4::parse_autojb4_signal_domain("AUTOJB4-DONE.PLAYSTATION.NET") == ps4::DnsSignal::Done);
    assert(ps4::parse_autojb4_signal_domain("autojb4-fail.playstation.com") == ps4::DnsSignal::Fail);
    assert(ps4::parse_autojb4_signal_domain("www.google.com") == ps4::DnsSignal::None);
}

}  // namespace

int main(int argc, char** argv) {
    test_ddp();
    test_packets();
    test_macro();
    test_dns_codec();

    if (argc > 1 && std::string(argv[1]) == "--wire-dump") {
        const std::string cred(64, 'c');
        print_hex("CHELLO", ps4::build_client_hello());
        print_hex("LOGIN", ps4::build_login(cred, "AutoJB4", "4.4", "AutoJB4 ESP32", "", ""));
        print_hex("STATUS", ps4::build_status(0));
        print_hex("BOOT", ps4::build_boot(ps4::kBrowserTitleId));
        print_hex("OPEN_RC", ps4::build_remote_control(ps4::RemoteOp::OpenRc, 0));
        print_hex("PS", ps4::build_remote_control(ps4::RemoteOp::Ps, 0));
        print_hex("KEY_OFF", ps4::build_remote_control(ps4::RemoteOp::KeyOff, 0));
        print_hex("CLOSE_RC", ps4::build_remote_control(ps4::RemoteOp::CloseRc, 0));
        print_hex("BYE", ps4::build_bye());
        return 0;
    }

    std::printf("All ps4_protocol unit tests passed.\n");
    return 0;
}
