#include "web_server.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>

#include "esp_https_server.h"
#include "esp_log.h"
#include "esp_system.h"
#include "ps4_crypto.hpp"
#include "ps4_protocol/dns_codec.hpp"
#include "ps4_protocol/macro.hpp"

namespace {

constexpr const char* kTag = "web_server";

constexpr char kRedirectCertPem[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIDNzCCAh+gAwIBAgIUAZQ261hz8fXJkO06x9XKQXlOHPMwDQYJKoZIhvcNAQEL\n"
    "BQAwIjEgMB4GA1UEAwwXbWFudWFscy5wbGF5c3RhdGlvbi5uZXQwHhcNNzAwMTAx\n"
    "MDAwMDAwWhcNNDkxMjMxMjM1OTU5WjAiMSAwHgYDVQQDDBdtYW51YWxzLnBsYXlz\n"
    "dGF0aW9uLm5ldDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAM0P5Sxs\n"
    "zlpVxvtl6EWwNIDiDcs84TxBzGLENJcI92n1QHEObbnNjjdZ8aQjFNkk7++e/CIM\n"
    "FH27m2dFBKndh/Ikou/bT+KxLXVX2wR+Nbj3a9hvx/x/lacND3u+Ola919/5kBWh\n"
    "K2dHBdDSTwCBfKotc7Uq+YDTEXU4bCYVasIziyb7TbPEj+E5bR7/9bpyEvjnz1Ms\n"
    "ylDk8mQJ6CsIUKh7ELFQ30pEj+QOglN7H+NlHecNgV2Z6pQZzNu7GRbo+svfqRZg\n"
    "Oizp3oiBw5zqQSoMoYP7tiPLP1O5SWKO31DIyXirEeJ72AEPwMqba0/Q/eE3E87o\n"
    "jGZCeerzmJGiLW8CAwEAAaNlMGMwYQYDVR0RBFowWIIXbWFudWFscy5wbGF5c3Rh\n"
    "dGlvbi5uZXSCF21hbnVhbHMucGxheXN0YXRpb24uY29tghEqLnBsYXlzdGF0aW9u\n"
    "Lm5ldIIRKi5wbGF5c3RhdGlvbi5jb20wDQYJKoZIhvcNAQELBQADggEBAAZAyyZc\n"
    "pGDRb60PWXDNict5hC8CjHgETf0/Wde6GvldmUGX/CAIQ0xrmAzS2I2gpwqE/X0H\n"
    "lL8IrY6Pf2GjUppkFHyRrMLRnf/FASmi1zfZdGhC54l8OTdkSb2EMDbz8dEtMuxT\n"
    "VAo10zFEo/+PlsVaKE3b4/1/dHVYAt83Q87GIV64aqyXFlYNkt09orC6y39qRDxt\n"
    "Hj75kK3d7+8bFXSrpee+XVCxqWuH8uR94RhQbJnpRfs+nk3uaPvOE0klWifZPqmr\n"
    "WBySDRheEi3oBBDB9UHX1YS8PftUppYDQ28xOfXwJ6WntnsNkf1fOotBmBZKiAlG\n"
    "ndq/BNMgJoGebRE=\n"
    "-----END CERTIFICATE-----\n";

constexpr char kRedirectKeyPem[] =
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEogIBAAKCAQEAzQ/lLGzOWlXG+2XoRbA0gOINyzzhPEHMYsQ0lwj3afVAcQ5t\n"
    "uc2ON1nxpCMU2STv7578IgwUfbubZ0UEqd2H8iSi79tP4rEtdVfbBH41uPdr2G/H\n"
    "/H+Vpw0Pe746Vr3X3/mQFaErZ0cF0NJPAIF8qi1ztSr5gNMRdThsJhVqwjOLJvtN\n"
    "s8SP4TltHv/1unIS+OfPUyzKUOTyZAnoKwhQqHsQsVDfSkSP5A6CU3sf42Ud5w2B\n"
    "XZnqlBnM27sZFuj6y9+pFmA6LOneiIHDnOpBKgyhg/u2I8s/U7lJYo7fUMjJeKsR\n"
    "4nvYAQ/AyptrT9D94TcTzuiMZkJ56vOYkaItbwIDAQABAoIBAAG6KIv/Pp20K0Di\n"
    "0toDae3L+aHEmYEQbNBIJsk+4haaYjiRjosKGDCPKWHgicRqczrpc+Y1g9arRdvQ\n"
    "0QE9RG/dryGmDz4xj9h1LPsUtQ8hxl7EUkLmMDR//6ljKMqiPrc8OuJzwRHVn07q\n"
    "9o9ih9JHH7pe6ksTfAoot4B6nbOVB7LbjecSC4iXPpSvGn9ASLQJFw9kMTXnAjcF\n"
    "oGXQzxeklavrTowe5wpNKhZRc7ATebxVeXzN5tzVVCNNNuyx06m50IlwFCs/SUgW\n"
    "Pe8oaaMxOOtEySo3Gpak9KaBqQ+hBNBKNdsB703Or37WdTMcEgsTg8cwSQ6MG+wt\n"
    "WHkhcoECgYEA6A5sB384SR3NxxDb8R41QG8WkiZaRv4Fg8jT55JQoVf9YtiPeZdY\n"
    "UCc6/h5HcT3fGQN8dYda9PzieTdsv0ig5fgW9LS4rK2uvkY+SH64jXIU5xqUnpqe\n"
    "lPqAg7gY05TAJirXo4ig2n4Sx4rlJdBUXYR+/l48G3jpfBgR3NNVBwcCgYEA4jhx\n"
    "PZFTaqRzdABfwpc81/SUcOTSO9wL5j6H5Qd2Vg+2k6RcFFdaFl4fZOlbkEG81L7U\n"
    "1taHdi1jZeZ2IUSoYRe8hlny3ZPjsT7GQPYmM+bfj4RwKozCjbYv0uabWQyxPoXu\n"
    "Qx6XIruSoVqh2S1GS2yxMd4X6+c94AKGiIIMZFkCgYB5y1/9y1LiZUckrP+THNS8\n"
    "PdHt4T1Ot3JziYtWpl+1XvY51AnxunJ6lyyKRaAfmmamvUKseN9PaA8Bqgpklx0D\n"
    "tmNuChBHaV0mtr1n1ULN0kuQRE4utF55OMUM3SoCmrcDEUdeqI4sPzFiE89TOnWd\n"
    "I7Z3kUQg8yQwon11lmGxLwKBgDt0Kg7MSugUIGO0VXaG2O7I0Np6yOYChv4UIRMI\n"
    "SwmDR7C12Z1e98Y5JncW/YGERWSEYtuzthZRB3aYgyNrL/WUj2+f5Dxnycejf+dC\n"
    "yfeKDediHziPlfI4l4kOInXc6BhOirgJKh9uvLK7Zx300CyyfD9m51KQi6p7/2+Q\n"
    "/kDBAoGAXweHYbbZFALBrcSM7t5EgJNEUGQFF+Dx1Net+TjpxLFo395ZYa4FVBcv\n"
    "lDpX7cgvMRkiJKTTE6I/YuMy0poRrO0VXZVLWsiBq/d3/moQHGKiYyVnKMfj1Rz1\n"
    "cGlYaUPHHo0b8Xs4J93lqs+0IT1qao6Khpr3ZstEhO224vHO1hA=\n"
    "-----END RSA PRIVATE KEY-----\n";

constexpr const char kIndexHtml[] = R"HTML(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AutoJB4</title>
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:16px;max-width:680px;margin-inline:auto}
  h1{margin:0 0 12px;font-size:1.5rem;color:#38bdf8}
  .card{background:#1e293b;border-radius:10px;padding:16px;margin-bottom:14px;border:1px solid #334155}
  .row{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}
  label{display:block;font-size:.85rem;color:#94a3b8;margin-top:10px}
  input,select{width:100%;box-sizing:border-box;padding:8px 10px;border-radius:6px;border:1px solid #475569;background:#0f172a;color:#f8fafc;margin-top:4px}
  button{padding:9px 14px;border:0;border-radius:6px;background:#0284c7;color:#fff;font-weight:600;cursor:pointer}
  button.sec{background:#475569}
  button.warn{background:#b45309}
  .pill{display:inline-block;padding:3px 9px;border-radius:999px;background:#334155;font-size:.8rem}
  .pin-box{border-color:#f59e0b}
  small{color:#94a3b8}
</style>
</head>
<body>
<h1>AutoJB4 <span id="st" class="pill">...</span></h1>
<div class="card">
  <div id="msg">Loading...</div>
  <small id="ps4info"></small><br>
  <small id="dnsinfo"></small>
  <div class="row">
    <button onclick="post('/api/trigger')">Launch Now</button>
    <button class="sec" onclick="post('/api/standby')">PS4 Standby</button>
    <button class="sec" onclick="post('/api/reboot')">Reboot ESP32</button>
  </div>
</div>

<div id="pinCard" class="card pin-box" style="display:none">
  <strong>PS4 Pairing PIN Required</strong>
  <small>On PS4: Settings &rarr; PlayStation App Connection Settings &rarr; Add Device</small>
  <label>8-Digit PIN<input id="pin" maxlength="8" placeholder="12345678"></label>
  <div class="row"><button onclick="submitPin()">Pair Now</button></div>
</div>

<div class="card">
  <strong>Remote Control</strong>
  <div class="row">
    <button class="sec" onclick="key('up')">UP</button>
    <button class="sec" onclick="key('down')">DOWN</button>
    <button class="sec" onclick="key('left')">LEFT</button>
    <button class="sec" onclick="key('right')">RIGHT</button>
    <button onclick="key('enter')">ENTER</button>
    <button class="sec" onclick="key('back')">BACK</button>
    <button class="sec" onclick="key('option')">OPTION</button>
    <button class="warn" onclick="key('ps')">PS</button>
  </div>
</div>

<div class="card">
  <strong>1. Credential Setup</strong>
  <div class="row">
    <button onclick="post('/api/mim/start')">Capture via MiM (UDP 987)</button>
    <button class="sec" onclick="post('/api/mim/stop')">Stop MiM</button>
  </div>
  <label>Or Decimal PSN / Offline Account ID (auto-hashes to SHA-256)<input id="acct" placeholder="e.g. 1234567890123456789"></label>
  <label>user-credential (64 hex chars)<input id="cred" maxlength="64"></label>
</div>

<div class="card">
  <strong>2. Settings &amp; Wi-Fi</strong>
  <label>Wi-Fi SSID<input id="ssid"></label>
  <label>Wi-Fi Password<input id="wpass" type="password" placeholder="Leave blank to keep existing"></label>
  <label>PS4 IP (blank = auto-discover)<input id="ps4ip" placeholder="192.168.1.50"></label>
  <label>PS4 Login Passcode (optional 4-digit)<input id="passcode" type="password" maxlength="4" placeholder="Leave blank if none"></label>
  <label>Launch Mode
    <select id="lmode" onchange="syncModeUi()">
      <option value="users_guide">User's Guide (RemoteControl)</option>
      <option value="start_title">startTitle (CUSA / Title ID)</option>
      <option value="vue_app">VueAfterFree App (spawn CUSA00960)</option>
    </select>
  </label>
  <div id="ugOpts">
    <label>Remote Macro<input id="macro"></label>
    <label>Remote Key Delay (ms)<input id="rcdelay" type="number"></label>
  </div>
  <div id="stOpts">
    <label>Title ID<input id="tid"></label>
    <label><input id="useboot2" type="checkbox" style="width:auto"> Use Boot2 (opcode 36) for startTitle</label>
    <label><input id="syscomp" type="checkbox" style="width:auto"> Use SystemCompanion (0x0200, required for NPXS20102)</label>
  </div>
  <label>Exploit Delay (ms)<input id="delay" type="number"></label>
  <label>Poll Interval (ms)<input id="poll" type="number"></label>
  <label><input id="autotrig" type="checkbox" style="width:auto"> Auto-trigger on PS4 boot/idle</label>
  <label><input id="bootonly" type="checkbox" style="width:auto"> Only auto-trigger on Standby/Offline &rarr; Boot transition</label>
  <label><input id="pressps" type="checkbox" style="width:auto"> Press PS button after exploit / handshake</label>
  <label><input id="waiths" type="checkbox" style="width:auto"> Wait for Entry4 /auto completion handshake (+0.5s before PS)</label>
  <div class="row"><button class="warn" onclick="saveCfg()">Save Config</button></div>
</div>

<div class="card">
  <strong>3. DNS Server (UDP 53)</strong>
  <small>Set PS4 Primary DNS to this ESP32's IP. Redirects User's Guide to your exploit host and forwards other queries to your Sony-blocking DNS.</small>
  <label><input id="dnsen" type="checkbox" style="width:auto"> Enable DNS Forwarding &amp; Redirect Server (UDP 53)</label>
  <label>Redirect Domain(s)<input id="dnsdom" placeholder="manuals.playstation.net,manuals.playstation.com"></label>
  <label>Redirect Target (Domain/URL or LAN IPv4)<input id="dnsip" placeholder="https://cnsllg.github.io/psx or 192.168.1.50"></label>
  <label>Upstream DNS IPv4 (blank = router DHCP DNS)<input id="dnsup"></label>
  <label><input id="dnsblk" type="checkbox" style="width:auto"> Built-in Sony Update/Telemetry Blocklist (NXDOMAIN)</label>
  <div class="row"><button class="warn" onclick="saveCfg()">Save Config</button></div>
</div>

<script>
const g=id=>document.getElementById(id);
function syncModeUi(){
  const st=g('lmode').value==='start_title'||g('lmode').value==='vue_app';
  g('ugOpts').style.display=st?'none':'block';
  g('stOpts').style.display=st?'block':'none';
}
async function post(u,body){
  await fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:body?JSON.stringify(body):'{}'});
  refresh();
}
async function submitPin(){ await post('/api/pair',{pin:g('pin').value.trim()}); }
async function key(k){ await post('/api/key',{key:k}); }
async function saveCfg(){
  await post('/api/config',{
    wifi_ssid:g('ssid').value.trim(),
    wifi_pass:g('wpass').value,
    ps4_ip:g('ps4ip').value.trim(),
    pass_code:g('passcode').value.trim(),
    account_id:g('acct').value.trim(),
    user_credential:g('cred').value.trim(),
    launch_mode:g('lmode').value,
    rc_macro:g('macro').value.trim(),
    rc_key_delay_ms:parseInt(g('rcdelay').value,10)||80,
    title_id:g('tid').value.trim(),
    exploit_delay_ms:parseInt(g('delay').value,10)||10000,
    poll_interval_ms:parseInt(g('poll').value,10)||250,
    auto_trigger:g('autotrig').checked,
    boot_transition_only:g('bootonly').checked,
    use_boot2:g('useboot2').checked,
    system_companion:g('syscomp').checked,
    press_ps_after_delay:g('pressps').checked,
    wait_for_handshake:g('waiths').checked,
    dns_enabled:g('dnsen').checked,
    dns_redirect_domain:g('dnsdom').value.trim(),
    dns_redirect_ip:g('dnsip').value.trim(),
    dns_upstream:g('dnsup').value.trim(),
    dns_block_sony:g('dnsblk').checked
  });
}
let loaded=false;
async function refresh(){
  const r=await fetch('/api/status'); const d=await r.json();
  g('st').textContent=d.state;
  g('msg').textContent=d.message;
  g('ps4info').textContent=`Wi-Fi: ${d.ip} (${d.ap_mode?'SoftAP':'STA'}) | PS4: ${d.ps4_ip||'searching'} (${d.ps4_status}) | Paired: ${d.paired}`;
  if(d.dns){
    const on=d.config.dns_enabled?'ON':'OFF';
    const last=d.dns.last_domain?` | Last: ${d.dns.last_domain}`:'';
    g('dnsinfo').textContent=`DNS (UDP 53): ${on} | Redirected: ${d.dns.redirected} | Blocked: ${d.dns.blocked} | Forwarded: ${d.dns.forwarded}${last}`;
  }
  g('pinCard').style.display=(d.state==='pairing_pin_needed'||!d.paired)?'block':'none';
  if(document.activeElement!==g('cred')&&d.config.user_credential){
    g('cred').value=d.config.user_credential;
  }
  if(!loaded){
    loaded=true;
    g('ssid').value=d.config.wifi_ssid||'';
    g('ps4ip').value=d.config.ps4_ip||'';
    g('cred').value=d.config.user_credential||'';
    g('lmode').value=d.config.launch_mode||'users_guide';
    g('macro').value=d.config.rc_macro||'';
    g('rcdelay').value=d.config.rc_key_delay_ms||80;
    g('tid').value=d.config.title_id||'NPXS20102';
    g('delay').value=d.config.exploit_delay_ms;
    g('poll').value=d.config.poll_interval_ms;
    g('autotrig').checked=!!d.config.auto_trigger;
    g('bootonly').checked=!!d.config.boot_transition_only;
    g('useboot2').checked=!!d.config.use_boot2;
    g('syscomp').checked=!!d.config.system_companion;
    g('pressps').checked=!!d.config.press_ps_after_delay;
    g('waiths').checked=!!d.config.wait_for_handshake;
    g('dnsen').checked=!!d.config.dns_enabled;
    g('dnsdom').value=d.config.dns_redirect_domain||'manuals.playstation.net,manuals.playstation.com';
    g('dnsip').value=d.config.dns_redirect_ip||'';
    g('dnsup').value=d.config.dns_upstream||'';
    g('dnsblk').checked=!!d.config.dns_block_sony;
    syncModeUi();
  }
}
refresh(); setInterval(refresh,2000);
</script>
</body>
</html>)HTML";

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 4);
    for (char c : s) {
        switch (c) {
            case '"': out.append("\\\""); break;
            case '\\': out.append("\\\\"); break;
            case '\n': out.append("\\n"); break;
            case '\r': out.append("\\r"); break;
            case '\t': out.append("\\t"); break;
            default:
                if (static_cast<unsigned char>(c) >= 0x20) {
                    out.push_back(c);
                }
                break;
        }
    }
    return out;
}

/** Locate a key's value token inside a flat JSON object body. */
bool find_json_value(std::string_view body, std::string_view key, size_t& out_pos) {
    std::string pattern = "\"";
    pattern.append(key);
    pattern.push_back('"');

    size_t pos = 0;
    while ((pos = body.find(pattern, pos)) != std::string_view::npos) {
        size_t after = pos + pattern.size();
        while (after < body.size() && std::isspace(static_cast<unsigned char>(body[after]))) {
            ++after;
        }
        if (after < body.size() && body[after] == ':') {
            ++after;
            while (after < body.size() && std::isspace(static_cast<unsigned char>(body[after]))) {
                ++after;
            }
            out_pos = after;
            return after < body.size();
        }
        pos = after;
    }
    return false;
}

bool json_get_string(std::string_view body, std::string_view key, std::string& out) {
    size_t pos = 0;
    if (!find_json_value(body, key, pos) || body[pos] != '"') {
        return false;
    }
    ++pos;
    out.clear();
    while (pos < body.size()) {
        const char c = body[pos++];
        if (c == '"') {
            return true;
        }
        if (c == '\\' && pos < body.size()) {
            const char esc = body[pos++];
            switch (esc) {
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                default: out.push_back(esc); break;
            }
        } else {
            out.push_back(c);
        }
    }
    return false;
}

bool json_get_int(std::string_view body, std::string_view key, int& out) {
    size_t pos = 0;
    if (!find_json_value(body, key, pos)) {
        return false;
    }
    if (!std::isdigit(static_cast<unsigned char>(body[pos])) && body[pos] != '-') {
        return false;
    }
    out = std::atoi(std::string(body.substr(pos, 16)).c_str());
    return true;
}

bool json_get_bool(std::string_view body, std::string_view key, bool& out) {
    size_t pos = 0;
    if (!find_json_value(body, key, pos)) {
        return false;
    }
    if (body.substr(pos, 4) == "true") {
        out = true;
        return true;
    }
    if (body.substr(pos, 5) == "false") {
        out = false;
        return true;
    }
    return false;
}

std::string read_body(httpd_req_t* req) {
    const size_t len = std::min<size_t>(req->content_len, 2048);
    std::string body(len, '\0');
    size_t got = 0;
    while (got < len) {
        const int r = httpd_req_recv(req, body.data() + got, len - got);
        if (r <= 0) {
            body.resize(got);
            break;
        }
        got += static_cast<size_t>(r);
    }
    return body;
}

esp_err_t send_ok_json(httpd_req_t* req, bool ok) {
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, ok ? "{\"ok\":true}" : "{\"ok\":false}");
}

std::string get_host_header(httpd_req_t* req) {
    const size_t len = httpd_req_get_hdr_value_len(req, "Host");
    if (len == 0 || len > 255) {
        return {};
    }
    std::string host(len + 1, '\0');
    if (httpd_req_get_hdr_value_str(req, "Host", host.data(), host.size()) != ESP_OK) {
        return {};
    }
    host.resize(std::strlen(host.c_str()));
    const size_t colon = host.find(':');
    if (colon != std::string::npos) {
        host.resize(colon);
    }
    return host;
}

bool should_redirect_http_host(httpd_req_t* req, const AutoJbConfig& cfg) {
    if (cfg.dns_redirect_domain.empty() || ps4::build_redirect_url(cfg.dns_redirect_ip).empty()) {
        return false;
    }
    const std::string host = get_host_header(req);
    return !host.empty() && ps4::dns_domain_matches(host, cfg.dns_redirect_domain);
}

esp_err_t send_redirect_response(httpd_req_t* req, const AutoJbConfig& cfg) {
    std::string url = ps4::build_redirect_url(cfg.dns_redirect_ip);
    if (url.empty()) {
        url = "https://cnsllg.github.io/psx";
    }
    httpd_resp_set_status(req, "302 Found");
    httpd_resp_set_hdr(req, "Location", url.c_str());
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    httpd_resp_set_type(req, "text/html");
    const std::string body =
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<meta http-equiv='refresh' content='0;url=" + url + "'>"
        "<script>location.replace('" + url + "');</script></head>"
        "<body>Redirecting to <a href='" + url + "'>" + url + "</a>...</body></html>";
    return httpd_resp_send(req, body.data(), static_cast<ssize_t>(body.size()));
}

}  // namespace

WebServer::WebServer(AutoJbFsm& fsm, WifiManager& wifi, DnsServer& dns)
    : fsm_(fsm), wifi_(wifi), dns_(dns) {}

bool WebServer::start() {
    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    config.max_uri_handlers = 16;
    config.max_open_sockets = 5;
    config.lru_purge_enable = true;
    config.stack_size = 6144;
    config.uri_match_fn = httpd_uri_match_wildcard;

    if (httpd_start(&server_, &config) != ESP_OK) {
        ESP_LOGE(kTag, "httpd_start failed");
        return false;
    }

    const httpd_uri_t routes[] = {
        {"/", HTTP_GET, &WebServer::handle_index, this},
        {"/api/status", HTTP_GET, &WebServer::handle_status, this},
        {"/api/config", HTTP_POST, &WebServer::handle_config, this},
        {"/api/pair", HTTP_POST, &WebServer::handle_pair, this},
        {"/api/mim/start", HTTP_POST, &WebServer::handle_mim_start, this},
        {"/api/mim/stop", HTTP_POST, &WebServer::handle_mim_stop, this},
        {"/api/trigger", HTTP_POST, &WebServer::handle_trigger, this},
        {"/api/standby", HTTP_POST, &WebServer::handle_standby, this},
        {"/api/key", HTTP_POST, &WebServer::handle_key, this},
        {"/api/reboot", HTTP_POST, &WebServer::handle_reboot, this},
        {"/__autojb4/*", HTTP_GET, &WebServer::handle_handshake, this},
        {"/*", HTTP_GET, &WebServer::handle_wildcard, this},
    };
    for (const auto& r : routes) {
        httpd_register_uri_handler(server_, &r);
    }

    httpd_ssl_config_t ssl_cfg = HTTPD_SSL_CONFIG_DEFAULT();
    ssl_cfg.httpd.ctrl_port = 32769;
    ssl_cfg.httpd.max_uri_handlers = 6;
    ssl_cfg.httpd.max_open_sockets = 3;
    ssl_cfg.httpd.lru_purge_enable = true;
    ssl_cfg.httpd.stack_size = 8192;
    ssl_cfg.httpd.uri_match_fn = httpd_uri_match_wildcard;
    ssl_cfg.servercert = reinterpret_cast<const uint8_t*>(kRedirectCertPem);
    ssl_cfg.servercert_len = sizeof(kRedirectCertPem);
    ssl_cfg.prvtkey_pem = reinterpret_cast<const uint8_t*>(kRedirectKeyPem);
    ssl_cfg.prvtkey_len = sizeof(kRedirectKeyPem);
    if (httpd_ssl_start(&https_server_, &ssl_cfg) == ESP_OK) {
        const httpd_uri_t tls_hs{"/__autojb4/*", HTTP_GET, &WebServer::handle_handshake, this};
        const httpd_uri_t tls_route{"/*", HTTP_GET, &WebServer::handle_https_redirect, this};
        httpd_register_uri_handler(https_server_, &tls_hs);
        httpd_register_uri_handler(https_server_, &tls_route);
        ESP_LOGI(kTag, "HTTPS redirect server listening on port 443");
    } else {
        ESP_LOGW(kTag, "httpd_ssl_start (port 443) failed");
    }
    return true;
}

esp_err_t WebServer::handle_handshake(httpd_req_t* req) {
    auto* self = static_cast<WebServer*>(req->user_ctx);
    const std::string_view uri(req->uri);
    if (uri.rfind("/__autojb4/start", 0) == 0) {
        self->fsm_.notify_payload_signal(PayloadSignal::Start);
    } else if (uri.rfind("/__autojb4/done", 0) == 0) {
        self->fsm_.notify_payload_signal(PayloadSignal::Done);
    } else if (uri.rfind("/__autojb4/fail", 0) == 0) {
        self->fsm_.notify_payload_signal(PayloadSignal::Fail);
    }
    httpd_resp_set_hdr(req, "Access-Control-Allow-Origin", "*");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return send_ok_json(req, true);
}

esp_err_t WebServer::handle_index(httpd_req_t* req) {
    auto* self = static_cast<WebServer*>(req->user_ctx);
    const AutoJbConfig cfg = self->fsm_.get_config();
    if (should_redirect_http_host(req, cfg)) {
        return send_redirect_response(req, cfg);
    }
    httpd_resp_set_type(req, "text/html");
    return httpd_resp_send(req, kIndexHtml, HTTPD_RESP_USE_STRLEN);
}

esp_err_t WebServer::handle_wildcard(httpd_req_t* req) {
    auto* self = static_cast<WebServer*>(req->user_ctx);
    const AutoJbConfig cfg = self->fsm_.get_config();
    if (should_redirect_http_host(req, cfg)) {
        return send_redirect_response(req, cfg);
    }
    httpd_resp_send_err(req, HTTPD_404_NOT_FOUND, "Not Found");
    return ESP_OK;
}

esp_err_t WebServer::handle_https_redirect(httpd_req_t* req) {
    auto* self = static_cast<WebServer*>(req->user_ctx);
    return send_redirect_response(req, self->fsm_.get_config());
}

esp_err_t WebServer::handle_status(httpd_req_t* req) {
    auto* self = static_cast<WebServer*>(req->user_ctx);
    const AutoJbStatus st = self->fsm_.get_status();
    const AutoJbConfig cfg = self->fsm_.get_config();
    const DnsStats dns = self->dns_.get_stats();

    std::string json;
    json.reserve(1536);
    json += "{";
    json += "\"state\":\"" + json_escape(st.state_name) + "\",";
    json += "\"message\":\"" + json_escape(st.message) + "\",";
    json += "\"ip\":\"" + json_escape(self->wifi_.ip_address()) + "\",";
    json += "\"ap_mode\":" + std::string(self->wifi_.is_ap_mode() ? "true" : "false") + ",";
    json += "\"ps4_ip\":\"" + json_escape(st.ps4_ip) + "\",";
    json += "\"ps4_name\":\"" + json_escape(st.ps4_name) + "\",";
    json += "\"ps4_status\":" + std::to_string(st.ps4_status_code) + ",";
    json += "\"running_app_titleid\":\"" + json_escape(st.running_app_titleid) + "\",";
    json += "\"session_latched\":" + std::string(st.session_latched ? "true" : "false") + ",";
    json += "\"paired\":" + std::string(st.paired ? "true" : "false") + ",";
    json += "\"dns\":{";
    json += "\"total\":" + std::to_string(dns.total) + ",";
    json += "\"redirected\":" + std::to_string(dns.redirected) + ",";
    json += "\"blocked\":" + std::to_string(dns.blocked) + ",";
    json += "\"forwarded\":" + std::to_string(dns.forwarded) + ",";
    json += "\"last_domain\":\"" + json_escape(dns.last_domain) + "\"},";
    json += "\"config\":{";
    json += "\"wifi_ssid\":\"" + json_escape(cfg.wifi_ssid) + "\",";
    json += "\"ps4_ip\":\"" + json_escape(cfg.ps4_ip) + "\",";
    json += "\"user_credential\":\"" + json_escape(cfg.user_credential) + "\",";
    json += "\"launch_mode\":\"" + json_escape(cfg.launch_mode) + "\",";
    json += "\"rc_macro\":\"" + json_escape(cfg.rc_macro) + "\",";
    json += "\"rc_key_delay_ms\":" + std::to_string(cfg.rc_key_delay_ms) + ",";
    json += "\"title_id\":\"" + json_escape(cfg.title_id) + "\",";
    json += "\"exploit_delay_ms\":" + std::to_string(cfg.exploit_delay_ms) + ",";
    json += "\"poll_interval_ms\":" + std::to_string(cfg.poll_interval_ms) + ",";
    json += "\"auto_trigger\":" + std::string(cfg.auto_trigger ? "true" : "false") + ",";
    json += "\"boot_transition_only\":" + std::string(cfg.boot_transition_only ? "true" : "false") + ",";
    json += "\"use_boot2\":" + std::string(cfg.use_boot2 ? "true" : "false") + ",";
    json += "\"system_companion\":" + std::string(cfg.system_companion ? "true" : "false") + ",";
    json += "\"press_ps_after_delay\":" + std::string(cfg.press_ps_after_delay ? "true" : "false") + ",";
    json += "\"wait_for_handshake\":" + std::string(cfg.wait_for_handshake ? "true" : "false") + ",";
    json += "\"dns_enabled\":" + std::string(cfg.dns_enabled ? "true" : "false") + ",";
    json += "\"dns_redirect_domain\":\"" + json_escape(cfg.dns_redirect_domain) + "\",";
    json += "\"dns_redirect_ip\":\"" + json_escape(cfg.dns_redirect_ip) + "\",";
    json += "\"dns_upstream\":\"" + json_escape(cfg.dns_upstream) + "\",";
    json += "\"dns_block_sony\":" + std::string(cfg.dns_block_sony ? "true" : "false");
    json += "}}";

    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, json.c_str());
}

esp_err_t WebServer::handle_config(httpd_req_t* req) {
    auto* self = static_cast<WebServer*>(req->user_ctx);
    const std::string body = read_body(req);
    if (body.empty() || body.front() != '{') {
        httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON");
        return ESP_FAIL;
    }

    AutoJbConfig cfg = self->fsm_.get_config();
    std::string val;
    if (json_get_string(body, "wifi_ssid", val)) cfg.wifi_ssid = val;
    if (json_get_string(body, "wifi_pass", val) && !val.empty()) cfg.wifi_pass = val;
    if (json_get_string(body, "ps4_ip", val)) cfg.ps4_ip = val;
    if (json_get_string(body, "pass_code", val) && !val.empty()) cfg.pass_code = val;
    if (json_get_string(body, "launch_mode", val) &&
        (val == "users_guide" || val == "start_title" || val == "vue_app")) {
        cfg.launch_mode = val;
    }
    if (json_get_string(body, "rc_macro", val) && !val.empty()) {
        std::vector<ps4::RemoteStep> parsed;
        if (!ps4::parse_remote_macro(val, parsed)) {
            httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid rc_macro");
            return ESP_FAIL;
        }
        cfg.rc_macro = val;
    }
    if (json_get_string(body, "title_id", val) && !val.empty()) cfg.title_id = val;
    if (json_get_string(body, "dns_redirect_domain", val)) {
        cfg.dns_redirect_domain = val.empty() ? "manuals.playstation.net,manuals.playstation.com" : val;
    }
    if (json_get_string(body, "dns_redirect_ip", val)) cfg.dns_redirect_ip = val;
    if (json_get_string(body, "dns_upstream", val)) cfg.dns_upstream = val;

    if (json_get_string(body, "account_id", val) && !val.empty()) {
        std::string hashed;
        if (ps4_crypto::account_id_to_credential(val, hashed)) {
            cfg.user_credential = hashed;
            cfg.paired = false;
        }
    } else if (json_get_string(body, "user_credential", val)) {
        if (cfg.user_credential != val) {
            cfg.user_credential = val;
            cfg.paired = false;
        }
    }

    int num = 0;
    if (json_get_int(body, "rc_key_delay_ms", num)) {
        cfg.rc_key_delay_ms = static_cast<uint32_t>(std::clamp(num, 50, 2000));
    }
    if (json_get_int(body, "exploit_delay_ms", num)) {
        cfg.exploit_delay_ms = static_cast<uint32_t>(std::max(1000, num));
    }
    if (json_get_int(body, "poll_interval_ms", num)) {
        cfg.poll_interval_ms = static_cast<uint32_t>(std::max(100, num));
    }
    bool flag = true;
    if (json_get_bool(body, "auto_trigger", flag)) {
        cfg.auto_trigger = flag;
    }
    if (json_get_bool(body, "boot_transition_only", flag)) {
        cfg.boot_transition_only = flag;
    }
    if (json_get_bool(body, "use_boot2", flag)) {
        cfg.use_boot2 = flag;
    }
    if (json_get_bool(body, "system_companion", flag)) {
        cfg.system_companion = flag;
    }
    if (json_get_bool(body, "press_ps_after_delay", flag)) {
        cfg.press_ps_after_delay = flag;
    }
    if (json_get_bool(body, "wait_for_handshake", flag)) {
        cfg.wait_for_handshake = flag;
    }
    if (json_get_bool(body, "dns_enabled", flag)) {
        cfg.dns_enabled = flag;
    }
    if (json_get_bool(body, "dns_block_sony", flag)) {
        cfg.dns_block_sony = flag;
    }

    return send_ok_json(req, self->fsm_.update_config(cfg));
}

esp_err_t WebServer::handle_pair(httpd_req_t* req) {
    auto* self = static_cast<WebServer*>(req->user_ctx);
    const std::string body = read_body(req);
    std::string pin;
    if (!json_get_string(body, "pin", pin) || pin.empty()) {
        httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Missing pin");
        return ESP_FAIL;
    }
    self->fsm_.submit_pin(pin);
    return send_ok_json(req, true);
}

esp_err_t WebServer::handle_mim_start(httpd_req_t* req) {
    static_cast<WebServer*>(req->user_ctx)->fsm_.start_mim();
    return send_ok_json(req, true);
}

esp_err_t WebServer::handle_mim_stop(httpd_req_t* req) {
    static_cast<WebServer*>(req->user_ctx)->fsm_.stop_mim();
    return send_ok_json(req, true);
}

esp_err_t WebServer::handle_trigger(httpd_req_t* req) {
    static_cast<WebServer*>(req->user_ctx)->fsm_.trigger_now();
    return send_ok_json(req, true);
}

esp_err_t WebServer::handle_standby(httpd_req_t* req) {
    static_cast<WebServer*>(req->user_ctx)->fsm_.request_standby();
    return send_ok_json(req, true);
}

esp_err_t WebServer::handle_key(httpd_req_t* req) {
    auto* self = static_cast<WebServer*>(req->user_ctx);
    const std::string body = read_body(req);
    std::string key;
    ps4::RemoteOp op{};
    if (!json_get_string(body, "key", key) || !ps4::parse_remote_op(key, op)) {
        httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid key");
        return ESP_FAIL;
    }
    self->fsm_.send_key(key);
    return send_ok_json(req, true);
}

esp_err_t WebServer::handle_reboot(httpd_req_t* req) {
    const esp_err_t err = send_ok_json(req, true);
    esp_restart();
    return err;
}
