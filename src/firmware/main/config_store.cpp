#include "config_store.hpp"

#include "esp_log.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "ps4_protocol/macro.hpp"
#include "sdkconfig.h"

namespace {

constexpr const char* kTag = "config_store";
constexpr const char* kNamespace = "autojb4";

std::string read_str(nvs_handle_t handle, const char* key, const char* fallback) {
    size_t required = 0;
    esp_err_t err = nvs_get_str(handle, key, nullptr, &required);
    if (err != ESP_OK || required == 0) {
        return fallback ? std::string(fallback) : std::string();
    }
    std::string value(required - 1, '\0');
    err = nvs_get_str(handle, key, value.data(), &required);
    if (err != ESP_OK) {
        return fallback ? std::string(fallback) : std::string();
    }
    return value;
}

uint32_t read_u32(nvs_handle_t handle, const char* key, uint32_t fallback) {
    uint32_t value = fallback;
    if (nvs_get_u32(handle, key, &value) != ESP_OK) {
        return fallback;
    }
    return value;
}

bool read_bool(nvs_handle_t handle, const char* key, bool fallback) {
    uint8_t value = fallback ? 1 : 0;
    if (nvs_get_u8(handle, key, &value) != ESP_OK) {
        return fallback;
    }
    return value != 0;
}

void apply_defaults(AutoJbConfig& out) {
    out.wifi_ssid = CONFIG_AUTOJB4_DEFAULT_WIFI_SSID;
    out.wifi_pass = CONFIG_AUTOJB4_DEFAULT_WIFI_PASS;
    out.ps4_ip.clear();
    out.user_credential = CONFIG_AUTOJB4_DEFAULT_CREDENTIAL;
    out.pass_code.clear();
    out.title_id = CONFIG_AUTOJB4_BROWSER_TITLE_ID;
    out.launch_mode = "users_guide";
    out.rc_macro = ps4::kDefaultUsersGuideMacro;
    out.rc_key_delay_ms = 80;
    out.exploit_delay_ms = CONFIG_AUTOJB4_EXPLOIT_DELAY_MS;
    out.poll_interval_ms = CONFIG_AUTOJB4_POLL_INTERVAL_MS;
    out.auto_trigger = true;
    out.boot_transition_only = true;
    out.use_boot2 = false;
    out.system_companion = true;
    out.press_ps_after_delay = false;
    out.wait_for_handshake = true;
    out.paired = false;
    out.dns_enabled = true;
    out.dns_redirect_domain = "manuals.playstation.net,manuals.playstation.com";
    out.dns_redirect_ip = "https://cnsllg.github.io/psx";
    out.dns_upstream = "62.210.38.117";
    out.dns_block_sony = true;
}

}  // namespace

bool ConfigStore::load(AutoJbConfig& out) {
    apply_defaults(out);

    nvs_handle_t handle = 0;
    esp_err_t err = nvs_open(kNamespace, NVS_READWRITE, &handle);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGI(kTag, "No saved NVS config yet; using defaults");
        return true;
    }
    if (err != ESP_OK) {
        ESP_LOGE(kTag, "nvs_open failed: %s", esp_err_to_name(err));
        return false;
    }

    out.wifi_ssid = read_str(handle, "wifi_ssid", CONFIG_AUTOJB4_DEFAULT_WIFI_SSID);
    out.wifi_pass = read_str(handle, "wifi_pass", CONFIG_AUTOJB4_DEFAULT_WIFI_PASS);
    out.ps4_ip = read_str(handle, "ps4_ip", "");
    out.user_credential = read_str(handle, "user_cred", CONFIG_AUTOJB4_DEFAULT_CREDENTIAL);
    out.pass_code = read_str(handle, "pass_code", "");
    out.title_id = read_str(handle, "title_id", CONFIG_AUTOJB4_BROWSER_TITLE_ID);
    out.launch_mode = read_str(handle, "launch_mode", "users_guide");
    out.rc_macro = read_str(handle, "rc_macro", ps4::kDefaultUsersGuideMacro);
    out.rc_key_delay_ms = read_u32(handle, "rc_delay", 80);
    out.exploit_delay_ms = read_u32(handle, "exp_delay", CONFIG_AUTOJB4_EXPLOIT_DELAY_MS);
    out.poll_interval_ms = read_u32(handle, "poll_ms", CONFIG_AUTOJB4_POLL_INTERVAL_MS);
    out.auto_trigger = read_bool(handle, "auto_trig", true);
    out.boot_transition_only = read_bool(handle, "boot_only", true);
    out.use_boot2 = read_bool(handle, "use_boot2", false);
    out.system_companion = read_bool(handle, "sys_comp", true);
    out.press_ps_after_delay = read_bool(handle, "press_ps", false);
    out.wait_for_handshake = read_bool(handle, "wait_hs", true);
    out.paired = read_bool(handle, "paired", false);
    out.dns_enabled = read_bool(handle, "dns_en", true);
    out.dns_redirect_domain = read_str(handle, "dns_dom", "manuals.playstation.net,manuals.playstation.com");
    if (out.dns_redirect_domain.empty()) {
        out.dns_redirect_domain = "manuals.playstation.net,manuals.playstation.com";
    }
    out.dns_redirect_ip = read_str(handle, "dns_ip", "https://cnsllg.github.io/psx");
    out.dns_upstream = read_str(handle, "dns_up", "62.210.38.117");
    out.dns_block_sony = read_bool(handle, "dns_blk", true);

    if (!read_bool(handle, "dns_v3", false)) {
        if (out.dns_redirect_domain == "manuals.playstation.net") {
            out.dns_redirect_domain = "manuals.playstation.net,manuals.playstation.com";
            nvs_set_str(handle, "dns_dom", out.dns_redirect_domain.c_str());
        }
        if (out.dns_redirect_ip.empty() || out.dns_redirect_ip == "e4.alexutzu.pro") {
            out.dns_redirect_ip = "https://cnsllg.github.io/psx";
            nvs_set_str(handle, "dns_ip", out.dns_redirect_ip.c_str());
        }
        nvs_set_u8(handle, "dns_v3", 1);
        nvs_commit(handle);
    }

    // Fork migration: upstream installs stored the Entry4 default in NVS;
    // move them to this fork's default exploit host exactly once.
    if (!read_bool(handle, "host_v1", false)) {
        if (out.dns_redirect_ip == "https://e4.alexutzu.pro/auto" ||
            out.dns_redirect_ip == "e4.alexutzu.pro") {
            out.dns_redirect_ip = "https://cnsllg.github.io/psx";
            nvs_set_str(handle, "dns_ip", out.dns_redirect_ip.c_str());
        }
        nvs_set_u8(handle, "host_v1", 1);
        nvs_commit(handle);
    }

    if (!read_bool(handle, "fast_v1", false)) {
        if (out.rc_key_delay_ms == 200) {
            out.rc_key_delay_ms = 80;
            nvs_set_u32(handle, "rc_delay", out.rc_key_delay_ms);
        }
        if (out.poll_interval_ms == 2000) {
            out.poll_interval_ms = CONFIG_AUTOJB4_POLL_INTERVAL_MS;
            nvs_set_u32(handle, "poll_ms", out.poll_interval_ms);
        }
        nvs_set_u8(handle, "fast_v1", 1);
        nvs_commit(handle);
    }

    if (!read_bool(handle, "dns_up_v1", false)) {
        if (out.dns_upstream.empty()) {
            out.dns_upstream = "62.210.38.117";
            nvs_set_str(handle, "dns_up", out.dns_upstream.c_str());
        }
        nvs_set_u8(handle, "dns_up_v1", 1);
        nvs_commit(handle);
    }

    nvs_close(handle);
    return true;
}

bool ConfigStore::save(const AutoJbConfig& cfg) {
    nvs_handle_t handle = 0;
    esp_err_t err = nvs_open(kNamespace, NVS_READWRITE, &handle);
    if (err != ESP_OK) {
        ESP_LOGE(kTag, "nvs_open RW failed: %s", esp_err_to_name(err));
        return false;
    }

    bool ok = true;
    ok = ok && (nvs_set_str(handle, "wifi_ssid", cfg.wifi_ssid.c_str()) == ESP_OK);
    ok = ok && (nvs_set_str(handle, "wifi_pass", cfg.wifi_pass.c_str()) == ESP_OK);
    ok = ok && (nvs_set_str(handle, "ps4_ip", cfg.ps4_ip.c_str()) == ESP_OK);
    ok = ok && (nvs_set_str(handle, "user_cred", cfg.user_credential.c_str()) == ESP_OK);
    ok = ok && (nvs_set_str(handle, "pass_code", cfg.pass_code.c_str()) == ESP_OK);
    ok = ok && (nvs_set_str(handle, "title_id", cfg.title_id.c_str()) == ESP_OK);
    ok = ok && (nvs_set_str(handle, "launch_mode", cfg.launch_mode.c_str()) == ESP_OK);
    ok = ok && (nvs_set_str(handle, "rc_macro", cfg.rc_macro.c_str()) == ESP_OK);
    ok = ok && (nvs_set_u32(handle, "rc_delay", cfg.rc_key_delay_ms) == ESP_OK);
    ok = ok && (nvs_set_u32(handle, "exp_delay", cfg.exploit_delay_ms) == ESP_OK);
    ok = ok && (nvs_set_u32(handle, "poll_ms", cfg.poll_interval_ms) == ESP_OK);
    ok = ok && (nvs_set_u8(handle, "auto_trig", cfg.auto_trigger ? 1 : 0) == ESP_OK);
    ok = ok && (nvs_set_u8(handle, "boot_only", cfg.boot_transition_only ? 1 : 0) == ESP_OK);
    ok = ok && (nvs_set_u8(handle, "use_boot2", cfg.use_boot2 ? 1 : 0) == ESP_OK);
    ok = ok && (nvs_set_u8(handle, "sys_comp", cfg.system_companion ? 1 : 0) == ESP_OK);
    ok = ok && (nvs_set_u8(handle, "press_ps", cfg.press_ps_after_delay ? 1 : 0) == ESP_OK);
    ok = ok && (nvs_set_u8(handle, "wait_hs", cfg.wait_for_handshake ? 1 : 0) == ESP_OK);
    ok = ok && (nvs_set_u8(handle, "paired", cfg.paired ? 1 : 0) == ESP_OK);
    ok = ok && (nvs_set_u8(handle, "dns_en", cfg.dns_enabled ? 1 : 0) == ESP_OK);
    ok = ok && (nvs_set_str(handle, "dns_dom", cfg.dns_redirect_domain.c_str()) == ESP_OK);
    ok = ok && (nvs_set_str(handle, "dns_ip", cfg.dns_redirect_ip.c_str()) == ESP_OK);
    ok = ok && (nvs_set_str(handle, "dns_up", cfg.dns_upstream.c_str()) == ESP_OK);
    ok = ok && (nvs_set_u8(handle, "dns_blk", cfg.dns_block_sony ? 1 : 0) == ESP_OK);
    ok = ok && (nvs_set_u8(handle, "dns_v3", 1) == ESP_OK);
    ok = ok && (nvs_set_u8(handle, "fast_v1", 1) == ESP_OK);
    ok = ok && (nvs_set_u8(handle, "dns_up_v1", 1) == ESP_OK);
    ok = ok && (nvs_commit(handle) == ESP_OK);

    nvs_close(handle);
    return ok;
}

bool ConfigStore::set_paired(bool paired) {
    nvs_handle_t handle = 0;
    if (nvs_open(kNamespace, NVS_READWRITE, &handle) != ESP_OK) {
        return false;
    }
    const bool ok = (nvs_set_u8(handle, "paired", paired ? 1 : 0) == ESP_OK) &&
                    (nvs_commit(handle) == ESP_OK);
    nvs_close(handle);
    return ok;
}
