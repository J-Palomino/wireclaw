/**
 * @file web_config.cpp
 * @brief Web-based configuration portal for runtime config changes
 *
 * Runs on port 80 during normal operation (not during setup portal).
 * REST API + PROGMEM single-page app for config, prompt, memory, status.
 */

#include "web_config.h"
#include <WebServer.h>
#include <ESPmDNS.h>
#include <WiFi.h>
#include <LittleFS.h>
#include <Update.h>
#include <esp_ota_ops.h>
#include <esp_task_wdt.h>
#include <WiFiClientSecure.h>
#include "version.h"
#include "rules.h"
#include "devices.h"
#include "usb_hid.h"

/* Externs from main.cpp */
extern char cfg_wifi_ssid[64];
extern char cfg_wifi_pass[64];
extern char cfg_api_key[128];
extern char cfg_model[64];
extern char cfg_device_name[32];
extern char cfg_api_base_url[128];
extern char cfg_nats_host[64];
extern int  cfg_nats_port;
extern char cfg_telegram_token[64];
extern char cfg_telegram_chat_id[16];
extern char cfg_system_prompt[4096];
extern char cfg_timezone[64];
extern int  cfg_telegram_cooldown;
extern bool g_nats_enabled;
extern bool g_nats_connected;
extern bool g_telegram_enabled;

extern const char *chatWithLLM(const char *userMessage);

static WebServer server(80);

/*============================================================================
 * Helpers (duplicated from main.cpp / setup_portal.cpp -- they're static there)
 *============================================================================*/

static int wcReadFile(const char *path, char *buf, int buf_len) {
    File f = LittleFS.open(path, "r");
    if (!f) return -1;
    int len = f.readBytes(buf, buf_len - 1);
    buf[len] = '\0';
    f.close();
    return len;
}

static bool wcJsonGetString(const char *json, const char *key,
                             char *dst, int dst_len) {
    char pattern[64];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    const char *p = strstr(json, pattern);
    if (!p) return false;
    p += strlen(pattern);
    while (*p == ' ' || *p == ':') p++;
    if (*p != '"') return false;
    p++;
    int w = 0;
    while (*p && *p != '"' && w < dst_len - 1) {
        if (*p == '\\' && *(p + 1)) { p++; }
        dst[w++] = *p++;
    }
    dst[w] = '\0';
    return w > 0;
}

static void wcWriteJsonEscaped(File &f, const char *s) {
    f.print('"');
    while (*s) {
        if (*s == '"' || *s == '\\') f.print('\\');
        if (*s == '\n') { f.print("\\n"); s++; continue; }
        if ((uint8_t)*s >= 0x20) f.print(*s);
        s++;
    }
    f.print('"');
}

/** JSON-escape into a buffer (for API responses) */
static int jsonEscapeBuf(char *dst, int dst_len, const char *src) {
    int w = 0;
    for (int i = 0; src[i] && w < dst_len - 2; i++) {
        char c = src[i];
        if (c == '"' || c == '\\') {
            if (w + 2 >= dst_len) break;
            dst[w++] = '\\'; dst[w++] = c;
        } else if (c == '\n') {
            if (w + 2 >= dst_len) break;
            dst[w++] = '\\'; dst[w++] = 'n';
        } else if (c == '\r' || (uint8_t)c < 0x20) {
            /* skip control chars */
        } else {
            dst[w++] = c;
        }
    }
    dst[w] = '\0';
    return w;
}

/** Mask a sensitive string: show last 4 chars prefixed with "..." */
static void maskSensitive(const char *src, char *dst, int dst_len) {
    int len = strlen(src);
    if (len == 0) { dst[0] = '\0'; return; }
    if (len <= 4) {
        snprintf(dst, dst_len, "****");
    } else {
        snprintf(dst, dst_len, "...%s", src + len - 4);
    }
}

/*============================================================================
 * REST API Handlers
 *============================================================================*/

static void handleGetConfig() {
    static char buf[768];
    char masked_key[16], masked_pass[16], masked_tg[16];
    maskSensitive(cfg_api_key, masked_key, sizeof(masked_key));
    maskSensitive(cfg_wifi_pass, masked_pass, sizeof(masked_pass));
    maskSensitive(cfg_telegram_token, masked_tg, sizeof(masked_tg));

    snprintf(buf, sizeof(buf),
        "{"
        "\"wifi_ssid\":\"%s\","
        "\"wifi_pass\":\"%s\","
        "\"api_key\":\"%s\","
        "\"model\":\"%s\","
        "\"device_name\":\"%s\","
        "\"api_base_url\":\"%s\","
        "\"nats_host\":\"%s\","
        "\"nats_port\":\"%d\","
        "\"timezone\":\"%s\","
        "\"telegram_token\":\"%s\","
        "\"telegram_chat_id\":\"%s\","
        "\"telegram_cooldown\":\"%d\""
        "}",
        cfg_wifi_ssid, masked_pass, masked_key, cfg_model,
        cfg_device_name, cfg_api_base_url,
        cfg_nats_host, cfg_nats_port, cfg_timezone,
        masked_tg, cfg_telegram_chat_id, cfg_telegram_cooldown);

    server.send(200, "application/json", buf);
}

/** Check if a value is a masked sentinel (starts with "..." or "****") */
static bool isMasked(const char *val) {
    if (val[0] == '\0') return false;
    if (strncmp(val, "...", 3) == 0) return true;
    if (strncmp(val, "****", 4) == 0) return true;
    return false;
}

static void handlePostConfig() {
    if (!server.hasArg("plain")) {
        server.send(400, "application/json", "{\"error\":\"no body\"}");
        return;
    }

    const String &body = server.arg("plain");

    /* Read existing config to preserve masked fields */
    static char existing[1024];
    int elen = wcReadFile("/config.json", existing, sizeof(existing));
    if (elen <= 0) existing[0] = '\0';

    /* Parse each field from POST body, fall back to existing if masked */
    struct Field {
        const char *key;
        char val[128];
    };
    static const int NUM_FIELDS = 12;
    static Field fields[NUM_FIELDS];
    const char *keys[] = {
        "wifi_ssid", "wifi_pass", "api_key", "model", "device_name",
        "nats_host", "nats_port", "timezone",
        "api_base_url", "telegram_token", "telegram_chat_id", "telegram_cooldown"
    };

    for (int i = 0; i < NUM_FIELDS; i++) {
        fields[i].key = keys[i];
        fields[i].val[0] = '\0';

        char newVal[128] = {0};
        bool hasNew = wcJsonGetString(body.c_str(), keys[i], newVal, sizeof(newVal));

        if (hasNew && !isMasked(newVal)) {
            strncpy(fields[i].val, newVal, sizeof(fields[i].val) - 1);
        } else if (existing[0]) {
            wcJsonGetString(existing, keys[i], fields[i].val, sizeof(fields[i].val));
        }
    }

    /* Write complete config */
    File f = LittleFS.open("/config.json", "w");
    if (!f) {
        server.send(500, "application/json", "{\"error\":\"write failed\"}");
        return;
    }

    f.print("{\n");
    for (int i = 0; i < NUM_FIELDS; i++) {
        f.print("  \""); f.print(fields[i].key); f.print("\": ");
        wcWriteJsonEscaped(f, fields[i].val);
        if (i < NUM_FIELDS - 1) f.print(",");
        f.print("\n");
    }
    f.print("}\n");
    f.close();

    Serial.printf("[WebConfig] Config saved to /config.json\n");
    server.send(200, "application/json", "{\"ok\":true,\"message\":\"Config saved. Reboot to apply.\"}");
}

static void handleGetPrompt() {
    server.send(200, "text/plain", cfg_system_prompt);
}

static void handlePostPrompt() {
    if (!server.hasArg("plain")) {
        server.send(400, "text/plain", "no body");
        return;
    }
    const String &body = server.arg("plain");
    if (body.length() >= sizeof(cfg_system_prompt)) {
        server.send(400, "text/plain", "too large");
        return;
    }

    File f = LittleFS.open("/system_prompt.txt", "w");
    if (!f) {
        server.send(500, "text/plain", "write failed");
        return;
    }
    f.print(body);
    f.close();

    /* Update in-memory (live, no reboot needed) */
    strncpy(cfg_system_prompt, body.c_str(), sizeof(cfg_system_prompt) - 1);
    cfg_system_prompt[sizeof(cfg_system_prompt) - 1] = '\0';

    Serial.printf("[WebConfig] System prompt updated (%d chars)\n", (int)body.length());
    server.send(200, "text/plain", "ok");
}

static void handleGetMemory() {
    static char buf[512];
    int len = wcReadFile("/memory.txt", buf, sizeof(buf));
    if (len <= 0) buf[0] = '\0';
    server.send(200, "text/plain", buf);
}

static void handlePostMemory() {
    if (!server.hasArg("plain")) {
        server.send(400, "text/plain", "no body");
        return;
    }
    const String &body = server.arg("plain");

    File f = LittleFS.open("/memory.txt", "w");
    if (!f) {
        server.send(500, "text/plain", "write failed");
        return;
    }
    f.print(body);
    f.close();

    Serial.printf("[WebConfig] Memory updated (%d chars)\n", (int)body.length());
    server.send(200, "text/plain", "ok");
}

static void handleGetStatus() {
    static char buf[512];
    unsigned long uptime = millis() / 1000;
    unsigned long days = uptime / 86400;
    unsigned long hours = (uptime % 86400) / 3600;
    unsigned long mins = (uptime % 3600) / 60;
    unsigned long secs = uptime % 60;

    const esp_partition_t *running = esp_ota_get_running_partition();
    const char *ota_label = running ? running->label : "unknown";

    snprintf(buf, sizeof(buf),
        "{"
        "\"version\":\"%s\","
        "\"device_name\":\"%s\","
        "\"uptime\":\"%lud %luh %lum %lus\","
        "\"uptime_seconds\":%lu,"
        "\"heap_free\":%u,"
        "\"heap_total\":%u,"
        "\"wifi_ssid\":\"%s\","
        "\"wifi_ip\":\"%s\","
        "\"wifi_rssi\":%d,"
        "\"agency\":\"%s\","
        "\"nats\":\"%s\","
        "\"ota_partition\":\"%s\""
        "}",
        DAISYCLAW_VERSION, cfg_device_name,
        days, hours, mins, secs, uptime,
        ESP.getFreeHeap(), ESP.getHeapSize(),
        cfg_wifi_ssid, WiFi.localIP().toString().c_str(), WiFi.RSSI(),
        cfg_model,
        g_nats_enabled ? (g_nats_connected ? "connected" : "disconnected") : "disabled",
        ota_label);

    server.send(200, "application/json", buf);
}

static void handleReboot() {
    extern bool          g_reboot_pending;
    extern unsigned long g_reboot_at;
    server.send(200, "application/json", "{\"ok\":true,\"message\":\"Rebooting...\"}");
    g_reboot_pending = true;
    g_reboot_at = millis() + 2000; /* 2s: enough for HTTP response to flush */
}

/*============================================================================
 * OTA Firmware Update
 *============================================================================*/

static bool    ota_success  = false;
static String  ota_error    = "";
static size_t  ota_received = 0;

static void handleOTAUpload() {
    HTTPUpload &upload = server.upload();

    if (upload.status == UPLOAD_FILE_START) {
        ota_success  = false;
        ota_error    = "";
        ota_received = 0;
        Serial.printf("[OTA] Begin: %s\n", upload.filename.c_str());
        if (!Update.begin(UPDATE_SIZE_UNKNOWN)) {
            ota_error = Update.errorString();
            Serial.printf("[OTA] Begin failed: %s\n", ota_error.c_str());
        }
    } else if (upload.status == UPLOAD_FILE_WRITE) {
        if (!ota_error.length()) {
            esp_task_wdt_reset();
            if (Update.write(upload.buf, upload.currentSize) != upload.currentSize) {
                ota_error = Update.errorString();
                Serial.printf("[OTA] Write failed: %s\n", ota_error.c_str());
            }
            ota_received += upload.currentSize;
        }
    } else if (upload.status == UPLOAD_FILE_END) {
        if (!ota_error.length()) {
            if (Update.end(true)) {
                ota_success = true;
                Serial.printf("[OTA] Success: %u bytes\n", ota_received);
            } else {
                ota_error = Update.errorString();
                Serial.printf("[OTA] End failed: %s\n", ota_error.c_str());
            }
        }
    }
}

static void handleOTAComplete() {
    static char buf[256];
    if (ota_success) {
        snprintf(buf, sizeof(buf),
            "{\"ok\":true,\"message\":\"Update successful (%u bytes). Rebooting...\"}",
            (unsigned)ota_received);
        server.send(200, "application/json", buf);
        extern bool          g_reboot_pending;
        extern unsigned long g_reboot_at;
        g_reboot_pending = true;
        g_reboot_at = millis() + 2000;
    } else {
        snprintf(buf, sizeof(buf),
            "{\"ok\":false,\"error\":\"%s\"}", ota_error.c_str());
        server.send(500, "application/json", buf);
    }
}

/*============================================================================
 * Rules API
 *============================================================================*/

/** Format a single action into buf. Returns chars written. */
static int wcFormatAction(char *buf, int len, ActionType act, const char *actuator,
                          uint8_t pin, int32_t value, const char *nats_pay) {
    switch (act) {
    case ACT_LED_SET:
        return snprintf(buf, len, "led_set(%d,%d,%d)",
            (value>>16)&0xFF, (value>>8)&0xFF, value&0xFF);
    case ACT_TELEGRAM:
        return snprintf(buf, len, "telegram \"%s\"", nats_pay);
    case ACT_NATS_PUBLISH:
        return snprintf(buf, len, "nats_publish \"%s\"", nats_pay);
    case ACT_SERIAL_SEND:
        return snprintf(buf, len, "serial_send \"%s\"", nats_pay);
    case ACT_ACTUATOR:
        return snprintf(buf, len, "actuator %s val=%d", actuator, (int)value);
    case ACT_GPIO_WRITE:
        return snprintf(buf, len, "gpio_write pin=%d val=%d", pin, (int)value);
    default:
        return snprintf(buf, len, "%s", actionTypeName(act));
    }
}

static void handleGetRules() {
    static char buf[4096];
    int w = 0;

    const Rule *rules = ruleGetAll();
    w += snprintf(buf + w, sizeof(buf) - w, "[");

    bool first = true;
    for (int i = 0; i < MAX_RULES && w < (int)sizeof(buf) - 512; i++) {
        if (!rules[i].used) continue;
        const Rule *r = &rules[i];

        if (!first) w += snprintf(buf + w, sizeof(buf) - w, ",");
        first = false;

        /* Source description */
        char src[80];
        if (r->condition == COND_CHAINED) {
            snprintf(src, sizeof(src), "chained");
        } else if (r->sensor_name[0]) {
            snprintf(src, sizeof(src), "%s %s %d",
                r->sensor_name, conditionOpName(r->condition), (int)r->threshold);
        } else {
            snprintf(src, sizeof(src), "gpio %s %d",
                conditionOpName(r->condition), (int)r->threshold);
        }

        /* ON/OFF action descriptions */
        char on_act[128], off_act[128];
        wcFormatAction(on_act, sizeof(on_act), r->on_action, r->on_actuator,
                       r->on_pin, r->on_value, r->on_nats_pay);
        off_act[0] = '\0';
        if (r->has_off_action)
            wcFormatAction(off_act, sizeof(off_act), r->off_action, r->off_actuator,
                           r->off_pin, r->off_value, r->off_nats_pay);

        /* Chain description */
        char chain[64];
        chain[0] = '\0';
        int cw = 0;
        if (r->chain_id[0])
            cw += snprintf(chain + cw, sizeof(chain) - cw, "->%s (%us)",
                r->chain_id, (unsigned)(r->chain_delay_ms / 1000));
        if (r->chain_off_id[0])
            snprintf(chain + cw, sizeof(chain) - cw, "%soff->%s (%us)",
                cw ? " " : "", r->chain_off_id, (unsigned)(r->chain_off_delay_ms / 1000));

        /* JSON-escape all display strings */
        char e_name[64], e_on[160], e_off[160], e_src[96], e_chain[80];
        jsonEscapeBuf(e_name, sizeof(e_name), r->name);
        jsonEscapeBuf(e_on, sizeof(e_on), on_act);
        jsonEscapeBuf(e_off, sizeof(e_off), off_act);
        jsonEscapeBuf(e_src, sizeof(e_src), src);
        jsonEscapeBuf(e_chain, sizeof(e_chain), chain);

        uint32_t eval_ago = r->last_eval ? (millis() - r->last_eval) / 1000 : 0;
        w += snprintf(buf + w, sizeof(buf) - w,
            "{\"id\":\"%s\",\"name\":\"%s\",\"en\":%s,"
            "\"src\":\"%s\",\"on\":\"%s\",\"off\":\"%s\","
            "\"chain\":\"%s\",\"val\":%.1f,\"fired\":%s,"
            "\"eval\":%u,\"every\":%u}",
            r->id, e_name, r->enabled ? "true" : "false",
            e_src, e_on, e_off, e_chain,
            r->last_reading, r->fired ? "true" : "false",
            (unsigned)eval_ago, (unsigned)(r->interval_ms / 1000));
    }

    w += snprintf(buf + w, sizeof(buf) - w, "]");
    server.send(200, "application/json", buf);
}

static void handleDeleteRule() {
    if (!server.hasArg("plain")) {
        server.send(400, "application/json", "{\"ok\":false,\"error\":\"no body\"}");
        return;
    }
    char id[RULE_ID_LEN];
    if (!wcJsonGetString(server.arg("plain").c_str(), "id", id, sizeof(id))) {
        server.send(400, "application/json", "{\"ok\":false,\"error\":\"missing id\"}");
        return;
    }
    bool ok = ruleDelete(id);
    if (ok) rulesSave();
    server.send(ok ? 200 : 404, "application/json",
        ok ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"not found\"}");
}

/*============================================================================
 * Devices API
 *============================================================================*/

static bool isInternalDevice(DeviceKind kind) {
    return kind == DEV_SENSOR_INTERNAL_TEMP ||
           kind == DEV_SENSOR_CLOCK_HOUR ||
           kind == DEV_SENSOR_CLOCK_MINUTE ||
           kind == DEV_SENSOR_CLOCK_HHMM;
}

static void handleGetDevices() {
    static char buf[2048];
    int w = 0;

    Device *devs = deviceGetAll();
    w += snprintf(buf + w, sizeof(buf) - w, "[");

    bool first = true;
    for (int i = 0; i < MAX_DEVICES && w < (int)sizeof(buf) - 256; i++) {
        if (!devs[i].used) continue;
        Device *d = &devs[i];

        if (!first) w += snprintf(buf + w, sizeof(buf) - w, ",");
        first = false;

        /* Read current value */
        char val_str[32];
        if (deviceIsActuator(d->kind)) {
            if (d->kind == DEV_ACTUATOR_PWM)
                snprintf(val_str, sizeof(val_str), "%d/255", d->last_value);
            else
                snprintf(val_str, sizeof(val_str), "%s", d->last_value ? "ON" : "OFF");
        } else {
            float val = deviceReadSensor(d);
            if (d->unit[0])
                snprintf(val_str, sizeof(val_str), "%.1f %s", val, d->unit);
            else
                snprintf(val_str, sizeof(val_str), "%.1f", val);
        }

        /* Pin display */
        char pin_str[16];
        if (d->pin == PIN_NONE)
            snprintf(pin_str, sizeof(pin_str), "virtual");
        else
            snprintf(pin_str, sizeof(pin_str), "%d", d->pin);

        /* Extra info: NATS subject or serial baud */
        char extra[48];
        extra[0] = '\0';
        if (d->kind == DEV_SENSOR_NATS_VALUE && d->nats_subject[0])
            snprintf(extra, sizeof(extra), "%s", d->nats_subject);
        else if (d->kind == DEV_SENSOR_SERIAL_TEXT && d->baud > 0)
            snprintf(extra, sizeof(extra), "%u baud", (unsigned)d->baud);

        /* Last message for NATS and serial_text sensors */
        char msg[80];
        msg[0] = '\0';
        if (d->kind == DEV_SENSOR_NATS_VALUE && d->nats_msg[0])
            snprintf(msg, sizeof(msg), "%s", d->nats_msg);
        else if (d->kind == DEV_SENSOR_SERIAL_TEXT && serialTextGetMsg()[0])
            snprintf(msg, sizeof(msg), "%s", serialTextGetMsg());

        /* JSON-escape name, extra, msg */
        char e_name[48], e_extra[64], e_msg[96];
        jsonEscapeBuf(e_name, sizeof(e_name), d->name);
        jsonEscapeBuf(e_extra, sizeof(e_extra), extra);
        jsonEscapeBuf(e_msg, sizeof(e_msg), msg);

        w += snprintf(buf + w, sizeof(buf) - w,
            "{\"name\":\"%s\",\"kind\":\"%s\",\"pin\":\"%s\","
            "\"value\":\"%s\",\"extra\":\"%s\",\"msg\":\"%s\",\"internal\":%s",
            e_name, deviceKindName(d->kind), pin_str,
            val_str, e_extra, e_msg,
            isInternalDevice(d->kind) ? "true" : "false");

        /* Append history array for sensors with recorded readings */
        int hcount = d->history_full ? DEV_HISTORY_LEN : d->history_idx;
        if (hcount > 0) {
            w += snprintf(buf + w, sizeof(buf) - w, ",\"hist\":[");
            int hstart = d->history_full ? d->history_idx : 0;
            for (int h = 0; h < hcount; h++) {
                if (h > 0) buf[w++] = ',';
                int idx = (hstart + h) % DEV_HISTORY_LEN;
                w += snprintf(buf + w, sizeof(buf) - w, "%.1f", d->history[idx]);
            }
            w += snprintf(buf + w, sizeof(buf) - w, "]");
        }

        buf[w++] = '}';
    }

    w += snprintf(buf + w, sizeof(buf) - w, "]");
    server.send(200, "application/json", buf);
}

static void handleDeleteDevice() {
    if (!server.hasArg("plain")) {
        server.send(400, "application/json", "{\"ok\":false,\"error\":\"no body\"}");
        return;
    }
    char name[DEV_NAME_LEN];
    if (!wcJsonGetString(server.arg("plain").c_str(), "name", name, sizeof(name))) {
        server.send(400, "application/json", "{\"ok\":false,\"error\":\"missing name\"}");
        return;
    }
    /* Reject deletion of internal devices */
    Device *dev = deviceFind(name);
    if (dev && isInternalDevice(dev->kind)) {
        server.send(403, "application/json", "{\"ok\":false,\"error\":\"cannot delete internal device\"}");
        return;
    }
    bool ok = deviceRemove(name);
    if (ok) devicesSave();
    server.send(ok ? 200 : 404, "application/json",
        ok ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"not found\"}");
}

/*============================================================================
 * Chat API
 *============================================================================*/

static void handleApiChat() {
    if (!server.hasArg("plain")) {
        server.send(400, "application/json", "{\"error\":\"no body\"}");
        return;
    }
    char msg[512];
    if (!wcJsonGetString(server.arg("plain").c_str(), "message", msg, sizeof(msg))) {
        server.send(400, "application/json", "{\"error\":\"missing message\"}");
        return;
    }

    Serial.printf("[WebChat] User: %s\n", msg);
    const char *response = chatWithLLM(msg);
    if (!response) response = "(no response)";

    static char resp_buf[4096];
    char escaped[3072];
    jsonEscapeBuf(escaped, sizeof(escaped), response);
    snprintf(resp_buf, sizeof(resp_buf),
        "{\"ok\":true,\"response\":\"%s\"}", escaped);

    server.send(200, "application/json", resp_buf);
}

/*============================================================================
 * HID API
 *============================================================================*/

static void handleHidType() {
    if (!server.hasArg("plain")) {
        server.send(400, "application/json", "{\"error\":\"no body\"}");
        return;
    }
    char text[256];
    if (!wcJsonGetString(server.arg("plain").c_str(), "text", text, sizeof(text))) {
        server.send(400, "application/json", "{\"error\":\"missing text\"}");
        return;
    }
    usbHidType(text);
    server.send(200, "application/json", "{\"ok\":true}");
}

static void handleHidPress() {
    if (!server.hasArg("plain")) {
        server.send(400, "application/json", "{\"error\":\"no body\"}");
        return;
    }
    char combo[64];
    if (!wcJsonGetString(server.arg("plain").c_str(), "combo", combo, sizeof(combo))) {
        server.send(400, "application/json", "{\"error\":\"missing combo\"}");
        return;
    }
    usbHidKeyPress(combo);
    server.send(200, "application/json", "{\"ok\":true}");
}

static void handleHidMouse() {
    if (!server.hasArg("plain")) {
        server.send(400, "application/json", "{\"error\":\"no body\"}");
        return;
    }
    const char *b = server.arg("plain").c_str();
    char dx_s[16], dy_s[16];
    if (!wcJsonGetString(b, "dx", dx_s, sizeof(dx_s))) { dx_s[0] = '0'; dx_s[1] = '\0'; }
    if (!wcJsonGetString(b, "dy", dy_s, sizeof(dy_s))) { dy_s[0] = '0'; dy_s[1] = '\0'; }
    int dx = atoi(dx_s);
    int dy = atoi(dy_s);
    usbHidMouseMove(dx, dy, 0);
    server.send(200, "application/json", "{\"ok\":true}");
}

static void handleHidClick() {
    if (!server.hasArg("plain")) {
        server.send(400, "application/json", "{\"error\":\"no body\"}");
        return;
    }
    char button[16] = "left";
    wcJsonGetString(server.arg("plain").c_str(), "button", button, sizeof(button));
    usbHidMouseClick(button);
    server.send(200, "application/json", "{\"ok\":true}");
}

/*============================================================================
 * HTML UI (PROGMEM)
 *============================================================================*/

static const char WEB_CONFIG_HTML[] PROGMEM = R"rawhtml(<!DOCTYPE html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'><circle cx='32' cy='22' r='20' fill='none'/><ellipse cx='32' cy='8' rx='5' ry='10' fill='%23fff' stroke='%23222' stroke-width='2'/><ellipse cx='32' cy='8' rx='5' ry='10' fill='%23fff' stroke='%23222' stroke-width='2' transform='rotate(60 32 22)'/><ellipse cx='32' cy='8' rx='5' ry='10' fill='%23fff' stroke='%23222' stroke-width='2' transform='rotate(120 32 22)'/><ellipse cx='32' cy='8' rx='5' ry='10' fill='%23fff' stroke='%23222' stroke-width='2' transform='rotate(180 32 22)'/><ellipse cx='32' cy='8' rx='5' ry='10' fill='%23fff' stroke='%23222' stroke-width='2' transform='rotate(240 32 22)'/><ellipse cx='32' cy='8' rx='5' ry='10' fill='%23fff' stroke='%23222' stroke-width='2' transform='rotate(300 32 22)'/><circle cx='32' cy='22' r='6' fill='%23f0c030' stroke='%23222' stroke-width='2'/><line x1='32' y1='32' x2='32' y2='56' stroke='%23222' stroke-width='3'/><circle cx='38' cy='46' r='3' fill='none' stroke='%23222' stroke-width='2'/><line x1='32' y1='46' x2='35' y2='46' stroke='%23222' stroke-width='2'/><circle cx='26' cy='52' r='2.5' fill='none' stroke='%23222' stroke-width='2'/><line x1='32' y1='52' x2='28.5' y2='52' stroke='%23222' stroke-width='2'/></svg>">
<title>DaisyClaw</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
:root{
--bg:#08090e;--bg2:#0d1019;--bg3:#141822;
--accent:#00d4aa;--accent-dim:rgba(0,212,170,0.15);--accent-glow:rgba(0,212,170,0.25);
--text:#e8eaf0;--text2:#8b92a8;--text3:#4a5068;
--border:rgba(255,255,255,0.06);--border-a:rgba(0,212,170,0.25);
--red:#ff4757;
--font:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
--mono:"SF Mono","Cascadia Code","Fira Code",Consolas,monospace;
}
body{font-family:var(--font);background:var(--bg);color:var(--text);min-height:100vh}
select{width:100%;padding:0.6rem 0.75rem;background:var(--bg2);border:1px solid var(--border);border-radius:8px;color:var(--text);font-family:var(--mono);font-size:0.85rem;transition:border-color 0.15s}
select:focus{outline:none;border-color:var(--border-a)}
.wrap{max-width:640px;margin:0 auto;padding:1rem}
header{display:flex;align-items:center;gap:0.75rem;margin-bottom:1.5rem}
header h1{font-size:1.25rem;font-weight:700}
header .ver{font-family:var(--mono);font-size:0.75rem;color:var(--accent);background:var(--accent-dim);
border:1px solid var(--border-a);border-radius:9999px;padding:0.2rem 0.6rem}
nav{display:flex;gap:0.5rem;margin-bottom:1.5rem;border-bottom:1px solid var(--border);padding-bottom:0.5rem;flex-wrap:wrap}
nav button{background:none;border:none;color:var(--text2);font-family:var(--font);font-size:0.9rem;
font-weight:500;padding:0.5rem 1rem;cursor:pointer;border-radius:8px 8px 0 0;
border-bottom:2px solid transparent;transition:all 0.15s}
nav button:hover{color:var(--text)}
nav button.active{color:var(--accent);border-bottom-color:var(--accent)}
.tab{display:none}.tab.active{display:block}
.card{background:var(--bg3);border:1px solid var(--border);border-radius:12px;padding:1.5rem;margin-bottom:1rem}
label{display:block;font-size:0.8rem;color:var(--accent);font-weight:600;margin:1rem 0 0.25rem;
font-family:var(--mono);text-transform:uppercase;letter-spacing:0.04em}
label:first-child{margin-top:0}
input[type=text],input[type=password],input[type=number]{width:100%;padding:0.6rem 0.75rem;
background:var(--bg2);border:1px solid var(--border);border-radius:8px;color:var(--text);
font-family:var(--mono);font-size:0.85rem;transition:border-color 0.15s}
input:focus{outline:none;border-color:var(--border-a)}
textarea{width:100%;padding:0.75rem;background:var(--bg2);border:1px solid var(--border);
border-radius:8px;color:var(--text);font-family:var(--mono);font-size:0.85rem;
resize:vertical;min-height:200px;line-height:1.6;transition:border-color 0.15s}
textarea:focus{outline:none;border-color:var(--border-a)}
.hint{font-size:0.75rem;color:var(--text3);margin-top:0.2rem}
.btn{display:inline-flex;align-items:center;gap:0.5rem;padding:0.6rem 1.25rem;border:none;
border-radius:8px;font-weight:600;font-size:0.9rem;cursor:pointer;transition:all 0.2s;
font-family:var(--font)}
.btn-primary{background:var(--accent);color:var(--bg)}
.btn-primary:hover{box-shadow:0 0 20px var(--accent-glow)}
.btn-danger{background:var(--red);color:#fff}
.btn-danger:hover{box-shadow:0 0 20px rgba(255,71,87,0.3)}
.btn-outline{background:transparent;color:var(--text);border:1px solid var(--border-a)}
.btn-outline:hover{border-color:var(--accent);color:var(--accent)}
.actions{display:flex;gap:0.75rem;margin-top:1.25rem;flex-wrap:wrap}
.sep{border-top:1px solid var(--border);margin:1rem 0}
.toast{position:fixed;bottom:1.5rem;left:50%;transform:translateX(-50%);padding:0.6rem 1.25rem;
border-radius:8px;font-size:0.85rem;font-weight:500;z-index:999;opacity:0;
transition:opacity 0.3s;pointer-events:none}
.toast.show{opacity:1}
.toast.ok{background:var(--accent);color:var(--bg)}
.toast.err{background:var(--red);color:#fff}
.status-grid{display:grid;grid-template-columns:1fr 1fr;gap:0.75rem}
.status-item{background:var(--bg2);border:1px solid var(--border);border-radius:8px;padding:0.75rem}
.status-item .label{font-size:0.7rem;color:var(--text3);font-family:var(--mono);
text-transform:uppercase;letter-spacing:0.04em;margin-bottom:0.25rem}
.status-item .value{font-size:0.95rem;color:var(--text);font-family:var(--mono);word-break:break-all}
.status-item .value.accent{color:var(--accent)}
.status-item.full{grid-column:1/-1}
.rule{background:var(--bg3);border:1px solid var(--border);border-radius:10px;padding:1rem;margin-bottom:0.75rem}
.rule-hdr{display:flex;align-items:center;gap:0.5rem;margin-bottom:0.4rem}
.rule-id{font-family:var(--mono);font-size:0.8rem;color:var(--accent);font-weight:600}
.rule-name{flex:1;font-size:0.85rem;color:var(--text);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.badge{font-size:0.65rem;font-weight:700;font-family:var(--mono);padding:0.15rem 0.5rem;
border-radius:9999px;letter-spacing:0.04em}
.badge.on{background:var(--accent-dim);color:var(--accent);border:1px solid var(--border-a)}
.badge.off{background:rgba(255,71,87,0.12);color:var(--red);border:1px solid rgba(255,71,87,0.25)}
.del{background:none;border:none;color:var(--text3);font-size:1.1rem;cursor:pointer;
padding:0.1rem 0.4rem;border-radius:4px;line-height:1;transition:all 0.15s}
.del:hover{color:var(--red);background:rgba(255,71,87,0.12)}
.rule-meta{font-family:var(--mono);font-size:0.75rem;color:var(--text2);margin-bottom:0.3rem}
.rule-act{font-family:var(--mono);font-size:0.75rem;color:var(--text3)}
.rule-act .arrow{color:var(--accent)}
.rule-act.off-act .arrow{color:var(--red)}
.rule-act.chain-act{color:var(--text3);font-style:italic}
.spark{display:flex;align-items:flex-end;gap:2px;height:20px;margin-top:4px}
.spark-bar{width:6px;background:var(--accent);border-radius:1px;min-height:2px}
.rules-empty{text-align:center;color:var(--text3);padding:2rem 0;font-size:0.9rem}
.chat-box{display:flex;flex-direction:column;height:400px;background:var(--bg2);border:1px solid var(--border);border-radius:8px;overflow:hidden}
.chat-msgs{flex:1;overflow-y:auto;padding:0.75rem;display:flex;flex-direction:column;gap:0.5rem}
.chat-msg{max-width:85%;padding:0.5rem 0.75rem;border-radius:8px;font-size:0.85rem;line-height:1.5;word-wrap:break-word;white-space:pre-wrap}
.chat-msg.user{align-self:flex-end;background:var(--accent-dim);color:var(--text);border:1px solid var(--border-a)}
.chat-msg.assistant{align-self:flex-start;background:var(--bg3);color:var(--text);border:1px solid var(--border)}
.chat-msg.thinking{align-self:flex-start;background:var(--bg3);color:var(--text3);border:1px solid var(--border);font-style:italic}
.chat-input{display:flex;gap:0.5rem;padding:0.75rem;border-top:1px solid var(--border)}
.chat-input input{flex:1;padding:0.5rem 0.75rem;background:var(--bg);border:1px solid var(--border);border-radius:8px;color:var(--text);font-family:var(--mono);font-size:0.85rem}
.chat-input input:focus{outline:none;border-color:var(--border-a)}
.hid-section{margin-bottom:1rem}
.hid-section h3{font-size:0.8rem;color:var(--accent);font-family:var(--mono);text-transform:uppercase;letter-spacing:0.04em;margin-bottom:0.5rem}
.hid-row{display:flex;gap:0.5rem;margin-bottom:0.5rem}
.hid-row input{flex:1;padding:0.5rem 0.75rem;background:var(--bg2);border:1px solid var(--border);border-radius:8px;color:var(--text);font-family:var(--mono);font-size:0.85rem}
.hid-row input:focus{outline:none;border-color:var(--border-a)}
.quick-btns{display:flex;flex-wrap:wrap;gap:0.4rem;margin-top:0.5rem}
.quick-btns button{padding:0.35rem 0.7rem;font-size:0.75rem;font-family:var(--mono);background:var(--bg2);border:1px solid var(--border);border-radius:6px;color:var(--text);cursor:pointer;transition:all 0.15s}
.quick-btns button:hover{border-color:var(--accent);color:var(--accent)}
.touchpad{width:200px;height:200px;background:var(--bg2);border:1px solid var(--border);border-radius:8px;margin:0.5rem 0;touch-action:none;cursor:crosshair;display:flex;align-items:center;justify-content:center;color:var(--text3);font-size:0.75rem;font-family:var(--mono);user-select:none}
.mouse-btns{display:flex;gap:0.5rem;margin-top:0.5rem}
.mouse-btns button{flex:1;padding:0.5rem;font-size:0.8rem;font-family:var(--mono);background:var(--bg2);border:1px solid var(--border);border-radius:8px;color:var(--text);cursor:pointer;transition:all 0.15s}
.mouse-btns button:hover{border-color:var(--accent);color:var(--accent)}
@media(max-width:480px){
.wrap{padding:0.75rem}
.card{padding:1rem}
.status-grid{grid-template-columns:1fr}
nav button{padding:0.4rem 0.6rem;font-size:0.8rem}
}
</style></head><body>
<div class="wrap">
<header>
<h1>DaisyClaw</h1>
<span class="ver" id="hdr-ver"></span>
</header>
<nav>
<button class="active" onclick="showTab('config')">Config</button>
<button onclick="showTab('prompt')">Prompt</button>
<button onclick="showTab('memory')">Memory</button>
<button onclick="showTab('devices')">Devices</button>
<button onclick="showTab('rules')">Rules</button>
<button onclick="showTab('status')">Status</button>
<button onclick="showTab('chat')">Chat</button>
<button onclick="showTab('hid')">HID</button>
<button onclick="showTab('update')">Update</button>
</nav>

<div id="config" class="tab active">
<div class="card">
<label>WiFi SSID</label>
<input type="text" id="c_wifi_ssid">
<label>WiFi Password</label>
<input type="password" id="c_wifi_pass">
<div class="sep"></div>
<label>Daisy+ API Key</label>
<input type="password" id="c_api_key">
<label>Agency</label>
<div style="display:flex;gap:0.5rem">
<select id="c_agency" style="flex:1"><option value="">-- Select Agency --</option></select>
<button class="btn btn-outline" onclick="loadAgencies()" style="white-space:nowrap;padding:0.6rem 0.75rem">Load</button>
</div>
<p class="hint">Enter API key then click Load to fetch agencies from daisy.plus</p>
<label>Device Name</label>
<input type="text" id="c_device_name">
<div class="sep"></div>
<label>NATS Host</label>
<input type="text" id="c_nats_host">
<label>NATS Port</label>
<input type="number" id="c_nats_port">
<div class="sep"></div>
<label>Timezone</label>
<input type="text" id="c_timezone">
<p class="hint">POSIX TZ string, e.g. CET-1CEST,M3.5.0,M10.5.0/3</p>
<div class="actions">
<button class="btn btn-primary" onclick="saveConfig()">Save Config</button>
<button class="btn btn-danger" onclick="reboot()">Reboot</button>
</div>
<p class="hint" style="margin-top:0.75rem">Reboot required to apply config changes.</p>
</div>
</div>

<div id="prompt" class="tab">
<div class="card">
<label>System Prompt</label>
<textarea id="prompt_text" rows="12" maxlength="4095"></textarea>
<p class="hint">Applied immediately, no reboot needed. Max 4095 chars.</p>
<div class="actions">
<button class="btn btn-primary" onclick="savePrompt()">Save Prompt</button>
</div>
</div>
</div>

<div id="memory" class="tab">
<div class="card">
<label>AI Memory</label>
<textarea id="memory_text" rows="8" maxlength="511"></textarea>
<p class="hint">Persistent context injected into every conversation. Active on next chat.</p>
<div class="actions">
<button class="btn btn-primary" onclick="saveMemory()">Save Memory</button>
</div>
</div>
</div>

<div id="devices" class="tab">
<div id="devices-list"></div>
<div class="actions">
<button class="btn btn-outline" onclick="loadDevices()">Refresh</button>
</div>
<p class="hint" style="margin-top:0.75rem">To register devices, chat with DaisyClaw.</p>
</div>

<div id="rules" class="tab">
<div id="rules-list"></div>
<div class="actions">
<button class="btn btn-outline" onclick="loadRules()">Refresh</button>
<button class="btn btn-danger" onclick="deleteAllRules()">Delete All</button>
</div>
<p class="hint" style="margin-top:0.75rem">To create rules, chat with DaisyClaw.</p>
</div>

<div id="status" class="tab">
<div class="card">
<div class="status-grid" id="status-grid"></div>
<div class="actions">
<button class="btn btn-outline" onclick="loadStatus()">Refresh</button>
<button class="btn btn-danger" onclick="reboot()">Reboot</button>
</div>
</div>
</div>

<div id="chat" class="tab">
<div class="card">
<div class="chat-box">
<div class="chat-msgs" id="chat-msgs"></div>
<div class="chat-input">
<input type="text" id="chat-in" placeholder="Type a message..." onkeydown="if(event.key==='Enter')sendChat()">
<button class="btn btn-primary" id="chat-send" onclick="sendChat()">Send</button>
</div>
</div>
</div>
</div>

<div id="hid" class="tab">
<div class="card">
<div class="hid-section">
<h3>Keyboard</h3>
<div class="hid-row">
<input type="text" id="hid-type-in" placeholder="Text to type...">
<button class="btn btn-primary" onclick="hidType()">Type</button>
</div>
<div class="hid-row">
<input type="text" id="hid-press-in" placeholder="Key combo (e.g. ctrl+c)">
<button class="btn btn-outline" onclick="hidPress()">Press</button>
</div>
<div class="quick-btns">
<button onclick="hidQuick('ctrl+c')">Ctrl+C</button>
<button onclick="hidQuick('ctrl+v')">Ctrl+V</button>
<button onclick="hidQuick('ctrl+a')">Ctrl+A</button>
<button onclick="hidQuick('ctrl+z')">Ctrl+Z</button>
<button onclick="hidQuick('alt+tab')">Alt+Tab</button>
<button onclick="hidQuick('enter')">Enter</button>
<button onclick="hidQuick('escape')">Esc</button>
<button onclick="hidQuick('tab')">Tab</button>
<button onclick="hidQuick('backspace')">Bksp</button>
<button onclick="hidQuick('delete')">Del</button>
</div>
</div>
<div class="sep"></div>
<div class="hid-section">
<h3>Mouse</h3>
<div class="touchpad" id="hid-touchpad">drag to move</div>
<div class="mouse-btns">
<button onclick="hidClick('left')">Left Click</button>
<button onclick="hidClick('middle')">Middle</button>
<button onclick="hidClick('right')">Right Click</button>
</div>
</div>
</div>
</div>

<div id="update" class="tab">
<div class="card">
<label>Current Version</label>
<div id="ota-version" style="font-family:var(--mono);font-size:0.95rem;color:var(--accent);margin-bottom:1rem">--</div>
<label>OTA Partition</label>
<div id="ota-part" style="font-family:var(--mono);font-size:0.85rem;color:var(--text2);margin-bottom:1rem">--</div>
<div class="sep"></div>
<label>Firmware Binary (.bin)</label>
<input type="file" id="ota-file" accept=".bin" style="width:100%;padding:0.6rem 0;color:var(--text);font-family:var(--mono);font-size:0.85rem">
<div style="background:var(--bg2);border:1px solid var(--border);border-radius:8px;overflow:hidden;height:24px;margin-top:0.75rem">
<div id="ota-bar" style="height:100%;width:0%;background:var(--accent);transition:width 0.2s"></div>
</div>
<div id="ota-pct" style="font-family:var(--mono);font-size:0.8rem;color:var(--text2);margin-top:0.25rem">0%</div>
<div id="ota-msg" style="font-family:var(--mono);font-size:0.85rem;margin-top:0.5rem"></div>
<div class="actions">
<button class="btn btn-primary" onclick="uploadFirmware()">Upload &amp; Flash</button>
</div>
<p class="hint" style="margin-top:0.75rem">Build firmware with <code>pio run</code>. The .bin is in <code>.pio/build/&lt;env&gt;/firmware.bin</code></p>
</div>
</div>
</div>

<div class="toast" id="toast"></div>

<script>
function showTab(id){
document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
document.querySelectorAll('nav button').forEach(b=>b.classList.remove('active'));
document.getElementById(id).classList.add('active');
event.target.classList.add('active');
if(id==='status')loadStatus();
if(id==='prompt')loadPrompt();
if(id==='memory')loadMemory();
if(id==='devices')loadDevices();
if(id==='rules')loadRules();
if(id==='update')loadOTAInfo();
}
function toast(msg,ok){
var t=document.getElementById('toast');
t.textContent=msg;t.className='toast show '+(ok?'ok':'err');
setTimeout(function(){t.className='toast'},2500);
}
function loadConfig(){
fetch('/api/config').then(r=>r.json()).then(d=>{
var f=['wifi_ssid','wifi_pass','api_key','device_name','nats_host','nats_port','timezone'];
f.forEach(k=>{var el=document.getElementById('c_'+k);if(el)el.value=d[k]||''});
var sel=document.getElementById('c_agency');
sel.dataset.stored=d.model||'';
if(d.api_key&&!d.api_key.startsWith('****'))loadAgencies();
}).catch(e=>toast('Failed to load config',false));
}
function saveConfig(){
var f=['wifi_ssid','wifi_pass','api_key','device_name','nats_host','nats_port','timezone'];
var d={};f.forEach(k=>{d[k]=document.getElementById('c_'+k).value});
d.model=document.getElementById('c_agency').value;
fetch('/api/config',{method:'POST',headers:{'Content-Type':'application/json'},
body:JSON.stringify(d)}).then(r=>r.json()).then(j=>{
toast(j.message||'Saved',j.ok!==false);
}).catch(e=>toast('Save failed',false));
}
function loadAgencies(){
var key=document.getElementById('c_api_key').value;
if(!key||key.startsWith('...')||key.startsWith('****')){toast('Enter API key first',false);return}
var sel=document.getElementById('c_agency');
sel.innerHTML='<option>Loading...</option>';
fetch('/api/chatflows?key='+encodeURIComponent(key)).then(r=>r.json()).then(flows=>{
sel.innerHTML='<option value="">-- Select Agency --</option>';
if(Array.isArray(flows)){flows.forEach(f=>{var o=document.createElement('option');
o.value=f.id;o.textContent=f.name;sel.appendChild(o)});
var s=sel.dataset.stored;if(s)sel.value=s}
}).catch(e=>{sel.innerHTML='<option value="">Failed to load</option>';toast('Failed to load agencies',false)});
}
function loadPrompt(){
fetch('/api/prompt').then(r=>r.text()).then(t=>{
document.getElementById('prompt_text').value=t;
}).catch(e=>toast('Failed to load prompt',false));
}
function savePrompt(){
var t=document.getElementById('prompt_text').value;
fetch('/api/prompt',{method:'POST',headers:{'Content-Type':'text/plain'},
body:t}).then(r=>{if(r.ok)toast('Prompt saved',true);else toast('Save failed',false);
}).catch(e=>toast('Save failed',false));
}
function loadMemory(){
fetch('/api/memory').then(r=>r.text()).then(t=>{
document.getElementById('memory_text').value=t;
}).catch(e=>toast('Failed to load memory',false));
}
function saveMemory(){
var t=document.getElementById('memory_text').value;
fetch('/api/memory',{method:'POST',headers:{'Content-Type':'text/plain'},
body:t}).then(r=>{if(r.ok)toast('Memory saved',true);else toast('Save failed',false);
}).catch(e=>toast('Save failed',false));
}
function loadStatus(){
fetch('/api/status').then(r=>r.json()).then(d=>{
var items=[
{l:'Version',v:d.version,cls:'accent'},
{l:'Device',v:d.device_name},
{l:'Uptime',v:d.uptime},
{l:'Heap',v:Math.round(d.heap_free/1024)+'KB / '+Math.round(d.heap_total/1024)+'KB'},
{l:'WiFi',v:d.wifi_ssid+' ('+d.wifi_rssi+'dBm)',full:true},
{l:'IP Address',v:d.wifi_ip,cls:'accent'},
{l:'Agency',v:d.agency||'not set',full:true},
{l:'NATS',v:d.nats}
];
var h='';items.forEach(i=>{
h+='<div class="status-item'+(i.full?' full':'')+'"><div class="label">'+i.l+
'</div><div class="value'+(i.cls?' '+i.cls:'')+'">'+i.v+'</div></div>';
});
document.getElementById('status-grid').innerHTML=h;
}).catch(e=>toast('Failed to load status',false));
}
function loadDevices(){
fetch('/api/devices').then(r=>r.json()).then(devs=>{
var c=document.getElementById('devices-list');
if(!devs.length){c.innerHTML='<div class="rules-empty">No devices registered.</div>';return}
var h='';devs.forEach(d=>{
h+='<div class="rule"><div class="rule-hdr"><span class="rule-id">'+d.name+'</span>';
h+='<span class="rule-name">'+d.kind+'</span>';
h+='<span class="badge on">'+(d.pin==='virtual'?'virtual':'pin '+d.pin)+'</span>';
if(!d.internal)h+='<button class="del" onclick="deleteDevice(\''+d.name+'\')">&times;</button>';
h+='</div>';
h+='<div class="rule-meta">value: '+d.value+'</div>';
if(d.hist&&d.hist.length>1){var mn=Math.min.apply(null,d.hist),mx=Math.max.apply(null,d.hist),rng=mx-mn||1,bars='';d.hist.forEach(function(v){var pct=Math.round(((v-mn)/rng)*100);bars+='<span class="spark-bar" style="height:'+Math.max(pct,5)+'%"></span>'});h+='<div class="spark">'+bars+'</div>'}
if(d.extra)h+='<div class="rule-act"><span class="arrow">&rarr;</span> '+d.extra+'</div>';
if(d.msg)h+='<div class="rule-act"><span class="arrow">&rarr;</span> "'+d.msg+'"</div>';
h+='</div>'});
c.innerHTML=h;
}).catch(e=>toast('Failed to load devices',false));
}
function deleteDevice(name){
if(!confirm('Delete device "'+name+'"?'))return;
fetch('/api/devices/delete',{method:'POST',headers:{'Content-Type':'application/json'},
body:JSON.stringify({name:name})}).then(r=>r.json()).then(j=>{
toast(j.ok?'Deleted':(j.error||'Failed'),j.ok);
if(j.ok)loadDevices();
}).catch(e=>toast('Delete failed',false));
}
function loadRules(){
fetch('/api/rules').then(r=>r.json()).then(rules=>{
var c=document.getElementById('rules-list');
if(!rules.length){c.innerHTML='<div class="rules-empty">No rules defined.</div>';return}
var h='';rules.forEach(r=>{
h+='<div class="rule"><div class="rule-hdr"><span class="rule-id">'+r.id+'</span>';
h+='<span class="rule-name">'+r.name+'</span>';
h+='<span class="badge '+(r.en?'on':'off')+'">'+(r.en?'ON':'OFF')+'</span>';
h+='<button class="del" onclick="deleteRule(\''+r.id+'\')">&times;</button></div>';
h+='<div class="rule-meta">'+r.src+'&ensp;val='+r.val+'&ensp;'+(r.fired?'FIRED':'idle')+'&ensp;eval='+r.eval+'s&ensp;every='+r.every+'s</div>';
h+='<div class="rule-act"><span class="arrow">&rarr;</span> '+r.on+'</div>';
if(r.off)h+='<div class="rule-act off-act"><span class="arrow">&larr;</span> '+r.off+'</div>';
if(r.chain)h+='<div class="rule-act chain-act">chain: '+r.chain+'</div>';
h+='</div>'});
c.innerHTML=h;
}).catch(e=>toast('Failed to load rules',false));
}
function deleteRule(id){
if(!confirm('Delete '+id+'?'))return;
fetch('/api/rules/delete',{method:'POST',headers:{'Content-Type':'application/json'},
body:JSON.stringify({id:id})}).then(r=>r.json()).then(j=>{
toast(j.ok?'Deleted':(j.error||'Failed'),j.ok);
if(j.ok)loadRules();
}).catch(e=>toast('Delete failed',false));
}
function deleteAllRules(){
if(!confirm('Delete ALL rules? This cannot be undone.'))return;
fetch('/api/rules/delete',{method:'POST',headers:{'Content-Type':'application/json'},
body:'{"id":"all"}'}).then(r=>r.json()).then(j=>{
toast(j.ok?'All rules deleted':'Failed',j.ok);
if(j.ok)loadRules();
}).catch(e=>toast('Delete failed',false));
}
function reboot(){
if(!confirm('Reboot device?'))return;
fetch('/api/reboot',{method:'POST'}).then(()=>{
toast('Rebooting...',true);
}).catch(()=>toast('Rebooting...',true));
}
function loadOTAInfo(){
fetch('/api/status').then(r=>r.json()).then(d=>{
document.getElementById('ota-version').textContent='v'+d.version;
document.getElementById('ota-part').textContent=d.ota_partition||'unknown';
}).catch(()=>{});
}
function uploadFirmware(){
var f=document.getElementById('ota-file').files[0];
if(!f){toast('Select a .bin file first',false);return}
if(!confirm('Upload '+f.name+' ('+Math.round(f.size/1024)+'KB) and flash?'))return;
var fd=new FormData();fd.append('firmware',f);
var xhr=new XMLHttpRequest();
xhr.open('POST','/api/ota');
xhr.upload.onprogress=function(e){if(e.lengthComputable){var p=Math.round(e.loaded/e.total*100);
document.getElementById('ota-bar').style.width=p+'%';
document.getElementById('ota-pct').textContent=p+'%'}};
xhr.onload=function(){
var msg=document.getElementById('ota-msg');
try{var j=JSON.parse(xhr.responseText);
if(j.ok){msg.style.color='var(--accent)';msg.textContent=j.message;
setTimeout(function(){window.location.reload()},10000)}
else{msg.style.color='var(--red)';msg.textContent='Error: '+(j.error||'Unknown')}}
catch(e){msg.style.color='var(--red)';msg.textContent='Error: '+xhr.statusText}};
xhr.onerror=function(){document.getElementById('ota-msg').style.color='var(--red)';
document.getElementById('ota-msg').textContent='Upload failed (network error)'};
document.getElementById('ota-msg').textContent='';
document.getElementById('ota-bar').style.width='0%';
document.getElementById('ota-pct').textContent='0%';
xhr.send(fd);
}
/* ---- Chat ---- */
function sendChat(){
var inp=document.getElementById('chat-in');
var msg=inp.value.trim();
if(!msg)return;
inp.value='';
var msgs=document.getElementById('chat-msgs');
var btn=document.getElementById('chat-send');
msgs.innerHTML+='<div class="chat-msg user">'+escHtml(msg)+'</div>';
msgs.innerHTML+='<div class="chat-msg thinking" id="chat-thinking">Thinking...</div>';
msgs.scrollTop=msgs.scrollHeight;
btn.disabled=true;
fetch('/api/chat',{method:'POST',headers:{'Content-Type':'application/json'},
body:JSON.stringify({message:msg})}).then(r=>r.json()).then(j=>{
var th=document.getElementById('chat-thinking');
if(th)th.remove();
if(j.ok){msgs.innerHTML+='<div class="chat-msg assistant">'+escHtml(j.response)+'</div>'}
else{msgs.innerHTML+='<div class="chat-msg assistant" style="color:var(--red)">Error: '+(j.error||'unknown')+'</div>'}
msgs.scrollTop=msgs.scrollHeight;
btn.disabled=false;
}).catch(e=>{
var th=document.getElementById('chat-thinking');
if(th)th.remove();
msgs.innerHTML+='<div class="chat-msg assistant" style="color:var(--red)">Network error</div>';
msgs.scrollTop=msgs.scrollHeight;
btn.disabled=false;
});
}
function escHtml(s){return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')}
/* ---- HID ---- */
function hidType(){
var t=document.getElementById('hid-type-in').value;
if(!t)return;
fetch('/api/hid/type',{method:'POST',headers:{'Content-Type':'application/json'},
body:JSON.stringify({text:t})}).then(r=>r.json()).then(j=>{
toast(j.ok?'Typed':'Failed',j.ok!==false);
}).catch(e=>toast('Failed',false));
}
function hidPress(){
var c=document.getElementById('hid-press-in').value;
if(!c)return;
fetch('/api/hid/press',{method:'POST',headers:{'Content-Type':'application/json'},
body:JSON.stringify({combo:c})}).then(r=>r.json()).then(j=>{
toast(j.ok?'Pressed':'Failed',j.ok!==false);
}).catch(e=>toast('Failed',false));
}
function hidQuick(combo){
fetch('/api/hid/press',{method:'POST',headers:{'Content-Type':'application/json'},
body:JSON.stringify({combo:combo})}).then(r=>r.json()).then(j=>{
toast(j.ok?combo:'Failed',j.ok!==false);
}).catch(e=>toast('Failed',false));
}
function hidClick(btn){
fetch('/api/hid/click',{method:'POST',headers:{'Content-Type':'application/json'},
body:JSON.stringify({button:btn})}).then(r=>r.json()).then(j=>{
toast(j.ok?btn+' click':'Failed',j.ok!==false);
}).catch(e=>toast('Failed',false));
}
(function(){
var pad=document.getElementById('hid-touchpad');
if(!pad)return;
var dragging=false,lastX=0,lastY=0,lastSend=0;
function onStart(e){
dragging=true;
var p=getPos(e);lastX=p.x;lastY=p.y;lastSend=Date.now();
e.preventDefault();
}
function onMove(e){
if(!dragging)return;
var now=Date.now();
if(now-lastSend<50)return;
var p=getPos(e);
var dx=Math.round(p.x-lastX);
var dy=Math.round(p.y-lastY);
if(dx===0&&dy===0)return;
lastX=p.x;lastY=p.y;lastSend=now;
fetch('/api/hid/mouse',{method:'POST',headers:{'Content-Type':'application/json'},
body:JSON.stringify({dx:dx,dy:dy})}).catch(function(){});
e.preventDefault();
}
function onEnd(){dragging=false}
function getPos(e){
if(e.touches&&e.touches.length>0)return{x:e.touches[0].clientX,y:e.touches[0].clientY};
return{x:e.clientX,y:e.clientY};
}
pad.addEventListener('mousedown',onStart);
pad.addEventListener('mousemove',onMove);
pad.addEventListener('mouseup',onEnd);
pad.addEventListener('mouseleave',onEnd);
pad.addEventListener('touchstart',onStart,{passive:false});
pad.addEventListener('touchmove',onMove,{passive:false});
pad.addEventListener('touchend',onEnd);
})();
loadConfig();
fetch('/api/status').then(r=>r.json()).then(d=>{
document.getElementById('hdr-ver').textContent='v'+d.version;
}).catch(()=>{});
</script>
</body></html>)rawhtml";

/*============================================================================
 * Chatflows Proxy (daisy.plus API)
 *============================================================================*/

static void handleGetChatflows() {
    String key = server.arg("key");
    if (key.length() == 0) key = cfg_api_key;
    if (key.length() == 0) {
        server.send(400, "application/json", "{\"error\":\"no api key\"}");
        return;
    }

    WiFiClientSecure client;
    client.setInsecure();
    client.setTimeout(10);

    if (!client.connect("daisy.plus", 443)) {
        server.send(502, "application/json", "{\"error\":\"connect failed\"}");
        return;
    }

    client.printf("GET /api/v1/chatflows HTTP/1.1\r\n"
                  "Host: daisy.plus\r\n"
                  "Authorization: Bearer %s\r\n"
                  "Connection: close\r\n\r\n", key.c_str());

    unsigned long t0 = millis();
    while (!client.available() && millis() - t0 < 10000) {
        delay(10);
        esp_task_wdt_reset();
    }

    /* Skip HTTP headers */
    while (client.connected()) {
        String line = client.readStringUntil('\n');
        line.trim();
        if (line.length() == 0) break;
    }

    /* Read body */
    static char buf[4096];
    int total = 0;
    unsigned long last = millis();
    while (total < (int)sizeof(buf) - 1) {
        esp_task_wdt_reset();
        int avail = client.available();
        if (avail > 0) {
            int rd = client.readBytes(buf + total, min(avail, (int)sizeof(buf) - 1 - total));
            total += rd;
            last = millis();
        } else if (!client.connected()) {
            break;
        } else if (millis() - last > 5000) {
            break;
        } else {
            delay(10);
        }
    }
    buf[total] = '\0';
    client.stop();

    server.send(200, "application/json", buf);
}

/*============================================================================
 * Setup & Loop
 *============================================================================*/

void webConfigSetup() {
    /* mDNS */
    if (MDNS.begin(cfg_device_name)) {
        MDNS.addService("http", "tcp", 80);
        Serial.printf("mDNS: http://%s.local/\n", cfg_device_name);
    } else {
        Serial.printf("mDNS: failed to start\n");
    }

    /* Routes */
    server.on("/", HTTP_GET, []() {
        server.send_P(200, "text/html", WEB_CONFIG_HTML);
    });

    server.on("/api/config", HTTP_GET, handleGetConfig);
    server.on("/api/config", HTTP_POST, handlePostConfig);
    server.on("/api/chatflows", HTTP_GET, handleGetChatflows);
    server.on("/api/prompt", HTTP_GET, handleGetPrompt);
    server.on("/api/prompt", HTTP_POST, handlePostPrompt);
    server.on("/api/memory", HTTP_GET, handleGetMemory);
    server.on("/api/memory", HTTP_POST, handlePostMemory);
    server.on("/api/status", HTTP_GET, handleGetStatus);
    server.on("/api/devices", HTTP_GET, handleGetDevices);
    server.on("/api/devices/delete", HTTP_POST, handleDeleteDevice);
    server.on("/api/rules", HTTP_GET, handleGetRules);
    server.on("/api/rules/delete", HTTP_POST, handleDeleteRule);
    server.on("/api/reboot", HTTP_POST, handleReboot);
    server.on("/api/ota", HTTP_POST, handleOTAComplete, handleOTAUpload);

    /* Chat API */
    server.on("/api/chat", HTTP_POST, handleApiChat);

    /* HID API */
    server.on("/api/hid/type", HTTP_POST, handleHidType);
    server.on("/api/hid/press", HTTP_POST, handleHidPress);
    server.on("/api/hid/mouse", HTTP_POST, handleHidMouse);
    server.on("/api/hid/click", HTTP_POST, handleHidClick);

    server.begin();
    Serial.printf("WebConfig: http://%s/\n", WiFi.localIP().toString().c_str());
}

void webConfigLoop() {
    server.handleClient();
}
