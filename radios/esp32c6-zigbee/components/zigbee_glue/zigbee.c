#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "nvs_flash.h"
#include "esp_zigbee_core.h"
#include "esp_zigbee_secur.h"
#include "aps/esp_zigbee_aps.h"

enum { EP = 10, PROFILE = 0x0104, CLUSTER = 0xfc01, MAX_FRAME = 64 };

typedef struct {
    uint16_t src;
    uint8_t len;
    uint8_t data[MAX_FRAME];
} frame_t;

static QueueHandle_t rx;
static SemaphoreHandle_t ready;
static bool coordinator;
static uint8_t network_key[16];
// Only the Rust main task accesses peer. Pin the first sender for this Link's lifetime.
static uint16_t peer;

static bool indication(esp_zb_apsde_data_ind_t ind)
{
    if (ind.dst_endpoint != EP || ind.profile_id != PROFILE || ind.cluster_id != CLUSTER)
        return false;
    if (ind.status || ind.src_endpoint != EP || !ind.asdu ||
        ind.asdu_length < 3 || ind.asdu_length > MAX_FRAME ||
        ind.dst_short_addr != esp_zb_get_short_address() ||
        ind.src_short_addr >= 0xfff8 || (ind.src_short_addr == 0) == coordinator)
        return true;

    frame_t frame = {.src = ind.src_short_addr, .len = ind.asdu_length};
    memcpy(frame.data, ind.asdu, frame.len);
    xQueueSend(rx, &frame, 0); // Never block the stack. Link retries a dropped frame.
    return true;
}

size_t zk_zb_recv(uint8_t *data, size_t capacity, uint32_t ms)
{
    frame_t frame;
    TickType_t left = pdMS_TO_TICKS(ms);
    if (!left) left = 1;
    TimeOut_t timeout;
    vTaskSetTimeOutState(&timeout);
    do {
        if (!xQueueReceive(rx, &frame, left)) break;
        if (frame.len > capacity) continue;
        if (peer == 0xffff) peer = frame.src;
        if (peer != frame.src) continue;
        memcpy(data, frame.data, frame.len);
        return frame.len;
    } while (!xTaskCheckForTimeOut(&timeout, &left));
    return 0;
}

int zk_zb_send(const uint8_t *data, size_t len)
{
    if (peer == 0xffff || len > MAX_FRAME) return ESP_ERR_INVALID_ARG;
    esp_zb_apsde_data_req_t req = {
        .dst_addr_mode = ESP_ZB_APS_ADDR_MODE_16_ENDP_PRESENT,
        .dst_addr.addr_short = peer,
        .src_endpoint = EP, .dst_endpoint = EP,
        .profile_id = PROFILE, .cluster_id = CLUSTER,
        .asdu = (uint8_t *)data, .asdu_length = len,
        .tx_options = 0, // No APS ACK or fragmentation
        .radius = 1,
    };
    esp_zb_lock_acquire(portMAX_DELAY);
    esp_err_t status = esp_zb_aps_data_request(&req);
    esp_zb_lock_release();
    return status;
}

static void commission(uint8_t mode)
{
    ESP_ERROR_CHECK(esp_zb_bdb_start_top_level_commissioning(mode));
}

static void connected(void)
{
    uint8_t active[16];
    ESP_ERROR_CHECK(esp_zb_secur_primary_network_key_get(active));
    if (memcmp(active, network_key, sizeof(active)) || esp_zb_get_current_channel() != 15) {
        puts("# unexpected Zigbee network or stored key, login disabled");
        return;
    }
    if (coordinator) ESP_ERROR_CHECK(esp_zb_bdb_open_network(180));
    xSemaphoreGive(ready);
}

void esp_zb_app_signal_handler(esp_zb_app_signal_t *signal)
{
    bool ok = signal->esp_err_status == ESP_OK;
    switch (*signal->p_app_signal) {
    case ESP_ZB_ZDO_SIGNAL_SKIP_STARTUP:
        commission(ESP_ZB_BDB_MODE_INITIALIZATION);
        break;
    case ESP_ZB_BDB_SIGNAL_DEVICE_FIRST_START:
    case ESP_ZB_BDB_SIGNAL_DEVICE_REBOOT:
        if (!ok) {
            esp_zb_scheduler_alarm(commission, ESP_ZB_BDB_MODE_INITIALIZATION, 1000);
        } else if (!esp_zb_bdb_is_factory_new()) {
            connected();
        } else if (coordinator) {
            ESP_ERROR_CHECK(esp_zb_secur_network_key_set(network_key));
            commission(ESP_ZB_BDB_MODE_NETWORK_FORMATION);
        } else {
            commission(ESP_ZB_BDB_MODE_NETWORK_STEERING);
        }
        break;
    case ESP_ZB_BDB_SIGNAL_FORMATION:
        if (ok) connected();
        else esp_zb_scheduler_alarm(commission, ESP_ZB_BDB_MODE_NETWORK_FORMATION, 2000);
        break;
    case ESP_ZB_BDB_SIGNAL_STEERING:
        if (coordinator) break;
        if (ok) connected();
        else esp_zb_scheduler_alarm(commission, ESP_ZB_BDB_MODE_NETWORK_STEERING, 2000);
        break;
    default:
        break;
    }
}

static void stack_task(void *arg)
{
    esp_zb_cfg_t cfg = {
        .esp_zb_role = coordinator ? ESP_ZB_DEVICE_TYPE_COORDINATOR : ESP_ZB_DEVICE_TYPE_ED,
    };
    if (coordinator) {
        cfg.nwk_cfg.zczr_cfg.max_children = 1;
    } else {
        cfg.nwk_cfg.zed_cfg.ed_timeout = ESP_ZB_ED_AGING_TIMEOUT_64MIN;
        cfg.nwk_cfg.zed_cfg.keep_alive = 3000;
    }
    esp_zb_init(&cfg);
    if (!coordinator) esp_zb_set_rx_on_when_idle(true);

    esp_zb_ep_list_t *eps = esp_zb_ep_list_create();
    esp_zb_cluster_list_t *clusters = esp_zb_zcl_cluster_list_create();
    ESP_ERROR_CHECK(esp_zb_cluster_list_add_custom_cluster(clusters,
        esp_zb_zcl_attr_list_create(CLUSTER),
        coordinator ? ESP_ZB_ZCL_CLUSTER_SERVER_ROLE : ESP_ZB_ZCL_CLUSTER_CLIENT_ROLE));
    esp_zb_endpoint_config_t endpoint = {.endpoint = EP, .app_profile_id = PROFILE};
    ESP_ERROR_CHECK(esp_zb_ep_list_add_ep(eps, clusters, endpoint));
    ESP_ERROR_CHECK(esp_zb_device_register(eps));
    esp_zb_aps_data_indication_handler_register(indication);
    ESP_ERROR_CHECK(esp_zb_set_primary_network_channel_set(1u << 15));
    ESP_ERROR_CHECK(esp_zb_set_secondary_network_channel_set(1u << 15));
    ESP_ERROR_CHECK(esp_zb_start(false));
    esp_zb_stack_main_loop();
}

void zk_zb_start(bool gateway, const uint8_t *key)
{
    coordinator = gateway;
    peer = gateway ? 0xffff : 0;
    memcpy(network_key, key, sizeof(network_key));
    ESP_ERROR_CHECK(nvs_flash_init());
    esp_zb_platform_config_t platform = {
        .radio_config.radio_mode = ZB_RADIO_MODE_NATIVE,
        .host_config.host_connection_mode = ZB_HOST_CONNECTION_MODE_NONE,
    };
    ESP_ERROR_CHECK(esp_zb_platform_config(&platform));
    rx = xQueueCreate(16, sizeof(frame_t));
    ready = xSemaphoreCreateBinary();
    if (!rx || !ready || xTaskCreate(stack_task, "zigbee", 8192, NULL, 5, NULL) != pdPASS)
        abort();
    xSemaphoreTake(ready, portMAX_DELAY);
}
