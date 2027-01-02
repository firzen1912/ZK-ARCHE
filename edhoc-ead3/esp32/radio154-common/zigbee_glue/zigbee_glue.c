// Zigbee glue for the ZK-ARCHE 802.15.4 login (esp32/rust-login-zigbee device, esp32/rust-zigbee-node node).
// Adapted from ZK-ARCHE 36648a2 radios/esp32c6-zigbee (untested there). Both roles link the ZCZR libraries:
// node = coordinator (forms the network, trust center), device = router (joins). Application data goes as APS
// unicast on endpoint 10, profile 0x0104, private cluster 0xfc01, NWK-key secured, no APS ACK/fragmentation
// (the MAC acknowledges and retries every frame). zk_zb_send waits for the APSDE-DATA.confirm.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "nvs_flash.h"
#include "esp_timer.h"
#include "driver/gpio.h"
#include "esp_zigbee_core.h"
#include "esp_zigbee_secur.h"
#include "aps/esp_zigbee_aps.h"

enum { EP = 10, PROFILE = 0x0104, CLUSTER = 0xfc01, MAX_FRAME = 100 };

typedef struct {
    uint16_t src;
    uint8_t len;
    uint8_t lqi;
    uint8_t data[MAX_FRAME];
} frame_t;

static QueueHandle_t rx;
static SemaphoreHandle_t ready, confirmed;
static volatile int confirm_status;
static bool coordinator;
static uint8_t network_key[16];
static uint8_t channel;
static uint16_t peer;
static volatile uint32_t dropped, rx_count, tx_count, tx_fail;
static volatile int up_state; // 0 starting, 1 up, -1 wrong network

void zk_xiao_c6_onboard_antenna(void)
{
    gpio_reset_pin(GPIO_NUM_3);
    gpio_set_direction(GPIO_NUM_3, GPIO_MODE_OUTPUT);
    gpio_set_level(GPIO_NUM_3, 0);
    vTaskDelay(pdMS_TO_TICKS(100));
    gpio_reset_pin(GPIO_NUM_14);
    gpio_set_direction(GPIO_NUM_14, GPIO_MODE_OUTPUT);
    gpio_set_level(GPIO_NUM_14, 0);
}

static bool indication(esp_zb_apsde_data_ind_t ind)
{
    if (ind.dst_endpoint != EP || ind.profile_id != PROFILE || ind.cluster_id != CLUSTER)
        return false;
    if (ind.status || ind.src_endpoint != EP || !ind.asdu || ind.asdu_length < 2 || ind.asdu_length > MAX_FRAME) {
        dropped++;
        return true;
    }
    frame_t f = {.src = ind.src_short_addr, .len = (uint8_t)ind.asdu_length, .lqi = (uint8_t)ind.lqi};
    memcpy(f.data, ind.asdu, f.len);
    rx_count++;
    if (xQueueSend(rx, &f, 0) != pdTRUE) dropped++;
    return true;
}

static void confirm(esp_zb_apsde_data_confirm_t c)
{
    confirm_status = c.status;
    xSemaphoreGive(confirmed);
}

int zk_zb_recv(uint8_t *data, uint32_t capacity, uint32_t ms, uint8_t *lqi, uint16_t *src)
{
    frame_t f;
    TickType_t t = pdMS_TO_TICKS(ms);
    if (!t) t = 1;
    if (xQueueReceive(rx, &f, t) != pdTRUE) return 0;
    if (f.len > capacity) return -1;
    if (coordinator) peer = f.src; // reply to whoever spoke last (the device)
    memcpy(data, f.data, f.len);
    *lqi = f.lqi;
    *src = f.src;
    return f.len;
}

// Sends one APS frame to the peer and waits for its confirm. Returns the confirm status (0 = ok),
// -1 no peer / too long, -2 request error, -3 no confirm in 3 s. *us = request -> confirm time.
int zk_zb_send(const uint8_t *data, uint32_t len, uint32_t *us)
{
    if (peer == 0xffff || len > MAX_FRAME) return -1;
    esp_zb_apsde_data_req_t req = {
        .dst_addr_mode = ESP_ZB_APS_ADDR_MODE_16_ENDP_PRESENT,
        .dst_addr.addr_short = peer,
        .src_endpoint = EP, .dst_endpoint = EP,
        .profile_id = PROFILE, .cluster_id = CLUSTER,
        .asdu = (uint8_t *)data, .asdu_length = len,
        .tx_options = 0,
        .use_alias = false,
        .radius = 1,
    };
    xSemaphoreTake(confirmed, 0);
    int64_t t0 = esp_timer_get_time();
    esp_zb_lock_acquire(portMAX_DELAY);
    esp_err_t st = esp_zb_aps_data_request(&req);
    esp_zb_lock_release();
    tx_count++;
    if (st != ESP_OK) { tx_fail++; return -2; }
    if (xSemaphoreTake(confirmed, pdMS_TO_TICKS(3000)) != pdTRUE) { tx_fail++; return -3; }
    *us = (uint32_t)(esp_timer_get_time() - t0);
    if (confirm_status) tx_fail++;
    return confirm_status;
}

void zk_zb_counters(uint32_t *out4)
{
    out4[0] = tx_count;
    out4[1] = tx_fail;
    out4[2] = rx_count;
    out4[3] = dropped;
}

int zk_zb_state(void) { return up_state; }
uint16_t zk_zb_short_addr(void) { return esp_zb_get_short_address(); }
uint16_t zk_zb_pan_id(void) { return esp_zb_get_pan_id(); }
uint8_t zk_zb_channel(void) { return esp_zb_get_current_channel(); }
void zk_zb_ext_pan(uint8_t *out8) { esp_zb_get_extended_pan_id(out8); }

static void commission(uint8_t mode)
{
    esp_zb_bdb_start_top_level_commissioning(mode);
}

static void connected(void)
{
    uint8_t active[16];
    esp_zb_secur_primary_network_key_get(active);
    if (memcmp(active, network_key, sizeof(active)) || esp_zb_get_current_channel() != channel) {
        up_state = -1;
        xSemaphoreGive(ready);
        return;
    }
    if (coordinator) esp_zb_bdb_open_network(255);
    up_state = 1;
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
            esp_zb_scheduler_alarm((esp_zb_callback_t)commission, ESP_ZB_BDB_MODE_INITIALIZATION, 1000);
        } else if (coordinator) {
            commission(ESP_ZB_BDB_MODE_NETWORK_FORMATION);
        } else {
            commission(ESP_ZB_BDB_MODE_NETWORK_STEERING);
        }
        break;
    case ESP_ZB_BDB_SIGNAL_FORMATION:
        if (ok) commission(ESP_ZB_BDB_MODE_NETWORK_STEERING); // coordinator: open the network
        else esp_zb_scheduler_alarm((esp_zb_callback_t)commission, ESP_ZB_BDB_MODE_NETWORK_FORMATION, 1000);
        break;
    case ESP_ZB_BDB_SIGNAL_STEERING:
        if (ok) connected();
        else esp_zb_scheduler_alarm((esp_zb_callback_t)commission, ESP_ZB_BDB_MODE_NETWORK_STEERING, 1000);
        break;
    default:
        break;
    }
}

static void stack_task(void *arg)
{
    esp_zb_cfg_t cfg = {
        .esp_zb_role = coordinator ? ESP_ZB_DEVICE_TYPE_COORDINATOR : ESP_ZB_DEVICE_TYPE_ROUTER,
        .install_code_policy = false,
        .nwk_cfg.zczr_cfg = {.max_children = 4},
    };
    esp_zb_init(&cfg);
    if (coordinator) esp_zb_secur_network_key_set(network_key);
    esp_zb_ep_list_t *eps = esp_zb_ep_list_create();
    esp_zb_cluster_list_t *clusters = esp_zb_zcl_cluster_list_create();
    esp_zb_cluster_list_add_custom_cluster(clusters, esp_zb_zcl_attr_list_create(CLUSTER),
        coordinator ? ESP_ZB_ZCL_CLUSTER_SERVER_ROLE : ESP_ZB_ZCL_CLUSTER_CLIENT_ROLE);
    esp_zb_endpoint_config_t endpoint = {.endpoint = EP, .app_profile_id = PROFILE, .app_device_id = 0xfff0};
    esp_zb_ep_list_add_ep(eps, clusters, endpoint);
    esp_zb_device_register(eps);
    esp_zb_aps_data_indication_handler_register(indication);
    esp_zb_aps_data_confirm_handler_register(confirm);
    esp_zb_set_primary_network_channel_set(1u << channel);
    esp_zb_set_secondary_network_channel_set(1u << channel);
    esp_zb_nvram_erase_at_start(true); // fresh formation/join at every boot
    ESP_ERROR_CHECK(esp_zb_start(false));
    esp_zb_stack_main_loop();
}

// Starts the stack and blocks until the node formed (coordinator) or joined (router) the network.
// Returns 1 up, -1 joined a network with another key/channel.
int zk_zb_start(bool gateway, const uint8_t *key, uint8_t ch)
{
    coordinator = gateway;
    channel = ch;
    peer = gateway ? 0xffff : 0x0000;
    memcpy(network_key, key, sizeof(network_key));
    ESP_ERROR_CHECK(nvs_flash_init());
    esp_zb_platform_config_t platform = {
        .radio_config.radio_mode = ZB_RADIO_MODE_NATIVE,
        .host_config.host_connection_mode = ZB_HOST_CONNECTION_MODE_NONE,
    };
    ESP_ERROR_CHECK(esp_zb_platform_config(&platform));
    rx = xQueueCreate(32, sizeof(frame_t));
    ready = xSemaphoreCreateBinary();
    confirmed = xSemaphoreCreateBinary();
    if (!rx || !ready || !confirmed || xTaskCreate(stack_task, "zigbee", 8192, NULL, 5, NULL) != pdPASS)
        abort();
    xSemaphoreTake(ready, portMAX_DELAY);
    return up_state;
}
