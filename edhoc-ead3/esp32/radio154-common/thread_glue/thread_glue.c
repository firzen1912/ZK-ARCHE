// Thread glue for the ZK-ARCHE 802.15.4 login (esp32/rust-login-thread device, esp32/rust-thread-node node).
// Rust starts the OpenThread driver (esp-idf-svc ThreadDriver, no lwIP netif); this file sets the active
// dataset, starts Thread in the requested role, and gives a single OpenThread UDP socket (no lwIP) with the
// per-datagram link RSS/LQI, plus the MAC counters. Every OpenThread call holds the OpenThread lock.
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "esp_openthread.h"
#include "esp_openthread_lock.h"
#include "driver/gpio.h"
#include <openthread/instance.h>
#include <openthread/dataset.h>
#include <openthread/thread.h>
#include <openthread/thread_ftd.h>
#include <openthread/ip6.h>
#include <openthread/udp.h>
#include <openthread/link.h>
#include <openthread/message.h>

#define ZK_MAX_DGRAM 1100

typedef struct {
    uint16_t len;
    int8_t rssi;
    uint8_t lqi;
    uint8_t peer[16];
    uint16_t port;
    uint8_t data[ZK_MAX_DGRAM];
} zk_pkt_t;

static otUdpSocket s_sock;
static QueueHandle_t s_rx;
static volatile uint32_t s_dropped;

static otInstance *inst(void) { return esp_openthread_get_instance(); }

// XIAO ESP32C6: GPIO3 LOW powers the RF switch, GPIO14 LOW selects the onboard ceramic antenna (Seeed wiki).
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

// Sets the active dataset (channel, PAN, keys, mesh-local prefix) and starts Thread.
// leader != 0: full Thread device that may form the partition (becomes leader);
// leader == 0: rx-on-when-idle minimal device (child of the leader; no data polling).
int zk_thread_up(int leader, uint8_t channel, uint16_t panid, const uint8_t *ext_panid8,
                 const uint8_t *network_key16, const uint8_t *ml_prefix8)
{
    otOperationalDataset ds;
    memset(&ds, 0, sizeof(ds));
    ds.mActiveTimestamp.mSeconds = 1;
    ds.mComponents.mIsActiveTimestampPresent = true;
    ds.mChannel = channel;
    ds.mComponents.mIsChannelPresent = true;
    ds.mChannelMask = (otChannelMask)1u << channel;
    ds.mComponents.mIsChannelMaskPresent = true;
    ds.mPanId = panid;
    ds.mComponents.mIsPanIdPresent = true;
    memcpy(ds.mExtendedPanId.m8, ext_panid8, 8);
    ds.mComponents.mIsExtendedPanIdPresent = true;
    memcpy(ds.mNetworkKey.m8, network_key16, 16);
    ds.mComponents.mIsNetworkKeyPresent = true;
    strcpy(ds.mNetworkName.m8, "ZK-ARCHE");
    ds.mComponents.mIsNetworkNamePresent = true;
    memcpy(ds.mMeshLocalPrefix.m8, ml_prefix8, 8);
    ds.mComponents.mIsMeshLocalPrefixPresent = true;
    ds.mSecurityPolicy.mRotationTime = 672;
    ds.mSecurityPolicy.mObtainNetworkKeyEnabled = true;
    ds.mSecurityPolicy.mNativeCommissioningEnabled = true;
    ds.mSecurityPolicy.mRoutersEnabled = true;
    ds.mSecurityPolicy.mExternalCommissioningEnabled = true;
    ds.mComponents.mIsSecurityPolicyPresent = true;

    int err = 0;
    esp_openthread_lock_acquire(portMAX_DELAY);
    otInstance *i = inst();
    otLinkModeConfig mode = {.mRxOnWhenIdle = true, .mDeviceType = leader ? true : false, .mNetworkData = leader ? true : false};
    if ((err = otDatasetSetActive(i, &ds)) != OT_ERROR_NONE) goto out;
    if ((err = otThreadSetLinkMode(i, mode)) != OT_ERROR_NONE) { err += 100; goto out; }
    if (!leader) {
        // Never upgrade to router: stays the leader's child for the whole campaign.
        otThreadSetRouterEligible(i, false);
    }
    if ((err = otIp6SetEnabled(i, true)) != OT_ERROR_NONE) { err += 200; goto out; }
    if ((err = otThreadSetEnabled(i, true)) != OT_ERROR_NONE) { err += 300; goto out; }
out:
    esp_openthread_lock_release();
    return err;
}

// 0 disabled, 1 detached, 2 child, 3 router, 4 leader
int zk_thread_role(void)
{
    esp_openthread_lock_acquire(portMAX_DELAY);
    int r = (int)otThreadGetDeviceRole(inst());
    esp_openthread_lock_release();
    return r;
}

uint16_t zk_thread_rloc16(void)
{
    esp_openthread_lock_acquire(portMAX_DELAY);
    uint16_t r = otThreadGetRloc16(inst());
    esp_openthread_lock_release();
    return r;
}

uint16_t zk_thread_parent_rloc16(void)
{
    otRouterInfo info;
    memset(&info, 0, sizeof(info));
    esp_openthread_lock_acquire(portMAX_DELAY);
    otError e = otThreadGetParentInfo(inst(), &info);
    esp_openthread_lock_release();
    return e == OT_ERROR_NONE ? info.mRloc16 : 0xffff;
}

// Mesh-local EID of this node (16 bytes).
void zk_thread_ml_eid(uint8_t *out16)
{
    esp_openthread_lock_acquire(portMAX_DELAY);
    memcpy(out16, otThreadGetMeshLocalEid(inst())->mFields.m8, 16);
    esp_openthread_lock_release();
}

static void on_rx(void *ctx, otMessage *m, const otMessageInfo *info)
{
    (void)ctx;
    static zk_pkt_t p; // runs only in the OpenThread task
    uint16_t off = otMessageGetOffset(m);
    uint16_t len = otMessageGetLength(m) - off;
    if (len > ZK_MAX_DGRAM) { s_dropped++; return; }
    p.len = otMessageRead(m, off, p.data, len);
    otThreadLinkInfo li;
    if (otMessageGetThreadLinkInfo(m, &li) == OT_ERROR_NONE) {
        p.rssi = li.mRss; // averaged over the 6LoWPAN fragments of this datagram
        p.lqi = li.mLqi;
    } else {
        p.rssi = 127;
        p.lqi = 0;
    }
    memcpy(p.peer, info->mPeerAddr.mFields.m8, 16);
    p.port = info->mPeerPort;
    if (xQueueSend(s_rx, &p, 0) != pdTRUE) s_dropped++;
}

int zk_udp_open(uint16_t port)
{
    if (!s_rx) s_rx = xQueueCreate(8, sizeof(zk_pkt_t));
    if (!s_rx) return -1;
    esp_openthread_lock_acquire(portMAX_DELAY);
    otInstance *i = inst();
    int err = otUdpOpen(i, &s_sock, on_rx, NULL);
    if (!err) {
        otSockAddr a;
        memset(&a, 0, sizeof(a));
        a.mPort = port;
        err = otUdpBind(i, &s_sock, &a, OT_NETIF_THREAD_INTERNAL);
    }
    esp_openthread_lock_release();
    return err;
}

// Sends one datagram (enqueued in OpenThread; the MAC sends it with its own ACK/retries).
int zk_udp_send(const uint8_t *peer16, uint16_t port, const uint8_t *data, uint16_t len)
{
    esp_openthread_lock_acquire(portMAX_DELAY);
    otInstance *i = inst();
    int err;
    otMessageSettings settings = {.mLinkSecurityEnabled = true, .mPriority = OT_MESSAGE_PRIORITY_NORMAL};
    otMessage *m = otUdpNewMessage(i, &settings);
    if (!m) { err = OT_ERROR_NO_BUFS; goto out; }
    if ((err = otMessageAppend(m, data, len)) != OT_ERROR_NONE) { otMessageFree(m); goto out; }
    otMessageInfo info;
    memset(&info, 0, sizeof(info));
    memcpy(info.mPeerAddr.mFields.m8, peer16, 16);
    info.mPeerPort = port;
    if ((err = otUdpSend(i, &s_sock, m, &info)) != OT_ERROR_NONE) otMessageFree(m);
out:
    esp_openthread_lock_release();
    return err;
}

// Waits up to ms for a datagram. Returns its length (0 = timeout).
int zk_udp_recv(uint8_t *data, uint16_t cap, uint32_t ms, int8_t *rssi, uint8_t *lqi, uint8_t *peer16, uint16_t *port)
{
    static zk_pkt_t p;
    TickType_t t = pdMS_TO_TICKS(ms);
    if (!t) t = 1;
    if (xQueueReceive(s_rx, &p, t) != pdTRUE) return 0;
    if (p.len > cap) return -1;
    memcpy(data, p.data, p.len);
    *rssi = p.rssi;
    *lqi = p.lqi;
    memcpy(peer16, p.peer, 16);
    *port = p.port;
    return p.len;
}

uint32_t zk_udp_dropped(void) { return s_dropped; }

// MAC counters: tx frames (incl. retries), tx retries, tx failed (no ACK / CCA), rx frames.
void zk_mac_counters(uint32_t *tx_total, uint32_t *tx_retry, uint32_t *tx_err, uint32_t *rx_total)
{
    esp_openthread_lock_acquire(portMAX_DELAY);
    const otMacCounters *c = otLinkGetCounters(inst());
    *tx_total = c->mTxTotal;
    *tx_retry = c->mTxRetry;
    *tx_err = c->mTxErrAbort + c->mTxErrCca + c->mTxErrBusyChannel;
    *rx_total = c->mRxTotal;
    esp_openthread_lock_release();
}
