/* Outbound FLASH profile. The card side accepts no arbitrary paths, writes,
 * deletes, UI actions or requests for data on another drive. */
static int flash_name(const char *name) {
    if (name[0] != 'F' || name[1] != 'L') return 0;
    for (unsigned i = 2u; i < 8u; ++i) {
        char c = name[i];
        if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) return 0;
    }
    return str_eq(name + 8, ".SFT");
}

typedef struct FlashList {
    volatile uint8_t *data;
    uint32_t count;
} FlashList;

static int flash_list_cb(const S1DirEntry *ent, void *arg) {
    FlashList *list = (FlashList *)arg;
    if ((ent->attr & (S1_FS_ATTR_DIR | S1_FS_ATTR_HIDDEN | S1_FS_ATTR_SYSTEM | 8u)) ||
        ent->size < 116u || ent->size > S1_FLASH_LIMIT ||
        ((ent->size - 84u) & 31u) || !flash_name(ent->name)) return 1;
    if (list->count >= S1_FLASH_BATCH) { list->count++; return 0; }
    for (unsigned i = 0; i < 12u; ++i) list->data[12u * list->count + i] = ent->name[i];
    list->count++;
    return 1;
}

static int flash_card_read(volatile S1BridgeCtrl *ctrl, const char *path, int config,
                           volatile uint8_t *data, uint32_t *len) {
    uint32_t h[8] __attribute__((aligned(64)));
    if (g_api->vfs_open64(h, path, S1_VFS_DISP_OPEN_EXISTING, S1_VFS_MODE_READ_ONLY) != 0)
        return S1_BR_ERR_OPEN;
    int64_t size = g_api->vfs_size64(h);
    uint32_t total = 0u;
    int ok = config ? (size > 0 && size <= S1_FLASH_CFG_LIMIT)
                    : (size >= 116 && size <= S1_FLASH_LIMIT && !((size - 84) & 31));
    uint8_t *buf = s_dma_buf ? s_dma_buf : s_io_chunk;
    uint32_t cap = s_dma_buf ? s_dma_cap : S1_IO_CHUNK_SIZE;
    if (!cap || (!s_dma_is_uc && !g_api->dcache_clean_inv)) ok = 0;
    while (ok && total < (uint32_t)size) {
        uint32_t want = (uint32_t)size - total;
        if (want > cap) want = cap;
        if (!s_dma_is_uc) g_api->dcache_clean_inv((uint32_t)(uintptr_t)buf, want);
        int32_t got = g_api->vfs_read64(h, buf, want);
        if (!s_dma_is_uc) g_api->dcache_clean_inv((uint32_t)(uintptr_t)buf, want);
        ok = got == (int32_t)want;
        if (ok) {
            for (uint32_t i = 0u; i < want; ++i) data[total + i] = buf[i];
            total += want;
        }
        if (config) {
            for (uint32_t i = 0u; i < want; ++i) ((volatile uint8_t *)buf)[i] = 0;
            if (!s_dma_is_uc) g_api->dcache_clean_inv((uint32_t)(uintptr_t)buf, want);
        }
    }
    if (ok && g_api->vfs_size64(h) != size) ok = 0;
    if (g_api->vfs_close64(h) != 0) ok = 0;
    if (!ok) {
        if (config) for (uint32_t i = 0u; i < total; ++i) data[i] = 0;
        return S1_BR_ERR_IO;
    }
    if (!config) {
        uint8_t digest[32];
        if (g_api->sha256((const void *)data, total, digest) != 0) return S1_BR_ERR_IO;
        for (unsigned i = 0; i < sizeof(digest); ++i) ctrl->flash_digest[i] = digest[i];
    }
    *len = total;
    return S1_BR_OK;
}

static int flash_rpc(volatile S1BridgeCtrl *ctrl, volatile uint8_t *data, uint32_t *len) {
    volatile S1BootstrapEnv *boot = g_api->boot_env;
    if (!g_sta_on || g_user_stopping || ctrl->wifi_state != S1_WIFI_ST_STA_UP ||
        ctrl->want_wifi != S1_WIFI_CMD_IDLE || !boot || boot->magic != S1_DK_ENV_MAGIC ||
        boot->struct_size < 16u || boot->drive_idx > 2u ||
        ctrl->rtos_drive_char != (uint32_t)get_drive_char(g_api)) return S1_BR_ERR_INVAL;
    char path[16] = "A:\\";
    path[0] = get_drive_char(g_api);
    if (ctrl->cmd == S1_BR_CMD_FLASH_LIST) {
        FlashList list = { data, 0u };
        int rc = g_api->fs_dir_list(path, flash_list_cb, &list);
        if (list.count > S1_FLASH_BATCH) return S1_BR_ERR_OVERFLOW;
        if (rc < 0) return S1_BR_ERR_IO;
        *len = list.count * 12u;
        return S1_BR_OK;
    }
    if (ctrl->cmd == S1_BR_CMD_FLASH_KEY) {
        copy_str(path + 3, sizeof(path) - 3u, S1_FLASH_CONFIG);
        return flash_card_read(ctrl, path, 1, data, len);
    }
    if (ctrl->cmd == S1_BR_CMD_FLASH_READ) {
        copy_from_vol(path + 3, sizeof(path) - 3u, ctrl->path);
        if (ctrl->path[12] || !flash_name(path + 3)) return S1_BR_ERR_INVAL;
        return flash_card_read(ctrl, path, 0, data, len);
    }
    return S1_BR_ERR_UNSUP;
}

static void flash_status(char *buf, uint32_t cap, volatile S1BridgeCtrl *ctrl) {
    TxtWriter w = { buf, 0u, cap };
    if (!cap) return;
    const char *status;
    switch (ctrl->flags) {
        case S1_F_IDLE:    status = "等待 SFT"; break;
        case S1_F_SENDING: status = "上传中"; break;
        case S1_F_OK:      status = "已确认"; break;
        case S1_F_CONFIG:  status = "检查 FLASH.UPL"; break;
        case S1_F_DENIED:  status = "上传码被拒"; break;
        case S1_F_IO:      status = "读卡失败"; break;
        case S1_F_TLS:     status = "检查日期/证书"; break;
        case S1_F_NETWORK: status = "检查外网"; break;
        case S1_F_RECEIPT: status = "回执异常"; break;
        case S1_F_FULL:    status = "记录超过上限"; break;
        case S1_F_CLIENT:  status = "缺少 HTTPS 支持"; break;
        case S1_F_INVALID: status = "跳过无效记录"; break;
        case S1_F_LIMIT:   status = "服务器限流"; break;
        default:           status = "准备中"; break;
    }
    tw_puts(&w, status);
    if (ctrl->linux_req_count) {
        tw_puts(&w, " OK "); tw_u32(&w, ctrl->linux_req_count);
    }
    if (ctrl->flash_skip) {
        tw_puts(&w, " SKIP "); tw_u32(&w, ctrl->flash_skip);
    }
    buf[w.pos] = '\0';
}
