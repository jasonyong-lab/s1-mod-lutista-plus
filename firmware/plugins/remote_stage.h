/* Owns the open handle. Publish nothing unless every staged byte matches
 * this REMOTE build. A previously running Linux process is not revalidated. */
static int stage_web(const S1SdkApi *api, uint32_t *h, uint8_t *io_buf,
                     uint32_t io_cap, uint8_t is_uc, volatile uint8_t *stage_buf) {
    _Static_assert(S1_WEB_BYTES >= 64u && S1_WEB_BYTES <= S1_ELF_STAGE_MAX_SIZE,
                   "invalid ELF staging span");
    if (!io_buf || !io_cap || (!is_uc && !api->dcache_clean_inv) ||
        !api->sha256 || !api->vfs_size64 || api->vfs_size64(h) != S1_WEB_BYTES) {
        api->vfs_close64(h);
        return -4;
    }
    uint32_t total = 0u;
    while (total < S1_WEB_BYTES) {
        uint32_t chunk = S1_WEB_BYTES - total;
        if (chunk > io_cap) chunk = io_cap;
        if (!is_uc && api->dcache_clean_inv)
            api->dcache_clean_inv((uint32_t)(uintptr_t)io_buf, chunk);
#if defined(__arm__)
        __asm__ volatile("dsb sy" ::: "memory");
#endif
        int32_t n = api->vfs_read64(h, io_buf, chunk);
        if (!is_uc && api->dcache_clean_inv)
            api->dcache_clean_inv((uint32_t)(uintptr_t)io_buf, chunk);
#if defined(__arm__)
        __asm__ volatile("dsb sy" ::: "memory");
#endif
        if (n <= 0 || (uint32_t)n != chunk) break;
        for (uint32_t i = 0u; i < (uint32_t)n; ++i) stage_buf[total + i] = io_buf[i];
        total += (uint32_t)n;
    }
    if (api->vfs_close64(h) != 0 || total != S1_WEB_BYTES)
        return -5;
    uint8_t digest[32];
    if (api->sha256((const void *)stage_buf, total, digest) != 0) return -4;
    for (uint32_t i = 0; i < sizeof(digest); ++i)
        if (digest[i] != s1_web_digest[i]) return -4;
    return 0;
}
