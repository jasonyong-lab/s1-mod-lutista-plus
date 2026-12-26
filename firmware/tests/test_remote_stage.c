/* Host fault injection for the exact staging helper compiled into REMOTE. */
#include <assert.h>
#include <string.h>
#include "s1_sdk_abi.h"
#include "s1_linux_bridge_abi.h"
#define S1_WEB_BYTES 67u
static const uint8_t s1_web_digest[32] = { 0x42 };
#include "../plugins/remote_stage.h"

static unsigned reads, closes, pos;
static int fault;
static int64_t size_fn(void *h) {
    (void)h;
    if (fault == 1) return -1;
    if (fault == 2) return S1_ELF_STAGE_MAX_SIZE + 1;
    return S1_WEB_BYTES + (fault == 3);
}
static int32_t read_fn(void *h, void *buf, uint32_t n) {
    (void)h;
    ++reads;
    assert(n <= 16 && pos+n <= S1_WEB_BYTES);
    if (fault == 4) return n+1;
    if (fault == 5) return -1;
    if (fault == 6) return 0;
    if (fault == 7) return n-1;
    memset(buf, 0x5a, n);
    pos += n;
    return n;
}
static int32_t close_fn(void *h) {
    (void)h;
    ++closes;
    return fault == 8 ? -1 : 0;
}
static int32_t hash_fn(const void *p, uint32_t n, uint8_t out[32]) {
    assert(n == S1_WEB_BYTES);
    for (unsigned i=0; i<n; ++i) assert(((const uint8_t *)p)[i] == 0x5a);
    memcpy(out, s1_web_digest, 32);
    if (fault == 9) out[31] ^= 1;
    return fault == 10 ? -1 : 0;
}
int main(void) {
    uint8_t io[16], dst[S1_WEB_BYTES+2];
    uint32_t h[8] = {0};
    for (fault=0; fault<=13; ++fault) {
        S1SdkApi api = {.vfs_size64=size_fn, .vfs_read64=read_fn,
                        .vfs_close64=close_fn, .sha256=hash_fn};
        if (fault == 11) api.sha256 = 0;
        if (fault == 12) api.vfs_size64 = 0;
        memset(dst, 0xcc, sizeof(dst));
        reads=closes=pos=0;
        int rc = stage_web(&api,h,io,sizeof(io),fault != 13,dst+1);
        assert((rc == 0) == (fault == 0));
        assert(closes == 1 && dst[0] == 0xcc && dst[sizeof(dst)-1] == 0xcc);
        if ((fault >= 1 && fault <= 3) || fault >= 11) assert(!reads);
        if (fault >= 4 && fault <= 7) assert(reads == 1 && dst[1] == 0xcc);
    }
    return 0;
}
