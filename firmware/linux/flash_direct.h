/* Built only for the outbound FLASH pair. No HTTP listener, shell interpolation,
 * persistent upload state, or SD writes. The only network peer is compiled in. */
#include "flash_destination.h"

#define FLASH_ENDPOINT S1_FLASH_BASE "/api/flash/v1/sessions"
#define FLASH_HEALTH S1_FLASH_BASE "/api/flash/v1/health"
#define FLASH_CFG_MAGIC "S1-FLASH-UPLOAD/1\n" S1_FLASH_BASE "\n"
#define FLASH_RESP_CAP 1024u
#define FLASH_ARG_CAP  1100u
#define FLASH_NAME_LEN 12u

static uint8_t sft[S1_FLASH_LIMIT];
static uint8_t digest[32];
static char pending[S1_FLASH_BATCH][13];
static char done[S1_FLASH_BATCH][13];
static uint32_t done_count;

static void flash_clear(volatile void *p, uint32_t len) {
    volatile uint8_t *b = (volatile uint8_t *)p;
    while (len--) *b++ = 0;
}

static uint32_t flash_word(const uint8_t *s) {
    return (uint32_t)s[0] | (uint32_t)s[1] << 8 | (uint32_t)s[2] << 16 | (uint32_t)s[3] << 24;
}

/* Only non-empty logs from the current, reviewed recorder. */
static int valid_sft(const uint8_t *b, uint32_t n) {
    if (n < 116u || n > S1_FLASH_LIMIT || flash_word(b) != 0x31544653u ||
        flash_word(b+4) != 1u || flash_word(b+8) != 80u || flash_word(b+12) != 32u ||
        !flash_word(b+16) || flash_word(b+20) > 4u || flash_word(b+24) > 2u ||
        flash_word(b+48) > 512u || n != 84u + 32u * flash_word(b+48) ||
        flash_word(b+52) > 255u || flash_word(b+64) != 0x20000u ||
        flash_word(b+68) != 0x20005u || flash_word(b+72) > 15u || flash_word(b+76)) return 0;
    for (uint32_t i = 80u; i < n-4u; i += 32u) {
        uint32_t kind = flash_word(b+i+8u);
        if (kind < 1u || kind > 9u) return 0;
    }
    crc32_init_once();
    return (crc32_update(0xFFFFFFFFu, b, n-4u) ^ 0xFFFFFFFFu) == flash_word(b+n-4u);
}

static int flash_active(void) {
    return g_ctrl->magic == S1_BRIDGE_MAGIC && g_ctrl->version == S1_BRIDGE_VERSION &&
           g_ctrl->rtos_ready && g_ctrl->wifi_state == S1_WIFI_ST_STA_UP &&
           g_ctrl->want_wifi == S1_WIFI_CMD_IDLE;
}

static int flash_wait(uint32_t ticks) {
    while (ticks) {
        if (!flash_active()) return 0;
        g_ctrl->linux_heartbeat++;
        unsigned step = ticks >= 5u ? 5u : 1u;
        sleep_ms(100u * step);
        ticks -= step;
    }
    return flash_active();
}

/* Never overlap a timed-out request with a new one. */
static int flash_request(uint32_t command, const char *name) {
    if (!flash_active() || g_ctrl->req_seq != g_ctrl->ack_seq) return S1_BR_ERR_IO;
    int rc = bridge_rpc(command, name, 0, 0, 0);
    __asm__ volatile("dmb sy" ::: "memory");
    return flash_active() ? rc : S1_BR_ERR_IO;
}

static int auth_config(const volatile uint8_t *src, uint32_t n, char out[FLASH_ARG_CAP]) {
    const char prefix[] = FLASH_CFG_MAGIC;
    uint32_t start = sizeof(prefix)-1u;
    if (n < start+2u || n > start+1025u || src[n-1u] != '\n') return 0;
    for (uint32_t i = 0; i < start; ++i)
        if (src[i] != (uint8_t)prefix[i]) return 0;
    StrBuf cfg = { out, 0, FLASH_ARG_CAP };
    sb_puts(&cfg, "header = \"Authorization: Bearer ");
    for (uint32_t i = start; i < n-1u; ++i) {
        char c = (char)src[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '-' || c == '_' || c == '.' || c == '~' || c == '+' || c == '/' || c == '='))
            return 0;
        sb_putc(&cfg, c);
    }
    sb_puts(&cfg, "\"\n");
    out[cfg.len] = 0;
    return 1;
}

static int flash_key(char cfg[FLASH_ARG_CAP]) {
    int ok = flash_request(S1_BR_CMD_FLASH_KEY, 0) == S1_BR_OK &&
             g_ctrl->data_len <= S1_FLASH_CFG_LIMIT && auth_config(g_data, g_ctrl->data_len, cfg);
    if (g_ctrl->req_seq == g_ctrl->ack_seq) flash_clear(g_data, S1_FLASH_CFG_LIMIT);
    return ok;
}

/* Match the collector's exact v1 JSON serialization, SHA twice, byte count,
 * original/duplicate status and UTC timestamp. Never accept an HTML gateway,
 * a loose substring match or a truncated reply as confirmation. */
static int flash_receipt(const char *buf, uint32_t len, uint32_t size) {
    if (len >= FLASH_RESP_CAP || buf[len]) return S1_F_RECEIPT;
    uint32_t end = len;
    while (end && buf[end-1u] != '\n') end--;
    if (!end || len - end < 4u) return S1_F_RECEIPT;
    const char *status = buf + end;
    if (sstarts(status, "401:") || sstarts(status, "403:")) return S1_F_DENIED;
    if (sstarts(status, "429:")) return S1_F_LIMIT;
    if (status[0] == '5') return S1_F_NETWORK;
    int first = sstarts(status, "201:");
    if ((!first && !sstarts(status, "200:")) ||
        !(seq(status+4, "application/json; charset=utf-8") || seq(status+4, "application/json")))
        return S1_F_RECEIPT;
    for (uint32_t i = 0; i < len; i++) if (!buf[i]) return S1_F_RECEIPT;
    char prefix[256], hash[65];
    const char *hex = "0123456789abcdef";
    for (unsigned i = 0; i < 32u; ++i) {
        hash[2u*i] = hex[digest[i] >> 4];
        hash[2u*i+1u] = hex[digest[i] & 15u];
    }
    hash[64] = 0;
    StrBuf w = { prefix, 0, sizeof(prefix) };
    sb_puts(&w, "{\"ok\":true,\"id\":\""); sb_puts(&w, hash);
    sb_puts(&w, "\",\"sha256\":\""); sb_puts(&w, hash);
    sb_puts(&w, "\",\"size\":"); sb_u32(&w, size);
    sb_puts(&w, first ? ",\"duplicate\":false" : ",\"duplicate\":true");
    sb_puts(&w, ",\"received_at\":\"");
    prefix[w.len] = 0;
    const char fmt[] = "dddd-dd-ddTdd:dd:dd.ddddddZ\"}\n";
    if (end != w.len+sizeof(fmt)-1u || !sstarts(buf, prefix)) return S1_F_RECEIPT;
    for (uint32_t i = 0; i < sizeof(fmt)-1u; ++i) {
        char c = buf[w.len+i];
        if (fmt[i] == 'd' ? (c < '0' || c > '9') : fmt[i] != c) return S1_F_RECEIPT;
    }
    return S1_F_OK;
}

/* Use only anonymous pipes. Body and CA are preloaded nonblocking before
 * fork, with no writer left open. No sensitive argv, environment or tmp file.
 * Keep fd 0/1/2 reserved so dup2 cannot clobber an input channel. */
#define FLASH_SYS_PIPE 42
#define FLASH_SYS_DUP2 63
#define FLASH_SYS_FCNTL 55
#define FLASH_SYS_PRCTL 172
#define FLASH_SYS_GETPPID 64

static int flash_pipe(const void *src, uint32_t n) {
    int fd[2];
    if (sc1(FLASH_SYS_PIPE, (long)fd)) return -1;
    if (n > 8192u) (void)sc3(FLASH_SYS_FCNTL, fd[1], 1031 /* F_SETPIPE_SZ */, 32768);
    int ok = !sc3(FLASH_SYS_FCNTL, fd[1], 4 /* F_SETFL */, 04000 /* O_NONBLOCK */) &&
             sc3(__NR_write, fd[1], (long)src, n) == (long)n;
    sc1(__NR_close, fd[1]);
    if (!ok) { sc1(__NR_close, fd[0]); return -1; }
    return fd[0];
}

static void flash_fdpath(char *path, int fd, int body) {
    StrBuf s = {path, 0u, 32u};
    sb_puts(&s, body ? "@/proc/self/fd/" : "/proc/self/fd/");
    sb_u32(&s, (uint32_t)fd);
    path[s.len] = 0;
}

/* n == 0 is a public, authenticated-TLS health check. No credential
 * or record pipe exists until the collector is actually reachable. */
static int flash_transfer(uint32_t n, const char *cfg) {
    int key = n ? flash_pipe(cfg, slen(cfg)) : -1;
    int ca = flash_pipe(flash_root, sizeof(flash_root));
    int body = n ? flash_pipe(sft, n) : -1;
    int output[2] = {-1, -1};
    long pid = -1;
    if ((!n || (key >= 3 && body >= 3)) && ca >= 3 && !sc1(FLASH_SYS_PIPE, (long)output) && flash_active())
        pid = sc0(__NR_fork);
    if (pid == 0) {
        char capath[32], payload[32];
        flash_fdpath(capath, ca, 0);
        if (n) flash_fdpath(payload, body, 1);
        char *argv[] = {
            "/usr/bin/curl", "-q", "--silent", "--ipv4", "--proto", "=https", "--tlsv1.2",
            "--cacert", capath, "--connect-timeout", "5", "--max-time", "12",
            "--max-filesize", "768", "--max-redirs", "0",
            "--write-out", "\n%{http_code}:%{content_type}",
            "--config", "-", "--header", "Content-Type: application/vnd.s1.sft",
            "--header", "Expect:", "--data-binary", payload,
            FLASH_ENDPOINT, 0
        };
        if (!n) {
            unsigned i = 0;
            while (argv[i] && !seq(argv[i], "--config")) ++i;
            if (argv[i]) { argv[i] = FLASH_HEALTH; argv[i+1] = 0; }
        }
        char *envp[] = {"LD_LIBRARY_PATH=/usr/pvc/lib", 0};
        sc1(__NR_close, output[0]);
        if (!sc2(FLASH_SYS_PRCTL, 1 /* PR_SET_PDEATHSIG */, 9) &&
            sc0(FLASH_SYS_GETPPID) == (long)g_my_pid &&
            (!n || sc2(FLASH_SYS_DUP2, key, 0) == 0) && sc2(FLASH_SYS_DUP2, output[1], 1) == 1 &&
            flash_active()) {
            if (n) sc1(__NR_close, key);
            sc1(__NR_close, output[1]);
            sc3(__NR_execve, (long)argv[0], (long)argv, (long)envp);
        }
        sc1(__NR_exit, 127);
        return S1_F_CLIENT;
    }
    if (key >= 0) sc1(__NR_close, key);
    if (ca >= 0) sc1(__NR_close, ca);
    if (body >= 0) sc1(__NR_close, body);
    if (output[1] >= 0) sc1(__NR_close, output[1]);
    int result = S1_F_CLIENT;
    if (pid > 0) {
        int status = 0;
        long rc = 0;
        uint32_t heartbeat = g_ctrl->rtos_heartbeat;
        for (unsigned i = 1; i <= 150u && flash_active(); ++i) {
            rc = sc4(__NR_wait4, pid, (long)&status, 1 /* WNOHANG */, 0);
            if (rc == -4 /* EINTR */) rc = 0;
            if (rc) break;
            if (i % 30u == 0u) {
                if (heartbeat == g_ctrl->rtos_heartbeat) break;
                heartbeat = g_ctrl->rtos_heartbeat;
            }
            if (!flash_wait(1u)) break;
        }
        if (!rc) {
            sc2(__NR_kill, pid, 9);
            while (sc4(__NR_wait4, pid, (long)&status, 0, 0) == -4) { }
            result = S1_F_NETWORK;
        } else if (rc == pid && status == 0 && flash_active()) {
            char response[FLASH_RESP_CAP];
            long got = sc3(__NR_read, output[0], (long)response, sizeof(response));
            result = S1_F_RECEIPT;
            if (got > 0 && (uint32_t)got < sizeof(response)) {
                response[got] = 0;
                if (n) result = flash_receipt(response, (uint32_t)got, n);
                else {
                    static const char health[] = "{\"ok\":true,\"service\":\"s1-flash-collector\",\"api\":1}\n200:application/json; charset=utf-8";
                    result = (uint32_t)got == sizeof(health)-1u && seq(response,health)
                             ? S1_F_OK : S1_F_NETWORK;
                }
            }
        } else if (rc == pid && !(status & 0x7f)) {
            int code = status >> 8;
            if (code == 35 || code == 51 || code == 60 || code == 77) result = S1_F_TLS;
            else if (code == 63) result = S1_F_RECEIPT;
            else if (code == 6 || code == 7 || code == 28 || code == 52 ||
                     code == 55 || code == 56) result = S1_F_NETWORK;
        }
    }
    if (output[0] >= 0) sc1(__NR_close, output[0]);
    return result;
}

static int flash_upload(const char *name, int online, unsigned *posts) {
    if (flash_request(S1_BR_CMD_FLASH_READ, name) != S1_BR_OK) return S1_F_IO;
    uint32_t n = g_ctrl->data_len;
    if (n < 116u || n > sizeof(sft)) return S1_F_INVALID;
    for (uint32_t i = 0; i < n; ++i) sft[i] = g_data[i];
    for (unsigned i = 0; i < 32u; ++i) digest[i] = g_ctrl->flash_digest[i];
    if (!flash_wait(3u) || flash_request(S1_BR_CMD_FLASH_READ, name) != S1_BR_OK ||
        g_ctrl->data_len != n) return S1_F_IO;
    for (uint32_t i = 0; i < n; ++i) if (sft[i] != g_data[i]) return S1_F_IO;
    for (unsigned i = 0; i < 32u; ++i) if (digest[i] != g_ctrl->flash_digest[i]) return S1_F_IO;
    if (!valid_sft(sft, n)) return S1_F_INVALID;
    char cfg[FLASH_ARG_CAP];
    int result = S1_F_CONFIG;
    if (flash_key(cfg)) {
        char ip[24];
        if (get_iface_ipv4("wlan0", ip) != 0 || !ip[0] || seq(ip, "0.0.0.0"))
            result = S1_F_NETWORK;
        else {
            g_ctrl->flags = S1_F_SENDING;
            if (!online) {
                flash_clear(cfg, sizeof(cfg));
                result = flash_transfer(0u, 0);
                if (result != S1_F_OK) return result;
                if (!flash_active() || !flash_key(cfg)) return S1_F_CONFIG;
            }
            ++*posts;
            result = flash_transfer(n, cfg);
        }
    }
    flash_clear(cfg, sizeof(cfg));
    return result;
}

static int flash_seen(const char *name) {
    for (uint32_t i = 0; i < done_count; ++i) if (seq(done[i], name)) return 1;
    return 0;
}

static void flash_session(void) {
    char cfg[FLASH_ARG_CAP];
    done_count = 0;
    g_ctrl->linux_req_count = 0;
    g_ctrl->flash_skip = 0;
    int ok = flash_key(cfg);
    flash_clear(cfg, sizeof(cfg));
    if (!ok) { g_ctrl->flags = S1_F_CONFIG; return; }
    g_ctrl->flags = S1_F_IDLE;
    unsigned delay = 120u;
    while (flash_active()) {
        int rc = flash_request(S1_BR_CMD_FLASH_LIST, 0);
        if (rc == S1_BR_ERR_OVERFLOW) { g_ctrl->flags = S1_F_FULL; return; }
        if (rc != S1_BR_OK || g_ctrl->data_len > S1_FLASH_BATCH*FLASH_NAME_LEN ||
            g_ctrl->data_len % FLASH_NAME_LEN) { g_ctrl->flags = S1_F_IO; return; }
        uint32_t count = g_ctrl->data_len / FLASH_NAME_LEN;
        for (uint32_t i = 0; i < count; ++i) {
            for (uint32_t j = 0; j < FLASH_NAME_LEN; ++j)
                pending[i][j] = (char)g_data[i*FLASH_NAME_LEN+j];
            pending[i][FLASH_NAME_LEN] = 0;
        }
        int online = 0;
        for (uint32_t i = 0; i < count && flash_active(); ++i) {
            if (flash_seen(pending[i])) continue;
            if (done_count >= S1_FLASH_BATCH) { g_ctrl->flags = S1_F_FULL; return; }
            int result;
            unsigned posts = 0;
            for (unsigned attempt = 0;; ++attempt) {
                result = flash_upload(pending[i], online, &posts);
                online = result == S1_F_OK;
                flash_clear(sft, sizeof(sft));
                if (!flash_active()) return;
                g_ctrl->flags = (uint32_t)result;
                if (result == S1_F_OK || result == S1_F_INVALID) break;
                if (posts >= 3u) return;
                if (result == S1_F_NETWORK && attempt >= 2u) {
                    if (!flash_wait(1200u)) return;
                    continue;
                }
                if (attempt >= 2u || (result != S1_F_NETWORK && result != S1_F_IO &&
                                      result != S1_F_LIMIT)) return;
                if (!flash_wait(result == S1_F_LIMIT ? 600u : (attempt ? 300u : 100u))) return;
            }
            if (result == S1_F_OK) g_ctrl->linux_req_count++;
            else g_ctrl->flash_skip++;
            for (unsigned j = 0; j <= FLASH_NAME_LEN; ++j) done[done_count][j] = pending[i][j];
            done_count++;
            delay = 120u;
            if (!flash_wait(20u)) return;
        }
        if (!flash_wait(delay)) return;
        if (delay < 480u) delay *= 2u;
    }
}

/* Only a fresh physical STA command starts a session. Stopping Wi-Fi, losing
 * the bridge or deinitializing REMOTE prevents the next transfer. */
static void flash_loop(void) {
    for (int fd = 0; fd < 3; ++fd) {
        if (sc3(__NR_open, (long)"/dev/null", O_RDWR, 0) != fd) {
            g_ctrl->flags = S1_F_CLIENT;
            return;
        }
    }
    while (g_ctrl->magic == S1_BRIDGE_MAGIC && g_ctrl->version == S1_BRIDGE_VERSION) {
        uint32_t command = g_ctrl->want_wifi;
        if (command == S1_WIFI_CMD_START_STA && g_ctrl->rtos_ready) {
            g_ctrl->flags = S1_F_WAIT;
            handle_wifi_control();
            if (flash_active()) flash_session();
        } else if (command == S1_WIFI_CMD_STOP) {
            handle_wifi_control();
            flash_clear(g_data, S1_FLASH_LIMIT);
        }
        g_ctrl->linux_heartbeat++;
        sleep_ms(500u);
    }
}
