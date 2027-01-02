// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * ax10-dot: Minimal DNS-over-TLS (RFC 7858) forwarding proxy using mbedTLS 3.x.
 * Listens on UDP (default 127.0.0.1:5353) for dnsmasq and forwards queries over
 * a verified, persistent TLS 1.2/1.3 connection (SNI + CA bundle or SHA-256 SPKI pin).
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/pk.h>
#include <mbedtls/sha256.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>

#define MAX_DNS_UDP 4096
#define MAX_UPSTREAM 4

typedef struct {
    char ip[64];
    int port;
} upstream_t;

typedef struct {
    const char *listen_ip;
    int listen_port;
    const char *sni;
    const char *ca_path;
    uint8_t pin[32];
    int has_pin;
    upstream_t ups[MAX_UPSTREAM];
    int n_ups;
    int up_idx;
} cfg_t;

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig) {
    (void)sig;
    g_stop = 1;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_pin_hex(const char *s, uint8_t out[32]) {
    if (!s || strlen(s) != 64) return -1;
    for (int i = 0; i < 32; i++) {
        int hi = hex_val(s[2 * i]);
        int lo = hex_val(s[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int ct_eq32(const uint8_t a[32], const uint8_t b[32]) {
    uint8_t d = 0;
    for (int i = 0; i < 32; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

static int verify_cb(void *data, mbedtls_x509_crt *crt, int depth, uint32_t *flags) {
    cfg_t *cfg = (cfg_t *)data;
    if (!cfg->has_pin) return 0;
    if (depth == 0) {
        uint8_t spki[1024];
        int n = mbedtls_pk_write_pubkey_der(&crt->pk, spki, sizeof(spki));
        if (n > 0) {
            uint8_t hash[32];
            if (mbedtls_sha256(spki + sizeof(spki) - n, (size_t)n, hash, 0) == 0 &&
                ct_eq32(hash, cfg->pin)) {
                *flags = 0;
                return 0;
            }
        }
        *flags |= MBEDTLS_X509_BADCERT_OTHER;
    } else {
        /* Leaf SPKI pin is authoritative when configured */
        *flags = 0;
    }
    return 0;
}

typedef struct {
    mbedtls_net_context net;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt ca;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_entropy_context entropy;
    int connected;
} dot_ctx_t;

static void dot_close(dot_ctx_t *d) {
    if (d->connected) {
        mbedtls_ssl_close_notify(&d->ssl);
        d->connected = 0;
    }
    mbedtls_net_free(&d->net);
    mbedtls_ssl_session_reset(&d->ssl);
}

static int set_sock_timeouts(int fd, int sec) {
    struct timeval tv = { .tv_sec = sec, .tv_usec = 0 };
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0) return -1;
    return 0;
}

static int dot_connect(dot_ctx_t *d, cfg_t *cfg) {
    dot_close(d);
    for (int attempt = 0; attempt < cfg->n_ups; attempt++) {
        int idx = (cfg->up_idx + attempt) % cfg->n_ups;
        char port_s[16];
        snprintf(port_s, sizeof(port_s), "%d", cfg->ups[idx].port);

        mbedtls_net_init(&d->net);
        if (mbedtls_net_connect(&d->net, cfg->ups[idx].ip, port_s, MBEDTLS_NET_PROTO_TCP) != 0) {
            mbedtls_net_free(&d->net);
            continue;
        }
        set_sock_timeouts(d->net.fd, 5);
        if (mbedtls_ssl_set_hostname(&d->ssl, cfg->sni) != 0) {
            dot_close(d);
            return -1;
        }
        mbedtls_ssl_set_bio(&d->ssl, &d->net, mbedtls_net_send, mbedtls_net_recv, NULL);

        int ret;
        while ((ret = mbedtls_ssl_handshake(&d->ssl)) != 0) {
            if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
                break;
            }
        }
        if (ret == 0 && mbedtls_ssl_get_verify_result(&d->ssl) == 0 &&
            (!cfg->has_pin || mbedtls_ssl_get_peer_cert(&d->ssl) != NULL)) {
            cfg->up_idx = idx;
            d->connected = 1;
            return 0;
        }
        char errbuf[128];
        mbedtls_strerror(ret, errbuf, sizeof(errbuf));
        fprintf(stderr, "ax10-dot: %s:%s handshake/verify failed (ret=%d %s, verify=0x%x)\n",
                cfg->ups[idx].ip, port_s, ret, errbuf,
                (unsigned)mbedtls_ssl_get_verify_result(&d->ssl));
        dot_close(d);
    }
    return -1;
}

static int ssl_write_all(mbedtls_ssl_context *ssl, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        int r = mbedtls_ssl_write(ssl, buf + off, len - off);
        if (r > 0) {
            off += (size_t)r;
        } else if (r != MBEDTLS_ERR_SSL_WANT_READ && r != MBEDTLS_ERR_SSL_WANT_WRITE) {
            return -1;
        }
    }
    return 0;
}

static int ssl_read_exact(mbedtls_ssl_context *ssl, uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        int r = mbedtls_ssl_read(ssl, buf + off, len - off);
        if (r > 0) {
            off += (size_t)r;
        } else if (r != MBEDTLS_ERR_SSL_WANT_READ && r != MBEDTLS_ERR_SSL_WANT_WRITE) {
            return -1;
        }
    }
    return 0;
}

static int dot_exchange(dot_ctx_t *d, cfg_t *cfg, const uint8_t *req, size_t rlen,
                        uint8_t *resp, size_t *out_len) {
    uint8_t hdr[2] = { (uint8_t)((rlen >> 8) & 0xff), (uint8_t)(rlen & 0xff) };
    for (int tries = 0; tries < 2; tries++) {
        if (!d->connected && dot_connect(d, cfg) != 0) {
            continue;
        }
        if (ssl_write_all(&d->ssl, hdr, 2) == 0 &&
            ssl_write_all(&d->ssl, req, rlen) == 0 &&
            ssl_read_exact(&d->ssl, hdr, 2) == 0) {
            size_t plen = ((size_t)hdr[0] << 8) | (size_t)hdr[1];
            if (plen >= 12 && plen <= MAX_DNS_UDP &&
                ssl_read_exact(&d->ssl, resp, plen) == 0) {
                *out_len = plen;
                return 0;
            }
        }
        /* Connection dropped or timed out — reconnect and retry once */
        dot_close(d);
        cfg->up_idx = (cfg->up_idx + 1) % cfg->n_ups;
    }
    return -1;
}

static int add_upstream(cfg_t *cfg, const char *spec) {
    if (cfg->n_ups >= MAX_UPSTREAM) return -1;
    upstream_t *u = &cfg->ups[cfg->n_ups];
    const char *colon = strrchr(spec, ':');
    if (colon && strchr(spec, ':') == colon) {
        size_t n = (size_t)(colon - spec);
        if (n == 0 || n >= sizeof(u->ip)) return -1;
        memcpy(u->ip, spec, n);
        u->ip[n] = '\0';
        u->port = atoi(colon + 1);
        if (u->port <= 0 || u->port > 65535) u->port = 853;
    } else {
        snprintf(u->ip, sizeof(u->ip), "%s", spec);
        u->port = 853;
    }
    cfg->n_ups++;
    return 0;
}

static void usage(void) {
    fprintf(stderr, "Usage: ax10-dot -l <ip> -P <port> -s <ip[:port]> [-s ...] -n <sni> [-p <sha256_hex_pin>] [-c <ca.crt>]\n");
}

int main(int argc, char **argv) {
    cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.listen_ip = "127.0.0.1";
    cfg.listen_port = 5353;
    cfg.ca_path = "/etc/ssl/certs/ca-certificates.crt";

    int opt;
    while ((opt = getopt(argc, argv, "l:P:s:n:p:c:h")) != -1) {
        switch (opt) {
        case 'l': cfg.listen_ip = optarg; break;
        case 'P': cfg.listen_port = atoi(optarg); break;
        case 's': add_upstream(&cfg, optarg); break;
        case 'n': cfg.sni = optarg; break;
        case 'p':
            if (parse_pin_hex(optarg, cfg.pin) != 0) {
                fprintf(stderr, "ax10-dot: invalid 64-hex SPKI pin\n");
                return 2;
            }
            cfg.has_pin = 1;
            break;
        case 'c': cfg.ca_path = optarg; break;
        default: usage(); return 2;
        }
    }
    if (cfg.n_ups == 0 || !cfg.sni || !cfg.sni[0]) {
        usage();
        return 2;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sig;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* Do NOT set SA_RESTART so SIGTERM interrupts recvfrom() */
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    int ufd = socket(AF_INET, SOCK_DGRAM, 0);
    if (ufd < 0) {
        perror("socket");
        return 1;
    }
    int one = 1;
    setsockopt(ufd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in laddr;
    memset(&laddr, 0, sizeof(laddr));
    laddr.sin_family = AF_INET;
    laddr.sin_port = htons((uint16_t)cfg.listen_port);
    if (inet_pton(AF_INET, cfg.listen_ip, &laddr.sin_addr) != 1 ||
        bind(ufd, (struct sockaddr *)&laddr, sizeof(laddr)) < 0) {
        perror("bind");
        close(ufd);
        return 1;
    }

    dot_ctx_t d;
    memset(&d, 0, sizeof(d));
    mbedtls_net_init(&d.net);
    mbedtls_ssl_init(&d.ssl);
    mbedtls_ssl_config_init(&d.conf);
    mbedtls_x509_crt_init(&d.ca);
    mbedtls_ctr_drbg_init(&d.drbg);
    mbedtls_entropy_init(&d.entropy);

    const char *pers = "ax10-dot";
    if (mbedtls_ctr_drbg_seed(&d.drbg, mbedtls_entropy_func, &d.entropy,
                              (const unsigned char *)pers, strlen(pers)) != 0) {
        fprintf(stderr, "ax10-dot: ctr_drbg_seed failed\n");
        return 1;
    }
    if (mbedtls_ssl_config_defaults(&d.conf, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
        fprintf(stderr, "ax10-dot: ssl_config_defaults failed\n");
        return 1;
    }
    mbedtls_ssl_conf_min_tls_version(&d.conf, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_rng(&d.conf, mbedtls_ctr_drbg_random, &d.drbg);
    if (!cfg.has_pin) {
        if (mbedtls_x509_crt_parse_file(&d.ca, cfg.ca_path) != 0) {
            fprintf(stderr, "ax10-dot: failed to load CA bundle %s\n", cfg.ca_path);
            return 1;
        }
        mbedtls_ssl_conf_ca_chain(&d.conf, &d.ca, NULL);
        mbedtls_ssl_conf_authmode(&d.conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    } else {
        mbedtls_ssl_conf_authmode(&d.conf, MBEDTLS_SSL_VERIFY_OPTIONAL);
        mbedtls_ssl_conf_verify(&d.conf, verify_cb, &cfg);
    }
    if (mbedtls_ssl_setup(&d.ssl, &d.conf) != 0) {
        fprintf(stderr, "ax10-dot: ssl_setup failed\n");
        return 1;
    }

    uint8_t req[MAX_DNS_UDP], resp[MAX_DNS_UDP];
    while (!g_stop) {
        struct sockaddr_in cli;
        socklen_t clen = sizeof(cli);
        ssize_t n = recvfrom(ufd, req, sizeof(req), 0, (struct sockaddr *)&cli, &clen);
        if (n < 12) {
            if (n < 0 && errno == EINTR) continue;
            continue;
        }
        size_t rlen = 0;
        if (dot_exchange(&d, &cfg, req, (size_t)n, resp, &rlen) == 0) {
            (void)sendto(ufd, resp, rlen, 0, (struct sockaddr *)&cli, clen);
        } else {
            /* Return SERVFAIL so clients fail fast instead of waiting 5s */
            memcpy(resp, req, (size_t)n);
            resp[2] = (uint8_t)((resp[2] & 0x01) | 0x80);
            resp[3] = 0x82; /* RA | RCODE=SERVFAIL */
            (void)sendto(ufd, resp, (size_t)n, 0, (struct sockaddr *)&cli, clen);
        }
    }

    dot_close(&d);
    close(ufd);
    mbedtls_x509_crt_free(&d.ca);
    mbedtls_ssl_free(&d.ssl);
    mbedtls_ssl_config_free(&d.conf);
    mbedtls_ctr_drbg_free(&d.drbg);
    mbedtls_entropy_free(&d.entropy);
    return 0;
}
