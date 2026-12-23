/* B3 independent C11 host for the candidate named-tcp-v1 path.
 *
 * Links the exported static library through yone.h, uses only libc and
 * POSIX threads/sockets, and builds its own ephemeral loopback origin plus
 * independent HTTP CONNECT and SOCKS5 peers. No external network is used.
 * Synthetic credentials are checked on the wire by those peers; failure
 * diagnostics never print raw requests or dynamic replies.
 */
#define _POSIX_C_SOURCE 200809L

#include "yone.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define HTTP_USER "s5-u-http-SENTINEL-7a91"
#define HTTP_PASSWORD "s5-p-http-SECRET-4d2c8e"
#define SOCKS_USER "s5-u-socks-SENTINEL-b83e"
#define SOCKS_PASSWORD "s5-p-socks-SECRET-95fa10"
#define WRONG_HTTP_PASSWORD "s5-p-wrong-DO-NOT-LEAK-63b7"
#define WRONG_SOCKS_PASSWORD "s5-p-socks-wrong-SECRET-c0de1a"

#define HTTP_DEST "http-dest.s5.invalid"
#define SOCKS_DEST "socks-dest.s5.invalid"
#define HTTP_CLIENT_REQUEST "GET http://http-dest.s5.invalid/via-http HTTP/1.1\r\nHost: http-dest.s5.invalid\r\nUser-Agent: s5-named-probe/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
#define SOCKS_CLIENT_REQUEST "GET http://socks-dest.s5.invalid/via-socks5 HTTP/1.1\r\nHost: socks-dest.s5.invalid\r\nUser-Agent: s5-named-probe/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
#define HTTP_ORIGIN_BODY "origin-http: named-path-ok\n"
#define SOCKS_ORIGIN_BODY "origin-socks5: named-path-ok\n"
#define HTTP_CONNECT_OK "HTTP/1.1 200 Connection Established\r\nProxy-Agent: yone-s5-loopback\r\n\r\n"
#define HTTP_AUTH_FAILURE_REPLY "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n"
#define FAILURE_BODY "Yone: named upstream handshake failed\n"

#define LEGACY_INFO_DATA "{\"data\":{\"abi_version\":1,\"built_in_outbounds\":[\"DIRECT\",\"REJECT\"],\"capabilities\":{\"config_formats\":[\"yaml\"],\"dns_resolution_by_core\":false,\"inbounds\":[\"mixed\"],\"named_outbound_execution\":false,\"rule_matchers\":[\"DOMAIN\",\"DOMAIN-SUFFIX\",\"DOMAIN-KEYWORD\",\"IP-CIDR\",\"IP-CIDR6\",\"MATCH\"],\"transports\":[\"http_connect\",\"http_forward_get_head\",\"socks5_connect\"],\"udp\":false},\"name\":\"yone\",\"version\":\"0.1.0\"},\"ok\":true}"

#define CAPTURE_HEAD 2048
#define MAX_RECORDS 2

static int checks;
static int failures;

static void check(int condition, const char *label)
{
    checks++;
    if (!condition) {
        failures++;
        fprintf(stderr, "FAIL: %s\n", label);
    }
}

static int ends_with(const char *text, const char *suffix)
{
    size_t text_len = strlen(text);
    size_t suffix_len = strlen(suffix);
    return text_len >= suffix_len && memcmp(text + text_len - suffix_len, suffix, suffix_len) == 0;
}

static void base64_encode(const unsigned char *input, size_t len, char *out, size_t cap)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i;
    size_t o = 0;
    for (i = 0; i < len; i += 3) {
        uint32_t b0 = input[i];
        uint32_t b1 = i + 1 < len ? input[i + 1] : 0;
        uint32_t b2 = i + 2 < len ? input[i + 2] : 0;
        uint32_t bits = (b0 << 16) | (b1 << 8) | b2;
        if (o + 5 > cap) {
            out[0] = '\0';
            return;
        }
        out[o++] = alphabet[(bits >> 18) & 63U];
        out[o++] = alphabet[(bits >> 12) & 63U];
        out[o++] = i + 1 < len ? alphabet[(bits >> 6) & 63U] : '=';
        out[o++] = i + 2 < len ? alphabet[bits & 63U] : '=';
    }
    out[o] = '\0';
}

static void basic_credential(const char *user, const char *password, char *out, size_t cap)
{
    char joined[600];
    int written = snprintf(joined, sizeof(joined), "%s:%s", user, password);
    if (written < 0 || (size_t)written >= sizeof(joined)) {
        out[0] = '\0';
        return;
    }
    base64_encode((const unsigned char *)joined, (size_t)written, out, cap);
}

static int bytes_contain(const unsigned char *haystack, size_t haystack_len, const char *needle)
{
    size_t needle_len = strlen(needle);
    size_t i;
    if (needle_len == 0 || needle_len > haystack_len) {
        return 0;
    }
    for (i = 0; i + needle_len <= haystack_len; i++) {
        if (memcmp(haystack + i, needle, needle_len) == 0) {
            return 1;
        }
    }
    return 0;
}

static int contains_synthetic_bytes(const unsigned char *data, size_t len)
{
    static const char *const raw_tokens[] = {
        HTTP_USER, HTTP_PASSWORD, SOCKS_USER, SOCKS_PASSWORD,
        WRONG_HTTP_PASSWORD, WRONG_SOCKS_PASSWORD
    };
    char encoded[600];
    size_t i;
    for (i = 0; i < sizeof(raw_tokens) / sizeof(raw_tokens[0]); i++) {
        if (bytes_contain(data, len, raw_tokens[i])) {
            return 1;
        }
    }
    basic_credential(HTTP_USER, HTTP_PASSWORD, encoded, sizeof(encoded));
    if (bytes_contain(data, len, encoded)) return 1;
    basic_credential(HTTP_USER, WRONG_HTTP_PASSWORD, encoded, sizeof(encoded));
    if (bytes_contain(data, len, encoded)) return 1;
    basic_credential(SOCKS_USER, SOCKS_PASSWORD, encoded, sizeof(encoded));
    if (bytes_contain(data, len, encoded)) return 1;
    basic_credential(SOCKS_USER, WRONG_SOCKS_PASSWORD, encoded, sizeof(encoded));
    if (bytes_contain(data, len, encoded)) return 1;
    return 0;
}

/* Each returned pointer is owned by the caller and must go through release_reply exactly once. */
static char *invoke_owned(const char *label, const char *request)
{
    char *reply = yone_invoke_json(request);
    checks++;
    if (reply == NULL) {
        failures++;
        fprintf(stderr, "FAIL: %s returned a NULL reply\n", label);
        return NULL;
    }
    if (contains_synthetic_bytes((const unsigned char *)reply, strlen(reply))) {
        checks++;
        failures++;
        fprintf(stderr, "FAIL: %s exposed synthetic credential material in an FFI reply\n", label);
    }
    return reply;
}

static void release_reply(char **reply)
{
    if (*reply != NULL) {
        yone_string_free(*reply);
        *reply = NULL;
    }
}

static int reply_ok(const char *label, const char *reply)
{
    int ok = reply != NULL
        && strncmp(reply, "{\"data\":", 8) == 0
        && ends_with(reply, ",\"ok\":true}")
        && strstr(reply, "\"error\":") == NULL;
    check(ok, label);
    return ok;
}

static int reply_error_code(const char *label, const char *reply, const char *code)
{
    char fragment[160];
    int written = snprintf(fragment, sizeof(fragment), "\"code\":\"%s\"", code);
    int ok = reply != NULL && strstr(reply, "\"ok\":false") != NULL
        && strstr(reply, "\"data\":") == NULL
        && written > 0 && (size_t)written < sizeof(fragment)
        && strstr(reply, fragment) != NULL;
    check(ok, label);
    return ok;
}

static int json_escape(const char *input, char *output, size_t cap)
{
    size_t o = 0;
    while (*input != '\0') {
        unsigned char c = (unsigned char)*input++;
        if (c == '"' || c == '\\') {
            if (o + 2 >= cap) return 0;
            output[o++] = '\\';
            output[o++] = (char)c;
        } else if (c == '\n') {
            if (o + 2 >= cap) return 0;
            output[o++] = '\\';
            output[o++] = 'n';
        } else if (c == '\r') {
            if (o + 2 >= cap) return 0;
            output[o++] = '\\';
            output[o++] = 'r';
        } else if (c == '\t') {
            if (o + 2 >= cap) return 0;
            output[o++] = '\\';
            output[o++] = 't';
        } else if (c < 0x20) {
            return 0;
        } else {
            if (o + 1 >= cap) return 0;
            output[o++] = (char)c;
        }
    }
    output[o] = '\0';
    return 1;
}

static int make_create_request(char *request, size_t cap, const char *config)
{
    char escaped[4096];
    int written;
    if (!json_escape(config, escaped, sizeof(escaped))) return 0;
    written = snprintf(request, cap, "{\"method\":\"runtime.create\",\"params\":{\"config\":\"%s\"}}", escaped);
    return written > 0 && (size_t)written < cap;
}

static int make_runtime_request(char *request, size_t cap, const char *method, unsigned long long runtime)
{
    int written = snprintf(request, cap, "{\"method\":\"%s\",\"params\":{\"runtime\":%llu}}", method, runtime);
    return written > 0 && (size_t)written < cap;
}

static int parse_runtime_id(const char *reply, unsigned long long *id)
{
    const char *position;
    char *end = NULL;
    unsigned long long value;
    if (reply == NULL) return 0;
    position = strstr(reply, "\"runtime\":");
    if (position == NULL) return 0;
    position += strlen("\"runtime\":");
    errno = 0;
    value = strtoull(position, &end, 10);
    if (errno != 0 || end == position || value == 0) return 0;
    *id = value;
    return 1;
}

static int parse_mixed_port(const char *reply, unsigned short *port)
{
    const char *prefix = "\"mixed_address\":\"127.0.0.1:";
    const char *position;
    char *end = NULL;
    unsigned long value;
    if (reply == NULL) return 0;
    position = strstr(reply, prefix);
    if (position == NULL) return 0;
    position += strlen(prefix);
    errno = 0;
    value = strtoul(position, &end, 10);
    if (errno != 0 || end == position || *end != '"' || value == 0 || value > 65535) return 0;
    *port = (unsigned short)value;
    return 1;
}

static int stats_equal(const char *reply, const char *expected_fields)
{
    const char *needle = "\"stats\":{";
    const char *position;
    char expected[4096];
    int written;
    if (reply == NULL) return 0;
    position = strstr(reply, needle);
    if (position == NULL) return 0;
    position += strlen("\"stats\":");
    written = snprintf(expected, sizeof(expected), "{%s}", expected_fields);
    if (written <= 0 || (size_t)written >= sizeof(expected)) return 0;
    if (memcmp(position, expected, (size_t)written) != 0) return 0;
    /* One closing brace belongs to stats; the next closes the containing status/data object. */
    return position[written] == '}';
}

static int build_named_config(char *out, size_t cap, unsigned short http_port, unsigned short socks_port,
    const char *http_password, const char *socks_password)
{
    int written = snprintf(out, cap,
        "mixed-port: 0\n"
        "bind-address: 127.0.0.1\n"
        "mode: rule\n"
        "log-level: warning\n"
        "s5-outbound: named-tcp-v1\n"
        "proxies:\n"
        "  - name: named-http\n"
        "    type: http\n"
        "    server: 127.0.0.1\n"
        "    port: %u\n"
        "    username: " HTTP_USER "\n"
        "    password: %s\n"
        "  - name: named-socks5\n"
        "    type: socks5\n"
        "    server: 127.0.0.1\n"
        "    port: %u\n"
        "    username: " SOCKS_USER "\n"
        "    password: %s\n"
        "rules:\n"
        "  - DOMAIN," HTTP_DEST ",named-http\n"
        "  - DOMAIN," SOCKS_DEST ",named-socks5\n"
        "  - DOMAIN,blocked.s5.invalid,REJECT\n"
        "  - MATCH,DIRECT\n",
        (unsigned)http_port, http_password, (unsigned)socks_port, socks_password);
    return written > 0 && (size_t)written < cap;
}

/* POSIX loopback socket helpers. */
static void configure_timeouts(int fd)
{
    struct timeval timeout;
    timeout.tv_sec = 8;
    timeout.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
}

static int open_loopback_listener(unsigned short *port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int yes = 1;
    struct sockaddr_in address;
    socklen_t address_len = sizeof(address);
    if (fd < 0) return -1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(0x7f000001U);
    address.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0 || listen(fd, 8) != 0
        || getsockname(fd, (struct sockaddr *)&address, &address_len) != 0) {
        close(fd);
        return -1;
    }
    *port = ntohs(address.sin_port);
    return fd;
}

static int accept_loopback(int listener)
{
    struct sockaddr_in peer;
    socklen_t peer_len = sizeof(peer);
    int fd = accept(listener, (struct sockaddr *)&peer, &peer_len);
    if (fd >= 0) configure_timeouts(fd);
    return fd;
}

static int connect_loopback(unsigned short port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in address;
    if (fd < 0) return -1;
    configure_timeouts(fd);
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(0x7f000001U);
    address.sin_port = htons(port);
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int send_all(int fd, const void *data, size_t len)
{
    const unsigned char *cursor = data;
    while (len > 0) {
        ssize_t sent = send(fd, cursor, len, 0);
        if (sent < 0 && errno == EINTR) continue;
        if (sent <= 0) return -1;
        cursor += (size_t)sent;
        len -= (size_t)sent;
    }
    return 0;
}

static int read_exact_fd(int fd, unsigned char *buffer, size_t len)
{
    size_t received = 0;
    while (received < len) {
        ssize_t n = recv(fd, buffer + received, len - received, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        received += (size_t)n;
    }
    return 0;
}

static int read_http_head(int fd, unsigned char *buffer, size_t cap, size_t *out_len)
{
    size_t len = 0;
    while (len < cap) {
        ssize_t n = recv(fd, buffer + len, cap - len, 0);
        size_t i;
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        len += (size_t)n;
        for (i = 0; i + 4 <= len; i++) {
            if (memcmp(buffer + i, "\r\n\r\n", 4) == 0) {
                if (i + 4 != len) return -1;
                *out_len = len;
                return 0;
            }
        }
    }
    return -1;
}

static int relay_to_client(int from, int to)
{
    unsigned char buffer[2048];
    for (;;) {
        ssize_t n = recv(from, buffer, sizeof(buffer), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return -1;
        if (n == 0) break;
        if (send_all(to, buffer, (size_t)n) != 0) return -1;
    }
    (void)shutdown(to, SHUT_WR);
    return 0;
}

/* Independent loopback origin. */
struct OriginCapture {
    pthread_mutex_t lock;
    size_t count;
    unsigned char heads[MAX_RECORDS][CAPTURE_HEAD];
    size_t lengths[MAX_RECORDS];
};

struct OriginArgs {
    int listener;
    int expected;
    struct OriginCapture *capture;
};

static void *origin_main(void *opaque)
{
    struct OriginArgs *args = opaque;
    struct OriginCapture *capture = args->capture;
    int i;
    for (i = 0; i < args->expected; i++) {
        unsigned char head[CAPTURE_HEAD];
        size_t head_len = 0;
        char response[512];
        const char *body;
        int written;
        int fd = accept_loopback(args->listener);
        if (fd < 0) break;
        if (read_http_head(fd, head, sizeof(head), &head_len) != 0) {
            close(fd);
            break;
        }
        if (head_len > strlen("GET /via-http ") && memcmp(head, "GET /via-http ", strlen("GET /via-http ")) == 0) {
            body = HTTP_ORIGIN_BODY;
        } else if (head_len > strlen("GET /via-socks5 ") && memcmp(head, "GET /via-socks5 ", strlen("GET /via-socks5 ")) == 0) {
            body = SOCKS_ORIGIN_BODY;
        } else {
            close(fd);
            break;
        }
        written = snprintf(response, sizeof(response),
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
            strlen(body), body);
        if (written < 0 || (size_t)written >= sizeof(response)) {
            close(fd);
            break;
        }
        pthread_mutex_lock(&capture->lock);
        if (capture->count < MAX_RECORDS) {
            memcpy(capture->heads[capture->count], head, head_len);
            capture->lengths[capture->count] = head_len;
            capture->count++;
        }
        pthread_mutex_unlock(&capture->lock);
        if (send_all(fd, response, (size_t)written) != 0) {
            close(fd);
            break;
        }
        (void)shutdown(fd, SHUT_WR);
        close(fd);
    }
    return NULL;
}

/* Independent loopback HTTP CONNECT peer. It validates the exact request wire
 * bytes including the proxy credential before opening its loopback tunnel. */
struct HttpCapture {
    pthread_mutex_t lock;
    size_t count;
    unsigned char requests[MAX_RECORDS][CAPTURE_HEAD];
    size_t lengths[MAX_RECORDS];
    int unauthorized;
};

struct HttpProxyArgs {
    int listener;
    int expected;
    unsigned short origin_port;
    struct HttpCapture *capture;
};

static void *http_proxy_main(void *opaque)
{
    struct HttpProxyArgs *args = opaque;
    struct HttpCapture *capture = args->capture;
    int i;
    for (i = 0; i < args->expected; i++) {
        unsigned char request[CAPTURE_HEAD];
        size_t request_len = 0;
        char encoded[600];
        char expected[1200];
        int written;
        int authorized;
        int fd = accept_loopback(args->listener);
        if (fd < 0) break;
        if (read_http_head(fd, request, sizeof(request), &request_len) != 0) {
            close(fd);
            break;
        }
        basic_credential(HTTP_USER, HTTP_PASSWORD, encoded, sizeof(encoded));
        written = snprintf(expected, sizeof(expected),
            "CONNECT " HTTP_DEST ":80 HTTP/1.1\r\nHost: " HTTP_DEST ":80\r\nProxy-Authorization: Basic %s\r\n\r\n",
            encoded);
        authorized = written > 0 && (size_t)written < sizeof(expected)
            && request_len == (size_t)written && memcmp(request, expected, request_len) == 0;
        pthread_mutex_lock(&capture->lock);
        if (capture->count < MAX_RECORDS) {
            memcpy(capture->requests[capture->count], request, request_len);
            capture->lengths[capture->count] = request_len;
            capture->count++;
        }
        if (!authorized) capture->unauthorized++;
        pthread_mutex_unlock(&capture->lock);
        if (!authorized) {
            (void)send_all(fd, HTTP_AUTH_FAILURE_REPLY, strlen(HTTP_AUTH_FAILURE_REPLY));
            (void)shutdown(fd, SHUT_WR);
            close(fd);
            continue;
        }
        if (send_all(fd, HTTP_CONNECT_OK, strlen(HTTP_CONNECT_OK)) != 0) {
            close(fd);
            break;
        }
        {
            unsigned char forwarded[CAPTURE_HEAD];
            size_t forwarded_len = 0;
            int origin_fd;
            if (read_http_head(fd, forwarded, sizeof(forwarded), &forwarded_len) != 0) {
                close(fd);
                break;
            }
            origin_fd = connect_loopback(args->origin_port);
            if (origin_fd < 0) {
                close(fd);
                break;
            }
            if (send_all(origin_fd, forwarded, forwarded_len) != 0 || relay_to_client(origin_fd, fd) != 0) {
                close(origin_fd);
                close(fd);
                break;
            }
            close(origin_fd);
            close(fd);
        }
    }
    return NULL;
}

/* Independent loopback SOCKS5 RFC 1928/RFC 1929 peer. */
struct SocksRecord {
    unsigned char greeting[3];
    size_t greeting_len;
    unsigned char auth[600];
    size_t auth_len;
    unsigned char connect[300];
    size_t connect_len;
    int unauthorized;
};

struct SocksCapture {
    pthread_mutex_t lock;
    size_t count;
    struct SocksRecord records[MAX_RECORDS];
};

struct SocksProxyArgs {
    int listener;
    int expected;
    unsigned short origin_port;
    struct SocksCapture *capture;
};

static size_t build_socks_auth_request(unsigned char *out, size_t cap, const char *user, const char *password)
{
    size_t user_len = strlen(user);
    size_t password_len = strlen(password);
    if (user_len > 255 || password_len > 255 || 3 + user_len + password_len > cap) return 0;
    out[0] = 0x01;
    out[1] = (unsigned char)user_len;
    memcpy(out + 2, user, user_len);
    out[2 + user_len] = (unsigned char)password_len;
    memcpy(out + 3 + user_len, password, password_len);
    return 3 + user_len + password_len;
}

static size_t build_socks_connect_domain(unsigned char *out, size_t cap, const char *host, unsigned short port)
{
    size_t host_len = strlen(host);
    if (host_len > 255 || 7 + host_len > cap) return 0;
    out[0] = 0x05;
    out[1] = 0x01;
    out[2] = 0x00;
    out[3] = 0x03;
    out[4] = (unsigned char)host_len;
    memcpy(out + 5, host, host_len);
    out[5 + host_len] = (unsigned char)(port >> 8);
    out[6 + host_len] = (unsigned char)(port & 0xFF);
    return 7 + host_len;
}

static void capture_socks_record(struct SocksCapture *capture, const struct SocksRecord *record)
{
    pthread_mutex_lock(&capture->lock);
    if (capture->count < MAX_RECORDS) {
        capture->records[capture->count++] = *record;
    }
    pthread_mutex_unlock(&capture->lock);
}

static void *socks_proxy_main(void *opaque)
{
    static const unsigned char greeting_expected[3] = {0x05, 0x01, 0x02};
    static const unsigned char method_reply[2] = {0x05, 0x02};
    static const unsigned char auth_success[2] = {0x01, 0x00};
    static const unsigned char auth_failure[2] = {0x01, 0x01};
    static const unsigned char connect_success[10] = {0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0};
    static const unsigned char connect_failure[10] = {0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
    struct SocksProxyArgs *args = opaque;
    struct SocksCapture *capture = args->capture;
    int i;
    for (i = 0; i < args->expected; i++) {
        struct SocksRecord record;
        unsigned char prefix[2];
        unsigned char username[256];
        unsigned char password[256];
        unsigned char password_len_byte = 0;
        unsigned char expected_auth[600];
        unsigned char expected_connect[300];
        size_t user_len;
        size_t password_len;
        size_t expected_auth_len;
        size_t expected_connect_len;
        int authorized;
        int fd = accept_loopback(args->listener);
        if (fd < 0) break;
        memset(&record, 0, sizeof(record));
        if (read_exact_fd(fd, record.greeting, 3) != 0) {
            close(fd);
            break;
        }
        record.greeting_len = 3;
        if (send_all(fd, method_reply, sizeof(method_reply)) != 0) {
            close(fd);
            break;
        }
        if (read_exact_fd(fd, prefix, 2) != 0) {
            close(fd);
            break;
        }
        user_len = prefix[1];
        if (read_exact_fd(fd, username, user_len) != 0
            || read_exact_fd(fd, &password_len_byte, 1) != 0) {
            close(fd);
            break;
        }
        password_len = password_len_byte;
        if (read_exact_fd(fd, password, password_len) != 0) {
            close(fd);
            break;
        }
        record.auth[0] = prefix[0];
        record.auth[1] = prefix[1];
        memcpy(record.auth + 2, username, user_len);
        record.auth[2 + user_len] = password_len_byte;
        memcpy(record.auth + 3 + user_len, password, password_len);
        record.auth_len = 3 + user_len + password_len;
        expected_auth_len = build_socks_auth_request(expected_auth, sizeof(expected_auth), SOCKS_USER, SOCKS_PASSWORD);
        authorized = prefix[0] == 0x01
            && record.greeting_len == sizeof(greeting_expected)
            && memcmp(record.greeting, greeting_expected, sizeof(greeting_expected)) == 0
            && expected_auth_len > 0 && record.auth_len == expected_auth_len
            && memcmp(record.auth, expected_auth, expected_auth_len) == 0;
        if (!authorized) {
            record.unauthorized = 1;
            capture_socks_record(capture, &record);
            (void)send_all(fd, auth_failure, sizeof(auth_failure));
            (void)shutdown(fd, SHUT_WR);
            close(fd);
            continue;
        }
        if (send_all(fd, auth_success, sizeof(auth_success)) != 0) {
            close(fd);
            break;
        }
        if (read_exact_fd(fd, record.connect, 4) != 0) {
            close(fd);
            break;
        }
        if (record.connect[0] != 0x05 || record.connect[1] != 0x01 || record.connect[3] != 0x03) {
            capture_socks_record(capture, &record);
            (void)send_all(fd, connect_failure, sizeof(connect_failure));
            close(fd);
            break;
        }
        {
            size_t address_len;
            /* The four-byte request prefix ends at RSV; ATYP was checked above.
             * Read the domain length byte before using it to size the remainder. */
            if (read_exact_fd(fd, record.connect + 4, 1) != 0) {
                close(fd);
                break;
            }
            address_len = record.connect[4];
            if (5 + address_len + 2 > sizeof(record.connect)
                || read_exact_fd(fd, record.connect + 5, address_len + 2) != 0) {
                close(fd);
                break;
            }
            record.connect_len = 7 + address_len;
        }
        expected_connect_len = build_socks_connect_domain(expected_connect, sizeof(expected_connect), SOCKS_DEST, 80);
        if (expected_connect_len == 0 || record.connect_len != expected_connect_len
            || memcmp(record.connect, expected_connect, expected_connect_len) != 0) {
            capture_socks_record(capture, &record);
            (void)send_all(fd, connect_failure, sizeof(connect_failure));
            close(fd);
            break;
        }
        capture_socks_record(capture, &record);
        if (send_all(fd, connect_success, sizeof(connect_success)) != 0) {
            close(fd);
            break;
        }
        {
            unsigned char forwarded[CAPTURE_HEAD];
            size_t forwarded_len = 0;
            int origin_fd;
            if (read_http_head(fd, forwarded, sizeof(forwarded), &forwarded_len) != 0) {
                close(fd);
                break;
            }
            origin_fd = connect_loopback(args->origin_port);
            if (origin_fd < 0) {
                close(fd);
                break;
            }
            if (send_all(origin_fd, forwarded, forwarded_len) != 0 || relay_to_client(origin_fd, fd) != 0) {
                close(origin_fd);
                close(fd);
                break;
            }
            close(origin_fd);
            close(fd);
        }
    }
    return NULL;
}

/* Client and response helpers. */
static int exchange_client(unsigned short port, const char *request, unsigned char *reply, size_t cap, size_t *out_len)
{
    size_t len = 0;
    int fd = connect_loopback(port);
    if (fd < 0) return -1;
    if (send_all(fd, request, strlen(request)) != 0) {
        close(fd);
        return -1;
    }
    for (;;) {
        ssize_t n;
        if (len >= cap) {
            close(fd);
            return -1;
        }
        n = recv(fd, reply + len, cap - len, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            close(fd);
            return -1;
        }
        if (n == 0) break;
        len += (size_t)n;
    }
    close(fd);
    *out_len = len;
    return 0;
}

static int make_expected_origin_reply(const char *body, unsigned char *out, size_t cap, size_t *out_len)
{
    int written = snprintf((char *)out, cap,
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
        strlen(body), body);
    if (written < 0 || (size_t)written >= cap) return 0;
    *out_len = (size_t)written;
    return 1;
}

static int make_expected_failure_reply(unsigned char *out, size_t cap, size_t *out_len)
{
    int written = snprintf((char *)out, cap,
        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
        strlen(FAILURE_BODY), FAILURE_BODY);
    if (written < 0 || (size_t)written >= cap) return 0;
    *out_len = (size_t)written;
    return 1;
}

static void sleep_briefly(void)
{
    struct timespec request;
    request.tv_sec = 0;
    request.tv_nsec = 10000000L;
    while (nanosleep(&request, &request) != 0 && errno == EINTR) {}
}

/* Poll until the terminal Outcome has been accounted. Returns an owned reply. */
static int wait_for_stats(unsigned long long runtime, const char *expected_fields, char **out_reply)
{
    int attempt;
    *out_reply = NULL;
    for (attempt = 0; attempt < 500; attempt++) {
        char request[256];
        char *reply;
        if (!make_runtime_request(request, sizeof(request), "runtime.status", runtime)) return 0;
        reply = invoke_owned("runtime.status poll", request);
        if (reply == NULL) return 0;
        if (stats_equal(reply, expected_fields)) {
            *out_reply = reply;
            return 1;
        }
        release_reply(&reply);
        sleep_briefly();
    }
    return 0;
}

static int explain_request(char *out, size_t cap, unsigned long long runtime, const char *host)
{
    int written = snprintf(out, cap,
        "{\"method\":\"runtime.explain\",\"params\":{\"runtime\":%llu,\"host\":\"%s\",\"port\":80}}",
        runtime, host);
    return written > 0 && (size_t)written < cap;
}

int main(void)
{
    static const unsigned char socks_greeting[3] = {0x05, 0x01, 0x02};
    static const char *const HTTP_FORWARDED = "GET /via-http HTTP/1.1\r\nhost: http-dest.s5.invalid\r\nuser-agent: s5-named-probe/1.0\r\naccept: */*\r\nConnection: close\r\n\r\n";
    static const char *const SOCKS_FORWARDED = "GET /via-socks5 HTTP/1.1\r\nhost: socks-dest.s5.invalid\r\nuser-agent: s5-named-probe/1.0\r\naccept: */*\r\nConnection: close\r\n\r\n";
    char *reply = NULL;
    char *caps_omitted = NULL;
    char *caps_null = NULL;

    (void)signal(SIGPIPE, SIG_IGN);
    check(yone_abi_version() == 1, "yone_abi_version stays 1");

    /* Frozen ABI v1 baseline and the new additive read-only capabilities method. */
    reply = invoke_owned("core.info baseline", "{\"method\":\"core.info\"}");
    check(reply != NULL && strcmp(reply, LEGACY_INFO_DATA) == 0,
        "core.info omitted is byte-exact legacy v1 baseline with named_outbound_execution:false");
    release_reply(&reply);
    reply = invoke_owned("core.info null", "{\"method\":\"core.info\",\"params\":null}");
    check(reply != NULL && strcmp(reply, LEGACY_INFO_DATA) == 0,
        "core.info null params stays byte-exact legacy v1 baseline");
    release_reply(&reply);
    reply = invoke_owned("core.info bad params", "{\"method\":\"core.info\",\"params\":{}}");
    check(reply_error_code("core.info empty params rejected", reply, "INVALID_PARAMS")
        && reply != NULL && strstr(reply, "core.info takes no params") != NULL,
        "core.info keeps its frozen INVALID_PARAMS message");
    release_reply(&reply);

    caps_omitted = invoke_owned("core.capabilities omitted", "{\"method\":\"core.capabilities\"}");
    caps_null = invoke_owned("core.capabilities null", "{\"method\":\"core.capabilities\",\"params\":null}");
    check(reply_ok("core.capabilities omitted succeeds", caps_omitted), "core.capabilities omitted envelope");
    check(reply_ok("core.capabilities null succeeds", caps_null), "core.capabilities null envelope");
    check(caps_omitted != NULL && caps_null != NULL && strcmp(caps_omitted, caps_null) == 0,
        "core.capabilities omitted and null serialize identically");
    check(caps_omitted != NULL && strstr(caps_omitted, "\"named_outbound_execution\":true") != NULL,
        "candidate capabilities report executable named outbounds");
    check(caps_omitted != NULL && strstr(caps_omitted, "\"profile\":\"named-tcp-v1\"") != NULL,
        "candidate profile named-tcp-v1");
    check(caps_omitted != NULL && strstr(caps_omitted, "\"outbound_protocols\":[\"http\",\"socks5\"]") != NULL,
        "candidate protocols http and socks5");
    check(caps_omitted != NULL && strstr(caps_omitted, "\"candidate\":true") != NULL
        && strstr(caps_omitted, "\"accepted\":false") != NULL,
        "capabilities identify candidate not accepted");
    check(caps_omitted != NULL && strstr(caps_omitted, "\"default_enabled\":false") != NULL
        && strstr(caps_omitted, "\"requires_explicit_opt_in\":true") != NULL
        && strstr(caps_omitted, "\"config_key\":\"s5-outbound\"") != NULL
        && strstr(caps_omitted, "\"value\":\"named-tcp-v1\"") != NULL,
        "capabilities require explicit opt-in");
    check(caps_omitted != NULL && strstr(caps_omitted, "\"extended_fields\":[\"proxied\",\"named_failed\",\"handshake_bytes_up\",\"handshake_bytes_down\"]") != NULL
        && strstr(caps_omitted, "\"zero_values_omitted\":true") != NULL,
        "capabilities list additive stats fields and zero omission");
    release_reply(&caps_omitted);
    release_reply(&caps_null);

    reply = invoke_owned("core.capabilities empty object", "{\"method\":\"core.capabilities\",\"params\":{}}");
    check(reply_error_code("core.capabilities rejects empty object", reply, "INVALID_PARAMS")
        && reply != NULL && strstr(reply, "core.capabilities takes no params") != NULL,
        "core.capabilities strict no-params schema");
    release_reply(&reply);
    reply = invoke_owned("core.capabilities array", "{\"method\":\"core.capabilities\",\"params\":[]}");
    check(reply_error_code("core.capabilities rejects array", reply, "INVALID_PARAMS"),
        "core.capabilities rejects non-null non-object too");
    release_reply(&reply);

    /* Configuration with missing companion credential is rejected without reflection. */
    {
        char invalid_config[4096];
        char invalid_request[12288];
        int written = snprintf(invalid_config, sizeof(invalid_config),
            "mixed-port: 0\nmode: rule\nlog-level: warning\ns5-outbound: named-tcp-v1\n"
            "proxies:\n  - name: missing-secret\n    type: http\n    server: 127.0.0.1\n    port: 18080\n"
            "    username: " HTTP_USER "\nrules:\n  - MATCH,DIRECT\n");
        check(written > 0 && (size_t)written < sizeof(invalid_config), "encode invalid named config");
        check(make_create_request(invalid_request, sizeof(invalid_request), invalid_config), "encode invalid create request");
        reply = invoke_owned("runtime.create invalid named credentials", invalid_request);
        check(reply_error_code("incomplete named credentials rejected", reply, "INVALID_NAMED_CREDENTIALS"),
            "missing password reports INVALID_NAMED_CREDENTIALS");
        check(reply != NULL && strstr(reply, "proxies[0] username and password must both be absent or both be non-empty strings of at most 255 bytes without ASCII control characters") != NULL
            && strstr(reply, "\"rule_index\"") == NULL,
            "invalid named credentials error is generic and omits rule_index");
        release_reply(&reply);
    }

    /* Success experiment: both named protocols carry a real plain HTTP request
     * to the independent origin, with counters checked at each terminal state. */
    {
        struct OriginCapture origin_capture;
        struct HttpCapture http_capture;
        struct SocksCapture socks_capture;
        struct OriginArgs origin_args;
        struct HttpProxyArgs http_args;
        struct SocksProxyArgs socks_args;
        pthread_t origin_thread;
        pthread_t http_thread;
        pthread_t socks_thread;
        unsigned short origin_port = 0;
        unsigned short http_port = 0;
        unsigned short socks_port = 0;
        int origin_listener;
        int http_listener;
        int socks_listener;
        int thread_result;
        char config[4096];
        char request[16384];
        char runtime_request[256];
        char explain_buffer[512];
        unsigned long long runtime = 0;
        unsigned short mixed_port = 0;
        char http_b64[600];
        char good_http_wire[1200];
        unsigned char expected_auth[600];
        size_t expected_auth_len;
        unsigned char expected_connect[300];
        size_t expected_connect_len;
        unsigned char http_origin_expected[512];
        size_t http_origin_expected_len = 0;
        unsigned char socks_origin_expected[512];
        size_t socks_origin_expected_len = 0;
        unsigned char client_reply[1024];
        size_t client_reply_len = 0;
        char expected_stats[2048];
        int written;

        memset(&origin_capture, 0, sizeof(origin_capture));
        memset(&http_capture, 0, sizeof(http_capture));
        memset(&socks_capture, 0, sizeof(socks_capture));
        (void)pthread_mutex_init(&origin_capture.lock, NULL);
        (void)pthread_mutex_init(&http_capture.lock, NULL);
        (void)pthread_mutex_init(&socks_capture.lock, NULL);

        origin_listener = open_loopback_listener(&origin_port);
        http_listener = open_loopback_listener(&http_port);
        socks_listener = open_loopback_listener(&socks_port);
        check(origin_listener >= 0 && origin_port != 0, "open ephemeral loopback origin");
        check(http_listener >= 0 && http_port != 0, "open ephemeral loopback HTTP CONNECT peer");
        check(socks_listener >= 0 && socks_port != 0, "open ephemeral loopback SOCKS5 peer");
        if (origin_listener < 0 || http_listener < 0 || socks_listener < 0) {
            fprintf(stderr, "FAIL: loopback listener setup\n");
            return 1;
        }

        origin_args.listener = origin_listener;
        origin_args.expected = 2;
        origin_args.capture = &origin_capture;
        http_args.listener = http_listener;
        http_args.expected = 1;
        http_args.origin_port = origin_port;
        http_args.capture = &http_capture;
        socks_args.listener = socks_listener;
        socks_args.expected = 1;
        socks_args.origin_port = origin_port;
        socks_args.capture = &socks_capture;
        check(pthread_create(&origin_thread, NULL, origin_main, &origin_args) == 0, "start loopback origin thread");
        check(pthread_create(&http_thread, NULL, http_proxy_main, &http_args) == 0, "start loopback HTTP peer thread");
        check(pthread_create(&socks_thread, NULL, socks_proxy_main, &socks_args) == 0, "start loopback SOCKS5 peer thread");

        check(build_named_config(config, sizeof(config), http_port, socks_port, HTTP_PASSWORD, SOCKS_PASSWORD),
            "encode explicit named-tcp-v1 config with both peers");
        check(make_create_request(request, sizeof(request), config), "encode named runtime.create request");
        reply = invoke_owned("runtime.create named", request);
        check(reply_ok("named runtime.create succeeds", reply), "runtime.create success envelope");
        check(parse_runtime_id(reply, &runtime), "runtime.create returns nonzero runtime handle");
        check(reply != NULL && strstr(reply, "\"name\":\"named-http\"") != NULL
            && strstr(reply, "\"name\":\"named-socks5\"") != NULL
            && strstr(reply, "\"kind\":\"http\"") != NULL
            && strstr(reply, "\"kind\":\"socks5\"") != NULL,
            "summary declares both credential-free named outbounds");
        check(reply != NULL && strstr(reply, "\"warnings\":[]") != NULL,
            "explicit named config has no legacy declaration warning");
        release_reply(&reply);

        check(explain_request(explain_buffer, sizeof(explain_buffer), runtime, HTTP_DEST), "encode explain named-http");
        reply = invoke_owned("runtime.explain named-http", explain_buffer);
        check(reply_ok("explain named-http succeeds", reply), "explain named-http envelope");
        check(reply != NULL && strstr(reply, "\"action\":\"NAMED_PROXY\"") != NULL
            && strstr(reply, "\"target\":\"named-http\"") != NULL
            && strstr(reply, "\"rule_index\":1") != NULL
            && strstr(reply, "\"rule\":\"DOMAIN," HTTP_DEST ",named-http\"") != NULL
            && strstr(reply, "\"host\":\"" HTTP_DEST "\"") != NULL,
            "explain HTTP target selects named-http by rule 1");
        release_reply(&reply);

        check(explain_request(explain_buffer, sizeof(explain_buffer), runtime, SOCKS_DEST), "encode explain named-socks5");
        reply = invoke_owned("runtime.explain named-socks5", explain_buffer);
        check(reply_ok("explain named-socks5 succeeds", reply), "explain named-socks5 envelope");
        check(reply != NULL && strstr(reply, "\"action\":\"NAMED_PROXY\"") != NULL
            && strstr(reply, "\"target\":\"named-socks5\"") != NULL
            && strstr(reply, "\"rule_index\":2") != NULL
            && strstr(reply, "\"rule\":\"DOMAIN," SOCKS_DEST ",named-socks5\"") != NULL,
            "explain SOCKS5 target selects named-socks5 by rule 2");
        release_reply(&reply);

        check(make_runtime_request(runtime_request, sizeof(runtime_request), "runtime.start", runtime), "encode start");
        reply = invoke_owned("runtime.start named", runtime_request);
        check(reply_ok("named runtime.start succeeds", reply), "named start envelope");
        check(reply != NULL && strstr(reply, "\"state\":\"running\"") != NULL, "named start state running");
        check(parse_mixed_port(reply, &mixed_port), "named start returns loopback ephemeral mixed_address");
        release_reply(&reply);

        basic_credential(HTTP_USER, HTTP_PASSWORD, http_b64, sizeof(http_b64));
        written = snprintf(good_http_wire, sizeof(good_http_wire),
            "CONNECT " HTTP_DEST ":80 HTTP/1.1\r\nHost: " HTTP_DEST ":80\r\nProxy-Authorization: Basic %s\r\n\r\n", http_b64);
        check(written > 0 && (size_t)written < sizeof(good_http_wire), "encode expected HTTP CONNECT credential wire");
        expected_auth_len = build_socks_auth_request(expected_auth, sizeof(expected_auth), SOCKS_USER, SOCKS_PASSWORD);
        expected_connect_len = build_socks_connect_domain(expected_connect, sizeof(expected_connect), SOCKS_DEST, 80);
        check(expected_auth_len > 0 && expected_connect_len > 0, "encode expected SOCKS5 auth and CONNECT frames");
        check(make_expected_origin_reply(HTTP_ORIGIN_BODY, http_origin_expected, sizeof(http_origin_expected), &http_origin_expected_len),
            "encode expected HTTP origin response");
        check(make_expected_origin_reply(SOCKS_ORIGIN_BODY, socks_origin_expected, sizeof(socks_origin_expected), &socks_origin_expected_len),
            "encode expected SOCKS5-origin response");

        /* Plain HTTP GET through named-http (HTTP CONNECT). */
        check(exchange_client(mixed_port, HTTP_CLIENT_REQUEST, client_reply, sizeof(client_reply), &client_reply_len) == 0,
            "client plain HTTP request via named-http completed");
        check(client_reply_len == http_origin_expected_len
            && memcmp(client_reply, http_origin_expected, http_origin_expected_len) == 0,
            "HTTP CONNECT path returns byte-exact independent origin response");
        check(!contains_synthetic_bytes(client_reply, client_reply_len),
            "HTTP CONNECT client response contains no synthetic secret");

        written = snprintf(expected_stats, sizeof(expected_stats),
            "\"accepted\":1,\"active\":0,\"bytes_down\":%zu,\"bytes_up\":%zu,\"cancelled\":0,\"direct\":0,"
            "\"failed\":0,\"handshake_bytes_down\":%zu,\"handshake_bytes_up\":%zu,\"proxied\":1,\"rejected\":0,\"unsupported\":0",
            http_origin_expected_len, strlen(HTTP_FORWARDED), strlen(HTTP_CONNECT_OK),
            strlen(HTTP_CLIENT_REQUEST) + strlen(good_http_wire));
        check(written > 0 && (size_t)written < sizeof(expected_stats), "encode expected counters after named-http");
        check(wait_for_stats(runtime, expected_stats, &reply), "HTTP CONNECT terminal counters reached");
        check(reply_ok("status after named-http", reply), "status after named-http envelope");
        release_reply(&reply);

        /* Plain HTTP GET through named-socks5 (SOCKS5 CONNECT domain). */
        {
            int socks_exchange_rc = exchange_client(mixed_port, SOCKS_CLIENT_REQUEST, client_reply, sizeof(client_reply), &client_reply_len);
            check(socks_exchange_rc == 0, "client plain HTTP request via named-socks5 completed");
        }
        check(client_reply_len == socks_origin_expected_len
            && memcmp(client_reply, socks_origin_expected, socks_origin_expected_len) == 0,
            "SOCKS5 path returns byte-exact independent origin response");
        check(!contains_synthetic_bytes(client_reply, client_reply_len),
            "SOCKS5 client response contains no synthetic secret");

        written = snprintf(expected_stats, sizeof(expected_stats),
            "\"accepted\":2,\"active\":0,\"bytes_down\":%zu,\"bytes_up\":%zu,\"cancelled\":0,\"direct\":0,"
            "\"failed\":0,\"handshake_bytes_down\":%zu,\"handshake_bytes_up\":%zu,\"proxied\":2,\"rejected\":0,\"unsupported\":0",
            http_origin_expected_len + socks_origin_expected_len,
            strlen(HTTP_FORWARDED) + strlen(SOCKS_FORWARDED),
            strlen(HTTP_CONNECT_OK) + 14,
            strlen(HTTP_CLIENT_REQUEST) + strlen(good_http_wire)
                + strlen(SOCKS_CLIENT_REQUEST) + sizeof(socks_greeting) + expected_auth_len + expected_connect_len);
        check(written > 0 && (size_t)written < sizeof(expected_stats), "encode expected final success counters");
        check(wait_for_stats(runtime, expected_stats, &reply), "both named protocols reach exact terminal stats");
        check(reply_ok("status after both named protocols", reply), "final running status envelope");
        check(reply != NULL && strstr(reply, "\"state\":\"running\"") != NULL, "runtime still running before stop");
        release_reply(&reply);

        thread_result = pthread_join(http_thread, NULL);
        check(thread_result == 0, "join HTTP CONNECT peer thread");
        thread_result = pthread_join(socks_thread, NULL);
        check(thread_result == 0, "join SOCKS5 peer thread");
        thread_result = pthread_join(origin_thread, NULL);
        check(thread_result == 0, "join origin thread");

        check(http_capture.count == 1 && http_capture.unauthorized == 0,
            "HTTP peer accepted exactly one authenticated CONNECT request");
        check(http_capture.lengths[0] == strlen(good_http_wire)
            && memcmp(http_capture.requests[0], good_http_wire, strlen(good_http_wire)) == 0,
            "HTTP peer observed exact Basic credential and CONNECT wire bytes");
        check(socks_capture.count == 1 && socks_capture.records[0].unauthorized == 0,
            "SOCKS5 peer accepted exactly one authenticated exchange");
        check(socks_capture.records[0].greeting_len == 3
            && memcmp(socks_capture.records[0].greeting, socks_greeting, 3) == 0,
            "SOCKS5 peer received exact username/password-only greeting");
        check(socks_capture.records[0].auth_len == expected_auth_len
            && memcmp(socks_capture.records[0].auth, expected_auth, expected_auth_len) == 0,
            "SOCKS5 peer received exact RFC 1929 username/password bytes");
        check(socks_capture.records[0].connect_len == expected_connect_len
            && memcmp(socks_capture.records[0].connect, expected_connect, expected_connect_len) == 0,
            "SOCKS5 peer received exact CONNECT domain and port");
        check(origin_capture.count == 2, "independent origin received both relayed requests");
        check(origin_capture.lengths[0] == strlen(HTTP_FORWARDED)
            && memcmp(origin_capture.heads[0], HTTP_FORWARDED, strlen(HTTP_FORWARDED)) == 0,
            "origin received exact normalized HTTP forwarded header through CONNECT tunnel");
        check(origin_capture.lengths[1] == strlen(SOCKS_FORWARDED)
            && memcmp(origin_capture.heads[1], SOCKS_FORWARDED, strlen(SOCKS_FORWARDED)) == 0,
            "origin received exact normalized HTTP forwarded header through SOCKS5 tunnel");

        /* stop -> destroy -> old handle retired, with final counters preserved. */
        check(make_runtime_request(runtime_request, sizeof(runtime_request), "runtime.stop", runtime), "encode stop");
        reply = invoke_owned("runtime.stop named", runtime_request);
        check(reply_ok("named runtime.stop succeeds", reply), "named stop envelope");
        check(stats_equal(reply, expected_stats), "stop preserves exact final success stats");
        check(reply != NULL && strstr(reply, "\"mixed_address\":null") != NULL
            && strstr(reply, "\"state\":\"stopped\"") != NULL,
            "stop releases loopback listener and reports stopped");
        release_reply(&reply);

        check(make_runtime_request(runtime_request, sizeof(runtime_request), "runtime.destroy", runtime), "encode destroy");
        reply = invoke_owned("runtime.destroy named", runtime_request);
        check(reply_ok("named runtime.destroy succeeds", reply), "named destroy envelope");
        check(reply != NULL && strstr(reply, "\"destroyed\":true") != NULL
            && stats_equal(reply, expected_stats),
            "destroy confirms destroyed and reports final inherited counters");
        release_reply(&reply);

        {
            static const char *const retired_methods[] = {"runtime.status", "runtime.start", "runtime.stop", "runtime.destroy"};
            size_t method_index;
            for (method_index = 0; method_index < sizeof(retired_methods) / sizeof(retired_methods[0]); method_index++) {
                check(make_runtime_request(runtime_request, sizeof(runtime_request), retired_methods[method_index], runtime),
                    "encode retired-handle method");
                reply = invoke_owned("retired named handle lifecycle", runtime_request);
                check(reply_error_code("retired handle is RUNTIME_NOT_FOUND", reply, "RUNTIME_NOT_FOUND"),
                    "old named handle rejected after destroy");
                release_reply(&reply);
            }
        }
        check(explain_request(explain_buffer, sizeof(explain_buffer), runtime, HTTP_DEST), "encode retired explain");
        reply = invoke_owned("retired named handle explain", explain_buffer);
        check(reply_error_code("retired handle explain is RUNTIME_NOT_FOUND", reply, "RUNTIME_NOT_FOUND"),
            "old named handle explain rejected after destroy");
        release_reply(&reply);

        close(origin_listener);
        close(http_listener);
        close(socks_listener);
        (void)pthread_mutex_destroy(&origin_capture.lock);
        (void)pthread_mutex_destroy(&http_capture.lock);
        (void)pthread_mutex_destroy(&socks_capture.lock);
    }

    /* Failure experiment: wrong synthetic passwords are actually sent on the
     * wire, each peer rejects them, and clients get only a fixed generic 502.
     * The new named_failed counter appears only because it is nonzero here. */
    {
        struct HttpCapture http_capture;
        struct SocksCapture socks_capture;
        struct HttpProxyArgs http_args;
        struct SocksProxyArgs socks_args;
        pthread_t http_thread;
        pthread_t socks_thread;
        unsigned short origin_port_zero = 0;
        unsigned short http_port = 0;
        unsigned short socks_port = 0;
        int http_listener;
        int socks_listener;
        int thread_result;
        char config[4096];
        char request[16384];
        char runtime_request[256];
        char explain_buffer[512];
        unsigned long long runtime = 0;
        unsigned short mixed_port = 0;
        char wrong_http_b64[600];
        char wrong_http_wire[1200];
        unsigned char wrong_auth[600];
        size_t wrong_auth_len;
        unsigned char expected_failure[512];
        size_t expected_failure_len = 0;
        unsigned char client_reply[1024];
        size_t client_reply_len = 0;
        char expected_stats[2048];
        static const char *const retired_methods[] = {"runtime.status", "runtime.start", "runtime.stop", "runtime.destroy"};
        size_t method_index;
        int written;

        (void)origin_port_zero;
        memset(&http_capture, 0, sizeof(http_capture));
        memset(&socks_capture, 0, sizeof(socks_capture));
        (void)pthread_mutex_init(&http_capture.lock, NULL);
        (void)pthread_mutex_init(&socks_capture.lock, NULL);
        http_listener = open_loopback_listener(&http_port);
        socks_listener = open_loopback_listener(&socks_port);
        check(http_listener >= 0 && http_port != 0, "open loopback HTTP rejection peer");
        check(socks_listener >= 0 && socks_port != 0, "open loopback SOCKS5 rejection peer");
        if (http_listener < 0 || socks_listener < 0) {
            fprintf(stderr, "FAIL: failure-scenario loopback setup\n");
            return 1;
        }

        http_args.listener = http_listener;
        http_args.expected = 1;
        http_args.origin_port = 0;
        http_args.capture = &http_capture;
        socks_args.listener = socks_listener;
        socks_args.expected = 1;
        socks_args.origin_port = 0;
        socks_args.capture = &socks_capture;
        check(pthread_create(&http_thread, NULL, http_proxy_main, &http_args) == 0, "start HTTP rejection peer thread");
        check(pthread_create(&socks_thread, NULL, socks_proxy_main, &socks_args) == 0, "start SOCKS5 rejection peer thread");

        check(build_named_config(config, sizeof(config), http_port, socks_port, WRONG_HTTP_PASSWORD, WRONG_SOCKS_PASSWORD),
            "encode explicit named config with wrong synthetic passwords");
        check(make_create_request(request, sizeof(request), config), "encode failing-auth runtime.create request");
        reply = invoke_owned("runtime.create named wrong credentials", request);
        check(reply_ok("wrong-credential named runtime.create succeeds", reply), "wrong-credential runtime.create envelope");
        check(parse_runtime_id(reply, &runtime), "wrong-credential runtime id");
        check(reply != NULL && strstr(reply, "\"stats\"") == NULL && !contains_synthetic_bytes((const unsigned char *)reply, strlen(reply)),
            "created summary omits credential values and runtime stats");
        release_reply(&reply);

        check(make_runtime_request(runtime_request, sizeof(runtime_request), "runtime.start", runtime), "encode failing-auth start");
        reply = invoke_owned("runtime.start named wrong credentials", runtime_request);
        check(reply_ok("wrong-credential named runtime.start succeeds", reply), "wrong-credential start envelope");
        check(parse_mixed_port(reply, &mixed_port), "wrong-credential runtime start returns loopback mixed port");
        release_reply(&reply);

        basic_credential(HTTP_USER, WRONG_HTTP_PASSWORD, wrong_http_b64, sizeof(wrong_http_b64));
        written = snprintf(wrong_http_wire, sizeof(wrong_http_wire),
            "CONNECT " HTTP_DEST ":80 HTTP/1.1\r\nHost: " HTTP_DEST ":80\r\nProxy-Authorization: Basic %s\r\n\r\n", wrong_http_b64);
        check(written > 0 && (size_t)written < sizeof(wrong_http_wire), "encode wrong HTTP Basic wire expectation");
        wrong_auth_len = build_socks_auth_request(wrong_auth, sizeof(wrong_auth), SOCKS_USER, WRONG_SOCKS_PASSWORD);
        check(wrong_auth_len > 0, "encode wrong SOCKS5 RFC1929 wire expectation");
        check(make_expected_failure_reply(expected_failure, sizeof(expected_failure), &expected_failure_len),
            "encode expected fixed generic named failure 502");
        (void)pthread_mutex_lock(&http_capture.lock);
        check(http_capture.count == 0 && socks_capture.count == 0, "no upstream exchange happened before client traffic");
        (void)pthread_mutex_unlock(&http_capture.lock);

        check(exchange_client(mixed_port, HTTP_CLIENT_REQUEST, client_reply, sizeof(client_reply), &client_reply_len) == 0,
            "client HTTP CONNECT wrong-auth request got a response");
        check(client_reply_len == expected_failure_len
            && memcmp(client_reply, expected_failure, expected_failure_len) == 0,
            "HTTP upstream 407 becomes byte-exact fixed generic 502");
        check(!contains_synthetic_bytes(client_reply, client_reply_len),
            "generic HTTP failure response does not reflect proxy credentials or upstream 407");

        written = snprintf(expected_stats, sizeof(expected_stats),
            "\"accepted\":1,\"active\":0,\"bytes_down\":0,\"bytes_up\":0,\"cancelled\":0,\"direct\":0,"
            "\"failed\":1,\"handshake_bytes_down\":%zu,\"handshake_bytes_up\":%zu,\"named_failed\":1,\"rejected\":0,\"unsupported\":0",
            strlen(HTTP_AUTH_FAILURE_REPLY) + expected_failure_len,
            strlen(HTTP_CLIENT_REQUEST) + strlen(wrong_http_wire));
        check(written > 0 && (size_t)written < sizeof(expected_stats), "encode expected failed HTTP stats");
        check(wait_for_stats(runtime, expected_stats, &reply), "HTTP wrong auth reaches failed/named_failed terminal stats");
        check(reply_ok("status after HTTP auth failure", reply), "status after HTTP rejection envelope");
        check(reply != NULL && strstr(reply, "\"proxied\":") == NULL, "zero proxied is omitted after named HTTP failure");
        release_reply(&reply);

        check(exchange_client(mixed_port, SOCKS_CLIENT_REQUEST, client_reply, sizeof(client_reply), &client_reply_len) == 0,
            "client SOCKS5 wrong-auth request got a response");
        check(client_reply_len == expected_failure_len
            && memcmp(client_reply, expected_failure, expected_failure_len) == 0,
            "SOCKS5 RFC1929 rejection becomes byte-exact fixed generic 502");
        check(!contains_synthetic_bytes(client_reply, client_reply_len),
            "generic SOCKS5 failure response does not reflect proxy credentials");

        written = snprintf(expected_stats, sizeof(expected_stats),
            "\"accepted\":2,\"active\":0,\"bytes_down\":0,\"bytes_up\":0,\"cancelled\":0,\"direct\":0,"
            "\"failed\":2,\"handshake_bytes_down\":%zu,\"handshake_bytes_up\":%zu,\"named_failed\":2,\"rejected\":0,\"unsupported\":0",
            strlen(HTTP_AUTH_FAILURE_REPLY) + expected_failure_len + 2 + 2 + expected_failure_len,
            strlen(HTTP_CLIENT_REQUEST) + strlen(wrong_http_wire)
                + strlen(SOCKS_CLIENT_REQUEST) + sizeof(socks_greeting) + wrong_auth_len);
        check(written > 0 && (size_t)written < sizeof(expected_stats), "encode expected both-failed stats");
        check(wait_for_stats(runtime, expected_stats, &reply), "both authentication failures reach exact named_failed stats");
        check(reply_ok("status after both auth failures", reply), "status after both rejections envelope");
        check(reply != NULL && strstr(reply, "\"proxied\":") == NULL, "zero proxied stays omitted after both failures");
        release_reply(&reply);

        thread_result = pthread_join(http_thread, NULL);
        check(thread_result == 0, "join HTTP rejection peer");
        thread_result = pthread_join(socks_thread, NULL);
        check(thread_result == 0, "join SOCKS5 rejection peer");
        check(http_capture.count == 1 && http_capture.unauthorized == 1,
            "HTTP rejection peer saw exactly one unauthorized CONNECT");
        check(http_capture.lengths[0] == strlen(wrong_http_wire)
            && memcmp(http_capture.requests[0], wrong_http_wire, strlen(wrong_http_wire)) == 0,
            "HTTP rejection peer received exact wire with wrong synthetic Basic password");
        check(socks_capture.count == 1 && socks_capture.records[0].unauthorized == 1,
            "SOCKS5 rejection peer saw exactly one unauthorized exchange");
        check(socks_capture.records[0].greeting_len == 3
            && memcmp(socks_capture.records[0].greeting, socks_greeting, 3) == 0
            && socks_capture.records[0].auth_len == wrong_auth_len
            && memcmp(socks_capture.records[0].auth, wrong_auth, wrong_auth_len) == 0,
            "SOCKS5 rejection peer received exact greeting and wrong RFC1929 credentials");
        check(socks_capture.records[0].connect_len == 0,
            "rejected SOCKS5 credentials never advance to CONNECT");

        check(make_runtime_request(runtime_request, sizeof(runtime_request), "runtime.stop", runtime), "encode failure-scenario stop");
        reply = invoke_owned("runtime.stop after auth failures", runtime_request);
        check(reply_ok("stop after auth failures succeeds", reply), "stopped after auth failures envelope");
        check(stats_equal(reply, expected_stats), "stop preserves failed/named_failed counters and zero omission");
        release_reply(&reply);
        check(make_runtime_request(runtime_request, sizeof(runtime_request), "runtime.destroy", runtime), "encode failure-scenario destroy");
        reply = invoke_owned("runtime.destroy after auth failures", runtime_request);
        check(reply_ok("destroy after auth failures succeeds", reply), "destroyed after auth failures envelope");
        check(reply != NULL && strstr(reply, "\"destroyed\":true") != NULL && stats_equal(reply, expected_stats),
            "destroy preserves failed counters and omits zero proxied");
        release_reply(&reply);
        for (method_index = 0; method_index < sizeof(retired_methods) / sizeof(retired_methods[0]); method_index++) {
            check(make_runtime_request(runtime_request, sizeof(runtime_request), retired_methods[method_index], runtime),
                "encode retired failed-runtime method");
            reply = invoke_owned("retired failed named handle lifecycle", runtime_request);
            check(reply_error_code("retired failed named handle is RUNTIME_NOT_FOUND", reply, "RUNTIME_NOT_FOUND"),
                "old failed named handle rejected after destroy");
            release_reply(&reply);
        }
        check(explain_request(explain_buffer, sizeof(explain_buffer), runtime, SOCKS_DEST), "encode retired failed-runtime explain");
        reply = invoke_owned("retired failed named handle explain", explain_buffer);
        check(reply_error_code("retired failed named handle explain is RUNTIME_NOT_FOUND", reply, "RUNTIME_NOT_FOUND"),
            "old failed named handle explain rejected after destroy");
        release_reply(&reply);

        close(http_listener);
        close(socks_listener);
        (void)pthread_mutex_destroy(&http_capture.lock);
        (void)pthread_mutex_destroy(&socks_capture.lock);
    }

    (void)reply;
    printf("s5_named_contract: %d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
