// SPDX-License-Identifier: GPL-3.0-only
// Keep libcurl's variadic ABI and SDK option constants on the C side.
#include <curl/curl.h>
#include <stdint.h>
#include <string.h>
#include <pthread.h>

#define R2_SIGV4 "aws:amz:auto:s3"
static pthread_once_t once = PTHREAD_ONCE_INIT;
static int ready;
static void initialize(void) {
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return;
    const curl_version_info_data *v = curl_version_info(CURLVERSION_NOW);
    if (!v || v->version_num < 0x080700 || !(v->features & CURL_VERSION_SSL)) return;
    CURL *easy = curl_easy_init();
    if (!easy) return;
    ready = curl_easy_setopt(easy, CURLOPT_AWS_SIGV4, R2_SIGV4) == CURLE_OK &&
            curl_easy_setopt(easy, CURLOPT_PROTOCOLS_STR, "https") == CURLE_OK;
    curl_easy_cleanup(easy);
}

// No process-wide cleanup: libcurl may be shared with other native libraries.
int qs_r2_ready(void) {
    return pthread_once(&once, initialize) == 0 && ready;
}

typedef size_t (*qs_receive)(const char *, size_t, long, void *);
struct qs_body {
    CURL *easy;
    qs_receive receive;
    void *sink;
};

// Do not feed an HTTP error document or redirect to the pack decoder.
static size_t body_chunk(char *data, size_t size, size_t count, void *ctx) {
    struct qs_body *body = ctx;
    long status = 0;
    if (size != 1 || curl_easy_getinfo(body->easy, CURLINFO_RESPONSE_CODE, &status) != CURLE_OK)
        return 0;
    return body->receive(data, count, status, body->sink);
}

int qs_r2_read(const char *url, int head, const char *id, const char *secret,
               const char *token_header, long timeout, const char *range, qs_receive receive,
               void *sink, long *status, int64_t *length, char *etag, size_t capacity) {
    if (!qs_r2_ready()) return 0;
    CURL *easy = curl_easy_init();
    if (!easy) return 0;
    int ok = 0;
    struct curl_slist *headers = curl_slist_append(NULL, token_header);
    if (!headers) goto done;
    // Both GET and HEAD sign the empty payload, independent of curl defaults.
    if (!curl_slist_append(headers, "x-amz-content-sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")) goto done;
#define SET(opt, value) if (curl_easy_setopt(easy, CURLOPT_##opt, value) != CURLE_OK) goto done
    SET(PROTOCOLS_STR, "https");
    SET(URL, url);
    SET(PROXY, "");
    SET(NETRC, (long)CURL_NETRC_IGNORED);
    SET(FOLLOWLOCATION, 0L);
    SET(SSL_VERIFYPEER, 1L);
    SET(SSL_VERIFYHOST, 2L);
    SET(SSLVERSION, (long)CURL_SSLVERSION_TLSv1_2);
    SET(NOSIGNAL, 1L);
    SET(CONNECTTIMEOUT_MS, 5000L);
    SET(TIMEOUT_MS, timeout);
    SET(LOW_SPEED_LIMIT, 1L);
    SET(LOW_SPEED_TIME, 30L);
    SET(NOBODY, head ? 1L : 0L);
    if (range) SET(RANGE, range);
    SET(PATH_AS_IS, 1L);
    SET(AWS_SIGV4, R2_SIGV4);
    SET(USERNAME, id);
    SET(PASSWORD, secret);
    SET(HTTPHEADER, headers);
    struct qs_body body = { easy, receive, sink };
    SET(WRITEFUNCTION, body_chunk);
    SET(WRITEDATA, &body);
#undef SET
    curl_off_t size;
    CURLcode result = curl_easy_perform(easy);
    // Preserve authorization failures even if the bounded sink rejected the body.
    if (curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, status) == CURLE_OK &&
        (result == CURLE_OK || *status == 401 || *status == 403) &&
        curl_easy_getinfo(easy, CURLINFO_CONTENT_LENGTH_DOWNLOAD_T, &size) == CURLE_OK) {
        if (range && *status == 206) {
            struct curl_header *h = NULL;
            size_t n = strlen(range);
            if (curl_easy_header(easy, "Content-Range", 0, CURLH_HEADER, -1, &h) != CURLHE_OK ||
                !h || h->amount != 1 || strncmp(h->value, "bytes ", 6) ||
                strncmp(h->value + 6, range, n) || h->value[6+n] != '/') goto done;
        }
        struct curl_header *validator = NULL;
        if (*status == 200 && curl_easy_header(easy, "ETag", 0, CURLH_HEADER, -1, &validator) == CURLHE_OK &&
            validator && validator->amount == 1 && strlen(validator->value) < capacity)
            memcpy(etag, validator->value, strlen(validator->value) + 1);
        *length = size;
        ok = 1;
    }
done:
    curl_easy_cleanup(easy);
    if (headers) memset_s(headers->data, strlen(headers->data), 0, strlen(headers->data));
    curl_slist_free_all(headers);
    return ok;
}
