#include "zerin.h"
#include <stdlib.h>
#include <string.h>

// ============================================================================
// Buffer implementation
// ============================================================================

buffer_t *buffer_new(size_t initial_cap) {
    buffer_t *buf = (buffer_t *)calloc(1, sizeof(buffer_t));
    if (!buf) return NULL;
    buf->data = (uint8_t *)malloc(initial_cap);
    if (!buf->data) { free(buf); return NULL; }
    buf->cap = initial_cap;
    buf->len = 0;
    buf->pos = 0;
    return buf;
}

void buffer_free(buffer_t *buf) {
    if (buf) {
        if (buf->data) {
            secure_zero(buf->data, buf->cap);
            free(buf->data);
        }
        free(buf);
    }
}

static int buffer_ensure(buffer_t *buf, size_t additional) {
    if (buf->len + additional <= buf->cap) return 0;
    size_t new_cap = buf->cap * 2;
    while (new_cap < buf->len + additional) new_cap *= 2;
    uint8_t *new_data = (uint8_t *)realloc(buf->data, new_cap);
    if (!new_data) return -1;
    buf->data = new_data;
    buf->cap = new_cap;
    return 0;
}

int buffer_write_u8(buffer_t *buf, uint8_t val) {
    if (buffer_ensure(buf, 1) != 0) return -1;
    buf->data[buf->len++] = val;
    return 0;
}

int buffer_write_u32(buffer_t *buf, uint32_t val) {
    if (buffer_ensure(buf, 4) != 0) return -1;
    buf->data[buf->len++] = (uint8_t)(val);
    buf->data[buf->len++] = (uint8_t)(val >> 8);
    buf->data[buf->len++] = (uint8_t)(val >> 16);
    buf->data[buf->len++] = (uint8_t)(val >> 24);
    return 0;
}

int buffer_write_u64(buffer_t *buf, uint64_t val) {
    if (buffer_ensure(buf, 8) != 0) return -1;
    for (int i = 0; i < 8; i++)
        buf->data[buf->len++] = (uint8_t)(val >> (i * 8));
    return 0;
}

int buffer_write_i64(buffer_t *buf, int64_t val) {
    return buffer_write_u64(buf, (uint64_t)val);
}

int buffer_write_bytes(buffer_t *buf, const uint8_t *data, size_t len) {
    if (buffer_write_u32(buf, (uint32_t)len) != 0) return -1;
    if (len == 0) return 0;
    if (buffer_ensure(buf, len) != 0) return -1;
    memcpy(buf->data + buf->len, data, len);
    buf->len += len;
    return 0;
}

int buffer_write_string(buffer_t *buf, const char *str) {
    size_t len = str ? strlen(str) : 0;
    return buffer_write_bytes(buf, (const uint8_t *)str, len);
}

int buffer_read_u8(buffer_t *buf, uint8_t *val) {
    if (buf->pos + 1 > buf->len) return -1;
    *val = buf->data[buf->pos++];
    return 0;
}

int buffer_read_u32(buffer_t *buf, uint32_t *val) {
    if (buf->pos + 4 > buf->len) return -1;
    *val = (uint32_t)buf->data[buf->pos]
         | ((uint32_t)buf->data[buf->pos+1] << 8)
         | ((uint32_t)buf->data[buf->pos+2] << 16)
         | ((uint32_t)buf->data[buf->pos+3] << 24);
    buf->pos += 4;
    return 0;
}

int buffer_read_u64(buffer_t *buf, uint64_t *val) {
    if (buf->pos + 8 > buf->len) return -1;
    *val = 0;
    for (int i = 0; i < 8; i++)
        *val |= ((uint64_t)buf->data[buf->pos++]) << (i * 8);
    return 0;
}

int buffer_read_i64(buffer_t *buf, int64_t *val) {
    uint64_t u = 0;
    int ret = buffer_read_u64(buf, &u);
    *val = (int64_t)u;
    return ret;
}

// Maximum single allocation from wire data (16 MB) to prevent OOM from malicious lengths
#define WIRE_MAX_ALLOC (16 * 1024 * 1024)

int buffer_read_bytes(buffer_t *buf, uint8_t **data, size_t *len) {
    uint32_t l;
    if (buffer_read_u32(buf, &l) != 0) return -1;
    if (l > WIRE_MAX_ALLOC) return -1;
    if ((size_t)l > buf->len - buf->pos) return -1;  // Overflow-safe comparison
    if (l == 0) {
        *data = NULL;
        *len = 0;
        return 0;
    }
    *data = (uint8_t *)malloc(l);
    if (!*data) return -1;
    memcpy(*data, buf->data + buf->pos, l);
    buf->pos += l;
    *len = l;
    return 0;
}

int buffer_read_string(buffer_t *buf, char **str) {
    uint32_t l;
    if (buffer_read_u32(buf, &l) != 0) return -1;
    if (l > WIRE_MAX_ALLOC) return -1;
    if ((size_t)l > buf->len - buf->pos) return -1;  // Overflow-safe comparison
    *str = (char *)malloc(l + 1);
    if (!*str) return -1;
    if (l > 0) memcpy(*str, buf->data + buf->pos, l);
    (*str)[l] = '\0';
    buf->pos += l;
    return 0;
}

// ============================================================================
// CheckIn serialization
// ============================================================================

int checkin_serialize(const checkin_t *ci, buffer_t *buf) {
    if (buffer_write_string(buf, ci->agent_id) != 0) return -1;
    if (buffer_write_string(buf, ci->hostname) != 0) return -1;
    if (buffer_write_string(buf, ci->username) != 0) return -1;
    if (buffer_write_string(buf, ci->domain) != 0) return -1;
    if (buffer_write_string(buf, ci->internal_ip) != 0) return -1;
    if (buffer_write_u32(buf, ci->pid) != 0) return -1;
    if (buffer_write_u32(buf, ci->ppid) != 0) return -1;
    if (buffer_write_string(buf, ci->os_version) != 0) return -1;
    if (buffer_write_string(buf, ci->arch) != 0) return -1;
    if (buffer_write_string(buf, ci->process_name) != 0) return -1;
    if (buffer_write_u8(buf, ci->elevated ? 1 : 0) != 0) return -1;
    if (buffer_write_u32(buf, ci->integrity_level) != 0) return -1;
    if (buffer_write_u32(buf, ci->sleep_interval) != 0) return -1;
    if (buffer_write_u32(buf, ci->jitter_percent) != 0) return -1;
    if (buffer_write_i64(buf, ci->kill_date) != 0) return -1;
    if (buffer_write_string(buf, ci->av_product) != 0) return -1;
    return 0;
}

int checkin_deserialize(buffer_t *buf, checkin_t *ci) {
    char *s;
    memset(ci, 0, sizeof(*ci));

    if (buffer_read_string(buf, &s) != 0) return -1;
    strncpy(ci->agent_id, s, 36); ci->agent_id[36] = '\0'; free(s);

    if (buffer_read_string(buf, &s) != 0) return -1;
    strncpy(ci->hostname, s, 255); ci->hostname[255] = '\0'; free(s);

    if (buffer_read_string(buf, &s) != 0) return -1;
    strncpy(ci->username, s, 255); ci->username[255] = '\0'; free(s);

    if (buffer_read_string(buf, &s) != 0) return -1;
    strncpy(ci->domain, s, 255); ci->domain[255] = '\0'; free(s);

    if (buffer_read_string(buf, &s) != 0) return -1;
    strncpy(ci->internal_ip, s, 63); ci->internal_ip[63] = '\0'; free(s);

    if (buffer_read_u32(buf, &ci->pid) != 0) return -1;
    if (buffer_read_u32(buf, &ci->ppid) != 0) return -1;

    if (buffer_read_string(buf, &s) != 0) return -1;
    strncpy(ci->os_version, s, 255); ci->os_version[255] = '\0'; free(s);

    if (buffer_read_string(buf, &s) != 0) return -1;
    strncpy(ci->arch, s, 7); ci->arch[7] = '\0'; free(s);

    if (buffer_read_string(buf, &s) != 0) return -1;
    strncpy(ci->process_name, s, 259); ci->process_name[259] = '\0'; free(s);

    uint8_t elev;
    if (buffer_read_u8(buf, &elev) != 0) return -1;
    ci->elevated = elev ? true : false;

    if (buffer_read_u32(buf, &ci->integrity_level) != 0) return -1;
    if (buffer_read_u32(buf, &ci->sleep_interval) != 0) return -1;
    if (buffer_read_u32(buf, &ci->jitter_percent) != 0) return -1;
    if (buffer_read_i64(buf, &ci->kill_date) != 0) return -1;

    // av_product (optional — may not be present in older payloads)
    if (buf->pos < buf->len) {
        if (buffer_read_string(buf, &s) != 0) return -1;
        strncpy(ci->av_product, s, 127); ci->av_product[127] = '\0'; free(s);
    }
    return 0;
}

// ============================================================================
// Envelope serialization
// ============================================================================

int envelope_serialize(const envelope_t *env, buffer_t *buf) {
    if (buffer_write_u32(buf, env->message_type) != 0) return -1;
    if (buffer_write_u64(buf, env->sequence_number) != 0) return -1;
    if (buffer_write_string(buf, env->agent_id) != 0) return -1;
    if (buffer_write_i64(buf, env->timestamp) != 0) return -1;
    if (buffer_write_bytes(buf, env->payload, env->payload_len) != 0) return -1;
    return 0;
}

int envelope_deserialize(buffer_t *buf, envelope_t *env) {
    memset(env, 0, sizeof(*env));
    if (buffer_read_u32(buf, &env->message_type) != 0) return -1;
    if (buffer_read_u64(buf, &env->sequence_number) != 0) return -1;

    char *s;
    if (buffer_read_string(buf, &s) != 0) return -1;
    strncpy(env->agent_id, s, 36); env->agent_id[36] = '\0'; free(s);

    if (buffer_read_i64(buf, &env->timestamp) != 0) return -1;
    if (buffer_read_bytes(buf, &env->payload, &env->payload_len) != 0) return -1;
    return 0;
}

// ============================================================================
// Task deserialization
// ============================================================================

int task_deserialize(buffer_t *buf, task_t *task) {
    char *s;
    memset(task, 0, sizeof(*task));

    if (buffer_read_string(buf, &s) != 0) return -1;
    strncpy(task->task_id, s, 36); task->task_id[36] = '\0'; free(s);

    if (buffer_read_string(buf, &s) != 0) return -1;
    strncpy(task->command, s, 63); task->command[63] = '\0'; free(s);

    if (buffer_read_u32(buf, &task->num_args) != 0) return -1;
    if (task->num_args > TASK_MAX_ARGS) return -1;

    for (uint32_t i = 0; i < task->num_args; i++) {
        if (buffer_read_string(buf, &task->args[i]) != 0) return -1;
    }

    if (buffer_read_bytes(buf, &task->data, &task->data_len) != 0) return -1;
    if (buffer_read_u32(buf, &task->timeout) != 0) return -1;
    return 0;
}

void task_free(task_t *task) {
    for (uint32_t i = 0; i < task->num_args; i++) {
        if (task->args[i]) { free(task->args[i]); task->args[i] = NULL; }
    }
    if (task->data) { free(task->data); task->data = NULL; }
}

// ============================================================================
// TaskResult serialization
// ============================================================================

int task_result_serialize(const task_result_t *result, buffer_t *buf) {
    if (buffer_write_string(buf, result->task_id) != 0) return -1;
    if (buffer_write_u8(buf, result->success ? 1 : 0) != 0) return -1;
    if (buffer_write_string(buf, result->output ? result->output : "") != 0) return -1;
    if (buffer_write_bytes(buf, result->data, result->data_len) != 0) return -1;
    if (buffer_write_u32(buf, (uint32_t)result->error_code) != 0) return -1;
    if (buffer_write_string(buf, result->error_message ? result->error_message : "") != 0) return -1;
    return 0;
}

void task_result_free(task_result_t *result) {
    if (result->output) { free(result->output); result->output = NULL; }
    if (result->data) { free(result->data); result->data = NULL; }
    if (result->error_message) { free(result->error_message); result->error_message = NULL; }
}

// ============================================================================
// TaskResponse deserialization
// ============================================================================

int task_response_deserialize(buffer_t *buf, task_response_t *resp) {
    memset(resp, 0, sizeof(*resp));
    if (buffer_read_u32(buf, &resp->num_tasks) != 0) return -1;
    if (resp->num_tasks == 0) return 0;
    if (resp->num_tasks > ZERIN_MAX_TASKS) return -1;

    resp->tasks = (task_t *)calloc(resp->num_tasks, sizeof(task_t));
    if (!resp->tasks) return -1;

    for (uint32_t i = 0; i < resp->num_tasks; i++) {
        if (task_deserialize(buf, &resp->tasks[i]) != 0) {
            task_response_free(resp);
            return -1;
        }
    }
    return 0;
}

void task_response_free(task_response_t *resp) {
    if (resp->tasks) {
        for (uint32_t i = 0; i < resp->num_tasks; i++)
            task_free(&resp->tasks[i]);
        free(resp->tasks);
        resp->tasks = NULL;
    }
    resp->num_tasks = 0;
}

// ============================================================================
// Wire format builders
// ============================================================================

int protocol_build_key_exchange(const uint8_t pubkey_hash[32],
                                const uint8_t ephemeral_pub[32],
                                const uint8_t *encrypted_checkin,
                                size_t encrypted_len,
                                const uint8_t nonce[12],
                                uint8_t **out, size_t *out_len) {
    // Wire: [32:hash][32:ephemeral_pub][12:nonce][4:encrypted_len][N:encrypted]
    size_t total = 32 + 32 + 12 + 4 + encrypted_len;
    *out = (uint8_t *)malloc(total);
    if (!*out) return -1;

    uint8_t *p = *out;
    memcpy(p, pubkey_hash, 32);     p += 32;
    memcpy(p, ephemeral_pub, 32);   p += 32;
    memcpy(p, nonce, 12);           p += 12;
    p[0] = (uint8_t)(encrypted_len);
    p[1] = (uint8_t)(encrypted_len >> 8);
    p[2] = (uint8_t)(encrypted_len >> 16);
    p[3] = (uint8_t)(encrypted_len >> 24);
    p += 4;
    memcpy(p, encrypted_checkin, encrypted_len);

    *out_len = total;
    return 0;
}

int protocol_parse_key_exchange_response(const uint8_t *data, size_t data_len,
                                         uint8_t **encrypted_payload,
                                         size_t *encrypted_len,
                                         uint8_t nonce[12]) {
    // Wire: [12:nonce][4:len][N:encrypted]
    if (data_len < 16) return -1;
    memcpy(nonce, data, 12);
    uint32_t len = (uint32_t)data[12]
                 | ((uint32_t)data[13] << 8)
                 | ((uint32_t)data[14] << 16)
                 | ((uint32_t)data[15] << 24);
    if (data_len < 16 + len) return -1;

    *encrypted_payload = (uint8_t *)malloc(len);
    if (!*encrypted_payload) return -1;
    memcpy(*encrypted_payload, data + 16, len);
    *encrypted_len = len;
    return 0;
}

int protocol_build_beacon(const uint8_t session_key[32],
                          const envelope_t *env,
                          uint8_t **out, size_t *out_len) {
    // Serialize envelope
    buffer_t *buf = buffer_new(1024);
    if (!buf) return -1;

    if (envelope_serialize(env, buf) != 0) {
        buffer_free(buf);
        return -1;
    }

    // Generate nonce
    uint8_t nonce[12];
    if (crypto_random_bytes(nonce, 12) != 0) {
        buffer_free(buf);
        return -1;
    }

    // AEAD encrypt
    size_t encrypted_len = buf->len + CRYPTO_TAG_SIZE;
    uint8_t *encrypted = (uint8_t *)malloc(encrypted_len);
    if (!encrypted) {
        buffer_free(buf);
        return -1;
    }

    if (aead_encrypt(session_key, nonce, NULL, 0,
                     buf->data, buf->len, encrypted) != 0) {
        free(encrypted);
        buffer_free(buf);
        return -1;
    }
    buffer_free(buf);

    // Output: [4:agent_id_len][agent_id][12:nonce][4:encrypted_len][N:encrypted]
    // The agent_id is sent in cleartext so the server can look up the session key.
    size_t agent_id_len = strlen(env->agent_id);
    size_t total = 4 + agent_id_len + 12 + 4 + encrypted_len;
    *out = (uint8_t *)malloc(total);
    if (!*out) {
        free(encrypted);
        return -1;
    }

    uint8_t *p = *out;
    // Write agent_id as length-prefixed string (u32 LE)
    p[0] = (uint8_t)(agent_id_len);
    p[1] = (uint8_t)(agent_id_len >> 8);
    p[2] = (uint8_t)(agent_id_len >> 16);
    p[3] = (uint8_t)(agent_id_len >> 24);
    p += 4;
    memcpy(p, env->agent_id, agent_id_len);
    p += agent_id_len;
    // Write nonce
    memcpy(p, nonce, 12);
    p += 12;
    // Write encrypted length (u32 LE)
    p[0] = (uint8_t)(encrypted_len);
    p[1] = (uint8_t)(encrypted_len >> 8);
    p[2] = (uint8_t)(encrypted_len >> 16);
    p[3] = (uint8_t)(encrypted_len >> 24);
    p += 4;
    // Write encrypted data
    memcpy(p, encrypted, encrypted_len);

    free(encrypted);
    *out_len = total;
    return 0;
}

int protocol_parse_beacon_response(const uint8_t session_key[32],
                                   const uint8_t *data, size_t data_len,
                                   envelope_t *env) {
    if (data_len < 16) return -1;

    uint8_t nonce[12];
    memcpy(nonce, data, 12);

    uint32_t enc_len = (uint32_t)data[12]
                     | ((uint32_t)data[13] << 8)
                     | ((uint32_t)data[14] << 16)
                     | ((uint32_t)data[15] << 24);

    if (data_len < 16 + enc_len) return -1;
    if (enc_len < CRYPTO_TAG_SIZE) return -1;

    size_t plaintext_len = enc_len - CRYPTO_TAG_SIZE;
    uint8_t *plaintext = (uint8_t *)malloc(plaintext_len);
    if (!plaintext) return -1;

    if (aead_decrypt(session_key, nonce, NULL, 0,
                     data + 16, enc_len, plaintext) != 0) {
        free(plaintext);
        return -1;
    }

    buffer_t buf;
    buf.data = plaintext;
    buf.len = plaintext_len;
    buf.cap = plaintext_len;
    buf.pos = 0;

    int ret = envelope_deserialize(&buf, env);
    secure_zero(plaintext, plaintext_len);
    free(plaintext);
    return ret;
}
