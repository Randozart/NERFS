// SPDX-License-Identifier: GPL-2.0-only
// Bounded Unix RPC for the fixed synthetic workspace record.
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <json-c/json.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

enum { RECORD_MAX = 4096, PACKET_MAX = 16384 };
static const char *endpoint;

struct record {
    int64_t generation;
    size_t size;
    unsigned char bytes[RECORD_MAX];
};

static int exchange(int fd, struct json_object *request, struct json_object **reply);
static int session_bind(int fd);

// Connect with bounded socket I/O and bind an inherited session capability.
static int broker_connect(void) {
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    if (strlen(endpoint) >= sizeof(address.sun_path)) return -ENAMETOOLONG;
    strcpy(address.sun_path, endpoint);
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    const struct timeval timeout = {.tv_sec = 10};
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) ||
        connect(fd, (struct sockaddr *)&address, sizeof(address))) {
        int error = errno;
        close(fd);
        return -error;
    }
    int bound = session_bind(fd);
    if (bound) {
        close(fd);
        return bound;
    }
    return fd;
}

// Convert a reply error to a filesystem error. Missing replies are uncertain.
static int broker_error(struct json_object *reply) {
    struct json_object *field;
    if (!json_object_object_get_ex(reply, "error", &field)) return 0;
    const char *error = json_object_get_string(field);
    if (error && !strcmp(error, "denied")) return -EACCES;
    if (error && !strcmp(error, "conflict")) return -ESTALE;
    if (error && !strcmp(error, "not_found")) return -ENOENT;
    if (error && !strcmp(error, "invalid")) return -EINVAL;
    return -EIO;
}

// Exchange one JSON packet and transfer the decoded reply to the caller.
static int exchange(int fd, struct json_object *request, struct json_object **reply) {
    *reply = NULL;
    const char *wire = json_object_to_json_string_ext(request, JSON_C_TO_STRING_PLAIN);
    size_t length = strlen(wire);
    ssize_t sent = send(fd, wire, length, MSG_NOSIGNAL);
    json_object_put(request);
    if (sent < 0 || (size_t)sent != length) return -EIO;
    char packet[PACKET_MAX + 1];
    ssize_t count = recv(fd, packet, PACKET_MAX, MSG_TRUNC);
    if (count <= 0 || count >= PACKET_MAX) return -EIO;
    packet[count] = 0;
    *reply = json_tokener_parse(packet);
    if (!*reply || !json_object_is_type(*reply, json_type_object)) return -EIO;
    return broker_error(*reply);
}

// Extract a nonnegative integer without accepting JSON coercions.
static int integer_field(struct json_object *reply, const char *name, int64_t *value) {
    struct json_object *field;
    if (!json_object_object_get_ex(reply, name, &field) ||
        !json_object_is_type(field, json_type_int)) return -EIO;
    *value = json_object_get_int64(field);
    return *value >= 0 ? 0 : -EIO;
}

// Encode binary content without relying on its text encoding.
static void encode_hex(char *out, const unsigned char *data, size_t count) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < count; ++i) {
        out[2*i] = digits[data[i] >> 4];
        out[2*i+1] = digits[data[i] & 15];
    }
    out[2*count] = 0;
}

// Decode the lowercase hexadecimal emitted by Python bytes.hex().
static int nibble(char input) {
    if (input >= '0' && input <= '9') return input - '0';
    if (input >= 'a' && input <= 'f') return input - 'a' + 10;
    return -1;
}

// Validate reply length and generation before exposing its contents.
static int decode_snapshot(struct json_object *reply, struct record *file) {
    struct json_object *field;
    if (integer_field(reply, "generation", &file->generation) ||
        !json_object_object_get_ex(reply, "contents", &field) ||
        !json_object_is_type(field, json_type_string)) return -EIO;
    size_t length = (size_t)json_object_get_string_len(field);
    const char *text = json_object_get_string(field);
    if (length % 2 || length > 2 * RECORD_MAX) return -EIO;
    file->size = length / 2;
    for (size_t i = 0; i < file->size; ++i) {
        int high = nibble(text[i*2]), low = nibble(text[i*2+1]);
        if (high < 0 || low < 0) return -EIO;
        file->bytes[i] = (unsigned char)(high * 16 + low);
    }
    return 0;
}

// Create one command packet.
static struct json_object *command(const char *name) {
    struct json_object *message = json_object_new_object();
    json_object_object_add(message, "command", json_object_new_string(name));
    return message;
}

// Bind this connection using the token held behind an inherited fd.
static int session_bind(int fd) {
    const char *raw_fd = getenv("NERFS_SESSION_TOKEN_FD");
    if (raw_fd == NULL) return 0;
    if (!*raw_fd) return -EACCES;
    if (raw_fd[0] == '0' && raw_fd[1] != '\0') return -EACCES;
    long token_fd = 0;
    for (const char *cursor = raw_fd; *cursor; ++cursor) {
        if (*cursor < '0' || *cursor > '9') return -EACCES;
        token_fd = token_fd * 10 + (*cursor - '0');
        if (token_fd > INT_MAX) return -EACCES;
    }
    struct stat info;
    if (fstat((int)token_fd, &info) || !S_ISREG(info.st_mode) ||
        info.st_size != 64) return -EACCES;
    char token[65];
    if (pread((int)token_fd, token, 64, 0) != 64) return -EACCES;
    token[64] = 0;
    for (size_t index = 0; index < 64; ++index) {
        char ch = token[index];
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')))
            return -EACCES;
    }
    struct json_object *message = command("bind");
    if (!message) return -ENOMEM;
    json_object_object_add(message, "token", json_object_new_string(token));
    struct json_object *reply = NULL;
    int result = exchange(fd, message, &reply);
    if (!result) {
        struct json_object *bound = NULL;
        if (!json_object_object_get_ex(reply, "bound", &bound) ||
            !json_object_is_type(bound, json_type_boolean) ||
            !json_object_get_boolean(bound)) result = -EIO;
    }
    if (reply) json_object_put(reply);
    return result;
}

// Recheck live read authorization for a held snapshot or handle.
static int check_record_read(void) {
    int fd = broker_connect();
    if (fd < 0) return fd;
    struct json_object *message = command("read_check");
    if (!message) {
        close(fd);
        return -ENOMEM;
    }
    json_object_object_add(message, "resource", json_object_new_string("record"));
    json_object_object_add(message, "operation", json_object_new_string("snapshot"));
    struct json_object *reply = NULL;
    int result = exchange(fd, message, &reply);
    if (!result) {
        struct json_object *allowed = NULL;
        if (!json_object_object_get_ex(reply, "allowed", &allowed) ||
            !json_object_is_type(allowed, json_type_boolean) ||
            !json_object_get_boolean(allowed)) result = -EIO;
    }
    if (reply) json_object_put(reply);
    close(fd);
    return result;
}

// Fetch one coherent copy of the committed record.
static int fetch_record(struct record *file) {
    int fd = broker_connect();
    if (fd < 0) return fd;
    struct json_object *reply;
    int result = exchange(fd, command("snapshot"), &reply);
    if (!result) result = decode_snapshot(reply, file);
    json_object_put(reply);
    close(fd);
    return result;
}

// Send the byte-for-byte replacement for approval on this connection.
static int propose(int fd, const struct record *file, const char *operation, int64_t *number) {
    char contents[2*RECORD_MAX + 1];
    encode_hex(contents, file->bytes, file->size);
    struct json_object *message = command("propose");
    json_object_object_add(message, "operation", json_object_new_string(operation));
    json_object_object_add(message, "expected", json_object_new_int64(file->generation));
    json_object_object_add(message, "contents", json_object_new_string(contents));
    struct json_object *reply;
    int result = exchange(fd, message, &reply);
    if (!result) result = integer_field(reply, "request", number);
    json_object_put(reply);
    return result;
}

// Inspect or commit only the connection's own proposal.
static int request(int fd, const char *name, int64_t number, struct json_object **reply) {
    struct json_object *message = command(name);
    json_object_object_add(message, "request", json_object_new_int64(number));
    return exchange(fd, message, reply);
}

// Read one approval status and reject malformed replies.
static int approval_status(int fd, int64_t number) {
    struct json_object *reply, *approved;
    int result = request(fd, "status", number, &reply);
    if (!result) {
        if (!json_object_object_get_ex(reply, "approved", &approved) ||
            !json_object_is_type(approved, json_type_boolean)) result = -EIO;
        else result = json_object_get_boolean(approved);
    }
    json_object_put(reply);
    return result;
}

// Poll until approval or broker denial, with a finite local wait budget.
static int await_approval(int fd, int64_t number) {
    struct timespec start, now;
    if (clock_gettime(CLOCK_BOOTTIME, &start)) return -EIO;
    do {
        int result = approval_status(fd, number);
        if (result) return result > 0 ? 0 : result;
        nanosleep(&(struct timespec){.tv_nsec = 100000000}, NULL);
        if (clock_gettime(CLOCK_BOOTTIME, &now)) return -EIO;
    } while (now.tv_sec - start.tv_sec < 61);
    return -ETIMEDOUT;
}

// Commit once and print the operation ID if the response is uncertain.
static int durable_commit(int fd, int64_t number, struct record *file, const char *operation) {
    struct json_object *reply;
    int64_t generation = 0;
    int result = request(fd, "commit", number, &reply);
    if (!result) result = integer_field(reply, "generation", &generation);
    if (!result && (file->generation == INT64_MAX || generation != file->generation + 1)) result = -EIO;
    if (!result) file->generation = generation;
    if (result == -EIO) fprintf(stderr, "Commit outcome unknown. Query receipt %s.\n", operation);
    json_object_put(reply);
    return result;
}

// Keep one peer connection from proposal through durable confirmation.
static int save_record(struct record *file) {
    unsigned char id[16];
    if (getrandom(id, sizeof(id), 0) != (ssize_t)sizeof(id)) return -EIO;
    char operation[2*sizeof(id) + 1];
    encode_hex(operation, id, sizeof(id));
    int fd = broker_connect();
    if (fd < 0) return fd;
    int64_t number;
    int result = propose(fd, file, operation, &number);
    if (!result) result = await_approval(fd, number);
    if (!result) result = durable_commit(fd, number, file, operation);
    close(fd);
    return result;
}
