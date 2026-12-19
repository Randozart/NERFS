// SPDX-License-Identifier: GPL-2.0-only
// Bounded JSON RPC for the multi-node synthetic workspace namespace.
#ifndef NERFS_NODES_RPC_H
#define NERFS_NODES_RPC_H

#include <errno.h>
#include <inttypes.h>
#include <json-c/json.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

enum {
    NODE_RPC_MAX_BYTES = 4096,
    NODE_RPC_NAME_MAX = 256,
    NODE_RPC_PACKET_MAX = 16384,
    NODE_RPC_MAX_ENTRIES = 1024
};

struct node_snapshot {
    int64_t generation;
    size_t size;
    unsigned char bytes[NODE_RPC_MAX_BYTES];
};

struct node_summary {
    char name[NODE_RPC_NAME_MAX + 1];
    int64_t generation;
    int64_t length;
};

struct node_list {
    size_t count;
    struct node_summary *items;
};

// Connect to the broker client socket with bounded socket I/O.
static inline int nodes_connect(const char *endpoint) {
    if (!endpoint || !endpoint[0] || strlen(endpoint) >= sizeof(((struct sockaddr_un *)0)->sun_path))
        return -EINVAL;
    struct sockaddr_un address = {.sun_family = AF_UNIX};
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
    return fd;
}

// Translate a broker error token into a filesystem error without guessing.
static inline int nodes_broker_error(struct json_object *reply) {
    struct json_object *field;
    if (!json_object_object_get_ex(reply, "error", &field)) return 0;
    if (!json_object_is_type(field, json_type_string)) return -EIO;
    const char *error = json_object_get_string(field);
    if (!error) return -EIO;
    if (!strcmp(error, "denied")) return -EACCES;
    if (!strcmp(error, "conflict")) return -ESTALE;
    if (!strcmp(error, "not_found")) return -ENOENT;
    if (!strcmp(error, "invalid")) return -EINVAL;
    if (!strcmp(error, "storage outcome unavailable")) return -EIO;
    return -EIO;
}

// Exchange one JSON SEQPACKET and consume the request object.
static inline int nodes_exchange(int fd, struct json_object *request,
                                 struct json_object **reply) {
    *reply = NULL;
    if (!request) return -EINVAL;
    const char *wire = json_object_to_json_string_ext(request, JSON_C_TO_STRING_PLAIN);
    if (!wire) {
        json_object_put(request);
        return -EIO;
    }
    size_t length = strlen(wire);
    if (!length || length >= NODE_RPC_PACKET_MAX) {
        json_object_put(request);
        return -EIO;
    }
    ssize_t sent = send(fd, wire, length, MSG_NOSIGNAL);
    json_object_put(request);
    if (sent < 0 || (size_t)sent != length) return -EIO;
    char packet[NODE_RPC_PACKET_MAX + 1];
    ssize_t count = recv(fd, packet, NODE_RPC_PACKET_MAX, MSG_TRUNC);
    if (count <= 0 || count >= NODE_RPC_PACKET_MAX) return -EIO;
    json_tokener *tokener = json_tokener_new();
    if (!tokener) return -ENOMEM;
    enum json_tokener_error parse_error;
    *reply = json_tokener_parse_ex(tokener, packet, (int)count);
    parse_error = json_tokener_get_error(tokener);
    size_t consumed = json_tokener_get_parse_end(tokener);
    json_tokener_free(tokener);
    if (parse_error != json_tokener_success || consumed != (size_t)count ||
        !*reply || !json_object_is_type(*reply, json_type_object)) {
        if (*reply) json_object_put(*reply);
        *reply = NULL;
        return -EIO;
    }
    return nodes_broker_error(*reply);
}

// Allocate one command object; callers hand it to nodes_exchange.
static inline struct json_object *nodes_command(const char *name) {
    struct json_object *message = json_object_new_object();
    if (!message) return NULL;
    struct json_object *value = json_object_new_string(name);
    if (!value) {
        json_object_put(message);
        return NULL;
    }
    json_object_object_add(message, "command", value);
    return message;
}

// Read a nonnegative integer field without accepting JSON coercions.
static inline int nodes_integer_field(struct json_object *reply, const char *name,
                                      int64_t *value) {
    struct json_object *field;
    if (!json_object_object_get_ex(reply, name, &field) ||
        !json_object_is_type(field, json_type_int)) return -EIO;
    *value = json_object_get_int64(field);
    return *value >= 0 ? 0 : -EIO;
}

// Read a bounded nonnegative integer field.
static inline int nodes_bounded_integer_field(struct json_object *reply, const char *name,
                                              int64_t minimum, int64_t maximum,
                                              int64_t *value) {
    if (nodes_integer_field(reply, name, value)) return -EIO;
    return *value >= minimum && *value <= maximum ? 0 : -EIO;
}

// Encode binary content as lowercase hexadecimal without text conversion.
static inline void nodes_encode_hex(char *out, const unsigned char *data, size_t count) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < count; ++i) {
        out[2*i] = digits[data[i] >> 4];
        out[2*i+1] = digits[data[i] & 15];
    }
    out[2*count] = 0;
}

// Decode one lowercase hexadecimal nibble.
static inline int nodes_nibble(char input) {
    if (input >= '0' && input <= '9') return input - '0';
    if (input >= 'a' && input <= 'f') return input - 'a' + 10;
    return -1;
}

// Decode and validate one node snapshot reply.
static inline int nodes_decode_snapshot(struct json_object *reply,
                                        struct node_snapshot *file) {
    struct json_object *field;
    memset(file, 0, sizeof(*file));
    if (nodes_integer_field(reply, "generation", &file->generation) ||
        !json_object_object_get_ex(reply, "contents", &field) ||
        !json_object_is_type(field, json_type_string)) return -EIO;
    int length = json_object_get_string_len(field);
    const char *text = json_object_get_string(field);
    if (length < 0 || length % 2 || length > 2 * NODE_RPC_MAX_BYTES || !text ||
        strlen(text) != (size_t)length) return -EIO;
    file->size = (size_t)length / 2;
    for (size_t i = 0; i < file->size; ++i) {
        int high = nodes_nibble(text[i*2]);
        int low = nodes_nibble(text[i*2 + 1]);
        if (high < 0 || low < 0) return -EIO;
        file->bytes[i] = (unsigned char)(high * 16 + low);
    }
    return 0;
}

// Fetch one coherent committed node snapshot from the broker.
static inline int nodes_fetch(const char *endpoint, const char *name,
                              struct node_snapshot *file) {
    if (!file || !name) return -EINVAL;
    size_t name_length = strnlen(name, NODE_RPC_NAME_MAX + 1);
    if (!name_length || name_length > NODE_RPC_NAME_MAX) return -EINVAL;
    int fd = nodes_connect(endpoint);
    if (fd < 0) return fd;
    struct json_object *message = nodes_command("node_snapshot");
    if (!message) {
        close(fd);
        return -ENOMEM;
    }
    struct json_object *name_value = json_object_new_string(name);
    if (!name_value) {
        json_object_put(message);
        close(fd);
        return -ENOMEM;
    }
    json_object_object_add(message, "name", name_value);
    struct json_object *reply = NULL;
    int result = nodes_exchange(fd, message, &reply);
    if (!result) result = nodes_decode_snapshot(reply, file);
    if (reply) json_object_put(reply);
    close(fd);
    return result;
}

// Allocate and validate one list reply without trusting entry bounds.
static inline int nodes_decode_list(struct json_object *reply, struct node_list *list) {
    struct json_object *field;
    if (!json_object_object_get_ex(reply, "nodes", &field) ||
        !json_object_is_type(field, json_type_array)) return -EIO;
    size_t count = json_object_array_length(field);
    if (count > NODE_RPC_MAX_ENTRIES) return -EIO;
    struct node_summary *items = calloc(count ? count : 1, sizeof(*items));
    if (!items) return -ENOMEM;
    for (size_t index = 0; index < count; ++index) {
        struct json_object *entry = json_object_array_get_idx(field, index);
        if (!entry || !json_object_is_type(entry, json_type_object)) {
            free(items);
            return -EIO;
        }
        struct json_object *name_field;
        if (!json_object_object_get_ex(entry, "name", &name_field) ||
            !json_object_is_type(name_field, json_type_string)) {
            free(items);
            return -EIO;
        }
        int name_length = json_object_get_string_len(name_field);
        const char *name = json_object_get_string(name_field);
        if (name_length < 1 || name_length > NODE_RPC_NAME_MAX || !name ||
            strlen(name) != (size_t)name_length) {
            free(items);
            return -EIO;
        }
        int64_t generation = 0, length = 0;
        if (nodes_integer_field(entry, "generation", &generation) ||
            nodes_bounded_integer_field(entry, "length", 0, NODE_RPC_MAX_BYTES, &length)) {
            free(items);
            return -EIO;
        }
        memcpy(items[index].name, name, (size_t)name_length);
        items[index].name[name_length] = 0;
        items[index].generation = generation;
        items[index].length = length;
    }
    list->count = count;
    list->items = items;
    return 0;
}

// Fetch the current node names, generations and byte lengths.
static inline int nodes_list(const char *endpoint, struct node_list *list) {
    if (!list) return -EINVAL;
    memset(list, 0, sizeof(*list));
    int fd = nodes_connect(endpoint);
    if (fd < 0) return fd;
    struct json_object *message = nodes_command("node_list");
    if (!message) {
        close(fd);
        return -ENOMEM;
    }
    struct json_object *reply = NULL;
    int result = nodes_exchange(fd, message, &reply);
    if (!result) result = nodes_decode_list(reply, list);
    if (reply) json_object_put(reply);
    close(fd);
    return result;
}

// Release storage allocated by nodes_list.
static inline void nodes_list_free(struct node_list *list) {
    if (!list) return;
    free(list->items);
    list->items = NULL;
    list->count = 0;
}

// Send node_status or node_commit on one already-bound proposal.
static inline int nodes_request(int fd, const char *name, int64_t number,
                                struct json_object **reply) {
    struct json_object *message = nodes_command(name);
    if (!message) return -ENOMEM;
    struct json_object *value = json_object_new_int64(number);
    if (!value) {
        json_object_put(message);
        return -ENOMEM;
    }
    json_object_object_add(message, "request", value);
    return nodes_exchange(fd, message, reply);
}

// Read one boolean approval status, rejecting malformed replies.
static inline int nodes_approval_status(int fd, int64_t number) {
    struct json_object *reply = NULL;
    struct json_object *approved = NULL;
    int result = nodes_request(fd, "node_status", number, &reply);
    if (!result) {
        if (!json_object_object_get_ex(reply, "approved", &approved) ||
            !json_object_is_type(approved, json_type_boolean)) result = -EIO;
        else result = json_object_get_boolean(approved) ? 1 : 0;
    }
    if (reply) json_object_put(reply);
    return result;
}

// Poll until approval or broker denial within the 60-second lease horizon.
static inline int nodes_await_approval(int fd, int64_t number) {
    struct timespec start, now;
    if (clock_gettime(CLOCK_BOOTTIME, &start)) return -EIO;
    do {
        int result = nodes_approval_status(fd, number);
        if (result) return result > 0 ? 0 : result;
        nanosleep(&(struct timespec){.tv_nsec = 100000000}, NULL);
        if (clock_gettime(CLOCK_BOOTTIME, &now)) return -EIO;
    } while (now.tv_sec - start.tv_sec < 61);
    return -ETIMEDOUT;
}

// Commit once and report an uncertain transport outcome with its operation ID.
static inline int nodes_commit(int fd, int64_t number, const char *operation,
                               int64_t *generation) {
    struct json_object *reply = NULL;
    int64_t result_generation = -1;
    int result = nodes_request(fd, "node_commit", number, &reply);
    if (!result) result = nodes_integer_field(reply, "generation", &result_generation);
    if (reply) json_object_put(reply);
    if (result == -EIO)
        fprintf(stderr, "Node commit outcome unknown. Query receipt %s.\n", operation);
    if (!result) *generation = result_generation;
    return result;
}

// Return the broker token for one numeric node operation kind.
static inline const char *nodes_kind_name(int kind) {
    switch (kind) {
        case 1: return "create";
        case 2: return "replace";
        case 3: return "append";
        case 4: return "truncate";
        case 5: return "rename";
        case 6: return "delete";
        default: return NULL;
    }
}

// Generate a random 32-hex-digit operation identifier.
static inline int nodes_operation_id(char output[33]) {
    unsigned char id[16];
    if (getrandom(id, sizeof(id), 0) != (ssize_t)sizeof(id)) return -EIO;
    nodes_encode_hex(output, id, sizeof(id));
    return 0;
}

// Build one node_propose packet for the selected kind and fields.
static inline struct json_object *nodes_proposal_packet(
    int kind, const char *operation, const char *source, const char *target,
    int64_t expected, size_t length, const unsigned char *contents, size_t count) {
    const char *kind_name = nodes_kind_name(kind);
    if (!kind_name || !operation || !source || count > NODE_RPC_MAX_BYTES ||
        length > NODE_RPC_MAX_BYTES || (count && !contents)) return NULL;
    struct json_object *message = nodes_command("node_propose");
    if (!message) return NULL;
    json_object_object_add(message, "kind", json_object_new_string(kind_name));
    json_object_object_add(message, "operation", json_object_new_string(operation));
    json_object_object_add(message, "source", json_object_new_string(source));
    json_object_object_add(message, "expected", json_object_new_int64(expected));
    if (kind == 5) {
        if (!target) {
            json_object_put(message);
            return NULL;
        }
        json_object_object_add(message, "target", json_object_new_string(target));
    } else if (kind == 4) {
        json_object_object_add(message, "length", json_object_new_int64((int64_t)length));
    } else if (kind != 6) {
        char encoded[2 * NODE_RPC_MAX_BYTES + 1];
        nodes_encode_hex(encoded, contents, count);
        json_object_object_add(message, "contents", json_object_new_string(encoded));
    }
    return message;
}

// Submit one node mutation through proposal, approval wait and durable commit.
static inline int nodes_submit(const char *endpoint, int kind, const char *source,
                               const char *target, int64_t expected, size_t length,
                               const unsigned char *contents, size_t count,
                               int64_t *generation) {
    if (!endpoint || !source || strlen(source) > NODE_RPC_NAME_MAX) return -EINVAL;
    if (target && strlen(target) > NODE_RPC_NAME_MAX) return -EINVAL;
    char operation[33];
    int result = nodes_operation_id(operation);
    if (result) return result;
    struct json_object *message = nodes_proposal_packet(
        kind, operation, source, target, expected, length, contents, count);
    if (!message) return -EINVAL;
    int fd = nodes_connect(endpoint);
    if (fd < 0) {
        json_object_put(message);
        return fd;
    }
    struct json_object *reply = NULL;
    int64_t number = 0;
    int64_t committed = -1;
    result = nodes_exchange(fd, message, &reply);
    if (!result) result = nodes_integer_field(reply, "request", &number);
    if (reply) json_object_put(reply);
    if (!result) result = nodes_await_approval(fd, number);
    if (!result) result = nodes_commit(fd, number, operation, &committed);
    close(fd);
    if (!result) {
        int64_t want = 0;
        if (kind == 1) want = 1;
        else if (kind != 6) {
            if (expected >= INT64_MAX) result = -EIO;
            else want = expected + 1;
        }
        if (!result && committed != want) {
            fprintf(stderr, "Unexpected node commit generation %" PRId64
                            " (expected %" PRId64 ").\n", committed, want);
            result = -EIO;
        }
        if (!result && generation) *generation = committed;
    }
    return result;
}

// Expose the exact node mutation helpers used by the mount and tests.
static inline int nodes_create(const char *endpoint, const char *name,
                               int64_t *generation) {
    return nodes_submit(endpoint, 1, name, NULL, 0, 0, NULL, 0, generation);
}

static inline int nodes_replace(const char *endpoint, const char *name,
                                int64_t expected, const unsigned char *contents,
                                size_t count, int64_t *generation) {
    return nodes_submit(endpoint, 2, name, NULL, expected, 0, contents, count, generation);
}

static inline int nodes_append(const char *endpoint, const char *name,
                               int64_t expected, const unsigned char *contents,
                               size_t count, int64_t *generation) {
    return nodes_submit(endpoint, 3, name, NULL, expected, 0, contents, count, generation);
}

static inline int nodes_truncate(const char *endpoint, const char *name,
                                 int64_t expected, size_t length,
                                 int64_t *generation) {
    return nodes_submit(endpoint, 4, name, NULL, expected, length, NULL, 0, generation);
}

static inline int nodes_rename(const char *endpoint, const char *old_name,
                               const char *new_name, int64_t expected,
                               int64_t *generation) {
    return nodes_submit(endpoint, 5, old_name, new_name, expected, 0, NULL, 0, generation);
}

static inline int nodes_delete(const char *endpoint, const char *name,
                               int64_t expected, int64_t *generation) {
    return nodes_submit(endpoint, 6, name, NULL, expected, 0, NULL, 0, generation);
}

#endif
