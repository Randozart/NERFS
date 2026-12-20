// SPDX-License-Identifier: GPL-2.0-only
#include "nodes_rpc.h"

struct native_handle {
    size_t inode;
    struct node_snapshot data;
    int64_t revision;
    int64_t identity;
    int writable;
    int dirty;
    int failed;
};

static const char *native_endpoint;

// Submit one atomic namespace operation to the native transaction host.
static int native_namespace(int kind, const char *name, const char *target,
                            int no_replace, struct native_handle *handle) {
    char operation[33];
    int result = nodes_operation_id(operation);
    if (result) return result;
    struct json_object *request = nodes_command("graph_namespace");
    if (!request) return -ENOMEM;
    json_object_object_add(request, "operation", json_object_new_string(operation));
    json_object_object_add(request, "kind", json_object_new_int(kind));
    json_object_object_add(request, "source", json_object_new_string(name));
    json_object_object_add(request, "target", target ? json_object_new_string(target) : NULL);
    json_object_object_add(request, "no_replace", json_object_new_boolean(no_replace));
    int fd = nodes_connect(native_endpoint);
    if (fd < 0) {
        json_object_put(request);
        return fd;
    }
    struct json_object *reply = NULL;
    result = nodes_exchange(fd, request, &reply);
    if (!result && handle) {
        result = nodes_integer_field(reply, "generation", &handle->data.generation);
        if (!result) result = nodes_integer_field(reply, "revision", &handle->revision);
    }
    if (result == -EIO)
        fprintf(stderr, "Native graph namespace outcome unknown. Query receipt %s.\n", operation);
    json_object_put(reply);
    close(fd);
    return result;
}

// Fetch the bytes and revision from one storage snapshot.
static int native_exchange(struct json_object *request, struct json_object **reply) {
    int fd = nodes_connect(native_endpoint);
    if (fd < 0) {
        json_object_put(request);
        return fd;
    }
    int result = nodes_exchange(fd, request, reply);
    close(fd);
    return result;
}

// Fetch one snapshot by name and pin the native object's identity.
static int native_open(const char *name, struct native_handle *handle, int created) {
    struct json_object *request = nodes_command("tree_open");
    if (!request) return -ENOMEM;
    json_object_object_add(request, "name", json_object_new_string(name));
    if (created)
        json_object_object_add(request, "revision", json_object_new_int64(handle->revision));
    struct json_object *reply = NULL;
    int result = native_exchange(request, &reply);
    if (!result) result = nodes_decode_snapshot(reply, &handle->data);
    if (!result) result = nodes_integer_field(reply, "identity", &handle->identity);
    if (!result) result = nodes_integer_field(reply, "revision", &handle->revision);
    json_object_put(reply);
    return result;
}

// Read the kind and byte length without allocating a stable identity.
static int native_stat(const char *name, int *directory, size_t *length) {
    struct json_object *request = nodes_command("tree_stat");
    if (!request) return -ENOMEM;
    json_object_object_add(request, "name", json_object_new_string(name));
    struct json_object *reply = NULL, *field;
    int64_t bytes = 0;
    int result = native_exchange(request, &reply);
    if (!result && (!json_object_object_get_ex(reply, "directory", &field) ||
                    !json_object_is_type(field, json_type_boolean))) result = -EIO;
    if (!result) {
        *directory = json_object_get_boolean(field);
        result = nodes_bounded_integer_field(reply, "length", 0, NODE_RPC_MAX_BYTES, &bytes);
        *length = bytes;
    }
    json_object_put(reply);
    return result;
}

// Fetch one bounded, immutable directory stream.
static int native_list(const char *name, struct node_list *list) {
    struct json_object *request = nodes_command("tree_list");
    if (!request) return -ENOMEM;
    json_object_object_add(request, "name", json_object_new_string(name));
    struct json_object *reply = NULL;
    int result = native_exchange(request, &reply);
    if (!result) result = nodes_decode_list(reply, list);
    json_object_put(reply);
    return result;
}

// Commit a whole private snapshot against the pinned generation and revision.
static int native_commit(struct native_handle *handle) {
    char operation[33];
    int result = nodes_operation_id(operation);
    if (result) return result;
    struct json_object *request = nodes_command("tree_commit");
    if (!request) return -ENOMEM;
    char contents[2 * NODE_RPC_MAX_BYTES + 1];
    nodes_encode_hex(contents, handle->data.bytes, handle->data.size);
    json_object_object_add(request, "contents", json_object_new_string(contents));
    json_object_object_add(request, "operation", json_object_new_string(operation));
    json_object_object_add(request, "identity", json_object_new_int64(handle->identity));
    json_object_object_add(request, "revision", json_object_new_int64(handle->revision));
    int fd = nodes_connect(native_endpoint);
    if (fd < 0) {
        json_object_put(request);
        return fd;
    }
    struct json_object *reply = NULL;
    result = nodes_exchange(fd, request, &reply);
    if (!result) result = nodes_integer_field(reply, "generation", &handle->data.generation);
    if (!result) result = nodes_integer_field(reply, "revision", &handle->revision);
    if (result == -EIO)
        fprintf(stderr, "Native graph commit outcome unknown. Query receipt %s.\n", operation);
    json_object_put(reply);
    close(fd);
    return result;
}

// Grow a private file buffer with zero-filled holes.
static void native_resize(struct native_handle *handle, size_t length) {
    if (length > handle->data.size)
        memset(handle->data.bytes + handle->data.size, 0, length - handle->data.size);
    handle->data.size = length;
    handle->dirty = 1;
}
