// SPDX-License-Identifier: GPL-2.0-only
#include "nodes_rpc.h"

struct native_handle {
    size_t inode;
    struct node_snapshot data;
    int64_t revision;
    int writable;
    int dirty;
    int failed;
    char name[NODE_RPC_NAME_MAX + 1];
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
static int native_fetch(const char *name, struct native_handle *handle) {
    struct json_object *request = nodes_command("graph_snapshot");
    if (!request) return -ENOMEM;
    json_object_object_add(request, "name", json_object_new_string(name));
    int fd = nodes_connect(native_endpoint);
    if (fd < 0) {
        json_object_put(request);
        return fd;
    }
    struct json_object *reply = NULL;
    int result = nodes_exchange(fd, request, &reply);
    if (!result) result = nodes_decode_snapshot(reply, &handle->data);
    if (!result) result = nodes_integer_field(reply, "revision", &handle->revision);
    json_object_put(reply);
    close(fd);
    return result;
}

// Commit a whole private snapshot against the pinned generation and revision.
static int native_commit(const char *name, struct native_handle *handle) {
    char operation[33];
    int result = nodes_operation_id(operation);
    if (result) return result;
    struct json_object *request = nodes_proposal_packet(
        2, operation, name, NULL, handle->data.generation, 0,
        handle->data.bytes, handle->data.size
    );
    if (!request) return -ENOMEM;
    json_object_object_add(request, "command", json_object_new_string("graph_replace"));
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
