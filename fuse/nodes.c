// SPDX-License-Identifier: GPL-2.0-only
// Multi-file synthetic node namespace backed by the broker node protocol.
#define FUSE_USE_VERSION 31
#include <errno.h>
#include <fcntl.h>
#include <fuse.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "nodes_rpc.h"

struct node_handle {
    pthread_mutex_t lock;
    char name[NODE_RPC_NAME_MAX + 1];
    struct node_snapshot file;
    int writable, dirty, failed;
};

static const char *client_endpoint;

// Recover the per-open buffer associated with a kernel handle.
static struct node_handle *handle_of(struct fuse_file_info *fi) {
    return (struct node_handle *)(uintptr_t)fi->fh;
}

// Validate strict UTF-8 and count no more than 64 scalars for one node name.
static int node_name_ok(const char *name) {
    if (!name) return 0;
    size_t length = strlen(name);
    if (length < 1 || length > NODE_RPC_NAME_MAX) return 0;
    if ((length == 1 && name[0] == '.') ||
        (length == 2 && name[0] == '.' && name[1] == '.')) return 0;
    size_t index = 0;
    size_t count = 0;
    while (index < length) {
        unsigned char first = (unsigned char)name[index];
        if (first < 0x20 || first == 0x7f || first == '/' || first == '\\') return 0;
        size_t extra = 0;
        uint32_t scalar = 0;
        if (first < 0x80) {
            scalar = first;
        } else if (first >= 0xc2 && first <= 0xdf) {
            extra = 1;
            scalar = first & 0x1f;
        } else if (first >= 0xe0 && first <= 0xef) {
            extra = 2;
            scalar = first & 0x0f;
        } else if (first >= 0xf0 && first <= 0xf4) {
            extra = 3;
            scalar = first & 0x07;
        } else {
            return 0;
        }
        if (extra > length - index - 1) return 0;
        for (size_t offset = 1; offset <= extra; ++offset) {
            unsigned char next = (unsigned char)name[index + offset];
            if ((next & 0xc0) != 0x80) return 0;
            scalar = (scalar << 6) | (next & 0x3f);
        }
        if ((extra == 1 && scalar < 0x80) ||
            (extra == 2 && scalar < 0x800) ||
            (extra == 3 && (scalar < 0x10000 || scalar > 0x10ffff)) ||
            (scalar >= 0xd800 && scalar <= 0xdfff)) return 0;
        if (++count > 64) return 0;
        index += extra + 1;
    }
    return count >= 1;
}

// Resolve one exact '/NAME' path without permitting nested components.
static int path_name(const char *path, const char **name) {
    if (!path || path[0] != '/' || path[1] == '\0') return -EINVAL;
    if (strchr(path + 1, '/') || !node_name_ok(path + 1)) return -EINVAL;
    *name = path + 1;
    return 0;
}

// Clear cache retention and request atomic O_TRUNC negotiation.
static void *initialize_mount(struct fuse_conn_info *connection, struct fuse_config *config) {
    config->entry_timeout = config->attr_timeout = config->negative_timeout = 0;
    config->kernel_cache = 0;
    connection->want |= connection->capable & FUSE_CAP_ATOMIC_O_TRUNC;
    return NULL;
}

// Report the root directory or one node's committed/private size.
static int attributes(const char *path, struct stat *st, struct fuse_file_info *fi) {
    memset(st, 0, sizeof(*st));
    st->st_uid = getuid();
    st->st_gid = getgid();
    if (path && !strcmp(path, "/")) {
        // default_permissions checks directory write access before create,
        // unlink and rename reach their brokered callbacks.
        st->st_mode = S_IFDIR | 0700;
        st->st_nlink = 2;
        return 0;
    }
    const char *name = NULL;
    if (path_name(path, &name)) return -ENOENT;
    st->st_mode = S_IFREG | 0600;
    st->st_nlink = 1;
    if (fi) {
        struct node_handle *handle = handle_of(fi);
        int check = nodes_check_read(client_endpoint, handle->name);
        if (check) return check;
        pthread_mutex_lock(&handle->lock);
        st->st_size = (off_t)handle->file.size;
        pthread_mutex_unlock(&handle->lock);
        return 0;
    }
    struct node_snapshot snapshot;
    int result = nodes_fetch(client_endpoint, name, &snapshot);
    if (!result) st->st_size = (off_t)snapshot.size;
    return result;
}

// Enumerate the current nodes dynamically, hiding malformed broker replies.
static int entries(const char *path, void *buf, fuse_fill_dir_t fill, off_t off,
                   struct fuse_file_info *fi, enum fuse_readdir_flags flags) {
    (void)off;
    (void)fi;
    (void)flags;
    if (!path || strcmp(path, "/")) return -ENOTDIR;
    fill(buf, ".", NULL, 0, 0);
    fill(buf, "..", NULL, 0, 0);
    struct node_list list;
    int result = nodes_list(client_endpoint, &list);
    if (result) return result;
    for (size_t index = 0; index < list.count; ++index) {
        if (!node_name_ok(list.items[index].name)) {
            nodes_list_free(&list);
            return -EIO;
        }
        if (fill(buf, list.items[index].name, NULL, 0, 0)) break;
    }
    nodes_list_free(&list);
    return 0;
}

// Capture one committed node snapshot and private writable state.
static int open_node(const char *path, struct fuse_file_info *fi) {
    if (path && !strcmp(path, "/")) return -EISDIR;
    const char *name = NULL;
    if (path_name(path, &name)) return -ENOENT;
    if (fi->flags & O_APPEND) return -EOPNOTSUPP;
    if (fi->flags & O_DIRECTORY) return -ENOTDIR;
    if ((fi->flags & O_CREAT) && (fi->flags & O_EXCL)) return -EEXIST;
    struct node_handle *handle = calloc(1, sizeof(*handle));
    if (!handle) return -ENOMEM;
    strcpy(handle->name, name);
    int result = pthread_mutex_init(&handle->lock, NULL);
    if (result) {
        free(handle);
        return -result;
    }
    result = nodes_fetch(client_endpoint, name, &handle->file);
    if (result) {
        pthread_mutex_destroy(&handle->lock);
        free(handle);
        return result;
    }
    handle->writable = (fi->flags & O_ACCMODE) != O_RDONLY;
    if (handle->writable && (fi->flags & O_TRUNC)) {
        handle->file.size = 0;
        handle->dirty = 1;
    }
    fi->fh = (uintptr_t)handle;
    fi->direct_io = 1;
    return 0;
}

// Create an empty node through broker approval, rejecting unsupported flags.
static int create_node(const char *path, mode_t mode, struct fuse_file_info *fi) {
    (void)mode;
    if (path && !strcmp(path, "/")) return -EISDIR;
    const char *name = NULL;
    if (path_name(path, &name)) return -EINVAL;
    if (fi->flags & O_APPEND) return -EOPNOTSUPP;
    if (fi->flags & O_DIRECTORY) return -EISDIR;
    struct node_handle *handle = calloc(1, sizeof(*handle));
    if (!handle) return -ENOMEM;
    strcpy(handle->name, name);
    int result = pthread_mutex_init(&handle->lock, NULL);
    if (result) {
        free(handle);
        return -result;
    }
    int64_t generation = 0;
    result = nodes_create(client_endpoint, name, &generation);
    if (result) {
        pthread_mutex_destroy(&handle->lock);
        free(handle);
        return result == -ESTALE ? -EEXIST : result;
    }
    handle->file.generation = generation;
    handle->file.size = 0;
    handle->writable = 1;
    fi->fh = (uintptr_t)handle;
    fi->direct_io = 1;
    return 0;
}

// Copy only the requested region of this handle's private snapshot.
static int read_node(const char *path, char *out, size_t count, off_t offset,
                     struct fuse_file_info *fi) {
    (void)path;
    if (offset < 0) return -EINVAL;
    struct node_handle *handle = handle_of(fi);
    int check = nodes_check_read(client_endpoint, handle->name);
    if (check) return check;
    pthread_mutex_lock(&handle->lock);
    size_t available = (uint64_t)offset < handle->file.size
        ? handle->file.size - (size_t)offset : 0;
    if (count > available) count = available;
    if (count) memcpy(out, handle->file.bytes + offset, count);
    pthread_mutex_unlock(&handle->lock);
    return (int)count;
}

// A failed handle cannot be reused for another commit attempt.
static int writable(struct node_handle *handle) {
    if (!handle->writable) return -EBADF;
    return handle->failed;
}

// Extend private data with zero-filled holes and mark it dirty.
static void resize_node(struct node_handle *handle, size_t length) {
    size_t before = handle->file.size;
    if (length > before) memset(handle->file.bytes + before, 0, length - before);
    handle->file.size = length;
    handle->dirty = 1;
}

// Stage a bounded positioned write and defer durability until fsync.
static int write_node(const char *path, const char *input, size_t count, off_t offset,
                      struct fuse_file_info *fi) {
    (void)path;
    if (offset < 0 || offset > NODE_RPC_MAX_BYTES ||
        count > NODE_RPC_MAX_BYTES - (size_t)offset) return -EFBIG;
    struct node_handle *handle = handle_of(fi);
    pthread_mutex_lock(&handle->lock);
    int result = writable(handle);
    if (!result && count) {
        size_t end = (size_t)offset + count;
        if (end > handle->file.size) resize_node(handle, end);
        memcpy(handle->file.bytes + offset, input, count);
        handle->dirty = 1;
    }
    pthread_mutex_unlock(&handle->lock);
    return result ? result : (int)count;
}

// Accept truncation only on an already-open writable node handle.
static int truncate_node(const char *path, off_t length, struct fuse_file_info *fi) {
    if (path && !strcmp(path, "/")) return -EISDIR;
    const char *name = NULL;
    if (path_name(path, &name)) return -ENOENT;
    if (!fi) return -EOPNOTSUPP;
    if (length < 0 || length > NODE_RPC_MAX_BYTES) return -EFBIG;
    struct node_handle *handle = handle_of(fi);
    pthread_mutex_lock(&handle->lock);
    int result = writable(handle);
    if (!result) resize_node(handle, (size_t)length);
    pthread_mutex_unlock(&handle->lock);
    return result;
}

// Complete a dirty node only after the broker returns a durable generation.
static int sync_node(const char *path, int datasync, struct fuse_file_info *fi) {
    (void)path;
    (void)datasync;
    struct node_handle *handle = handle_of(fi);
    pthread_mutex_lock(&handle->lock);
    if (handle->dirty && !handle->failed) {
        int64_t generation = 0;
        int result = nodes_replace(
            client_endpoint, handle->name, handle->file.generation,
            handle->file.bytes, handle->file.size, &generation);
        if (result) handle->failed = result;
        else {
            handle->file.generation = generation;
            handle->dirty = 0;
        }
    }
    int result = handle->failed;
    pthread_mutex_unlock(&handle->lock);
    return result;
}

// Closing dirty data reports failure and never starts a commit.
static int flush_node(const char *path, struct fuse_file_info *fi) {
    (void)path;
    struct node_handle *handle = handle_of(fi);
    pthread_mutex_lock(&handle->lock);
    int result = handle->failed ? handle->failed : handle->dirty ? -EIO : 0;
    pthread_mutex_unlock(&handle->lock);
    return result;
}

// Drop the private snapshot after the last reference closes.
static int release_node(const char *path, struct fuse_file_info *fi) {
    (void)path;
    struct node_handle *handle = handle_of(fi);
    pthread_mutex_destroy(&handle->lock);
    free(handle);
    return 0;
}

// Delete one existing node at its current committed generation.
static int unlink_node(const char *path) {
    if (path && !strcmp(path, "/")) return -EISDIR;
    const char *name = NULL;
    if (path_name(path, &name)) return -ENOENT;
    struct node_snapshot snapshot;
    int result = nodes_fetch(client_endpoint, name, &snapshot);
    if (result) return result;
    int64_t generation = 0;
    result = nodes_delete(client_endpoint, name, snapshot.generation, &generation);
    return result;
}

// Rename one existing node without overwriting a destination.
static int rename_node(const char *from, const char *to, unsigned int flags) {
    if (flags) return -EOPNOTSUPP;
    if ((from && !strcmp(from, "/")) || (to && !strcmp(to, "/"))) return -EISDIR;
    const char *old_name = NULL;
    const char *new_name = NULL;
    if (path_name(from, &old_name) || path_name(to, &new_name)) return -EINVAL;
    struct node_snapshot snapshot;
    int result = nodes_fetch(client_endpoint, old_name, &snapshot);
    if (result) return result;
    if (!strcmp(old_name, new_name)) return 0;
    int64_t generation = 0;
    result = nodes_rename(
        client_endpoint, old_name, new_name, snapshot.generation, &generation);
    return result;
}

// Expose the selected broker socket as one flat directory of node files.
int main(int argc, char **argv) {
    if (argc != 3 || !argv[2][0] || argv[2][0] == '-') {
        fprintf(stderr, "Usage: nerfs-nodes-mount CLIENT_SOCKET MOUNTPOINT\n");
        return 2;
    }
    client_endpoint = argv[1];
    struct node_list list;
    if (nodes_list(client_endpoint, &list)) {
        fputs("Unable to list the broker nodes.\n", stderr);
        return 1;
    }
    nodes_list_free(&list);
    const struct fuse_operations ops = {
        .init = initialize_mount, .getattr = attributes, .readdir = entries,
        .open = open_node, .create = create_node, .read = read_node,
        .write = write_node, .truncate = truncate_node, .fsync = sync_node,
        .flush = flush_node, .release = release_node, .unlink = unlink_node,
        .rename = rename_node,
    };
    char *args[] = {
        argv[0], "-f", "-o", "nosuid,nodev,noexec,default_permissions", argv[2], NULL
    };
    return fuse_main(5, args, &ops, NULL);
}
