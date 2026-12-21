// SPDX-License-Identifier: GPL-2.0-only
#define FUSE_USE_VERSION 31
#include <errno.h>
#include <fcntl.h>
#include <fuse.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/fs.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "projection_native.h"

#define MAX_NODES 256
#define MAX_MANIFEST (1024 * 1024)

typedef int64_t (*manifest_entry)(int64_t, int64_t, int64_t, int64_t, int64_t);
typedef int64_t (*rule_entry)(int64_t, int64_t, int64_t);
extern int64_t projection_manifest(int64_t *state, int64_t input, manifest_entry emit);
extern int64_t projection_rules(int64_t *state, int64_t input, rule_entry emit);
extern int64_t projection_edge(int64_t inode, int64_t parent, int64_t directory);
extern int64_t projection_listed(int64_t inode, int64_t parent, int64_t directory, int64_t offset);
extern int64_t projection_read(int64_t length, int64_t offset, int64_t requested);
extern int64_t projection_observed(int64_t mask, int64_t operation);
extern int64_t projection_matches(int64_t operation, int64_t expected, int64_t inode,
                                  int64_t target, int64_t result, int64_t outcome);

enum node_kind { DIRECTORY, FILE_NODE, PORTAL, NATIVE, NATIVE_DIR };

struct node {
    const char *path;
    const char *name;
    const char *content;
    size_t length;
    size_t parent;
    enum node_kind kind;
};

static struct node nodes[MAX_NODES] = {{.path = "/", .name = "/"}};
static size_t count = 1;
static char strings[MAX_MANIFEST + 2 * MAX_NODES];
static size_t strings_used;
static char targets[MAX_NODES][4096];
static size_t native_directory;

// Both directory kinds have ordinary Linux parent semantics.
static int is_directory(enum node_kind kind) {
    return kind == DIRECTORY || kind == NATIVE_DIR;
}

enum operation { RESOLVE = 1, LIST = 2, OPEN = 4, READ = 8, FOLLOW = 16 };
static int event_fd = -1;
static int event_mask;
static uint64_t event_sequence;
static uint64_t event_drops;
static struct reaction_rule {
    int operation;
    int target;
    int outcome;
} rules[64];
static size_t rule_count;

// Deliver one atomic record while preserving the original callback outcome.
static void emit_event(enum operation operation, size_t inode, int result, size_t rule) {
    ++event_sequence;
    char record[256];
    int bytes = snprintf(record, sizeof(record),
        "{\"version\":1,\"sequence\":%" PRIu64 ",\"operation\":%d,"
        "\"inode\":%zu,\"result\":%d,\"dropped\":%" PRIu64 ",\"rule\":%zu}\n",
        event_sequence, operation, inode, result, event_drops, rule);
    if (bytes < 0 || (size_t)bytes >= sizeof(record) ||
        write(event_fd, record, (size_t)bytes) != bytes) ++event_drops;
}

// Evaluate every configured rule in declaration order on the callback thread.
static int observed(enum operation operation, size_t inode, int result) {
    if (event_fd < 0) return result;
    if (projection_observed(event_mask, operation)) emit_event(operation, inode, result, 0);
    for (size_t i = 0; i < rule_count; ++i) {
        const struct reaction_rule *rule = &rules[i];
        if (projection_matches(operation, rule->operation, inode, rule->target, result, rule->outcome))
            emit_event(operation, inode, result, i + 1);
    }
    return result;
}

// Validate an inherited write end before enabling nonblocking delivery.
static int configure_events(const char *descriptor, const char *mask) {
    char *end;
    long fd = strtol(descriptor, &end, 10);
    if (!descriptor[0] || *end || fd < 3 || fd > INT_MAX) return -1;
    long selected = 0;
    if (mask) {
        selected = strtol(mask, &end, 10);
        if (!mask[0] || *end || selected < 1 || selected > 31) return -1;
    }
    struct stat status;
    if (fstat((int)fd, &status) || !S_ISFIFO(status.st_mode)) return -1;
    int flags = fcntl((int)fd, F_GETFL);
    if (flags < 0 || (flags & O_ACCMODE) != O_WRONLY) return -1;
    if (fcntl((int)fd, F_SETFL, flags | O_NONBLOCK) < 0 ||
        fcntl((int)fd, F_SETFD, FD_CLOEXEC) < 0 ||
        signal(SIGPIPE, SIG_IGN) == SIG_ERR) return -1;
    event_fd = (int)fd;
    event_mask = (int)selected;
    return 0;
}

// Inode numbers are manifest positions plus one. Zero represents no match.
static size_t lookup(const char *path) {
    for (size_t i = 0; i < count; ++i)
        if (!strcmp(nodes[i].path, path)) return i + 1;
    return 0;
}

// Bind an exact rule to its immutable projected identity. Wildcards include missing names.
static int64_t add_rule(int64_t operation, int64_t path_address, int64_t outcome) {
    const char *path = (const char *)(intptr_t)path_address;
    int target = !strcmp(path, "*") ? -1 : (int)lookup(path);
    if (!target || rule_count >= sizeof(rules) / sizeof(*rules)) return -1;
    rules[rule_count++] = (struct reaction_rule){operation, target, outcome};
    return 0;
}

// Parse only after the referenced projection has been fully validated.
static int parse_rules(const char *text) {
    int64_t state = 0;
    return projection_rules(&state, (intptr_t)text, add_rule) ? -1 : 0;
}

// Copy a validated Briev string into process-lifetime projection storage.
static const char *keep_string(const char *text, size_t length) {
    char *copy = strings + strings_used;
    memcpy(copy, text, length);
    copy[length] = 0;
    strings_used += length + 1;
    return copy;
}

// Bind a declared entry to a previously admitted directory.
static int64_t add_node(int64_t path_address, int64_t path_size,
                        int64_t text_address, int64_t text_size, int64_t kind) {
    const char *path = (const char *)(intptr_t)path_address;
    const char *text = (const char *)(intptr_t)text_address;
    size_t path_length = path_size;
    size_t text_length = text_size;
    if (((kind == NATIVE || kind == NATIVE_DIR) && !native_endpoint) ||
        (kind == NATIVE_DIR && native_directory) || lookup(path)) return -1;
    if (count >= MAX_NODES || text_length > MAX_MANIFEST ||
        path_length + text_length + 2 > sizeof(strings) - strings_used) return -1;

    const char *separator = strrchr(path, '/');
    char parent_path[4096];
    size_t parent_length = (size_t)(separator - path);
    if (!parent_length) parent_path[parent_length++] = '/';
    else memcpy(parent_path, path, parent_length);
    parent_path[parent_length] = 0;
    size_t parent = lookup(parent_path);
    if (!parent || !projection_edge(count + 1, parent, nodes[parent - 1].kind == DIRECTORY))
        return -1;
    size_t name_offset = (size_t)(separator + 1 - path);
    path = keep_string(path, path_length);
    nodes[count++] = (struct node){
        .path = path, .name = path + name_offset,
        .parent = parent, .length = text_length, .kind = kind,
        .content = text ? keep_string(text, text_length) : NULL
    };
    if (kind == NATIVE_DIR) native_directory = count;
    return 0;
}

// Render the declared destination relative to the portal's containing directory.
static int render_portal(size_t index) {
    struct node *node = &nodes[index];
    if (!lookup(node->content)) return -1;
    char *target = targets[index];
    size_t length = 0;
    for (size_t parent = node->parent; parent > 1; parent = nodes[parent - 1].parent) {
        memcpy(target + length, "../", 3);
        length += 3;
    }
    size_t suffix = node->length - 1;
    if (!suffix) {
        if (length) --length;
        else target[length++] = '.';
    } else {
        if (length + suffix >= sizeof(targets[index])) return -1;
        memcpy(target + length, node->content + 1, suffix);
        length += suffix;
    }
    target[length] = 0;
    node->content = target;
    node->length = length;
    return 0;
}

// Invoke the Briev export with its per-call state and synchronous entry callback.
static int parse_manifest(const char *text) {
    int64_t state = 0;
    size_t first = count;
    if (projection_manifest(&state, (intptr_t)text, add_node)) return -1;
    for (size_t i = first; i < count; ++i)
        if (nodes[i].kind == PORTAL && render_portal(i)) return -1;
    return 0;
}

// Read bounded input and let the Briev parser decode the manifest.
static int load_configuration(const char *name, int (*parse)(const char *)) {
    static char buffer[MAX_MANIFEST + 1];
    FILE *file = fopen(name, "rb");
    if (!file) return -1;
    size_t size = fread(buffer, 1, sizeof(buffer), file);
    int invalid = ferror(file) || size > MAX_MANIFEST || memchr(buffer, 0, size);
    fclose(file);
    if (invalid) return -1;
    buffer[size] = 0;
    return parse(buffer);
}

// Supply stable, consistent Linux metadata for each projected inode.
static void metadata(size_t inode, struct stat *st) {
    const struct node *node = &nodes[inode - 1];
    *st = (struct stat){
        .st_ino = inode, .st_mode = is_directory(node->kind) ?
                     S_IFDIR | (node->kind == NATIVE_DIR ? 0700 : 0555) :
                     node->kind == PORTAL ? S_IFLNK | 0777 :
                     S_IFREG | (node->kind == NATIVE ? 0600 : 0444),
        .st_nlink = is_directory(node->kind) ? 2 : 1, .st_uid = getuid(), .st_gid = getgid(),
        .st_size = (off_t)node->length, .st_blksize = 4096,
        .st_blocks = (blkcnt_t)((node->length + 511) / 512)
    };
    if (node->kind == DIRECTORY)
        for (size_t i = inode; i < count; ++i)
            if (nodes[i].parent == inode && is_directory(nodes[i].kind)) ++st->st_nlink;
}

// Only paths below the declared native directory have mutable names.
static const char *mutable_name(const char *path) {
    if (!native_directory || !path) return NULL;
    const char *directory = nodes[native_directory - 1].path;
    size_t length = strlen(directory);
    if (strncmp(path, directory, length) || path[length] != '/') return NULL;
    const char *name = path + length + 1;
    if (!*name || strlen(name) >= 4096) return NULL;
    return name;
}

// Dynamic entries let FUSE assign inode numbers independently of fixture IDs.
static void native_metadata(struct stat *st, size_t length) {
    *st = (struct stat){.st_mode = S_IFREG | 0600, .st_nlink = 1,
        .st_uid = getuid(), .st_gid = getgid(), .st_size = length,
        .st_blksize = 4096, .st_blocks = (length + 511) / 512};
}

// Supply ordinary directory metadata for a dynamic directory.
static void native_directory_metadata(struct stat *st) {
    native_metadata(st, 0);
    st->st_mode = S_IFDIR | 0700;
    st->st_nlink = 2;
}

// Ordinary immutable handles are small inode numbers; native handles own snapshots.
static struct native_handle *native_of(struct fuse_file_info *fi) {
    return fi && fi->fh > MAX_NODES && !(fi->fh & 1)
        ? (struct native_handle *)(uintptr_t)fi->fh : NULL;
}

// Resolve a pathname to metadata, including negative lookup outcomes.
static int attributes(const char *path, struct stat *st, struct fuse_file_info *fi) {
    struct native_handle *handle = native_of(fi);
    size_t inode = handle ? handle->inode : path ? lookup(path) : 0;
    if (!path && fi && fi->fh <= MAX_NODES) inode = fi->fh;
    if (!path && fi && fi->fh > MAX_NODES && !handle) {
        native_directory_metadata(st);
        return observed(RESOLVE, 0, 0);
    }
    if (!inode) {
        if (handle) {
            native_metadata(st, handle->data.size);
            return observed(RESOLVE, 0, 0);
        }
        const char *name = mutable_name(path);
        if (!name) return observed(RESOLVE, 0, -ENOENT);
        size_t length;
        int directory;
        int result = native_stat(name, &directory, &length);
        if (result) return observed(RESOLVE, 0, result);
        if (directory) native_directory_metadata(st);
        else native_metadata(st, length);
        return observed(RESOLVE, 0, 0);
    }
    metadata(inode, st);
    if (nodes[inode - 1].kind == NATIVE) {
        if (!handle) {
            size_t length;
            int directory;
            int result = native_stat(nodes[inode - 1].content, &directory, &length);
            if (result) return observed(RESOLVE, inode, result);
            if (directory) return observed(RESOLVE, inode, -EISDIR);
            st->st_size = length;
        } else st->st_size = handle->data.size;
        st->st_blocks = (st->st_size + 511) / 512;
    }
    return observed(RESOLVE, inode, 0);
}

// Pin one generation and byte buffer for the lifetime of a native open.
static int open_native(size_t inode, const char *name, struct fuse_file_info *fi, int create) {
    if (fi->flags & (O_APPEND | O_SYNC)) return -EOPNOTSUPP;
    struct native_handle *handle = calloc(1, sizeof(*handle));
    if (!handle) return -ENOMEM;
    int result = create ? native_namespace(1, name, NULL, 0, handle) : 0;
    if (!result) result = native_open(name, handle, create);
    if (result) {
        free(handle);
        return result;
    }
    handle->inode = inode;
    handle->writable = (fi->flags & O_ACCMODE) != O_RDONLY;
    if (handle->writable && (fi->flags & O_TRUNC)) native_resize(handle, 0);
    fi->fh = (uintptr_t)handle;
    fi->direct_io = 1;
    return 0;
}

// Capture the directory stream so changes cannot shift its resume offsets.
static int open_directory(const char *path, struct fuse_file_info *fi) {
    size_t inode = lookup(path);
    if (inode && !is_directory(nodes[inode - 1].kind)) return -ENOTDIR;
    if (inode && inode != native_directory) return 0;
    const char *name = inode ? "" : mutable_name(path);
    if (!name) return -ENOENT;
    struct node_list *list = calloc(1, sizeof(*list));
    if (!list) return -ENOMEM;
    int result = native_list(name, list);
    if (result) free(list);
    else fi->fh = (uintptr_t)list | 1;
    return result;
}

// Release the snapshot captured at opendir.
static int release_directory(const char *path, struct fuse_file_info *fi) {
    (void)path;
    if (fi->fh) {
        struct node_list *list = (struct node_list *)((uintptr_t)fi->fh & ~(uintptr_t)1);
        nodes_list_free(list);
        free(list);
    }
    return 0;
}

// List the same native names at every continuation of this directory handle.
static int native_entries(void *out, fuse_fill_dir_t fill, off_t off,
                          struct fuse_file_info *fi) {
    if (!fi || !fi->fh) return -EIO;
    const struct node_list *list = (const struct node_list *)((uintptr_t)fi->fh & ~(uintptr_t)1);
    for (size_t i = off > 2 ? (size_t)off - 2 : 0; i < list->count; ++i) {
        const struct node_summary *entry = &list->items[i];
        if (strlen(entry->name) > 255) continue;
        struct stat st;
        if (entry->generation) native_metadata(&st, entry->length);
        else native_directory_metadata(&st);
        if (fill(out, entry->name, &st, (off_t)i + 3, 0)) break;
    }
    return 0;
}

// Preserve listing offsets even if the caller's buffer fills.
static int entries(const char *path, void *out, fuse_fill_dir_t fill, off_t off,
                   struct fuse_file_info *fi, enum fuse_readdir_flags flags) {
    (void)flags;
    size_t inode = lookup(path);
    if (!inode && mutable_name(path)) {
        if (off < 0) return observed(LIST, 0, -EINVAL);
        struct stat st;
        native_directory_metadata(&st);
        if (off == 0 && fill(out, ".", &st, 1, 0)) return 0;
        if (off <= 1 && fill(out, "..", &st, 2, 0)) return 0;
        return observed(LIST, 0, native_entries(out, fill, off, fi));
    }
    if (!inode) return observed(LIST, 0, -ENOENT);
    if (!is_directory(nodes[inode - 1].kind)) return observed(LIST, inode, -ENOTDIR);
    if (off < 0) return observed(LIST, inode, -EINVAL);
    struct stat st;
    metadata(inode, &st);
    if (off == 0 && fill(out, ".", &st, 1, 0)) return observed(LIST, inode, 0);
    metadata(inode == 1 ? 1 : nodes[inode - 1].parent, &st);
    if (off <= 1 && fill(out, "..", &st, 2, 0)) return observed(LIST, inode, 0);
    if (inode == native_directory) return observed(LIST, inode, native_entries(out, fill, off, fi));
    for (size_t i = inode; i < count; ++i) {
        if (!projection_listed(i + 1, nodes[i].parent, inode, off)) continue;
        metadata(i + 1, &st);
        if (fill(out, nodes[i].name, &st, (off_t)i + 2, 0)) break;
    }
    return observed(LIST, inode, 0);
}

// Bind a read-only open to an immutable inode.
static int open_file(const char *path, struct fuse_file_info *fi) {
    size_t inode = lookup(path);
    if (!inode) {
        const char *name = mutable_name(path);
        return observed(OPEN, 0, name ? open_native(0, name, fi, 0) : -ENOENT);
    }
    if (nodes[inode - 1].kind == NATIVE)
        return observed(OPEN, inode, open_native(inode, nodes[inode - 1].content, fi, 0));
    if (nodes[inode - 1].kind != FILE_NODE)
        return observed(OPEN, inode, is_directory(nodes[inode - 1].kind) ? -EISDIR : -ELOOP);
    if ((fi->flags & O_ACCMODE) != O_RDONLY || (fi->flags & (O_APPEND | O_TRUNC)))
        return observed(OPEN, inode, -EROFS);
    fi->fh = inode;
    return observed(OPEN, inode, 0);
}

// Only the declared mutable directory accepts new regular files.
static int create_file(const char *path, mode_t mode, struct fuse_file_info *fi) {
    (void)mode;
    const char *name = mutable_name(path);
    return name ? open_native(0, name, fi, 1) : -EROFS;
}

// Remove a native object without modifying graph fixture entries.
static int unlink_file(const char *path) {
    const char *name = mutable_name(path);
    return name ? native_namespace(6, name, NULL, 0, NULL) : -EROFS;
}

// Persist a named directory beneath the native projection.
static int mkdir_file(const char *path, mode_t mode) {
    (void)mode;
    const char *name = mutable_name(path);
    return name ? native_namespace(7, name, NULL, 0, NULL) : -EROFS;
}

// Remove a nested directory only when its child namespace is empty.
static int rmdir_file(const char *path) {
    const char *name = mutable_name(path);
    return name ? native_namespace(8, name, NULL, 0, NULL) : -EROFS;
}

// Restrict atomic replacement to the same declared native directory.
static int rename_file(const char *from, const char *to, unsigned int flags) {
    const char *source = mutable_name(from);
    const char *target = mutable_name(to);
    if (!source || !target) return -EXDEV;
    if (flags & ~RENAME_NOREPLACE) return -EOPNOTSUPP;
    return native_namespace(5, source, target, flags & RENAME_NOREPLACE, NULL);
}

// Return the relative destination to the kernel's symlink resolver.
static int read_link(const char *path, char *out, size_t size) {
    size_t inode = lookup(path);
    if (!inode) return observed(FOLLOW, 0, -ENOENT);
    const struct node *node = &nodes[inode - 1];
    if (node->kind != PORTAL || !size) return observed(FOLLOW, inode, -EINVAL);
    size_t length = node->length < size ? node->length : size - 1;
    memcpy(out, node->content, length);
    out[length] = 0;
    return observed(FOLLOW, inode, 0);
}

// Return exactly the requested portion available in the pinned node.
static int read_file(const char *path, char *out, size_t size, off_t off,
                     struct fuse_file_info *fi) {
    (void)path;
    struct native_handle *handle = native_of(fi);
    size_t inode = handle ? handle->inode : fi->fh;
    const void *bytes = handle ? (const void *)handle->data.bytes : nodes[inode - 1].content;
    size_t length = handle ? handle->data.size : nodes[inode - 1].length;
    if (off < 0) return observed(READ, inode, -EINVAL);
    size_t available = projection_read(length, off, size > MAX_MANIFEST ? MAX_MANIFEST : size);
    if (available) memcpy(out, (const char *)bytes + off, available);
    return observed(READ, inode, (int)available);
}

// Stage bounded positioned writes; native mounts serve callbacks serially.
static int write_file(const char *path, const char *data, size_t size, off_t offset,
                      struct fuse_file_info *fi) {
    (void)path;
    struct native_handle *handle = native_of(fi);
    if (!handle) return -EROFS;
    if (!handle->writable) return -EBADF;
    if (handle->failed) return handle->failed;
    if (offset < 0 || offset > NODE_RPC_MAX_BYTES ||
        size > NODE_RPC_MAX_BYTES - (size_t)offset) return -EFBIG;
    if (size) {
        if ((size_t)offset + size > handle->data.size) native_resize(handle, offset + size);
        memcpy(handle->data.bytes + offset, data, size);
        handle->dirty = 1;
    }
    return (int)size;
}

// Truncate only through an existing writable native handle.
static int truncate_file(const char *path, off_t size, struct fuse_file_info *fi) {
    struct native_handle *handle = native_of(fi);
    if (!handle) {
        size_t inode = path ? lookup(path) : 0;
        return mutable_name(path) || (inode && nodes[inode - 1].kind == NATIVE)
            ? -EOPNOTSUPP : -EROFS;
    }
    if (!handle->writable) return -EBADF;
    if (handle->failed) return handle->failed;
    if (size < 0 || size > NODE_RPC_MAX_BYTES) return -EFBIG;
    native_resize(handle, size);
    return 0;
}

// Publish staged bytes and advance the handle; a failed commit requires reopening.
static int commit_file(struct native_handle *handle) {
    if (!handle) return 0;
    if (handle->dirty && !handle->failed) {
        handle->failed = native_commit(handle);
        if (!handle->failed) handle->dirty = 0;
    }
    return handle->failed;
}

// An explicit sync reports any pending commit error.
static int sync_file(const char *path, int datasync, struct fuse_file_info *fi) {
    (void)path;
    (void)datasync;
    return commit_file(native_of(fi));
}

// Closing a descriptor publishes staged bytes so ordinary file tools can copy files.
static int flush_file(const char *path, struct fuse_file_info *fi) {
    (void)path;
    return commit_file(native_of(fi));
}

// Free any staged bytes on last close.
static int release_file(const char *path, struct fuse_file_info *fi) {
    (void)path;
    free(native_of(fi));
    return 0;
}

// Publish projected inode numbers through stat and directory enumeration.
static void *initialize(struct fuse_conn_info *connection, struct fuse_config *config) {
    config->use_ino = 1;
    if (native_endpoint) {
        config->attr_timeout = config->entry_timeout = config->negative_timeout = 0;
        connection->want |= connection->capable & FUSE_CAP_ATOMIC_O_TRUNC;
    }
    if (native_directory) {
        config->use_ino = 0;
        // Native open handles own their snapshots, so libfuse need not rename deleted files.
        config->hard_remove = 1;
    }
    return NULL;
}

// Validate before publishing a foreground owner-only mount.
int main(int argc, char **argv) {
    int start = 3;
    if (argc >= 5 && !strcmp(argv[3], "--native")) {
        native_endpoint = argv[4];
        start = 5;
    }
    int extra = argc - start;
    int with_rules = extra == 3 && !strcmp(argv[start], "--rules");
    if ((extra != 0 && extra != 2 && !with_rules) || !argv[2][0] || argv[2][0] == '-') {
        fprintf(stderr, "Usage: nerfs-mount MANIFEST MOUNTPOINT [--native SOCKET] "
                        "[EVENT_FD EVENT_MASK | --rules RULES EVENT_FD]\n");
        return 2;
    }
    if (load_configuration(argv[1], parse_manifest)) {
        fprintf(stderr, "Invalid NERFS projection manifest\n");
        return 2;
    }
    if ((with_rules && (load_configuration(argv[start + 1], parse_rules) ||
                        configure_events(argv[start + 2], NULL))) ||
        (extra == 2 && configure_events(argv[start], argv[start + 1]))) {
        fputs("Invalid NERFS observer configuration\n", stderr);
        return 2;
    }
    const struct fuse_operations ops = {
        .init = initialize, .getattr = attributes, .readdir = entries,
        .opendir = open_directory, .releasedir = release_directory,
        .open = open_file, .read = read_file, .readlink = read_link,
        .create = create_file, .unlink = unlink_file, .rename = rename_file,
        .mkdir = mkdir_file, .rmdir = rmdir_file,
        .write = write_file, .truncate = truncate_file, .fsync = sync_file,
        .flush = flush_file, .release = release_file
    };
    char *options = native_endpoint ? "nosuid,nodev,noexec,default_permissions" :
                                      "ro,nosuid,nodev,noexec,default_permissions";
    char *args[] = {argv[0], "-f", "-o", options, argv[2], "-s", NULL};
    int result = fuse_main(native_endpoint || event_fd >= 0 ? 6 : 5, args, &ops, NULL);
    if (event_drops) fprintf(stderr, "NERFS observer dropped %" PRIu64 " events\n", event_drops);
    return result;
}
