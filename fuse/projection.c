// SPDX-License-Identifier: GPL-2.0-only
#define FUSE_USE_VERSION 31
#include <errno.h>
#include <fcntl.h>
#include <fuse.h>
#include <inttypes.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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

enum node_kind { DIRECTORY, FILE_NODE, PORTAL };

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
    if (lookup(path)) return -1;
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
    if (projection_manifest(&state, (intptr_t)text, add_node)) return -1;
    for (size_t i = 1; i < count; ++i)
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
        .st_ino = inode, .st_mode = node->kind == DIRECTORY ? S_IFDIR | 0555 :
                                   node->kind == PORTAL ? S_IFLNK | 0777 : S_IFREG | 0444,
        .st_nlink = node->kind == DIRECTORY ? 2 : 1, .st_uid = getuid(), .st_gid = getgid(),
        .st_size = (off_t)node->length, .st_blksize = 4096,
        .st_blocks = (blkcnt_t)((node->length + 511) / 512)
    };
    if (node->kind == DIRECTORY)
        for (size_t i = inode; i < count; ++i)
            if (nodes[i].parent == inode && nodes[i].kind == DIRECTORY) ++st->st_nlink;
}

// Resolve a pathname to metadata, including negative lookup outcomes.
static int attributes(const char *path, struct stat *st, struct fuse_file_info *fi) {
    size_t inode = fi && fi->fh ? fi->fh : lookup(path);
    if (!inode) return observed(RESOLVE, 0, -ENOENT);
    metadata(inode, st);
    return observed(RESOLVE, inode, 0);
}

// Preserve listing offsets even if the caller's buffer fills.
static int entries(const char *path, void *out, fuse_fill_dir_t fill, off_t off,
                   struct fuse_file_info *fi, enum fuse_readdir_flags flags) {
    (void)fi;
    (void)flags;
    size_t inode = lookup(path);
    if (!inode) return observed(LIST, 0, -ENOENT);
    if (nodes[inode - 1].kind != DIRECTORY) return observed(LIST, inode, -ENOTDIR);
    if (off < 0) return observed(LIST, inode, -EINVAL);
    struct stat st;
    metadata(inode, &st);
    if (off == 0 && fill(out, ".", &st, 1, 0)) return observed(LIST, inode, 0);
    metadata(inode == 1 ? 1 : nodes[inode - 1].parent, &st);
    if (off <= 1 && fill(out, "..", &st, 2, 0)) return observed(LIST, inode, 0);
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
    if (!inode) return observed(OPEN, 0, -ENOENT);
    if (nodes[inode - 1].kind != FILE_NODE)
        return observed(OPEN, inode, nodes[inode - 1].kind == DIRECTORY ? -EISDIR : -ELOOP);
    if ((fi->flags & O_ACCMODE) != O_RDONLY || (fi->flags & (O_APPEND | O_TRUNC)))
        return observed(OPEN, inode, -EROFS);
    fi->fh = inode;
    return observed(OPEN, inode, 0);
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
    const struct node *node = &nodes[fi->fh - 1];
    if (off < 0) return observed(READ, fi->fh, -EINVAL);
    size_t available = projection_read(node->length, off, size > MAX_MANIFEST ? MAX_MANIFEST : size);
    if (available) memcpy(out, node->content + off, available);
    return observed(READ, fi->fh, (int)available);
}

// Publish projected inode numbers through stat and directory enumeration.
static void *initialize(struct fuse_conn_info *connection, struct fuse_config *config) {
    (void)connection;
    config->use_ino = 1;
    return NULL;
}

// Validate before publishing a foreground owner-only mount.
int main(int argc, char **argv) {
    int with_rules = argc == 6 && !strcmp(argv[3], "--rules");
    if ((argc != 3 && argc != 5 && !with_rules) || !argv[2][0] || argv[2][0] == '-') {
        fprintf(stderr, "Usage: nerfs-mount MANIFEST MOUNTPOINT [EVENT_FD EVENT_MASK | --rules RULES EVENT_FD]\n");
        return 2;
    }
    if (load_configuration(argv[1], parse_manifest)) {
        fprintf(stderr, "Invalid NERFS projection manifest\n");
        return 2;
    }
    if ((with_rules && (load_configuration(argv[4], parse_rules) || configure_events(argv[5], NULL))) ||
        (argc == 5 && configure_events(argv[3], argv[4]))) {
        fputs("Invalid NERFS observer configuration\n", stderr);
        return 2;
    }
    const struct fuse_operations ops = {
        .init = initialize, .getattr = attributes, .readdir = entries,
        .open = open_file, .read = read_file, .readlink = read_link
    };
    char *args[] = {argv[0], "-f", "-o", "ro,nosuid,nodev,noexec,default_permissions",
                    argv[2], event_fd < 0 ? NULL : "-s", NULL};
    int result = fuse_main(event_fd < 0 ? 5 : 6, args, &ops, NULL);
    if (event_drops) fprintf(stderr, "NERFS observer dropped %" PRIu64 " events\n", event_drops);
    return result;
}
