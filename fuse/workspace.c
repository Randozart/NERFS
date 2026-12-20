// SPDX-License-Identifier: GPL-2.0-only
// One fixed record with private handle buffers and an explicit commit.
#define FUSE_USE_VERSION 31
#include <fuse.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <sys/stat.h>
#include "record_rpc.h"

struct handle {
    pthread_mutex_t lock;
    struct record file;
    int writable, dirty, failed;
};

// The fixed namespace forbids creation and removal.
static int is_record(const char *path) {
    return path && !strcmp(path, "/record");
}

// Recover the per-open byte buffer from the FUSE handle.
static struct handle *handle_of(struct fuse_file_info *fi) {
    return (struct handle *)(uintptr_t)fi->fh;
}

// Disable cache retention and require atomic open-and-truncate negotiation.
static void *initialize_mount(struct fuse_conn_info *connection, struct fuse_config *config) {
    config->entry_timeout = config->attr_timeout = config->negative_timeout = 0;
    connection->want |= connection->capable & FUSE_CAP_ATOMIC_O_TRUNC;
    return NULL;
}

// Report committed size by path and private size through an open handle.
static int attributes(const char *path, struct stat *st, struct fuse_file_info *fi) {
    memset(st, 0, sizeof(*st));
    st->st_uid = getuid();
    st->st_gid = getgid();
    if (!strcmp(path, "/")) {
        st->st_mode = S_IFDIR | 0500;
        st->st_nlink = 2;
        return 0;
    }
    if (!is_record(path)) return -ENOENT;
    st->st_mode = S_IFREG | 0600;
    st->st_nlink = 1;
    if (fi) {
        int check = check_record_read();
        if (check) return check;
        struct handle *handle = handle_of(fi);
        pthread_mutex_lock(&handle->lock);
        st->st_size = (off_t)handle->file.size;
        pthread_mutex_unlock(&handle->lock);
        return 0;
    }
    struct record file;
    int result = fetch_record(&file);
    if (!result) st->st_size = (off_t)file.size;
    return result;
}

// List the fixed node independent of the current committed contents.
static int entries(const char *path, void *buf, fuse_fill_dir_t fill, off_t off,
                   struct fuse_file_info *fi, enum fuse_readdir_flags flags) {
    (void)off;
    (void)fi;
    (void)flags;
    if (strcmp(path, "/")) return -ENOTDIR;
    fill(buf, ".", NULL, 0, 0);
    fill(buf, "..", NULL, 0, 0);
    fill(buf, "record", NULL, 0, 0);
    return 0;
}

// Capture the broker generation before applying private truncation.
static int open_record(const char *path, struct fuse_file_info *fi) {
    if (!is_record(path)) return -ENOENT;
    if (fi->flags & O_APPEND) return -EOPNOTSUPP;
    struct handle *handle = calloc(1, sizeof(*handle));
    if (!handle) return -ENOMEM;
    int result = fetch_record(&handle->file);
    if (!result) result = -pthread_mutex_init(&handle->lock, NULL);
    if (result) {
        free(handle);
        return result;
    }
    handle->writable = (fi->flags & O_ACCMODE) != O_RDONLY;
    if ((fi->flags & O_TRUNC) && handle->writable) {
        handle->file.size = 0;
        handle->dirty = 1;
    }
    fi->fh = (uintptr_t)handle;
    fi->direct_io = 1;
    return 0;
}

// Copy only the requested region of this handle's snapshot.
static int read_record(const char *path, char *out, size_t count, off_t offset,
                       struct fuse_file_info *fi) {
    (void)path;
    if (offset < 0) return -EINVAL;
    int check = check_record_read();
    if (check) return check;
    struct handle *handle = handle_of(fi);
    pthread_mutex_lock(&handle->lock);
    size_t available = (uint64_t)offset < handle->file.size
        ? handle->file.size - (size_t)offset : 0;
    if (count > available) count = available;
    if (count) memcpy(out, handle->file.bytes + offset, count);
    pthread_mutex_unlock(&handle->lock);
    return (int)count;
}

// A failed handle cannot be reused for a second commit attempt.
static int writable(struct handle *handle) {
    if (!handle->writable) return -EBADF;
    return handle->failed;
}

// Extend private data with zero-filled holes.
static void resize_record(struct handle *handle, size_t length) {
    size_t before = handle->file.size;
    if (length > before) memset(handle->file.bytes + before, 0, length - before);
    handle->file.size = length;
    handle->dirty = 1;
}

// Stage a bounded positioned write and defer durability until fsync.
static int write_record(const char *path, const char *input, size_t count, off_t offset,
                        struct fuse_file_info *fi) {
    (void)path;
    if (offset < 0 || offset > RECORD_MAX || count > RECORD_MAX - (size_t)offset) return -EFBIG;
    struct handle *handle = handle_of(fi);
    pthread_mutex_lock(&handle->lock);
    int result = writable(handle);
    if (!result && count) {
        size_t end = (size_t)offset + count;
        if (end > handle->file.size) resize_record(handle, end);
        memcpy(handle->file.bytes + offset, input, count);
        handle->dirty = 1;
    }
    pthread_mutex_unlock(&handle->lock);
    return result ? result : (int)count;
}

// Accept truncation only on an already-open writable handle.
static int truncate_record(const char *path, off_t length, struct fuse_file_info *fi) {
    if (!is_record(path)) return -ENOENT;
    if (!fi) return -EOPNOTSUPP;
    if (length < 0 || length > RECORD_MAX) return -EFBIG;
    struct handle *handle = handle_of(fi);
    pthread_mutex_lock(&handle->lock);
    int result = writable(handle);
    if (!result) resize_record(handle, (size_t)length);
    pthread_mutex_unlock(&handle->lock);
    return result;
}

// Complete only after the broker returns a durable generation.
static int sync_record(const char *path, int datasync, struct fuse_file_info *fi) {
    (void)path;
    (void)datasync;
    struct handle *handle = handle_of(fi);
    pthread_mutex_lock(&handle->lock);
    if (handle->dirty && !handle->failed) {
        handle->failed = save_record(&handle->file);
        if (!handle->failed) handle->dirty = 0;
    }
    int result = handle->failed;
    pthread_mutex_unlock(&handle->lock);
    return result;
}

// Closing dirty data reports failure and never starts a commit.
static int flush_record(const char *path, struct fuse_file_info *fi) {
    (void)path;
    struct handle *handle = handle_of(fi);
    pthread_mutex_lock(&handle->lock);
    int result = handle->failed ? handle->failed : handle->dirty ? -EIO : 0;
    pthread_mutex_unlock(&handle->lock);
    return result;
}

// Drop the private snapshot after the last reference closes.
static int release_record(const char *path, struct fuse_file_info *fi) {
    (void)path;
    struct handle *handle = handle_of(fi);
    pthread_mutex_destroy(&handle->lock);
    free(handle);
    return 0;
}

// Expose only the selected broker socket and fixed mount.
int main(int argc, char **argv) {
    if (argc != 3 || !argv[2][0] || argv[2][0] == '-') {
        fprintf(stderr, "Usage: nerfs-workspace-mount CLIENT_SOCKET MOUNTPOINT\n");
        return 2;
    }
    endpoint = argv[1];
    struct record file;
    if (fetch_record(&file)) {
        fputs("Unable to read the broker record.\n", stderr);
        return 1;
    }
    const struct fuse_operations ops = {
        .init = initialize_mount, .getattr = attributes, .readdir = entries,
        .open = open_record, .read = read_record, .write = write_record,
        .truncate = truncate_record, .fsync = sync_record,
        .flush = flush_record, .release = release_record,
    };
    char *args[] = {argv[0], "-f", "-o", "nosuid,nodev,noexec,default_permissions", argv[2], NULL};
    return fuse_main(5, args, &ops, NULL);
}
