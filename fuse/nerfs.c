// SPDX-License-Identifier: GPL-2.0-only
// Read-only Linux view of the public, synthetic Briev graphs.
#define FUSE_USE_VERSION 31
#include <fuse.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "fixtures.h"
#include "lease.h"

// Resolve only the two literal regular files in this immutable image.
static const char *content(const char *path) {
    if (!strcmp(path, "/ledger")) return lease.room == CELLAR ? cellar_ledger : ledger;
    if (!strcmp(path, "/still/recipe")) return lease.room == CELLAR ? cellar_recipe : recipe;
    return NULL;
}

// Supply consistent ownership, modes and sizes without touching host files.
static int attributes(const char *path, struct stat *st, struct fuse_file_info *fi) {
    (void)fi;
    if (strcmp(path, "/") && check_lease()) return -EACCES;
    memset(st, 0, sizeof(*st));
    st->st_uid = getuid();
    st->st_gid = getgid();
    st->st_nlink = 1;
    if (!strcmp(path, "/") || !strcmp(path, "/still")) {
        st->st_mode = S_IFDIR | 0555;
        st->st_nlink = !strcmp(path, "/") ? 3 : 2;
    } else if (!strcmp(path, "/still/still")) {
        st->st_mode = S_IFLNK | 0777;
        st->st_size = 2;
    } else {
        const char *data = content(path);
        if (!data) return -ENOENT;
        st->st_mode = S_IFREG | 0444;
        st->st_size = (off_t)strlen(data);
    }
    if (strcmp(path, "/") && check_lease()) {
        memset(st, 0, sizeof(*st));
        return -EACCES;
    }
    return 0;
}

// A relative link makes a second trip through still return to the root.
static int follow(const char *path, char *buf, size_t size) {
    if (check_lease()) return -EACCES;
    if (strcmp(path, "/still/still")) return -EINVAL;
    if (!size) return -EINVAL;
    size_t count = size > 2 ? 2 : size - 1;
    memcpy(buf, "..", count);
    buf[count] = 0;
    if (check_lease()) {
        memset(buf, 0, count);
        return -EACCES;
    }
    return 0;
}

// Allow root metadata for cleanup without granting new directory handles.
static int open_directory(const char *path, struct fuse_file_info *fi) {
    (void)fi;
    if (check_lease()) return -EACCES;
    return strcmp(path, "/") && strcmp(path, "/still") ? -ENOTDIR : 0;
}

// Return resumable directory offsets if a caller's buffer fills.
static int entries(const char *path, void *buf, fuse_fill_dir_t fill, off_t off,
                   struct fuse_file_info *fi, enum fuse_readdir_flags flags) {
    (void)fi;
    (void)flags;
    if (check_lease()) return -EACCES;
    if (off < 0) return -EINVAL;
    if (strcmp(path, "/") && strcmp(path, "/still")) return -ENOENT;
    const char *names[] = {".", "..", !strcmp(path, "/") ? "ledger" : "recipe", "still"};
    for (off_t i = off; i < 4; ++i) {
        if (fill(buf, names[i], NULL, i + 1, 0)) break;
    }
    // A negative reply discards the entire directory batch in libfuse.
    return check_lease();
}

// Reject modification requests even when called independently of the mount.
static int open_file(const char *path, struct fuse_file_info *fi) {
    const char *data = content(path);
    if (!data) return -ENOENT;
    if ((fi->flags & O_ACCMODE) != O_RDONLY || (fi->flags & (O_APPEND | O_TRUNC | O_CREAT)))
        return -EROFS;
    if (authorize_file(data)) return -EACCES;
    fi->direct_io = lease.enabled;
    return 0;
}

// Copy only available bytes, including correct short reads at EOF.
static int read_file(const char *path, char *buf, size_t size, off_t off,
                     struct fuse_file_info *fi) {
    (void)fi;
    const char *data = content(path);
    if (!data) return -ENOENT;
    if (off < 0) return -EINVAL;
    if (authorize_file(data)) return -EACCES;
    size_t length = strlen(data);
    if ((size_t)off >= length) return 0;
    size_t available = length - (size_t)off;
    if (size > available) size = available;
    memcpy(buf, data + off, size);
    if (check_lease()) {
        memset(buf, 0, size);
        return -EACCES;
    }
    return (int)size;
}

#ifndef NERFS_CALLBACK_TEST
// Use the original passage time when the lab launcher supplies it.
static int passage_time(struct timespec *start) {
    if (clock_gettime(CLOCK_BOOTTIME, start)) return -1;
    const char *input = getenv("NERFS_LAB_STARTED_NS");
    if (!input) return 0;
    if (*input < '0' || *input > '9') return -1;
    char *end;
    errno = 0;
    unsigned long long ns = strtoull(input, &end, 10);
    if (errno || *end) return -1;
    unsigned long long seconds = ns / 1000000000;
    long nanos = (long)(ns % 1000000000);
    if (seconds > (unsigned long long)start->tv_sec ||
        (seconds == (unsigned long long)start->tv_sec && nanos > start->tv_nsec))
        return -1;
    start->tv_sec = (time_t)seconds;
    start->tv_nsec = nanos;
    return 0;
}

// Pin a foreground, owner-only, read-only view with no pass-through options.
int main(int argc, char **argv) {
    int mirror = argc == 3 && !strcmp(argv[1], "--live");
    int cellar = argc == 3 && !strcmp(argv[1], "--lab-cellar");
    int live = mirror || cellar;
    if ((!live && argc != 2) || !argv[argc-1][0] || argv[argc-1][0] == '-') {
        fprintf(stderr, "Usage: nerfs-mirror [--live | --lab-cellar] MOUNTPOINT\n");
        return 2;
    }
    if (live) {
        struct timespec now;
        if (signal(SIGUSR1, withdraw) == SIG_ERR || passage_time(&now)
            || begin_room(now, cellar ? CELLAR : MIRROR) || check_lease()) {
            fputs("Unable to start an active lab lease.\n", stderr);
            return 1;
        }
    }
    const struct fuse_operations ops = {
        .getattr = attributes, .opendir = open_directory,
        .readdir = entries, .readlink = follow,
        .open = open_file, .read = read_file
    };
    char *options = live
        ? "ro,nosuid,nodev,noexec,default_permissions,attr_timeout=0,entry_timeout=0,negative_timeout=0"
        : "ro,nosuid,nodev,noexec,default_permissions";
    char *args[] = {argv[0], "-f", "-s", "-o", options, argv[argc-1], NULL};
    return fuse_main(6, args, &ops, NULL);
}
#endif
