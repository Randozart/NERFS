// SPDX-License-Identifier: GPL-2.0-only
#define NERFS_CALLBACK_TEST
#include <string.h>
#include <unistd.h>
static uid_t owner_then_interrupt(void);
#define getuid owner_then_interrupt
static void *copy_then_interrupt(void *dst, const void *src, size_t count);
#define memcpy copy_then_interrupt
#include "nerfs.c"
#undef memcpy
#undef getuid
#include <assert.h>
#include <stdint.h>

enum interruption { NONE, EXPIRE, REVOKE_NOW };
static enum interruption pending;

// Trigger the armed event while building a callback reply.
static void interrupt_reply(void) {
    if (pending == EXPIRE) lease.start.tv_sec -= 60;
    if (pending == REVOKE_NOW) withdraw(SIGUSR1);
    pending = NONE;
}

// Lose the lease after initial authorization while assembling attributes.
static uid_t owner_then_interrupt(void) {
    uid_t owner = getuid();
    interrupt_reply();
    return owner;
}

// Discard the whole pending result, but retain root metadata for cleanup.
static void check_metadata(enum interruption event, const char *path) {
    struct timespec now;
    struct stat result, empty;
    memset(&empty, 0, sizeof(empty));
    withdrawn = 0;
    assert(clock_gettime(CLOCK_BOOTTIME, &now) == 0);
    assert(begin_room(now, MIRROR) == 0);
    pending = event;
    assert(attributes(path, &result, NULL) == -EACCES);
    assert(pending == NONE && lease.stage == 0);
    assert(!memcmp(&result, &empty, sizeof(result)));
    assert(attributes(path, &result, NULL) == -EACCES);
    assert(attributes("/", &result, NULL) == 0 && S_ISDIR(result.st_mode));
}

// Trigger closure immediately after copying a file or link target.
static void *copy_then_interrupt(void *dst, const void *src, size_t count) {
    memcpy(dst, src, count);
    interrupt_reply();
    return dst;
}

// Verify a denied reply clears only the copied range and closes the lease.
static void check_interruption(enum interruption event) {
    struct timespec now;
    char buf[] = "xxxx";
    assert(clock_gettime(CLOCK_BOOTTIME, &now) == 0);
    assert(begin_room(now, MIRROR) == 0);
    pending = event;
    assert(read_file("/ledger", buf, 3, 0, NULL) == -EACCES);
    assert(pending == NONE && lease.stage == 0 && lease.seconds == 0);
    assert(!memcmp(buf, "\0\0\0x", 4));
    assert(read_file("/ledger", buf, 1, 0, NULL) == -EACCES);
}

// Accept one entry to exercise directory resumption.
static int capture(void *buf, const char *name, const struct stat *st, off_t next,
                   enum fuse_fill_dir_flags flags) {
    (void)st;
    (void)flags;
    assert(next == 3);
    *(const char **)buf = name;
    return 1;
}

// Simulate a full directory buffer at the time of closure.
static int interrupt_fill(void *buf, const char *name, const struct stat *st,
                          off_t next, enum fuse_fill_dir_flags flags) {
    int full = capture(buf, name, st, next, flags);
    interrupt_reply();
    return full;
}

// Reject pending directory batches and link targets on independent mounts.
static void check_namespace(enum interruption event) {
    struct timespec now;
    const char *name = NULL;
    char target[] = "xxxx";
    withdrawn = 0;
    assert(clock_gettime(CLOCK_BOOTTIME, &now) == 0);
    assert(begin_room(now, MIRROR) == 0);
    assert(open_directory("/", NULL) == 0);
    pending = event;
    assert(entries("/still", &name, interrupt_fill, 2, NULL, 0) == -EACCES);
    assert(name && !strcmp(name, "recipe") && pending == NONE);
    assert(open_directory("/", NULL) == -EACCES);
    withdrawn = 0;
    assert(begin_room(now, MIRROR) == 0);
    pending = event;
    assert(follow("/still/still", target, 3) == -EACCES);
    assert(pending == NONE && !memcmp(target, "\0\0\0x", 4));
    assert(follow("/still/still", target, 3) == -EACCES);
}

// Check all public node types without requiring a mount.
static void check_tree(void) {
    struct stat st;
    char target[3];
    const char *name = NULL;
    assert(attributes("/", &st, NULL) == 0 && S_ISDIR(st.st_mode));
    assert(attributes("/still", &st, NULL) == 0 && st.st_nlink == 2);
    assert(attributes("/still/still", &st, NULL) == 0 && S_ISLNK(st.st_mode));
    assert(attributes("/ledger", &st, NULL) == 0 && st.st_size == sizeof(ledger)-1);
    assert(attributes("/../ledger", &st, NULL) == -ENOENT);
    assert(follow("/still/still", target, sizeof(target)) == 0 && !strcmp(target, ".."));
    assert(entries("/", &name, capture, 2, NULL, 0) == 0 && !strcmp(name, "ledger"));
    assert(entries("/still", &name, capture, 2, NULL, 0) == 0 && !strcmp(name, "recipe"));
    assert(entries("/", &name, capture, -1, NULL, 0) == -EINVAL);
}

// Check exact boundaries with an injected boot clock and real Briev functions.
static void check_deadline(void) {
    struct timespec start = {100, 500};
    assert(begin_room(start, MIRROR) == 0);
    assert(advance_room((struct timespec){160, 499}) == 0);
    assert(lease.seconds == 1);
    assert(advance_room((struct timespec){160, 500}) == -EACCES);
    assert(lease.seconds == 0 && lease.stage == 0);
    assert(advance_room(start) == -EACCES);
    assert(begin_room(start, MIRROR) == 0);
    assert(advance_room((struct timespec){9999, 0}) == -EACCES);
}

// Verify direct I/O, repeated reads and withdrawal through an open handle.
static void check_withdrawal(void) {
    struct timespec now;
    struct fuse_file_info fi = {0};
    char buf[10];
    assert(clock_gettime(CLOCK_BOOTTIME, &now) == 0);
    assert(begin_room(now, MIRROR) == 0);
    assert(open_file("/ledger", &fi) == 0 && fi.direct_io);
    assert(read_file("/ledger", buf, 1, 0, &fi) == 1);
    withdraw(SIGUSR1);
    assert(read_file("/ledger", buf, 1, 1, &fi) == -EACCES);
    assert(open_file("/still/recipe", &fi) == -EACCES);
    assert(entries("/", NULL, capture, 2, NULL, 0) == -EACCES);
}

// Check graph selection and reject fixture pointers from the other graph.
static void check_cellar(void) {
    struct timespec now;
    struct fuse_file_info fi = {0};
    assert(clock_gettime(CLOCK_BOOTTIME, &now) == 0);
    withdrawn = 0;
    assert(begin_room(now, CELLAR) == 0 && lease.stage == CELLAR);
    assert(content("/ledger") == cellar_ledger && content("/still/recipe") == cellar_recipe);
    assert(authorize_file(ledger) == -EACCES && authorize_file(recipe) == -EACCES);
    assert(open_file("/ledger", &fi) == 0 && fi.direct_io);
    assert(open_file("/still/recipe", &fi) == 0);
    assert(advance_room((struct timespec){now.tv_sec + 60, now.tv_nsec}) == -EACCES);
    assert(begin_room(now, MIRROR) == 0);
    assert(authorize_file(cellar_ledger) == -EACCES);
    assert(authorize_file(cellar_recipe) == -EACCES);
}

// Confirm that modification flags and out-of-range reads cannot expose data.
int main(void) {
    check_tree();
    char buf[64];
    struct fuse_file_info fi = {0};
    assert(open_file("/ledger", &fi) == 0);
    int flags[] = {O_WRONLY, O_RDWR, O_TRUNC, O_APPEND, O_CREAT};
    for (size_t i = 0; i < sizeof(flags)/sizeof(flags[0]); ++i) {
        fi.flags = flags[i];
        assert(open_file("/ledger", &fi) == -EROFS);
    }
    assert(read_file("/etc/passwd", buf, sizeof(buf), 0, NULL) == -ENOENT);
    assert(read_file("/ledger", buf, 0, 0, NULL) == 0);
    assert(read_file("/ledger", buf, 3, 1, NULL) == 3 && !memcmp(buf, "atc", 3));
    assert(read_file("/ledger", buf, sizeof(buf), -1, NULL) == -EINVAL);
    assert(read_file("/ledger", buf, sizeof(buf), INT64_MAX, NULL) == 0);
    assert(read_file("/still/recipe", buf, sizeof(buf), sizeof(recipe)-2, NULL) == 1);
    assert(buf[0] == '\n');
    check_deadline();
    check_interruption(EXPIRE);
    check_withdrawal();
    withdrawn = 0; // Independent mount fixture.
    check_interruption(REVOKE_NOW);
    check_namespace(EXPIRE);
    check_namespace(REVOKE_NOW);
    const char *paths[] = {"/ledger", "/still", "/still/recipe", "/still/still"};
    for (size_t i = 0; i < sizeof(paths)/sizeof(paths[0]); ++i) {
        check_metadata(EXPIRE, paths[i]);
        check_metadata(REVOKE_NOW, paths[i]);
    }
    check_cellar();
    return 0;
}
