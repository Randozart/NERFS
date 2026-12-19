// SPDX-License-Identifier: GPL-2.0-only
#define NERFS_CALLBACK_TEST
#include "nerfs.c"
#include <assert.h>
#include <stdint.h>

// Accept one entry to exercise directory resumption.
static int capture(void *buf, const char *name, const struct stat *st, off_t next,
                   enum fuse_fill_dir_flags flags) {
    (void)st;
    (void)flags;
    assert(next == 3);
    *(const char **)buf = name;
    return 1;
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
    return 0;
}
