// SPDX-License-Identifier: GPL-2.0-only
#include <assert.h>

#define main projection_main
#include "projection.c"
#undef main

struct listing {
    const char *names[4];
    ino_t inodes[4];
    off_t next;
    size_t count;
};

// Emulate a buffer with space for one entry to exercise resume cookies.
static int capture(void *data, const char *name, const struct stat *st, off_t next,
                   enum fuse_fill_dir_flags flags) {
    (void)flags;
    struct listing *list = data;
    if (list->next) return 1;
    assert(list->count < 4);
    list->names[list->count] = name;
    list->inodes[list->count++] = st->st_ino;
    list->next = next;
    return 0;
}

// Verify read bounds, held identity and resumable enumeration.
static void check_callbacks(void) {
    struct fuse_file_info fi = {.flags = O_RDONLY};
    struct stat st;
    char bytes[8];
    assert(open_file("/hall/report", &fi) == 0);
    assert(attributes(NULL, &st, &fi) == 0);
    assert(st.st_size == 3 && st.st_ino == 4);
    assert(read_file(NULL, bytes, sizeof(bytes), 1, &fi) == 2);
    assert(!memcmp(bytes, "\0B", 2));
    assert(read_file(NULL, bytes, sizeof(bytes), 3, &fi) == 0);
    assert(read_file(NULL, bytes, sizeof(bytes), -1, &fi) == -EINVAL);
    assert(open_file("/hall", &fi) == -EISDIR);
    assert(attributes("/missing", &st, NULL) == -ENOENT);

    struct listing list = {0};
    off_t offset = 0;
    for (int i = 0; i < 4; ++i) {
        list.next = 0;
        assert(entries("/hall", &list, capture, offset, NULL, 0) == 0);
        assert(list.next > offset);
        offset = list.next;
    }
    assert(!strcmp(list.names[0], ".") && list.inodes[0] == 2);
    assert(!strcmp(list.names[1], "..") && list.inodes[1] == 1);
    assert(!strcmp(list.names[2], "report") && list.inodes[2] == 4);
    assert(!strcmp(list.names[3], "empty") && list.inodes[3] == 5);
    list.next = 0;
    assert(entries("/hall", &list, capture, offset, NULL, 0) == 0 && !list.next);
}

// Exercise the real transport without waiting on a stalled or absent reader.
static void check_events(void) {
    for (int mask = 0; mask <= 31; ++mask)
        for (int operation = 1; operation <= 16; operation *= 2)
            assert(projection_observed(mask, operation) == !!(mask & operation));
    int channel[2];
    assert(pipe(channel) == 0);
    char descriptor[20];
    snprintf(descriptor, sizeof(descriptor), "%d", channel[1]);
    assert(configure_events(descriptor, "8") == 0);
    assert(observed(OPEN, 4, 0) == 0 && !event_sequence);
    assert(observed(READ, 4, 2) == 2 && event_sequence == 1);
    char record[256];
    ssize_t size = read(channel[0], record, sizeof(record) - 1);
    assert(size > 0);
    record[size] = 0;
    assert(strstr(record, "\"operation\":8,\"inode\":4,\"result\":2"));
    while (!event_drops && event_sequence < 100000)
        assert(observed(READ, 4, -EINVAL) == -EINVAL);
    assert(event_drops == 1);
    close(channel[0]);
    assert(observed(READ, 4, 0) == 0 && event_drops == 2);
    close(channel[1]);
}

// Route matching outcomes to declaration-order rules on a separate pipe.
static void check_rules(void) {
    assert(parse_rules("[]") == -1);
    assert(parse_rules("[[8,\"/unknown\",0]]") == -1);
    assert(parse_rules("[[2,\"*\",3]]") == -1);
    assert(parse_rules("[[8,\"/hall/report\\u0000extra\",3]]") == -1);
    assert(parse_rules("[[8,\"/hall/report\",3],[1,\"*\",2],[2,\"/\",1]]") == 0);
    int channel[2];
    assert(pipe(channel) == 0);
    char descriptor[20];
    snprintf(descriptor, sizeof(descriptor), "%d", channel[1]);
    assert(configure_events(descriptor, NULL) == 0);
    event_sequence = event_drops = 0;
    assert(observed(READ, 4, 0) == 0 && !event_sequence);
    assert(observed(READ, 3, 5) == 5 && !event_sequence);
    assert(observed(READ, 4, 2) == 2 && event_sequence == 1);
    assert(observed(RESOLVE, 0, -ENOENT) == -ENOENT && event_sequence == 2);
    assert(observed(LIST, 1, 0) == 0 && event_sequence == 3);
    close(channel[1]);
    char records[1024];
    ssize_t size = read(channel[0], records, sizeof(records) - 1);
    assert(size > 0);
    records[size] = 0;
    const char *first = strstr(records, "\"rule\":1");
    const char *second = strstr(records, "\"rule\":2");
    const char *third = strstr(records, "\"rule\":3");
    assert(first && second && third && first < second && second < third);
    close(channel[0]);
}

// Reject invalid entries before a mount can publish them.
int main(void) {
    const char *good =
        "[[\"/hall\"],[\"/unrelated\",\"\"],[\"/hall/report\",\"A\\u0000B\"],[\"/hall/empty\"]]";
    assert(parse_manifest(good) == 0);
    check_callbacks();
    const char *invalid[] = {
        "[[\"/hall\"]]", "[[\"/missing/child\"]]", "[[\"/unrelated/child\"]]",
        "[[\"/hall/..\"]]", "[[\"//bad\"]]", "[[\"/hall/\"]]",
        "[[\"/bad\\u0000x\"]]", "[[\"/invalid\",null]]", "{}",
        "[[\"/trailing\"]] false", "[[\"/badhex\",\"hex\",\"0g\"]]",
        "[[\"/oddhex\",\"hex\",\"a\"]]", "[[\"/native\",\"native\",\"report\"]]"
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
        assert(parse_manifest(invalid[i]) == -1);
    assert(parse_manifest("[[\"/hall/home\",\"portal\",\"/\"],"
                          "[\"/hall/alias\",\"portal\",\"/hall/report\"],"
                          "[\"/loop\",\"portal\",\"/loop\"],"
                          "[\"/binary\",\"hex\",\"00ff\"]]") == 0);
    char link[32];
    struct stat status;
    assert(read_link("/hall/home", link, sizeof(link)) == 0 && !strcmp(link, ".."));
    assert(read_link("/hall/alias", link, sizeof(link)) == 0 &&
           !strcmp(link, "../hall/report"));
    assert(attributes("/loop", &status, NULL) == 0 && S_ISLNK(status.st_mode));
    assert(read_link("/loop", link, sizeof(link)) == 0 && !strcmp(link, "loop"));
    struct fuse_file_info binary = {.flags = O_RDONLY};
    assert(open_file("/binary", &binary) == 0);
    assert(read_file(NULL, link, sizeof(link), 0, &binary) == 2);
    assert(link[0] == 0 && (unsigned char)link[1] == 255);
    check_events();
    check_rules();
    native_endpoint = "/unused";
    assert(parse_manifest("[[\"/bad-native\",\"native\",\"other/report\"]]") == -1);
    assert(parse_manifest("[[\"/native\",\"native\",\"report\"]]") == 0);
    assert(nodes[lookup("/native") - 1].kind == NATIVE);
    assert(parse_manifest("[[\"/work\",\"native-dir\",\"\"]]") == 0);
    assert(parse_manifest("[[\"/work/static\",\"bytes\"]]") == -1);
    assert(parse_manifest("[[\"/second\",\"native-dir\",\"\"]]") == -1);
    assert(!strcmp(mutable_name("/work/file"), "file"));
    assert(!strcmp(mutable_name("/work/sub/file"), "sub/file"));
    assert(!mutable_name("/workshop/file"));
    return 0;
}
