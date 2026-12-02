/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

#include "xx_net_check.h"
#include "xxnetlib/xxnetlib.h"

#include <stdlib.h>

static const char g_file_name[] = "xxnetlib_multipart_test.txt";

static void append_part(xx_buf_t *buf, const char *boundary, const char *disposition, const char *content_type, const void *data, size_t size)
{
    xx_buf_appendf(buf, "--%s\r\nContent-Disposition: form-data; %s\r\n", boundary, disposition);

    if (content_type) {
        xx_buf_appendf(buf, "Content-Type: %s\r\n", content_type);
    }

    xx_buf_append_str(buf, "\r\n");
    xx_buf_append(buf, data, size);
    xx_buf_append_str(buf, "\r\n");
}

/* Read the whole device in pieces of @p step bytes. */
static void read_all(xx_io_device *device, size_t step, xx_buf_t *out)
{
    char piece[4096];

    for (;;) {
        ssize_t got = xx_io_read(device, piece, step);

        if (got <= 0) {
            break;
        }

        xx_buf_append(out, piece, (size_t)got);
    }
}

int main(void)
{
    static const char device_data[] = "DEVICEDATA";
    static const char blob[] = {0, 1, 2};
    xx_net_multipart_t *multipart = xx_net_multipart_create();
    xx_io_device *memory = xx_io_mem_open_ro(device_data, sizeof(device_data) - 1);
    xx_io_device *body;
    xx_net_request_t request;
    xx_buf_t expected;
    xx_buf_t actual;
    const char *boundary;
    size_t first_slice;
    size_t second_slice;
    char content_type[128];
    FILE *file = fopen(g_file_name, "wb");

    XX_CHECK(multipart != NULL);
    XX_CHECK(memory != NULL);
    XX_CHECK(file != NULL);

    if (!multipart || !memory || !file) {
        return XX_CHECK_RESULT();
    }

    fputs("file content", file);
    fclose(file);

    boundary = xx_net_multipart_boundary(multipart);
    XX_CHECK(strncmp(boundary, "xxnetlib-", 9) == 0);
    XX_CHECK_INT(strlen(boundary), 9 + 32);
    XX_CHECK_INT(strspn(boundary + 9, "0123456789abcdefABCDEF"), 32);

    snprintf(content_type, sizeof(content_type), "multipart/form-data; boundary=%s", boundary);
    XX_CHECK_STR(xx_net_multipart_content_type(multipart), content_type);

    {
        /* Two objects never share a boundary. */
        xx_net_multipart_t *other = xx_net_multipart_create();

        XX_CHECK(strcmp(xx_net_multipart_boundary(other), boundary) != 0);
        xx_net_multipart_destroy(other);
    }

    XX_CHECK(xx_net_multipart_add_field(multipart, "name", "value"));
    XX_CHECK(xx_net_multipart_add_data(multipart, "blob", "a.bin", NULL, blob, sizeof(blob)));
    XX_CHECK(xx_net_multipart_add_device(multipart, "dev", "d.txt", "text/plain", memory, 2, 4));
    XX_CHECK(xx_net_multipart_add_device(multipart, "tail", "t.txt", "text/plain", memory, 6, 4));
    XX_CHECK(xx_net_multipart_add_file(multipart, "file", g_file_name, NULL, NULL));
    XX_CHECK(xx_net_multipart_add_field(multipart, "we\"ird\r\n", "x"));
    XX_CHECK(!xx_net_multipart_add_file(multipart, "file", "does/not/exist.bin", NULL, NULL));
    XX_CHECK(!xx_net_multipart_add_data(multipart, "bad", "f", "text/plain\r\nX: y", "", 0));
    XX_CHECK(!xx_net_multipart_add_field(multipart, NULL, "x"));

    xx_buf_init(&expected);
    append_part(&expected, boundary, "name=\"name\"", NULL, "value", 5);
    append_part(&expected, boundary, "name=\"blob\"; filename=\"a.bin\"", "application/octet-stream", blob, sizeof(blob));
    append_part(&expected, boundary, "name=\"dev\"; filename=\"d.txt\"", "text/plain", "VICE", 4);
    first_slice = expected.size - 6; /* Four content bytes and the trailing CRLF. */
    append_part(&expected, boundary, "name=\"tail\"; filename=\"t.txt\"", "text/plain", "DATA", 4);
    second_slice = expected.size - 6;
    xx_buf_appendf(&expected, "--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\n", boundary, g_file_name);
    xx_buf_append_str(&expected, "Content-Type: application/octet-stream\r\n\r\nfile content\r\n");
    append_part(&expected, boundary, "name=\"we%22ird%0D%0A\"", NULL, "x", 1);
    xx_buf_appendf(&expected, "--%s--\r\n", boundary);

    XX_CHECK_INT(xx_net_multipart_size(multipart), expected.size);

    body = xx_net_multipart_device(multipart);
    XX_CHECK_INT(xx_io_total_size(body), expected.size);

    /* Small reads cross every segment boundary. */
    xx_buf_init(&actual);
    read_all(body, 7, &actual);
    XX_CHECK_INT(actual.size, expected.size);
    XX_CHECK(actual.size == expected.size && memcmp(actual.data, expected.data, expected.size) == 0);

    /* Rewind and read again in one go, as a 307 replay would. */
    XX_CHECK_INT(xx_io_seek64(body, 0, XX_RT_SEEK_SET), 0);
    xx_buf_clear(&actual);
    read_all(body, 4096, &actual);
    XX_CHECK(actual.size == expected.size && memcmp(actual.data, expected.data, expected.size) == 0);

    /* Two slices can borrow one device. Moving between them must restore
     * the underlying position before continuing a partial read. */
    {
        char byte = 0;
        int64_t offset = (int64_t)first_slice + 1;

        XX_CHECK_INT(xx_io_seek64(body, (int64_t)first_slice, XX_RT_SEEK_SET), 0);
        XX_CHECK_INT(xx_io_read(body, &byte, 1), 1);
        XX_CHECK_INT(byte, 'V');
        XX_CHECK_INT(xx_io_seek64(body, (int64_t)second_slice, XX_RT_SEEK_SET), 0);
        XX_CHECK_INT(xx_io_read(body, &byte, 1), 1);
        XX_CHECK_INT(byte, 'D');

        XX_CHECK_INT(xx_io_seek64(body, offset, XX_RT_SEEK_SET), 0);
        XX_CHECK_INT(xx_io_tell(body), offset);
        xx_buf_clear(&actual);
        read_all(body, 5, &actual);
        XX_CHECK_INT(actual.size, expected.size - (size_t)offset);
        XX_CHECK(memcmp(actual.data, expected.data + offset, actual.size) == 0);
    }

    XX_CHECK_INT(xx_io_seek64(body, 0, XX_RT_SEEK_END), 0);
    XX_CHECK_INT(xx_io_read(body, actual.data, 1), 0);
    XX_CHECK(xx_io_seek64(body, 1, XX_RT_SEEK_END) != 0);
    XX_CHECK(xx_io_seek64(body, -1, XX_RT_SEEK_SET) != 0);
    XX_CHECK(xx_io_write(body, "x", 1) < 0);

    /* Parts can no longer be added once the body is being read. */
    XX_CHECK(!xx_net_multipart_add_field(multipart, "late", "x"));

    xx_net_request_init(&request);
    XX_CHECK(xx_net_request_set_multipart(&request, multipart));
    XX_CHECK_STR(xx_net_headers_get(&request.headers, "Content-Type"), content_type);
    XX_CHECK_INT(request.body_kind, XX_NET_BODY_DEVICE);
    XX_CHECK(request.body_device == body);
    XX_CHECK_INT(request.body_device_size, expected.size);
    xx_net_request_free(&request);

    xx_buf_free(&actual);
    xx_buf_free(&expected);
    xx_net_multipart_destroy(multipart);
    xx_io_close(memory);
    remove(g_file_name);

    return XX_CHECK_RESULT();
}
