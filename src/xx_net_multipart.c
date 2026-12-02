/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#endif

#include "xx_net_internal.h"
#include "xxfclib/data/xx_data.h"

/*
 * The body is a sequence of segments:
 *
 *   for each part:  "--B\r\n" + part headers + "\r\n"   (header, memory)
 *                   content                              (memory or device)
 *                   "\r\n"
 *   then:           "--B--\r\n"
 *
 * A read at any position finds its segment, so the device is seekable and a
 * 307/308 redirect can replay the body from the start.
 */

typedef struct xx_net_part_s {
    char *header;
    size_t header_size;
    uint8_t *data; /* Owned content for fields and add_data parts. */
    size_t data_size;
    xx_io_device *device; /* Content read from a device instead. */
    int64_t offset;
    int64_t size;
    bool owns_device;
} xx_net_part_t;

struct xx_net_multipart_s {
    xx_list_t parts;
    char boundary[48];
    char *content_type;
    char closing[64];
    size_t closing_size;
    xx_io_device device;
    bool device_taken;
    int64_t position;
};

static void xx_net_part_release(void *element)
{
    xx_net_part_t *part = (xx_net_part_t *)element;

    xx_mem_free(part->header);
    xx_mem_free(part->data);

    if (part->owns_device && part->device) {
        xx_io_close(part->device);
    }

    xx_mem_zero(part, sizeof(*part));
}

static int64_t xx_net_part_content_size(const xx_net_part_t *part)
{
    return part->device ? part->size : (int64_t)part->data_size;
}

int64_t xx_net_multipart_size(const xx_net_multipart_t *multipart)
{
    int64_t total = 0;

    if (!multipart) {
        return -1;
    }

    for (size_t i = 0; i < xx_list_count(&multipart->parts); i++) {
        const xx_net_part_t *part = (const xx_net_part_t *)xx_list_at(&multipart->parts, i);

        total += (int64_t)part->header_size + xx_net_part_content_size(part) + 2;
    }

    return total + (int64_t)multipart->closing_size;
}

/* --- Device -------------------------------------------------------------- */

static xx_net_multipart_t *xx_net_multipart_of(xx_io_device *self)
{
    return self ? (xx_net_multipart_t *)self->priv : NULL;
}

/* Copy up to @p size bytes at the current position; returns bytes copied or -1. */
static ssize_t xx_net_multipart_read_cb(xx_io_device *self, void *buffer, size_t size)
{
    xx_net_multipart_t *multipart = xx_net_multipart_of(self);
    uint8_t *out = (uint8_t *)buffer;
    size_t done = 0;

    if (!multipart || (!buffer && size)) {
        return -1;
    }

    while (done < size) {
        int64_t base = 0;
        int64_t position = multipart->position;
        const uint8_t *source = NULL;
        int64_t segment_size = 0;
        xx_net_part_t *device_part = NULL;
        size_t take;
        size_t i;

        for (i = 0; i < xx_list_count(&multipart->parts); i++) {
            xx_net_part_t *part = (xx_net_part_t *)xx_list_at(&multipart->parts, i);
            int64_t content = xx_net_part_content_size(part);

            if (position < base + (int64_t)part->header_size) {
                source = (const uint8_t *)part->header;
                segment_size = (int64_t)part->header_size;
                break;
            }

            base += (int64_t)part->header_size;

            if (position < base + content) {
                if (part->device) {
                    device_part = part;
                } else {
                    source = part->data;
                }

                segment_size = content;
                break;
            }

            base += content;

            if (position < base + 2) {
                source = (const uint8_t *)"\r\n";
                segment_size = 2;
                break;
            }

            base += 2;
        }

        if (i == xx_list_count(&multipart->parts)) {
            if (position >= base + (int64_t)multipart->closing_size) {
                break; /* End of body. */
            }

            source = (const uint8_t *)multipart->closing;
            segment_size = (int64_t)multipart->closing_size;
        }

        {
            int64_t local = position - base;
            int64_t left = segment_size - local;

            take = ((int64_t)(size - done) < left) ? (size - done) : (size_t)left;

            if (device_part) {
                int64_t wanted = device_part->offset + local;
                ssize_t got;

                if ((xx_io_tell(device_part->device) != wanted) && (xx_io_seek64(device_part->device, wanted, XX_RT_SEEK_SET) != 0)) {
                    return done ? (ssize_t)done : -1;
                }

                got = xx_io_read(device_part->device, out + done, take);

                if (got <= 0) {
                    return done ? (ssize_t)done : -1;
                }

                take = (size_t)got;
            } else {
                xx_mem_copy(out + done, source + local, take);
            }
        }

        done += take;
        multipart->position += (int64_t)take;
    }

    return (ssize_t)done;
}

static ssize_t xx_net_multipart_write_cb(xx_io_device *self, const void *buffer, size_t size)
{
    (void)self;
    (void)buffer;
    (void)size;
    return -1;
}

static int xx_net_multipart_seek64_cb(xx_io_device *self, int64_t offset, int whence)
{
    xx_net_multipart_t *multipart = xx_net_multipart_of(self);
    int64_t total;
    int64_t target;

    if (!multipart) {
        return -1;
    }

    total = xx_net_multipart_size(multipart);

    switch (whence) {
        case XX_RT_SEEK_SET: target = offset; break;
        case XX_RT_SEEK_CUR: target = multipart->position + offset; break;
        case XX_RT_SEEK_END: target = total + offset; break;
        default: return -1;
    }

    if ((target < 0) || (target > total)) {
        return -1;
    }

    multipart->position = target;

    return 0;
}

static int xx_net_multipart_seek_cb(xx_io_device *self, long offset, int whence)
{
    return xx_net_multipart_seek64_cb(self, (int64_t)offset, whence);
}

static int64_t xx_net_multipart_tell_cb(xx_io_device *self)
{
    xx_net_multipart_t *multipart = xx_net_multipart_of(self);

    return multipart ? multipart->position : -1;
}

static int64_t xx_net_multipart_size_cb(xx_io_device *self)
{
    return xx_net_multipart_size(xx_net_multipart_of(self));
}

static int xx_net_multipart_close_cb(xx_io_device *self)
{
    /* The device lives inside the multipart object and dies with it. */
    (void)self;
    return 0;
}

/* --- Construction -------------------------------------------------------- */

static bool xx_net_make_boundary(xx_net_multipart_t *multipart)
{
    uint8_t bytes[16];

#if defined(_WIN32)
    if (!BCRYPT_SUCCESS(BCryptGenRandom(NULL, bytes, sizeof(bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
        return false;
    }
#else
    size_t filled = 0;
    int fd;

    do {
        fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        return false;
    }

    while (filled < sizeof(bytes)) {
        ssize_t got = read(fd, bytes + filled, sizeof(bytes) - filled);

        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) break;
        filled += (size_t)got;
    }
    close(fd);
    if (filled != sizeof(bytes)) {
        return false;
    }
#endif

    xx_rt_memcpy(multipart->boundary, "xxnetlib-", 9);
    return xx_data_to_hex(bytes, sizeof(bytes), multipart->boundary + 9, sizeof(multipart->boundary) - 9);
}

xx_net_multipart_t *xx_net_multipart_create(void)
{
    xx_net_multipart_t *multipart = (xx_net_multipart_t *)xx_mem_calloc(1, sizeof(xx_net_multipart_t));

    if (!multipart) {
        return NULL;
    }

    if (!xx_net_make_boundary(multipart)) {
        xx_mem_free(multipart);
        return NULL;
    }

    xx_list_init(&multipart->parts, sizeof(xx_net_part_t), xx_net_part_release);
    xx_rt_snprintf(multipart->closing, sizeof(multipart->closing), "--%s--\r\n", multipart->boundary);
    multipart->closing_size = xx_str_len(multipart->closing);
    multipart->content_type = xx_str_concat("multipart/form-data; boundary=", multipart->boundary);

    if (!multipart->content_type) {
        xx_net_multipart_destroy(multipart);
        return NULL;
    }

    multipart->device.read = xx_net_multipart_read_cb;
    multipart->device.write = xx_net_multipart_write_cb;
    multipart->device.seek = xx_net_multipart_seek_cb;
    multipart->device.seek64 = xx_net_multipart_seek64_cb;
    multipart->device.tell = xx_net_multipart_tell_cb;
    multipart->device.total_size = xx_net_multipart_size_cb;
    multipart->device.close = xx_net_multipart_close_cb;
    multipart->device.priv = multipart;

    return multipart;
}

void xx_net_multipart_destroy(xx_net_multipart_t *multipart)
{
    if (!multipart) {
        return;
    }

    xx_list_cleanup(&multipart->parts);
    xx_str_free(multipart->content_type);
    xx_mem_free(multipart);
}

/* Quote a name or file name the way browsers do (WHATWG "form-data"). */
static void xx_net_append_quoted(xx_buf_t *buf, const char *text)
{
    xx_buf_append_char(buf, '"');

    for (const char *p = text; *p; p++) {
        switch (*p) {
            case '\n': xx_buf_append_str(buf, "%0A"); break;
            case '\r': xx_buf_append_str(buf, "%0D"); break;
            case '"': xx_buf_append_str(buf, "%22"); break;
            default: xx_buf_append_char(buf, *p); break;
        }
    }

    xx_buf_append_char(buf, '"');
}

static bool xx_net_multipart_add_part(xx_net_multipart_t *multipart, const char *name, const char *filename, const char *content_type, xx_net_part_t *part)
{
    xx_buf_t header;

    if (!multipart || multipart->device_taken || !name || (content_type && !xx_net_header_value_valid(content_type))) {
        return false;
    }

    xx_buf_init(&header);
    xx_buf_appendf(&header, "--%s\r\nContent-Disposition: form-data; name=", multipart->boundary);
    xx_net_append_quoted(&header, name);

    if (filename) {
        xx_buf_append_str(&header, "; filename=");
        xx_net_append_quoted(&header, filename);
    }

    xx_buf_append_str(&header, "\r\n");

    if (content_type) {
        xx_buf_appendf(&header, "Content-Type: %s\r\n", content_type);
    }

    xx_buf_append_str(&header, "\r\n");

    part->header = xx_buf_detach(&header, &part->header_size);

    if (!part->header || !xx_list_append(&multipart->parts, part)) {
        return false;
    }

    return true;
}

static uint8_t *xx_net_copy_bytes(const void *data, size_t size)
{
    uint8_t *copy = (uint8_t *)xx_mem_alloc(size ? size : 1);

    if (copy && size) {
        xx_mem_copy(copy, data, size);
    }

    return copy;
}

bool xx_net_multipart_add_field(xx_net_multipart_t *multipart, const char *name, const char *value)
{
    xx_net_part_t part;

    if (!value) {
        return false;
    }

    xx_mem_zero(&part, sizeof(part));
    part.data_size = xx_str_len(value);
    part.data = xx_net_copy_bytes(value, part.data_size);

    if (!part.data || !xx_net_multipart_add_part(multipart, name, NULL, NULL, &part)) {
        xx_net_part_release(&part);
        return false;
    }

    return true;
}

bool xx_net_multipart_add_data(xx_net_multipart_t *multipart, const char *name, const char *filename, const char *content_type, const void *data, size_t size)
{
    xx_net_part_t part;

    if (!data && size) {
        return false;
    }

    xx_mem_zero(&part, sizeof(part));
    part.data_size = size;
    part.data = xx_net_copy_bytes(data, size);

    if (!part.data || !xx_net_multipart_add_part(multipart, name, filename ? filename : "", content_type ? content_type : "application/octet-stream", &part)) {
        xx_net_part_release(&part);
        return false;
    }

    return true;
}

static bool xx_net_multipart_add_device_ex(xx_net_multipart_t *multipart, const char *name, const char *filename, const char *content_type, xx_io_device *device,
                                           int64_t offset, int64_t size, bool owns_device)
{
    xx_net_part_t part;

    if (!device || (offset < 0)) {
        return false;
    }

    if (size < 0) {
        int64_t total = xx_io_total_size(device);

        if ((total < 0) || (total < offset)) {
            return false;
        }

        size = total - offset;
    }

    xx_mem_zero(&part, sizeof(part));
    part.device = device;
    part.offset = offset;
    part.size = size;

    if (!xx_net_multipart_add_part(multipart, name, filename ? filename : "", content_type ? content_type : "application/octet-stream", &part)) {
        /* The caller still owns a device that was not taken. */
        part.device = NULL;
        xx_net_part_release(&part);
        return false;
    }

    /* Ownership is recorded only once the part is in the list. */
    ((xx_net_part_t *)xx_list_last(&multipart->parts))->owns_device = owns_device;

    return true;
}

bool xx_net_multipart_add_device(xx_net_multipart_t *multipart, const char *name, const char *filename, const char *content_type, xx_io_device *device, int64_t offset,
                                 int64_t size)
{
    return xx_net_multipart_add_device_ex(multipart, name, filename, content_type, device, offset, size, false);
}

bool xx_net_multipart_add_file(xx_net_multipart_t *multipart, const char *name, const char *path, const char *filename, const char *content_type)
{
    xx_io_device *device;
    const char *leaf;

    if (!path) {
        return false;
    }

    leaf = path;

    for (const char *p = path; *p; p++) {
        if ((*p == '/') || (*p == '\\')) {
            leaf = p + 1;
        }
    }

    device = xx_io_file_open(path, "rb");

    if (!device) {
        return false;
    }

    if (!xx_net_multipart_add_device_ex(multipart, name, filename ? filename : leaf, content_type, device, 0, -1, true)) {
        xx_io_close(device);
        return false;
    }

    return true;
}

const char *xx_net_multipart_boundary(const xx_net_multipart_t *multipart)
{
    return multipart ? multipart->boundary : NULL;
}

const char *xx_net_multipart_content_type(const xx_net_multipart_t *multipart)
{
    return multipart ? multipart->content_type : NULL;
}

xx_io_device *xx_net_multipart_device(xx_net_multipart_t *multipart)
{
    if (!multipart) {
        return NULL;
    }

    multipart->device_taken = true;
    multipart->position = 0;

    return &multipart->device;
}

bool xx_net_request_set_multipart(xx_net_request_t *request, xx_net_multipart_t *multipart)
{
    xx_io_device *device;

    if (!request || !multipart) {
        return false;
    }

    device = xx_net_multipart_device(multipart);

    if (!xx_net_headers_set(&request->headers, "Content-Type", multipart->content_type, 0)) {
        return false;
    }

    xx_net_request_set_body_device(request, device, 0, xx_net_multipart_size(multipart));

    return true;
}
