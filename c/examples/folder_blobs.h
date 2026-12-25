/* A folder as the library's blobs (lantern_blob_callbacks), in plain POSIX, for demo_server.c's --state: a
 * file per blob, which its owner alone reads. A blob is written under a temporary name, synced and renamed
 * over the old one, so that a crash leaves the old bytes or the new ones, never a mix. */
#ifndef LANTERN_DEMO_FOLDER_BLOBS_H
#define LANTERN_DEMO_FOLDER_BLOBS_H

#include <lantern/lantern.h>

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct folder_blobs
{
    int folder; /* its descriptor */
} folder_blobs;

static lantern_status blobs_error(lantern_error* error, const char* what)
{
    snprintf(error->detail, sizeof(error->detail), "%s: %s", what, strerror(errno));
    return LANTERN_ERROR_STORAGE;
}

/* Makes the folder when it is not there, and opens it */
static bool blobs_open(folder_blobs* blobs, const char* path)
{
    if (mkdir(path, 0700) != 0 && errno != EEXIST)
        return false;
    blobs->folder = open(path, O_RDONLY | O_DIRECTORY);
    return blobs->folder >= 0;
}

static bool blobs_put(int fd, const uint8_t* bytes, size_t size)
{
    while (size > 0)
    {
        const ssize_t put = write(fd, bytes, size);
        if (put < 0 && errno == EINTR)
            continue;
        if (put <= 0)
            return false;
        bytes += put;
        size -= (size_t)put;
    }
    return true;
}

/* A blob's name is a file's: no '/', and it does not start with '.' */
static lantern_status blobs_read(
    void* user, lantern_str name, size_t max_bytes, lantern_blob_sink* sink, lantern_error* error)
{
    const folder_blobs* blobs = user;
    const int fd              = openat(blobs->folder, name.data, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return errno == ENOENT ? LANTERN_OK : blobs_error(error, "cannot open a blob");
    struct stat about;
    if (fstat(fd, &about) != 0 || !S_ISREG(about.st_mode))
    {
        close(fd);
        return blobs_error(error, "a blob is not a file");
    }
    const size_t size = (size_t)about.st_size;
    if (size > max_bytes)
    {
        close(fd);
        lantern_error_set(error, LANTERN_ERROR_LIMIT, "a blob is larger than the store reads");
        return LANTERN_ERROR_LIMIT;
    }
    uint8_t* bytes = malloc(size + 1);
    size_t got     = 0;
    while (bytes != NULL && got < size)
    {
        const ssize_t more = read(fd, bytes + got, size - got);
        if (more < 0 && errno == EINTR)
            continue;
        if (more <= 0)
            break;
        got += (size_t)more;
    }
    close(fd);
    lantern_status status = LANTERN_ERROR_MEMORY;
    if (bytes != NULL)
        status = got == size ? lantern_blob_sink_set(sink, bytes, size)
                             : blobs_error(error, "cannot read a blob");
    free(bytes);
    return status;
}

static lantern_status blobs_write(
    void* user, lantern_str name, const uint8_t* bytes, size_t size, lantern_error* error)
{
    const folder_blobs* blobs = user;
    char temporary[128];
    snprintf(temporary, sizeof(temporary), ".%s.tmp", name.data);
    const int fd = openat(blobs->folder, temporary, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return blobs_error(error, "cannot write a blob");
    const bool written = blobs_put(fd, bytes, size) && fsync(fd) == 0;
    if (close(fd) != 0 || !written || renameat(blobs->folder, temporary, blobs->folder, name.data) != 0)
    {
        const lantern_status status = blobs_error(error, "cannot write a blob");
        unlinkat(blobs->folder, temporary, 0);
        return status;
    }
    /* The rename itself must outlive a crash */
    return fsync(blobs->folder) == 0 ? LANTERN_OK : blobs_error(error, "cannot sync the folder");
}

static lantern_status blobs_append(
    void* user, lantern_str name, const uint8_t* bytes, size_t size, lantern_error* error)
{
    const folder_blobs* blobs = user;
    const int fd = openat(blobs->folder, name.data, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0600);
    if (fd < 0)
        return blobs_error(error, "cannot add to a blob");
    /* Not synced: only a power cut loses the last events, and no answer waits for the disk */
    const bool written = blobs_put(fd, bytes, size);
    return close(fd) == 0 && written ? LANTERN_OK : blobs_error(error, "cannot add to a blob");
}

static lantern_status blobs_remove(void* user, lantern_str name, lantern_error* error)
{
    const folder_blobs* blobs = user;
    if (unlinkat(blobs->folder, name.data, 0) != 0 && errno != ENOENT)
        return blobs_error(error, "cannot remove a blob");
    return fsync(blobs->folder) == 0 ? LANTERN_OK : blobs_error(error, "cannot sync the folder");
}

static void blobs_release(void* user)
{
    folder_blobs* blobs = user;
    close(blobs->folder);
}

#endif
