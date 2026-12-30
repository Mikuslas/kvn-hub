/*
 * LD_PRELOAD shim to work around EBUSY errors when Cisco AnyConnect
 * tries to rename or remove /etc/resolv.conf and /etc/hosts in Docker.
 *
 * In Docker, these files are bind-mounted from the host, so rename()
 * and remove() fail with EBUSY. This shim intercepts those calls and
 * falls back to copying the file contents instead.
 *
 * Build: gcc -shared -fPIC -o libkvn_rename.so kvn_rename_shim.c -ldl
 * Use:   LD_PRELOAD=/usr/local/lib/libkvn_rename.so vpnagentd
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int is_docker_bind_etc(const char *p) {
    return p && (strcmp(p, "/etc/resolv.conf") == 0 || strcmp(p, "/etc/hosts") == 0);
}

static int copy_file(const char *src, const char *dst, int create_dst, int unlink_src) {
    int in_fd = open(src, O_RDONLY);
    if (in_fd < 0) return -1;
    
    int flags = O_WRONLY | O_TRUNC | (create_dst ? O_CREAT : 0);
    int out_fd = open(dst, flags, 0644);
    if (out_fd < 0) {
        int e = errno;
        close(in_fd);
        errno = e;
        return -1;
    }
    
    char buf[8192];
    ssize_t n;
    while ((n = read(in_fd, buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(out_fd, buf + off, (size_t)(n - off));
            if (w < 0) {
                int e = errno;
                close(in_fd);
                close(out_fd);
                errno = e;
                return -1;
            }
            off += w;
        }
    }
    
    int rerr = (n < 0) ? errno : 0;
    close(in_fd);
    close(out_fd);
    
    if (rerr) {
        errno = rerr;
        return -1;
    }
    
    if (unlink_src) unlink(src);
    return 0;
}

int rename(const char *oldpath, const char *newpath) {
    static int (*real_rename)(const char *, const char *) = NULL;
    if (!real_rename) real_rename = dlsym(RTLD_NEXT, "rename");
    
    int rc = real_rename(oldpath, newpath);
    if (rc < 0 && errno == EBUSY) {
        if (is_docker_bind_etc(oldpath)) {
            return copy_file(oldpath, newpath, 1, 0);
        }
        if (is_docker_bind_etc(newpath)) {
            return copy_file(oldpath, newpath, 0, 1);
        }
    }
    return rc;
}

int remove(const char *path) {
    static int (*real_remove)(const char *) = NULL;
    if (!real_remove) real_remove = dlsym(RTLD_NEXT, "remove");
    
    int rc = real_remove(path);
    if (rc < 0 && errno == EBUSY && is_docker_bind_etc(path)) {
        return 0;
    }
    return rc;
}
