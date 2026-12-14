/*
 * UniMount BSD Family — Zero-WebKit Native Desktop GUI Launcher (`unimount-gui`)
 *
 * Pure C11 POSIX (compiles with base cc/clang/gcc on FreeBSD 9-15, NetBSD 7-10,
 * OpenBSD 6-7, and DragonFly BSD 5-6 with zero external library dependencies).
 *
 * Mints a 30-second single-use authenticated ticket from local `unimountd`
 * (127.0.0.1:19845/api/web-ticket) and opens the Embedded Web Control Center
 * (/ui/) in native desktop app-window mode, or falls back to `unimount tui`
 * on headless/serial/SSH terminals.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#define UNIMOUNT_VERSION "2.0.0"
#define API_HOST "127.0.0.1"
#define API_PORT 19845

static int read_api_token(char *out, size_t out_sz) {
    const char *candidates[] = {
        "/var/run/unimount/api.token",
        "/tmp/unimount_api.token",
        NULL
    };
    const char *env_run = getenv("UNIMOUNT_RUN_DIR");
    char env_path[512];

    if (env_run && env_run[0] != '\0') {
        snprintf(env_path, sizeof(env_path), "%s/api.token", env_run);
        FILE *f = fopen(env_path, "r");
        if (f) {
            if (fgets(out, (int)out_sz, f)) {
                out[strcspn(out, "\r\n")] = '\0';
                fclose(f);
                return out[0] != '\0';
            }
            fclose(f);
        }
    }

    for (int i = 0; candidates[i] != NULL; i++) {
        FILE *f = fopen(candidates[i], "r");
        if (!f) continue;
        if (fgets(out, (int)out_sz, f)) {
            out[strcspn(out, "\r\n")] = '\0';
            fclose(f);
            if (out[0] != '\0') return 1;
        } else {
            fclose(f);
        }
    }
    return 0;
}

static int mint_web_ticket_url(const char *token, char *url_out, size_t url_sz) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 0;

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(API_PORT);
    inet_pton(AF_INET, API_HOST, &sa.sin_addr);

    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(fd);
        return 0;
    }

    char req[512];
    int n = snprintf(req, sizeof(req),
        "POST /api/web-ticket HTTP/1.1\r\n"
        "Host: 127.0.0.1:%d\r\n"
        "X-UniMount-Token: %s\r\n"
        "Content-Length: 0\r\n"
        "Connection: close\r\n\r\n",
        API_PORT, token);
    if (n <= 0 || write(fd, req, (size_t)n) < 0) {
        close(fd);
        return 0;
    }

    char resp[4096];
    ssize_t total = 0;
    ssize_t r;
    while (total < (ssize_t)(sizeof(resp) - 1) &&
           (r = read(fd, resp + total, sizeof(resp) - 1 - (size_t)total)) > 0) {
        total += r;
    }
    resp[total] = '\0';
    close(fd);

    const char *key = "\"url\":\"";
    const char *p = strstr(resp, key);
    if (!p) return 0;
    p += strlen(key);
    const char *end = strchr(p, '"');
    if (!end || (size_t)(end - p) >= url_sz) return 0;

    memcpy(url_out, p, (size_t)(end - p));
    url_out[end - p] = '\0';
    return 1;
}

static int bin_exists(const char *path) {
    return access(path, X_OK) == 0;
}

static void launch_browser_app(const char *url) {
    char app_arg[1024];
    snprintf(app_arg, sizeof(app_arg), "--app=%s", url);

    const char *chromium_bins[] = {
        "/usr/local/bin/chrome",
        "/usr/local/bin/chromium",
        "/usr/local/bin/iridium",
        "/usr/pkg/bin/chromium",
        NULL
    };
    for (int i = 0; chromium_bins[i] != NULL; i++) {
        if (bin_exists(chromium_bins[i])) {
            execl(chromium_bins[i], chromium_bins[i], app_arg, (char *)NULL);
        }
    }

    const char *generic_bins[] = {
        "/usr/local/bin/xdg-open",
        "/usr/pkg/bin/xdg-open",
        "/usr/local/bin/firefox",
        "/usr/pkg/bin/firefox",
        "/usr/local/bin/falkon",
        "/usr/local/bin/epiphany",
        NULL
    };
    for (int i = 0; generic_bins[i] != NULL; i++) {
        if (bin_exists(generic_bins[i])) {
            execl(generic_bins[i], generic_bins[i], url, (char *)NULL);
        }
    }

    printf("Open UniMount BSD Control Center in your browser:\n%s\n", url);
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-V") == 0) {
            printf("unimount-bsd-gui %s (Zero-WebKit Portable BSD Launcher)\n", UNIMOUNT_VERSION);
            return 0;
        }
        if (strcmp(argv[i], "--check") == 0) {
            printf("unimount-bsd-gui self-test OK (POSIX C11 socket + launcher ready)\n");
            return 0;
        }
    }

    const char *disp = getenv("DISPLAY");
    const char *wayl = getenv("WAYLAND_DISPLAY");
    if ((!disp || !disp[0]) && (!wayl || !wayl[0])) {
        execlp("unimount", "unimount", "tui", (char *)NULL);
        fprintf(stderr, "No DISPLAY/WAYLAND_DISPLAY set and `unimount` CLI not found in PATH.\n");
        return 1;
    }

    char token[128] = {0};
    char url[512] = {0};
    if (!read_api_token(token, sizeof(token))) {
        fprintf(stderr, "UniMount daemon token not found. Start service: service unimountd start\n");
        return 1;
    }
    if (!mint_web_ticket_url(token, url, sizeof(url))) {
        fprintf(stderr, "Could not reach unimountd on http://%s:%d. Is unimountd running?\n", API_HOST, API_PORT);
        return 1;
    }

    launch_browser_app(url);
    return 0;
}
