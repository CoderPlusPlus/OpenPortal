#include <android/log.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <sys/stat.h>

#define TAG "PZ"
#define LOGF(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)

int main(void) {
    errno = 0;
    int fd = open("/data/system/packages.xml", O_RDWR);
    LOGF("open_rdwr=%d errno=%d(%s)", fd, errno, strerror(errno));
    if (fd >= 0) {
        struct stat st; fstat(fd, &st);
        LOGF("size=%lld", (long long)st.st_size);
        char buf[64];
        ssize_t n = pread(fd, buf, sizeof(buf), 0);
        LOGF("pread=%zd", n);
        if (n > 0) {
            errno = 0;
            ssize_t w = pwrite(fd, buf, (size_t)n, 0);
            LOGF("pwrite_same=%zd errno=%d(%s)", w, errno, strerror(errno));
        }
        close(fd);
    }
    errno = 0;
    int r = open("/data/system/packages.list", O_RDONLY);
    LOGF("packages_list_read=%d errno=%d(%s)", r, errno, strerror(errno));
    if (r >= 0) close(r);
    LOGF("done");
    return 0;
}
