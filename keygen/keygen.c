#include <stdio.h>
#include <string.h>
#include <openssl/md5.h>

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <HWID-16-hex-chars>\n", argv[0]);
        return 1;
    }
    const char *hwid = argv[1];
    if (strlen(hwid) != 16) {
        fprintf(stderr, "error: HWID must be exactly 16 hex characters (got %zu)\n",
                strlen(hwid));
        return 1;
    }

    unsigned char digest[MD5_DIGEST_LENGTH];
    MD5((const unsigned char *)hwid, 16, digest);

    for (int i = 0; i < MD5_DIGEST_LENGTH; ++i) {
        printf("%02x", digest[MD5_DIGEST_LENGTH - 1 - i]);
    }
    putchar('\n');
    return 0;
}
