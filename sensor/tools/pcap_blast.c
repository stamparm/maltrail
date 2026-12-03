// pcap_blast IFACE PCAP SECONDS [PPS]: send a pcap's frames out of IFACE in a loop, PPS packets
// per second (0: as fast as possible), for SECONDS. One process per core; see live_bench.py.
//
// sendmmsg in batches of 256 rather than tcpreplay's one syscall per packet: on a Ryzen 9 5900X
// with the kernel's speculation mitigations, tcpreplay reached 1.4 Mpps per core and 6.9 across
// six, this 2.2 per core and 13.2 across six - and the generator has to outrun the sensor.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#define BATCH 256

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: pcap_blast IFACE PCAP SECONDS [PPS]\n");
        return 2;
    }
    double seconds = atof(argv[3]), pps = argc > 4 ? atof(argv[4]) : 0;
    FILE *f = fopen(argv[2], "rb");
    if (!f) {
        perror(argv[2]);
        return 1;
    }
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    unsigned char *buf = malloc(size);
    if (!buf || fread(buf, 1, size, f) != (size_t)size || size < 24 || *(unsigned *)buf != 0xa1b2c3d4) {
        fprintf(stderr, "%s: not a little-endian microsecond pcap\n", argv[2]);
        return 1;
    }
    long n = 0, cap = 1 << 16;
    struct iovec *iov = malloc(cap * sizeof *iov);
    for (long off = 24; off + 16 <= size;) {
        unsigned len = *(unsigned *)(buf + off + 8);
        if (off + 16 + (long)len > size)
            break;
        if (n == cap)
            iov = realloc(iov, (cap *= 2) * sizeof *iov);
        iov[n].iov_base = buf + off + 16;
        iov[n].iov_len = len;
        n++;
        off += 16 + len;
    }
    if (n == 0) {
        fprintf(stderr, "%s: no packets\n", argv[2]);
        return 1;
    }
    int s = socket(AF_PACKET, SOCK_RAW, 0), one = 1;
    if (s < 0) {
        perror("socket");
        return 1;
    }
    setsockopt(s, SOL_PACKET, PACKET_QDISC_BYPASS, &one, sizeof one);
    struct sockaddr_ll sll = {0};
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = if_nametoindex(argv[1]);
    if (bind(s, (struct sockaddr *)&sll, sizeof sll) < 0) {
        perror(argv[1]);
        return 1;
    }
    struct mmsghdr msgs[BATCH];
    memset(msgs, 0, sizeof msgs);
    long sent = 0, i = 0;
    double start = now(), t;
    while ((t = now()) < start + seconds) {
        if (pps > 0 && sent > (t - start) * pps)
            continue;
        for (int k = 0; k < BATCH; k++) {
            msgs[k].msg_hdr.msg_iov = &iov[(i + k) % n];
            msgs[k].msg_hdr.msg_iovlen = 1;
        }
        int r = sendmmsg(s, msgs, BATCH, 0);
        if (r > 0) {
            sent += r;
            i = (i + r) % n;
        }
    }
    printf("sent %ld packets in %.3f s\n", sent, now() - start);
    return 0;
}
