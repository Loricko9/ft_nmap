#include "ft_nmap.h"
#include <errno.h>

atomic_int current_port = 1;

static const uint8_t scan_flags[SCAN_COUNT] = {
    [SCAN_SYN]  = TCP_FLAG_SYN,
    [SCAN_NULL] = 0,
    [SCAN_FIN]  = TCP_FLAG_FIN,
    [SCAN_XMAS] = TCP_FLAG_FIN | TCP_FLAG_PSH | TCP_FLAG_URG,
    [SCAN_ACK]  = TCP_FLAG_ACK,
    [SCAN_UDP]  = 0,
};

static bool send_retry(int fd, const void *buf, size_t len,
                       const struct sockaddr_in *dst)
{
    for (int attempt = 0; attempt < 50; attempt++) {
        if (sendto(fd, buf, len, 0, (const struct sockaddr *)dst, sizeof(*dst)) != -1)
            return true;
        if (errno != ENOBUFS && errno != EAGAIN && errno != EINTR) {
            perror("ft_nmap: sendto");
            return false;
        }
        usleep(500 * (attempt + 1));
    }
    return false;
}

static size_t udp_payload(int port, uint8_t *buf, size_t max)
{
    static const uint8_t dns[] = {
        0x13, 0x37, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, /* en-tête */
        0x00, 0x00, 0x02, 0x00, 0x01                                            /* "." NS IN */
    };

    if (port == 53 && max >= sizeof(dns)) {
        memcpy(buf, dns, sizeof(dns));
        return sizeof(dns);
    }
    if (port == 123 && max >= 48) {
        memset(buf, 0, 48);
        buf[0] = 0x1b;
        return 48;
    }
    return 0;
}

static bool send_udp_probe(const t_thread_data *data, int port)
{
    struct sockaddr_in to = {0};
    uint8_t payload[64];
    size_t len = udp_payload(port, payload, sizeof(payload));

    to.sin_family = AF_INET;
    to.sin_addr = data->destination;
    to.sin_port = htons(port);
    return send_retry(data->udp_fd, payload, len, &to);
}

static bool send_tcp_probe(int fd, const t_thread_data *data, int scan, int port)
{
    uint8_t tcp[TCP_HEADER_SIZE];
    struct sockaddr_in dst = {0};

    build_tcp_header(tcp, SRC_PORT_BASE + scan, port, 0x1000 + port, scan_flags[scan]);
    finalize_tcp_checksum(tcp, data->source, data->destination);

    dst.sin_family = AF_INET;
    dst.sin_addr = data->destination;
    if (!send_retry(fd, tcp, sizeof(tcp), &dst)) {
        perror("ft_nmap: sendto");
        return false;
    }
    return true;
}

void *scan_worker(void *arg)
{
    const t_thread_data *data = (const t_thread_data *)arg;

    int fd = open_tcp_sender(data->source);
    if (fd == -1)
        return NULL;

    while (1) {
        int port = atomic_fetch_add(&current_port, 1);
        if (port >= MAX_PORTS)
            break;
        if (!is_port_set(data->port_bitmap, port))
            continue;
        for (int scan = 0; scan < SCAN_COUNT; scan++) {
            if (!data->types[scan])
                continue;

            atomic_uchar *cell = &data->results->state[scan][port];
            unsigned char st = ST_UNSENT;
            if (!atomic_compare_exchange_strong(cell, &st, ST_PENDING)
                && st != ST_PENDING)
                continue;
            if (scan == SCAN_UDP)
                send_udp_probe(data, port);
            else
                send_tcp_probe(fd, data, scan, port);
        }
    }
    close(fd);
    return NULL;
}
