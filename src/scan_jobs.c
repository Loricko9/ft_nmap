#include "ft_nmap.h"
#include <errno.h>

atomic_int current_port = 1;

static const uint8_t scan_flags[SCAN_COUNT] = {
    [SCAN_SYN]  = TCP_FLAG_SYN,
    [SCAN_NULL] = 0,
    [SCAN_FIN]  = TCP_FLAG_FIN,
    [SCAN_XMAS] = TCP_FLAG_FIN | TCP_FLAG_PSH | TCP_FLAG_URG,
    [SCAN_ACK]  = TCP_FLAG_ACK,
    [SCAN_UDP]  = 0, /* géré plus tard */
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
            if (!data->types[scan] || scan == SCAN_UDP)
                continue;

            atomic_uchar *cell = &data->results->state[scan][port];
            unsigned char st = ST_UNSENT;
            /* UNSENT -> PENDING avant l'envoi, pour ne pas rater la réponse.
               Si la case est déjà résolue (open/closed...), on ne renvoie rien. */
            if (!atomic_compare_exchange_strong(cell, &st, ST_PENDING)
                && st != ST_PENDING)
                continue;
            send_tcp_probe(fd, data, scan, port);
        }
    }
    close(fd);
    return NULL;
}
