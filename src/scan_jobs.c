#include "ft_nmap.h"
#include <errno.h>

atomic_int current_job = 0;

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

bool send_udp_probe(const t_thread_data *data, int port)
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

/* Envoie les sondes d'un port. Premier envoi : UNSENT -> PENDING.
 * Renvoi : uniquement les cases encore PENDING (pas encore de réponse). */
static void send_port_probes(int fd, const t_thread_data *data, int port, bool resend)
{
    for (int scan = 0; scan < SCAN_COUNT; scan++) {
        if (!data->types[scan])
            continue;
        atomic_uchar *cell = &data->results->state[scan][port];
        if (resend) {
            if (atomic_load(cell) != ST_PENDING)
                continue;
        }
        else {
            unsigned char st = ST_UNSENT;
            if (!atomic_compare_exchange_strong(cell, &st, ST_PENDING))
                continue;
        }
        if (scan == SCAN_UDP)
            send_udp_probe(data, port);
        else if (fd != -1)
            send_tcp_probe(fd, data, scan, port);
    }
}

/* Vrai quand plus aucune case du job n'attend de réponse */
static bool job_settled(const t_thread_data *data, int first, int last)
{
    for (int i = first; i < last; i++)
        for (int scan = 0; scan < SCAN_COUNT; scan++)
            if (data->types[scan]
                && atomic_load(&data->results->state[scan][data->ports[i]]) == ST_PENDING)
                return false;
    return true;
}

static long elapsed_ms(const struct timespec *start)
{
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    return (now.tv_sec - start->tv_sec) * 1000
           + (now.tv_nsec - start->tv_nsec) / 1000000;
}

/* Attend les réponses (remplies par le thread de capture) jusqu'à ce que
 * le job soit réglé ou que PROBE_WAIT_MS soit écoulé. */
static bool wait_job(const t_thread_data *data, int first, int last)
{
    struct timespec start;

    clock_gettime(CLOCK_MONOTONIC, &start);
    while (!job_settled(data, first, last)) {
        if (elapsed_ms(&start) >= PROBE_WAIT_MS)
            return false;
        usleep(POLL_US);
    }
    return true;
}

void *scan_worker(void *arg)
{
    const t_thread_data *data = (const t_thread_data *)arg;
    bool need_tcp = false;

    for (int scan = 0; scan < SCAN_COUNT; scan++)
        if (data->types[scan] && scan != SCAN_UDP)
            need_tcp = true;

    int fd = -1;
    if (need_tcp && (fd = open_tcp_sender(data->source)) == -1)
        return NULL;
    if (fd != -1 && !apply_ttl(fd, data->ttl)) {
        close(fd);
        return NULL;
    }

    while (1) {
        int job = atomic_fetch_add(&current_job, 1);
        if (job >= data->nb_jobs)
            break;
        int first = job * PORTS_PER_JOB;
        int last = first + PORTS_PER_JOB;
        if (last > data->nb_ports)
            last = data->nb_ports;

        for (int attempt = 0; attempt <= PROBE_RETRIES; attempt++) {
            for (int i = first; i < last; i++)
                send_port_probes(fd, data, data->ports[i], attempt > 0);
            if (wait_job(data, first, last))
                break;
        }
    }
    if (fd != -1)
        close(fd);
    return NULL;
}
