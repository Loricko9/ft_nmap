#include "ft_nmap.h"

/* Lance n workers ; si aucun thread ne peut être créé, le thread
 * principal fait le travail lui-même. */
static void	create_threads(const t_thread_data *data, size_t n)
{
	pthread_t	*threads = malloc(sizeof(pthread_t) * n);
	size_t		created = 0;

	if (threads) {
		while (created < n
			&& pthread_create(&threads[created], NULL, scan_worker, (void *)data) == 0)
			created++;
	}
	if (created < n)
		fprintf(stderr, "ft_nmap: only %zu/%zu threads created\n", created, n);
	if (created == 0)
		scan_worker((void *)data);
	for (size_t i = 0; i < created; i++)
		pthread_join(threads[i], NULL);
	free(threads);
}

static int open_udp_socket(struct in_addr source, int ttl)
{
    struct sockaddr_in me = {0};
    int fd = socket(AF_INET, SOCK_DGRAM, 0);

    if (fd == -1) {
        perror("ft_nmap: udp socket");
        return -1;
    }
    me.sin_family = AF_INET;
    me.sin_addr = source;                       /* même IP que celle des sondes TCP */
    me.sin_port = htons(SRC_PORT_BASE + SCAN_UDP);
    if (bind(fd, (struct sockaddr *)&me, sizeof(me)) == -1) {
        perror("ft_nmap: udp bind");
        close(fd);
        return -1;
    }
    if (!apply_ttl(fd, ttl)) {
        close(fd);
        return -1;
    }
    return fd;
}

static void run_jobs(const t_thread_data *data, const t_info *info)
{
    size_t n = info->nb_threads;

    atomic_store(&current_job, 0);
    if (n > (size_t)data->nb_jobs)
        n = data->nb_jobs;          /* inutile d'avoir plus de threads que de jobs */
    if (n == 0)
        scan_worker((void *)data);
    else
        create_threads(data, n);
}

static int count_pending_udp(const t_thread_data *data)
{
    int pending = 0;

    for (int i = 0; i < data->nb_ports; i++)
        if (atomic_load(&data->results->state[SCAN_UDP][data->ports[i]]) == ST_PENDING)
            pending++;
    return pending;
}

/* Une cible qui répond « ICMP port unreachable » le fait à ~1/s : on renvoie
 * les sondes UDP sans réponse tant que chaque tour apporte du nouveau. */
static void retry_udp(const t_thread_data *data, t_capture *cap)
{
    int pending = count_pending_udp(data);

    for (int round = 0; round < UDP_RETRY_MAX && pending > 0; round++) {
        if (atomic_load(&cap->udp_unreach) == 0)
            return;                 /* la cible ne répond jamais en ICMP : le silence est fiable */
        for (int i = 0; i < data->nb_ports; i++)
            if (atomic_load(&data->results->state[SCAN_UDP][data->ports[i]]) == ST_PENDING)
                send_udp_probe(data, data->ports[i]);
        usleep(UDP_RETRY_GAP_MS * 1000);
        int now = count_pending_udp(data);
        if (now == pending)
            return;                 /* aucun progrès : les restants sont Open|Filtered */
        pending = now;
    }
}

/* Transforme le bitmap en tableau de ports, pour découper en jobs */
static int *collect_ports(const t_info *info, int *count)
{
    int n = 0;

    for (int port = 1; port < MAX_PORTS; port++)
        if (is_port_set(info->port_bitmap, port))
            n++;
    int *ports = malloc(sizeof(int) * (n ? n : 1));
    if (!ports)
        return NULL;
    n = 0;
    for (int port = 1; port < MAX_PORTS; port++)
        if (is_port_set(info->port_bitmap, port))
            ports[n++] = port;
    *count = n;
    return ports;
}

static void settle_pending(t_results *res, const t_info *info)
{
    for (int scan = 0; scan < SCAN_COUNT; scan++) {
        if (!info->types[scan])
            continue;
        unsigned char def = (scan == SCAN_SYN || scan == SCAN_ACK)
                            ? ST_FILTERED : ST_OPEN_FILTERED;
        for (int port = 1; port < MAX_PORTS; port++) {
            unsigned char expected = ST_PENDING;
            atomic_compare_exchange_strong(&res->state[scan][port], &expected, def);
        }
    }
}

/* Bonus DNS inverse (IP -> nom), fait dans un thread PENDANT le scan :
 * une résolution lente (~0,6 s) ne rallonge pas le programme. */
enum { RDNS_RUNNING, RDNS_DONE, RDNS_ABANDONED };

typedef struct s_rdns
{
    struct sockaddr_in  addr;
    char                name[NI_MAXHOST];
    atomic_int          state;
    pthread_t           thread;
    struct timespec     start;
}   t_rdns;

static void *rdns_worker(void *arg)
{
    t_rdns *r = arg;

    if (getnameinfo((struct sockaddr *)&r->addr, sizeof(r->addr), r->name,
                    sizeof(r->name), NULL, 0, NI_NAMEREQD) != 0)
        r->name[0] = '\0';
    int expected = RDNS_RUNNING;
    if (!atomic_compare_exchange_strong(&r->state, &expected, RDNS_DONE))
        free(r);                    /* le scan est fini et ne l'attend plus */
    return NULL;
}

static t_rdns *rdns_start(const struct sockaddr_in *addr)
{
    t_rdns *r = calloc(1, sizeof(*r));

    if (!r)
        return NULL;
    r->addr = *addr;
    atomic_init(&r->state, RDNS_RUNNING);
    clock_gettime(CLOCK_MONOTONIC, &r->start);
    if (pthread_create(&r->thread, NULL, rdns_worker, r) != 0) {
        free(r);
        return NULL;
    }
    return r;
}

/* Récupère le nom si la résolution a fini, en attendant au plus jusqu'à
 * RDNS_WAIT_MS après son lancement ; sinon on l'abandonne. */
static void rdns_finish(t_rdns *r, char *out, size_t size)
{
    out[0] = '\0';
    if (!r)
        return;
    while (atomic_load(&r->state) == RDNS_RUNNING) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if ((now.tv_sec - r->start.tv_sec) * 1000
            + (now.tv_nsec - r->start.tv_nsec) / 1000000 >= RDNS_WAIT_MS)
            break;
        usleep(POLL_US);
    }
    int expected = RDNS_RUNNING;
    if (atomic_compare_exchange_strong(&r->state, &expected, RDNS_ABANDONED)) {
        pthread_detach(r->thread);  /* le thread se libérera lui-même */
        return;
    }
    snprintf(out, size, "%s", r->name);
    pthread_join(r->thread, NULL);
    free(r);
}

bool preview_target(const char *target, const t_info *info)
{
    struct in_addr source;
    char src_text[INET_ADDRSTRLEN];
    char target_text[INET_ADDRSTRLEN];
    struct sockaddr_in destination = {0};

    if (!prepare_ipv4_target(target, &destination.sin_addr))
    {
        fprintf(stderr, "ft_nmap: Cannot prepare IPv4 target: %s\n", target);
        return false;
    }

    destination.sin_family = AF_INET;

    if (inet_ntop(AF_INET, &destination.sin_addr, target_text, sizeof(target_text)) == NULL)
    {
        perror("ft_nmap: inet_ntop");
        return false;
    }

    printf("IP address : %s\nScanning..\n", target_text);
    fflush(stdout);

    if (!find_source_ipv4(destination.sin_addr, &source))
        return false;

    if (inet_ntop(AF_INET, &source, src_text, sizeof(src_text)) == NULL)
    {
        perror("ft_nmap: source inet_ntop");
        return false;
    }

    int udp_fd = -1;
    if (info->types[SCAN_UDP] && (udp_fd = open_udp_socket(source, info->ttl)) == -1)
        return false;

    int nb_ports = 0;
    int *ports = collect_ports(info, &nb_ports);
    t_results *results = calloc(1, sizeof(*results));
    if (!results || !ports) {
        fprintf(stderr, "ft_nmap: Memory allocation error\n");
        if (udp_fd != -1)
            close(udp_fd);
        free(results);
        free(ports);
        return false;
    }

    t_capture cap;
    if (!capture_start(&cap, destination.sin_addr, results)) {
        if (udp_fd != -1)
            close(udp_fd);
        free(results);
        free(ports);
        return false;
    }

    t_thread_data data = {
        .target = target,
        .source = source,
        .destination = destination.sin_addr,
        .ports = ports,
        .nb_ports = nb_ports,
        .nb_jobs = (nb_ports + PORTS_PER_JOB - 1) / PORTS_PER_JOB,
        .types = info->types,
        .results = results,
        .udp_fd = udp_fd,
        .ttl = info->ttl
    };

    t_rdns *rdns = rdns_start(&destination);
    struct timespec start, end;
    clock_gettime(CLOCK_MONOTONIC, &start);
    run_jobs(&data, info);
    if (info->types[SCAN_UDP])
        retry_udp(&data, &cap);
    capture_stop(&cap);
    settle_pending(results, info);
    clock_gettime(CLOCK_MONOTONIC, &end);

    if (udp_fd != -1)
        close(udp_fd);
    printf("Scan took %.5f secs\n", (end.tv_sec - start.tv_sec)
           + (end.tv_nsec - start.tv_nsec) / 1e9);
    char rdns_name[NI_MAXHOST];
    rdns_finish(rdns, rdns_name, sizeof(rdns_name));
    if (rdns_name[0])
        printf("rDNS record for %s: %s\n", target_text, rdns_name);
    print_results(target, info, results);
    free(results);
    free(ports);
    return true;
}
