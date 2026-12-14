#include "ft_nmap.h"

static const char *state_names[] = {
    "Unsent", "Pending", "Open", "Closed", "Filtered", "Unfiltered", "Open|Filtered"
};

static void	create_threads(const t_thread_data *data, const t_info *info)
{
	pthread_t	*threads = malloc(sizeof(pthread_t) * info->nb_threads);
	if (!threads) {
		printf("ft_nmap: Memory allocation error\n");
		exit(1);
	}
	for (size_t i = 0; i < info->nb_threads; i++) {
		pthread_create(&threads[i], NULL, scan_worker, (void *)data);
	}
	for (size_t i = 0; i < info->nb_threads; i++) {
		pthread_join(threads[i], NULL);
	}
	free(threads);
}

static int open_udp_socket(struct in_addr source)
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
    return fd;
}

static void run_pass(const t_thread_data *data, const t_info *info)
{
    atomic_store(&current_port, 1);
    if (info->nb_threads == 0)
        scan_worker((void *)data);
    else
        create_threads(data, info);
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

static void print_results(const char *target, const t_info *info, t_results *res)
{
    printf("Scan results for %s\n", target);
    for (int port = 1; port < MAX_PORTS; port++) {
        if (!is_port_set(info->port_bitmap, port))
            continue;
        struct servent *s = getservbyport(htons(port), "tcp");
        printf("%5d %-12s", port, s ? s->s_name : "Unassigned");
        for (int scan = 0; scan < SCAN_COUNT; scan++)
            if (info->types[scan])
                printf(" %s(%s)", scan_types[scan],
                       state_names[atomic_load(&res->state[scan][port])]);
        printf("\n");
    }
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

    printf("IPv4 target: %s\n", target);
    destination.sin_family = AF_INET;

    if (inet_ntop(AF_INET, &destination.sin_addr, target_text, sizeof(target_text)) == NULL)
    {
        perror("ft_nmap: inet_ntop");
        return false;
    }

    if (!find_source_ipv4(destination.sin_addr, &source))
        return false;

    if (inet_ntop(AF_INET, &source, src_text, sizeof(src_text)) == NULL)
    {
        perror("ft_nmap: source inet_ntop");
        return false;
    }

    int udp_fd = -1;
    if (info->types[SCAN_UDP] && (udp_fd = open_udp_socket(source)) == -1)
        return false;

    t_results *results = calloc(1, sizeof(*results));
    if (!results) {
        if (udp_fd != -1)
            close(udp_fd);
        return false;
    }

    t_capture cap;
    if (!capture_start(&cap, destination.sin_addr, results)) {
        if (udp_fd != -1)
            close(udp_fd);
        free(results);
        return false;
    }

    t_thread_data data = {
        .target = target,
        .source = source,
        .destination = destination.sin_addr,
        .port_bitmap = info->port_bitmap,
        .types = info->types,
        .results = results,
        .udp_fd = udp_fd
    };

    for (int pass = 0; pass < SCAN_PASSES; pass++) {
        run_pass(&data, info);
        usleep(SCAN_TIMEOUT_MS * 1000);
    }

    capture_stop(&cap);
    if (udp_fd != -1)
        close(udp_fd);
    settle_pending(results, info);
    print_results(target, info, results);
    free(results);
    return true;
}
