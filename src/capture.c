#include "ft_nmap.h"

static uint16_t read_u16(const uint8_t *p)
{
    uint16_t v;
    memcpy(&v, p, sizeof(v));
    return ntohs(v);
}

/* Ne change l'état que si la case est encore PENDING */
static void set_state(t_capture *cap, int scan, int port, t_state state)
{
    unsigned char expected = ST_PENDING;
    atomic_compare_exchange_strong(&cap->results->state[scan][port], &expected,
                                   (unsigned char)state);
}

static void handle_udp(t_capture *cap, const uint8_t *udp, size_t len)
{
    if (len < 8)
        return;
    int port = read_u16(udp);
    int scan = (int)read_u16(udp + 2) - SRC_PORT_BASE;

    if (scan == SCAN_UDP)
        set_state(cap, scan, port, ST_OPEN);
}

static void handle_tcp(t_capture *cap, const uint8_t *tcp, size_t len)
{
    if (len < TCP_HEADER_SIZE)
        return;
    int port = read_u16(tcp);
    int scan = (int)read_u16(tcp + 2) - SRC_PORT_BASE;
    uint8_t flags = tcp[13];

    if (scan < 0 || scan >= SCAN_COUNT)
        return;
    if (scan == SCAN_SYN) {
        if ((flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == (TCP_FLAG_SYN | TCP_FLAG_ACK))
            set_state(cap, scan, port, ST_OPEN);
        else if (flags & TCP_FLAG_RST)
            set_state(cap, scan, port, ST_CLOSED);
    }
    else if (scan == SCAN_ACK) {
        if (flags & TCP_FLAG_RST)
            set_state(cap, scan, port, ST_UNFILTERED);
    }
    else if (scan != SCAN_UDP) {
        if (flags & TCP_FLAG_RST)
            set_state(cap, scan, port, ST_CLOSED);
    }
}

static void handle_icmp(t_capture *cap, const uint8_t *icmp, size_t len,
                        const uint8_t *outer_src)
{
    if (len < 8 + 20 + 8 || icmp[0] != 3)
        return;
    const uint8_t *in = icmp + 8;
    size_t ihl = (in[0] & 0x0f) * 4;
    if (ihl < 20 || len < 8 + ihl + 8)
        return;
    if (memcmp(in + 16, &cap->target.s_addr, 4) != 0)
        return;

    const uint8_t *tp = in + ihl;
    int scan = (int)read_u16(tp) - SRC_PORT_BASE;
    int port = read_u16(tp + 2);
    if (scan < 0 || scan >= SCAN_COUNT)
        return;

    bool udp_probe = (scan == SCAN_UDP);
    if (in[9] != (udp_probe ? IPPROTO_UDP : IPPROTO_TCP))
        return;

    uint8_t code = icmp[1];
    bool from_target = (memcmp(outer_src, &cap->target.s_addr, 4) == 0);

    if (udp_probe && code == 3 && from_target) {
        atomic_fetch_add(&cap->udp_unreach, 1);
        set_state(cap, scan, port, ST_CLOSED);
    }
    else if (code == 1 || code == 2 || code == 3 || code == 9
             || code == 10 || code == 13)
        set_state(cap, scan, port, ST_FILTERED);
}

static void on_packet(u_char *user, const struct pcap_pkthdr *hdr, const u_char *pkt)
{
    t_capture *cap = (t_capture *)user;

    if (hdr->caplen < (size_t)cap->link_len + 20)
        return;
    const uint8_t *ip = pkt + cap->link_len;
    size_t len = hdr->caplen - cap->link_len;
    size_t ihl = (ip[0] & 0x0f) * 4;

    if ((ip[0] >> 4) != 4 || ihl < 20 || len < ihl)
        return;
    if (ip[9] == IPPROTO_TCP) {
        if (memcmp(ip + 12, &cap->target.s_addr, 4) == 0)
            handle_tcp(cap, ip + ihl, len - ihl);
    }
    else if (ip[9] == IPPROTO_UDP) {
        if (memcmp(ip + 12, &cap->target.s_addr, 4) == 0)
            handle_udp(cap, ip + ihl, len - ihl);
    }
    else if (ip[9] == IPPROTO_ICMP)
        handle_icmp(cap, ip + ihl, len - ihl, ip + 12);
}

static void *capture_loop(void *arg)
{
    t_capture *cap = (t_capture *)arg;

    while (!atomic_load(&cap->stop)) {
        int ret = pcap_dispatch(cap->handle, -1, on_packet, (u_char *)cap);
        if (ret < 0)
            break;
    }
    return NULL;
}

static int link_header_len(int dlt)
{
    switch (dlt) {
        case DLT_EN10MB:     return 14;
        case DLT_LINUX_SLL:  return 16;
#ifdef DLT_LINUX_SLL2
        case DLT_LINUX_SLL2: return 20;
#endif
        case DLT_NULL:       return 4;
        case DLT_RAW:        return 0;
        default:             return -1;
    }
}

bool capture_start(t_capture *cap, struct in_addr target, t_results *results)
{
    char err[PCAP_ERRBUF_SIZE];
    char filter[200];
    char text[INET_ADDRSTRLEN];
    struct bpf_program prog;

    memset(cap, 0, sizeof(*cap));
    cap->target = target;
    cap->results = results;
    atomic_init(&cap->stop, false);
    atomic_init(&cap->udp_unreach, 0);

    cap->handle = pcap_create("any", err);
    if (!cap->handle) {
        fprintf(stderr, "ft_nmap: pcap_create: %s\n", err);
        return false;
    }
    if (pcap_set_snaplen(cap->handle, 256) != 0
        || pcap_set_promisc(cap->handle, 0) != 0
        || pcap_set_timeout(cap->handle, 50) != 0
        || pcap_set_immediate_mode(cap->handle, 1) != 0)
    {
        fprintf(stderr, "ft_nmap: pcap configuration failed\n");
        pcap_close(cap->handle);
        return false;
    }
    if (pcap_activate(cap->handle) < 0) {
        fprintf(stderr, "ft_nmap: pcap_activate: %s\n", pcap_geterr(cap->handle));
        pcap_close(cap->handle);
        return false;
    }

    cap->link_len = link_header_len(pcap_datalink(cap->handle));
    inet_ntop(AF_INET, &target, text, sizeof(text));
    snprintf(filter, sizeof(filter),
             "(src host %s and (tcp or udp) and dst portrange %d-%d) or icmp",
             text, SRC_PORT_BASE, SRC_PORT_BASE + SCAN_COUNT - 1);

    if (cap->link_len < 0
        || pcap_compile(cap->handle, &prog, filter, 1, PCAP_NETMASK_UNKNOWN) == -1)
    {
        fprintf(stderr, "ft_nmap: pcap setup failed\n");
        pcap_close(cap->handle);
        return false;
    }
    if (pcap_setfilter(cap->handle, &prog) == -1) {
        fprintf(stderr, "ft_nmap: pcap_setfilter: %s\n", pcap_geterr(cap->handle));
        pcap_freecode(&prog);
        pcap_close(cap->handle);
        return false;
    }
    pcap_freecode(&prog);

    if (pthread_create(&cap->thread, NULL, capture_loop, cap) != 0) {
        pcap_close(cap->handle);
        return false;
    }
    return true;
}

void capture_stop(t_capture *cap)
{
    atomic_store(&cap->stop, true);
    pcap_breakloop(cap->handle);
    pthread_join(cap->thread, NULL);
    pcap_close(cap->handle);
}
