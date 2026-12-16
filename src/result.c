#include "ft_nmap.h"


static const char *state_names[] = {
    "Unsent", "Pending", "Open", "Closed", "Filtered", "Unfiltered", "Open|Filtered"
};


static void build_results(char *buf, size_t size, const t_info *info, t_results *res, int port)
{
    size_t off = 0;

    buf[0] = '\0';
    for (int scan = 0; scan < SCAN_COUNT; scan++) {
        if (!info->types[scan])
            continue;
        int n = snprintf(buf + off, size - off, "%s%s(%s)", off ? " " : "", scan_types[scan],
                        	state_names[atomic_load(&res->state[scan][port])]);
        if (n < 0 || (size_t)n >= size - off)
            break;
        off += (size_t)n;
    }
}

static const char *conclusion(const t_info *info, t_results *res, int port)
{
    bool closed = false, filtered = false, unfiltered = false;

    for (int scan = 0; scan < SCAN_COUNT; scan++) {
        if (!info->types[scan])
            continue;
        switch (atomic_load(&res->state[scan][port])) {
            case ST_OPEN:
				return "Open";
            case ST_CLOSED: {
				closed = true;
				break;
			}
            case ST_FILTERED: {
				filtered = true;
				break;
			}   
            case ST_UNFILTERED: {
				unfiltered = true;
				break;
			}
            default: break;
        }
    }
    if (closed)
        return "Closed";
    if (filtered)
        return "Filtered";
    if (unfiltered)
        return "Unfiltered";
    return "Open|Filtered";
}

static const char *service_name(const t_info *info, int port)
{
    bool udp_only = info->types[SCAN_UDP];

    for (int scan = 0; scan < SCAN_UDP; scan++)
        if (info->types[scan])
            udp_only = false;
    struct servent *s = getservbyport(htons(port), udp_only ? "udp" : "tcp");

    if (!s)
        s = getservbyport(htons(port), udp_only ? "tcp" : "udp");
    return s ? s->s_name : "Unassigned";
}

static void print_table(const char *title, const t_info *info, t_results *res, bool want_open,
                        int width)
{
    char results[256];
    int count = 0;

    for (int port = 1; port < MAX_PORTS; port++)
        if (is_port_set(info->port_bitmap, port)
            && (strcmp(conclusion(info, res, port), "Open") == 0) == want_open)
            count++;

    printf("\n%s\n", title);
    if (count == 0) {
        printf("(none)\n");
        return;
    }
    printf("%-6s %-18s %-*s  %s\n", "Port", "Service", width, "Results", "Conclusion");
    for (int i = 0; i < 6 + 1 + 18 + 1 + width + 2 + 13; i++)
        putchar('-');
    putchar('\n');

    for (int port = 1; port < MAX_PORTS; port++) {
        const char *concl;

        if (!is_port_set(info->port_bitmap, port))
            continue;
        concl = conclusion(info, res, port);
        if ((strcmp(concl, "Open") == 0) != want_open)
            continue;
        build_results(results, sizeof(results), info, res, port);
        printf("%-6d %-18s %-*s  %s\n", port, service_name(info, port), width, results, concl);
    }
}

void print_results(const char *target, const t_info *info, t_results *res)
{
    char results[256];
    int width = (int)strlen("Results");

    /* la colonne Results prend la largeur du plus long résultat affiché */
    for (int port = 1; port < MAX_PORTS; port++) {
        if (!is_port_set(info->port_bitmap, port))
            continue;
        build_results(results, sizeof(results), info, res, port);
        if ((int)strlen(results) > width)
            width = (int)strlen(results);
    }
    printf("Scan results for %s\n", target);
    print_table("Open ports:", info, res, true, width);
    if (!info->only_open) {
        print_table("Closed/Filtered/Unfiltered ports:", info, res, false, width);
        return;
    }
    /* Bonus --open : on résume les autres ports en une ligne, comme nmap */
    int hidden = 0;
    for (int port = 1; port < MAX_PORTS; port++)
        if (is_port_set(info->port_bitmap, port)
            && strcmp(conclusion(info, res, port), "Open") != 0)
            hidden++;
    printf("\nNot shown: %d closed/filtered/unfiltered ports (--open)\n", hidden);
}
