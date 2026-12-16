/* ************************************************************************** */
/*                                                                            */
/*                                                        :::      ::::::::   */
/*   parser.c                                           :+:      :+:    :+:   */
/*                                                    +:+ +:+         +:+     */
/*   By: lle-saul <lle-saul@student.42perpignan.    +#+  +:+       +#+        */
/*                                                +#+#+#+#+#+   +#+           */
/*   Created: 2026/09/21 10:24:56 by lle-saul          #+#    #+#             */
/*   Updated: 2026/10/16 14:09:29 by lle-saul         ###   ########.fr       */
/*                                                                            */
/* ************************************************************************** */

#include "ft_nmap.h"
#include <errno.h>

const char * const scan_types[SCAN_COUNT] = {
    "SYN", "NULL", "FIN", "XMAS", "ACK", "UDP"
};

static void	parse_help(char *arg, t_info *info)
{
	(void)info;
	(void)arg;
	printf("Help Screen\n");
	printf("ft_nmap [OPTIONS]\n");
	printf("--help\tPrint this help screen\n");
	printf("--ports\tports to scan (eg: 1-10 or 1,2,3 or 1,5-15)\n");
	printf("--ip\tip addresses to scan in dot format\n");
	printf("--file\tFile name containing IP addresses to scan,\n");
	printf("--speedup\t[250 max] number of parallel threads to use\n");
	printf("--scan\tSYN/NULL/FIN/XMAS/ACK/UDP\n");
	printf("\nBonus:\n");
	printf("--open\tshow only open ports\n");
	printf("--ttl\t[1-255] time-to-live of the probes\n");
	exit(0);
}

bool	set_port(uint8_t *bitmap, int port)
{
    if (port >= 1 && port < MAX_PORTS) {
        bitmap[port / 8] |= (1 << (port % 8));
		return (true);
    }
	return (false);
}

bool	is_port_set(const uint8_t *bitmap, int port)
{
    if (port >= 1 && port < MAX_PORTS) {
        return (bitmap[port / 8] & (1 << (port % 8))) != 0;
    }
    return (false);
}

static void	fatal(const char *msg, const char *arg)
{
	fprintf(stderr, "ft_nmap: %s: '%s'\n", msg, arg);
	exit(1);
}

/* Conversion stricte : tout le texte doit être un nombre dans [min, max].
 * On vérifie tant que la valeur est un long, avant de la réduire. */
static bool	parse_long(const char *str, long min, long max, long *out)
{
	char	*end;

	if (!str || !isdigit((unsigned char)str[0]))
		return (false);
	errno = 0;
	long value = strtol(str, &end, 10);
	if (errno == ERANGE || *end != '\0' || value < min || value > max)
		return (false);
	*out = value;
	return (true);
}

static int	count_ports(const uint8_t *bitmap)
{
	int	count = 0;

	for (int port = 1; port < MAX_PORTS; port++)
		if (is_port_set(bitmap, port))
			count++;
	return (count);
}

static void	add_port_item(char *item, t_info *info)
{
	char	*dash = strchr(item, '-');
	long	start;
	long	end;

	if (dash) {
		*dash = '\0';
		bool ok = parse_long(item, 1, MAX_PORTS - 1, &start)
			&& parse_long(dash + 1, 1, MAX_PORTS - 1, &end);
		*dash = '-';
		if (!ok)
			fatal("Invalid port range (1-65535)", item);
		if (start > end)
			fatal("Descending port range", item);
	}
	else if (!parse_long(item, 1, MAX_PORTS - 1, &start))
		fatal("Invalid port (1-65535)", item);
	else
		end = start;
	for (long port = start; port <= end; port++)
		set_port(info->port_bitmap, (int)port);
}

static void	parse_ports(char *arg, t_info *info)
{
	memset(info->port_bitmap, 0, BITMAP_SIZE);
	if (arg[0] == '\0' || arg[0] == ',' || arg[strlen(arg) - 1] == ','
		|| strstr(arg, ",,"))
		fatal("Invalid port list", arg);

	char	**items = ft_split(arg, ",");
	if (!items)
		fatal("Memory allocation error", arg);
	for (int i = 0; items[i]; i++) {
		if (strchr(items[i], '-') != strrchr(items[i], '-')) {
			free_tab(items);
			fatal("Invalid port range", arg);
		}
		add_port_item(items[i], info);
	}
	free_tab(items);
	if (count_ports(info->port_bitmap) > MAX_SCAN_PORTS)
		fatal("Too many ports (max 1024)", arg);
}

static void	parse_ip(char *arg, t_info *info)
{
	info->ip = arg;
}

static void	parse_file(char *arg, t_info *info)
{
	info->file = arg;
}

static void	parse_speedup(char *arg, t_info *info)
{
	long	value;

	if (!parse_long(arg, 0, 250, &value))
		fatal("Invalid number of threads (0-250)", arg);
	info->nb_threads = (size_t)value;
}

static void	parse_ttl(char *arg, t_info *info)
{
	long	value;

	if (!parse_long(arg, 1, 255, &value))
		fatal("Invalid TTL (1-255)", arg);
	info->ttl = (int)value;
}

static void	parse_scan(char *arg, t_info *info)
{
	char **types = ft_split(arg, "/, ");

	if (!types || !types[0]) {
		free_tab(types);
		fatal("Invalid scan type", arg);
	}
	bool found;
	for (int i = 0; types[i]; i++) {
		found = false;
		for (int j = 0; j < SCAN_COUNT; j++) {
			if (strcmp(types[i], scan_types[j]) == 0) {
				info->types[j] = true;
				found = true;
				break ;
			}
		}
		if (!found) {
			fprintf(stderr, "ft_nmap: Invalid scan type: '%s' (SYN/NULL/FIN/XMAS/ACK/UDP)\n", types[i]);
			free_tab(types);
			exit(1);
		}
	}
	free_tab(types);
}

static void check_type_end(t_info *info)
{
	bool found = false;
	for (int i = 0; i < SCAN_COUNT; i++) {
		if (info->types[i]) {
			found = true;
			break ;
		}
	}
	if (!found) {
		for (int i = 0; i < SCAN_COUNT; i++)
			info->types[i] = true;
	}
}

void	check_flags(int ac, char **av, t_info *info)
{
	char *flag[] = {"--help", "--ports", "--ip", "--file", "--speedup", "--scan",
		"--ttl", "--open", NULL};
	FuncParser parser[] = {&parse_help, &parse_ports, &parse_ip, &parse_file, &parse_speedup,
		&parse_scan, &parse_ttl, NULL};

	for (int i = 1; i < ac; i++)
	{
		int j = 0;
		while (flag[j] && strcmp(av[i], flag[j]) != 0)
			j++;
		if (!flag[j]) {
			fprintf(stderr, "ft_nmap: %s: %s\n",
				av[i][0] == '-' ? "Unknown flag" : "Unknown argument", av[i]);
			exit(1);
		}
		if (j == 0)
			parse_help(NULL, info);
		if (strcmp(flag[j], "--open") == 0) {	/* flag sans valeur */
			info->only_open = true;
			continue;
		}
		/* la valeur doit exister et ne pas être elle-même un flag */
		if (i + 1 >= ac || strncmp(av[i + 1], "--", 2) == 0) {
			fprintf(stderr, "ft_nmap: Missing value for flag: %s\n", av[i]);
			exit(1);
		}
		parser[j](av[++i], info);
	}
	check_type_end(info);
}
