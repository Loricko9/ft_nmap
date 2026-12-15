/* ************************************************************************** */
/*                                                                            */
/*                                                        :::      ::::::::   */
/*   ft_nmap.c                                          :+:      :+:    :+:   */
/*                                                    +:+ +:+         +:+     */
/*   By: lle-saul <lle-saul@student.42perpignan.    +#+  +:+       +#+        */
/*                                                +#+#+#+#+#+   +#+           */
/*   Created: 2026/09/21 09:52:27 by lle-saul          #+#    #+#             */
/*   Updated: 2026/12/15 10:32:42 by lle-saul         ###   ########.fr       */
/*                                                                            */
/* ************************************************************************** */

#include "ft_nmap.h"

void	print_info(const t_info *info, const char *ip)
{
	printf("IP: %s\n", ip);
	printf("Ports: ");
	int	port_start = -1;
	for (int port = 1; port < MAX_PORTS; port++) {
		if (is_port_set(info->port_bitmap, port)) {
			if (port_start == -1)
				port_start = port;
		}
		else if (port_start != -1) {
			if (port_start == port - 1) {
				printf("%d, ", port - 1);
			}
			else {
				printf("%d-%d ", port_start, port - 1);
			}
			port_start = -1;
		}
	}
	printf("\n");
	printf("Scan types: ");
	for (int scan = 0; scan < SCAN_COUNT; scan++) {
		if (info->types[scan]) {
			printf("%s ", scan_types[scan]);
		}
	}
	printf("\n");
}

int	main(int ac, char **av)
{
	t_info	info;

	if (ac < 2)
		return (printf("Usage: ft_nmap [--help] [--ports [NUMBER/RANGED]] --ip IP_ADDRESS [--speedup [NUMBER]] [--scan [TYPE]]\n"), 1);
	if (getuid() != 0) 
		return (fprintf(stderr, "ft_nmap: This program must be run as root\n"), 1);
	ft_init_info(&info);
	check_flags(ac, av, &info);
	if (!info.ip && !info.file)
		return (fprintf(stderr, "ft_nmap: No IP address or file specified\n"), 1);
	if (info.ip && info.file)
		return (fprintf(stderr, "ft_nmap: Cannot specify both IP address and file\n"), 1);

	char	**ip_lst = NULL;
	if (info.ip) {
		ip_lst = malloc(sizeof(char *) * 2);
		if (!ip_lst)
			return (fprintf(stderr, "ft_nmap: Memory allocation error\n"), 1);
		ip_lst[0] = strdup(info.ip);
		ip_lst[1] = NULL;
	}
	else {
		ip_lst = read_host_file(info.file);
		if (!ip_lst)
			return (fprintf(stderr, "ft_nmap: Cannot specified empty file\n"), 1);
	}

	for (int i = 0; ip_lst[i]; i++) {
		struct timespec debut, fin;
		current_port = 1;
		clock_gettime(CLOCK_MONOTONIC, &debut);
		print_info(&info, ip_lst[i]);
		if (!preview_target(ip_lst[i], &info))
			continue;
		clock_gettime(CLOCK_MONOTONIC, &fin);
		double temps_ecoule = (fin.tv_sec - debut.tv_sec) + (fin.tv_nsec - debut.tv_nsec) / 1e9;
		printf("Time for IP %s: %.6f s\n", ip_lst[i], temps_ecoule);
	}

	free_tab(ip_lst);
	return (0);
}
