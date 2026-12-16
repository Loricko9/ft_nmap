/* ************************************************************************** */
/*                                                                            */
/*                                                        :::      ::::::::   */
/*   ft_nmap.c                                          :+:      :+:    :+:   */
/*                                                    +:+ +:+         +:+     */
/*   By: kquetat- <kquetat-@student.42nice.fr>      +#+  +:+       +#+        */
/*                                                +#+#+#+#+#+   +#+           */
/*   Created: 2026/09/21 09:52:27 by lle-saul          #+#    #+#             */
/*   Updated: 2026/12/16 06:43:06 by kquetat-         ###   ########.fr       */
/*                                                                            */
/* ************************************************************************** */

#include "ft_nmap.h"

static void	print_info(const t_info *info, const char *target)
{
	int	count = 0;

	for (int port = 1; port < MAX_PORTS; port++)
		if (is_port_set(info->port_bitmap, port))
			count++;
	printf("\nScan Configurations\n");
	printf("Target Ip-Address : %s\n", target);
	printf("No of Ports to scan : %d (", count);
	int	port_start = -1;
	bool	first = true;
	for (int port = 1; port <= MAX_PORTS; port++) {
		bool set = port < MAX_PORTS && is_port_set(info->port_bitmap, port);
		if (set && port_start == -1)
			port_start = port;
		else if (!set && port_start != -1) {
			printf("%s", first ? "" : ",");
			if (port_start == port - 1)
				printf("%d", port_start);
			else
				printf("%d-%d", port_start, port - 1);
			first = false;
			port_start = -1;
		}
	}
	printf(")\nScans to be performed :");
	for (int scan = 0; scan < SCAN_COUNT; scan++)
		if (info->types[scan])
			printf(" %s", scan_types[scan]);
	printf("\nNo of threads : %zu\n", info->nb_threads);
	if (info->ttl)
		printf("TTL : %d\n", info->ttl);
	if (info->only_open)
		printf("Display : open ports only\n");
}

int	main(int ac, char **av)
{
	t_info	info;

	if (ac < 2)
		return (printf("Usage: ft_nmap [--help] [--ports [NUMBER/RANGED]] --ip IP_ADDRESS [--speedup [NUMBER]] [--scan [TYPE]]\n"), 1);
	ft_init_info(&info);
	check_flags(ac, av, &info);
	if (getuid() != 0)
		return (fprintf(stderr, "ft_nmap: This program must be run as root\n"), 1);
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
		if (!ip_lst[0])
			return (free(ip_lst), fprintf(stderr, "ft_nmap: Memory allocation error\n"), 1);
	}
	else {
		ip_lst = read_host_file(info.file);
		if (!ip_lst)
			return (fprintf(stderr, "ft_nmap: No target found in file: %s\n", info.file), 1);
	}

	int	status = 0;
	for (int i = 0; ip_lst[i]; i++) {
		print_info(&info, ip_lst[i]);
		if (!preview_target(ip_lst[i], &info))
			status = 1;
	}

	free_tab(ip_lst);
	return (status);
}
