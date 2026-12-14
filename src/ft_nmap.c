/* ************************************************************************** */
/*                                                                            */
/*                                                        :::      ::::::::   */
/*   ft_nmap.c                                          :+:      :+:    :+:   */
/*                                                    +:+ +:+         +:+     */
/*   By: lle-saul <lle-saul@student.42perpignan.    +#+  +:+       +#+        */
/*                                                +#+#+#+#+#+   +#+           */
/*   Created: 2026/09/21 09:52:27 by lle-saul          #+#    #+#             */
/*   Updated: 2026/12/14 15:23:22 by lle-saul         ###   ########.fr       */
/*                                                                            */
/* ************************************************************************** */

#include "ft_nmap.h"

int	main(int ac, char **av)
{
	t_info	info;

	if (ac < 2)
		return (printf("Usage: ft_nmap [--help] [--ports [NUMBER/RANGED]] --ip IP_ADDRESS [--speedup [NUMBER]] [--scan [TYPE]]\n"), 1);
	ft_init_info(&info);
	check_flags(ac, av, &info);
	if (!info.ip && !info.file)
		return (printf("ft_nmap: No IP address or file specified\n"), 1);
	if (info.ip && info.file)
		return (printf("ft_nmap: Cannot specify both IP address and file\n"), 1);

	char	**ip_lst = NULL;
	if (info.ip) {
		ip_lst = malloc(sizeof(char *) * 2);
		if (!ip_lst)
			return (printf("ft_nmap: Memory allocation error\n"), 1);
		ip_lst[0] = strdup(info.ip);
		ip_lst[1] = NULL;
	}
	else {
		ip_lst = read_host_file(info.file);
		if (!ip_lst)
			return (printf("ft_nmap: Cannot specified empty file\n"), 1);
	}

	for (int i = 0; ip_lst[i]; i++) {
		struct timespec debut, fin;
		current_port = 1;
		clock_gettime(CLOCK_MONOTONIC, &debut);
		if (!preview_target(ip_lst[i], &info))
			continue;
		clock_gettime(CLOCK_MONOTONIC, &fin);
		double temps_ecoule = (fin.tv_sec - debut.tv_sec) + (fin.tv_nsec - debut.tv_nsec) / 1e9;
		printf("Time for IP %s: %.6f s\n", ip_lst[i], temps_ecoule);
	}

	free_tab(ip_lst);
	return (0);
}
