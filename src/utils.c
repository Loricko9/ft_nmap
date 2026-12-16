/* ************************************************************************** */
/*                                                                            */
/*                                                        :::      ::::::::   */
/*   utils.c                                            :+:      :+:    :+:   */
/*                                                    +:+ +:+         +:+     */
/*   By: lle-saul <lle-saul@student.42perpignan.    +#+  +:+       +#+        */
/*                                                +#+#+#+#+#+   +#+           */
/*   Created: 2026/09/21 10:23:24 by lle-saul          #+#    #+#             */
/*   Updated: 2026/12/15 13:23:49 by lle-saul         ###   ########.fr       */
/*                                                                            */
/* ************************************************************************** */

#include "ft_nmap.h"

void	ft_init_info(t_info *info)
{
	info->ip = NULL;
	info->file = NULL;
	memset(info->port_bitmap, 0, BITMAP_SIZE);
	memset(info->port_bitmap, 0xFF, 1024 / 8);
	info->port_bitmap[1024 / 8] |= (1U << (1024 % 8));
	info->nb_threads = 0;
	info->only_open = false;
	info->ttl = 0;
	for (int i = 0; i < 6; i++)
		info->types[i] = false;
}

void free_tab(char **tab)
{
    if (!tab)
		return;
	for (int i = 0; tab[i]; i++)
        free(tab[i]);
    free(tab);
}

int	tab_len(char **tab)
{
	int	len = 0;

	while (tab[len])
		len++;
	return (len);
}
