/* ************************************************************************** */
/*                                                                            */
/*                                                        :::      ::::::::   */
/*   parser_file.c                                      :+:      :+:    :+:   */
/*                                                    +:+ +:+         +:+     */
/*   By: lle-saul <lle-saul@student.42perpignan.    +#+  +:+       +#+        */
/*                                                +#+#+#+#+#+   +#+           */
/*   Created: 2026/10/12 12:59:59 by lle-saul          #+#    #+#             */
/*   Updated: 2026/10/12 12:59:59 by lle-saul         ###   ########.fr       */
/*                                                                            */
/* ************************************************************************** */

#include "ft_nmap.h"

char	**read_host_file(char *filename)
{
	FILE *file = fopen(filename, "r");
	if (!file) {
		fprintf(stderr, "ft_nmap: Could not open file: %s\n", filename);
		exit(1);
	}

	char *line = NULL;
	size_t len = 0;
	ssize_t read;

	char **ip_list = NULL;
	size_t ip_count = 0;

	while ((read = getline(&line, &len, file)) != -1) {
		line[strcspn(line, "\r\n")] = 0;
		char **split_line = ft_split(line, " \t");
		if (!split_line)
			break;
		char **grown = realloc(ip_list, sizeof(char *) * (ip_count + tab_len(split_line) + 1));
		if (!grown) {
			fprintf(stderr, "ft_nmap: Memory allocation error\n");
			free_tab(split_line);
			free_tab(ip_list);
			free(line);
			fclose(file);
			exit(1);
		}
		ip_list = grown;
		for (int i = 0; split_line[i]; i++) {
			ip_list[ip_count] = strdup(split_line[i]);
			if (!ip_list[ip_count]) {
				fprintf(stderr, "ft_nmap: Memory allocation error\n");
				free_tab(split_line);
				free_tab(ip_list);
				exit(1);
			}
			ip_count++;
		}
		ip_list[ip_count] = NULL;
		free_tab(split_line);
	}
	free(line);
	fclose(file);
	if (ip_count == 0) {          /* fichier vide ou que des blancs */
		free(ip_list);
		return (NULL);
	}
	return (ip_list);
}