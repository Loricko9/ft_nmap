/* ************************************************************************** */
/*                                                                            */
/*                                                        :::      ::::::::   */
/*   ft_nmap.h                                          :+:      :+:    :+:   */
/*                                                    +:+ +:+         +:+     */
/*   By: lle-saul <lle-saul@student.42perpignan.    +#+  +:+       +#+        */
/*                                                +#+#+#+#+#+   +#+           */
/*   Created: 2026/09/21 09:52:13 by lle-saul          #+#    #+#             */
/*   Updated: 2026/12/15 12:33:46 by lle-saul         ###   ########.fr       */
/*                                                                            */
/* ************************************************************************** */

#ifndef FT_NMAP_H
#define FT_NMAP_H

# include <arpa/inet.h>
# include <netinet/in.h>
# include <sys/socket.h>
# include <stdio.h>
# include <stdlib.h>
# include <string.h>
# include <unistd.h>
# include <stdbool.h>
# include <stdint.h>
# include <ctype.h>
# include <pthread.h>
# include <time.h>
# include <netdb.h>
# include <stdatomic.h>
# include <pcap/pcap.h>

#define MAX_PORTS 65536
#define BITMAP_SIZE (MAX_PORTS / 8)
#define MAX_SCAN_PORTS 1024

#define TCP_HEADER_SIZE 20

#define TCP_FLAG_FIN 0x01
#define TCP_FLAG_SYN 0x02
#define TCP_FLAG_RST 0x04
#define TCP_FLAG_PSH 0x08
#define TCP_FLAG_ACK 0x10
#define TCP_FLAG_URG 0x20

#define SRC_PORT_BASE   40000

/* Un job = un lot de ports qu'un worker envoie puis attend */
#define PORTS_PER_JOB    32
/* Attente max des réponses d'un job, par tentative (envoi + 1 renvoi) */
#define PROBE_WAIT_MS    350
#define PROBE_RETRIES    1
#define POLL_US          2000
/* Bonus DNS inverse : attente max après son lancement, s'il finit après le scan */
#define RDNS_WAIT_MS     500
/* UDP : les cibles limitent les ICMP « port unreachable » (~1/s) */
#define UDP_RETRY_MAX    15
#define UDP_RETRY_GAP_MS 1000

void finalize_tcp_checksum(uint8_t header[TCP_HEADER_SIZE],
                          struct in_addr source, struct in_addr destination);

extern atomic_int current_job;
typedef enum e_scan_type
{
	SCAN_SYN = 0,
	SCAN_NULL,
	SCAN_FIN,
	SCAN_XMAS,
	SCAN_ACK,
	SCAN_UDP,
	SCAN_COUNT
} t_scan_type;

typedef enum e_state
{
	ST_UNSENT = 0,
	ST_PENDING,
	ST_OPEN,
	ST_CLOSED,
	ST_FILTERED,
	ST_UNFILTERED,
	ST_OPEN_FILTERED
} t_state;

typedef struct s_results
{
	atomic_uchar state[SCAN_COUNT][MAX_PORTS];
} t_results;

typedef struct s_info
{
	char    *ip;
	char    *file;
	uint8_t port_bitmap[BITMAP_SIZE];
	size_t  nb_threads;
	bool	types[6];
	bool	only_open;		/* bonus --open : n'afficher que les ports ouverts */
	int		ttl;			/* bonus --ttl : 0 = TTL par défaut du système */
} t_info;

typedef struct s_thread_data
{
	const char		*target;
	struct in_addr	source;
	struct in_addr	destination;
	const int		*ports;
	int				nb_ports;
	int				nb_jobs;
	const bool		*types;
	t_results		*results;
	int				udp_fd;
	int				ttl;
} t_thread_data;

typedef struct s_capture
{
	pcap_t			*handle;
	int				link_len;
	struct in_addr	target;
	t_results		*results;
	atomic_int		udp_unreach;
	atomic_bool		stop;
	pthread_t		thread;
} t_capture;

typedef void (*FuncParser)(char *, t_info *);

extern const char * const scan_types[SCAN_COUNT];

/*parser.c*/
void	check_flags(int ac, char **av, t_info *info);
bool	is_port_set(const uint8_t *bitmap, int port);
bool	set_port(uint8_t *bitmap, int port);

/*parser_file.c*/
char	**read_host_file(char *filename);

/*ft_slpit.c*/
char	**ft_split(char *str, char *sep);

/*utils.c*/
void	ft_init_info(t_info *info);
void	free_tab(char **tab);
int		tab_len(char **tab);

/*scan_jobs.c*/
void	*scan_worker(void *arg);
bool	send_udp_probe(const t_thread_data *data, int port);

/*target.c*/
bool	prepare_ipv4_target(const char *text, struct in_addr *address);
bool	find_source_ipv4(struct in_addr target, struct in_addr *source);

/* sender.c */
int	open_tcp_sender(struct in_addr source);
bool	apply_ttl(int fd, int ttl);

/* scan.c */
bool	preview_target(const char *target, const t_info *info);

/*checksum.c*/
uint16_t	internet_checksum(const uint8_t *data, size_t length);

/*packet.c*/
void	build_tcp_header(uint8_t header[TCP_HEADER_SIZE], uint16_t source_port,
					  uint16_t destination_port, uint32_t sequence, uint8_t flags);

/* capture.c */
bool	capture_start(t_capture *cap, struct in_addr target, t_results *results);
void	capture_stop(t_capture *cap);

/*result.c*/
void	print_results(const char *target, const t_info *info, t_results *res);

#endif
