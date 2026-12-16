# ft_nmap

A network port scanner written in C and inspired by `nmap`. This project uses raw sockets to craft, send, and analyze network packets at the IP, TCP, and UDP layers.

## Features

* **Scan Techniques:**
  * `SYN` (half-open stealth scan)
  * `NULL` (no TCP flags set)
  * `FIN` (FIN flag set)
  * `XMAS` (FIN, PSH, and URG flags set)
  * `ACK` (firewall filtering mapping)
  * `UDP` (connectionless service discovery via ICMP Port Unreachable inspection)
* **Target Resolution:** Supports both IPv4 addresses and domain names (automatic DNS resolution).
* **Port Selection:** SUpports single ports (`--ports 80`), comma-separated lists (`--ports 22,80,443`), and port ranges (`--ports 1-1024`).
* **Performance:** Uses a multithreaded architecture to send and receive packets in parallel.

## Execution

This project includes a `Makefile` that compiles the source files in the `src/` directory and generates the executable.
````sh
make
````
Run the program with the following command :
````sh
sudo ./ft_nmap [options] --ip <hots> [--file <file>]
````

$\color{red}{\large {\mathbf {⚠⚠\ You\ need\ to\ have\ root\ right\ to\ run\ the\ program\ ⚠⚠}}}$

**Note :** You cannot use `--ip` and `--file` in the same command.
You can specify either an IP address (e.g., 172.217.20.163) or a domain name (e.g., google.fr) as the target.
You can also specify the optional flags in any order. Run `./ft_nmap --help` for more details.

## Available Options

The program supports the following options :

| Option | Description |
| ---- | ----- |
| --ip | IP or hostname to analyse |
| --file | Path to a file containing a list of IP addresses or hostnames to scan. |
| --scan | List of scan types to perform (SYN/NULL/FIN/XMAS/ACK/UDP). **Default all scans** |
| --ports | Ports selection (e.g., `--ports 20-89,106`). **Default 1-1024** |
| --speedup | Number of threads to use to speed up the scan. **Default 0** |
| --help | Display the help page |
| --ttl | *(bonus)* Time-to-live of the probes, 1-255. **Default: system value** |
| --open | *(bonus)* Show only open ports, summarize the others in one line |

## Bonus

- **DNS management**: hostnames are resolved to IPv4 (`getaddrinfo`), and the scanned IP is resolved back to its name (reverse DNS, `getnameinfo`), shown as `rDNS record for 45.33.32.156: scanme.nmap.org`. The reverse lookup runs in its own thread during the scan, so a slow DNS server does not lengthen the run (it is dropped if not answered within 500 ms).
- **`--ttl N`**: sets the IP time-to-live of every probe (`setsockopt(IP_TTL)` on the raw TCP socket and on the UDP socket), like nmap's `--ttl`.
- **`--open`**: displays only open ports, like nmap's `--open`.
