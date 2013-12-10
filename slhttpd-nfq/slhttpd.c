/* slhttpd: stateless HTTP server
 * Copyright 2013 Willy Tarreau <w@1wt.eu>
 *
 * This is the Netfilter Queue-based user-space version.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version
 * 2 of the License, or (at your option) any later version.
 */
#define _GNU_SOURCE
#include <sched.h>

#include <arpa/inet.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <netinet/in.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/signal.h>
#include <sys/sysinfo.h>
#include <sys/syscall.h>
#include <sys/socket.h>

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <netinet/in.h>
#include <linux/netfilter.h>
#include <libnetfilter_queue/libnetfilter_queue.h>

static int must_stop = 0;

/* This callback is called for each incoming packet. Returns < 0 to stop
 * processing.
 */
static int cb(struct nfq_q_handle *qh, struct nfgenmsg *nfmsg,
              struct nfq_data *nfad, void *data)
{
	int len;
	int olen;
	struct nfqnl_msg_packet_hdr *header;
	struct iphdr *ih;
	struct tcphdr *th;
	unsigned char *buf;
	unsigned char out[1500];
	uint16_t ihl, thl;
	uint32_t saddr, daddr;
	uint16_t spt, dpt;

	/* get payload */
	len = nfq_get_payload(nfad, &buf);
	//printf("@%d: buf=%p len=%d\n", __LINE__, buf, len);

	if (len < sizeof(*ih))
		goto drop;

	/* just do a simple mirror for now */
	ih = (void *)buf;
	ihl = ih->ihl * 4;
	if (ihl < sizeof(*ih))
		goto drop;

	saddr = ih->saddr;
	daddr = ih->daddr;
	ih->saddr = daddr;
	ih->daddr = saddr;

	if (ih->protocol != IPPROTO_TCP)
		goto replace;

	if (len < sizeof(*ih) + sizeof(*th))
		goto drop;

	th = (void *)(buf + ihl);
	thl = th->doff * 4;
	if (thl < sizeof(*th))
		goto drop;

	if (thl > len - sizeof(*ih) + sizeof(*th))
		goto drop;

	// swapping the ports as well enables simultaneous connect
	//spt = th->source;
	//dpt = th->dest;
	//th->source = dpt;
	//th->dest = spt;

 replace:
	header = nfq_get_msg_packet_hdr(nfad);
	//nfq_set_verdict(qh, ntohl(header->packet_id), NF_ACCEPT, olen, out);
	nfq_set_verdict(qh, ntohl(header->packet_id), NF_ACCEPT, len, buf);
	return 0;

 accept:
	header = nfq_get_msg_packet_hdr(nfad);
	nfq_set_verdict(qh, ntohl(header->packet_id), NF_ACCEPT, 0, NULL);
	return 0;

 drop:
	header = nfq_get_msg_packet_hdr(nfad);
	nfq_set_verdict(qh, ntohl(header->packet_id), NF_DROP, 0, NULL);
	return 0;
}

void sigint(int sig)
{
	must_stop = 1;
}

int main(int argc, char **argv)
{
	struct sigaction sa;
	struct nfq_handle *h;
	struct nfq_q_handle *qh;
	char buf[4096];
	int err;
	int val;
	int fd;

	err = 1;
	h = nfq_open();
	if (!h) {
		perror("nfq_open()");
		goto leave;
	}

	fd = nfq_fd(h);

	err = 2;
	/* unbind a possible previous incarnation of the process */
	if (nfq_unbind_pf(h, AF_INET) < 0) {
		perror("nfq_unbind_pf()");
		goto leave_close;
	}

	if (nfq_bind_pf(h, AF_INET) < 0) {
		perror("nfq_bind_pf()");
		goto leave_close;
	}

	qh = nfq_create_queue(h, 0, &cb, NULL);
	if (!qh) {
		perror("nfq_create_queue()");
		goto leave_close;
	}

	err = 3;
	if (nfq_set_queue_maxlen(qh, 1000000) < 0) {
		perror("nfq_set_queue_maxlen(1000000)");
		goto leave_destroy;
	}

	if (nfq_set_mode(qh, NFQNL_COPY_PACKET, sizeof(buf)) < 0) {
		perror("nfq_set_mode(NFQNL_COPY_PACKET)");
		goto leave_destroy;
	}

	/* Try to allocate 10MB of buffers. Note that this is still limited by
	 * /proc/sys/net/core/rmem_max.
	 */
	val = 10 << 20;
	if ((setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &val ,sizeof(val))) < 0) {
		perror("setsockopt(SO_RCVBUF)");
		goto leave_destroy;
	}

	/* disable SA_RESTART on Ctrl-C to cleanly exit */
	sigemptyset(&sa.sa_mask);
	sa.sa_handler = sigint;
	sa.sa_flags = 0;
	if (sigaction(SIGINT, &sa, NULL) < 0) {
		perror("sigaction)");
		goto leave_destroy;
	}

	err = 4;
	/* process all incoming packets */
	must_stop = 0;
	while (!must_stop) {
		val = recv(fd, buf, sizeof(buf), 0);
		if (val < 0) {
			if (errno == EINTR || errno == EAGAIN)
				continue;
			perror("recv()\n");
			break;
		}

		//printf("@%d: buf=%p val=%d\n", __LINE__, buf, val);
		if (nfq_handle_packet(h, buf, val) < 0) {
			perror("nfq_handle_packet()\n");
			break;
		}
	}

	/* we only get there on error */
	if (must_stop)
		fprintf(stderr, "\rCaught SIGINT\n");

 leave_destroy:
	nfq_destroy_queue(qh);
 leave_close:
	nfq_close(h);
 leave:
	return err;
}
