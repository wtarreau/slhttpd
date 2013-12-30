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
#include <pthread.h>

#include <netinet/in.h>
#include <linux/netfilter.h>
#include <libnetfilter_queue/libnetfilter_queue.h>

enum {
	SLH_ST_REQ           = 0,
	SLH_ST_LASTACK       = 1,
	/* data states for close mode: up to 8 packets may be sent (1 + 7 extra) */
	SLH_ST_ACK_CL_LAST_7 = 2,
	SLH_ST_ACK_CL_LAST_6 = 3,
	SLH_ST_ACK_CL_LAST_5 = 4,
	SLH_ST_ACK_CL_LAST_4 = 5,
	SLH_ST_ACK_CL_LAST_3 = 6,
	SLH_ST_ACK_CL_LAST_2 = 7,
	SLH_ST_ACK_CL_LAST_1 = 8,
	SLH_ST_ACK_CL_LAST   = 9,  /* last packetd ACKed, send FIN */
	SLH_ST_ACK_CL_FIN    = 10, /* must absolutely equal SLH_ST_ACK_CL_LAST + 1 */
	/* the last states must be the ones for the keep-alive mode, because we
	 * want them to count +1 modulo 16 and automatically loop to 0, so up to
	 * 6 packets may be sent (1 + 5 extra).
	 */
	SLH_ST_ACK_KA_LAST_5 = 11,
	SLH_ST_ACK_KA_LAST_4 = 12,
	SLH_ST_ACK_KA_LAST_3 = 13,
	SLH_ST_ACK_KA_LAST_2 = 14,
	SLH_ST_ACK_KA_LAST_1 = 15,
};

/* flags used to build our return packets */
enum {
	FLG_FIN = 1,
	FLG_SYN = 2,
	FLG_RST = 4,
	FLG_PSH = 8,
	FLG_ACK = 16,
};

/* This one has to be increased by 16 for each SYN emitted. It does not
 * require any locking as we only increase it to avoid confuse the client
 * in case we get a late packet.
 * We can have an array of a few isns per source port hash if needed.
 */
static uint32_t isn;

static int must_stop = 0;


/* returns the last char '\0'. The output must be large enough. */
char *u16toa(char *dst, uint16_t n)
{
	int i = 0;
	char *res;

	switch (n) {
		case 0U ... 9U:
			i = 0;
			break;

		case 10U ... 99U:
			i = 1;
			break;

		case 100U ... 999U:
			i = 2;
			break;

		case 1000U ... 9999U:
			i = 3;
			break;

		case 10000U ... 65535U:
			i = 4;
			break;
	}
	res = dst + i + 1;
	*res = '\0';
	for (; i >= 0; i--) {
		dst[i] = n % 10U + '0';
		n /= 10U;
	}
	return res;
}

/* appends <len> characters from <str> to <dest> and returns the
 * next byte after <dest>
 */
static inline char *memcat(char *dest, const char *str, int len)
{
	while (len--) {
		*dest++ = *str++;
	}
	return dest;
}

/* When summing input data 32-bit at a time into a 64-bit accumulator, the
 * largest sum we can get is 16384 * 65535 = 0x3fffffffc000 (46-bit). This
 * function folds this value into 31-bit in a single shift and add, by
 * splitting around the 16th bit :
 *   low  = bit 0..15   : max value = 0xffff
 *   high = bits 16..45 : max value = 0x3fffffff
 *
 * The largest theorical sum is 0x3fffffff + 0xffff = 0x4000fffe, and the
 * maximum practical value is 0x3ffffffe + 0xffff = 0x4000fffd. These are
 * only 31-bit quantities.
 *
 * This function must only be used on values not larger than 46-bit, made
 * of sums of 32-bit values.
 */
static inline uint32_t ip_sum_fold46(const uint64_t sum)
{
	return (sum >> 16) + (uint16_t)sum;
}

/* Folds a 32-bit csum into 16-bit. We use a special trick to avoid two consective
 * additions. We want to sum the two 16 bits words then sum their carry. That is,
 * for an input 32-bit word W[31:0] = (A[15:0] << 16) + B[15:0]
 *
 *   First addition :
 *               [  A[15:0]  ]
 *      +        [  B[15:0]  ]
 *      = [ C[0] | A+B[15:0] ]
 *
 * Since A <= 65535 and B <= 65535, when C=1 we cannot have A+B == 65535. So
 * the second addition cannot overflow.
 *
 *   Second addition :
 *               [ A+B[15:0] ]
 *          +         [ C[0] ]
 *          =  [ A+B+C[15:0] ]
 *
 * The trick is to obtain A+B+C in a single addition. In order to achieve this,
 * we first swap A and B in another word and perform a 32-bit addition :
 *
 *    W1 = (A[15:0] << 16) + B[15:0]  =  [ A[15:0] | B[15:0] ]
 *    W2 = (B[15:0] << 16) + A[15:0]  =  [ B[15:0] | A[15:0] ]
 *
 * Summing W1 and W2 provides A+B+C in the upper half of the word :
 *
 *    W1 + W1 =    [ A+B+C[15:0] | A+B[15:0] ]
 *
 * Swapping the original word is one single instruction (rotation), adding them
 * is a single instruction (addition) and retrieving the result is a single
 * shift operation.
 */
static inline uint16_t ip_sum_fold32(const uint32_t sum)
{
	uint32_t ret = (sum >> 16) | (sum << 16);
	return (sum + ret) >> 16;
}

/* computes the checksum of a header which is always 32-bit aligned and always
 * multiple of 32-bits. It works efficiently on 32- and 64- bit systems. It
 * supports being passed a 32-bit sum from a previous result on input. It does
 * not support lengths smaller than 20 bytes or larger than 60 bytes. The result
 * is not inverted so that it can be passed to other functions. The caller is
 * responsible for this.
 */
static inline uint16_t ip_hdr_sum(const uint32_t *addr, int len, uint32_t sum)
{
	uint64_t acc = sum;
	uint32_t ret;

#if 0
	const uint32_t *end = (uint32_t *)((uint8_t *)addr + len);
	do {
		acc += *addr++;
	} while (addr != end);
#elif 0
	/* don't do this, gcc 4.7 will "optimize" it using SSE, multiplying the
	 * code size by 8 and dividing its speed by 3 unless -mno-sse2 is used,
	 * which is not portable at all!
	 */
	do {
		acc += *(addr++);
	} while ((len -= 4) > 0);
#else
	/* this one is faster on all versions and more consistent, eventhough
	 * twice as big and not inlinable.
	 */
	acc += addr[0];
	acc += addr[1];
	acc += addr[2];
	acc += addr[3];
	acc += addr[4];

	len -= 24;
	if (__builtin_expect(len, -4) >= 0) {
		static const void *direct[] = { &&a5, &&a6, &&a7, &&a8, &&a9, &&a10, &&a11, &&a12, &&a13, &&a14, &&a15 };

		goto *direct[(uint32_t)len / 4];

	a15:	acc += addr[15];
	a14:	acc += addr[14];
	a13:	acc += addr[13];
	a12:	acc += addr[12];
	a11:	acc += addr[11];
	a10:	acc += addr[10];
	a9:	acc += addr[9];
	a8:	acc += addr[8];
	a7:	acc += addr[7];
	a6:	acc += addr[6];
	a5:	acc += addr[5];
	}
#endif
	/* for the largest packet (64kB) full of FF, we would at most have
	 * 46 bits used.
	 */
	ret = ip_sum_fold46(acc);
	return ip_sum_fold32(ret);
}

/* Returns the partial checksum of data at <buf>. It only supports inputs which
 * are 16-bit aligned and multiple of 16 bits in size. If data is odd-sized, it
 * must be padded with a zero. It does not matter whether the trailing zero is
 * part of <len> or not. The result of a previous call may be passed in <sum>
 * otherwise zero. The result will never wrap as long as the total bytes count
 * does not exceed 65536 bytes.
 */
static inline uint32_t ip_partial_sum(const uint16_t *addr, int len, uint32_t sum)
{
	for (; len > 0; len -= 2)
		sum += *addr++;

	return sum;
}

/* Returns the final (folded and inverted) checksum of data at <buf>. It only
 * supports inputs which are 16-bit aligned and multiple of 16 bits in size. If
 * data is odd-sized, it must be padded with a zero. It does not matter whether
 * the trailing zero is part of <len> or not. The result of a previous call may
 * be passed in <sum> otherwise zero. The result will never wrap as long as the
 * total bytes count does not exceed 65536 bytes.
 */
static inline uint16_t ip_final_sum(const uint16_t *addr, int len, uint32_t sum)
{
	sum = ip_partial_sum(addr, len, sum);
	return ~ip_sum_fold32(sum);
}

/* Pre-compute the TCP pseudo-header 31-bit sum. Warning, sip/dip are in network
 * order. <l4len> is the number of bytes from the start of the TCP header and
 * the end of the payload.
 */
static inline uint32_t tcp_phdr_sum(uint32_t sip, uint32_t dip, int l4len)
{
	uint64_t sum;

	sum  = sip;
	sum += dip;
	sum += htonl(l4len + IPPROTO_TCP);
	return ip_sum_fold46(sum);
}

/* Compute the TCP checksum of the packet and put it at the proper location. */
static inline void update_tcp_csum(uint32_t saddr, uint32_t daddr, uint8_t *th, uint8_t *data, uint8_t *tail)
{
	uint32_t sum;

	if ((tail - data) & 1)
		*tail = 0;

	sum = tcp_phdr_sum(saddr, daddr, tail - th);
	sum = ip_partial_sum((uint16_t *)data, tail - data, ip_sum_fold32(sum));
	sum = ip_hdr_sum((uint32_t *)th, data - th, sum);
	*(uint16_t *)(th + 16) = ~sum;
}

/* Insert an IP header in front of an existing packet. It is assumed that there is
 * enough room. The IP header checksum is computed. The new head of the packet is
 * returned.
 */
static uint8_t *insert_ip(uint8_t *data, uint8_t *end, uint16_t id, uint32_t saddr, uint32_t daddr)
{
	data -= 20;

	/* build IP header */
	*(uint16_t *)(data +  0)  = htons(0x4510);     /* IP, tos 10 */
	*(uint16_t *)(data +  2)  = htons(end - data); /* IP+TCP real len */
	*(uint16_t *)(data +  4)  = id;                /* same ID as sender */
	*(uint16_t *)(data +  6)  = htons(0x4000);     /* DF, ofs=0 */
	*(uint32_t *)(data +  8)  = htonl(0x40060000); /* TTL=64, TCP, check=0 */
	*(uint32_t *)(data + 12)  = saddr;
	*(uint32_t *)(data + 16)  = daddr;

	/* compute IP checksum */
	*(uint16_t *)(data + 10)  = ~ip_hdr_sum((uint32_t *)data, 20, 0);

	return data;
}

/* prepend a TCP header in a pre-allocated buffer and build an RST packet.
 * It is assumed there is enough room for prepending ETH + IP in front.
 */
static uint8_t *build_rst(uint8_t *data, uint16_t spt, uint16_t dpt, uint32_t seq)
{
	data -= 20;

	*(uint16_t *)(data +  0)  = spt;
	*(uint16_t *)(data +  2)  = dpt;
	*(uint32_t *)(data +  4)  = seq;
	*(uint32_t *)(data +  8)  = 0;
	*(uint32_t *)(data + 12)  = htonl(0x500405b4); /* doff=20, rst, win=1460 */
	*(uint32_t *)(data + 16)  = 0;                 /* check, urgptr */
	return data;
}

/* prepend a TCP header in a pre-allocated buffer and build an empty FIN
 * packet. It is assumed there is enough room for prepending ETH + IP in front.
 */
static uint8_t *build_fin(uint8_t *data, uint16_t spt, uint16_t dpt, uint32_t seq, uint32_t ack)
{
	data -= 20;

	*(uint16_t *)(data +  0)  = spt;
	*(uint16_t *)(data +  2)  = dpt;
	*(uint32_t *)(data +  4)  = seq;
	*(uint32_t *)(data +  8)  = ack;
	*(uint32_t *)(data + 12)  = htonl(0x501105b4); /* doff=20, fin+ack, win=1460 */
	*(uint32_t *)(data + 16)  = 0;                 /* check, urgptr */
	return data;
}

/* prepend a TCP header in a pre-allocated buffer and build a SYN/ACK packet.
 * It is assumed there is enough room for prepending ETH + IP in front.
 */
static uint8_t *build_syn_ack(uint8_t *data, uint16_t spt, uint16_t dpt, uint32_t seq, uint32_t ack)
{
	data -= 24;

	*(uint16_t *)(data +  0)  = spt;
	*(uint16_t *)(data +  2)  = dpt;
	*(uint32_t *)(data +  4)  = seq;
	*(uint32_t *)(data +  8)  = ack;
	*(uint32_t *)(data + 12)  = htonl(0x601205b4); /* doff=24, synack, win=1460 */
	*(uint32_t *)(data + 16)  = 0;                 /* check, urgptr */
	*(uint32_t *)(data + 20)  = htonl(0x020405b4); /* opt: MSS=<1460> */
	return data;
}

/* prepend a TCP header in a pre-allocated buffer and build an empty FIN
 * packet. It is assumed there is enough room for prepending ETH + IP in front,
 * and that the rest of the data can be appended at the end.
 */
static uint8_t *build_data_ack(uint8_t *data, uint16_t spt, uint16_t dpt, uint32_t seq, uint32_t ack, uint32_t flags)
{
	data -= 20;

	*(uint16_t *)(data +  0)  = spt;
	*(uint16_t *)(data +  2)  = dpt;
	*(uint32_t *)(data +  4)  = seq;
	*(uint32_t *)(data +  8)  = ack;
	*(uint32_t *)(data + 12)  = htonl(0x501005b4); /* doff=20, ack, win=1460 */
	*(uint32_t *)(data + 13)  |= flags;
	*(uint32_t *)(data + 16)  = 0;                 /* check, urgptr */
	return data;
}

/* This callback is called for each incoming packet. Returns < 0 to stop
 * processing.
 */
static int cb(struct nfq_q_handle *qh, struct nfgenmsg *nfmsg,
              struct nfq_data *nfad, void *data)
{
	struct nfqnl_msg_packet_hdr *header;

	/* input packet */
	const uint8_t *idata, *itail;
	struct iphdr  *iih;
	struct tcphdr *ith;
	uint8_t *ibuf;
	int ilen;
	int st;

	/* output packet */
	uint8_t *odata, *otail;
	uint8_t *oih;
	uint8_t *oth;
	uint8_t obuf[64 + 1500];

	/* The input and output buffers are arranged like this :
	 * buf : [ headroom | IP | TCP | DATA | tailroom ]
	 *                  ^.   ^.    ^.     ^._ tail
	 *                    \    \     \_______ data
	 *                     \    \____________ th
	 *                      \________________ ih
	 *
	 * The input buffer has no headroom since IP begins at ibuf.
	 */

	/* get payload */
	ilen = nfq_get_payload(nfad, &ibuf);
	//printf("@%d: buf=%p ilen=%d\n", __LINE__, buf, ilen);

	if (ilen < sizeof(*iih))
		goto drop;

	iih = (void *)ibuf;
	if (iih->ihl < sizeof(*iih) / 4)
		goto drop;

	/* do not intercept non-tcp */
	if (iih->protocol != IPPROTO_TCP)
		goto accept;

	if (ilen < sizeof(*iih) + sizeof(*ith))
		goto drop;

	ith = (void *)((uint32_t *)iih + iih->ihl);
	if (ith->doff < sizeof(*ith) / 4)
		goto drop;

	if (ith->doff > (ilen - sizeof(*iih) + sizeof(*ith)) / 4)
		goto drop;

	/* Prepare a pointer to the beginning of data in the outgoing packet.
	 * We reserve the first 64 bytes to build the IP and TCP headers.
	 */
	otail = odata = obuf + 64;

	/* retrieve the next state requested by the peer */
	st = ntohl(ith->ack_seq) & 15;

	idata = (uint8_t *)((uint32_t *)ith + ith->doff);
	itail = ibuf + ilen;

	/* note that all sources and destinations are swapped since we're
	 * responding to a peer.
	 */
	if (ith->rst) {
		/* never reply anything to an RST */
		goto drop;
	}
	else if (!ith->ack) {
		if (ith->syn) {
			/* we got a SYN, we return a SYN-ACK with SEQ%16=0 for state REQ */
			oth = build_syn_ack(odata, ith->dest, ith->source,
		                            htonl((isn << 4) + SLH_ST_REQ - 1),  /* -1 for the SYN */
		                            htonl(ntohl(ith->seq) + 1));
			isn++;
			goto send_ip;
		}
		/* for all other cases, we want an ACK here */
		goto send_rst;
	}
	else if (st == SLH_ST_REQ) {
		int ka   = 0;  /* 0 = close, 1 = keep-alive */
		int size = 0;  /* requested object size */
		int ver  = 0;  /* 0 = HTTP/1.0, 1 = HTTP/1.1 */
		int budget;    /* how much left in the first packet */
		int sizelen;   /* bytes needed to encode <size> */
		int hdrlen;    /* header len for the first packet */
		int pkt1_size = 0;   /* data in the first packet */
		int nb_data_pkt = 0; /* # of extra packets */
		int final_state;
		int pad = 0;   /* amount of padding to add */
		int fin = 0;   /* send fin */
		const uint8_t *parse;

		if (itail <= idata) {
			/* we got an empty ACK, it could be the connection
			 * setup ACK (which we ignore and drop) or a FIN after
			 * a port probe.
			 */
			if (ith->fin) {
				/* return a FIN and go to the LASTACK state on FIN */
				oth = build_fin(odata, ith->dest, ith->source,
				                ith->ack_seq, htonl(ntohl(ith->seq) + 1));
				goto send_ip;
			}
			goto drop;
		}

		/* we need enough space for the response */
		if (ntohs(ith->window) < 1460)
			goto drop;

		if ((itail - idata) < 15) /* "GET / HTTP/1.0\n", at least supports telnet */
			goto send_rst;

		parse = idata + 5;

		if (*(uint32_t *)idata == ntohl(0x48454144)) { // "HEAD "
			size = -1;
		}
		else if (*(uint32_t *)idata == ntohl(0x47455420)) { // "GET "
			/* parse the request : get requested object size */
			while (parse < itail && (uint8_t)(*parse - '0') <= 9) {
				size = (size * 10) + (*parse - '0');
				parse++;
			}

			sizelen = 1;
			if (size >= 10) {
				if (size < 100)
					sizelen = 2;
				else if (size < 1000)
					sizelen = 3;
				else if (size < 10000)
					sizelen = 4;
				else
					sizelen = 5;
			}
		}
		else
			goto send_rst;

		/* check HTTP version */
		while (parse < itail && *parse != ' ' && *parse != '\n')
			parse++;

		if (parse + 9 <= itail && *((uint32_t *)(parse+1)) == ntohl(0x48545450)) { /* "HTTP" */
			ver = parse[8] == '1';
			parse += 9;
		}

		/* principle :
		 *   - if a FIN is present, there is no keep-alive.
		 *   - in HTTP/1.0 a client has a chance to have keep-alive only
		 *     if the Connection header is the first one (avoid parsing
		 *     all headers for nothing)
		 *   - in HTTP/1.1, we search for Connection: close along the whole
		 *     request.
		 */
		ka = 0; /* no keep-alive if FIN present */
		if (!ith->fin) {
			ka = ver;  /* no keep-alive in 1.0 by default */

			for ( ; parse < itail - 13; parse++) {
				if (*parse != '\n')
					continue;
				if (parse[1] != 'C' || memcmp(parse + 2, "onnection: ", 11) != 0) {
					if (!ka)
						break;
					continue;
				}
				/* "keep-alive" is OK, the rest is "close" */
				ka = (parse[13] == 'K' || parse[13] == 'k');
				break;
			}
		}

		/* Now let's see how we'll build the response. We have to send :
		 *   "HTTP/1.x 200 OK\r\n"        => 17 chars
		 *   "Connection: keep-alive\r\n" => 24 chars when in 1.0 with keep-alive
		 *   "Content-length: x\r\n"      => 19 chars for 0..9, 20 for 10..99,
		 *                                   21 for 100..999, 22 for 1000..9999,
		 *                                   23 for 10000..99999, RST above
		 *   "X-Pad:xxxxx\r\n"            => 8..23 (0..15 spaces) if padding is required
		 *   "\r\n"                       => 2 chars
		 *
		 * Total:
		 *   - 17+24+2+18+sizelen in 1.0 + keep-alive = 61+sizelen
		 *   - 17+2+18+sizelen in 1.1 or 1.0+close    = 37+sizelen
		 *   - plus up to 23 if padding is required =>
		 *        61 + 5 + 23 = 89 in 1.0 + keep-alive
		 *        37 + 5 + 23 = 65 otherwise
		 *
		 * We need to adjust the amount of output data so that the sum
		 * of data emitted modulo 16 equals :
		 *   - 16 - #extra_packets if responding in keep-alive as we
		 *     want to get back to this state after #extra packets ;
		 *   - 0 if doing keep-alive with a single packet (same as above)
		 *   - 0 if we're on the last packet and FIN was present, because
		 *     we're going to emit a FIN which counts as one and will go to
		 *     LASTACK ;
		 *   - CL_LAST if we're emitting the last packet + a FIN so that
		 *     the sum equals ACK_CL_FIN
		 *
		 * The data in the first packet may not be larger than 1370 bytes
		 * so that we still have up to 90 bytes to the headers.
		 */

		budget  = 1460;
		hdrlen  = 0;
		if (size >= 0) {
			hdrlen += 17;           /* status line */
			hdrlen += 18 + sizelen; /* content-length */
			hdrlen += 2;            /* CRLF */
			pkt1_size = size;
		}
		else {
			hdrlen += 30;           /* status line */
			hdrlen += 2;            /* CRLF */
			pkt1_size = 0;
		}

		if (!ver && ka)         /* connection */
			hdrlen += 24;

		budget -= hdrlen + 23;  /* if X-Pad is needed */

		if (pkt1_size > budget) {
			int max_pkt;

			/* need more than one packet. Each other packet will be
			 * 1457 bytes (=1 modulo 16). The first one will carry
			 * the complement.
			 *
			 * This means that there are a number of sizes we cannot
			 * handle, they're all those which add more than budget to
			 * multiples of 1457. We don't care much, we simply truncate
			 * the size so that the first packet can be sent and that we
			 * don't send too many packets.
			 */
			if (ka || ith->fin)
				max_pkt = 5; /* 5 data states in the keep-alive chain */
			else
				max_pkt = 7; /* 7 data states in the close chain */

			nb_data_pkt = size / 1457;

			if (nb_data_pkt > max_pkt) {
				nb_data_pkt = max_pkt;
				size = nb_data_pkt * 1457 + budget;
			}

			pkt1_size = size - (nb_data_pkt * 1457);
			if (pkt1_size > budget) {
				pkt1_size = budget;
				size = pkt1_size + nb_data_pkt * 1457;
			}
		}

		/* We don't consider our FIN here. It equals one byte but since
		 * our post-FIN states are exactly the previous one plus 1, we
		 * must ignore it for now. However, we want to go to the LASTACK
		 * state if the client has presented a FIN first, so this is
		 * equivalent to going into ST_REQ without FIN.
		 */
		if (ka || ith->fin)
			final_state = SLH_ST_REQ;
		else
			final_state = SLH_ST_ACK_CL_LAST;

		/* remember, each packet counts 1 step */
		pad  = final_state - st - nb_data_pkt;
		pad -= hdrlen + pkt1_size;
		pad  = pad & 15;
		/* pad is the size we need to add using the "X-Pad" header */

		/* now it's getting tricky. We ack the peer's possible FIN only
		 * if we're in the last packet so that it continues sending it.
		 * We send a FIN if we're on the last packet and we have a FIN
		 * in the request, or if the final state is ACK_CL_LAST because
		 * we're sending the last packet of a close transfer.
		 */
		fin = !nb_data_pkt && (ith->fin || final_state == SLH_ST_ACK_CL_LAST);

		oth = build_data_ack(odata, ith->dest, ith->source,
		                     ith->ack_seq,
		                     htonl(ntohl(ith->seq) + (itail - idata) + (nb_data_pkt ? 0 : ith->fin)),
		                     FLG_PSH + (fin ? FLG_FIN : 0));
		if (!oth)
			goto drop;


		otail = (uint8_t *)memcat((char *)otail, "HTTP/1.", 7);
		*otail++ = '0' + ver;

		if (size >= 0)
			otail = (uint8_t *)memcat((char *)otail, " 200 OK\r\nContent-length: 0\r\n", 28);
		else
			otail = (uint8_t *)memcat((char *)otail, " 304 Not Modified...\r\n", 22);

		if (size > 0) {
			otail = (uint8_t *)u16toa((char *)otail - 3, size);
			*otail++ = '\r';
			*otail++ = '\n';
		}

		if (!ver && ka) {
			memcpy(otail, "Connection: keep-alive\r\n", 24);
			otail += 24;
		}

		if (pad) {
			/* we have 8 non-reductible bytes */
			memcpy(otail, "X-Pad: 0123456789abcde", 22);
			otail[((pad - 8) & 15) + 6] = '\r';
			otail[((pad - 8) & 15) + 7] = '\n';
			otail += ((pad - 8) & 15) + 8;
		}

		/* final CRLF */
		*otail++ = '\r';
		*otail++ = '\n';

		/* fill with readable data for small packets, and skip one line for last char */
		if (pkt1_size && pkt1_size < 200) {
			int i;
			for (i = 0; i < pkt1_size; i++) {
				if (i == pkt1_size - 1)
					*otail++ = '\n';
				else
					*otail++ = ".123456789ABCDEF"[i & 15];
			}
		}
		else {
			otail += pkt1_size;
		}

		/* payload size */
		pkt1_size = otail - odata;
	}
	else if ((st >= SLH_ST_ACK_CL_LAST_7 && st <= SLH_ST_ACK_CL_LAST_1) ||
		 (st >= SLH_ST_ACK_KA_LAST_5 && st <= SLH_ST_ACK_KA_LAST_1)) {
		int fin;

		/* we need enough space for the response */
		if (ntohs(ith->window) < 1460)
			goto drop;

		/* we want to send a FIN if we're sending the last packet in the
		 * CLOSE mode, or if we're sending the last one in the keep-alive
		 * mode and the client has already sent its FIN. It's also the
		 * only case where we're ready to ACK the client's FIN.
		 */
		fin = (st == SLH_ST_ACK_KA_LAST_1 && ith->fin) || (st == SLH_ST_ACK_CL_LAST_1);

		oth = build_data_ack(odata, ith->dest, ith->source,
		                     ith->ack_seq, htonl(ntohl(ith->seq) + (itail - idata) + (fin && ith->fin)),
		                     FLG_PSH + (fin ? FLG_FIN : 0));

		otail += 1457; /* 91*16 + 1 => one step forward */
	}
	else if (st == SLH_ST_LASTACK) {
		/* We have already got the client's FIN. Silently drop
		 * the empty ACKs in this state. However we may encounter
		 * late retransmitted FINs, let's re-ACK them. All other
		 * packets are reset.
		 */
		if (ith->fin) {
			/* return a FIN and go to the LASTACK state on FIN */
			oth = build_fin(odata, ith->dest, ith->source,
			                ith->ack_seq, htonl(ntohl(ith->seq) + (itail - idata) + 1));
			goto send_ip;
		}
		if ((itail - idata))
			goto send_rst; /* forbidden to send data after FIN */
		goto drop;
	}
	else if (st == SLH_ST_ACK_CL_LAST) {
		/* our FIN was not ACKed, let's retransmit it, it will push us
		 * automatically to state ACK_CL_FIN
		 */
		oth = build_data_ack(odata, ith->dest, ith->source,
		                     ith->ack_seq, ith->seq, FLG_FIN);
	}
	else if (st == SLH_ST_ACK_CL_FIN) {
		/* our FIN was ACKed. If the client sent its FIN, we must ACK it.
		 * Otherwise it might be the remote stack which is ACKing our
		 * last packet, in which case we have nothing more to say. The
		 * client will happily close with its FIN later or with an RST.
		 * We must not emit any FIN since it was already sent and ACKed.
		 */
		if (!ith->fin)
			goto drop;

		oth = build_data_ack(odata, ith->dest, ith->source,
		                     ith->ack_seq, htonl(ntohl(ith->seq) + (itail - idata) + ith->fin),
		                     0);
	}
	else {
		/* for now on, we reset everything */
		oth = build_rst(odata, ith->dest, ith->source, ith->ack_seq);
	}

 send_ip:
	oih = insert_ip(oth, otail, iih->id, iih->daddr, iih->saddr);
	update_tcp_csum(iih->daddr, iih->saddr, oth, odata, otail);
	goto replace;

 replace:
	header = nfq_get_msg_packet_hdr(nfad);
	nfq_set_verdict(qh, ntohl(header->packet_id), NF_ACCEPT, otail - oih, oih);
	return 0;

 accept:
	header = nfq_get_msg_packet_hdr(nfad);
	nfq_set_verdict(qh, ntohl(header->packet_id), NF_ACCEPT, 0, NULL);
	return 0;

 drop:
	header = nfq_get_msg_packet_hdr(nfad);
	nfq_set_verdict(qh, ntohl(header->packet_id), NF_DROP, 0, NULL);
	return 0;

 send_rst:
	oth = build_rst(odata, ith->dest, ith->source, ith->ack_seq);
	goto send_ip;
}

void sigint(int sig)
{
	must_stop = 1;
}

/* arg contains the thread index (0 for the master) */
void *start(void *arg)
{
	char buf[4096];
	struct sigaction sa;
	struct nfq_handle *h;
	struct nfq_q_handle *qh;
	int val;
	int fd;
	int err;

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

	qh = nfq_create_queue(h, (long)arg, &cb, NULL);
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

		//printf("@%d: buf=%p val=%d queue=%d\n", __LINE__, buf, val, (int)(long)arg);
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
	return (void *)(long)err;
}

int main(int argc, char **argv)
{
	int nbthr = 1;
	int thr;
	pthread_t *thread;

	if (argc > 1) {
		nbthr = atoi(argv[1]);
		if (nbthr < 1)
			nbthr = 1;
	}

	for (thr = 1; thr < nbthr; thr++) {
		thread = calloc(1, sizeof(*thread));
		if (pthread_create(thread, NULL, start, (void *)(long)thr) != 0) {
			perror("pthread_create()");
			exit(1);
		}
	}

	return (long)start(0);
}
