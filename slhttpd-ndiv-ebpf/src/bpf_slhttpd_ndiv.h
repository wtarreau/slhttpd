// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
#ifndef __BPF_NDIV_H__
#define __BPF_NDIV_H__

/* This header contains some net constants, inherited ndiv flags and other
 * symbols only shared between kmod and eBPF progs, as they are using kmod
 * bpf_kfuncs.
 */

#define TC_ACT_UNSPEC		(-1)
#define TC_ACT_OK		0
#define TC_ACT_SHOT		2

#define ETH_P_ARP		0x0806
#define ETH_P_RARP		0x8035
#define ETH_P_IP		0x0800
#define ETH_P_IPV6		0x86DD
#define ETH_P_8021Q		0x8100

#define NEXTHDR_TCP		6
#define NEXTHDR_HOP		0	/* Hop-by-hop option header. */
#define NEXTHDR_IPV4		4	/* IPv4 in IPv6 */
#define NEXTHDR_TCP		6	/* TCP segment. */
#define NEXTHDR_UDP		17	/* UDP message. */
#define NEXTHDR_IPV6		41	/* IPv6 in IPv6 */
#define NEXTHDR_ROUTING		43	/* Routing header. */
#define NEXTHDR_FRAGMENT	44	/* Fragmentation/reassembly header. */
#define NEXTHDR_GRE		47	/* GRE header. */
#define NEXTHDR_ESP		50	/* Encapsulating security payload. */
#define NEXTHDR_AUTH		51	/* Authentication header. */
#define NEXTHDR_ICMP		58	/* ICMP for IPv6. */
#define NEXTHDR_NONE		59	/* No next header */
#define NEXTHDR_DEST		60	/* Destination options header. */
#define NEXTHDR_SCTP		132	/* SCTP message. */
#define NEXTHDR_MOBILITY	135	/* Mobility header. */

#define TCPOPT_NOP		1
#define TCPOPT_EOL		0
#define TCPOPT_MSS		2
#define TCPOPT_WINDOW		3
#define TCPOPT_TIMESTAMP	8
#define TCPOPT_SACK_PERM	4

#define TCPOLEN_MSS		4
#define TCPOLEN_WINDOW		3
#define TCPOLEN_TIMESTAMP	10
#define TCPOLEN_SACK_PERM	2

#define NDIV_RX_L3LN_MASK         0x0000ffff /* L3 packet length */
#define NDIV_RX_F_PROTO_MASK      0x000f0000 /* L3+L4 Protocols mask */
#define NDIV_RX_F_IPV4            0x00010000
#define NDIV_RX_F_IPV6            0x00020000
#define NDIV_RX_F_TCP             0x00040000
#define NDIV_RX_F_UDP             0x00080000
#define NDIV_RX_F_IP_EXT          0x00100000 /* IPv4 or IPv6 extension is present */
#define NDIV_RX_F_BADL4CSUM       0x00200000 /* invalid L4 csum */
#define NDIV_RX_F_BADL3CSUM       0x00400000 /* invalid IPv4 csum */

/* handle_rx, vlan_proto arg components */
#define NDIV_RX_PROTO_MASK        0x0000ffff /* L3 protocol (network order) */
#define NDIV_RX_VLAN_MASK         0xffff0000 /* vlan id (network order) */
#define NDIV_RX_VLAN_SHIFT        16

/* handle_rx, return code components */
#define NDIV_RX_R_LENGTH_MASK     0x0000ffff /* length of packet to sent on TX (no packet to send if == 0), or new length of incoming packet if NDIV_RX_R_F_MOD is set */
#define NDIV_RX_R_L4OFFSET_MASK   0x00ff0000 /* offset of the start of the L4 header, used for cksum computations */
#define NDIV_RX_R_L4OFFSET_SHIFT  16
#define NDIV_RX_R_F_PASS          0x01000000 /* accept this Rx packet */
#define NDIV_RX_R_F_DROP          0x02000000 /* drop this Rx packet */
#define NDIV_RX_R_F_ACT_MASK      0x03000000 /* mask to retrieve the actions above */
#define NDIV_RX_R_F_8021Q         0x04000000 /* a 802.1q header is present */
#define NDIV_RX_R_F_IPV6          0x08000000 /* packet is IPv6, used to know the pseudo header to use on L4 cksum */
#define NDIV_RX_R_F_IPCSUM        0x10000000 /* it is necessary to compute an IPv4 cksum */
#define NDIV_RX_R_F_TCPCSUM       0x20000000 /* it is necessary to compute a TCP cksum */
#define NDIV_RX_R_F_UDPCSUM       0x40000000 /* it is necessary to compute an UDP cksum */

/* handle_tx, return code components */
#define NDIV_TX_R_F_PASS          0x01000000 /* accept this Tx packet */
#define NDIV_TX_R_F_DROP          0x02000000 /* drop this Tx packet */

#define PS_WHITE_LISTED 0x00
#define PS_VALID_SESSION 0x01
#define PS_NEW_COOK_VERIFIED 0x02

struct aux_data {
	__u16 l3_len;
	__u32 vlan_proto;
	__u32 if_index;
};

struct meta_info {
	__u32 info_for_tc;
} __attribute__((aligned(4)));

struct loop_ctx {
	__u8 *data_end;
	__u8 *start_opt;
	__u8 next_hdr;
	__s8 result;
};

/* loop handler: 0 - continue the loop, 1 - return immediately
static __always_inline int ipv6_parse_option(__u32 index, struct loop_ctx *ipv6_ctx)
{
	struct ipv6_opt_hdr *opt_hdr;

	if (ipv6_ctx->start_opt + sizeof(struct ipv6_opt_hdr) > ipv6_ctx->data_end) {
		ipv6_ctx->result = -1;
		return 1;
	}

	switch (ipv6_ctx->next_hdr) {
		case NEXTHDR_ROUTING:
		case NEXTHDR_HOP:
		case NEXTHDR_DEST:
			opt_hdr = (struct ipv6_opt_hdr *)(ipv6_ctx->start_opt);
			ipv6_ctx->next_hdr = opt_hdr->nexthdr;
			ipv6_ctx->start_opt += (opt_hdr->hdrlen + 1) << 3;
			break;

		case NEXTHDR_AUTH:
			opt_hdr = (struct ipv6_opt_hdr *)(ipv6_ctx->start_opt);
			ipv6_ctx->next_hdr = opt_hdr->nexthdr;
			ipv6_ctx->start_opt += (opt_hdr->hdrlen + 2) << 2;
			
			break;

		case NEXTHDR_FRAGMENT:
			opt_hdr = (struct ipv6_opt_hdr *)(ipv6_ctx->start_opt);
			ipv6_ctx->next_hdr = opt_hdr->nexthdr;
			ipv6_ctx->start_opt += 8;

			break;

		case IPPROTO_TCP:
			return 1;

		
		case IPPROTO_UDP:
			return 1;

		default:
			ipv6_ctx->next_hdr = NEXTHDR_NONE;
			break;
	}

	return 0;
}
*/
/* structs and definitions shared between eBPF progs */
#define tci_vprintk(fmt, args...)				\
({								\
	static char ___fmt[] = ("TCI: " fmt);			\
	unsigned long long ___param[___bpf_narg(args)];		\
								\
	_Pragma("GCC diagnostic push")				\
	_Pragma("GCC diagnostic ignored \"-Wint-conversion\"")	\
	___bpf_fill(___param, args);				\
	_Pragma("GCC diagnostic pop")				\
								\
	bpf_trace_vprintk(___fmt, sizeof(___fmt),		\
			  ___param, sizeof(___param));		\
})

#define tce_vprintk(fmt, args...)				\
({								\
	static char ___fmt[] = ("TCE: " fmt);			\
	unsigned long long ___param[___bpf_narg(args)];		\
								\
	_Pragma("GCC diagnostic push")				\
	_Pragma("GCC diagnostic ignored \"-Wint-conversion\"")	\
	___bpf_fill(___param, args);				\
	_Pragma("GCC diagnostic pop")				\
								\
	bpf_trace_vprintk(___fmt, sizeof(___fmt),		\
			  ___param, sizeof(___param));		\
})

#define xdp_vprintk(fmt, args...)				\
({								\
	static char ___fmt[] = ("XDP: " fmt);			\
	unsigned long long ___param[___bpf_narg(args)];		\
								\
	_Pragma("GCC diagnostic push")				\
	_Pragma("GCC diagnostic ignored \"-Wint-conversion\"")	\
	___bpf_fill(___param, args);				\
	_Pragma("GCC diagnostic pop")				\
								\
	bpf_trace_vprintk(___fmt, sizeof(___fmt),		\
			  ___param, sizeof(___param));		\
})

#endif

