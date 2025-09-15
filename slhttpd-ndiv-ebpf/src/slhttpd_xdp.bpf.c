// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "bpf_slhttpd_ndiv.h"

extern __u32 bpf_slhttpd_handle_rx(__u8 *l3__ign, __u32 *flags__ign, void *l2__ign, struct aux_data *aux__ign) __ksym;

extern int bpf_xdp_metadata_rx_vlan_tag(const struct xdp_md *ctx,
					__be16 *vlan_proto,
					__u16 *vlan_tci) __ksym;


SEC("xdp")
int xdp_slhttpd(struct xdp_md *xdp) {
	struct ethhdr *eth;
	struct vlan_ethhdr *eth_vlan;
	//struct meta_info *meta;
	struct aux_data aux = {0};
	void *data, *data_end;
	//*data_meta;
	int vlan_stripped_by_nic = 0;
	int init_pkt_size, after_pkt_size;
	__u32 ret = 0;
	__u32 vlan_proto = 0;
	__u32 flags = 0;
	__u16 eth_proto, l3_len;
	__u8 *l3;

	data = (void *)(unsigned long)xdp->data;
	data_end = (void *)(unsigned long)xdp->data_end;

	eth = (struct ethhdr *)data;
	if (eth + 1 > data_end) {
		return XDP_DROP;
	}

	eth_proto = bpf_ntohs(eth->h_proto);
	vlan_proto = eth->h_proto;
	l3_len = data_end - data - sizeof(struct ethhdr);
	l3 = (__u8 *)(eth + 1);
	if (l3 > data_end) {
		return XDP_DROP;
	}
	
	/* at first get VLAN tag */
	if (eth_proto == ETH_P_8021Q) {
		/* MSB byte 1 and 2 are dedicated to store flags, reflected packet proto info,
		 * set here NDIV_RX_R_F_8021Q to recognize VLAN later in linear part
		 */
		flags |= NDIV_RX_R_F_8021Q;
		eth_vlan = (struct vlan_ethhdr *)data;
		if (eth_vlan + 1 > data_end)
			return XDP_DROP;
		/* h_vlan_TCI is BE */
		vlan_proto = (__u32)(eth_vlan->h_vlan_TCI & 0xff0f) << NDIV_RX_VLAN_SHIFT | (eth_vlan->h_vlan_encapsulated_proto);
		l3_len = data_end - data - (sizeof(struct vlan_ethhdr));
		eth_proto = bpf_ntohs(eth_vlan->h_vlan_encapsulated_proto);
		l3 = (__u8 *)(eth_vlan + 1);
		if (l3 > data_end)
			return XDP_DROP;

	} else {
		/* check if NIC has stripped VLAN */
		__u16 hw_vlan_tci; /* driver keeps in LE */
		__u16 hw_vlan_proto; /* driver keeps in BE */
		if (bpf_xdp_metadata_rx_vlan_tag(xdp, &hw_vlan_proto, &hw_vlan_tci) == 0) {
			vlan_proto |= (__u32)bpf_htons(hw_vlan_tci & 0x0fff) << NDIV_RX_VLAN_SHIFT;
			vlan_stripped_by_nic = 1; // there will be no VLAN tag in skb linear part
		}
	}

	if (eth_proto == ETH_P_IP) {
		flags |= NDIV_RX_F_IPV4;

	} else if (eth_proto == ETH_P_IPV6) {
		flags |= NDIV_RX_F_IPV6;
	}

	if (vlan_stripped_by_nic) {
		if (bpf_xdp_adjust_tail(xdp, sizeof(struct vlan_hdr)) < 0) {
				xdp_vprintk("bpf_xdp_adjust_head() failed for IPv4/TCP: drop\n");
				return XDP_ABORTED;
		}
		data = (void *)(unsigned long)xdp->data;
		data_end = (void *)(unsigned long)xdp->data_end;
	}

	data = (void *)(unsigned long)xdp->data;
	data_end = (void *)(unsigned long)xdp->data_end;
	init_pkt_size = data_end - data;
	
	/* pass to SLHTTPD, bpf_handle_rx completes flags in the kmod scope */
	aux.l3_len = l3_len;
	aux.vlan_proto = vlan_proto;
	aux.if_index = xdp->ingress_ifindex;
	ret = bpf_slhttpd_handle_rx(l3, &flags, data, &aux);

	if (ret & NDIV_RX_R_F_PASS) {
		return XDP_PASS;

	} else if (ret & NDIV_RX_R_F_DROP) {
		if ((__u16)ret) {
			after_pkt_size = ((__u16)ret); // L2 + L3 + L4
			if (init_pkt_size != after_pkt_size) {
				if (bpf_xdp_adjust_tail(xdp, after_pkt_size - init_pkt_size) < 0) {
					return XDP_ABORTED;
				}
				data = (void *)(unsigned long)xdp->data;
				data_end = (void *)(unsigned long)xdp->data_end;
				init_pkt_size = data_end - data;
			}

			return XDP_TX;
		}
	}

	return XDP_DROP;

}

char _license[] SEC("license") = "GPL";
