bpftool prog load src/slhttpd_xdp.bpf.o /sys/fs/bpf/xdp_slhttpd type xdp xdpmeta_dev $1
bpftool net attach xdp name xdp_slhttpd dev $1

bpftool net
