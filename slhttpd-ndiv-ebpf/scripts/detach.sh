bpftool net detach xdp dev $1
bpftool net

rm -rf /sys/fs/bpf/*

ls -al /sys/fs/bpf


