ip addr add 198.18.0.212/24 dev $1
ip -6 addr add 2001::1234/64 dev $1
ip l set dev $1 up
#ethtool -L $1 combined 8
ethtool -l $1
#ethtool -G $1 rx 8192 tx 8192
ethtool -g $1

