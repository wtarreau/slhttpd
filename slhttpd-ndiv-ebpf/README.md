## SLHTTPD eBPF

### Introduction

This version of SLHTTPD works in close collaboraton with eBPF XDP
program. This integration replaces the need for previous NDIV API and patches
for specific NIC drivers.

SLHTTPD now relies on XDP eBPF program that must be loaded with the
slhttpd.ko kernel module and must be attached to the target network interface.

### XDP eBPF Program

The main role of xdp_slhttpd is to intercept packets and forward them to SLHTTPD.
The core statless HTTP server logic remains within slhttpd.ko, with no
fundamental changes since.

**xdp_slhttpd**

        Replaces: The NDIV framework and NIC driver patches.

        Function: This program processes incoming data directly from the
		      NIC's XDP buffers. After performing initial sanity checks,
		      it forwards valid packets to slhttpd.ko for analysis and
		      generating HTTP responses.

### Dependency between XDP eBPF Program and slhttpd.ko

The eBPF program have a strict, direct dependency on the slhttpd.ko kernel
module. xdp_slhttpd call specialized kernel function (kfuncs) that is
implemented and exported only by slhttpd.ko. The Linux kernel will not load
the XDP eBPF program unless slhttpd.ko is loaded first to provide this
function.

### Installation

The INSTALL file provides instructions on how to build the XDP eBPF program and
the kernel module, as well as how to load all components and attach programs to
network ports.

### Documentation

Detailed documentation on SLHTTPD concept and usage is available in
this blog:

https://wtarreau.blogspot.com/2013/12/line-rate-http-server-on-openblocks-ax3.html

Presentation slides:
https://www.slideshare.net/slideshow/kr2014-ndiv/39692214#2

Video presentation:

https://www.youtube.com/watch?v=0hoZPfWYY1E

Repositories with previous versions based on NDIV API:

https://git.kernel.org/pub/scm/linux/kernel/git/wtarreau/ndiv.git/



