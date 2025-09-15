# This GNU Makefile supports kernel versions since 6.9 and CPU combinations.
#
# You should use it this way :
#   [g]make KDIR=/path/to/target/kernel ...
#
# When in doubt, invoke help :
#   [g]make help
#
# By default the detailed commands are hidden for a cleaner output, but you may
# see them by appending "V=1" to the make command.
#
# Variables useful for packagers :
#   FLXCROSS_noarch is taken as an environment variable, if some Formilux toolchain is used.
#   CC is set to build host "cc" by default (CROSS_COMPILE is not set) and is used for compilation only.
#   LD is set to "cc" by default  (CROSS_COMPILE is not set) and is used for linking only.
#   CFLAGS may be used to append any flags for the C compiler, includes -g to generate DWARF debug section.
#   CLANG for eBPF is set to build host "clang" by default (CROSS_COMPILE is not set) and is used for eBPF compilation only.
#   CLANG_FLAGS may be used to append any flags for the clang compiler, includes -g to generate DWARF debug section, which is the must to support CO-RE
#   ARCH is set to the build host machine arch by default, if not provided in the environment.
#   ERR may be set to non-empty to pass -Werror to the compilers
#
# Other variables :
#   KDIR         : defines the path to the target kernel, must be always provided in the environment.
#   BPF_INCLUDES : path to eBPF system headers, provided by libbpf. Libbpf is distributed with the kernelsources in $(KDIR)/tools/lib.
#                  Could be redefined via environment variable if needed.
#
#### Add -Werror when set to non-empty, and make Makefile stop on warnings.
#### It must be declared before includes because it's used there.
ERR =

KDIR ?=
ifeq ($(KDIR),)
    $(error Please, set KDIR to the target kernel sources path)
endif

### Check target kernel version, support versions since 6.9 ###
# We support only versions since 6.9, as we use BTF_KFUNCS_START and
# btf_kfunc_id_set which were introduced in this kernel version.
KVERSION_FILE := $(wildcard $(KDIR)/include/generated/uapi/linux/version.h)
ifeq ($(KVERSION_FILE),)
    $(error Cannot find '$(KDIR)/include/generated/uapi/linux/version.h. Please, either set $(KDIR) to the target kernel sources path or compile the kernel there.')
endif

KMAJ := $(shell (cat $(KDIR)/include/generated/uapi/linux/version.h | grep LINUX_VERSION_MAJOR | awk '{print $$3}'))
KMIN := $(shell (cat $(KDIR)/include/generated/uapi/linux/version.h | grep LINUX_VERSION_PATCHLEVEL | awk '{print $$3}'))

### Check if CROSS_COMPILE is set ###
FLXCROSS_noarch ?=

ifeq ($(FLXCROSS_noarch),)
    $(warning #                                                              #)
    $(warning # FLXCROSS_noarch is not set, host clang and gcc will be used! #)
    $(warning #                                                              #)
endif

CLANG := $(FLXCROSS_noarch)clang
CC := $(FLXCROSS_noarch)gcc
LD := $(FLXCROSS_noarch)ld
ARCH ?= $(shell uname -m | sed 's/x86_64/x86/' \
                         | sed 's/arm.*/arm/' \
                         | sed 's/aarch64/arm64/' \
                         | sed 's/ppc64le/powerpc/' \
                         | sed 's/mips.*/mips/' \
                         | sed 's/riscv64/riscv/' \
                         | sed 's/loongarch64/loongarch/')

CFLAGS := -g -Wall -march=$(ARCH)
CLANG_FLAGS := -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) -Wall -Werror -Wno-compare-distinct-pointer-types

KMOD_SRC:= ./slhttpd
BPF_INCLUDES ?= -I $(KDIR)/tools/lib

BPF_SOURCES := $(wildcard src/*.bpf.c)
BPF_OBJS := $(patsubst %.bpf.c,%.bpf.o,$(BPF_SOURCES))
#SKEL_HEADERS := $(patsubst %.bpf.o,%.skel.h,$(BPF_OBJS))
SLHTTPD_KMOD := slhttpd.ko

ifeq ($(V),1)
	Q =
	msg =
else
	Q = @
	msg = @printf '  %-8s %s%s\n'					\
		      "$(1)"						\
		      "$(patsubst $(abspath $(OUTPUT))/%,%,$(2))"	\
		      "$(if $(3), $(3))";
	MAKEFLAGS += --no-print-directory
endif

.PHONY: check_kernel_version clean

all: check_kernel_version $(SLHTTPD_KMOD)

help:
	@sed -ne "/^[^#]*$$/q;s/^# \{0,1\}\(.*\)/\1/;p" Makefile; \
	printf '\nWill compile eBPF and kmod with following default settings:\n'; \
	printf '\tKDIR=$(KDIR)\n'; \
	printf '\tCROSS_COMPILE=$(CROSS_COMPILE)\n'; \
	printf '\tCC=$(CC)\n'; \
	printf '\tLD=$(LD)\n'; \
	printf '\tCFLAGS=$(CFLAGS)\n'; \
	printf '\tCLANG=$(CLANG)\n'; \
	printf '\tCLANG_FLAGS=$(CLANG_FLAGS)\n'; \
	printf '\tBPF_INCLUDES=$(BPF_INCLUDES)\n'; \
	printf 'TARGETS:\n'; \
	printf '\tall:       compile eBPF programs and $(SLHTTPD_KMOD)\n'; \
	printf '\tbpf:       compile only eBPF programs\n'; \
	printf '\tbpfclean:  rm only src/*.bpf and src/*.skel.h\n'; \
	printf '\tkmodclean: rm only intermediate files in kmod subdir\n'; \
	printf '\tclean:     invokes bpfclean and kmodclean\n';

bpf: check_kernel_version $(BPF_OBJS)

### Check target kernel version ###
check_kernel_version:
	@echo "Found target kernel version: $(KMAJ).$(KMIN)"
	@if [ "$(KMAJ)" -lt 6 ] || { [ "$(KMAJ)" -eq 6 ] && [ "$(KMIN)" -lt 9 ]; }; then \
		echo "Error: Target kernel version must be >= 6.9."; \
		exit 1; \
	fi

### Build BPF code ###
%.bpf.o: %.bpf.c $(wildcard %.h) check_kernel_version
	$(call msg,BPF,$@)
	$(CLANG) $(CLANG_FLAGS) $(BPF_INCLUDES) -c $< -o $@

### Generate BPF header files with *.bpf.o bytecode to include in slhttpd.c, if we want it to exports eBPF objects ###
#%.skel.h: %.bpf.o
#	$(call msg,GEN-SKEL,$@)
#	@guard_name=$$(basename $@ | tr 'a-z' 'A-Z' | tr '.' '_'); \
#	printf '/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */\n' > $@; \
#	printf '\n' >> $@; \
#	printf '/* THIS FILE IS AUTOGENERATED! */\n' >> $@; \
#	printf '\n' >> $@; \
#	printf '#ifndef __%s__\n' "$${guard_name}" >> $@; \
#	printf '#define __%s__\n' "$${guard_name}" >> $@; \
#	printf '\n' >> $@; \
#	printf '/* __aligned__(8) is the must here: eBPF instruction size is 8 bytes \n' >> $@; \
#	printf ' * so every instruction is aligned naturally, \n' >> $@; \
#	printf ' * not sure that all archs can handle unaligned mem access for the instructions \n' >> $@; \
#	printf ' */\n' >> $@; \
#	xxd -i $<  >> $@; \
#	sed -i 's/unsigned char/static const unsigned char/' $@; \
#	sed -i 's/\[\]/[] __attribute__((__aligned__(8)))/' $@; \
#	printf '\n' >> $@; \
#	printf '#endif /* __%s__ */\n' "$${guard_name}" >> $@

### Build kmod code ###
$(SLHTTPD_KMOD): $(BPF_OBJS)
	$(call msg,KMOD,$@)
	$(Q)$(MAKE) SKEL_HEADERS_DIR=$(CURDIR)/src -C $(KMOD_SRC)

bpfclean:
	$(call msg,CLEAN BPF)
	$(Q)rm -rf src/*.bpf.o

kmodclean:
	$(call msg,CLEAN KMOD)
	$(Q)$(MAKE) -C $(KMOD_SRC) clean

clean: kmodclean bpfclean
